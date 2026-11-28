from datetime import datetime, timedelta
from functools import wraps
from io import BytesIO
import base64
from pathlib import Path
import secrets
import uuid

from flask import (Flask, render_template, redirect, url_for, request,
                   flash, send_file, session, abort)
from flask.sessions import SecureCookieSessionInterface
from flask_login import (LoginManager, login_user, logout_user, login_required,
                         current_user)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import inspect, text
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
import hashlib


from config import Config
from models import db, User, Exam, AuditLog, StudentPaperKey, ExamAttempt
from crypto_utils.security import (
    load_aes_key, encrypt_bytes, decrypt_bytes, sha256_hex,
    load_private_key, load_public_key, signature_payload,
    sign_payload, verify_payload, wrap_content_key, unwrap_content_key
)

class RoleCookieSessionInterface(SecureCookieSessionInterface):
    """Keep Admin, Teacher and Student sessions in separate browser cookies.

    This lets all three roles stay signed in simultaneously in different tabs
    of the same browser. The pre-login cookie is used only for the login form.
    """
    def get_cookie_name(self, app):
        role = request.environ.get("aegis_cookie_role")
        if role in ("admin", "examiner", "student"):
            return f"aegis_{role}_session"
        path = request.path
        if path.startswith("/logout/"):
            role = path.rsplit("/", 1)[-1]
            if role in ("admin", "examiner", "student"):
                return f"aegis_{role}_session"
        for role, prefix in (("admin", "/admin"), ("examiner", "/examiner"), ("student", "/student")):
            if path == prefix or path.startswith(prefix + "/"):
                return f"aegis_{role}_session"
        return "aegis_prelogin_session"

    def save_session(self, app, session_obj, response):
        super().save_session(app, session_obj, response)
        role = request.environ.get("aegis_cookie_role")
        if role in ("admin", "examiner", "student"):
            response.delete_cookie("aegis_prelogin_session", path=self.get_cookie_path(app))

app = Flask(__name__)
app.session_interface = RoleCookieSessionInterface()
app.config.from_object(Config)
Config.KEY_DIR.mkdir(parents=True, exist_ok=True)
Config.STORAGE_DIR.mkdir(parents=True, exist_ok=True)
(app.config["BASE_DIR"] / "instance").mkdir(exist_ok=True)
db.init_app(app)

login_manager = LoginManager()
login_manager.login_view = "login"
login_manager.init_app(app)

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

def _server_wrap_key():
    return hashlib.sha256(str(app.config["SECRET_KEY"]).encode("utf-8")).digest()

def seal_attempt_key(content_key, attempt_id):
    nonce = secrets.token_bytes(12)
    aad = f"exam-attempt:{attempt_id}".encode("utf-8")
    return nonce + AESGCM(_server_wrap_key()).encrypt(nonce, content_key, aad)

def unseal_attempt_key(envelope, attempt_id):
    nonce, ciphertext = envelope[:12], envelope[12:]
    aad = f"exam-attempt:{attempt_id}".encode("utf-8")
    return AESGCM(_server_wrap_key()).decrypt(nonce, ciphertext, aad)

def seal_exam_key(content_key, exam_id):
    nonce = secrets.token_bytes(12)
    aad = f"exam-content-key:{exam_id}".encode("utf-8")
    return nonce + AESGCM(_server_wrap_key()).encrypt(nonce, content_key, aad)

def unseal_exam_key(envelope, exam_id):
    nonce, ciphertext = envelope[:12], envelope[12:]
    aad = f"exam-content-key:{exam_id}".encode("utf-8")
    return AESGCM(_server_wrap_key()).decrypt(nonce, ciphertext, aad)

def seal_notification_code(access_code, student_id, exam_id):
    nonce = secrets.token_bytes(12)
    aad = f"student-key-notification:{student_id}:{exam_id}".encode("utf-8")
    return nonce + AESGCM(_server_wrap_key()).encrypt(nonce, access_code.encode("utf-8"), aad)

def reveal_notification_code(envelope, student_id, exam_id):
    nonce, ciphertext = envelope[:12], envelope[12:]
    aad = f"student-key-notification:{student_id}:{exam_id}".encode("utf-8")
    return AESGCM(_server_wrap_key()).decrypt(nonce, ciphertext, aad).decode("utf-8")

def log_event(username, action, details=""):
    db.session.add(AuditLog(username=username or "anonymous",
                             action=action, details=details[:1000]))
    db.session.commit()

def role_required(*roles):
    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapped(*args, **kwargs):
            if current_user.role not in roles:
                log_event(current_user.username, "ACCESS_DENIED",
                          f"Role {current_user.role} tried to open {request.path}")
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorator

@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.path.startswith("/student"):
        response.headers["Cache-Control"] = "no-store, private"
    return response

def make_login_csrf():
    serializer = URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="aegis-login-csrf")
    return serializer.dumps(secrets.token_urlsafe(24))

@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if request.path == "/login":
            try:
                URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="aegis-login-csrf").loads(sent, max_age=3600)
            except (BadSignature, SignatureExpired):
                abort(400, description="Invalid or expired login form. Refresh the login page and try again.")
        else:
            expected = session.get("csrf_token", "")
            if not expected or not secrets.compare_digest(sent, expected):
                abort(400, description="Your session form expired. Refresh the page and try again.")

@app.context_processor
def inject_csrf():
    if request.path == "/login":
        return {"csrf_token": make_login_csrf()}
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return {"csrf_token": session["csrf_token"]}

@app.errorhandler(403)
def forbidden(error):
    return render_template("error.html", code=403,
                           message="You are not authorized to perform this action."), 403

@app.errorhandler(400)
def bad_request(error):
    return render_template("error.html", code=400,
                           message=getattr(error, "description", "Bad request.")), 400

@app.route("/")
def index():
    if not current_user.is_authenticated:
        return redirect(url_for("login"))
    return redirect(url_for(current_user.role + "_dashboard"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        selected_role = request.form.get("role", "")
        user = User.query.filter_by(username=username, active=True).first()
        if user and user.role == selected_role and check_password_hash(user.password_hash, password):
            login_user(user)
            session["csrf_token"] = secrets.token_urlsafe(32)
            request.environ["aegis_cookie_role"] = user.role
            log_event(username, "LOGIN_SUCCESS", "User logged in")
            return redirect(url_for(user.role + "_dashboard"))
        log_event(username or "anonymous", "LOGIN_FAILED",
                  "Invalid role, username/password or inactive account")
        flash("Invalid login credentials.", "danger")
    return render_template("login.html")

@app.route("/logout/<role>", methods=["POST"])
@login_required
def logout(role):
    if role != current_user.role:
        abort(403)
    username = current_user.username
    log_event(username, "LOGOUT", "User logged out")
    logout_user()
    session.clear()
    return redirect(url_for("login"))

@app.route("/admin")
@role_required("admin")
def admin_dashboard():
    users = User.query.order_by(User.role, User.username).all()
    exams = Exam.query.order_by(Exam.starts_at.desc()).all()
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(12).all()
    students = User.query.filter_by(role="student").count()
    teachers = User.query.filter_by(role="examiner").count()
    student_logins = AuditLog.query.join(User, AuditLog.username == User.username).filter(AuditLog.action == "LOGIN_SUCCESS", User.role == "student").count()
    teacher_logins = AuditLog.query.join(User, AuditLog.username == User.username).filter(AuditLog.action == "LOGIN_SUCCESS", User.role == "examiner").count()
    active_attempts = ExamAttempt.query.filter_by(status="in_progress").filter(ExamAttempt.last_seen_at >= datetime.now() - timedelta(seconds=90)).count()
    return render_template("admin_dashboard.html", users=users, exams=exams, logs=logs, now=datetime.now(),
                           students=students, teachers=teachers, student_logins=student_logins,
                           teacher_logins=teacher_logins, active_attempts=active_attempts)

@app.route("/admin/users", methods=["POST"])
@role_required("admin")
def create_user():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    role = request.form.get("role", "")
    if not username or len(username) > 80 or len(password) < 12:
        flash("Enter a username and a password of at least 12 characters.", "danger")
    elif role not in ("examiner", "student"):
        flash("Only examiner or student accounts can be created here.", "danger")
    elif User.query.filter_by(username=username).first():
        flash("That username already exists.", "danger")
    else:
        user = User(username=username,
                    password_hash=generate_password_hash(password),
                    role=role)
        db.session.add(user)
        db.session.flush()
        late_keys = []
        unavailable_exam_titles = []
        if role == "student":
            existing_exams = Exam.query.order_by(Exam.starts_at.asc()).all()
            for exam in existing_exams:
                if StudentPaperKey.query.filter_by(exam_id=exam.id, student_id=user.id).first():
                    continue
                if not exam.content_key_envelope:
                    unavailable_exam_titles.append(exam.title)
                    continue
                exam_content_key = unseal_exam_key(exam.content_key_envelope, exam.id)
                access_code = secrets.token_urlsafe(24)
                salt, nonce, wrapped = wrap_content_key(exam_content_key, access_code)
                db.session.add(StudentPaperKey(exam_id=exam.id, student_id=user.id,
                    salt_b64=base64.b64encode(salt).decode("ascii"),
                    nonce_b64=base64.b64encode(nonce).decode("ascii"),
                    wrapped_key_b64=base64.b64encode(wrapped).decode("ascii"),
                    access_code_envelope=seal_notification_code(access_code, user.id, exam.id)))
                late_keys.append({"exam": exam, "access_code": access_code})
        db.session.commit()
        log_event(current_user.username, "USER_CREATED", f"Created {role} account: {username}")
        flash(f"{role.title()} account created. Any available exam keys will appear in the student's private dashboard notifications.", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/users/<int:user_id>/toggle", methods=["POST"])
@role_required("admin")
def toggle_user(user_id):
    user = db.session.get(User, user_id)
    if not user or user.role == "admin":
        abort(404)
    user.active = not user.active
    db.session.commit()
    log_event(current_user.username, "USER_STATUS_CHANGED",
              f"{user.username} active={user.active}")
    flash("User status updated.", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/logs")
@role_required("admin")
def view_logs():
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(500).all()
    return render_template("logs.html", logs=logs)

@app.route("/examiner")
@role_required("examiner")
def examiner_dashboard():
    exams = Exam.query.filter_by(uploader_id=current_user.id).order_by(Exam.starts_at.desc()).all()
    attempt_counts = {e.id: ExamAttempt.query.filter_by(exam_id=e.id).filter(ExamAttempt.status.in_(["in_progress", "completed"])).count() for e in exams}
    active_counts = {e.id: ExamAttempt.query.filter_by(exam_id=e.id, status="in_progress").filter(ExamAttempt.last_seen_at >= datetime.now() - timedelta(seconds=90)).count() for e in exams}
    total_attempted = sum(attempt_counts.values())
    total_active = sum(active_counts.values())
    return render_template("examiner_dashboard.html", exams=exams, now=datetime.now(),
                           attempt_counts=attempt_counts, active_counts=active_counts,
                           total_attempted=total_attempted, total_active=total_active)

@app.route("/examiner/upload", methods=["POST"])
@role_required("examiner")
def upload_exam():
    title = request.form.get("title", "").strip()
    starts_text = request.form.get("starts_at", "").strip()
    uploaded = request.files.get("paper")

    if not title or len(title) > 160 or not starts_text or not uploaded:
        flash("Complete all fields and select a PDF.", "danger")
        return redirect(url_for("examiner_dashboard"))

    try:
        starts_at = datetime.strptime(starts_text, "%Y-%m-%dT%H:%M")
    except ValueError:
        flash("Invalid examination date/time.", "danger")
        return redirect(url_for("examiner_dashboard"))

    original = uploaded.read()
    if not uploaded.filename or Path(secure_filename(uploaded.filename)).suffix.lower() != ".pdf":
        flash("Only PDF files are accepted.", "danger")
        return redirect(url_for("examiner_dashboard"))
    if not original.startswith(b"%PDF-") or len(original) > 20 * 1024 * 1024:
        flash("The file is not a valid PDF or exceeds 20 MB.", "danger")
        return redirect(url_for("examiner_dashboard"))

    try:
        digest = sha256_hex(original)

        exam = Exam(
            title=title,
            starts_at=starts_at,
            encrypted_path="pending",
            original_sha256=digest,
            signature_b64="pending",
            uploader_id=current_user.id,
            uploader_name=current_user.username
        )
        db.session.add(exam)
        db.session.flush()  # Assign exam ID before signing metadata.

        payload = signature_payload(
            exam.id, title, starts_at.isoformat(timespec="minutes"),
            current_user.username, digest
        )
        private_key = load_private_key(Config.KEY_DIR / "rsa_private.pem")
        signature = sign_payload(payload, private_key)

        # Each exam receives its own random content-encryption key.
        content_key = __import__("os").urandom(32)
        encrypted = encrypt_bytes(original, content_key)
        stored_name = f"{uuid.uuid4().hex}.enc"
        stored_path = Config.STORAGE_DIR / stored_name
        stored_path.write_bytes(encrypted)

        exam.encrypted_path = stored_name
        exam.signature_b64 = signature
        exam.content_key_envelope = seal_exam_key(content_key, exam.id)

        # Give every active student a different access code. Only a wrapped
        # copy of the exam content key is stored for each student.
        issued_keys = []
        students = User.query.filter_by(role="student", active=True).order_by(User.username).all()
        for student in students:
            access_code = secrets.token_urlsafe(18)
            salt, nonce, wrapped = wrap_content_key(content_key, access_code)
            record = StudentPaperKey(
                exam_id=exam.id,
                student_id=student.id,
                salt_b64=base64.b64encode(salt).decode("ascii"),
                nonce_b64=base64.b64encode(nonce).decode("ascii"),
                wrapped_key_b64=base64.b64encode(wrapped).decode("ascii"),
                access_code_envelope=seal_notification_code(access_code, student.id, exam.id),
            )
            db.session.add(record)
            issued_keys.append({"username": student.username, "access_code": access_code})

        db.session.commit()
        log_event(current_user.username, "QUESTION_PAPER_UPLOADED",
                  f"Exam {exam.id}: {title}; encrypted, signed; issued {len(issued_keys)} student keys")
        flash(f"{exam.title} uploaded. Individual private keys are now available in each student's dashboard notification ({len(issued_keys)} students).", "success")
        return redirect(url_for("examiner_dashboard"))
    except Exception as exc:
        db.session.rollback()
        log_event(current_user.username, "UPLOAD_ERROR", str(exc))
        flash("Upload failed. Check server console and key files.", "danger")

    return redirect(url_for("examiner_dashboard"))

@app.route("/student")
@role_required("student")
def student_dashboard():
    # Only show papers for which this student has an individually wrapped key.
    rows = (db.session.query(Exam, StudentPaperKey)
            .join(StudentPaperKey, StudentPaperKey.exam_id == Exam.id)
            .filter(StudentPaperKey.student_id == current_user.id)
            .order_by(Exam.starts_at.asc()).all())
    exams = [row[0] for row in rows]
    private_keys = {}
    for exam, key_record in rows:
        if key_record.access_code_envelope:
            try:
                private_keys[exam.id] = reveal_notification_code(key_record.access_code_envelope, current_user.id, exam.id)
            except Exception:
                private_keys[exam.id] = None
    now = datetime.now()
    attempts = {a.exam_id: a for a in ExamAttempt.query.filter_by(student_id=current_user.id).all()}
    return render_template("student_dashboard.html", exams=exams, now=now,
                           private_keys=private_keys, attempts=attempts)

@app.route("/student/open/<int:exam_id>", methods=["POST"])
@role_required("student")
def open_paper(exam_id):
    exam = db.session.get(Exam, exam_id)
    if not exam:
        abort(404)
    if datetime.now() < exam.starts_at:
        log_event(current_user.username, "EARLY_ACCESS_BLOCKED",
                  f"Exam {exam.id}: attempted before {exam.starts_at}")
        flash("This examination is not available yet.", "danger")
        return redirect(url_for("student_dashboard"))

    access_code = request.form.get("access_code", "").strip()
    existing_attempt = ExamAttempt.query.filter_by(exam_id=exam.id, student_id=current_user.id).first()
    if existing_attempt:
        flash("Your one permitted attempt for this examination has already started or finished.", "warning")
        return redirect(url_for("student_dashboard"))
    record = StudentPaperKey.query.filter_by(exam_id=exam.id, student_id=current_user.id).first()
    if not record or not access_code:
        log_event(current_user.username, "STUDENT_KEY_MISSING_OR_INVALID", f"Exam {exam.id}: no assigned key or empty key")
        flash("Your individual access key is required.", "danger")
        return redirect(url_for("student_dashboard"))
    try:
        # Fail closed: compare the submitted code with the code encrypted for
        # THIS authenticated student + THIS exam before attempting key unwrap.
        # The notification envelope uses AES-GCM with student_id and exam_id
        # as authenticated associated data, so another student's envelope
        # cannot be opened in this account context.
        if not record.access_code_envelope:
            raise ValueError("No student-bound access credential is stored")
        assigned_code = reveal_notification_code(
            record.access_code_envelope, current_user.id, exam.id
        )
        import hmac
        if not hmac.compare_digest(access_code, assigned_code):
            log_event(current_user.username, "STUDENT_KEY_OWNER_MISMATCH",
                      f"Exam {exam.id}: submitted key does not match this student's assigned key")
            flash("This access key is not assigned to your student account for this examination.", "danger")
            return redirect(url_for("student_dashboard"))

        salt = base64.b64decode(record.salt_b64)
        nonce = base64.b64decode(record.nonce_b64)
        wrapped = base64.b64decode(record.wrapped_key_b64)
        content_key = unwrap_content_key(access_code, salt, nonce, wrapped)
        encrypted_blob = (Config.STORAGE_DIR / exam.encrypted_path).read_bytes()
        payload = signature_payload(exam.id, exam.title, exam.starts_at.isoformat(timespec="minutes"), exam.uploader_name, exam.original_sha256)
        public_key = load_public_key(Config.KEY_DIR / "rsa_public.pem")
        if not verify_payload(payload, exam.signature_b64, public_key):
            raise ValueError("Signature verification failed")
        original = decrypt_bytes(encrypted_blob, content_key)
        if sha256_hex(original) != exam.original_sha256 or not original.startswith(b"%PDF-"):
            raise ValueError("Paper integrity verification failed")
        attempt = ExamAttempt.query.filter_by(exam_id=exam.id, student_id=current_user.id).first()
        if not attempt:
            attempt = ExamAttempt(exam_id=exam.id, student_id=current_user.id)
            db.session.add(attempt)
        elif attempt.status == "completed":
            flash("You have already submitted this examination.", "warning")
            return redirect(url_for("student_dashboard"))
        attempt.last_seen_at = datetime.now()
        attempt.status = "in_progress"
        db.session.flush()
        attempt.content_key_envelope = seal_attempt_key(content_key, attempt.id)
        db.session.commit()
        session[f"exam_attempt_{exam.id}"] = attempt.id
        log_event(current_user.username, "EXAM_ATTEMPT_STARTED", f"Exam {exam.id}: verified individual key")
        return redirect(url_for("exam_room", exam_id=exam.id))
    except Exception:
        db.session.rollback()
        log_event(current_user.username, "PAPER_ACCESS_DENIED", f"Exam {exam.id}: invalid key or verification failure")
        flash("Incorrect access key. This key is not assigned to your account for this examination.", "danger")
        return redirect(url_for("student_dashboard"))

@app.route("/student/exam/<int:exam_id>")
@role_required("student")
def exam_room(exam_id):
    attempt_id = session.get(f"exam_attempt_{exam_id}")
    attempt = db.session.get(ExamAttempt, attempt_id) if attempt_id else None
    if not attempt or attempt.student_id != current_user.id or attempt.exam_id != exam_id or attempt.status != "in_progress":
        abort(403)
    exam = db.session.get(Exam, exam_id)
    if not exam:
        abort(404)
    return render_template("exam_room.html", exam=exam)

@app.route("/student/paper/<int:exam_id>")
@role_required("student")
def student_paper(exam_id):
    attempt_id = session.get(f"exam_attempt_{exam_id}")
    attempt = db.session.get(ExamAttempt, attempt_id) if attempt_id else None
    if not attempt or attempt.student_id != current_user.id or attempt.exam_id != exam_id or attempt.status != "in_progress":
        abort(403)
    exam = db.session.get(Exam, exam_id)
    if not exam or datetime.now() < exam.starts_at:
        abort(403)
    # Re-check the signed metadata and encrypted document before each paper response.
    key_record = StudentPaperKey.query.filter_by(exam_id=exam_id, student_id=current_user.id).first()
    # The AES key is intentionally not retained in the session; require a fresh verified attempt to establish access.
    if not key_record:
        abort(403)
    # Paper delivery is authorized only after the one-time key check in open_paper.
    # The encrypted file is decrypted using the short-lived server-side attempt key below.
    if not attempt.content_key_envelope:
        abort(403)
    content_key = unseal_attempt_key(attempt.content_key_envelope, attempt.id)
    encrypted_blob = (Config.STORAGE_DIR / exam.encrypted_path).read_bytes()
    payload = signature_payload(exam.id, exam.title, exam.starts_at.isoformat(timespec="minutes"), exam.uploader_name, exam.original_sha256)
    if not verify_payload(payload, exam.signature_b64, load_public_key(Config.KEY_DIR / "rsa_public.pem")):
        abort(403)
    original = decrypt_bytes(encrypted_blob, content_key)
    if sha256_hex(original) != exam.original_sha256:
        abort(403)
    response = send_file(BytesIO(original), mimetype="application/pdf", as_attachment=False, download_name=f"Exam_{exam.id}_Question_Paper.pdf")
    response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'self'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store, private"
    return response

@app.route("/student/attempt/<int:exam_id>/heartbeat", methods=["POST"])
@role_required("student")
def attempt_heartbeat(exam_id):
    attempt_id = session.get(f"exam_attempt_{exam_id}")
    attempt = db.session.get(ExamAttempt, attempt_id) if attempt_id else None
    if not attempt or attempt.student_id != current_user.id or attempt.exam_id != exam_id or attempt.status != "in_progress":
        abort(403)
    attempt.last_seen_at = datetime.now()
    db.session.commit()
    return {"ok": True, "server_time": datetime.now().isoformat(timespec="seconds")}

@app.route("/student/attempt/<int:exam_id>/finish", methods=["POST"])
@role_required("student")
def finish_attempt(exam_id):
    attempt_id = session.get(f"exam_attempt_{exam_id}")
    attempt = db.session.get(ExamAttempt, attempt_id) if attempt_id else None
    if not attempt or attempt.student_id != current_user.id or attempt.exam_id != exam_id:
        abort(403)
    attempt.status = "completed"
    attempt.ended_at = datetime.now()
    attempt.content_key_envelope = None
    db.session.commit()
    session.pop(f"exam_attempt_{exam_id}", None)
    log_event(current_user.username, "EXAM_ATTEMPT_COMPLETED", f"Exam {exam_id} submitted")
    flash("Your examination attempt has been recorded as completed.", "success")
    return redirect(url_for("student_dashboard"))

@app.route("/admin/live-stats")
@role_required("admin")
def admin_live_stats():
    return {"active_attempts": ExamAttempt.query.filter_by(status="in_progress").filter(ExamAttempt.last_seen_at >= datetime.now() - timedelta(seconds=90)).count()}

@app.route("/student/server-time")
@role_required("student")
def server_time():
    return {"server_time": datetime.now().isoformat(timespec="seconds")}

@app.errorhandler(413)
def too_large(error):
    return "File too large. Maximum upload size is 20 MB.", 413

def ensure_schema():
    """Create new tables and add the one nullable column needed by upgrades."""
    db.create_all()
    columns = {column["name"] for column in inspect(db.engine).get_columns("exam")}
    if "content_key_envelope" not in columns:
        with db.engine.begin() as connection:
            connection.execute(text("ALTER TABLE exam ADD COLUMN content_key_envelope BLOB"))
    key_columns = {column["name"] for column in inspect(db.engine).get_columns("student_paper_key")}
    if "access_code_envelope" not in key_columns:
        with db.engine.begin() as connection:
            connection.execute(text("ALTER TABLE student_paper_key ADD COLUMN access_code_envelope BLOB"))

if __name__ == "__main__":
    with app.app_context():
        ensure_schema()
    # Local development only. Do not expose this server to the public internet.
    app.run(host="127.0.0.1", port=5000, debug=False)
