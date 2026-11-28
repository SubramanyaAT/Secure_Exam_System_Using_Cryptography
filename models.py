from datetime import datetime
from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False)  # admin, examiner, student
    active = db.Column(db.Boolean, default=True, nullable=False)

class Exam(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(160), nullable=False)
    starts_at = db.Column(db.DateTime, nullable=False)  # local machine time
    encrypted_path = db.Column(db.String(255), nullable=False)
    original_sha256 = db.Column(db.String(64), nullable=False)
    signature_b64 = db.Column(db.Text, nullable=False)
    content_key_envelope = db.Column(db.LargeBinary, nullable=True)
    uploader_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    uploader_name = db.Column(db.String(80), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.now, nullable=False)

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), nullable=False)
    action = db.Column(db.String(120), nullable=False)
    details = db.Column(db.Text, default="")
    timestamp = db.Column(db.DateTime, default=datetime.now, nullable=False)


class StudentPaperKey(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    exam_id = db.Column(db.Integer, db.ForeignKey("exam.id"), nullable=False)
    student_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    salt_b64 = db.Column(db.String(64), nullable=False)
    nonce_b64 = db.Column(db.String(64), nullable=False)
    wrapped_key_b64 = db.Column(db.Text, nullable=False)
    access_code_envelope = db.Column(db.LargeBinary, nullable=True)
    __table_args__ = (db.UniqueConstraint("exam_id", "student_id", name="uq_exam_student_key"),)


class ExamAttempt(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    exam_id = db.Column(db.Integer, db.ForeignKey("exam.id"), nullable=False)
    student_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    started_at = db.Column(db.DateTime, default=datetime.now, nullable=False)
    last_seen_at = db.Column(db.DateTime, default=datetime.now, nullable=False)
    ended_at = db.Column(db.DateTime, nullable=True)
    status = db.Column(db.String(20), default="in_progress", nullable=False)
    content_key_envelope = db.Column(db.LargeBinary, nullable=True)
    __table_args__ = (db.UniqueConstraint("exam_id", "student_id", name="uq_exam_student_attempt"),)
