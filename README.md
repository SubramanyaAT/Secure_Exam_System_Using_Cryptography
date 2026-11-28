# AEGIS — Secure Online Examination Question Paper System

A Windows-first, browser-based academic project demonstrating cryptography, role-based access control, scheduled release, student-specific keys and security auditing.

## Features

- Three roles: administrator, examiner and student.
- Modern responsive dashboards for all roles.
- Examiner uploads a PDF (maximum 20 MB) and schedules its release.
- Every paper is encrypted at rest with a fresh per-exam AES-256-GCM content key.
- SHA-256 digest is generated from the original PDF.
- RSA-PSS signs canonical exam metadata (exam ID, title, release time, examiner and SHA-256 digest).
- Each active student receives a different random access code. Scrypt derives a wrapping key from that code; AES-GCM wraps the exam content key for that student.
- Students see a server-synchronised clock and release countdown. The server independently enforces the release time.
- After release, the student enters their own access key. The server unwraps the content key, verifies the RSA-PSS signature, decrypts the PDF, checks SHA-256 and streams the PDF inline in the browser.
- CSRF protection, password hashing, role checks, basic security headers and audit logs.
- Admin can create/disable student and examiner accounts and review audit logs.

## Requirements

- Windows 10/11
- Python 3.10 or newer (Python 3.11/3.12 recommended)
- VS Code (recommended)
- Internet connection for the first install of Python packages and Bootstrap/Google Fonts CDN styling. Core application logic is local.

## Fast start (Windows)

1. Extract this ZIP file.
2. Open the extracted `Secure_Exam_System_Complete` folder in VS Code.
3. Double-click `start_windows.bat`, or run it from PowerShell:

   ```powershell
   .\start_windows.bat
   ```

The script creates a virtual environment, installs dependencies, asks you to create the first administrator account on first run, then starts the application. Open **http://127.0.0.1:5000** in your browser.

## Manual start (VS Code / PowerShell)

Open a terminal in this project folder and run:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python setup_project.py
python app.py
```

If PowerShell blocks virtual-environment activation, run this in the same terminal and activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

Then browse to **http://127.0.0.1:5000**. Keep the terminal open while using the application. Press `Ctrl+C` in the terminal to stop the server.

## First-use workflow

1. On first setup, create an administrator password of at least 12 characters. There are no hard-coded default credentials.
2. Sign in as `admin` using the password you just created.
3. Create all examiner and student accounts before the examiner uploads a paper. Student accounts created after a paper upload will not have a key for that already-uploaded paper.
4. Sign out and sign in as the examiner.
5. Upload a valid PDF, enter the exam title and select its release date/time.
6. After upload, the examiner sees a one-time list mapping each student username to their unique access key. Deliver each key privately to its matching student. Do not publish or share the complete list.
7. Sign in as a student. The dashboard displays the server clock and countdown. At the release time the key field becomes available.
8. Enter the student's own key. If cryptographic checks pass, the PDF opens in the browser.
9. Sign in as admin to inspect security audit events.

## Tests

With the virtual environment active:

```powershell
python -m unittest discover -s tests -v
```

The tests cover AES-GCM encryption/decryption and tamper detection, SHA-256, RSA-PSS signatures, student key wrapping, role-based access and an end-to-end paper upload/release/view workflow.

## Project structure

```text
Secure_Exam_System_Complete/
├── app.py
├── config.py
├── models.py
├── setup_project.py
├── requirements.txt
├── start_windows.bat
├── crypto_utils/
│   └── security.py
├── templates/
│   ├── base.html
│   ├── login.html
│   ├── admin_dashboard.html
│   ├── examiner_dashboard.html
│   ├── student_dashboard.html
│   ├── issued_keys.html
│   ├── logs.html
│   └── error.html
├── static/
│   └── style.css
├── tests/
│   ├── test_crypto.py
│   ├── test_access.py
│   └── test_workflow.py
├── instance/             # created during setup; SQLite database
├── secure_keys/          # created during setup; keep private and back up
└── storage/              # created during setup; encrypted PDFs
```

## Cryptographic flow

```text
Examiner PDF
   │
   ├── SHA-256 digest ───────────────┐
   ├── RSA-PSS signature over exam metadata
   └── AES-256-GCM encryption with a fresh per-exam content key
                                      │
Student-specific access code → Scrypt → wrapping key
                                      │
                    AES-GCM wraps the content key per student
                                      │
Student login → server release-time check → individual key
                                      │
                    unwrap key → verify RSA-PSS → decrypt PDF
                                      │
                    verify SHA-256 → inline browser PDF
```

## Important security notes and limitations

- This is an educational/local prototype, not a production examination platform. Do not expose the Flask development server to the public internet.
- The application binds to `127.0.0.1` only. For a real multi-computer exam deployment, deploy behind a production WSGI server with HTTPS/TLS, firewall rules, secure backups, rate limiting, monitoring and a trusted time source.
- The countdown display is informational; release enforcement is performed on the server. The server machine's clock must be correct.
- The examiner's one-time key list contains secret access codes. Deliver them individually and securely. If a key is lost, this prototype does not provide a key-recovery screen; a new exam upload/key issuance workflow is needed.
- Browser PDF display is not DRM. A student may still save, print or photograph content depending on the browser and device.
- RSA signing uses the application's server-held private key. This verifies integrity and authenticity relative to the server key; it is not a separate examiner-owned digital signature.
- Keep `secure_keys/`, `storage/` and `instance/` private. Back up `rsa_private.pem`, `rsa_public.pem`, `flask_secret.key`, the SQLite database and encrypted paper files together. Never commit these folders to Git or send the private key to students.
- Changing or losing the RSA key pair after papers are uploaded will prevent signature verification for those papers.
- The app's basic headers and CSRF protection are not a substitute for HTTPS. Localhost HTTP is used for simple local demonstration only.


## Updated examination workflow
- Login requires selecting Admin, Teacher, or Student; the selected role must match the account.
- Each examination has a separate random encryption key and each active student receives a separate random access code for that exam. Each key record is bound to one student ID and one exam ID. A code copied to another student or used for another exam is rejected.
- Teachers see attempted and active counts per examination. Admins see student/teacher totals, successful login counts, and a live active-exam count.
- Students enter their assigned key to open the examination room. A heartbeat keeps the session active; sessions with activity in the last 90 seconds count as active. Students can finish the attempt.
- Create student accounts before uploading an exam so each account receives a key. Distribute each generated key privately.

- If an administrator creates a student after exams have already been uploaded, the portal generates a separate key for that student for each existing examination and displays the keys once for private distribution.


## Updated role sessions and student key delivery
- Admin, Teacher and Student use separate signed session cookies. You can sign in to all three roles in separate tabs of the same browser without one login replacing another.
- After a teacher uploads a paper, the app redirects back to the Teacher dashboard. Refreshing that page will not resubmit the upload.
- Each active student receives an individual exam key in a private notification on their Student dashboard. The key is stored encrypted on the server and is not displayed to the teacher or other students.
- Each student can start one attempt per exam. Once the attempt starts, the key notification is hidden and reusing the key is rejected. The exam room uses a GET page after verification so refreshing the exam room does not submit the key again.
- On first startup after upgrading, the app adds the new encrypted-notification column to the existing SQLite database. Keys created by an older version cannot be reconstructed; upload those papers again if you need the new student notification delivery.


## Student key ownership and attempt history update
- Before unwrapping the exam content key, the server now decrypts the student's notification credential using authenticated associated data containing the logged-in student ID and exam ID, then compares it to the submitted key using a constant-time comparison.
- A copied key from another student is rejected before the question paper is decrypted or an attempt is created. The rejection is recorded in the audit log.
- The Student dashboard includes a separate Attempted Examinations table showing each student's own started/completed exams and start time. This list is filtered by the authenticated student ID.
- Full Flask integration tests must be run in the project's virtual environment after installing `requirements.txt`.
