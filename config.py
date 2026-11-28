import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

def _secret_key():
    key_file = BASE_DIR / "secure_keys" / "flask_secret.key"
    if os.environ.get("FLASK_SECRET_KEY"):
        return os.environ["FLASK_SECRET_KEY"]
    key_file.parent.mkdir(parents=True, exist_ok=True)
    if not key_file.exists():
        key_file.write_text(os.urandom(48).hex(), encoding="utf-8")
    return key_file.read_text(encoding="utf-8").strip()

class Config:
    SECRET_KEY = _secret_key()
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_HTTPONLY = True
    SQLALCHEMY_DATABASE_URI = f"sqlite:///{(BASE_DIR / 'instance' / 'exam.db').as_posix()}"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MAX_CONTENT_LENGTH = 20 * 1024 * 1024  # 20 MB
    BASE_DIR = BASE_DIR
    KEY_DIR = BASE_DIR / "secure_keys"
    STORAGE_DIR = BASE_DIR / "storage" / "encrypted_papers"
