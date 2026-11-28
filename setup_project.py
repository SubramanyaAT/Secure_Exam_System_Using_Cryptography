from pathlib import Path
from getpass import getpass

from werkzeug.security import generate_password_hash
from config import Config
from models import db, User
from flask import Flask
from crypto_utils.security import generate_rsa_keys
from sqlalchemy import inspect, text

def main():
    Config.KEY_DIR.mkdir(parents=True, exist_ok=True)
    Config.STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    (Config.BASE_DIR / "instance").mkdir(exist_ok=True)

    private_path = Config.KEY_DIR / "rsa_private.pem"
    public_path = Config.KEY_DIR / "rsa_public.pem"

    if not private_path.exists() or not public_path.exists():
        generate_rsa_keys(private_path, public_path)

    app = Flask(__name__)
    app.config.from_object(Config)
    db.init_app(app)

    with app.app_context():
        db.create_all()
        columns = {column["name"] for column in inspect(db.engine).get_columns("exam")}
        if "content_key_envelope" not in columns:
            with db.engine.begin() as connection:
                connection.execute(text("ALTER TABLE exam ADD COLUMN content_key_envelope BLOB"))
        if not User.query.filter_by(username="admin").first():
            print("Create the initial administrator account.")
            password = getpass("Admin password (minimum 12 characters): ")
            if len(password) < 12:
                raise SystemExit("Password must be at least 12 characters.")
            admin = User(username="admin",
                         password_hash=generate_password_hash(password),
                         role="admin")
            db.session.add(admin)
            db.session.commit()
            print("Administrator created.")
        else:
            print("Administrator already exists; no account was changed.")

    print("\nSetup complete.")
    print("Keep secure_keys/ and storage/ private. Back up the keys securely.")
    print("Never delete or regenerate rsa_private.pem / rsa_public.pem after uploading papers.")

if __name__ == "__main__":
    main()
