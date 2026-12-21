import os
import json
import secrets
import sqlite3
from pathlib import Path
from functools import wraps

from flask import Flask, abort, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from webauthn import (
    generate_registration_options,
    verify_registration_response,
    generate_authentication_options,
    verify_authentication_response,
    options_to_json,
    base64url_to_bytes,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    AuthenticatorAttachment,
    UserVerificationRequirement,
    PublicKeyCredentialDescriptor,
)

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
INSTANCE_DIR.mkdir(exist_ok=True)
# Render persistent disks can be mounted at /var/data. Set DLPS_DATABASE_PATH
# to /var/data/dlps_auth.sqlite3 when using a persistent disk. Without it,
# the database stays in ./instance (which is suitable for local development).
DB_PATH = Path(os.environ.get("DLPS_DATABASE_PATH", str(INSTANCE_DIR / "dlps_auth.sqlite3")))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
SECRET_PATH = INSTANCE_DIR / "secret.key"

# For production, set these in the hosting provider's environment settings.
# DLPS_RP_ID must be the hostname only; DLPS_ORIGIN must include https://.
RP_ID = os.environ.get("DLPS_RP_ID", "localhost")
RP_NAME = "DLPS SYSTEM"
ORIGIN = os.environ.get("DLPS_ORIGIN", "http://localhost:5000").rstrip("/")

# Always set DLPS_SECRET_KEY to a long random value on the hosting provider.
# The local file fallback keeps existing local development behavior working.
SECRET_KEY = os.environ.get("DLPS_SECRET_KEY")
if not SECRET_KEY:
    if SECRET_PATH.exists():
        SECRET_KEY = SECRET_PATH.read_text(encoding="utf-8").strip()
    else:
        SECRET_KEY = secrets.token_hex(32)
        SECRET_PATH.write_text(SECRET_KEY, encoding="utf-8")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=ORIGIN.startswith("https://"),  # Secure cookies on HTTPS deployments.
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
    MAX_CONTENT_LENGTH=16 * 1024 * 1024,
)

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    with sqlite3.connect(DB_PATH) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS passkeys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                credential_id TEXT NOT NULL UNIQUE,
                public_key TEXT NOT NULL,
                sign_count INTEGER NOT NULL DEFAULT 0,
                transports TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)
        db.commit()

# Gunicorn imports this module without executing the __main__ block.
# Initialize tables during import so the first hosted request can use SQLite.
init_db()

def user_count():
    with sqlite3.connect(DB_PATH) as db:
        return db.execute("SELECT COUNT(*) FROM users").fetchone()[0]

def csrf_token():
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf"] = token
    return token

@app.context_processor
def inject_security_context():
    return {"csrf_token": csrf_token(), "username": session.get("username", "")}

@app.before_request
def enforce_csrf():
    if request.method == "POST":
        expected = session.get("_csrf")
        supplied = request.headers.get("X-CSRF-Token", "") if request.is_json else request.form.get("csrf_token", "")
        if not expected or not secrets.compare_digest(expected, supplied):
            abort(400, description="Invalid or expired request token. Refresh the page and try again.")

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped

def json_error(message, status=400):
    return jsonify({"error": message}), status

def webauthn_options_data(options):
    """Return WebAuthn options as a Python object for safe Jinja JSON encoding."""
    value = options_to_json(options)
    return json.loads(value) if isinstance(value, str) else value

def user_passkeys(user_id):
    return get_db().execute(
        "SELECT * FROM passkeys WHERE user_id = ? ORDER BY id", (user_id,)
    ).fetchall()

@app.route("/")
def index():
    if user_count() == 0:
        return redirect(url_for("setup"))
    if "user_id" not in session:
        return redirect(url_for("login"))
    return render_template("index.html")

@app.route("/setup", methods=["GET", "POST"])
def setup():
    if user_count() > 0:
        return redirect(url_for("login"))
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        if len(username) < 3 or len(username) > 40:
            error = "Username must be between 3 and 40 characters."
        elif len(password) < 12:
            error = "Use a password with at least 12 characters."
        elif password != confirm:
            error = "The passwords do not match."
        else:
            try:
                cur = get_db().execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, generate_password_hash(password))
                )
                get_db().commit()
                session.clear()
                session["enroll_user_id"] = cur.lastrowid
                session["username"] = username
                session.permanent = True
                return redirect(url_for("passkey_register"))
            except sqlite3.IntegrityError:
                error = "That username is already in use."
    return render_template("setup.html", error=error)

@app.route("/login", methods=["GET", "POST"])
def login():
    if user_count() == 0:
        return redirect(url_for("setup"))
    if "user_id" in session:
        return redirect(url_for("index"))
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = get_db().execute(
            "SELECT id, username, password_hash FROM users WHERE username = ?",
            (username,)
        ).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["pending_user_id"] = user["id"]
            session["username"] = user["username"]
            session.permanent = True
            if user_passkeys(user["id"]):
                return redirect(url_for("passkey_login"))
            # A first successful password login must enrol a passkey before dashboard access.
            session["enroll_user_id"] = user["id"]
            return redirect(url_for("passkey_register"))
        error = "Incorrect username or password."
    return render_template("login.html", error=error)

@app.route("/passkey/register")
def passkey_register():
    uid = session.get("enroll_user_id")
    if not uid:
        return redirect(url_for("login"))
    user = get_db().execute("SELECT id, username FROM users WHERE id = ?", (uid,)).fetchone()
    if not user:
        session.clear()
        return redirect(url_for("login"))
    existing = user_passkeys(uid)
    options = generate_registration_options(
        rp_id=RP_ID,
        rp_name=RP_NAME,
        user_id=str(uid).encode("utf-8"),
        user_name=user["username"],
        user_display_name=user["username"],
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(row["credential_id"]))
            for row in existing
        ],
    )
    options_json = webauthn_options_data(options)
    session["webauthn_challenge"] = options.challenge.hex()
    return render_template("passkey.html", mode="register", options_json=options_json)

@app.post("/passkey/register/verify")
def passkey_register_verify():
    uid = session.get("enroll_user_id")
    if not uid:
        return json_error("Registration session expired. Sign in again.", 401)
    credential = request.get_json(silent=True)
    if not credential:
        return json_error("Missing credential response.")
    challenge_hex = session.get("webauthn_challenge")
    if not challenge_hex:
        return json_error("Registration challenge expired. Start again.", 400)
    try:
        verification = verify_registration_response(
            credential=credential,
            expected_challenge=bytes.fromhex(challenge_hex),
            expected_rp_id=RP_ID,
            expected_origin=ORIGIN,
            require_user_verification=True,
        )
        credential_id = verification.credential_id
        from webauthn.helpers import bytes_to_base64url
        cred_id_text = bytes_to_base64url(credential_id)
        pub_key_text = bytes_to_base64url(verification.credential_public_key)
        transports = credential.get("response", {}).get("transports", [])
        get_db().execute(
            "INSERT INTO passkeys (user_id, credential_id, public_key, sign_count, transports) VALUES (?, ?, ?, ?, ?)",
            (uid, cred_id_text, pub_key_text, verification.sign_count, json.dumps(transports))
        )
        get_db().commit()
        session.pop("webauthn_challenge", None)
        session.pop("enroll_user_id", None)
        session.pop("pending_user_id", None)
        session["user_id"] = uid
        session.permanent = True
        return jsonify({"ok": True, "redirect": url_for("index")})
    except Exception:
        app.logger.exception("Passkey registration verification failed")
        return json_error("Passkey registration failed. Check that your device supports Windows Hello or another platform authenticator.", 400)

@app.route("/passkey/login")
def passkey_login():
    uid = session.get("pending_user_id")
    if not uid:
        return redirect(url_for("login"))
    rows = user_passkeys(uid)
    if not rows:
        session["enroll_user_id"] = uid
        return redirect(url_for("passkey_register"))
    descriptors = [
        PublicKeyCredentialDescriptor(
            id=base64url_to_bytes(row["credential_id"]),
            transports=None,
        )
        for row in rows
    ]
    options = generate_authentication_options(
        rp_id=RP_ID,
        allow_credentials=descriptors,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    session["webauthn_challenge"] = options.challenge.hex()
    return render_template("passkey.html", mode="login", options_json=webauthn_options_data(options))

@app.post("/passkey/login/verify")
def passkey_login_verify():
    uid = session.get("pending_user_id")
    if not uid:
        return json_error("Login session expired. Enter your password again.", 401)
    credential = request.get_json(silent=True)
    challenge_hex = session.get("webauthn_challenge")
    if not credential or not challenge_hex:
        return json_error("Missing or expired authentication response.")
    from webauthn.helpers import bytes_to_base64url
    cred_id = credential.get("id") or credential.get("rawId")
    row = get_db().execute(
        "SELECT * FROM passkeys WHERE user_id = ? AND credential_id = ?",
        (uid, cred_id)
    ).fetchone()
    if not row:
        return json_error("This passkey is not registered to this account.", 403)
    try:
        verification = verify_authentication_response(
            credential=credential,
            expected_challenge=bytes.fromhex(challenge_hex),
            expected_rp_id=RP_ID,
            expected_origin=ORIGIN,
            credential_public_key=base64url_to_bytes(row["public_key"]),
            credential_current_sign_count=row["sign_count"],
            require_user_verification=True,
        )
        get_db().execute(
            "UPDATE passkeys SET sign_count = ? WHERE id = ?",
            (verification.new_sign_count, row["id"])
        )
        get_db().commit()
        session.clear()
        session["user_id"] = uid
        user = get_db().execute("SELECT username FROM users WHERE id = ?", (uid,)).fetchone()
        session["username"] = user["username"]
        session.permanent = True
        return jsonify({"ok": True, "redirect": url_for("index")})
    except Exception:
        app.logger.exception("Passkey authentication failed")
        return json_error("Device verification failed. Try again or use your registered device.", 403)

@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/private-bot")
@login_required
def private_bot():
    return render_template("private_bot.html")

@app.errorhandler(400)
def bad_request(error):
    return f"<h2>Request rejected</h2><p>{error.description}</p><p><a href='/'>Return to DLPS SYSTEM</a></p>", 400

if __name__ == "__main__":
    # Visit http://localhost:5000 (not 127.0.0.1) for local WebAuthn consistency.
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
