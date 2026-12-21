from __future__ import annotations

import hmac
import io
import json
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, hmac as crypto_hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from flask import Flask, jsonify, request, send_file, send_from_directory, session
from werkzeug.exceptions import RequestEntityTooLarge


ROOT = Path(__file__).resolve().parent
VAULT_PATH = ROOT / "stillroom-vault.json"
MAGIC = b"STILLROOM_FILE_V2\n"
MAX_FILE_BYTES = 50 * 1024 * 1024
ARGON_MEMORY_KIB = 65_536
ARGON_ITERATIONS = 3
ARGON_PARALLELISM = 4

app = Flask(__name__, static_folder=None)
app.config.update(
    SECRET_KEY=secrets.token_bytes(32),
    MAX_CONTENT_LENGTH=MAX_FILE_BYTES + 256 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=False,  # This service binds to loopback HTTP only.
    PERMANENT_SESSION_LIFETIME=1800,
)

# File keys live only in this process and are removed on logout or server exit.
ACTIVE_KEYS: dict[str, tuple[bytes, float]] = {}
KEYS_LOCK = Lock()
AUTH_FAILURES: dict[str, tuple[int, float]] = {}


def load_vault() -> dict | None:
    try:
        data = json.loads(VAULT_PATH.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("version") != 2:
            return None
        return data
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return None


def write_vault(data: dict) -> None:
    temp_path = VAULT_PATH.with_suffix(".tmp")
    encoded = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    with temp_path.open("w", encoding="utf-8") as handle:
        handle.write(encoded)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.chmod(temp_path, 0o600)
    except OSError:
        pass
    os.replace(temp_path, VAULT_PATH)


def derive_root_key(password: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=ARGON_ITERATIONS,
        memory_cost=ARGON_MEMORY_KIB,
        parallelism=ARGON_PARALLELISM,
        hash_len=32,
        type=Type.ID,
    )


def password_verifier(root_key: bytes, account: str) -> bytes:
    mac = crypto_hmac.HMAC(root_key, hashes.SHA256())
    mac.update(b"stillroom-vault-verifier-v2\0")
    mac.update(account.casefold().encode("utf-8"))
    return mac.finalize()


def key_for_file(root_key: bytes, salt: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                info=b"stillroom-file-encryption-v2").derive(root_key)


def current_key() -> bytes | None:
    sid = session.get("sid")
    if not sid:
        return None
    now = time.monotonic()
    with KEYS_LOCK:
        expired = [key_id for key_id, (_, last_seen) in ACTIVE_KEYS.items()
                   if now - last_seen > 1800]
        for key_id in expired:
            ACTIVE_KEYS.pop(key_id, None)
        item = ACTIVE_KEYS.get(sid)
        if item is None:
            return None
        key, _ = item
        ACTIVE_KEYS[sid] = (key, now)
        return key


def json_error(message: str, status: int = 400):
    return jsonify(error=message), status


@app.before_request
def require_loopback_and_csrf():
    if request.remote_addr not in {"127.0.0.1", "::1"}:
        return "Local Stillroom only", 403
    if request.path.startswith("/api/") and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        expected = session.get("csrf")
        supplied = request.headers.get("X-CSRF-Token", "")
        if not expected or not hmac.compare_digest(expected, supplied):
            return json_error("This request expired. Refresh the page and try again.", 403)


@app.after_request
def harden_response(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    return response


@app.get("/")
def index():
    return send_from_directory(ROOT, "index.html")


@app.get("/app.js")
def javascript():
    return send_from_directory(ROOT, "app.js")


@app.get("/api/status")
def status():
    if not session.get("csrf"):
        session["csrf"] = secrets.token_urlsafe(32)
    vault = load_vault()
    key = current_key()
    return jsonify(
        csrf=session["csrf"],
        vault_exists=vault is not None,
        authenticated=key is not None,
        account=vault.get("account") if vault else None,
        encrypted=(vault or {}).get("encrypted", 0) if key else 0,
        decrypted=(vault or {}).get("decrypted", 0) if key else 0,
        activity=(vault or {}).get("activity", []) if key else [],
    )


@app.post("/api/auth/create")
def create_vault():
    payload = request.get_json(silent=True) or {}
    account = str(payload.get("account", "")).strip()
    password = str(payload.get("password", ""))
    if not 2 <= len(account) <= 160:
        return json_error("Enter an account name between 2 and 160 characters.")
    if len(password) < 12:
        return json_error("Use a master password with at least 12 characters.")
    if VAULT_PATH.exists():
        return json_error("A local vault already exists on this device. Sign in to open it.", 409)
    salt = secrets.token_bytes(16)
    root_key = derive_root_key(password, salt)
    verifier = password_verifier(root_key, account)
    vault = {
        "version": 2,
        "account": account,
        "salt": salt.hex(),
        "verifier": verifier.hex(),
        "created_at": int(time.time()),
        "encrypted": 0,
        "decrypted": 0,
        "activity": [],
    }
    write_vault(vault)
    start_session(root_key)
    return jsonify(csrf=session["csrf"], account=account)


@app.post("/api/auth/login")
def login():
    payload = request.get_json(silent=True) or {}
    account = str(payload.get("account", "")).strip()
    password = str(payload.get("password", ""))
    fail_key = account.casefold()[:160]
    failures, blocked_until = AUTH_FAILURES.get(fail_key, (0, 0.0))
    if blocked_until > time.monotonic():
        return json_error("Too many attempts. Wait a little, then try again.", 429)
    vault = load_vault()
    if not vault:
        return json_error("There is no local vault on this device yet. Create one first.", 404)
    salt = bytes.fromhex(vault["salt"])
    root_key = derive_root_key(password, salt)
    expected = bytes.fromhex(vault["verifier"])
    matches = hmac.compare_digest(password_verifier(root_key, account), expected)
    account_matches = hmac.compare_digest(account.casefold(), str(vault["account"]).casefold())
    if not (matches and account_matches):
        failures += 1
        if failures >= 8:
            AUTH_FAILURES[fail_key] = (0, time.monotonic() + 60)
        else:
            AUTH_FAILURES[fail_key] = (failures, 0.0)
        return json_error("Account name or password not recognised. Check them and try again.", 401)
    AUTH_FAILURES.pop(fail_key, None)
    start_session(root_key)
    return jsonify(csrf=session["csrf"], account=vault["account"])


def start_session(root_key: bytes) -> None:
    old_sid = session.get("sid")
    if old_sid:
        with KEYS_LOCK:
            ACTIVE_KEYS.pop(old_sid, None)
    session.clear()
    sid = secrets.token_urlsafe(32)
    session["sid"] = sid
    session["csrf"] = secrets.token_urlsafe(32)
    session.permanent = True
    with KEYS_LOCK:
        ACTIVE_KEYS[sid] = (key_for_file(root_key, b"stillroom-vault-key-v2"), time.monotonic())


@app.post("/api/auth/logout")
def logout():
    sid = session.get("sid")
    if sid:
        with KEYS_LOCK:
            ACTIVE_KEYS.pop(sid, None)
    session.clear()
    session["csrf"] = secrets.token_urlsafe(32)
    return jsonify(csrf=session["csrf"])


def update_activity(action: str, filename: str) -> None:
    vault = load_vault()
    if not vault:
        return
    key = "encrypted" if action == "Encrypted" else "decrypted"
    vault[key] = int(vault.get(key, 0)) + 1
    activity = list(vault.get("activity", []))
    activity.insert(0, {"action": action, "fileName": filename[:240], "at": int(time.time() * 1000)})
    vault["activity"] = activity[:12]
    write_vault(vault)


def clean_filename(name: str) -> str:
    # Strip both Windows and POSIX path components; retain only a display/download name.
    name = name.replace("\\", "/").split("/")[-1].strip().replace("\0", "")
    return name[:240] or "file"


@app.post("/api/encrypt")
def encrypt_file():
    root_key = current_key()
    upload = request.files.get("file")
    if not root_key:
        return json_error("Your vault is locked. Sign in and try again.", 401)
    if upload is None:
        return json_error("Choose a file to encrypt.")
    data = upload.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        return json_error("Files must be 50 MB or smaller.", 413)
    filename = clean_filename(upload.filename or "file")
    content_type = (upload.mimetype or "application/octet-stream")[:120]
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    metadata = json.dumps({"name": filename, "type": content_type}, separators=(",", ":")).encode("utf-8")
    plain = len(metadata).to_bytes(4, "big") + metadata + data
    aad = MAGIC + salt
    ciphertext = AESGCM(key_for_file(root_key, salt)).encrypt(nonce, plain, aad)
    output = MAGIC + salt + nonce + ciphertext
    update_activity("Encrypted", filename)
    return send_file(io.BytesIO(output), as_attachment=True,
                     download_name=f"{filename}.stillroom",
                     mimetype="application/octet-stream", max_age=0)


@app.post("/api/decrypt")
def decrypt_file():
    root_key = current_key()
    upload = request.files.get("file")
    if not root_key:
        return json_error("Your vault is locked. Sign in and try again.", 401)
    if upload is None:
        return json_error("Choose a Stillroom encrypted file to unlock.")
    data = upload.read(MAX_FILE_BYTES + 8192)
    minimum = len(MAGIC) + 16 + 12 + 16
    if len(data) > MAX_FILE_BYTES + 8192:
        return json_error("The encrypted file is larger than the supported limit.", 413)
    if len(data) < minimum or not data.startswith(MAGIC):
        return json_error("This is not a valid Stillroom encrypted file.")
    pos = len(MAGIC)
    salt, nonce = data[pos:pos + 16], data[pos + 16:pos + 28]
    aad = MAGIC + salt
    try:
        plain = AESGCM(key_for_file(root_key, salt)).decrypt(nonce, data[pos + 28:], aad)
    except InvalidTag:
        return json_error("Could not unlock this file. Check your master password and file integrity.", 400)
    if len(plain) < 4:
        return json_error("The encrypted file is incomplete.")
    meta_len = int.from_bytes(plain[:4], "big")
    if meta_len > len(plain) - 4 or meta_len > 4096:
        return json_error("The encrypted file metadata is invalid.")
    try:
        metadata = json.loads(plain[4:4 + meta_len].decode("utf-8"))
        filename = clean_filename(str(metadata.get("name", "unlocked-file")))
        mimetype = str(metadata.get("type", "application/octet-stream"))[:120]
    except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
        return json_error("The encrypted file metadata is invalid.")
    content = plain[4 + meta_len:]
    update_activity("Decrypted", filename)
    return send_file(io.BytesIO(content), as_attachment=True,
                     download_name=filename, mimetype=mimetype, max_age=0)


@app.errorhandler(RequestEntityTooLarge)
def too_large(_error):
    return json_error("Files must be 50 MB or smaller.", 413)


if __name__ == "__main__":
    print("Stillroom is available at http://127.0.0.1:8765")
    print("This service accepts connections from this device only. Use Ctrl+C to stop it.")
    app.run(host="127.0.0.1", port=8765, debug=False, threaded=True)
