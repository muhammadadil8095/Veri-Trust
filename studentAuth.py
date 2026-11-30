"""Student authentication: scrypt password hashing + RFC 6238 TOTP.

Uses the standard library only (hashlib.scrypt, hmac). Argon2id is a fine
alternative if the argon2-cffi package is available; scrypt is a memory-hard
KDF of comparable standing.

Properties: constant-time comparisons, identical error for unknown user vs wrong
password/OTP (no account enumeration), TOTP step replay prevention, lockout
after repeated failures, session tokens stored only as hashes.
"""

import base64
import hashlib
import hmac
import os
import struct
from datetime import timedelta

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1
MIN_PASSWORD_LENGTH = 10
TOTP_STEP, TOTP_DIGITS, TOTP_WINDOW = 30, 6, 1
MAX_FAILURES, LOCKOUT = 5, timedelta(minutes=15)
SESSION_TTL = timedelta(minutes=30)


# ---------------------------------------------------------- passwords -----

def hash_password(password, salt=None):
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R,
                            p=SCRYPT_P, dklen=32)
    return {"salt": salt.hex(), "hash": digest.hex(),
            "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P}


def verify_password(password, record):
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(record["salt"]),
                            n=record["n"], r=record["r"], p=record["p"], dklen=32)
    return hmac.compare_digest(digest.hex(), record["hash"])


# --------------------------------------------------------------- TOTP -----

def new_totp_secret():
    return os.urandom(20)


def provisioning_uri(secret, account, issuer="VeriTrust"):
    b32 = base64.b32encode(secret).decode().rstrip("=")
    return f"otpauth://totp/{issuer}:{account}?secret={b32}&issuer={issuer}"


def totp_code(secret, step, digits=TOTP_DIGITS, algorithm=hashlib.sha1):
    mac = hmac.new(secret, struct.pack(">Q", step), algorithm).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** digits).zfill(digits)


def verify_totp(secret, code, now, last_used_step=-1):
    """Return the matched time step, or None. A step at or below last_used_step is
    rejected, so a captured code cannot be replayed within its validity window."""
    if not (isinstance(code, str) and code.isdigit() and len(code) == TOTP_DIGITS):
        return None
    current = int(now.timestamp()) // TOTP_STEP
    matched = None
    for step in range(current - TOTP_WINDOW, current + TOTP_WINDOW + 1):
        if hmac.compare_digest(totp_code(secret, step), code):
            matched = step
    return matched if matched is not None and matched > last_used_step else None


# ------------------------------------------------------ authenticator -----

class StudentAuthenticator:
    def __init__(self):
        self._users = {}
        self._sessions = {}
        self._dummy = hash_password("dummy-password-for-timing")

    def register(self, student_id, password):
        if student_id in self._users:
            raise ValueError("student already registered")
        secret = new_totp_secret()
        self._users[student_id] = {
            "password": hash_password(password), "totp_secret": secret,
            "last_step": -1, "failures": 0, "locked_until": None}
        return {"totp_secret": secret,
                "provisioning_uri": provisioning_uri(secret, student_id)}

    def login(self, student_id, password, otp, now):
        deny = {"ok": False, "reason": "INVALID_CREDENTIALS", "session_token": None}
        user = self._users.get(student_id)
        if user is None:
            verify_password(password, self._dummy)       # equalise timing
            return deny
        if user["locked_until"] and now < user["locked_until"]:
            return {**deny, "reason": "ACCOUNT_LOCKED"}

        password_ok = verify_password(password, user["password"])
        step = verify_totp(user["totp_secret"], otp, now, user["last_step"])
        if not (password_ok and step is not None):
            user["failures"] += 1
            if user["failures"] >= MAX_FAILURES:
                user["locked_until"], user["failures"] = now + LOCKOUT, 0
            return deny

        user["failures"], user["locked_until"], user["last_step"] = 0, None, step
        token = base64.urlsafe_b64encode(os.urandom(32)).decode()
        self._sessions[hashlib.sha256(token.encode()).hexdigest()] = (
            student_id, now + SESSION_TTL)
        return {"ok": True, "reason": "OK", "session_token": token}

    def exists(self, student_id):
        return student_id in self._users

    def export_user(self, student_id):
        """JSON-safe snapshot for persistence (the TOTP secret must be encrypted by
        the caller before it is stored)."""
        u = self._users[student_id]
        return {"password": u["password"], "totp_secret": u["totp_secret"].hex(),
                "last_step": u["last_step"], "failures": u["failures"],
                "locked_until": u["locked_until"].isoformat() if u["locked_until"] else None}

    def load_user(self, student_id, data):
        from datetime import datetime
        self._users[student_id] = {
            "password": data["password"], "totp_secret": bytes.fromhex(data["totp_secret"]),
            "last_step": data["last_step"], "failures": data["failures"],
            "locked_until": (datetime.fromisoformat(data["locked_until"])
                             if data["locked_until"] else None)}

    def session_student(self, token, now):
        entry = self._sessions.get(hashlib.sha256(token.encode()).hexdigest())
        return entry[0] if entry and now < entry[1] else None

    def logout(self, token):
        self._sessions.pop(hashlib.sha256(token.encode()).hexdigest(), None)
