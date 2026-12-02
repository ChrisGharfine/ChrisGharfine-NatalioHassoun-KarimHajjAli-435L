"""Step-up authentication for administrator deletions. The caller owns the transaction."""
import os
import time

import pyotp
from cryptography.fernet import Fernet
from flask import g
from sqlalchemy import text
from werkzeug.security import check_password_hash

from .models import User
from .shared.errors import APIError


def cipher():
    key = os.getenv("NATALIO_MFA_KEY")
    if not key:
        raise APIError(503, "MFA_UNAVAILABLE", "MFA is unavailable.")
    return Fernet(key)


def enroll(password):
    user = g.db.get(User, g.actor["id"])
    if not isinstance(password, str) or len(password) > 128 or not check_password_hash(user.password_hash, password):
        raise APIError(403, "REAUTH_REQUIRED", "Confirm your current password.")
    seed = pyotp.random_base32()
    changed = g.db.execute(text("""
        INSERT INTO natalio_admin_mfa(user_id, encrypted_seed) VALUES (:id, :seed)
        ON CONFLICT (user_id) DO UPDATE SET encrypted_seed = EXCLUDED.encrypted_seed
        WHERE NOT natalio_admin_mfa.enabled
        RETURNING user_id
    """), {"id": user.id, "seed": cipher().encrypt(seed.encode()).decode()}).first()
    if not changed:
        raise APIError(409, "ALREADY_ENROLLED", "MFA is already active.")
    g.db.commit()
    return pyotp.TOTP(seed).provisioning_uri(name=user.username, issuer_name="435L Users")


def verify(code, activating=False):
    uid = g.actor["id"]
    row = g.db.execute(text("SELECT * FROM natalio_admin_mfa WHERE user_id=:id FOR UPDATE"),
                       {"id": uid}).mappings().first()
    if row is None or (not activating and not row["enabled"]):
        raise APIError(403, "MFA_REQUIRED", "Enroll and confirm an authenticator first.")
    if activating and row["enabled"]:
        raise APIError(409, "ALREADY_ENROLLED", "MFA is already active.")
    now = int(time.time())
    if row["blocked_until"] > now:
        raise APIError(429, "MFA_THROTTLED", "Wait before verifying another code.")
    totp = pyotp.TOTP(cipher().decrypt(row["encrypted_seed"].encode()).decode())
    step = now // totp.interval
    valid = isinstance(code, str) and len(code) == 6 and code.isascii() and code.isdecimal()
    if not valid or step <= row["last_step"] or not totp.verify(code, for_time=now):
        failures = row["failures"] + 1
        g.db.execute(text("UPDATE natalio_admin_mfa SET failures=:n, blocked_until=:until WHERE user_id=:id"),
                     {"id": uid, "n": failures % 5, "until": now + 300 if failures >= 5 else 0})
        g.db.commit()
        raise APIError(403, "MFA_INVALID", "Provide a fresh authenticator code.")
    g.db.execute(text("UPDATE natalio_admin_mfa SET enabled=TRUE,last_step=:step,failures=0,blocked_until=0 WHERE user_id=:id"),
                 {"id": uid, "step": step})
