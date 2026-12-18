"""Auth: PBKDF2 password hashing, JWT access tokens, RBAC permission matrix.

Roles (PRD): super_admin, client_admin, compliance_officer, control_owner,
dpo, external_auditor, security_contact. Read-only roles get 403 on writes
(CC-006) enforced here, server-side — the UI only hides buttons.
"""
import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, Request

from . import db

SECRET = os.environ.get("VAST_JWT_SECRET", "dev-only-change-me-in-production")
READ_ONLY_ROLES = {"compliance_officer", "dpo", "external_auditor", "security_contact"}
ALL_ROLES = READ_ONLY_ROLES | {"super_admin", "client_admin", "control_owner"}


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000)
    return f"pbkdf2${salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt, expected = stored.split("$")
    except ValueError:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000)
    return hmac.compare_digest(digest.hex(), expected)


def passphrase_ok(p: str) -> bool:
    return (len(p) >= 14 and any(c.isupper() for c in p) and any(c.islower() for c in p)
            and any(c.isdigit() for c in p) and any(not c.isalnum() for c in p))


def issue_token(user: dict, memberships: list) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user["id"]), "email": user["email"],
        "memberships": [{"tenant": m["tenant_id"], "role": m["role"]} for m in memberships],
        "iat": now, "exp": now + timedelta(hours=8),
    }
    return jwt.encode(payload, SECRET, algorithm="HS256")


def current_user(request: Request) -> dict:
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        raise HTTPException(401, {"code": "UNAUTHENTICATED", "message": "Bearer token required"})
    try:
        payload = jwt.decode(header[7:], SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, {"code": "INVALID_TOKEN", "message": "Token invalid or expired"})
    return payload


def require_tenant_access(tenant_id: str, user: dict, write: bool = False) -> str:
    """Return the caller's role on this tenant or raise 403 (CC-003/CC-006).

    Super Admin may access assigned tenants only (membership rows). Customer
    roles may access only tenants they belong to. Read-only roles cannot write.
    Access windows (External Auditor expiry, CC-033) are checked in the DB.
    """
    membership = next((m for m in user["memberships"] if m["tenant"] == tenant_id), None)
    if membership is None:
        raise HTTPException(403, {"code": "FORBIDDEN", "message": "No access to this tenant"})
    row = db.query_one(
        "SELECT access_until FROM memberships WHERE user_id=? AND tenant_id=? AND role=?",
        (int(user["sub"]), tenant_id, membership["role"]))
    if row and row["access_until"] and row["access_until"] < datetime.now(timezone.utc).date().isoformat():
        raise HTTPException(403, {"code": "ACCESS_EXPIRED", "message": "Access window has ended"})
    if write and membership["role"] in READ_ONLY_ROLES:
        raise HTTPException(403, {"code": "READ_ONLY", "message": "Read-only role cannot write"})
    return membership["role"]


def require_super_admin(user: dict) -> None:
    if not any(m["role"] == "super_admin" for m in user["memberships"]):
        raise HTTPException(403, {"code": "FORBIDDEN", "message": "Super Admin only"})


import base64 as _b64
import hashlib as _hl
import hmac as _hm
import secrets as _sec
import struct as _st
import time as _time


def generate_totp_secret() -> str:
    return _b64.b32encode(_sec.token_bytes(20)).decode().rstrip("=")


def totp_code(secret: str, at: float | None = None) -> str:
    counter = int((at or _time.time()) // 30)
    key = _b64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = _hm.new(key, _st.pack(">Q", counter), _hl.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (_st.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def verify_totp(secret: str, code: str) -> bool:
    if not secret or not code or len(code) != 6 or not code.isdigit():
        return False
    now = _time.time()
    return any(_hm.compare_digest(totp_code(secret, now + drift), code)
               for drift in (-30, 0, 30))
