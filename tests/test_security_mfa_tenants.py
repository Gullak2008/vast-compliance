"""OWASP hardening + Super Admin MFA + per-tenant logins."""
import os
import tempfile

os.environ.setdefault("VAST_DB_PATH", os.path.join(tempfile.mkdtemp(), "testsec.db"))
os.environ.setdefault("VAST_JWT_SECRET", "test-secret")

from fastapi.testclient import TestClient

from app.auth import totp_code
from app import db
from app.main import app
from app.seed import DEV_PASSWORD

client = TestClient(app)


def login(email, password=DEV_PASSWORD, totp=""):
    return client.post("/api/v1/auth/login",
                       json={"email": email, "password": password, "totp": totp})


def test_owasp_security_headers():
    r = client.get("/health")
    assert r.headers["x-frame-options"] == "DENY"
    assert "camera=()" in r.headers["permissions-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"


def test_owasp_login_rate_limit_lockout():
    for _ in range(5):
        assert login("admin@tenant07.example", "wrong-password").status_code == 401
    assert login("admin@tenant07.example").status_code == 429  # locked even with right password


def test_per_tenant_logins_isolated():
    for n in (1, 25, 49):
        r = login(f"admin@tenant{n:02d}.example")
        assert r.status_code == 200, r.text
        memberships = r.json()["memberships"]
        assert memberships == [{"tenant_id": f"T-{n:02d}", "role": "client_admin"}]
    h = {"Authorization": f"Bearer {login('admin@tenant25.example').json()['access_token']}"}
    assert client.get("/api/v1/tenants/T-25/summary", headers=h).status_code == 200
    assert client.get("/api/v1/tenants/T-26/summary", headers=h).status_code == 403


def test_super_admin_mfa_enroll_and_enforce():
    token = login("super@vast.example").json()["access_token"]
    h = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/v1/auth/mfa/status", headers=h).json()["mfa_enabled"] is False
    enroll = client.post("/api/v1/auth/mfa/enroll", headers=h).json()
    assert enroll["secret"] and enroll["otpauth_url"].startswith("otpauth://totp/")
    assert client.post("/api/v1/auth/mfa/verify", json={"totp": "000000"}, headers=h).status_code == 401
    code = totp_code(enroll["secret"])
    assert client.post("/api/v1/auth/mfa/verify", json={"totp": code}, headers=h).status_code == 200
    # now password alone is not enough
    r = login("super@vast.example")
    assert r.status_code == 401 and r.json()["error"]["code"] == "MFA_REQUIRED"
    assert login("super@vast.example", totp="123456").status_code == 401
    assert login("super@vast.example", totp=totp_code(enroll["secret"])).status_code == 200


def teardown_module():
    # restore Super Admin login for other test modules sharing the DB
    db.execute("UPDATE users SET mfa_enabled=0, mfa_secret='' WHERE email='super@vast.example'")
