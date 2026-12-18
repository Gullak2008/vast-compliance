"""Real-backend pass: /api/me, /portal, DPDP PDF, master checklist, headers."""
import os
os.environ.setdefault("VAST_DB_PATH", "/tmp/vast-test.db")
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)
PW = "VaST-Dev-Passphrase-2026!"


def login(email):
    r = client.post("/api/v1/auth/login", json={"email": email, "password": PW})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_master_checklist_63_modules_2343_controls():
    h = login("admin@apex.example")
    lib = client.get("/api/v1/checklist/templates", headers=h).json()["versions"]
    assert len(lib["v0.5"]) == 63
    assert sum(lib["v0.5"].values()) == 2343
    r = client.post("/api/v1/tenants/T-49/checklist/instantiate", headers=h)
    assert r.json()["total_items"] >= 2343


def test_api_me_and_security_headers():
    h = login("admin@apex.example")
    r = client.get("/api/me", headers=h)
    assert r.status_code == 200 and r.json()["email"] == "admin@apex.example"
    csp = r.headers["content-security-policy"]
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert "max-age=31536000" in r.headers["strict-transport-security"]


def test_portal_page_and_role_gate():
    assert client.get("/portal").status_code == 200
    assert "VaST Client Portal" in client.get("/portal").text
    for email in ("admin@apex.example", "security@apex.example"):
        assert client.get("/api/v1/portal", headers=login(email)).status_code == 200
    for email in ("officer@apex.example", "owner@apex.example",
                  "dpo@apex.example", "auditor@apex.example"):
        assert client.get("/api/v1/portal", headers=login(email)).status_code == 403


def test_dpo_dpdp_pdf_export_and_isolation():
    h = login("dpo@apex.example")
    r = client.get("/api/v1/tenants/T-49/dpdp-report.pdf", headers=h)
    assert r.status_code == 200 and r.content.startswith(b"%PDF-")
    assert client.get("/api/v1/tenants/T-49/dpdp-report.csv", headers=h).status_code == 200
    assert client.get("/api/v1/tenants/T-02", headers=h).status_code == 403
