"""Sprint 1 acceptance tests — CC-001/002/003/005/006/062 surface.

Run: .venv/bin/pytest -q
"""
import os
import tempfile

os.environ["VAST_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
os.environ["VAST_JWT_SECRET"] = "test-secret"

from fastapi.testclient import TestClient

from app.main import app
from app.seed import DEV_PASSWORD

client = TestClient(app)


def login(email):
    r = client.post("/api/v1/auth/login", json={"email": email, "password": DEV_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_health_and_security_headers():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.headers["content-security-policy"] == "default-src 'self'"
    assert "strict-transport-security" in r.headers
    assert "x-request-id" in r.headers


def test_bad_login_401_no_internal_detail():
    r = client.post("/api/v1/auth/login", json={"email": "admin@apex.example", "password": "wrong"})
    assert r.status_code == 401
    assert "traceback" not in r.text.lower()


def test_cc001_endpoint_sweep_no_500():
    h = login("admin@apex.example")
    for path in ["/api/v1/price-map", "/api/v1/catalogue", "/api/v1/catalogue/bundles",
                 "/api/v1/tenants/T-49/dpdp-report?format=json", "/api/v1/tenants/T-49"]:
        r = client.get(path, headers=h)
        assert r.status_code == 200, (path, r.text)


def test_catalogue_48_and_bundles():
    h = login("admin@apex.example")
    services = client.get("/api/v1/catalogue", headers=h).json()["services"]
    assert len(services) == 48
    bundles = client.get("/api/v1/catalogue/bundles", headers=h).json()["bundles"]
    assert {b["code"] for b in bundles} == {"DPDP-BUNDLE", "GRC-BUNDLE"}


def test_cc003_cross_tenant_403():
    h = login("admin@apex.example")  # T-49 only
    assert client.get("/api/v1/tenants/T-01", headers=h).status_code == 403
    assert client.get("/api/v1/tenants/T-02/dpdp-report", headers=h).status_code == 403
    h2 = login("admin@tenant01.example")  # T-01 only
    assert client.get("/api/v1/tenants/T-49", headers=h2).status_code == 403
    assert client.get("/api/v1/tenants/T-01", headers=h2).status_code == 200


def test_cc003_super_admin_assigned_only():
    h = login("super@vast.example")  # assigned T-49, T-01
    assert client.get("/api/v1/tenants/T-49", headers=h).status_code == 200
    assert client.get("/api/v1/tenants/T-02", headers=h).status_code == 403
    assigned = client.get("/api/v1/admin/assigned-tenants", headers=h).json()["assigned"]
    assert set(assigned) == {"T-49", "T-01"}


def test_cc006_read_only_roles_cannot_write():
    for email in ["dpo@apex.example", "auditor@apex.example",
                  "officer@apex.example", "security@apex.example"]:
        h = login(email)
        r = client.post("/api/v1/tenants/T-49/subscriptions/request",
                        json={"service_code": "DPDP-003"}, headers=h)
        assert r.status_code == 403, email


def test_cc005_subscription_request_approve_lifecycle():
    h = login("admin@tenant01.example")
    r = client.post("/api/v1/tenants/T-01/subscriptions/request",
                    json={"service_code": "GRC-003"}, headers=h)
    assert r.status_code == 201
    req_id = r.json()["request_id"]
    hs = login("super@vast.example")
    r = client.post(f"/api/v1/subscription-requests/{req_id}/approve", headers=hs)
    assert r.status_code == 200 and r.json()["subscription"] == "Active"
    subs = client.get("/api/v1/tenants/T-01", headers=h).json()["subscriptions"]
    assert any(s["service_code"] == "GRC-003" and s["status"] == "Active" for s in subs)


def test_cc002_create_tenant_framework_selection_and_duplicate_block():
    hs = login("super@vast.example")
    r = client.post("/api/v1/tenants", headers=hs,
                    json={"name": "TEST-CPM Ltd", "frameworks": ["DPDP", "ISO27001"]})
    assert r.status_code == 201 and r.json()["overall_compliance_pct"] == 0.0
    r = client.post("/api/v1/tenants", headers=hs, json={"name": "test-cpm ltd"})
    assert r.status_code == 409
    h = login("admin@apex.example")
    assert client.post("/api/v1/tenants", headers=h, json={"name": "Nope Ltd"}).status_code == 403


def test_price_map_super_admin_only_no_prices():
    h = login("admin@apex.example")
    assert client.put("/api/v1/price-map", headers=h,
                      json={"service_code": "DPDP-001", "configured": True}).status_code == 403
    body = client.get("/api/v1/price-map", headers=h).json()
    assert all("price" not in row or row.get("price") is None for row in body["price_map"])


def test_passphrase_policy():
    weak = client.post("/api/v1/auth/passphrase-check", json={"email": "x", "password": "weak"})
    strong = client.post("/api/v1/auth/passphrase-check",
                         json={"email": "x", "password": "Correct-Horse-Battery-2026!"})
    assert weak.json()["acceptable"] is False
    assert strong.json()["acceptable"] is True
