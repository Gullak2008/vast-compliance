"""Sprint 2 acceptance tests — CC-002/004/010/012/032/033."""
import os
import tempfile
from datetime import date, timedelta

os.environ.setdefault("VAST_DB_PATH", os.path.join(tempfile.mkdtemp(), "test2.db"))
os.environ.setdefault("VAST_JWT_SECRET", "test-secret")

from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.seed import DEV_PASSWORD

client = TestClient(app)


def login(email):
    r = client.post("/api/v1/auth/login", json={"email": email, "password": DEV_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_cc004_dashboard_definition_and_template_per_code():
    h = login("admin@apex.example")
    for code in ["DPDP-001", "CYB-002", "SOC-001"]:
        r = client.get(f"/api/v1/catalogue/{code}/dashboard", headers=h)
        assert r.status_code == 200
        assert r.json()["checklist_template"]["code"] == code
    assert client.get("/api/v1/catalogue/DPDP-001/dashboard", headers=h).json()["dashboard"]["type"] == "specialised"
    assert client.get("/api/v1/catalogue/CYB-002/dashboard", headers=h).json()["dashboard"]["type"] == "generic"


def test_cc010_entitlement_and_sidebar():
    h = login("admin@tenant01.example")  # subscribed to DPDP-001 only (seed)
    sidebar = client.get("/api/v1/tenants/T-01/sidebar", headers=h).json()["entitled_services"]
    codes = [s["code"] for s in sidebar]
    assert "DPDP-001" in codes and "SOC-007" not in codes
    assert client.get("/api/v1/tenants/T-01/services/DPDP-001/dashboard", headers=h).status_code == 200
    r = client.get("/api/v1/tenants/T-01/services/SOC-007/dashboard", headers=h)
    assert r.status_code == 403
    assert "SOC-007" not in r.text  # reveals nothing about the service


def test_cc002_new_tenant_zero_percent_all_red():
    hs = login("super@vast.example")
    r = client.post("/api/v1/tenants", headers=hs,
                    json={"name": "Sprint2 Test Ltd", "frameworks": ["DPDP"]})
    assert r.status_code == 201
    tid = r.json()["id"]
    # Super Admin is not auto-assigned; grant via DB to verify seed, as admin flow would
    uid = db.query_one("SELECT id FROM users WHERE email='super@vast.example'")["id"]
    db.execute("INSERT OR REPLACE INTO memberships VALUES (?,?,?,?,?)",
               (uid, tid, "super_admin", date.today().isoformat(), None))
    hs = login("super@vast.example")
    export = client.get(f"/api/v1/tenants/{tid}/export", headers=hs).json()
    assert len(export["controls"]) == 35
    assert all(c["status"] == "Not Implemented" for c in export["controls"])


def test_cc012_expired_edits_rejected_export_works_grace_hides():
    hs = login("super@vast.example")
    h = login("admin@tenant01.example")
    r = client.patch("/api/v1/tenants/T-01/subscriptions/DPDP-001/status",
                     json={"status": "Expired", "grace_days": 30}, headers=hs)
    assert r.status_code == 200 and r.json()["grace_until"]
    # edit rejected, export + dashboard (in grace) still work
    assert client.patch("/api/v1/tenants/T-01/controls/UC-01", headers=h,
                        json={"status": "Implemented", "service_code": "DPDP-001"}).status_code == 403
    assert client.get("/api/v1/tenants/T-01/export", headers=h).status_code == 200
    assert client.get("/api/v1/tenants/T-01/services/DPDP-001/dashboard", headers=h).status_code == 200
    # force post-grace: dashboard hidden
    db.execute("UPDATE subscriptions SET grace_until=? WHERE tenant_id='T-01'",
               ((date.today() - timedelta(days=1)).isoformat(),))
    assert client.get("/api/v1/tenants/T-01/services/DPDP-001/dashboard", headers=h).status_code == 403
    # restore
    client.patch("/api/v1/tenants/T-01/subscriptions/DPDP-001/status",
                 json={"status": "Active"}, headers=hs)


def test_cc012_p1_on_suspended_tenant_tracks_sla():
    hs = login("super@vast.example")
    h = login("admin@tenant01.example")
    client.patch("/api/v1/tenants/T-01/subscriptions/DPDP-001/status",
                 json={"status": "Suspended"}, headers=hs)
    r = client.post("/api/v1/tenants/T-01/tickets", headers=h,
                    json={"title": "P1 incident", "priority": "P1", "service_code": "DPDP-001"})
    assert r.status_code == 201
    assert r.json()["notification"] == "dispatched" and r.json()["sla_due"]
    client.patch("/api/v1/tenants/T-01/subscriptions/DPDP-001/status",
                 json={"status": "Active"}, headers=hs)


def test_cc032_cross_client_audit_assigned_only():
    hs = login("super@vast.example")
    reports = client.post("/api/v1/admin/cross-client-audit", headers=hs).json()["reports"]
    tenants = {r["tenant_id"] for r in reports}
    assert "T-49" in tenants and "T-01" in tenants and "T-02" not in tenants
    h = login("admin@apex.example")
    assert client.post("/api/v1/admin/cross-client-audit", headers=h).status_code == 403


def test_cc033_auditor_access_expiry_enforced():
    hs = login("super@vast.example")
    past = (date.today() - timedelta(days=1)).isoformat()
    r = client.post("/api/v1/tenants/T-01/auditor-access", headers=hs,
                    json={"email": "auditor@apex.example", "access_until": past})
    assert r.status_code == 201
    ha = login("auditor@apex.example")
    assert client.get("/api/v1/tenants/T-01", headers=ha).status_code == 403
    # future window works, writes still 403
    future = (date.today() + timedelta(days=7)).isoformat()
    client.post("/api/v1/tenants/T-01/auditor-access", headers=hs,
                json={"email": "auditor@apex.example", "access_until": future})
    ha = login("auditor@apex.example")
    assert client.get("/api/v1/tenants/T-01", headers=ha).status_code == 200
    assert client.post("/api/v1/tenants/T-01/tickets", headers=ha,
                       json={"title": "x", "priority": "P3"}).status_code == 403
