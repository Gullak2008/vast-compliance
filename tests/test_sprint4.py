"""Sprint 4 acceptance tests — CC-018/019/027/028/060."""
import base64
import hashlib
import os
import tempfile
from datetime import date, timedelta

os.environ.setdefault("VAST_DB_PATH", os.path.join(tempfile.mkdtemp(), "test4.db"))
os.environ.setdefault("VAST_JWT_SECRET", "test-secret")
os.environ.setdefault("VAST_EVIDENCE_DIR", tempfile.mkdtemp())

from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.seed import DEV_PASSWORD

client = TestClient(app)


def login(email):
    r = client.post("/api/v1/auth/login", json={"email": email, "password": DEV_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def b64(text):
    return base64.b64encode(text.encode()).decode()


def test_cc027_evidence_upload_hash_version_archive_no_delete():
    h = login("admin@apex.example")
    content = "InfoSec policy v3.2 contents"
    r = client.post("/api/v1/tenants/T-49/evidence", headers=h, json={
        "name": "InfoSec-Policy.pdf", "control_uid": "UC-01", "content_base64": b64(content)})
    assert r.status_code == 201
    assert r.json()["sha256"] == hashlib.sha256(content.encode()).hexdigest()
    assert r.json()["status"] == "Pending review" and r.json()["version"] == 1
    eid = r.json()["id"]
    r2 = client.post("/api/v1/tenants/T-49/evidence", headers=h, json={
        "name": "InfoSec-Policy.pdf", "control_uid": "UC-01", "content_base64": b64(content + " v2")})
    assert r2.json()["version"] == 2  # earlier version stays retrievable
    found = client.get("/api/v1/tenants/T-49/evidence?q=infosec", headers=h).json()["evidence"]
    assert len(found) == 2
    assert client.post(f"/api/v1/tenants/T-49/evidence/{eid}/archive", headers=h).status_code == 200
    assert client.post(f"/api/v1/tenants/T-49/evidence/{eid}/restore", headers=h).status_code == 200
    # no hard-delete endpoint
    assert client.delete(f"/api/v1/tenants/T-49/evidence/{eid}", headers=h).status_code in (404, 405)


def test_cc027_eicar_rejected_and_test_hidden_from_reports():
    h = login("admin@apex.example")
    r = client.post("/api/v1/tenants/T-49/evidence", headers=h, json={
        "name": "test.txt", "control_uid": "UC-01",
        "content_base64": b64("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")})
    assert r.status_code == 422
    client.post("/api/v1/tenants/T-49/evidence", headers=h, json={
        "name": "TEST-CPM-sample.pdf", "control_uid": "UC-01", "content_base64": b64("sample")})
    names = [e["name"] for e in client.get("/api/v1/tenants/T-49/evidence", headers=h).json()["evidence"]]
    assert "TEST-CPM-sample.pdf" not in names
    names_all = [e["name"] for e in client.get(
        "/api/v1/tenants/T-49/evidence?include_test=true", headers=h).json()["evidence"]]
    assert "TEST-CPM-sample.pdf" in names_all


def test_cc018_scheduler_overdue_dedupe_and_ticket_close_updates_item():
    h = login("admin@apex.example")
    hs = login("super@vast.example")
    client.post("/api/v1/tenants/T-49/checklist/instantiate", headers=h)
    yesterday = (date.today() - timedelta(days=1)).isoformat()
    db.execute("UPDATE checklist_items SET due=?, ticket_id=NULL, status='Open' "
               "WHERE tenant_id='T-49' AND ref_id='ISO27001-C4.1'", (yesterday,))
    r1 = client.post("/api/v1/admin/scheduler/run", headers=hs).json()
    assert r1["overdue_tickets_created"] >= 1
    r2 = client.post("/api/v1/admin/scheduler/run", headers=hs).json()
    assert r2["overdue_tickets_created"] == 0  # dedupe
    item = db.query_one("SELECT * FROM checklist_items WHERE tenant_id='T-49' AND ref_id='ISO27001-C4.1'")
    assert item["ticket_id"]
    client.patch(f"/api/v1/tenants/T-49/tickets/{item['ticket_id']}", headers=h,
                 json={"status": "In Progress"})
    client.patch(f"/api/v1/tenants/T-49/tickets/{item['ticket_id']}", headers=h,
                 json={"status": "Resolved"})
    item = db.query_one("SELECT * FROM checklist_items WHERE tenant_id='T-49' AND ref_id='ISO27001-C4.1'")
    assert item["status"] == "Done – awaiting verification"


def test_cc028_evidence_schedule_and_cc019_reminders():
    h = login("admin@apex.example")
    hs = login("super@vast.example")
    yesterday = (date.today() - timedelta(days=1)).isoformat()
    r = client.post("/api/v1/tenants/T-49/evidence-schedules", headers=h, json={
        "name": "Quarterly access review evidence", "cadence": "Quarterly",
        "next_due": yesterday, "sla_days": 7})
    assert r.status_code == 201 and r.json()["reminders"] == ["7 days before", "1 day before"]
    result = client.post("/api/v1/admin/scheduler/run", headers=hs).json()
    assert result["schedule_tickets_created"] >= 1
    notes = client.get("/api/v1/tenants/T-49/notifications", headers=h).json()["notifications"]
    assert any("Evidence schedule due" in n["event"] for n in notes)


def test_cc060_p1_quiet_hours_override_logged():
    h = login("admin@apex.example")
    r = client.post("/api/v1/tenants/T-49/notifications/p1", headers=h,
                    json={"event": "P1 incident", "recipient": "oncall@example.in"})
    assert r.status_code == 200
    assert {s["channel"] for s in r.json()["sent"]} == {"email", "sms", "whatsapp"}
    assert all(s["quiet_hours_override"] for s in r.json()["sent"])
    notes = client.get("/api/v1/tenants/T-49/notifications", headers=h).json()["notifications"]
    assert any(n["event"] == "P1 incident" and n["quiet_hours_override"] == 1 for n in notes)
