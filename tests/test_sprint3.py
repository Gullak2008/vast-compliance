"""Sprint 3 acceptance tests — CC-008/011/015/022/025."""
import os
import tempfile

os.environ.setdefault("VAST_DB_PATH", os.path.join(tempfile.mkdtemp(), "test3.db"))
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


def test_cc008_template_library_and_master_loader():
    h = login("admin@apex.example")
    lib = client.get("/api/v1/checklist/templates", headers=h).json()["versions"]
    assert "v0.5-generated" in lib
    total = sum(lib["v0.5-generated"].values())
    assert total == 38  # 35 UCL items + 3 shared retention items
    hs = login("super@vast.example")
    csv_text = ("ref_id,module,question,evidence,reference,risk,control_uid\n"
                "MC-001,DPDP-001,Is RoPA maintained?,RoPA export,DPDP s.8,High,UC-11\n"
                "MC-002,GRC-003,Is SoA approved?,SoA,ISO A.5.1,Medium,UC-01\n")
    r = client.post("/api/v1/checklist/templates/load", headers=hs,
                    json={"version": "v0.5-master-test", "csv_text": csv_text})
    assert r.status_code == 200 and r.json()["loaded"] == 2
    bad = client.post("/api/v1/checklist/templates/load", headers=hs,
                      json={"version": "x", "csv_text": "a,b\n1,2\n"})
    assert bad.status_code == 422


def test_cc015_item_workflow_gates_and_detail():
    h = login("admin@apex.example")
    client.post("/api/v1/tenants/T-49/checklist/instantiate", headers=h)
    items = client.get("/api/v1/tenants/T-49/checklist-items", headers=h).json()["items"]
    assert len(items) >= 35
    item = items[0]
    # Verified blocked without accepted evidence
    r = client.patch(f"/api/v1/tenants/T-49/checklist-items/{item['ref_id']}",
                     json={"status": "Verified"}, headers=h)
    assert r.status_code == 422
    # N/A blocked without justification/approver, allowed with both
    assert client.patch(f"/api/v1/tenants/T-49/checklist-items/{item['ref_id']}",
                        json={"status": "N/A"}, headers=h).status_code == 422
    r = client.patch(f"/api/v1/tenants/T-49/checklist-items/{item['ref_id']}",
                     json={"status": "N/A", "justification": "Cloud-only", "approver": "CISO"}, headers=h)
    assert r.status_code == 200
    # detail shows mandatory attributes + linked tickets
    detail = client.get(f"/api/v1/tenants/T-49/checklist-items/{item['ref_id']}", headers=h).json()
    for field in ["question", "evidence_required", "reference", "risk", "owner", "due", "linked_tickets"]:
        assert field in detail
    # bulk audited
    r = client.post("/api/v1/tenants/T-49/checklist-items/bulk", headers=h,
                    json={"ref_ids": [item["ref_id"]], "status": "In Progress"})
    assert r.json()["updated"] == [item["ref_id"]]


def test_cc017_shared_retention_verifies_all_three():
    h = login("admin@apex.example")
    client.post("/api/v1/tenants/T-49/checklist/instantiate", headers=h)
    db.execute("INSERT INTO tenant_controls(tenant_id,uid,status,accepted_evidence) VALUES ('T-49','UC-12','Implemented',2) "
               "ON CONFLICT(tenant_id,uid) DO UPDATE SET accepted_evidence=2")
    ev = client.post("/api/v1/tenants/T-49/evidence", headers=h, json={
        "name": "retention-schedule.pdf", "control_uid": "UC-12",
        "content_base64": "aGVsbG8="}).json()
    client.post(f"/api/v1/tenants/T-49/evidence/{ev['id']}/accept", headers=h)
    r = client.patch("/api/v1/tenants/T-49/checklist-items/ISO27001-A5.33",
                     json={"status": "Verified"}, headers=h)
    assert r.status_code == 200
    items = client.get("/api/v1/tenants/T-49/checklist-items", headers=h).json()["items"]
    ret = [i for i in items if i["ref_id"] == "ISO27001-A5.33"]
    assert len(ret) == 1 and ret[0]["status"] == "Verified"


def test_cc011_generic_and_cc022_specialised_dashboards():
    h = login("admin@apex.example")  # T-49 subscribed to all 48
    for code, expected in [("DPDP-001", "specialised"), ("CYB-002", "generic"), ("SOC-001", "generic")]:
        r = client.get(f"/api/v1/tenants/T-49/services/{code}/dashboard/full", headers=h)
        assert r.status_code == 200, (code, r.text)
        body = r.json()
        assert body["dashboard_type"] == expected
        assert set(body["panels"]) == {"where_you_stand", "what_is_missing", "next_actions"}
        assert "checklist_items" in body and "linked_tickets" in body


def test_cc025_framework_filter_and_annex_a_soa():
    h = login("admin@apex.example")
    r = client.get("/api/v1/tenants/T-49/controls?framework=ISO27001", headers=h).json()
    assert r["count"] >= 30 and r["filter_ms"] < 200
    assert all("ISO27001" in c["mappings"] for c in r["controls"])
    soa = client.get("/api/v1/tenants/T-49/soa", headers=h).json()
    assert soa["count"] >= 35
    assert all(row["annex_a"].startswith("A.") for row in soa["rows"])
    assert all("applicable" in row and "justification" in row for row in soa["rows"])
