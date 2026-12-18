"""Sprint 5 acceptance tests — CC-036/043/053/054/058."""
import os
import tempfile
from datetime import date, timedelta

os.environ.setdefault("VAST_DB_PATH", os.path.join(tempfile.mkdtemp(), "test5.db"))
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


def test_cc036_library_references_resolve():
    h = login("admin@apex.example")
    entry = client.get("/api/v1/dpdp/library/resolve?ref=s.8(6)", headers=h).json()
    assert entry["ref"] == "DPDP s.8(6)" and "review_status" in entry
    check = client.get("/api/v1/dpdp/references/check", headers=h).json()
    assert check["resolved_pct"] == 100.0, check


def test_cc043_rights_portal_22_languages_and_mt_block():
    for lang in ["English", "Hindi", "Tamil", "Urdu", "Sanskrit"]:
        r = client.get(f"/rights?lang={lang}")
        assert r.status_code == 200
        assert len(r.json()["languages"]) == 23  # English + 22 Eighth Schedule
        assert r.json()["submit_label"]
    assert client.get("/rights?lang=Klingon").status_code == 422
    h = login("admin@apex.example")
    nid = client.post("/api/v1/tenants/T-49/notices", headers=h, json={
        "title": "Privacy Notice HI (MT)", "lang": "Hindi",
        "machine_translated": True, "ropa_ref": "RoPA-01"}).json()["id"]
    assert client.post(f"/api/v1/tenants/T-49/notices/{nid}/publish", headers=h).status_code == 422
    nid2 = client.post("/api/v1/tenants/T-49/notices", headers=h, json={
        "title": "Privacy Notice EN", "lang": "English",
        "machine_translated": False, "ropa_ref": ""}).json()["id"]
    assert client.post(f"/api/v1/tenants/T-49/notices/{nid2}/publish", headers=h).status_code == 422
    nid3 = client.post("/api/v1/tenants/T-49/notices", headers=h, json={
        "title": "Privacy Notice EN v2", "lang": "English",
        "machine_translated": False, "ropa_ref": "RoPA-01"}).json()["id"]
    assert client.post(f"/api/v1/tenants/T-49/notices/{nid3}/publish", headers=h).status_code == 200


def test_cc053_054_certificate_lifecycle_gallery_webhook():
    h = login("admin@apex.example")
    hs = login("super@vast.example")
    r = client.post("/api/v1/tenants/T-49/certificates", headers=h, json={
        "service_code": "GRC-003", "holder": "Apex FinServe", "preparer": "Assessor One",
        "consent_public": True, "valid_days": 20})
    assert r.status_code == 201
    number = r.json()["number"]
    assert number.startswith("VAST-GRC-003-") and number.endswith(str(date.today().year))
    # public verify without login; consented holder visible
    v = client.get(f"/verify/{number}").json()
    assert v["status"] == "Valid" and v["holder"] == "Apex FinServe"
    gallery = client.get("/api/v1/certificates/gallery").json()["certificates"]
    assert any(c["number"] == number for c in gallery)
    # renewal SRQ exactly once
    first = client.post("/api/v1/admin/certificates/lifecycle", headers=hs).json()
    second = client.post("/api/v1/admin/certificates/lifecycle", headers=hs).json()
    assert first["renewal_srqs_created"] >= 1 and second["renewal_srqs_created"] == 0
    # revoke: reason required, permanent, signed webhook dispatched
    assert client.post(f"/api/v1/tenants/T-49/certificates/{number}/revoke",
                       json={}, headers=h).status_code == 422
    r = client.post(f"/api/v1/tenants/T-49/certificates/{number}/revoke",
                    json={"reason": "Scope withdrawn"}, headers=h)
    assert r.status_code == 200 and r.json()["webhook"]["signature"]
    assert client.get(f"/verify/{number}").json()["status"] == "Revoked"
    assert client.post(f"/api/v1/tenants/T-49/certificates/{number}/revoke",
                       json={"reason": "again"}, headers=h).status_code == 409
    # expiry transition
    r = client.post("/api/v1/tenants/T-49/certificates", headers=h, json={
        "service_code": "DPDP-001", "holder": "Hidden Holder", "preparer": "Assessor Two",
        "consent_public": False, "valid_days": 365})
    num2 = r.json()["number"]
    assert "hidden" in client.get(f"/verify/{num2}").json()["holder"]
    db.execute("UPDATE certificates SET valid_until=? WHERE number=?",
               ((date.today() - timedelta(days=1)).isoformat(), num2))
    client.post("/api/v1/admin/certificates/lifecycle", headers=hs)
    assert client.get(f"/verify/{num2}").json()["status"] == "Expired"


def test_cc058_portal_gate():
    assert client.get("/api/v1/portal", headers=login("admin@apex.example")).status_code == 200
    assert client.get("/api/v1/portal", headers=login("security@apex.example")).status_code == 200
    assert client.get("/api/v1/portal", headers=login("dpo@apex.example")).status_code == 403
    assert client.get("/api/v1/portal", headers=login("owner@apex.example")).status_code == 403
