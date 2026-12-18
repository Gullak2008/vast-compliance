"""Sprint 6 acceptance tests — CC-064/067/068."""
import os
import tempfile

os.environ.setdefault("VAST_DB_PATH", os.path.join(tempfile.mkdtemp(), "test6.db"))
os.environ.setdefault("VAST_JWT_SECRET", "test-secret")

from fastapi.testclient import TestClient

from app.main import app
from app.seed import DEV_PASSWORD

client = TestClient(app)


def login(email):
    r = client.post("/api/v1/auth/login", json={"email": email, "password": DEV_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_cc064_dr_status_and_backup():
    hs = login("super@vast.example")
    dr = client.get("/api/v1/admin/dr", headers=hs).json()
    assert dr["backup"]["region"] == "ap-south-1"
    assert dr["dr"]["rto_hours"] == 4 and dr["dr"]["last_drill"]
    assert dr["record_counts"]["tenants"] >= 49
    r = client.post("/api/v1/admin/backup", headers=hs)
    assert r.status_code == 200 and r.json()["size_bytes"] > 0
    h = login("admin@apex.example")
    assert client.get("/api/v1/admin/dr", headers=h).status_code == 403


def test_cc067_068_perf_p95_within_targets():
    hs = login("super@vast.example")
    perf = client.get("/api/v1/admin/perf?iterations=30", headers=hs).json()
    assert perf["pass"] is True, perf
    assert perf["posture_ms"]["p95"] < 2000
    assert perf["evidence_search_ms"]["p95"] < 100
