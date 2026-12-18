"""Formal p95 load test (CC-067/068) against a running API.

Usage: VAST_TOKEN=<jwt> python scripts/load_test.py [base_url] [requests]
Targets: posture/dashboard p95 < 2000ms, evidence search p95 < 100ms.
Seed staging with 100+ controls / 10,000 evidence rows before sign-off.
"""
import os, statistics, sys, time, urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8001"
N = int(sys.argv[2]) if len(sys.argv) > 2 else 100
TOKEN = os.environ.get("VAST_TOKEN", "")

ENDPOINTS = {
    "posture (T-49 tenant)": ("/api/v1/tenants/T-49", 2000),
    "controls filter": ("/api/v1/tenants/T-49/controls?framework=ISO27001", 200),
    "evidence search": ("/api/v1/tenants/T-49/evidence?q=policy", 100),
    "service dashboard": ("/api/v1/tenants/T-49/services/DPDP-001/dashboard/full", 2000),
}

def p95(values):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))]

for name, (path, target) in ENDPOINTS.items():
    times = []
    for _ in range(N):
        req = urllib.request.Request(BASE + path, headers={"Authorization": f"Bearer {TOKEN}"})
        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
        times.append((time.perf_counter() - t0) * 1000)
    print(f"{name}: p50={statistics.median(times):.1f}ms p95={p95(times):.1f}ms "
          f"target<{target}ms -> {'PASS' if p95(times) < target else 'FAIL'}")
