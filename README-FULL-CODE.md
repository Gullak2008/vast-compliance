# VaST Compliance — Full Updated Code (18 Dec 2026)

## Contents
- `app/` — FastAPI backend (auth, RBAC, tenant isolation, checklist engine,
  evidence, DPDP, certificates, portal, MFA, audit hash-chain IST)
  - `app/master_checklist_v05.csv` — Master Audit Checklist v0.5
    (63 modules, 2,343 controls, from VaST_Master_Audit_Checklist.xlsx)
- `frontend/index.html` — single-file UI (login-first, role/tenant lock,
  MFA QR setup, live API screens, UK English)
- `deploy-pack/` — Docker deploy pack (web nginx + api, one command)
- `tests/` — 42 automated tests
- `deploy/` — production runbook, OWASP Top 10, nginx TLS, compose prod
- `migrations/`, `scripts/` — DB migration, load test

## Run with Docker (recommended)
    cd deploy-pack && ./deploy.sh
    # open http://localhost:8080

## Run backend only
    python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
    .venv/bin/uvicorn app.main:app --port 8001

## Tests
    .venv/bin/pip install -r requirements-dev.txt
    .venv/bin/python -m pytest -q   # 42 passed

## Seed logins (change password before production)
- super@vast.example (Super Admin, MFA enrolment available)
- admin@tenant01.example … admin@tenant49.example (per-tenant Client Admin)
- admin@apex.example, officer@, owner@, dpo@, auditor@, security@apex.example
