# VaST Compliance — Backend (Sprint 1 scaffold)

FastAPI service implementing Sprint 1 of the backend build plan:
CC-001 API foundation, CC-003 tenant isolation, CC-005 users/RBAC +
subscription lifecycle, CC-006 route authorisation, CC-062 security headers
(TLS terminates at the reverse proxy — `deploy/nginx-tls.conf`).

## Run (dev)
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/uvicorn app.main:app --port 8001
# OpenAPI docs: http://localhost:8001/docs
```

## Test
```bash
.venv/bin/pytest -q   # 11 acceptance tests
```

## Seed users (dev only — rotate before any shared environment)
Password for all: `VaST-Dev-Passphrase-2026!`
| Email | Role | Tenant |
|---|---|---|
| super@vast.example | Super Admin | T-49, T-01 (assigned only) |
| admin@apex.example | Client Admin | T-49 |
| officer@apex.example | Compliance Officer (RO) | T-49 |
| owner@apex.example | Control Owner | T-49 |
| dpo@apex.example | DPO (RO) | T-49 |
| auditor@apex.example | External Auditor (RO, 30-day window) | T-49 |
| security@apex.example | Security Contact (RO) | T-49 |
| admin@tenant01.example | Client Admin | T-01 |

Seed data: 48 catalogue codes (Appendix A), 49 tenants (T-01–T-48 single
subscription, T-49 all 48), price-map configured flags (never prices).

## Layout
- `app/main.py` — routes, error envelope, security headers, audit log
- `app/auth.py` — PBKDF2 passwords, JWT, RBAC + tenant isolation checks
- `app/db.py` — SQLite for dev/test; production PostgreSQL (see below)
- `app/seed.py` — seed data
- `migrations/001_init.sql` — PostgreSQL schema + Row-Level Security policies
- `deploy/nginx-tls.conf` — TLS/HSTS reverse proxy (CC-062)
- `tests/test_sprint1.py` — acceptance tests mapped to CC IDs

## Production notes
- Set `VAST_JWT_SECRET` (32+ random chars) via vault/KMS; never commit it.
- PostgreSQL in ap-south-1 (Mumbai); app sets `app.tenant_id` per request
  from the JWT claim so RLS enforces isolation behind app checks.
- API binds to localhost behind the TLS proxy; port 80 redirects to HTTPS.
- Next: Sprint 2 (tenancy/catalogue/entitlements) per
  `VaST-Compliance-Backend-Backlog-29.xlsx`.

## Sprint 2 additions
Tenancy/catalogue/entitlements: dashboard definitions + checklist template per
code (CC-004), entitled-only sidebar + not-subscribed 403 (CC-010),
subscription lifecycle Active/Expired/Suspended with grace period — expired
edits rejected, export works, post-grace dashboard hidden, P1 on suspended
tenant still tracked (CC-012), new tenant seeded O=0% all controls
Not Implemented (CC-002), cross-client audit per assigned tenant (CC-032),
time-boxed External Auditor access with expiry enforcement (CC-033).
Tests: `tests/test_sprint2.py` (18 total passing).

## Sprint 3 additions
Checklist engine: template library (v0.5-generated from UCL: 38 items) +
Master Checklist CSV loader (`POST /checklist/templates/load`, Super Admin;
columns ref_id,module,question,evidence,reference,risk[,control_uid]) so the
real 2,343-control content drops in without code change (CC-008). Tenant
instantiation, item detail with linked tickets, Verified evidence gate,
N/A justification+approver, bulk audit, SDF rule, shared retention item
(CC-013/015/017). Generic + specialised service dashboards with live
checklist/tickets (CC-011/022). Framework filter timed <200ms and Annex A
SoA export (CC-025). Tests: `tests/test_sprint3.py` (23 total passing).

## Sprint 4 additions
Jobs/notifications/evidence: scheduler creates exactly one CMP ticket per
overdue checklist item (dedupe on re-run), ticket close updates the item
(CC-018); recurring evidence schedules with SLA + 7d/1d reminders (CC-028);
notification service with delivery log, P1 quiet-hours override across
email/SMS/WhatsApp — set `VAST_NOTIFY_WEBHOOK` for a real provider gateway
(CC-019/060). Evidence platform: content SHA-256, EICAR/AV rejection,
versioning, archive/restore soft-delete only (no DELETE endpoint), search,
TEST-CPM hidden from reports, accept increments control evidence (CC-027).
Files stored under `VAST_EVIDENCE_DIR` (swap for S3 ap-south-1 in production).
Tests: `tests/test_sprint4.py` (28 total passing).

## Sprint 5 additions
DPDP clause library with reference resolver — 100% of UCL DPDP references
resolve (CC-036). Public rights portal `/rights?lang=` in English + 22 Eighth
Schedule languages; machine-translated notice publish blocked server-side
(CC-043; starter translations need human review for production). Certificate
issue/verify (public, consent-aware holder hiding), gallery consented-only,
revocation permanent + HMAC-signed webhook, lifecycle auto-Expire + single
renewal SRQ (CC-052/053/054). Portal role gate (CC-058).

## Sprint 6 additions
DR status + backup endpoint (CC-064; production = PostgreSQL PITR + drill),
in-process p95 perf benchmark + `scripts/load_test.py` formal load test
(CC-067/068). Tests: 34 total passing across Sprints 1–6.

## All sprints complete — remaining production wiring
1. PostgreSQL + RLS (migration ready), S3 evidence storage (ap-south-1)
2. Notification provider gateway + DLT (webhook hook ready)
3. Master Checklist 2,343-control content load (CSV loader ready)
4. Human-reviewed 22-language translations (starter strings seeded)
5. TLS certificate on production domain (nginx config ready)
6. Staging load test with 100+ controls / 10,000 evidence rows + DR drill
