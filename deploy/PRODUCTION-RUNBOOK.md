# VaST Compliance — Production Wiring Runbook

## 1. Database (PostgreSQL + RLS)
- Provision PostgreSQL 16 in ap-south-1 (RDS or compose `db` service).
- Apply `migrations/001_init.sql` (tenant_id + Row-Level Security policies).
- Port `app/db.py` SQLite calls to psycopg with `SET app.tenant_id` per request
  from the JWT claim — RLS then enforces isolation below the API layer.
- Enable PITR/WAL archiving; verify restore in DR drill (RTO 4h / RPO 24h, CC-064).

## 2. Evidence storage (S3)
- Bucket in ap-south-1, versioning ON, SSE-KMS, block public access.
- Set `VAST_EVIDENCE_BUCKET`; `app/storage.py` switches automatically.
- Lifecycle: retain per evidence schedule; no hard deletes (archive only).

## 3. Notifications
- Contract email/SMS/WhatsApp provider; complete India DLT registration.
- Set `VAST_NOTIFY_WEBHOOK` to the gateway; delivery attempts already logged.
- P1 quiet-hours override is implemented; test with a real handset.

## 4. TLS / domain
- Point domain to nginx, issue Let's Encrypt cert, use `deploy/nginx-tls.conf`
  (HSTS preload-ready). Locks CC-062.
- Lock CORS `allow_origins` in `app/main.py` to the real frontend origin.

## 5. Content
- Load Master Checklist CSV via `POST /api/v1/checklist/templates/load`
  (Super Admin); verify 2,343 controls / 63 modules count.
- Replace starter translations with human-reviewed 22-language strings.

## 6. Secrets & users
- Rotate seed password; create real Super Admin; remove dev users.
- `VAST_JWT_SECRET`, `VAST_WEBHOOK_SECRET` from secret manager, never git.

## 7. Go-live gate
- Staging: `scripts/load_test.py` with 100+ controls / 10,000 evidence rows.
- Re-run CC sheet end-to-end on staging; all 48 Must PASS with evidence.
- DR drill recorded; TEST data purged; Should deferrals signed off by Akhil.
