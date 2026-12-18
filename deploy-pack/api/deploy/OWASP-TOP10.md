# VaST Compliance — OWASP Top 10 (2021) Security Status

| # | Risk | Status in build |
|---|------|-----------------|
| A01 | Broken Access Control | Tenant isolation enforced per request from JWT memberships; cross-tenant = 403 (tested). Per-tenant logins `admin@tenant01..49.example`, each member of only its tenant. Super Admin assigned tenants only. Read-only roles blocked from writes. Auditor access time-boxed, expiry checked every call. |
| A02 | Cryptographic Failures | PBKDF2-HMAC-SHA256 password hashing (200k iterations, per-user salt). JWT HS256, 8h expiry, secret from env. Evidence/certificate SHA-256 of real content. TLS/HSTS via nginx config (prod cert pending). Webhook HMAC-SHA256 signatures. |
| A03 | Injection | Parameterised SQL everywhere (no string-built queries with user input). Demo UI escapes HTML (`escapeHtml`), XSS payload tested. CSP on UI + API. |
| A04 | Insecure Design | AI/status suggestions require human confirmation; author != approver gates (policy, certificate); N/A needs justification + approver; demo labelling on exports; price map flags only, never prices. |
| A05 | Security Misconfiguration | Headers: CSP, HSTS, X-Frame-Options DENY, nosniff, Referrer-Policy no-referrer, Permissions-Policy, COOP, Cache-Control no-store. CORS locked to demo origin (lock to real domain in prod). No debug endpoints; error envelope without stack traces. |
| A06 | Vulnerable Components | Pinned requirements; UI libraries bundled offline (no CDN). SBOM/dependency list in Platform Admin. Production: enable Dependabot + monthly patch review. |
| A07 | Identification & Auth Failures | Login rate-limit + lockout: 5 failures/5 min per email+IP -> 429, audited. Super Admin MFA (TOTP RFC 6238): enroll -> verify -> enforced at login (`MFA_REQUIRED`). Passphrase policy check. Generic bad-credentials error (no user enumeration). |
| A08 | Software & Data Integrity | Hash-chained append-only audit log. Evidence versioning, archive-only (no DELETE). Signed webhooks. Template publish diff. Backup endpoint + DR status. |
| A09 | Logging & Monitoring | Audit log: LOGIN, LOGIN_FAILED, LOGIN_LOCKED, LOGIN_MFA_FAILED, MFA_ENABLED, exports, admin actions. Notification delivery log. Request IDs on responses. |
| A10 | SSRF | No user-supplied URL fetching in API. Outbound calls only to configured webhook/notify gateway from env. Evidence upload is content-based (base64), EICAR/AV rejection. |

## Remaining for production
- TLS certificate + HSTS preload; CORS lock to production origin
- PostgreSQL RLS below API layer; S3 SSE-KMS evidence storage
- Rotate all seed passwords; enforce MFA for all Super Admins at go-live
- Dependency scanning in CI; annual VAPT before client launch
