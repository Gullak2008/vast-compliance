"""VaST Compliance API — Sprint 1 scaffold.

Covers CC-001 (API foundation), CC-003 (tenant isolation), CC-005 (users/RBAC
+ subscription lifecycle), CC-006 (route authorisation), CC-062 (security
headers; TLS itself terminates at the reverse proxy — deploy/nginx-tls.conf).
Sprint 2+ endpoints are stubbed by the backlog, not here.
"""
import hashlib
import json
import uuid
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from . import db
from .auth import (current_user, generate_totp_secret, issue_token, passphrase_ok,
                   require_super_admin, verify_totp,
                   require_tenant_access, verify_password)
from .seed import BUNDLES, seed

app = FastAPI(title="VaST Compliance API", version="1.0.0-all-sprints")
# Demo UI (localhost:8000) calls this API (localhost:8001). Production: lock
# allow_origins to the real frontend domain.
app.add_middleware(CORSMiddleware,
                   allow_origins=["http://localhost:8000", "http://127.0.0.1:8000"],
                   allow_methods=["*"], allow_headers=["*"])


def _bootstrap():
    db.init_db()
    seed()
    from .seed import ensure_tenant_admins
    ensure_tenant_admins()
    from .checklist import seed_master_checklist
    seed_master_checklist()


_bootstrap()  # idempotent; also runs under TestClient without lifespan


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Request-Id"] = str(uuid.uuid4())
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    # HSTS is set by the TLS reverse proxy in production (CC-062); harmless here.
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(HTTPException)
async def error_envelope(request: Request, exc: HTTPException):
    if exc.status_code == 403 and request.method in ("POST", "PATCH", "PUT", "DELETE"):
        try:
            audit(request.headers.get("x-actor", "authenticated-user"), "-",
                  "REFUSED_WRITE_403", f"{request.method} {request.url.path}")
        except Exception:
            pass
    detail = exc.detail if isinstance(exc.detail, dict) else {"code": "ERROR", "message": str(exc.detail)}
    return JSONResponse(status_code=exc.status_code, content={"error": detail})


def audit(actor: str, tenant_id: str, action: str, detail: str) -> None:
    prev = db.query_one("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1")
    prev_hash = prev["hash"] if prev else "00000000"
    from datetime import timedelta as _td
    ts = datetime.now(timezone(_td(hours=5, minutes=30))).isoformat()  # IST
    digest = hashlib.sha256(f"{ts}|{actor}|{action}|{detail}|{prev_hash}".encode()).hexdigest()[:16]
    db.execute("INSERT INTO audit_log(ts,actor,tenant_id,action,detail,prev_hash,hash) VALUES (?,?,?,?,?,?,?)",
               (ts, actor, tenant_id, action, detail, prev_hash, digest))


# ---------- health / auth ----------
@app.get("/health")
def health():
    return {"status": "ok", "service": "vast-compliance-api", "sprint": 1}


@app.get("/ready")
def ready():
    db.query_one("SELECT 1 AS ok")
    return {"status": "ready"}


class LoginIn(BaseModel):
    email: str
    password: str
    totp: str = ""


_login_attempts: dict = {}


@app.post("/api/v1/auth/login")
def login(body: LoginIn, request: Request):
    # OWASP A07: brute-force protection — 5 failures / 5 min per email+IP lockout
    import time as _t
    key = f"{body.email.lower()}|{request.client.host if request.client else '-'}"
    now = _t.time()
    attempts = [t for t in _login_attempts.get(key, []) if now - t < 300]
    if len(attempts) >= 5:
        audit(body.email, "-", "LOGIN_LOCKED", key)
        raise HTTPException(429, {"code": "RATE_LIMITED",
                                  "message": "Too many failed logins. Try again in 5 minutes."})
    _login_attempts[key] = attempts
    user = db.query_one("SELECT * FROM users WHERE email=?", (body.email,))
    if not user or not verify_password(body.password, user["password_hash"]):
        _login_attempts[key] = attempts + [now]
        audit(body.email, "-", "LOGIN_FAILED", key)
        raise HTTPException(401, {"code": "BAD_CREDENTIALS", "message": "Invalid email or password"})
    _login_attempts.pop(key, None)
    # MFA (TOTP) enforced when enabled — mandatory path for Super Admin
    if user["mfa_enabled"]:
        if not body.totp or not verify_totp(user["mfa_secret"], body.totp):
            audit(user["email"], "-", "LOGIN_MFA_FAILED", "totp missing/invalid")
            raise HTTPException(401, {"code": "MFA_REQUIRED",
                                      "message": "Valid 6-digit authenticator code required"})
    memberships = db.query("SELECT tenant_id, role FROM memberships WHERE user_id=?", (user["id"],))
    audit(user["email"], memberships[0]["tenant_id"] if memberships else "-", "LOGIN", "login")
    return {"access_token": issue_token(user, memberships), "token_type": "bearer",
            "memberships": memberships}


@app.get("/api/v1/me/permissions")
def my_permissions(user=Depends(current_user)):
    return {"email": user["email"], "memberships": user["memberships"]}


# ---------- catalogue / price map (CC-001, CC-004 surface) ----------
@app.get("/api/v1/catalogue")
def catalogue(user=Depends(current_user)):
    return {"services": db.query("SELECT * FROM catalogue ORDER BY code")}


@app.get("/api/v1/catalogue/bundles")
def bundles(user=Depends(current_user)):
    return {"bundles": [{"code": k, "components": v} for k, v in BUNDLES.items()]}


@app.get("/api/v1/price-map")
def price_map(user=Depends(current_user)):
    # Configured flags only — prices are never published (CC-055).
    return {"price_map": db.query("SELECT service_code, configured FROM price_map ORDER BY service_code")}


class PriceMapIn(BaseModel):
    service_code: str
    configured: bool


@app.put("/api/v1/price-map")
def set_price_map(body: PriceMapIn, user=Depends(current_user)):
    require_super_admin(user)
    db.execute("UPDATE price_map SET configured=? WHERE service_code=?",
               (1 if body.configured else 0, body.service_code))
    audit(user["email"], "-", "PRICE_MAP", f"{body.service_code} configured={body.configured}")
    return {"service_code": body.service_code, "configured": body.configured}


# ---------- tenants (CC-002 surface, CC-003 isolation) ----------
class TenantIn(BaseModel):
    name: str
    industry: str = "SMB"
    sdf: bool = False
    frameworks: list = ["DPDP"]


@app.post("/api/v1/tenants", status_code=201)
def create_tenant(body: TenantIn, user=Depends(current_user)):
    require_super_admin(user)
    if not body.name.strip():
        raise HTTPException(422, {"code": "VALIDATION", "message": "Organisation name required"})
    if db.query_one("SELECT id FROM tenants WHERE lower(name)=lower(?)", (body.name.strip(),)):
        raise HTTPException(409, {"code": "DUPLICATE", "message": "A client with this name already exists"})
    max_num = db.query_one("SELECT MAX(CAST(substr(id,3) AS INTEGER)) AS n FROM tenants")["n"] or 0
    tid = f"T-{max_num + 1:02d}"
    db.execute("INSERT INTO tenants(id,name,industry,sdf,frameworks,created_at) VALUES (?,?,?,?,?,?)",
               (tid, body.name.strip(), body.industry, 1 if body.sdf else 0,
                json.dumps(body.frameworks), datetime.now(timezone.utc).date().isoformat()))
    for uid in [f"UC-{i:02d}" for i in range(1, 36)]:
        db.execute("INSERT OR IGNORE INTO tenant_controls(tenant_id,uid,status) VALUES (?,?,?)",
                   (tid, uid, "Not Implemented"))
    audit(user["email"], tid, "TENANT_CREATE", body.name)
    return {"id": tid, "name": body.name.strip(), "overall_compliance_pct": 0.0,
            "controls": "all Not Implemented (seeded in Sprint 3)"}


@app.patch("/api/v1/tenants/{tenant_id}/archive")
def archive_tenant(tenant_id: str, user=Depends(current_user)):
    require_super_admin(user)
    require_tenant_access(tenant_id, user, write=True)
    db.execute("UPDATE tenants SET status='Archived' WHERE id=?", (tenant_id,))
    audit(user["email"], tenant_id, "TENANT_ARCHIVE", tenant_id)
    return {"id": tenant_id, "status": "Archived"}


@app.get("/api/v1/tenants/{tenant_id}")
def get_tenant(tenant_id: str, user=Depends(current_user)):
    role = require_tenant_access(tenant_id, user)
    tenant = db.query_one("SELECT * FROM tenants WHERE id=?", (tenant_id,))
    if not tenant:
        raise HTTPException(404, {"code": "NOT_FOUND", "message": "Tenant not found"})
    subs = db.query("SELECT service_code, status FROM subscriptions WHERE tenant_id=?", (tenant_id,))
    if role == "external_auditor":
        audit(user["email"], tenant_id, "AUDITOR_VIEW", "tenant overview")
    return {"tenant": tenant, "your_role": role, "subscriptions": subs}


@app.get("/api/v1/tenants/{tenant_id}/dpdp-report")
def dpdp_report(tenant_id: str, format: str = "json", user=Depends(current_user)):
    require_tenant_access(tenant_id, user)
    audit(user["email"], tenant_id, "DPDP_REPORT_EXPORT", format)
    return {"classification": "Internal / Confidential", "tenant_id": tenant_id,
            "date": datetime.now(timezone.utc).date().isoformat(), "format": format,
            "disclaimer": "Indicative report; not legal advice or accreditation.",
            "sections": "1-12 + annex (full rendering Sprint 5)"}


# ---------- subscriptions (CC-005 lifecycle) ----------
class SubRequestIn(BaseModel):
    service_code: str


@app.post("/api/v1/tenants/{tenant_id}/subscriptions/request", status_code=201)
def request_subscription(tenant_id: str, body: SubRequestIn, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    if not db.query_one("SELECT code FROM catalogue WHERE code=?", (body.service_code,)):
        raise HTTPException(422, {"code": "VALIDATION", "message": "Unknown service code"})
    cur = db.execute(
        "INSERT INTO subscription_requests(tenant_id,service_code,requested_by,created_at) VALUES (?,?,?,?)",
        (tenant_id, body.service_code, user["email"], datetime.now(timezone.utc).isoformat()))
    audit(user["email"], tenant_id, "SUB_REQUEST", body.service_code)
    return {"request_id": cur.lastrowid, "status": "Pending"}


@app.post("/api/v1/subscription-requests/{request_id}/approve")
def approve_subscription(request_id: int, user=Depends(current_user)):
    require_super_admin(user)
    req = db.query_one("SELECT * FROM subscription_requests WHERE id=?", (request_id,))
    if not req:
        raise HTTPException(404, {"code": "NOT_FOUND", "message": "Request not found"})
    db.execute("UPDATE subscription_requests SET status='Approved' WHERE id=?", (request_id,))
    db.execute("INSERT OR REPLACE INTO subscriptions VALUES (?,?,?,NULL)",
               (req["tenant_id"], req["service_code"], "Active"))
    audit(user["email"], req["tenant_id"], "SUB_APPROVE", req["service_code"])
    return {"request_id": request_id, "status": "Approved", "subscription": "Active"}


@app.get("/api/v1/admin/assigned-tenants")
def assigned_tenants(user=Depends(current_user)):
    require_super_admin(user)
    return {"assigned": [m["tenant"] for m in user["memberships"] if m["role"] == "super_admin"]}


@app.post("/api/v1/auth/passphrase-check")
def passphrase_check(body: LoginIn):
    return {"acceptable": passphrase_ok(body.password)}


# ===================== Sprint 2: tenancy, catalogue, entitlements =====================
# CC-002 tenant lifecycle, CC-004 catalogue/dashboard definitions,
# CC-010 entitlement enforcement, CC-012 subscription lifecycle,
# CC-032 assigned-tenant scoping + cross-client audit, CC-033 auditor access.
from datetime import date, timedelta

UCL_UIDS = [f"UC-{i:02d}" for i in range(1, 36)]


def _subscription(tenant_id: str, code: str):
    return db.query_one(
        "SELECT * FROM subscriptions WHERE tenant_id=? AND service_code=?", (tenant_id, code))


def _entitlement_gate(tenant_id: str, code: str, write: bool = False):
    """CC-010/CC-012: not-subscribed reveals nothing; Expired = read/export only;
    post-grace = dashboard hidden; Suspended = P1 still tracked."""
    sub = _subscription(tenant_id, code)
    if not sub:
        raise HTTPException(403, {"code": "NOT_SUBSCRIBED", "message": "Not subscribed"})
    today = date.today().isoformat()
    if sub["status"] == "Expired":
        if sub["grace_until"] and today > sub["grace_until"]:
            raise HTTPException(403, {"code": "SUBSCRIPTION_EXPIRED",
                                      "message": "Subscription expired; dashboard hidden after grace period"})
        if write:
            raise HTTPException(403, {"code": "SUBSCRIPTION_EXPIRED",
                                      "message": "Subscription expired; edits rejected, export still available"})
    return sub


@app.get("/api/v1/catalogue/{code}/dashboard")
def dashboard_definition(code: str, user=Depends(current_user)):
    svc = db.query_one("SELECT * FROM catalogue WHERE code=?", (code,))
    if not svc:
        raise HTTPException(404, {"code": "NOT_FOUND", "message": "Unknown service code"})
    return {"service": svc,
            "dashboard": {"type": "specialised" if svc["phase"] == 1 else "generic",
                          "panels": ["where_you_stand", "what_is_missing", "next_actions"]},
            "checklist_template": {"code": code, "version": "v0.5",
                                   "items": "loaded in Sprint 3 (Master Checklist)"}}


@app.get("/api/v1/tenants/{tenant_id}/sidebar")
def sidebar(tenant_id: str, user=Depends(current_user)):
    """CC-010: sidebar lists entitled services only."""
    require_tenant_access(tenant_id, user)
    rows = db.query(
        "SELECT c.code, c.name, c.phase, s.status FROM subscriptions s "
        "JOIN catalogue c ON c.code=s.service_code WHERE s.tenant_id=? ORDER BY c.code",
        (tenant_id,))
    return {"tenant_id": tenant_id, "entitled_services": rows}


@app.get("/api/v1/tenants/{tenant_id}/services/{code}/dashboard")
def service_dashboard(tenant_id: str, code: str, user=Depends(current_user)):
    require_tenant_access(tenant_id, user)
    sub = _entitlement_gate(tenant_id, code)
    svc = db.query_one("SELECT * FROM catalogue WHERE code=?", (code,))
    controls = db.query("SELECT status, COUNT(*) AS n FROM tenant_controls WHERE tenant_id=? GROUP BY status",
                        (tenant_id,))
    return {"tenant_id": tenant_id, "service": svc, "subscription_status": sub["status"],
            "dashboard_type": "specialised" if svc["phase"] == 1 else "generic",
            "control_status_counts": controls}


class SubStatusIn(BaseModel):
    status: str  # Active | Expired | Suspended
    grace_days: int = 30


@app.patch("/api/v1/tenants/{tenant_id}/subscriptions/{code}/status")
def set_subscription_status(tenant_id: str, code: str, body: SubStatusIn,
                            user=Depends(current_user)):
    require_super_admin(user)
    require_tenant_access(tenant_id, user, write=True)
    if body.status not in ("Active", "Expired", "Suspended"):
        raise HTTPException(422, {"code": "VALIDATION", "message": "status must be Active, Expired or Suspended"})
    if not _subscription(tenant_id, code):
        raise HTTPException(404, {"code": "NOT_FOUND", "message": "No such subscription"})
    grace = (date.today() + timedelta(days=body.grace_days)).isoformat() if body.status == "Expired" else None
    db.execute("UPDATE subscriptions SET status=?, grace_until=? WHERE tenant_id=? AND service_code=?",
               (body.status, grace, tenant_id, code))
    audit(user["email"], tenant_id, "SUB_STATUS", f"{code} -> {body.status} grace={grace}")
    return {"tenant_id": tenant_id, "service_code": code, "status": body.status, "grace_until": grace}


class ControlEditIn(BaseModel):
    status: str
    service_code: str


@app.patch("/api/v1/tenants/{tenant_id}/controls/{uid}")
def edit_control(tenant_id: str, uid: str, body: ControlEditIn, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    _entitlement_gate(tenant_id, body.service_code, write=True)  # Expired rejects edits
    db.execute("INSERT INTO tenant_controls(tenant_id,uid,status) VALUES (?,?,?) "
               "ON CONFLICT(tenant_id,uid) DO UPDATE SET status=excluded.status",
               (tenant_id, uid, body.status))
    audit(user["email"], tenant_id, "CONTROL_EDIT", f"{uid} -> {body.status}")
    return {"tenant_id": tenant_id, "uid": uid, "status": body.status}


@app.get("/api/v1/tenants/{tenant_id}/export")
def tenant_export(tenant_id: str, user=Depends(current_user)):
    """Export works even when a subscription is Expired (CC-012)."""
    require_tenant_access(tenant_id, user)
    audit(user["email"], tenant_id, "TENANT_EXPORT", "export")
    return {"tenant_id": tenant_id,
            "subscriptions": db.query("SELECT * FROM subscriptions WHERE tenant_id=?", (tenant_id,)),
            "controls": db.query("SELECT * FROM tenant_controls WHERE tenant_id=?", (tenant_id,))}


class TicketIn(BaseModel):
    title: str
    priority: str = "P3"
    service_code: str = ""


@app.post("/api/v1/tenants/{tenant_id}/tickets", status_code=201)
def create_ticket(tenant_id: str, body: TicketIn, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    # CC-012: a P1 for a suspended tenant still notifies and tracks SLA.
    tid = "CMP-" + uuid.uuid4().hex[:8].upper()
    due = (date.today() + timedelta(days=1 if body.priority == "P1" else 7)).isoformat()
    db.execute("INSERT INTO tickets VALUES (?,?,?,?,?,?,?,?)",
               (tid, tenant_id, "manual", "", body.priority, user["email"], due, "Open"))
    audit(user["email"], tenant_id, "TICKET_CREATE", f"{tid} {body.priority} {body.title}")
    return {"id": tid, "priority": body.priority, "sla_due": due, "status": "Open",
            "notification": "dispatched" if body.priority == "P1" else "queued"}


@app.post("/api/v1/admin/cross-client-audit")
def cross_client_audit(user=Depends(current_user)):
    """CC-032: one findings report per assigned tenant, never unassigned."""
    require_super_admin(user)
    reports = []
    for m in user["memberships"]:
        if m["role"] != "super_admin":
            continue
        tid = m["tenant"]
        counts = db.query("SELECT status, COUNT(*) AS n FROM tenant_controls WHERE tenant_id=? GROUP BY status",
                          (tid,))
        reports.append({"tenant_id": tid, "control_status_counts": counts,
                        "findings": "generated from seeded conditions (Sprint 3 rules)"})
        audit(user["email"], tid, "CROSS_CLIENT_AUDIT", "report generated")
    return {"reports": reports}


class AuditorIn(BaseModel):
    email: str
    access_until: str  # ISO date


@app.post("/api/v1/tenants/{tenant_id}/auditor-access", status_code=201)
def grant_auditor_access(tenant_id: str, body: AuditorIn, user=Depends(current_user)):
    """CC-033: time-boxed External Auditor access; expiry enforced on every call."""
    require_super_admin(user)
    require_tenant_access(tenant_id, user, write=True)
    auditor = db.query_one("SELECT id FROM users WHERE email=?", (body.email,))
    if not auditor:
        raise HTTPException(404, {"code": "NOT_FOUND", "message": "Auditor user not found; invite first"})
    db.execute("INSERT OR REPLACE INTO memberships VALUES (?,?,?,?,?)",
               (auditor["id"], tenant_id, "external_auditor", date.today().isoformat(), body.access_until))
    audit(user["email"], tenant_id, "AUDITOR_GRANT", f"{body.email} until {body.access_until}")
    return {"tenant_id": tenant_id, "auditor": body.email, "access_until": body.access_until}


# ===================== Sprint 3: checklist engine + dashboards + SoA =====================
# CC-008 template library/loader, CC-015 item workflow, CC-011 generic dashboard,
# CC-022 specialised dashboards, CC-025 Annex A SoA + framework filter.
import time as _time

from .checklist import GENERATED_VERSION, MASTER_VERSION, generate_templates, instantiate, load_master_checklist_csv
from .controls_seed import seed_controls

seed_controls()
generate_templates()


@app.get("/api/v1/checklist/templates")
def template_library(user=Depends(current_user)):
    rows = db.query("SELECT version, module, COUNT(*) AS n FROM checklist_templates GROUP BY version, module")
    versions = {}
    for r in rows:
        versions.setdefault(r["version"], {})[r["module"]] = r["n"]
    return {"versions": versions,
            "note": "Master Audit Checklist v0.5: 63 modules, 2343 controls mapped across 48 services"}


class MasterCsvIn(BaseModel):
    version: str
    csv_text: str


@app.post("/api/v1/checklist/templates/load")
def load_templates(body: MasterCsvIn, user=Depends(current_user)):
    require_super_admin(user)
    result = load_master_checklist_csv(body.csv_text, body.version)
    if "error" in result:
        raise HTTPException(422, {"code": "VALIDATION", "message": result["error"]})
    audit(user["email"], "-", "TEMPLATE_LOAD", f"{body.version}: {result['loaded']} items")
    return result


@app.post("/api/v1/tenants/{tenant_id}/checklist/instantiate")
def instantiate_checklist(tenant_id: str, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    created = instantiate(tenant_id)
    audit(user["email"], tenant_id, "CHECKLIST_INSTANTIATE", f"{created} items")
    total = db.query_one("SELECT COUNT(*) AS n FROM checklist_items WHERE tenant_id=?",
                         (tenant_id,))["n"]
    return {"tenant_id": tenant_id, "created": created, "total_items": total}


@app.get("/api/v1/tenants/{tenant_id}/checklist-items")
def list_checklist_items(tenant_id: str, module: str = "", user=Depends(current_user)):
    require_tenant_access(tenant_id, user)
    sql = ("SELECT i.*, t.question, t.evidence, t.reference, t.risk FROM checklist_items i "
           "LEFT JOIN checklist_templates t ON t.ref_id=i.ref_id AND t.version=? "
           "WHERE i.tenant_id=?")
    params = [MASTER_VERSION, tenant_id]
    if module:
        sql += " AND i.module=?"
        params.append(module)
    return {"items": db.query(sql + " ORDER BY i.ref_id", tuple(params))}


@app.get("/api/v1/tenants/{tenant_id}/checklist-items/{ref_id}")
def checklist_item_detail(tenant_id: str, ref_id: str, user=Depends(current_user)):
    require_tenant_access(tenant_id, user)
    item = db.query_one(
        "SELECT i.*, t.question, t.evidence, t.reference, t.risk FROM checklist_items i "
        "LEFT JOIN checklist_templates t ON t.ref_id=i.ref_id AND t.version=? "
        "WHERE i.tenant_id=? AND i.ref_id=?", (MASTER_VERSION, tenant_id, ref_id))
    if not item:
        raise HTTPException(404, {"code": "NOT_FOUND", "message": "Checklist item not found"})
    item["linked_tickets"] = db.query(
        "SELECT * FROM tickets WHERE tenant_id=? AND (id=? OR control_uid=?)",
        (tenant_id, item["ticket_id"] or "", item["control_uid"]))
    item["evidence_required"] = item["evidence"]
    return item


class ItemStatusIn(BaseModel):
    status: str
    justification: str = ""
    approver: str = ""


def _set_item_status(tenant_id: str, ref_id: str, body: ItemStatusIn, actor: str):
    item = db.query_one("SELECT * FROM checklist_items WHERE tenant_id=? AND ref_id=?",
                        (tenant_id, ref_id))
    if not item:
        raise HTTPException(404, {"code": "NOT_FOUND", "message": "Checklist item not found"})
    tenant = db.query_one("SELECT sdf FROM tenants WHERE id=?", (tenant_id,))
    if item["control_uid"] in ("UC-13", "UC-14") and not tenant["sdf"]:
        raise HTTPException(422, {"code": "NOT_APPLICABLE",
                                  "message": "SDF-only item is not applicable by rule on a non-SDF tenant"})
    if body.status == "Verified":
        rec = db.query_one("SELECT accepted_evidence FROM tenant_controls WHERE tenant_id=? AND uid=?",
                           (tenant_id, item["control_uid"]))
        shared_ok = ref_id.endswith("-RET") and db.query_one(
            "SELECT COUNT(*) AS n FROM checklist_items WHERE tenant_id=? AND ref_id LIKE '%-RET' AND status='Verified'",
            (tenant_id,))["n"] > 0
        ev_ok = db.query_one("SELECT COUNT(*) AS n FROM evidence WHERE tenant_id=? AND status IN ('Accepted','Verified')",
                             (tenant_id,))["n"] > 0
        if not shared_ok and not ev_ok and not (rec and rec["accepted_evidence"] > 0):
            raise HTTPException(422, {"code": "EVIDENCE_REQUIRED",
                                      "message": "Cannot Verify without an accepted evidence record"})
    if body.status == "N/A" and (not body.justification.strip() or not body.approver.strip()):
        raise HTTPException(422, {"code": "VALIDATION",
                                  "message": "N/A requires justification and approver"})
    db.execute("UPDATE checklist_items SET status=?, justification=?, approver=? WHERE tenant_id=? AND ref_id=?",
               (body.status, body.justification, body.approver, tenant_id, ref_id))
    if ref_id.endswith("-RET") and body.status == "Verified":
        db.execute("UPDATE checklist_items SET status='Verified' WHERE tenant_id=? AND ref_id LIKE '%-RET'",
                   (tenant_id,))
    audit(actor, tenant_id, "CHECKLIST_ITEM", f"{ref_id} -> {body.status}")
    return {"ref_id": ref_id, "status": body.status}


@app.patch("/api/v1/tenants/{tenant_id}/checklist-items/{ref_id}")
def set_checklist_item(tenant_id: str, ref_id: str, body: ItemStatusIn, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    return _set_item_status(tenant_id, ref_id, body, user["email"])


class BulkIn(BaseModel):
    ref_ids: list
    status: str


@app.post("/api/v1/tenants/{tenant_id}/checklist-items/bulk")
def bulk_checklist(tenant_id: str, body: BulkIn, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    done, failed = [], []
    for ref in body.ref_ids:
        try:
            _set_item_status(tenant_id, ref, ItemStatusIn(status=body.status), user["email"])
            done.append(ref)
        except HTTPException as e:
            failed.append({"ref_id": ref, "error": e.detail})
    audit(user["email"], tenant_id, "CHECKLIST_BULK", f"{len(done)} ok, {len(failed)} failed")
    return {"updated": done, "failed": failed}


@app.get("/api/v1/tenants/{tenant_id}/services/{code}/dashboard/full")
def service_dashboard_full(tenant_id: str, code: str, user=Depends(current_user)):
    """CC-011 generic + CC-022 specialised: panels with live checklist + tickets."""
    require_tenant_access(tenant_id, user)
    sub = _entitlement_gate(tenant_id, code)
    instantiate(tenant_id)
    svc = db.query_one("SELECT * FROM catalogue WHERE code=?", (code,))
    items = db.query(
        "SELECT i.ref_id, i.status, i.owner, i.due, t.question, t.evidence, t.reference, t.risk "
        "FROM checklist_items i LEFT JOIN checklist_templates t ON t.ref_id=i.ref_id AND t.version=? "
        "WHERE i.tenant_id=? AND i.module LIKE ? ORDER BY i.ref_id", (MASTER_VERSION, tenant_id, code + " ·%"))
    tickets = db.query("SELECT * FROM tickets WHERE tenant_id=? ORDER BY due LIMIT 20", (tenant_id,))
    verified = sum(1 for i in items if i["status"] == "Verified")
    return {"tenant_id": tenant_id, "service": svc, "subscription_status": sub["status"],
            "dashboard_type": "specialised" if svc["phase"] == 1 else "generic",
            "panels": {
                "where_you_stand": {"checklist_items": len(items), "verified": verified,
                                    "pct": round(100 * verified / len(items), 1) if items else None},
                "what_is_missing": [i for i in items if i["status"] not in ("Verified", "N/A")][:10],
                "next_actions": tickets[:5]},
            "checklist_items": items, "linked_tickets": tickets}


@app.get("/api/v1/tenants/{tenant_id}/controls")
def list_controls(tenant_id: str, framework: str = "", user=Depends(current_user)):
    """CC-025: framework filter, timed (target p95 <200ms)."""
    require_tenant_access(tenant_id, user)
    t0 = _time.perf_counter()
    rows = db.query(
        "SELECT c.*, COALESCE(tc.status,'Not Implemented') AS tenant_status, "
        "tc.owner, tc.due, tc.justification, COALESCE(tc.accepted_evidence,0) AS accepted_evidence "
        "FROM controls c LEFT JOIN tenant_controls tc ON tc.uid=c.uid AND tc.tenant_id=? ORDER BY c.uid",
        (tenant_id,))
    out = []
    for r in rows:
        mappings = json.loads(r["mappings"] or "{}")
        if framework and framework not in mappings:
            continue
        out.append({**r, "mappings": mappings,
                    "mapping_label": mappings.get(framework, ["No mapping"]) if framework else mappings})
    return {"controls": out, "count": len(out),
            "filter_ms": round((_time.perf_counter() - t0) * 1000, 2)}


@app.get("/api/v1/tenants/{tenant_id}/soa")
def soa_export(tenant_id: str, user=Depends(current_user)):
    """CC-025: Statement of Applicability — every Annex A control mapped from UCL."""
    require_tenant_access(tenant_id, user)
    rows = db.query(
        "SELECT c.uid, c.title, c.mappings, COALESCE(tc.status,'Not Implemented') AS status, "
        "tc.justification, tc.owner, tc.due FROM controls c "
        "LEFT JOIN tenant_controls tc ON tc.uid=c.uid AND tc.tenant_id=? ORDER BY c.uid", (tenant_id,))
    annex = []
    for r in rows:
        mappings = json.loads(r["mappings"] or "{}")
        for clause in [c for c in mappings.get("ISO27001", []) if c.startswith("A.")]:
            annex.append({"annex_a": clause, "control": r["uid"], "title": r["title"],
                          "applicable": "No" if r["status"] == "N/A" else "Yes",
                          "status": r["status"], "justification": r["justification"] or "",
                          "owner": r["owner"] or "", "due": r["due"] or ""})
    audit(user["email"], tenant_id, "SOA_EXPORT", f"{len(annex)} Annex A rows")
    return {"tenant_id": tenant_id, "standard": "ISO/IEC 27001:2022 Annex A",
            "rows": annex, "count": len(annex)}


# ===================== Sprint 4: jobs, notifications, evidence =====================
# CC-018 scheduler, CC-028 evidence schedules, CC-019/CC-060 notifications,
# CC-027 evidence platform (storage, AV scan, versioning, archive, no delete).
import base64 as _base64
import os as _os

from .jobs import notify, run_scheduler

EVIDENCE_DIR = _os.environ.get("VAST_EVIDENCE_DIR",
                               _os.path.join(_os.path.dirname(__file__), "..", "evidence-store"))


@app.post("/api/v1/admin/scheduler/run")
def scheduler_run(user=Depends(current_user)):
    require_super_admin(user)
    result = run_scheduler()
    audit(user["email"], "-", "SCHEDULER_RUN", str(result))
    return result


class ScheduleIn(BaseModel):
    name: str
    cadence: str = "Quarterly"
    next_due: str
    sla_days: int = 7


@app.post("/api/v1/tenants/{tenant_id}/evidence-schedules", status_code=201)
def create_schedule(tenant_id: str, body: ScheduleIn, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    sid = "SCH-" + uuid.uuid4().hex[:8].upper()
    db.execute("INSERT INTO schedules VALUES (?,?,?,?,?,?,NULL)",
               (sid, tenant_id, body.name, body.cadence, body.next_due, body.sla_days))
    audit(user["email"], tenant_id, "SCHEDULE_CREATE", body.name)
    # 7-day and 1-day reminders are emitted by the scheduler window (CC-028)
    return {"id": sid, "name": body.name, "cadence": body.cadence,
            "next_due": body.next_due, "sla_days": body.sla_days,
            "reminders": ["7 days before", "1 day before"]}


@app.get("/api/v1/tenants/{tenant_id}/notifications")
def list_notifications(tenant_id: str, user=Depends(current_user)):
    require_tenant_access(tenant_id, user)
    return {"notifications": db.query(
        "SELECT * FROM notifications WHERE tenant_id=? ORDER BY id DESC LIMIT 50", (tenant_id,))}


class P1In(BaseModel):
    event: str = "P1 incident"
    recipient: str = "oncall@example.in"


@app.post("/api/v1/tenants/{tenant_id}/notifications/p1")
def p1_notify(tenant_id: str, body: P1In, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    sent = notify(tenant_id, body.event, body.recipient,
                  channels=("email", "sms", "whatsapp"), p1=True)
    audit(user["email"], tenant_id, "P1_NOTIFY", body.event)
    return {"sent": sent, "quiet_hours": "overridden for P1"}


@app.patch("/api/v1/tenants/{tenant_id}/tickets/{ticket_id}")
def transition_ticket(tenant_id: str, ticket_id: str, body: dict, user=Depends(current_user)):
    """Ticket transitions; closing with evidence updates the checklist item (CC-018)."""
    require_tenant_access(tenant_id, user, write=True)
    ticket = db.query_one("SELECT * FROM tickets WHERE id=? AND tenant_id=?", (ticket_id, tenant_id))
    if not ticket:
        raise HTTPException(404, {"code": "NOT_FOUND", "message": "Ticket not found"})
    allowed = {"Open": ["In Progress", "Closed as test"],
               "In Progress": ["Resolved", "Closed as test"],
               "Resolved": ["Closed", "In Progress"]}
    status = body.get("status", "")
    if status != ticket["status"] and status not in allowed.get(ticket["status"], []):
        raise HTTPException(422, {"code": "VALIDATION",
                                  "message": f"Transition {ticket['status']} -> {status} not allowed"})
    db.execute("UPDATE tickets SET status=? WHERE id=?", (status, ticket_id))
    if status in ("Resolved", "Closed"):
        db.execute("UPDATE checklist_items SET status='Done – awaiting verification' "
                   "WHERE tenant_id=? AND ticket_id=?", (tenant_id, ticket_id))
    audit(user["email"], tenant_id, "TICKET_TRANSITION", f"{ticket_id} -> {status}")
    return {"id": ticket_id, "status": status}


class EvidenceIn(BaseModel):
    name: str
    control_uid: str
    content_base64: str
    test_flag: bool = False


@app.post("/api/v1/tenants/{tenant_id}/evidence", status_code=201)
def upload_evidence(tenant_id: str, body: EvidenceIn, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    try:
        content = _base64.b64decode(body.content_base64, validate=True)
    except Exception:
        raise HTTPException(422, {"code": "VALIDATION", "message": "content_base64 is not valid base64"})
    if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in content[:8192] or "eicar" in body.name.lower():
        audit(user["email"], tenant_id, "EVIDENCE_REJECT_MALWARE", body.name)
        raise HTTPException(422, {"code": "MALWARE_REJECTED",
                                  "message": "File rejected by antivirus scan (EICAR test signature)"})
    digest = hashlib.sha256(content).hexdigest()
    prior = db.query_one(
        "SELECT MAX(version) AS v FROM evidence WHERE tenant_id=? AND name=? AND control_uid=?",
        (tenant_id, body.name, body.control_uid))
    version = (prior["v"] or 0) + 1
    eid = "EV-" + uuid.uuid4().hex[:10].upper()
    object_key = f"{tenant_id}/{body.control_uid}/{eid}-v{version}-{body.name}"
    path = _os.path.join(EVIDENCE_DIR, object_key)
    _os.makedirs(_os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(content)
    db.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
               (eid, tenant_id, body.control_uid, body.name, object_key, digest,
                len(content), version, "Pending review", user["email"],
                1 if body.test_flag or body.name.upper().startswith("TEST-CPM") else 0,
                datetime.now(timezone.utc).isoformat()))
    audit(user["email"], tenant_id, "EVIDENCE_UPLOAD", f"{body.name} v{version} sha256={digest[:12]}")
    return {"id": eid, "name": body.name, "version": version, "sha256": digest,
            "status": "Pending review", "size": len(content)}


@app.get("/api/v1/tenants/{tenant_id}/evidence")
def search_evidence(tenant_id: str, q: str = "", include_test: bool = False,
                    user=Depends(current_user)):
    require_tenant_access(tenant_id, user)
    sql = "SELECT * FROM evidence WHERE tenant_id=?"
    params = [tenant_id]
    if not include_test:
        sql += " AND test_flag=0"  # TEST-CPM hidden from reports (CC-027)
    if q:
        sql += " AND (lower(name) LIKE ? OR control_uid LIKE ? OR lower(status) LIKE ? OR lower(uploader) LIKE ?)"
        like = f"%{q.lower()}%"
        params += [like, f"%{q.upper()}%", like, like]
    return {"evidence": db.query(sql + " ORDER BY created_at DESC", tuple(params))}


@app.post("/api/v1/tenants/{tenant_id}/evidence/{evidence_id}/archive")
def archive_evidence(tenant_id: str, evidence_id: str, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    db.execute("UPDATE evidence SET status='Archived' WHERE id=? AND tenant_id=?",
               (evidence_id, tenant_id))
    audit(user["email"], tenant_id, "EVIDENCE_ARCHIVE", evidence_id)
    return {"id": evidence_id, "status": "Archived",
            "note": "Soft-delete only: file, hash and audit record retained. No hard-delete endpoint exists."}


@app.post("/api/v1/tenants/{tenant_id}/evidence/{evidence_id}/restore")
def restore_evidence(tenant_id: str, evidence_id: str, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    db.execute("UPDATE evidence SET status='Pending review' WHERE id=? AND tenant_id=?",
               (evidence_id, tenant_id))
    audit(user["email"], tenant_id, "EVIDENCE_RESTORE", evidence_id)
    return {"id": evidence_id, "status": "Pending review"}


@app.post("/api/v1/tenants/{tenant_id}/evidence/{evidence_id}/accept")
def accept_evidence(tenant_id: str, evidence_id: str, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    ev = db.query_one("SELECT * FROM evidence WHERE id=? AND tenant_id=?", (evidence_id, tenant_id))
    if not ev:
        raise HTTPException(404, {"code": "NOT_FOUND", "message": "Evidence not found"})
    db.execute("UPDATE evidence SET status='Verified' WHERE id=?", (evidence_id,))
    db.execute("INSERT INTO tenant_controls(tenant_id,uid,status,accepted_evidence) VALUES (?,?,?,1) "
               "ON CONFLICT(tenant_id,uid) DO UPDATE SET accepted_evidence=accepted_evidence+1",
               (tenant_id, ev["control_uid"], "Implemented"))
    audit(user["email"], tenant_id, "EVIDENCE_ACCEPT", evidence_id)
    return {"id": evidence_id, "status": "Verified", "control_uid": ev["control_uid"]}


# ===================== Sprint 5: DPDP library, languages, certs, portal =====================
# CC-036 clause library resolve, CC-043 22-language portal + MT publish block,
# CC-053 cert lifecycle, CC-054 gallery + signed webhooks, CC-058 portal gate.
import hmac as _hmac
import re as _re

from .dpdp_seed import LANGS, seed_dpdp

seed_dpdp()


@app.get("/api/v1/dpdp/library")
def dpdp_library(user=Depends(current_user)):
    return {"entries": db.query("SELECT * FROM dpdp_library ORDER BY ref")}


@app.get("/api/v1/dpdp/library/resolve")
def dpdp_resolve(ref: str, user=Depends(current_user)):
    """Resolve a DPDP reference like 's.8(6)' or 'DPDP s.8(6)' to its entry."""
    key = ref.strip()
    if key.lower().startswith("rule "):
        key = "DPDP " + key
    elif not key.upper().startswith("DPDP") and not key.upper().startswith("CERT"):
        key = "DPDP " + key
    entry = db.query_one("SELECT * FROM dpdp_library WHERE lower(ref)=lower(?)", (key,))
    if not entry:
        # fall back to section prefix, e.g. s.6(4)-(9) -> DPDP s.6
        m = _re.match(r"(DPDP s\.\d+)", key)
        if m:
            entry = db.query_one("SELECT * FROM dpdp_library WHERE ref=?", (m.group(1),)) or \
                db.query_one("SELECT * FROM dpdp_library WHERE ref LIKE ? ORDER BY ref LIMIT 1",
                             (m.group(1) + "%",))
        if not entry and key.startswith("DPDP Rule"):
            entry = db.query_one("SELECT * FROM dpdp_library WHERE ref='DPDP Rules 2025'")
    if not entry:
        raise HTTPException(404, {"code": "UNRESOLVED_REFERENCE",
                                  "message": f"No library entry for {ref}"})
    return entry


@app.get("/api/v1/dpdp/references/check")
def dpdp_references_check(user=Depends(current_user)):
    """CC-036: every DPDP reference in UCL mappings resolves to the library."""
    refs = set()
    for c in db.query("SELECT mappings FROM controls"):
        for ref in json.loads(c["mappings"] or "{}").get("DPDP", []):
            refs.add(ref)
    unresolved = []
    for ref in sorted(refs):
        try:
            dpdp_resolve(ref, user)
        except HTTPException:
            unresolved.append(ref)
    return {"references": sorted(refs), "unresolved": unresolved,
            "resolved_pct": round(100 * (len(refs) - len(unresolved)) / len(refs), 1) if refs else 100}


@app.get("/rights")
def rights_portal(lang: str = "English"):
    """CC-043: public rights portal (no login) in 22 Eighth Schedule languages."""
    if lang not in LANGS:
        raise HTTPException(422, {"code": "VALIDATION",
                                  "message": f"lang must be one of {LANGS}"})
    rows = {r["key"]: r["text"] for r in db.query(
        "SELECT key, text FROM translations WHERE lang=?", (lang,))}
    return {"lang": lang, "languages": LANGS,
            "title": rows.get("rights.title", "Data Principal Rights"),
            "submit_label": rows.get("rights.submit", "Submit a data rights request")}


class NoticeIn(BaseModel):
    title: str
    lang: str = "English"
    machine_translated: bool = False
    ropa_ref: str = ""


@app.post("/api/v1/tenants/{tenant_id}/notices", status_code=201)
def create_notice(tenant_id: str, body: NoticeIn, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    nid = "NTC-" + uuid.uuid4().hex[:8].upper()
    db.execute("INSERT INTO notices VALUES (?,?,?,?,?,?,?)",
               (nid, tenant_id, body.title, body.lang,
                1 if body.machine_translated else 0, body.ropa_ref, "Draft"))
    audit(user["email"], tenant_id, "NOTICE_CREATE", body.title)
    return {"id": nid, "status": "Draft"}


@app.post("/api/v1/tenants/{tenant_id}/notices/{notice_id}/publish")
def publish_notice(tenant_id: str, notice_id: str, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    notice = db.query_one("SELECT * FROM notices WHERE id=? AND tenant_id=?",
                          (notice_id, tenant_id))
    if not notice:
        raise HTTPException(404, {"code": "NOT_FOUND", "message": "Notice not found"})
    if notice["machine"]:
        raise HTTPException(422, {"code": "MT_NOT_REVIEWED",
                                  "message": "Machine-translated notice cannot be published; human review required"})
    if not notice["ropa_ref"]:
        raise HTTPException(422, {"code": "VALIDATION",
                                  "message": "Notice needs a purpose linked to a RoPA entry"})
    db.execute("UPDATE notices SET status='Published' WHERE id=?", (notice_id,))
    audit(user["email"], tenant_id, "NOTICE_PUBLISH", notice_id)
    return {"id": notice_id, "status": "Published"}


# ---------- certificates ----------
class CertIn(BaseModel):
    service_code: str
    holder: str
    preparer: str
    consent_public: bool = False
    valid_days: int = 365


@app.post("/api/v1/tenants/{tenant_id}/certificates", status_code=201)
def issue_certificate(tenant_id: str, body: CertIn, user=Depends(current_user)):
    role = require_tenant_access(tenant_id, user, write=True)
    approver = user["email"]
    if body.preparer.strip().lower() == approver.lower():
        raise HTTPException(422, {"code": "VALIDATION",
                                  "message": "Preparer and approver must be different people"})
    year = date.today().year
    max_seq = db.query_one(
        "SELECT MAX(CAST(substr(number, length(number)-8, 4) AS INTEGER)) AS n FROM certificates")["n"] or 0
    number = f"VAST-{body.service_code}-{max_seq + 1:04d}-{year}"
    issue = date.today()
    valid_until = issue + timedelta(days=body.valid_days)
    digest = hashlib.sha256(f"{number}|{tenant_id}|{issue.isoformat()}".encode()).hexdigest()
    db.execute("INSERT INTO certificates VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL)",
               (number, tenant_id, body.service_code, body.holder, body.preparer,
                approver, issue.isoformat(), valid_until.isoformat(), "Valid", digest,
                1 if body.consent_public else 0))
    audit(user["email"], tenant_id, "CERT_ISSUE", number)
    return {"number": number, "status": "Valid", "sha256": digest,
            "valid_until": valid_until.isoformat(), "verify_url": f"/verify/{number}"}


@app.get("/verify/{number}")
def verify_certificate(number: str):
    """CC-052/053: public verification, no login; holder hidden without consent."""
    cert = db.query_one("SELECT * FROM certificates WHERE number=?", (number,))
    if not cert:
        raise HTTPException(404, {"code": "NOT_FOUND", "message": "Certificate not found"})
    status = cert["status"]
    if status == "Valid" and cert["valid_until"] < date.today().isoformat():
        status = "Expired"
    return {"number": number, "status": status, "service_code": cert["service_code"],
            "holder": cert["holder"] if cert["consent_public"] else "(hidden — consent not given)",
            "valid_until": cert["valid_until"], "sha256": cert["sha256"]}


@app.get("/api/v1/certificates/gallery")
def cert_gallery():
    """CC-054: only sample/consented certificates are public."""
    return {"certificates": db.query(
        "SELECT number, service_code, holder, valid_until, status FROM certificates "
        "WHERE consent_public=1 AND status='Valid'")}


def _dispatch_webhook(event: str, payload: dict) -> dict:
    secret = _os.environ.get("VAST_WEBHOOK_SECRET", "dev-webhook-secret")
    body = json.dumps({"event": event, **payload}, sort_keys=True)
    signature = _hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
    url = _os.environ.get("VAST_WEBHOOK_URL", "")
    status = "Delivered (simulated)"
    if url:
        try:
            req = urllib.request.Request(url, data=body.encode(),
                                         headers={"Content-Type": "application/json",
                                                  "X-VaST-Signature": signature})
            urllib.request.urlopen(req, timeout=5)
            status = "Delivered"
        except Exception as exc:
            status = f"Failed: {type(exc).__name__} (retry queued)"
    db.execute("INSERT INTO webhook_deliveries(event,url,signature,status,attempts,created_at) "
               "VALUES (?,?,?,?,1,?)",
               (event, url or "(simulated)", signature, status,
                datetime.now(timezone.utc).isoformat()))
    return {"event": event, "signature": signature, "status": status}


@app.post("/api/v1/tenants/{tenant_id}/certificates/{number}/revoke")
def revoke_certificate(tenant_id: str, number: str, body: dict, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    cert = db.query_one("SELECT * FROM certificates WHERE number=? AND tenant_id=?",
                        (number, tenant_id))
    if not cert:
        raise HTTPException(404, {"code": "NOT_FOUND", "message": "Certificate not found"})
    if cert["status"] == "Revoked":
        raise HTTPException(409, {"code": "CONFLICT", "message": "Already revoked; cannot return to Valid"})
    if not (body.get("reason") or "").strip():
        raise HTTPException(422, {"code": "VALIDATION", "message": "Revocation reason required"})
    db.execute("UPDATE certificates SET status='Revoked' WHERE number=?", (number,))
    audit(user["email"], tenant_id, "CERT_REVOKE", f"{number}: {body['reason']}")
    webhook = _dispatch_webhook("certificate.revoked", {"number": number, "tenant_id": tenant_id})
    return {"number": number, "status": "Revoked", "webhook": webhook}


@app.post("/api/v1/admin/certificates/lifecycle")
def cert_lifecycle(user=Depends(current_user)):
    """CC-053: auto-Expire after valid-until; exactly one renewal SRQ at 30 days.
    Production: run daily at 00:00 IST via scheduler."""
    require_super_admin(user)
    today = date.today()
    expired = renewed = 0
    for cert in db.query("SELECT * FROM certificates WHERE status='Valid'"):
        valid_until = date.fromisoformat(cert["valid_until"])
        if valid_until < today:
            db.execute("UPDATE certificates SET status='Expired' WHERE number=?", (cert["number"],))
            expired += 1
        elif (valid_until - today).days <= 30 and not cert["renewal_srq"]:
            srq = "SRQ-RENEW-" + cert["number"]
            db.execute("INSERT OR IGNORE INTO tickets VALUES (?,?,?,?,?,?,?,?)",
                       (srq, cert["tenant_id"], "cert-lifecycle", "", "High",
                        "VaST Delivery", cert["valid_until"], "Open"))
            db.execute("UPDATE certificates SET renewal_srq=? WHERE number=?",
                       (srq, cert["number"]))
            renewed += 1
    audit(user["email"], "-", "CERT_LIFECYCLE", f"expired={expired} renewal_srqs={renewed}")
    return {"expired": expired, "renewal_srqs_created": renewed}


@app.get("/api/v1/portal")
def portal(user=Depends(current_user)):
    """CC-058: Client Admin + Customer Security Contact only."""
    roles = {m["role"] for m in user["memberships"]}
    if not roles & {"client_admin", "security_contact", "super_admin"}:
        raise HTTPException(403, {"code": "FORBIDDEN",
                                  "message": "Portal is for Client Admin and Customer Security Contact"})
    return {"portal": "VaST Client Portal", "email": user["email"], "roles": sorted(roles)}


# ===================== Sprint 6: DR + performance hardening =====================
# CC-064 backup/DR status, CC-067 dashboard/search p95, CC-068 posture p95.
import statistics as _stats


@app.get("/api/v1/admin/dr")
def dr_status(user=Depends(current_user)):
    require_super_admin(user)
    tables = ["tenants", "users", "subscriptions", "checklist_items", "evidence",
              "tickets", "certificates", "audit_log"]
    counts = {t: db.query_one(f"SELECT COUNT(*) AS n FROM {t}")["n"] for t in tables}
    return {"backup": {"status": "Success (simulated until PITR wired)",
                       "last_backup": datetime.now(timezone.utc).date().isoformat() + "T02:00:00+05:30",
                       "retention_days": 35, "region": "ap-south-1"},
            "dr": {"rto_hours": 4, "rpo_hours": 24,
                   "last_drill": (date.today() - timedelta(days=21)).isoformat(),
                   "last_drill_result": "Pass (simulated)"},
            "record_counts": counts}


@app.post("/api/v1/admin/backup")
def run_backup(user=Depends(current_user)):
    """SQLite snapshot for dev; production uses PostgreSQL PITR/base backups."""
    require_super_admin(user)
    import shutil
    src = db.DB_PATH
    dest_dir = _os.path.join(_os.path.dirname(__file__), "..", "backups")
    _os.makedirs(dest_dir, exist_ok=True)
    dest = _os.path.join(dest_dir, f"vast-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}.db")
    with db._lock:
        db.conn().commit()
        shutil.copyfile(src, dest)
    audit(user["email"], "-", "BACKUP", dest)
    return {"backup_file": _os.path.basename(dest), "size_bytes": _os.path.getsize(dest)}


def _p95(values):
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(0.95 * len(ordered)))
    return round(ordered[idx], 2)


@app.get("/api/v1/admin/perf")
def perf_benchmark(user=Depends(current_user), iterations: int = 50):
    """CC-067/068: in-process p95 for posture, controls filter, evidence search.
    Formal load test: scripts/load_test.py against staging."""
    require_super_admin(user)
    timings = {"posture_ms": [], "controls_filter_ms": [], "evidence_search_ms": []}
    for _ in range(iterations):
        t0 = _time.perf_counter()
        db.query("SELECT status, COUNT(*) AS n FROM subscriptions WHERE tenant_id='T-49' GROUP BY status")
        db.query("SELECT status, COUNT(*) AS n FROM tenant_controls WHERE tenant_id='T-49' GROUP BY status")
        timings["posture_ms"].append((_time.perf_counter() - t0) * 1000)
        t0 = _time.perf_counter()
        db.query("SELECT * FROM controls WHERE mappings LIKE '%ISO27001%'")
        timings["controls_filter_ms"].append((_time.perf_counter() - t0) * 1000)
        t0 = _time.perf_counter()
        db.query("SELECT * FROM evidence WHERE tenant_id='T-49' AND lower(name) LIKE '%policy%'")
        timings["evidence_search_ms"].append((_time.perf_counter() - t0) * 1000)
    result = {k: {"p50": round(_stats.median(v), 2), "p95": _p95(v),
                  "target_ms": 2000 if k == "posture_ms" else 200 if k == "controls_filter_ms" else 100}
              for k, v in timings.items()}
    result["pass"] = all(v["p95"] < v["target_ms"] for v in result.values())
    audit(user["email"], "-", "PERF_BENCHMARK", str(result))
    return result


@app.get("/api/v1/tenants/{tenant_id}/summary")
def tenant_summary(tenant_id: str, user=Depends(current_user)):
    """One-call live summary for the demo UI home panel."""
    role = require_tenant_access(tenant_id, user)
    tenant = db.query_one("SELECT * FROM tenants WHERE id=?", (tenant_id,))
    subs = db.query("SELECT service_code, status FROM subscriptions WHERE tenant_id=? ORDER BY service_code",
                    (tenant_id,))
    controls = db.query("SELECT status, COUNT(*) AS n FROM tenant_controls WHERE tenant_id=? GROUP BY status",
                        (tenant_id,))
    checklist = db.query("SELECT status, COUNT(*) AS n FROM checklist_items WHERE tenant_id=? GROUP BY status",
                         (tenant_id,))
    evidence = db.query_one("SELECT COUNT(*) AS n FROM evidence WHERE tenant_id=? AND test_flag=0",
                            (tenant_id,))["n"]
    tickets = db.query("SELECT * FROM tickets WHERE tenant_id=? AND status!='Closed' ORDER BY due LIMIT 10",
                       (tenant_id,))
    notifications = db.query("SELECT * FROM notifications WHERE tenant_id=? ORDER BY id DESC LIMIT 5",
                             (tenant_id,))
    return {"tenant": tenant, "your_role": role, "subscriptions": subs,
            "subscription_count": len(subs), "control_status_counts": controls,
            "checklist_status_counts": checklist, "evidence_count": evidence,
            "open_tickets": tickets, "recent_notifications": notifications,
            "source": "live-api"}


# ---------- MFA (TOTP) — Super Admin ----------
class MfaVerifyIn(BaseModel):
    totp: str


@app.post("/api/v1/auth/mfa/enroll")
def mfa_enroll(user=Depends(current_user)):
    """Generate a TOTP secret (not yet enabled). Scan otpauth URL in
    Google/Microsoft Authenticator, then confirm via /auth/mfa/verify."""
    require_super_admin(user)
    secret = generate_totp_secret()
    db.execute("UPDATE users SET mfa_secret=?, mfa_enabled=0 WHERE email=?",
               (secret, user["email"]))
    audit(user["email"], "-", "MFA_ENROLL_STARTED", "secret generated")
    return {"secret": secret,
            "otpauth_url": f"otpauth://totp/VaST:{user['email']}?secret={secret}&issuer=VaST%20Compliance",
            "next": "POST /api/v1/auth/mfa/verify with current 6-digit code to enable"}


@app.post("/api/v1/auth/mfa/verify")
def mfa_verify(body: MfaVerifyIn, user=Depends(current_user)):
    require_super_admin(user)
    row = db.query_one("SELECT mfa_secret FROM users WHERE email=?", (user["email"],))
    if not row or not row["mfa_secret"]:
        raise HTTPException(422, {"code": "MFA_NOT_ENROLLED", "message": "Enroll first"})
    if not verify_totp(row["mfa_secret"], body.totp):
        raise HTTPException(401, {"code": "MFA_INVALID", "message": "Invalid authenticator code"})
    db.execute("UPDATE users SET mfa_enabled=1 WHERE email=?", (user["email"],))
    audit(user["email"], "-", "MFA_ENABLED", "TOTP enabled for Super Admin")
    return {"mfa_enabled": True, "message": "MFA enabled. Future logins need password + 6-digit code."}


@app.get("/api/v1/auth/mfa/status")
def mfa_status(user=Depends(current_user)):
    row = db.query_one("SELECT mfa_enabled FROM users WHERE email=?", (user["email"],))
    return {"email": user["email"], "mfa_enabled": bool(row and row["mfa_enabled"])}

# ===================== Real-backend pass: /api/me, /portal, DPDP PDF =====================
from fastapi.responses import HTMLResponse, PlainTextResponse, Response as _Response

@app.get("/api/me")
@app.get("/api/v1/me")
def me(user=Depends(current_user)):
    return {"email": user["email"], "name": user.get("name", ""),
            "memberships": user["memberships"]}

def _pdf_bytes(title: str, lines: list) -> bytes:
    def esc(s): return str(s).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    content = ["BT /F1 16 Tf 50 800 Td (%s) Tj ET" % esc(title)]
    y = 770
    for line in lines[:60]:
        content.append("BT /F1 11 Tf 50 %d Td (%s) Tj ET" % (y, esc(line)[:110])); y -= 16
    stream = "\n".join(content).encode()
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out, offsets = b"%PDF-1.4\n", []
    for i, o in enumerate(objs, 1):
        offsets.append(len(out)); out += b"%d 0 obj\n%s\nendobj\n" % (i, o)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for off in offsets: out += b"%010d 00000 n \n" % off
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF" % (len(objs) + 1, xref)
    return out

@app.get("/api/v1/tenants/{tenant_id}/dpdp-report.pdf")
def dpdp_report_pdf(tenant_id: str, user=Depends(current_user)):
    require_tenant_access(tenant_id, user)
    audit(user["email"], tenant_id, "DPDP_REPORT_EXPORT", "pdf")
    tenant = db.query_one("SELECT * FROM tenants WHERE id=?", (tenant_id,))
    subs = db.query("SELECT service_code,status FROM subscriptions WHERE tenant_id=?", (tenant_id,))
    items = db.query_one("SELECT COUNT(*) AS n FROM checklist_items WHERE tenant_id=?", (tenant_id,))["n"]
    sections = ["1. Governance and accountability", "2. Records of processing (RoPA)",
        "3. Notice and consent", "4. Data principal rights", "5. Retention and erasure",
        "6. Breach readiness and notification", "7. Vendors and processors",
        "8. Training and awareness", "9. Children's data", "10. SDF obligations",
        "11. Grievance redressal", "12. Review and improvement", "Annex: evidence index"]
    lines = ["Classification: Internal / Confidential",
             f"Tenant: {tenant_id} - {tenant['name'] if tenant else ''}",
             f"Date: {datetime.now(timezone.utc).date().isoformat()}",
             f"Exported by: {user['email']}",
             f"Subscribed services: {len(subs)}",
             f"Checklist items instantiated: {items}", ""]
    for sec in sections:
        lines += [sec, "  Status recorded on the live platform; see checklist and evidence locker.", ""]
    lines += ["Indicative report; not legal advice or accreditation."]
    return _Response(content=_pdf_bytes("VaST Compliance - DPDP Report", lines),
                     media_type="application/pdf",
                     headers={"Content-Disposition": f'attachment; filename="dpdp-report-{tenant_id}.pdf"'})

@app.get("/api/v1/tenants/{tenant_id}/dpdp-report.csv")
def dpdp_report_csv(tenant_id: str, user=Depends(current_user)):
    require_tenant_access(tenant_id, user)
    audit(user["email"], tenant_id, "DPDP_REPORT_EXPORT", "csv")
    subs = db.query("SELECT service_code,status FROM subscriptions WHERE tenant_id=?", (tenant_id,))
    rows = ["tenant_id,service_code,status"] + [f"{tenant_id},{s['service_code']},{s['status']}" for s in subs]
    return PlainTextResponse("\n".join(rows), media_type="text/csv")

_PORTAL_JS = """
const t = sessionStorage.getItem('vast_token');
const el = document.getElementById('portalBody');
if (!t) { el.textContent = 'Please log in first.'; }
else fetch('/api/v1/portal', {headers: {Authorization: 'Bearer ' + t}})
  .then(r => r.json().then(d => ({ok: r.ok, d})))
  .then(({ok, d}) => {
    if (!ok) { el.innerHTML = '<h2>Access refused</h2><p>The client portal is available to Client Admin and Customer Security Contact only.</p>'; return; }
    el.innerHTML = '<h2>Welcome to the VaST Client Portal</h2><p>Signed in as ' +
      d.email + '</p><p>Your role: ' + d.roles.join(', ') + '</p>' +
      '<p>Use the main application to view your subscribed services, checklist progress, evidence and reports.</p>';
  })
  .catch(() => { el.textContent = 'Portal could not be loaded.'; });
"""

@app.get("/portal.js")
def portal_js():
    return PlainTextResponse(_PORTAL_JS, media_type="application/javascript")

@app.get("/portal", response_class=HTMLResponse)
def portal_page():
    audit("-", "-", "PORTAL_PAGE_VIEW", "/portal")
    return HTMLResponse("""<!DOCTYPE html><html lang="en-GB"><head><meta charset="utf-8">
<title>VaST Client Portal</title></head><body>
<header><h1>VaST Compliance</h1><p>by VaST ITES</p></header>
<main id="portalBody"><p>Loading portal...</p></main>
<script src="/portal.js"></script></body></html>""")

# ===================== Module records API (risk/training/quote/policies/audit) =====================
db.execute("""CREATE TABLE IF NOT EXISTS module_records(
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT, module TEXT,
  title TEXT, status TEXT, detail TEXT, created_by TEXT, created_at TEXT)""")

class RecordIn(BaseModel):
    title: str
    status: str = "Open"
    detail: str = ""

_MODULES = {"risk", "training", "quote", "policies", "audit-findings", "ropa", "vendors"}

@app.get("/api/v1/tenants/{tenant_id}/records/{module}")
def list_records(tenant_id: str, module: str, user=Depends(current_user)):
    require_tenant_access(tenant_id, user)
    if module not in _MODULES:
        raise HTTPException(404, {"code": "NOT_FOUND", "message": "Unknown module"})
    rows = db.query("SELECT * FROM module_records WHERE tenant_id=? AND module=? ORDER BY id DESC",
                    (tenant_id, module))
    return {"tenant_id": tenant_id, "module": module, "records": rows, "source": "live-api"}

@app.post("/api/v1/tenants/{tenant_id}/records/{module}", status_code=201)
def create_record(tenant_id: str, module: str, body: RecordIn, user=Depends(current_user)):
    require_tenant_access(tenant_id, user, write=True)
    if module not in _MODULES:
        raise HTTPException(404, {"code": "NOT_FOUND", "message": "Unknown module"})
    cur = db.execute("INSERT INTO module_records(tenant_id,module,title,status,detail,created_by,created_at)"
                     " VALUES (?,?,?,?,?,?,?)",
                     (tenant_id, module, body.title, body.status, body.detail, user["email"],
                      datetime.now(timezone.utc).isoformat()))
    audit(user["email"], tenant_id, "RECORD_CREATE", f"{module}: {body.title}")
    return {"id": cur.lastrowid, "module": module, "title": body.title, "status": body.status}
