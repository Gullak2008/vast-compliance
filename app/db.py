"""Database layer.

Dev/test: SQLite (stdlib). Production: PostgreSQL with Row-Level Security —
see migrations/001_init.sql. Every tenant-scoped query in this codebase takes
an explicit tenant_id; RLS is the second line of defence, never the only one.
"""
import os
import sqlite3
import threading

DB_PATH = os.environ.get("VAST_DB_PATH", os.path.join(os.path.dirname(__file__), "..", "vast.db"))
_lock = threading.Lock()
_conn = None


def conn() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        _conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.execute("PRAGMA foreign_keys=ON")
    return _conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, industry TEXT, sdf INTEGER DEFAULT 0,
  residency TEXT DEFAULT 'India (ap-south-1)', status TEXT DEFAULT 'Active',
  frameworks TEXT DEFAULT '[]', created_at TEXT);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL, name TEXT, mfa_secret TEXT);
CREATE TABLE IF NOT EXISTS memberships(
  user_id INTEGER NOT NULL, tenant_id TEXT NOT NULL, role TEXT NOT NULL,
  access_from TEXT, access_until TEXT,
  PRIMARY KEY(user_id, tenant_id, role));
CREATE TABLE IF NOT EXISTS catalogue(
  code TEXT PRIMARY KEY, name TEXT NOT NULL, category TEXT, phase INTEGER);
CREATE TABLE IF NOT EXISTS subscriptions(
  tenant_id TEXT NOT NULL, service_code TEXT NOT NULL,
  status TEXT DEFAULT 'Active', grace_until TEXT,
  PRIMARY KEY(tenant_id, service_code));
CREATE TABLE IF NOT EXISTS subscription_requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT, service_code TEXT,
  requested_by TEXT, status TEXT DEFAULT 'Pending', created_at TEXT);
CREATE TABLE IF NOT EXISTS price_map(
  service_code TEXT PRIMARY KEY, configured INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS tenant_controls(
  tenant_id TEXT, uid TEXT, status TEXT DEFAULT 'Not Implemented',
  owner TEXT, due TEXT, justification TEXT, accepted_evidence INTEGER DEFAULT 0,
  PRIMARY KEY(tenant_id, uid));
CREATE TABLE IF NOT EXISTS tickets(
  id TEXT PRIMARY KEY, tenant_id TEXT, source TEXT, control_uid TEXT,
  priority TEXT, owner TEXT, due TEXT, status TEXT DEFAULT 'Open');
CREATE TABLE IF NOT EXISTS controls(
  uid TEXT PRIMARY KEY, title TEXT, domain TEXT, risk TEXT,
  primary_service TEXT, secondary TEXT, mappings TEXT);
CREATE TABLE IF NOT EXISTS checklist_templates(
  version TEXT, ref_id TEXT, module TEXT, question TEXT, evidence TEXT,
  reference TEXT, risk TEXT, control_uid TEXT,
  PRIMARY KEY(version, ref_id));
CREATE TABLE IF NOT EXISTS checklist_items(
  tenant_id TEXT, ref_id TEXT, module TEXT, control_uid TEXT,
  status TEXT DEFAULT 'Open', owner TEXT, due TEXT,
  justification TEXT, approver TEXT, ticket_id TEXT,
  PRIMARY KEY(tenant_id, ref_id));
CREATE TABLE IF NOT EXISTS evidence(
  id TEXT PRIMARY KEY, tenant_id TEXT, control_uid TEXT, name TEXT,
  object_key TEXT, sha256 TEXT, size INTEGER, version INTEGER DEFAULT 1,
  status TEXT DEFAULT 'Pending review', uploader TEXT, test_flag INTEGER DEFAULT 0,
  created_at TEXT);
CREATE TABLE IF NOT EXISTS schedules(
  id TEXT PRIMARY KEY, tenant_id TEXT, name TEXT, cadence TEXT,
  next_due TEXT, sla_days INTEGER DEFAULT 7, ticket_id TEXT);
CREATE TABLE IF NOT EXISTS notifications(
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT, channel TEXT,
  event TEXT, recipient TEXT, status TEXT, attempts INTEGER DEFAULT 1,
  quiet_hours_override INTEGER DEFAULT 0, created_at TEXT);
CREATE TABLE IF NOT EXISTS dpdp_library(
  ref TEXT PRIMARY KEY, title TEXT, review_status TEXT);
CREATE TABLE IF NOT EXISTS translations(
  key TEXT, lang TEXT, text TEXT, reviewed_by TEXT, machine INTEGER DEFAULT 0,
  PRIMARY KEY(key, lang));
CREATE TABLE IF NOT EXISTS notices(
  id TEXT PRIMARY KEY, tenant_id TEXT, title TEXT, lang TEXT,
  machine INTEGER DEFAULT 0, ropa_ref TEXT, status TEXT DEFAULT 'Draft');
CREATE TABLE IF NOT EXISTS certificates(
  number TEXT PRIMARY KEY, tenant_id TEXT, service_code TEXT, holder TEXT,
  preparer TEXT, approver TEXT, issue_date TEXT, valid_until TEXT,
  status TEXT DEFAULT 'Valid', sha256 TEXT, consent_public INTEGER DEFAULT 0,
  renewal_srq TEXT);
CREATE TABLE IF NOT EXISTS webhook_deliveries(
  id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT, url TEXT, signature TEXT,
  status TEXT, attempts INTEGER DEFAULT 1, created_at TEXT);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, actor TEXT, tenant_id TEXT,
  action TEXT, detail TEXT, prev_hash TEXT, hash TEXT);
"""


def init_db() -> None:
    with _lock:
        conn().executescript(SCHEMA)
        for _col in ("mfa_enabled INTEGER DEFAULT 0",):
            try:
                conn().execute(f"ALTER TABLE users ADD COLUMN {_col}")
            except Exception:
                pass
        conn().commit()


def execute(sql, params=()):
    with _lock:
        cur = conn().execute(sql, params)
        conn().commit()
        return cur


def query(sql, params=()):
    with _lock:
        return [dict(r) for r in conn().execute(sql, params).fetchall()]


def query_one(sql, params=()):
    rows = query(sql, params)
    return rows[0] if rows else None
