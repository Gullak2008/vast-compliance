"""Seed data: 48 catalogue codes, 49 tenants, one user per role.

Passwords are dev-only and printed in README; rotate before any shared env.
"""
import json
from datetime import date, timedelta

from . import db
from .auth import hash_password

CATALOGUE = [
    ("DPDP-001","DPDP Gap Assessment","DPDP",1),
    ("DPDP-002","Data Mapping & Discovery","DPDP",1),
    ("DPDP-003","Privacy Impact Assessment","DPDP",1),
    ("DPDP-004","Consent Management Implementation","DPDP",1),
    ("DPDP-005","Data Retention Framework","DPDP",1),
    ("DPDP-006","Data Subject Rights Management","DPDP",1),
    ("DPDP-007","Vendor Privacy Assessment","DPDP",1),
    ("DPDP-008","Virtual Data Protection Officer (vDPO)","DPDP",1),
    ("GRC-001","Cyber Risk Assessment","GRC",1),
    ("GRC-002","Enterprise Risk Management Program","GRC",1),
    ("GRC-003","ISO 27001 Readiness Assessment","GRC",1),
    ("GRC-004","ISO 27001 Implementation","GRC",1),
    ("GRC-005","Internal Audit Services","GRC",1),
    ("GRC-006","Policy Development","GRC",1),
    ("GRC-007","Vendor Risk Management","GRC",1),
    ("GRC-008","Compliance Dashboard Development","GRC",1),
    ("GRC-009","Virtual CISO","GRC",1),
    ("TRN-001","Security Awareness Training","TRN",1),
    ("TRN-002","Phishing Simulation","TRN",1),
    ("TRN-003","Executive Cybersecurity Workshops","TRN",1),
    ("TRN-004","DPDP Awareness Training","TRN",1),
    ("SPC-001","Ransomware Readiness Assessment","SPC",1),
    ("SPC-002","Business Continuity Planning","SPC",1),
    ("SPC-003","Disaster Recovery Planning","SPC",1),
    ("SPC-004","Third-Party Security Due Diligence","SPC",1),
    ("SPC-005","AI Governance & AI Risk Assessment","SPC",1),
    ("SPC-006","Cyber Insurance Readiness Assessment","SPC",1),
    ("CYB-001","Vulnerability Assessment","CYB",2),
    ("CYB-002","Penetration Testing","CYB",2),
    ("CYB-003","Red Team Assessment","CYB",2),
    ("CYB-004","External Attack Surface Assessment","CYB",2),
    ("CYB-005","Secure Configuration Review","CYB",2),
    ("APP-001","Secure Code Review","APP",2),
    ("APP-002","API Security Assessment","APP",2),
    ("APP-003","Mobile Application Security Testing","APP",2),
    ("APP-004","DevSecOps Implementation","APP",2),
    ("CLD-001","Cloud Security Assessment","CLD",2),
    ("CLD-002","Cloud Configuration Audit","CLD",2),
    ("CLD-003","Cloud Compliance Assessment","CLD",2),
    ("CLD-004","Kubernetes Security Assessment","CLD",2),
    ("CLD-005","Cloud Security Monitoring","CLD",3),
    ("SOC-001","Managed SOC","SOC",3),
    ("SOC-002","SIEM Implementation","SOC",3),
    ("SOC-003","Managed SIEM","SOC",3),
    ("SOC-004","Security Monitoring Service","SOC",3),
    ("SOC-005","Threat Intelligence Service","SOC",3),
    ("SOC-006","Incident Response Retainer","SOC",3),
    ("SOC-007","Digital Forensics","SOC",3),
]
BUNDLES = {"DPDP-BUNDLE": ["DPDP-001", "DPDP-002", "DPDP-004", "DPDP-005"],
           "GRC-BUNDLE": ["GRC-001", "GRC-003", "GRC-006"]}
DEV_PASSWORD = "VaST-Dev-Passphrase-2026!"


def seed() -> None:
    if db.query_one("SELECT COUNT(*) AS n FROM catalogue")["n"]:
        return
    for code, name, cat, phase in CATALOGUE:
        db.execute("INSERT INTO catalogue VALUES (?,?,?,?)", (code, name, cat, phase))
        db.execute("INSERT INTO price_map VALUES (?,0)", (code,))
    codes = [c[0] for c in CATALOGUE]
    for i in range(1, 50):
        tid = f"T-{i:02d}"
        name = "Apex FinServe India Pvt. Ltd." if i == 49 else f"Seed Tenant {i:02d}"
        db.execute("INSERT INTO tenants(id,name,industry,sdf,frameworks,created_at) VALUES (?,?,?,?,?,?)",
                   (tid, name, "BFSI / FinTech" if i == 49 else "SMB", 1 if i in (11, 49) else 0,
                    json.dumps(["DPDP", "ISO27001"]), date.today().isoformat()))
        subs = codes if i == 49 else [codes[(i - 1) % 48]]
        for code in subs:
            db.execute("INSERT INTO subscriptions VALUES (?,?,?,NULL)", (tid, code, "Active"))
    users = [
        ("super@vast.example", "VaST Super Admin", [("T-49", "super_admin"), ("T-01", "super_admin")]),
        ("admin@apex.example", "Apex Client Admin", [("T-49", "client_admin")]),
        ("officer@apex.example", "Compliance Officer", [("T-49", "compliance_officer")]),
        ("owner@apex.example", "Control Owner", [("T-49", "control_owner")]),
        ("dpo@apex.example", "DPO", [("T-49", "dpo")]),
        ("auditor@apex.example", "External Auditor", [("T-49", "external_auditor")]),
        ("security@apex.example", "Security Contact", [("T-49", "security_contact")]),
        ("admin@tenant01.example", "Tenant 01 Admin", [("T-01", "client_admin")]),
    ]
    for email, name, memberships in users:
        cur = db.execute("INSERT INTO users(email,password_hash,name) VALUES (?,?,?)",
                         (email, hash_password(DEV_PASSWORD), name))
        uid = cur.lastrowid
        for tid, role in memberships:
            until = (date.today() + timedelta(days=30)).isoformat() if role == "external_auditor" else None
            db.execute("INSERT INTO memberships VALUES (?,?,?,?,?)",
                       (uid, tid, role, date.today().isoformat(), until))


def ensure_tenant_admins() -> int:
    """One dedicated login per tenant: admin@tenant01.example .. admin@tenant49.example.
    Each has membership of ONLY its own tenant (client_admin). Idempotent."""
    created = 0
    pw_hash = None
    for i in range(1, 50):
        tid = f"T-{i:02d}"
        email = f"admin@tenant{i:02d}.example"
        if db.query_one("SELECT id FROM users WHERE email=?", (email,)):
            continue
        if pw_hash is None:
            pw_hash = hash_password(DEV_PASSWORD)
        cur = db.execute("INSERT INTO users(email,password_hash,name) VALUES (?,?,?)",
                         (email, pw_hash, f"Tenant {i:02d} Admin"))
        db.execute("INSERT INTO memberships VALUES (?,?,?,?,?)",
                   (cur.lastrowid, tid, "client_admin", date.today().isoformat(), None))
        created += 1
    return created
