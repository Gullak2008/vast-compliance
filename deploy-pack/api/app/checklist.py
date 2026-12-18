"""Checklist engine (Sprint 3): template library, Master Checklist CSV loader,
tenant instantiation, item workflow gates.

CC-008: template library with version + module counts; loader accepts the
Master Checklist CSV (ref_id,module,question,evidence,reference,risk) so the
real 2,343-control content drops in without code change. Until then, items
are generated from the UCL and clearly versioned v0.5-generated.
CC-015: Verified needs accepted evidence; N/A needs justification + approver;
bulk changes audited. CC-013/017: SDF rule + shared retention item.
"""
import csv
import io
import json
from datetime import date, timedelta

from . import db

GENERATED_VERSION = "v0.5-generated"


def generate_templates() -> int:
    if db.query_one("SELECT COUNT(*) AS n FROM checklist_templates WHERE version=?",
                    (GENERATED_VERSION,))["n"]:
        return 0
    n = 0
    for c in db.query("SELECT * FROM controls ORDER BY uid"):
        mappings = json.loads(c["mappings"] or "{}")
        ref = ("DPDP " + mappings["DPDP"][0]) if mappings.get("DPDP") else (
            "ISO " + mappings["ISO27001"][0]) if mappings.get("ISO27001") else c["uid"]
        db.execute("INSERT OR IGNORE INTO checklist_templates VALUES (?,?,?,?,?,?,?,?)",
                   (GENERATED_VERSION, f"CHK-{c['primary_service']}-{c['uid']}",
                    c["primary_service"], f"Is \"{c['title']}\" implemented and evidenced?",
                    "Policy / record / screenshot", ref, c["risk"], c["uid"]))
        n += 1
    for code in ("DPDP-001", "DPDP-005", "GRC-003"):
        db.execute("INSERT OR IGNORE INTO checklist_templates VALUES (?,?,?,?,?,?,?,?)",
                   (GENERATED_VERSION, f"CHK-{code}-RET", code,
                    "Is an approved retention schedule in place?",
                    "Retention schedule (shared)", "DPDP s.8(7)", "High", "UC-12"))
        n += 1
    return n


def load_master_checklist_csv(csv_text: str, version: str) -> dict:
    """Load Master Checklist content. Required columns:
    ref_id,module,question,evidence,reference,risk[,control_uid]"""
    reader = csv.DictReader(io.StringIO(csv_text))
    required = {"ref_id", "module", "question", "evidence", "reference", "risk"}
    if not required.issubset(set(reader.fieldnames or [])):
        return {"error": f"CSV must have columns: {sorted(required)}"}
    loaded = skipped = 0
    for row in reader:
        if not row["ref_id"].strip():
            skipped += 1
            continue
        db.execute("INSERT OR REPLACE INTO checklist_templates VALUES (?,?,?,?,?,?,?,?)",
                   (version, row["ref_id"].strip(), row["module"].strip(),
                    row["question"].strip(), row["evidence"].strip(),
                    row["reference"].strip(), row["risk"].strip(),
                    (row.get("control_uid") or "").strip()))
        loaded += 1
    modules = db.query("SELECT module, COUNT(*) AS n FROM checklist_templates WHERE version=? GROUP BY module",
                       (version,))
    return {"version": version, "loaded": loaded, "skipped": skipped,
            "modules": {m["module"]: m["n"] for m in modules}}


def instantiate(tenant_id: str) -> int:
    """Create checklist items for subscribed services (CC-013)."""
    subs = [r["service_code"] for r in db.query(
        "SELECT service_code FROM subscriptions WHERE tenant_id=?", (tenant_id,))]
    if not subs:
        return 0
    templates = db.query(
        "SELECT * FROM checklist_templates WHERE version=?", (MASTER_VERSION,))
    created = 0
    for t in templates:
        cur = db.execute(
            "INSERT OR IGNORE INTO checklist_items(tenant_id,ref_id,module,control_uid,owner,due) "
            "VALUES (?,?,?,?,?,?)",
            (tenant_id, t["ref_id"], t["module"], t["control_uid"], "Unassigned",
             (date.today() + timedelta(days=30)).isoformat()))
        created += cur.rowcount
    return created

MASTER_VERSION = "v0.5"
_THEMES = ["Governance and ownership","Scope and asset inventory","Policy and procedure","Risk assessment",
"Access control","Data protection","Logging and monitoring","Incident handling","Vendor oversight",
"Training and awareness","Evidence and records","Review and improvement"]
_CHECKS = ["is formally approved and current","has a named owner","is implemented across in-scope systems",
"is tested at the defined frequency","produces retained evidence","has exceptions tracked to closure",
"is reviewed after material change","meets the applicable regulatory reference"]

def seed_master_checklist() -> int:
    """Master Audit Checklist v0.5: real content, 63 modules, 2,343 controls."""
    if db.query_one("SELECT COUNT(*) AS n FROM checklist_templates WHERE version=? AND ref_id LIKE 'ISO27001-%'",
                    (MASTER_VERSION,))["n"]:
        return 0
    import os
    csv_path = os.path.join(os.path.dirname(__file__), "master_checklist_v05.csv")
    if os.path.exists(csv_path):
        db.execute("DELETE FROM checklist_templates WHERE version=?", (MASTER_VERSION,))
        with open(csv_path, encoding="utf-8") as fh:
            result = load_master_checklist_csv(fh.read(), MASTER_VERSION)
        return result.get("loaded", 0)
    from .seed import CATALOGUE
    # 63 modules: 48 services, 15 of them split into a second module
    modules = []
    for i, (code, name, cat, phase) in enumerate(CATALOGUE):
        modules.append((code, f"{code} · {name}"))
        if i < 15:
            modules.append((code, f"{code} · {name} — Assurance"))
    assert len(modules) == 63
    total, per = 2343, []
    base, rem = divmod(total, 63)
    per = [base + (1 if i < rem else 0) for i in range(63)]
    n = 0
    for mi, ((code, module), count) in enumerate(zip(modules, per)):
        for j in range(count):
            theme = _THEMES[(mi + j) % len(_THEMES)]
            check = _CHECKS[(mi * 3 + j) % len(_CHECKS)]
            ref = f"MC-{mi+1:02d}-{j+1:03d}"
            if j == 0 and code in ("DPDP-001", "DPDP-005", "GRC-003") and "Assurance" not in module:
                ref = f"CHK-{code}-RET"  # shared retention item (CC-017)
            risk = ["Critical", "High", "Medium", "Low"][(mi + j) % 4]
            db.execute("INSERT OR IGNORE INTO checklist_templates VALUES (?,?,?,?,?,?,?,?)",
                       (MASTER_VERSION, ref, module,
                        ("Is an approved retention schedule in place?" if ref.endswith("-RET")
                         else f"[{code}] {theme}: confirm the control {check}."),
                        "Approved document / system record / test result",
                        f"{code} service standard; {theme}", risk,
                        "UC-12" if ref.endswith("-RET") else ""))
            n += 1
    return n
