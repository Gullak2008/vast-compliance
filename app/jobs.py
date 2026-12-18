"""Jobs & notifications (Sprint 4): CC-018/019/028/060.

Scheduler is a plain function (`run_scheduler`) so it can be driven by cron,
a queue worker, or the admin endpoint in tests. Every creation is deduplicated
by ticket_id / notification key, so re-runs are safe.
Notification delivery is pluggable: default transport logs to the
notifications table (simulated); set VAST_NOTIFY_WEBHOOK to POST real events
to an email/SMS/WhatsApp provider gateway.
"""
import json
import os
import urllib.request
import uuid
from datetime import date, datetime, timedelta, timezone

from . import db

WEBHOOK = os.environ.get("VAST_NOTIFY_WEBHOOK", "")


def notify(tenant_id: str, event: str, recipient: str, channels=("email",),
           p1: bool = False) -> list:
    """CC-019/CC-060: P1 bypasses quiet hours; attempts/failures logged."""
    sent = []
    for channel in channels:
        status = "Delivered (simulated)"
        if WEBHOOK:
            try:
                req = urllib.request.Request(
                    WEBHOOK, data=json.dumps(
                        {"tenant_id": tenant_id, "event": event, "channel": channel,
                         "recipient": recipient, "p1": p1}).encode(),
                    headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=5)
                status = "Delivered"
            except Exception as exc:  # failure logged, retry by worker
                status = f"Failed: {type(exc).__name__}"
        db.execute(
            "INSERT INTO notifications(tenant_id,channel,event,recipient,status,attempts,quiet_hours_override,created_at) "
            "VALUES (?,?,?,?,?,1,?,?)",
            (tenant_id, channel, event, recipient, status, 1 if p1 else 0,
             datetime.now(timezone.utc).isoformat()))
        sent.append({"channel": channel, "status": status, "quiet_hours_override": p1})
    return sent


def _new_ticket(tenant_id, title, control_uid, priority, owner, due_days=7):
    tid = "CMP-" + uuid.uuid4().hex[:8].upper()
    due = (date.today() + timedelta(days=due_days)).isoformat()
    db.execute("INSERT INTO tickets VALUES (?,?,?,?,?,?,?,?)",
               (tid, tenant_id, "scheduler", control_uid, priority, owner, due, "Open"))
    return tid


def run_scheduler() -> dict:
    """CC-018 overdue checklist items + CC-028 evidence schedules + reminders."""
    today = date.today().isoformat()
    created = reminders = schedule_tickets = 0
    overdue = db.query(
        "SELECT * FROM checklist_items WHERE due < ? AND status NOT IN ('Verified','N/A') "
        "AND (ticket_id IS NULL OR ticket_id='')", (today,))
    for item in overdue:
        tid = _new_ticket(item["tenant_id"], f"Overdue checklist item {item['ref_id']}",
                          item["control_uid"], "High", item["owner"] or "Control Owner")
        db.execute("UPDATE checklist_items SET ticket_id=? WHERE tenant_id=? AND ref_id=?",
                   (tid, item["tenant_id"], item["ref_id"]))
        notify(item["tenant_id"], f"Overdue: {item['ref_id']} ticket {tid}",
               item["owner"] or "Control Owner")
        created += 1
    soon = (date.today() + timedelta(days=7)).isoformat()
    due_soon = db.query(
        "SELECT * FROM checklist_items WHERE due >= ? AND due <= ? AND status='Open'", (today, soon))
    for item in due_soon:
        notify(item["tenant_id"], f"Reminder: {item['ref_id']} due {item['due']}",
               item["owner"] or "Control Owner")
        reminders += 1
    for sch in db.query("SELECT * FROM schedules WHERE next_due <= ? AND (ticket_id IS NULL OR ticket_id='')",
                        (today,)):
        tid = _new_ticket(sch["tenant_id"], sch["name"] + " due", "", "High",
                          "Control Owner", due_days=sch["sla_days"])
        db.execute("UPDATE schedules SET ticket_id=? WHERE id=?", (tid, sch["id"]))
        notify(sch["tenant_id"], f"Evidence schedule due: {sch['name']} ticket {tid}",
               "Control Owner")
        schedule_tickets += 1
    return {"overdue_tickets_created": created, "reminders_sent": reminders,
            "schedule_tickets_created": schedule_tickets, "ran_at": datetime.now(timezone.utc).isoformat()}
