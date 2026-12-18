"""UCL controls seed (35) extracted from the approved demo build."""
import json

from . import db

CONTROLS = [
    ("UC-01", 'Information security and privacy policies', "Organisational", "High", "GRC-006", ['GRC-003'], {'ISO27001': ['A.5.1'], 'DPDP': ['s.8(4)'], 'SOC2': ['CC1.1'], 'GDPR': ['Art.24'], 'NIST': ['GV.PO-01'], 'ISO27701': ['5.2.1']}),
    ("UC-02", 'Roles, responsibilities, DPO and grievance contact', "Organisational", "High", "DPDP-008", ['GRC-009'], {'ISO27001': ['A.5.2', 'A.5.3'], 'DPDP': ['s.8(9)', 's.8(10)', 's.10'], 'SOC2': ['CC1.3'], 'GDPR': ['Art.37'], 'NIST': ['GV.RR-02'], 'ISO27701': ['5.2.2']}),
    ("UC-03", 'Information asset and personal-data inventory', "Organisational", "High", "DPDP-002", ['GRC-003'], {'ISO27001': ['A.5.9', 'A.5.12'], 'DPDP': ['s.8(1)'], 'SOC2': ['CC6.1'], 'GDPR': ['Art.30'], 'NIST': ['ID.AM-01'], 'ISO27701': ['7.2.8']}),
    ("UC-04", 'Risk assessment, treatment and DPIA', "Organisational", "High", "GRC-001", ['DPDP-003'], {'ISO27001': ['Cl.6.1.2', 'Cl.8.2'], 'DPDP': ['s.10 (DPIA)'], 'SOC2': ['CC3.2'], 'GDPR': ['Art.35'], 'NIST': ['ID.RA-01'], 'ISO27701': ['5.4.1']}),
    ("UC-05", 'Supplier and Data Processor management', "Organisational", "High", "GRC-007", ['DPDP-007'], {'ISO27001': ['A.5.19–5.22'], 'DPDP': ['s.8(2)'], 'SOC2': ['CC9.2'], 'GDPR': ['Art.28'], 'NIST': ['GV.SC-06'], 'ISO27701': ['7.2.6']}),
    ("UC-06", 'Compliance monitoring and internal audit', "Organisational", "Medium", "GRC-005", ['DPDP-001'], {'ISO27001': ['A.5.35', 'A.5.36', 'Cl.9.2'], 'DPDP': ['s.10'], 'SOC2': ['CC4.1'], 'GDPR': ['Art.32(1)(d)'], 'NIST': ['GV.OV-03'], 'ISO27701': ['5.7.2']}),
    ("UC-07", 'Data retention and erasure', "Privacy", "High", "DPDP-005", ['DPDP-002'], {'ISO27001': ['A.5.33', 'A.8.10'], 'DPDP': ['s.8(7)', 'Rule 8'], 'GDPR': ['Art.5(1)(e)'], 'ISO27701': ['7.4.7']}),
    ("UC-08", 'Business continuity and ICT readiness', "Organisational", "Medium", "SPC-002", ['SPC-003'], {'ISO27001': ['A.5.29', 'A.5.30'], 'SOC2': ['A1.2'], 'NIST': ['RC.RP-01']}),
    ("UC-09", 'Incident management and breach response procedure', "Organisational", "Critical", "SOC-006", ['GRC-004'], {'ISO27001': ['A.5.24–5.28'], 'DPDP': ['s.8(6)'], 'SOC2': ['CC7.4'], 'GDPR': ['Art.33'], 'NIST': ['RS.MA-01'], 'CERTIN': ['CI-1', 'CI-8'], 'RBI': ['Cyber-IR']}),
    ("UC-10", 'Screening, terms of employment and confidentiality', "People", "Medium", "GRC-004", ['GRC-006'], {'ISO27001': ['A.6.1', 'A.6.2', 'A.6.6'], 'SOC2': ['CC1.4'], 'NIST': ['PR.AT-01']}),
    ("UC-11", 'Notice and consent collection', "Privacy", "Critical", "DPDP-004", ['DPDP-001'], {'ISO27001': ['A.5.34'], 'DPDP': ['s.5', 's.6', 'Rule 3'], 'GDPR': ['Art.7', 'Art.13'], 'ISO27701': ['7.2.3']}),
    ("UC-12", 'Data Principal rights (access, correction, erasure, grievance, nomination)', "Privacy", "High", "DPDP-006", ['DPDP-008'], {'ISO27001': ['A.5.34'], 'DPDP': ['s.11–s.14', 'Rule 14'], 'GDPR': ['Art.12–22'], 'ISO27701': ['7.3.1']}),
    ("UC-13", 'Physical security perimeters, entry and secure areas', "Physical", "Medium", "GRC-004", [], {'ISO27001': ['A.7.1', 'A.7.2', 'A.7.6'], 'SOC2': ['CC6.4']}),
    ("UC-14", 'Personal data breach intimation (Board and Data Principals)', "Privacy", "Critical", "DPDP-008", ['SOC-006'], {'ISO27001': ['A.5.24', 'A.5.26', 'A.5.34'], 'DPDP': ['s.8(6)', 'Rule 7'], 'GDPR': ['Art.33', 'Art.34'], 'ISO27701': ['7.2.5']}),
    ("UC-15", 'Identity, access and privileged access management', "Technological", "Critical", "GRC-004", ['CLD-002'], {'ISO27001': ['A.5.15', 'A.5.18', 'A.8.2'], 'DPDP': ['s.8(5)'], 'SOC2': ['CC6.1', 'CC6.2'], 'NIST': ['PR.AA-05'], 'RBI': ['IAM-1']}),
    ("UC-16", 'Security awareness training', "People", "High", "TRN-001", ['TRN-002'], {'ISO27001': ['A.6.3'], 'DPDP': ['s.8(4)–(5)'], 'SOC2': ['CC2.2'], 'NIST': ['PR.AT-01'], 'RBI': ['Staff-Trn']}),
    ("UC-17", 'DPDP / privacy awareness training', "People", "High", "TRN-004", ['DPDP-008'], {'ISO27001': ['A.6.3'], 'DPDP': ['s.8(4)–(5)'], 'ISO27701': ['5.5.3'], 'GDPR': ['Art.39(1)(b)']}),
    ("UC-18", 'Disciplinary process and leaver responsibilities', "People", "Low", "GRC-006", ['GRC-004'], {'ISO27001': ['A.6.4', 'A.6.5'], 'SOC2': ['CC1.5']}),
    ("UC-19", 'Storage media and secure disposal of equipment', "Physical", "Medium", "GRC-004", ['DPDP-005'], {'ISO27001': ['A.7.10', 'A.7.14'], 'DPDP': ['s.8(7)'], 'SOC2': ['CC6.5'], 'NIST': ['PR.DS-01']}),
    ("UC-20", 'Consent withdrawal and consent managers', "Privacy", "High", "DPDP-004", ['DPDP-006'], {'ISO27001': ['A.5.34'], 'DPDP': ['s.6(4)–(9)', 'Rule 4'], 'GDPR': ['Art.7(3)'], 'ISO27701': ['7.2.4']}),
    ("UC-21", 'Secure authentication and MFA', "Technological", "Critical", "GRC-004", ['CYB-005'], {'ISO27001': ['A.8.5'], 'DPDP': ['s.8(5)'], 'SOC2': ['CC6.1'], 'NIST': ['PR.AA-03'], 'RBI': ['MFA-1']}),
    ("UC-22", 'Endpoint and malware protection', "Technological", "High", "SOC-001", ['CYB-005'], {'ISO27001': ['A.8.1', 'A.8.7'], 'DPDP': ['s.8(5)'], 'SOC2': ['CC6.8'], 'NIST': ['PR.PS-01']}),
    ("UC-23", 'Vulnerability and patch management', "Technological", "Critical", "CYB-001", ['CYB-002'], {'ISO27001': ['A.8.8'], 'DPDP': ['s.8(5)'], 'SOC2': ['CC7.1'], 'NIST': ['ID.RA-01'], 'CERTIN': ['CI-1'], 'RBI': ['VAPT-1']}),
    ("UC-24", 'Logging and monitoring (incl. CERT-In 180-day retention)', "Technological", "Critical", "SOC-002", ['SOC-003'], {'ISO27001': ['A.8.15', 'A.8.16'], 'DPDP': ['s.8(5)', 'Rule 6'], 'SOC2': ['CC7.2'], 'CERTIN': ['CI-4'], 'RBI': ['Log-180']}),
    ("UC-25", 'Backup and restore', "Technological", "High", "SPC-003", ['SPC-001'], {'ISO27001': ['A.8.13'], 'DPDP': ['s.8(5)'], 'SOC2': ['A1.2'], 'NIST': ['PR.DS-11']}),
    ("UC-26", 'Encryption and key management', "Technological", "High", "GRC-004", ['CLD-001'], {'ISO27001': ['A.8.24'], 'DPDP': ['s.8(5)'], 'SOC2': ['CC6.7'], 'GDPR': ['Art.32'], 'NIST': ['PR.DS-01']}),
    ("UC-27", 'Network security and segmentation', "Technological", "High", "CYB-005", ['CYB-002'], {'ISO27001': ['A.8.20–8.22'], 'DPDP': ['s.8(5)'], 'SOC2': ['CC6.6'], 'NIST': ['PR.IR-01']}),
    ("UC-28", 'Secure development and change management', "Technological", "Medium", "APP-004", ['APP-001'], {'ISO27001': ['A.8.25–8.29', 'A.8.32'], 'DPDP': ['s.8(5)'], 'SOC2': ['CC8.1'], 'NIST': ['PR.PS-04']}),
    ("UC-29", 'Configuration management and hardening', "Technological", "Medium", "CYB-005", ['CLD-002'], {'ISO27001': ['A.8.9'], 'DPDP': ['s.8(5)'], 'SOC2': ['CC7.1'], 'NIST': ['PR.PS-02']}),
    ("UC-30", 'Clock synchronisation', "Technological", "Medium", "SOC-002", ['GRC-004'], {'ISO27001': ['A.8.17'], 'CERTIN': ['CI-3'], 'NIST': ['DE.CM-01']}),
    ("UC-31", 'Data leakage prevention and data masking', "Technological", "High", "GRC-004", ['DPDP-002'], {'ISO27001': ['A.8.11', 'A.8.12'], 'DPDP': ['s.8(5)'], 'SOC2': ['C1.1'], 'GDPR': ['Art.25']}),
    ("UC-32", "Children's personal data and verifiable parental consent", "Privacy", "High", "DPDP-004", ['DPDP-003'], {'ISO27001': ['A.5.34'], 'DPDP': ['s.9']}),
    ("UC-33", 'Purpose limitation, data minimisation and accuracy', "Privacy", "Medium", "DPDP-002", ['DPDP-003'], {'ISO27001': ['A.5.34'], 'DPDP': ['s.4', 's.6(1)', 's.8(3)'], 'GDPR': ['Art.5(1)(b)-(d)'], 'ISO27701': ['7.4.1']}),
    ("UC-34", 'Cross-border transfer of personal data', "Privacy", "Medium", "DPDP-007", ['DPDP-001'], {'ISO27001': ['A.5.14', 'A.5.34'], 'DPDP': ['s.16'], 'GDPR': ['Art.44–49'], 'ISO27701': ['7.5.1']}),
    ("UC-35", 'Significant Data Fiduciary obligations (where notified)', "Privacy", "High", "DPDP-008", ['DPDP-003'], {'ISO27001': ['A.5.34'], 'DPDP': ['s.10', 'Rule 13'], 'ISO27701': ['5.2.2']}),
]


def seed_controls() -> None:
    if db.query_one("SELECT COUNT(*) AS n FROM controls")["n"]:
        return
    for uid, title, domain, risk, primary, secondary, mappings in CONTROLS:
        db.execute("INSERT INTO controls VALUES (?,?,?,?,?,?,?)",
                   (uid, title, domain, risk, primary, json.dumps(secondary), json.dumps(mappings)))
