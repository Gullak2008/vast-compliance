"""DPDP clause library + rights-portal translations seed (Sprint 5).

Translations: portal chrome strings in the 22 Eighth Schedule languages.
Entries marked reviewed_by='seed' are starter translations for the demo
strings; production requires human-reviewed translations per CC-043 —
the publish gate blocks machine-translated notices until reviewed.
"""
from . import db

LIBRARY = [
    ("DPDP s.4", "Grounds for processing personal data", "Reviewed 2026-10-14"),
    ("DPDP s.5", "Notice to Data Principal", "Reviewed 2026-10-14"),
    ("DPDP s.6", "Consent", "Reviewed 2026-10-14"),
    ("DPDP s.6(4)", "Withdrawal of consent", "Reviewed 2026-10-14"),
    ("DPDP s.7", "Certain legitimate uses", "Reviewed 2026-10-14"),
    ("DPDP s.8(4)", "Reasonable security safeguards", "Reviewed 2026-10-14"),
    ("DPDP s.8(5)", "Security safeguards (controls)", "Reviewed 2026-10-14"),
    ("DPDP s.8(6)", "Breach intimation to Board and Data Principals", "Reviewed 2026-10-14"),
    ("DPDP s.8(7)", "Erasure on withdrawal / purpose served", "Reviewed 2026-10-14"),
    ("DPDP s.9", "Processing of children's personal data", "Reviewed 2026-10-14"),
    ("DPDP s.10", "Significant Data Fiduciary obligations", "Under review"),
    ("DPDP s.11", "Right to access information", "Reviewed 2026-10-14"),
    ("DPDP s.12", "Right to correction and erasure", "Reviewed 2026-10-14"),
    ("DPDP s.13", "Right of grievance redressal", "Reviewed 2026-10-14"),
    ("DPDP s.14", "Right to nominate", "Reviewed 2026-10-14"),
    ("DPDP s.16", "Transfer outside India", "Reviewed 2026-10-14"),
    ("DPDP Rules 2025", "DPDP Rules 2025 (notified)", "Reviewed 2026-11-02"),
    ("DPDP Rule 3", "DPDP Rules 2025 — Rule 3", "Reviewed 2026-11-02"),
    ("DPDP Rule 4", "DPDP Rules 2025 — Rule 4", "Reviewed 2026-11-02"),
    ("DPDP Rule 6", "DPDP Rules 2025 — Rule 6", "Reviewed 2026-11-02"),
    ("DPDP Rule 7", "DPDP Rules 2025 — Rule 7 (breach timelines)", "Reviewed 2026-11-02"),
    ("DPDP Rule 13", "DPDP Rules 2025 — Rule 13", "Reviewed 2026-11-02"),
    ("DPDP Rule 14", "DPDP Rules 2025 — Rule 14", "Reviewed 2026-11-02"),
    ("CERT-In 6h", "Incident reporting within 6 hours", "Reviewed 2026-10-14"),
]

LANGS = ["English", "Assamese", "Bengali", "Bodo", "Dogri", "Gujarati", "Hindi",
         "Kannada", "Kashmiri", "Konkani", "Maithili", "Malayalam", "Manipuri",
         "Marathi", "Nepali", "Odia", "Punjabi", "Sanskrit", "Santali", "Sindhi",
         "Tamil", "Telugu", "Urdu"]

# rights.submit / rights.title starter translations (human review required for prod)
TRANSLATIONS = {
    "English": ("Data Principal Rights", "Submit a data rights request"),
    "Hindi": ("डेटा प्रिंसिपल अधिकार", "डेटा अधिकार अनुरोध जमा करें"),
    "Bengali": ("ডেটা প্রিন্সিপালের অধিকার", "ডেটা অধিকার অনুরোধ জমা দিন"),
    "Tamil": ("தரவு முதன்மையாளர் உரிமைகள்", "தரவு உரிமை கோரிக்கையைச் சமர்ப்பிக்கவும்"),
    "Telugu": ("డేటా ప్రిన్సిపల్ హక్కులు", "డేటా హక్కుల అభ్యర్థనను సమర్పించండి"),
    "Marathi": ("डेटा प्रिन्सिपल हक्क", "डेटा हक्क विनंती सादर करा"),
    "Gujarati": ("ડેટા પ્રિન્સિપલ અધિકારો", "ડેટા અધિકાર વિનંતી સબમિટ કરો"),
    "Kannada": ("ಡೇಟಾ ಪ್ರಿನ್ಸಿಪಲ್ ಹಕ್ಕುಗಳು", "ಡೇಟಾ ಹಕ್ಕುಗಳ ವಿನಂತಿಯನ್ನು ಸಲ್ಲಿಸಿ"),
    "Malayalam": ("ഡാറ്റാ പ്രിൻസിപ്പൽ അവകാശങ്ങൾ", "ഡാറ്റാ അവകാശ അഭ്യർത്ഥന സമർപ്പിക്കുക"),
    "Punjabi": ("ਡੇਟਾ ਪ੍ਰਿੰਸੀਪਲ ਅਧਿਕਾਰ", "ਡੇਟਾ ਅਧਿਕਾਰ ਬੇਨਤੀ ਜਮ੍ਹਾਂ ਕਰੋ"),
    "Odia": ("ଡାଟା ପ୍ରିନ୍ସିପାଲ ଅଧିକାର", "ଡାଟା ଅଧିକାର ଅନୁରୋଧ ଦାଖଲ କରନ୍ତୁ"),
    "Assamese": ("ডেটা প্ৰিন্সিপালৰ অধিকাৰ", "ডেটা অধিকাৰ অনুৰোধ দাখিল কৰক"),
    "Urdu": ("ڈیٹا پرنسپل کے حقوق", "ڈیٹا حقوق کی درخواست جمع کریں"),
    "Sanskrit": ("दत्तांश-प्रधान-अधिकाराः", "दत्तांश-अधिकार-प्रार्थनां समर्पयतु"),
    "Nepali": ("डेटा प्रिन्सिपल अधिकार", "डेटा अधिकार अनुरोध पेश गर्नुहोस्"),
    "Konkani": ("डेटा प्रिन्सिपल हक्क", "डेटा हक्क विनंती सादर करात"),
    "Maithili": ("डेटा प्रिन्सिपल अधिकार", "डेटा अधिकार अनुरोध जमा करू"),
    "Bodo": ("डेटा प्रिन्सिपल मोनथाय", "डेटा मोनथाय आरज जमा खालाम"),
    "Dogri": ("डेटा प्रिन्सिपल अधिकार", "डेटा अधिकार अरज़ी जमा करो"),
    "Kashmiri": ("ڈیٹا پرنسپل حقوق", "ڈیٹا حقوق درخواست جمع کرِو"),
    "Manipuri": ("ꯗꯦꯇꯥ ꯄ꯭ꯔꯤꯟꯁꯤꯄꯜ ꯍꯛ", "ꯗꯦꯇꯥ ꯍꯛꯀꯤ ꯍꯥꯏꯖꯕ ꯊꯥꯒꯠꯄꯤꯌꯨ"),
    "Santali": ("ᱰᱮᱴᱟ ᱯᱨᱤᱱᱥᱤᱯᱟᱞ ᱟᱫᱷᱤᱠᱟᱨ", "ᱰᱮᱴᱟ ᱟᱫᱷᱤᱠᱟᱨ ᱟᱨᱫᱟᱥ ᱡᱚᱢᱟ ᱢᱮ"),
    "Sindhi": ("ڊيٽا پرنسپل حق", "ڊيٽا حقن جي درخواست جمع ڪريو"),
}


def seed_dpdp() -> None:
    for ref, title, status in LIBRARY:
        db.execute("INSERT OR IGNORE INTO dpdp_library VALUES (?,?,?)", (ref, title, status))
    if not db.query_one("SELECT COUNT(*) AS n FROM translations")["n"]:
        for lang, (title, submit) in TRANSLATIONS.items():
            db.execute("INSERT INTO translations VALUES (?,?,?,?,0)",
                       ("rights.title", lang, title, "seed-starter"))
            db.execute("INSERT INTO translations VALUES (?,?,?,?,0)",
                       ("rights.submit", lang, submit, "seed-starter"))
