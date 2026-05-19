"""Application constants and static configuration."""

from __future__ import annotations

from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / "data"
OUTPUT_DIR = BASE_DIR / "outputs"
LOG_DIR = BASE_DIR / "logs"
ENV_PATH = BASE_DIR / "config" / ".env"
DB_PATH = DATA_DIR / "fraud_db.db"
AUDIT_LOG_PATH = LOG_DIR / "audit.jsonl"

SESSION_TIMEOUT_MINUTES = 15
LOCKOUT_FAILED_ATTEMPTS = 3
LOCKOUT_MINUTES = 15
PBKDF2_ITERATIONS = 100_000

IMAP_SERVERS = {
    "Gmail": ("imap.gmail.com", 993),
    "Outlook": ("outlook.office365.com", 993),
    "Yahoo": ("imap.mail.yahoo.com", 993),
}

FRAUD_KEYWORDS = {
    "Banking Fraud": [
        "account blocked", "unauthorized transaction", "net banking", "phishing",
        "debit card", "credit card fraud", "bank alert", "account suspended",
        "wire transfer", "re-activate account",
    ],
    "OTP Fraud": [
        "otp", "one time password", "verification code", "share otp", "otp stolen",
        "enter otp", "authentication code", "2fa code", "sms code",
    ],
    "Job Fraud": [
        "work from home", "job offer", "registration fee", "fake job",
        "recruitment scam", "earn daily", "data entry job", "joining fee",
        "appointment letter",
    ],
    "Lottery Fraud": [
        "you have won", "lottery", "prize money", "claim reward", "lucky draw",
        "jackpot", "sweepstakes", "winning number", "cash prize",
    ],
    "Investment/Crypto Fraud": [
        "bitcoin", "crypto", "double your money", "guaranteed returns", "forex",
        "trading scam", "ponzi", "mlm", "nft", "trading bot", "high returns",
    ],
    "KYC Fraud": [
        "kyc", "aadhaar", "pan card", "identity verification", "document upload",
        "re-kyc", "kyc expired", "complete kyc", "submit documents",
    ],
    "Account Frozen Cases": [
        "account frozen", "account blocked by bank", "freeze order",
        "cybercrime notice", "unknowingly received money", "account seized",
        "funds frozen", "lien marked",
    ],
    "SIM Blocked Cases": [
        "sim blocked", "sim card blocked", "number blocked", "telecom block",
        "jio blocked", "airtel blocked", "sim deactivated", "mobile number suspended",
    ],
}

REPORT_SHEETS = [
    "Dashboard",
    "All Complaints",
    "Banking Fraud",
    "OTP Fraud",
    "Job Fraud",
    "Lottery Fraud",
    "Investment/Crypto Fraud",
    "KYC Fraud",
    "Account Frozen Cases",
    "SIM Blocked Cases",
    "Other/Unclassified",
]

REPORT_COLUMNS = [
    "Date Received",
    "Complainant Email",
    "Complainant Name",
    "Subject",
    "Fraud Type",
    "Date of Fraud",
    "Bank Account No.",
    "UPI ID",
    "Phone No. of Fraudster",
    "Amount Lost (Rs)",
    "Bank Name",
    "Transaction ID",
    "Account Frozen?",
    "Frozen By",
    "Date of Freeze",
    "Freeze Reference No.",
    "SIM Blocked?",
    "Telecom Operator",
    "SIM Number Blocked",
    "Amount Frozen (Rs)",
    "Complainant's Plea",
    "Key Evidence Snippet",
    "Severity",
]

NAVY = "1F3864"
HIGH_COLOR = "FFB3B3"
MEDIUM_COLOR = "FFE0B2"
LOW_COLOR = "C8E6C9"

