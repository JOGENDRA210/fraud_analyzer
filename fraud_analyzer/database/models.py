"""SQL table definitions for the analyzer."""

OFFICERS_TABLE = """
CREATE TABLE IF NOT EXISTS officers (
    officer_id       TEXT PRIMARY KEY,
    full_name        TEXT NOT NULL,
    rank             TEXT,
    station          TEXT,
    email            TEXT UNIQUE,
    password_hash    TEXT NOT NULL,
    totp_secret      TEXT NOT NULL,
    role             TEXT DEFAULT 'officer',
    is_active        INTEGER DEFAULT 1,
    failed_attempts  INTEGER DEFAULT 0,
    locked_until     TIMESTAMP,
    created_at       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login       TIMESTAMP
);
"""

CASES_TABLE = """
CREATE TABLE IF NOT EXISTS cases (
    case_id          TEXT PRIMARY KEY,
    officer_id       TEXT,
    victim_name      TEXT,
    victim_email     TEXT,
    victim_phone     TEXT,
    date_opened      TIMESTAMP,
    status           TEXT DEFAULT 'Open',
    notes            TEXT,
    FOREIGN KEY (officer_id) REFERENCES officers(officer_id)
);
"""

COMPLAINTS_TABLE = """
CREATE TABLE IF NOT EXISTS complaints (
    complaint_id        TEXT PRIMARY KEY,
    case_id             TEXT,
    date_received       TIMESTAMP,
    complainant_email   TEXT,
    complainant_name    TEXT,
    subject             TEXT,
    fraud_type          TEXT,
    date_of_fraud       TEXT,
    bank_account_no     TEXT,
    upi_id              TEXT,
    fraudster_phone     TEXT,
    amount_lost         REAL,
    bank_name           TEXT,
    transaction_id      TEXT,
    account_frozen      TEXT,
    frozen_by           TEXT,
    date_of_freeze      TEXT,
    freeze_ref_no       TEXT,
    sim_blocked         TEXT,
    telecom_operator    TEXT,
    sim_number_blocked  TEXT,
    amount_frozen       REAL,
    complainants_plea   TEXT,
    key_evidence        TEXT,
    severity            TEXT,
    raw_email_hash      TEXT,
    report_generated    INTEGER DEFAULT 0,
    created_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);
"""

AUDIT_LOGS_TABLE = """
CREATE TABLE IF NOT EXISTS audit_logs (
    log_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp        TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    officer_id       TEXT,
    action           TEXT,
    details          TEXT,
    ip_address       TEXT,
    session_id       TEXT,
    hmac_signature   TEXT
);
"""

REPORTS_TABLE = """
CREATE TABLE IF NOT EXISTS reports (
    report_id        TEXT PRIMARY KEY,
    officer_id       TEXT,
    generated_at     TIMESTAMP,
    date_range_from  DATE,
    date_range_to    DATE,
    total_complaints INTEGER,
    file_name        TEXT,
    file_hash        TEXT,
    FOREIGN KEY (officer_id) REFERENCES officers(officer_id)
);
"""

SESSIONS_TABLE = """
CREATE TABLE IF NOT EXISTS sessions (
    session_id       TEXT PRIMARY KEY,
    officer_id       TEXT,
    started_at       TIMESTAMP,
    last_activity    TIMESTAMP,
    expires_at       TIMESTAMP,
    is_active        INTEGER DEFAULT 1,
    FOREIGN KEY (officer_id) REFERENCES officers(officer_id)
);
"""

MONITORED_INBOXES_TABLE = """
CREATE TABLE IF NOT EXISTS monitored_inboxes (
    account_id         TEXT PRIMARY KEY,
    officer_id         TEXT NOT NULL,
    email              TEXT NOT NULL,
    provider           TEXT NOT NULL,
    encrypted_password TEXT NOT NULL,
    last_uid           INTEGER DEFAULT 0,
    poll_seconds       INTEGER DEFAULT 60,
    is_active          INTEGER DEFAULT 1,
    created_at         TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at         TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(officer_id, email),
    FOREIGN KEY (officer_id) REFERENCES officers(officer_id)
);
"""

PROCESSED_EMAILS_TABLE = """
CREATE TABLE IF NOT EXISTS processed_emails (
    account_id       TEXT NOT NULL,
    uid              INTEGER NOT NULL,
    complaint_id     TEXT,
    raw_email_hash   TEXT NOT NULL,
    processed_at     TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (account_id, uid),
    FOREIGN KEY (account_id) REFERENCES monitored_inboxes(account_id),
    FOREIGN KEY (complaint_id) REFERENCES complaints(complaint_id)
);
"""

ALL_TABLES = [
    OFFICERS_TABLE,
    CASES_TABLE,
    COMPLAINTS_TABLE,
    AUDIT_LOGS_TABLE,
    REPORTS_TABLE,
    SESSIONS_TABLE,
    MONITORED_INBOXES_TABLE,
    PROCESSED_EMAILS_TABLE,
]
