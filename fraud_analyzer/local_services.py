"""Shared service construction for non-Streamlit local tools."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fraud_analyzer.config.config import BASE_DIR, DB_PATH
from fraud_analyzer.database.audit_repo import AuditRepo
from fraud_analyzer.database.complaint_repo import ComplaintRepo
from fraud_analyzer.database.db_manager import DatabaseManager
from fraud_analyzer.database.monitor_repo import MonitorRepo
from fraud_analyzer.database.officer_repo import OfficerRepo
from fraud_analyzer.database.report_repo import ReportRepo
from fraud_analyzer.security.audit_logger import AuditLogger
from fraud_analyzer.security.encryptor import Encryptor, derive_key, get_or_create_app_secret


def build_services(master_password: str) -> dict[str, Any]:
    """Build local services using the officer's master password for the database key."""
    salt_path = BASE_DIR / "data" / "db_salt.bin"
    salt_path.parent.mkdir(parents=True, exist_ok=True)
    if salt_path.exists():
        salt = salt_path.read_bytes()
    else:
        salt = os.urandom(16)
        salt_path.write_bytes(salt)
    db_key = derive_key(master_password, salt).decode("utf-8")
    db = DatabaseManager(DB_PATH, db_key)
    db.initialize()
    app_secret = get_or_create_app_secret(BASE_DIR / "config" / ".app_secret")
    encryptor = Encryptor(app_secret)
    officer_repo = OfficerRepo(db, encryptor)
    return {
        "db": db,
        "encryptor": encryptor,
        "officer_repo": officer_repo,
        "complaint_repo": ComplaintRepo(db, encryptor),
        "monitor_repo": MonitorRepo(db, encryptor),
        "report_repo": ReportRepo(db),
        "audit_repo": AuditRepo(db),
        "audit_logger": AuditLogger(app_secret),
    }

