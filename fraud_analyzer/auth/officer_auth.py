"""Officer login, TOTP verification, lockout, and session creation."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import bcrypt
import pyotp

from fraud_analyzer.auth.session_manager import SessionManager
from fraud_analyzer.config.config import LOCKOUT_FAILED_ATTEMPTS, LOCKOUT_MINUTES
from fraud_analyzer.database.officer_repo import OfficerRepo
from fraud_analyzer.exceptions import AuthError
from fraud_analyzer.security.audit_logger import AuditLogger
from fraud_analyzer.security.input_validator import sanitize_identifier


class OfficerAuth:
    """Authenticate officers and establish secure sessions."""

    def __init__(self, repo: OfficerRepo, sessions: SessionManager, audit: AuditLogger) -> None:
        """Create the authentication service."""
        self.repo = repo
        self.sessions = sessions
        self.audit = audit

    def login(self, officer_id: str, password: str, totp_code: str) -> dict[str, Any]:
        """Validate credentials, TOTP, lockout state, and return session data."""
        officer_id_clean = sanitize_identifier(officer_id)
        officer = self.repo.get(officer_id_clean)
        if not officer:
            self.audit.log(officer_id_clean, "login_failed", {"reason": "unknown_officer"})
            raise AuthError("Invalid login")
        locked_until = officer.get("locked_until")
        if locked_until and datetime.fromisoformat(locked_until) > datetime.utcnow():
            self.audit.log(officer_id_clean, "login_blocked", {"reason": "account_locked"})
            raise AuthError(f"Account locked until {locked_until}")
        password_ok = bcrypt.checkpw(password.encode("utf-8"), officer["password_hash"].encode("utf-8"))
        totp_ok = pyotp.TOTP(officer["totp_secret"]).verify(totp_code, valid_window=1)
        if not password_ok or not totp_ok:
            failed_attempts = int(officer.get("failed_attempts") or 0) + 1
            locked_value = None
            if failed_attempts >= LOCKOUT_FAILED_ATTEMPTS:
                locked_value = (datetime.utcnow() + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
            self.repo.increment_failed_attempts(officer_id_clean, locked_value)
            self.audit.log(
                officer_id_clean,
                "login_failed",
                {"failed_attempts": failed_attempts, "locked": bool(locked_value)},
            )
            raise AuthError("Invalid login")
        self.repo.reset_login_state(officer_id_clean)
        session_id = self.sessions.create_session(officer_id_clean)
        self.audit.log(officer_id_clean, "login_success", {"result": "success"}, session_id=session_id)
        return {"session_id": session_id, "officer": officer}
