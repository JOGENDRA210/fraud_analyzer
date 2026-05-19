"""Officer persistence operations."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from fraud_analyzer.database.db_manager import DatabaseManager
from fraud_analyzer.security.encryptor import Encryptor


class OfficerRepo:
    """CRUD operations for officers."""

    def __init__(self, db: DatabaseManager, encryptor: Encryptor) -> None:
        """Create the repository."""
        self.db = db
        self.encryptor = encryptor

    def create(self, officer: dict[str, Any]) -> None:
        """Insert a new officer."""
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO officers (
                    officer_id, full_name, rank, station, email, password_hash, totp_secret
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    officer["officer_id"],
                    officer["full_name"],
                    officer.get("rank", ""),
                    officer.get("station", ""),
                    officer.get("email", ""),
                    officer["password_hash"],
                    self.encryptor.encrypt_text(officer["totp_secret"]),
                ),
            )

    def get(self, officer_id: str) -> Optional[dict[str, Any]]:
        """Fetch one officer by ID."""
        with self.db.session() as conn:
            row = conn.execute("SELECT * FROM officers WHERE officer_id = ?", (officer_id,)).fetchone()
        if not row:
            return None
        data = dict(row)
        data["totp_secret"] = self.encryptor.decrypt_text(data.get("totp_secret"))
        return data

    def get_by_email(self, email: str) -> Optional[dict[str, Any]]:
        """Fetch one officer by email."""
        with self.db.session() as conn:
            row = conn.execute("SELECT * FROM officers WHERE email = ?", (email,)).fetchone()
        if not row:
            return None
        data = dict(row)
        data["totp_secret"] = self.encryptor.decrypt_text(data.get("totp_secret"))
        return data

    def increment_failed_attempts(self, officer_id: str, locked_until: str | None) -> None:
        """Increment failed login count and optionally lock account."""
        with self.db.session() as conn:
            conn.execute(
                "UPDATE officers SET failed_attempts = failed_attempts + 1, locked_until = ? WHERE officer_id = ?",
                (locked_until, officer_id),
            )

    def reset_login_state(self, officer_id: str) -> None:
        """Clear failed attempt counters and set last login."""
        with self.db.session() as conn:
            conn.execute(
                "UPDATE officers SET failed_attempts = 0, locked_until = NULL, last_login = ? WHERE officer_id = ?",
                (datetime.utcnow().isoformat(), officer_id),
            )

