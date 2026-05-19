"""Session token creation, validation, and cleanup."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from pathlib import Path

from fraud_analyzer.config.config import OUTPUT_DIR, SESSION_TIMEOUT_MINUTES
from fraud_analyzer.database.db_manager import DatabaseManager
from fraud_analyzer.exceptions import AuthError
from fraud_analyzer.security.memory_wiper import collect_garbage, overwrite_and_delete


class SessionManager:
    """Manage officer sessions in the encrypted database."""

    def __init__(self, db: DatabaseManager) -> None:
        """Create the session manager."""
        self.db = db

    def create_session(self, officer_id: str) -> str:
        """Invalidate prior sessions and create a fresh UUID4 session."""
        session_id = str(uuid.uuid4())
        now = datetime.utcnow()
        expires = now + timedelta(minutes=SESSION_TIMEOUT_MINUTES)
        with self.db.session() as conn:
            conn.execute("UPDATE sessions SET is_active = 0 WHERE officer_id = ?", (officer_id,))
            conn.execute(
                """
                INSERT INTO sessions (session_id, officer_id, started_at, last_activity, expires_at, is_active)
                VALUES (?, ?, ?, ?, ?, 1)
                """,
                (session_id, officer_id, now.isoformat(), now.isoformat(), expires.isoformat()),
            )
        return session_id

    def validate(self, session_id: str) -> dict[str, str]:
        """Validate and refresh a session, raising AuthError on failure."""
        now = datetime.utcnow()
        with self.db.session() as conn:
            row = conn.execute(
                "SELECT * FROM sessions WHERE session_id = ? AND is_active = 1",
                (session_id,),
            ).fetchone()
            if not row:
                raise AuthError("Session is not active")
            data = dict(row)
            expires = datetime.fromisoformat(data["expires_at"])
            if expires < now:
                conn.execute("UPDATE sessions SET is_active = 0 WHERE session_id = ?", (session_id,))
                raise AuthError("Session expired")
            new_expiry = now + timedelta(minutes=SESSION_TIMEOUT_MINUTES)
            conn.execute(
                "UPDATE sessions SET last_activity = ?, expires_at = ? WHERE session_id = ?",
                (now.isoformat(), new_expiry.isoformat(), session_id),
            )
        return {"session_id": session_id, "officer_id": data["officer_id"]}

    def end_session(self, session_id: str, temp_dir: Path = OUTPUT_DIR) -> None:
        """End a session and wipe temporary files."""
        with self.db.session() as conn:
            conn.execute("UPDATE sessions SET is_active = 0 WHERE session_id = ?", (session_id,))
        for path in temp_dir.glob("*.tmp"):
            overwrite_and_delete(path)
        collect_garbage()

