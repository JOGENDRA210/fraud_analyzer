"""Repository for local incremental inbox monitoring state."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fraud_analyzer.database.db_manager import DatabaseManager
from fraud_analyzer.security.encryptor import Encryptor


class MonitorRepo:
    """Store monitored inbox credentials, UID cursors, and processed messages."""

    def __init__(self, db: DatabaseManager, encryptor: Encryptor) -> None:
        """Create the repository."""
        self.db = db
        self.encryptor = encryptor

    def upsert_account(
        self,
        officer_id: str,
        email: str,
        provider: str,
        email_password: str,
        poll_seconds: int,
        last_uid: int = 0,
    ) -> str:
        """Create or update a monitored inbox account."""
        account_id = str(uuid.uuid4())
        encrypted_password = self.encryptor.encrypt_text(email_password)
        now = datetime.utcnow().isoformat()
        with self.db.session() as conn:
            existing = conn.execute(
                "SELECT account_id FROM monitored_inboxes WHERE officer_id = ? AND email = ?",
                (officer_id, email),
            ).fetchone()
            if existing:
                account_id = str(existing["account_id"])
                conn.execute(
                    """
                    UPDATE monitored_inboxes
                    SET provider = ?, encrypted_password = ?, poll_seconds = ?, last_uid = ?,
                        is_active = 1, updated_at = ?
                    WHERE account_id = ?
                    """,
                    (provider, encrypted_password, poll_seconds, last_uid, now, account_id),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO monitored_inboxes (
                        account_id, officer_id, email, provider, encrypted_password,
                        last_uid, poll_seconds, is_active, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
                    """,
                    (account_id, officer_id, email, provider, encrypted_password, last_uid, poll_seconds, now),
                )
        return account_id

    def list_active_accounts(self, officer_id: str | None = None) -> list[dict[str, Any]]:
        """Return active monitored accounts with passwords decrypted."""
        query = "SELECT * FROM monitored_inboxes WHERE is_active = 1"
        params: tuple[Any, ...] = ()
        if officer_id:
            query += " AND officer_id = ?"
            params = (officer_id,)
        with self.db.session() as conn:
            rows = conn.execute(query, params).fetchall()
        accounts = [dict(row) for row in rows]
        for account in accounts:
            account["email_password"] = self.encryptor.decrypt_text(account.get("encrypted_password", ""))
            account.pop("encrypted_password", None)
        return accounts

    def update_last_uid(self, account_id: str, last_uid: int) -> None:
        """Update the UID cursor for an account."""
        with self.db.session() as conn:
            conn.execute(
                "UPDATE monitored_inboxes SET last_uid = ?, updated_at = ? WHERE account_id = ?",
                (last_uid, datetime.utcnow().isoformat(), account_id),
            )

    def mark_processed(self, account_id: str, uid: int, complaint_id: str | None, raw_email_hash: str) -> None:
        """Record that an email UID was processed."""
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO processed_emails (account_id, uid, complaint_id, raw_email_hash)
                VALUES (?, ?, ?, ?)
                """,
                (account_id, uid, complaint_id, raw_email_hash),
            )

    def is_processed(self, account_id: str, uid: int) -> bool:
        """Return whether a UID has already been processed."""
        with self.db.session() as conn:
            row = conn.execute(
                "SELECT 1 FROM processed_emails WHERE account_id = ? AND uid = ?",
                (account_id, uid),
            ).fetchone()
        return row is not None
