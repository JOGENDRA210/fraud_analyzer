"""Database storage for audit events."""

from __future__ import annotations

import json
from typing import Any

from fraud_analyzer.database.db_manager import DatabaseManager


class AuditRepo:
    """Persist audit log metadata inside the encrypted database."""

    def __init__(self, db: DatabaseManager) -> None:
        """Create the repository."""
        self.db = db

    def insert(self, entry: dict[str, Any]) -> None:
        """Insert one audit event."""
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    timestamp, officer_id, action, details, ip_address, session_id, hmac_signature
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.get("timestamp"),
                    entry.get("officer_id"),
                    entry.get("action"),
                    json.dumps(entry.get("details", {}), ensure_ascii=True),
                    entry.get("ip_address"),
                    entry.get("session_id"),
                    entry.get("hmac_signature"),
                ),
            )

