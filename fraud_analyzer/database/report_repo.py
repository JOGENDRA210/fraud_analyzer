"""Report tracking repository."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fraud_analyzer.database.db_manager import DatabaseManager


class ReportRepo:
    """Persist report generation records."""

    def __init__(self, db: DatabaseManager) -> None:
        """Create the repository."""
        self.db = db

    def insert(self, officer_id: str, metadata: dict[str, Any]) -> str:
        """Insert a report row and return report ID."""
        report_id = str(uuid.uuid4())
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO reports (
                    report_id, officer_id, generated_at, date_range_from, date_range_to,
                    total_complaints, file_name, file_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_id,
                    officer_id,
                    datetime.utcnow().isoformat(),
                    metadata.get("date_range_from"),
                    metadata.get("date_range_to"),
                    metadata.get("total_complaints", 0),
                    metadata.get("file_name"),
                    metadata.get("file_hash"),
                ),
            )
        return report_id
