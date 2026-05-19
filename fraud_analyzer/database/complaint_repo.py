"""Complaint persistence operations."""

from __future__ import annotations

import uuid
from typing import Any

from fraud_analyzer.database.db_manager import DatabaseManager
from fraud_analyzer.security.encryptor import Encryptor


SENSITIVE_FIELDS = {"bank_account_no", "sim_number_blocked"}


class ComplaintRepo:
    """CRUD operations for fraud complaints."""

    def __init__(self, db: DatabaseManager, encryptor: Encryptor) -> None:
        """Create the repository."""
        self.db = db
        self.encryptor = encryptor

    def create_case_for_complaint(self, officer_id: str, complaint: dict[str, Any]) -> str:
        """Create a case shell for an incoming complaint."""
        case_id = str(uuid.uuid4())
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO cases (case_id, officer_id, victim_name, victim_email, victim_phone, date_opened)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    officer_id,
                    complaint.get("complainant_name", ""),
                    complaint.get("complainant_email", ""),
                    complaint.get("fraudster_phone", ""),
                    complaint.get("date_received", ""),
                ),
            )
        return case_id

    def insert(self, complaint: dict[str, Any]) -> str:
        """Insert a complaint and return its ID."""
        complaint_id = complaint.get("complaint_id") or str(uuid.uuid4())
        payload = dict(complaint)
        for field in SENSITIVE_FIELDS:
            payload[field] = self.encryptor.encrypt_text(payload.get(field, ""))
        columns = [
            "complaint_id", "case_id", "date_received", "complainant_email",
            "complainant_name", "subject", "fraud_type", "date_of_fraud",
            "bank_account_no", "upi_id", "fraudster_phone", "amount_lost",
            "bank_name", "transaction_id", "account_frozen", "frozen_by",
            "date_of_freeze", "freeze_ref_no", "sim_blocked", "telecom_operator",
            "sim_number_blocked", "amount_frozen", "complainants_plea",
            "key_evidence", "severity", "raw_email_hash",
        ]
        values = [complaint_id if col == "complaint_id" else payload.get(col, "") for col in columns]
        placeholders = ",".join("?" for _ in columns)
        with self.db.session() as conn:
            conn.execute(f"INSERT INTO complaints ({','.join(columns)}) VALUES ({placeholders})", values)
        return complaint_id

    def list_all(self) -> list[dict[str, Any]]:
        """Return all complaints with sensitive fields decrypted."""
        with self.db.session() as conn:
            rows = conn.execute("SELECT * FROM complaints ORDER BY date_received DESC").fetchall()
        complaints = [dict(row) for row in rows]
        for complaint in complaints:
            for field in SENSITIVE_FIELDS:
                complaint[field] = self.encryptor.decrypt_text(complaint.get(field, ""))
        return complaints

    def mark_report_generated(self, complaint_ids: list[str]) -> None:
        """Mark complaints as included in a report."""
        if not complaint_ids:
            return
        with self.db.session() as conn:
            conn.executemany(
                "UPDATE complaints SET report_generated = 1 WHERE complaint_id = ?",
                [(complaint_id,) for complaint_id in complaint_ids],
            )

