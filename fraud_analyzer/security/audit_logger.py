"""HMAC-signed JSON audit logger."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fraud_analyzer.config.config import AUDIT_LOG_PATH


class AuditLogger:
    """Write tamper-evident structured audit entries."""

    def __init__(self, secret: bytes, log_path: Path = AUDIT_LOG_PATH) -> None:
        """Create an audit logger."""
        self.secret = secret
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def sign(self, payload: dict[str, Any]) -> str:
        """Return the HMAC-SHA256 signature for a payload."""
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self.secret, body, hashlib.sha256).hexdigest()

    def log(
        self,
        officer_id: str,
        action: str,
        details: dict[str, Any],
        session_id: str = "",
        ip_address: str = "127.0.0.1",
    ) -> dict[str, Any]:
        """Append a signed audit event and return the entry."""
        safe_details = {k: v for k, v in details.items() if "password" not in k.lower() and "key" not in k.lower()}
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "officer_id": officer_id,
            "action": action,
            "details": safe_details,
            "ip_address": ip_address,
            "session_id": session_id,
        }
        payload["hmac_signature"] = self.sign(payload)
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=True) + "\n")
        return payload

    def verify_file(self) -> bool:
        """Verify all existing JSONL audit entries."""
        if not self.log_path.exists():
            return True
        with self.log_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                entry = json.loads(line)
                signature = entry.pop("hmac_signature", "")
                if not hmac.compare_digest(signature, self.sign(entry)):
                    return False
        return True
