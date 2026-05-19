"""Officer registration workflow."""

from __future__ import annotations

import bcrypt
import pyotp

from fraud_analyzer.database.officer_repo import OfficerRepo
from fraud_analyzer.exceptions import AuthError
from fraud_analyzer.security.input_validator import sanitize_identifier, sanitize_text, validate_email


class OfficerRegistry:
    """Create and look up registered officers."""

    def __init__(self, repo: OfficerRepo) -> None:
        """Create the registry."""
        self.repo = repo

    def register(
        self,
        officer_id: str,
        full_name: str,
        rank: str,
        station: str,
        email: str,
        password: str,
    ) -> tuple[str, str]:
        """Register an officer and return TOTP secret plus provisioning URI."""
        officer_id_clean = sanitize_identifier(officer_id)
        if not officer_id_clean or len(password) < 10:
            raise AuthError("Officer ID and a 10+ character password are required")
        if not validate_email(email):
            raise AuthError("A valid official email is required")
        if self.repo.get(officer_id_clean):
            raise AuthError("Officer ID is already registered")
        secret = pyotp.random_base32()
        password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        self.repo.create(
            {
                "officer_id": officer_id_clean,
                "full_name": sanitize_text(full_name, 120),
                "rank": sanitize_text(rank, 80),
                "station": sanitize_text(station, 120),
                "email": email.strip().lower(),
                "password_hash": password_hash,
                "totp_secret": secret,
            }
        )
        uri = pyotp.totp.TOTP(secret).provisioning_uri(
            name=email.strip().lower(),
            issuer_name="Cyber Crime Fraud Analyzer",
        )
        return secret, uri

