"""Fernet encryption, password-derived keys, and encrypted env helpers."""

from __future__ import annotations

import base64
import os
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from fraud_analyzer.config.config import PBKDF2_ITERATIONS


def generate_fernet_key() -> bytes:
    """Generate a fresh Fernet key."""
    return Fernet.generate_key()


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a Fernet-compatible key from a password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


class Encryptor:
    """Small wrapper around Fernet for column and file encryption."""

    def __init__(self, key: bytes) -> None:
        """Create an encryptor from a Fernet key."""
        self._fernet = Fernet(key)

    def encrypt_text(self, value: Optional[str]) -> str:
        """Encrypt a string value, preserving empty values."""
        if value in (None, ""):
            return ""
        return self._fernet.encrypt(str(value).encode("utf-8")).decode("utf-8")

    def decrypt_text(self, value: Optional[str]) -> str:
        """Decrypt a string value, returning an empty string on blank input."""
        if value in (None, ""):
            return ""
        try:
            return self._fernet.decrypt(str(value).encode("utf-8")).decode("utf-8")
        except InvalidToken:
            return ""

    def encrypt_file(self, source: Path, target: Path) -> None:
        """Encrypt a file with Fernet."""
        target.write_bytes(self._fernet.encrypt(source.read_bytes()))

    def decrypt_file(self, source: Path, target: Path) -> None:
        """Decrypt a file with Fernet."""
        target.write_bytes(self._fernet.decrypt(source.read_bytes()))


def get_or_create_app_secret(secret_path: Path) -> bytes:
    """Load or create the local application Fernet secret."""
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    if secret_path.exists():
        return secret_path.read_bytes().strip()
    key = generate_fernet_key()
    secret_path.write_bytes(key)
    return key


def load_encrypted_env(env_path: Path, env_key_path: Path) -> dict[str, str]:
    """Load key-value pairs from a Fernet encrypted .env file."""
    if not env_path.exists():
        return {}
    key = get_or_create_app_secret(env_key_path)
    encrypted = env_path.read_bytes()
    plaintext = Fernet(key).decrypt(encrypted).decode("utf-8")
    result: dict[str, str] = {}
    for line in plaintext.splitlines():
        if not line or line.lstrip().startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        result[name.strip()] = value.strip()
    return result


def create_report_password(length: int = 18) -> str:
    """Create a strong one-time report encryption password."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&"
    return "".join(alphabet[b % len(alphabet)] for b in os.urandom(length))

