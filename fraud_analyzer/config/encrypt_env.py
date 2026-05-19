"""Create the Fernet-encrypted .env file used by the application."""

from __future__ import annotations

import getpass
import sys
from pathlib import Path

if __package__ is None or __package__ == "":
    sys.path.append(str(Path(__file__).resolve().parents[2]))

from cryptography.fernet import Fernet

from fraud_analyzer.config.config import BASE_DIR, ENV_PATH
from fraud_analyzer.security.encryptor import get_or_create_app_secret


def main() -> None:
    """Prompt locally for the Claude API key and write encrypted config/.env."""
    key = getpass.getpass("Claude API key (input hidden): ").strip()
    if not key:
        raise SystemExit("No key entered")
    secret = get_or_create_app_secret(BASE_DIR / "config" / ".env_key")
    plaintext = f"ANTHROPIC_API_KEY={key}\n"
    ENV_PATH.write_bytes(Fernet(secret).encrypt(plaintext.encode("utf-8")))
    print(f"Encrypted API key written to {ENV_PATH}")


if __name__ == "__main__":
    main()

