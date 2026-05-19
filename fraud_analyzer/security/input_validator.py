"""Input validation and sanitization helpers."""

from __future__ import annotations

import re
from pathlib import Path


SAFE_TEXT_RE = re.compile(r"[^a-zA-Z0-9\s@._:/,+()#&'\"-]")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def sanitize_text(value: str, max_length: int = 5000) -> str:
    """Return a bounded text value with control and risky characters removed."""
    cleaned = SAFE_TEXT_RE.sub("", value or "")
    return cleaned.strip()[:max_length]


def sanitize_identifier(value: str, max_length: int = 64) -> str:
    """Return a conservative identifier suitable for officer IDs and references."""
    return re.sub(r"[^A-Za-z0-9_-]", "", value or "")[:max_length]


def validate_email(value: str) -> bool:
    """Return True when the value is a syntactically valid email address."""
    return bool(EMAIL_RE.match(value or ""))


def safe_output_path(base_dir: Path, file_name: str) -> Path:
    """Build an output path and reject path traversal attempts."""
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", file_name)
    path = (base_dir / safe_name).resolve()
    if base_dir.resolve() not in path.parents:
        raise ValueError("Unsafe output path")
    return path


def prevent_formula_injection(value: object) -> object:
    """Prefix spreadsheet formula-like strings with an apostrophe."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@")):
        return "'" + value
    return value

