"""Encrypted database connection and migration management."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from fraud_analyzer.config.config import DATA_DIR, DB_PATH
from fraud_analyzer.database.models import ALL_TABLES
from fraud_analyzer.exceptions import DatabaseError

try:
    import sqlcipher3  # type: ignore
except Exception:  # pragma: no cover - platform dependent
    sqlcipher3 = None


class DatabaseManager:
    """Manage SQLCipher connections and schema initialization."""

    def __init__(self, db_path: Path = DB_PATH, db_key: str = "change-me") -> None:
        """Create a database manager with a SQLCipher key."""
        self.db_path = db_path
        self.db_key = db_key
        DATA_DIR.mkdir(parents=True, exist_ok=True)

    def connect(self) -> sqlite3.Connection:
        """Return a configured database connection."""
        module = sqlcipher3 if sqlcipher3 is not None else sqlite3
        try:
            conn = module.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            if sqlcipher3 is not None:
                conn.execute("PRAGMA cipher_compatibility = 4")
                conn.execute("PRAGMA key = ?", (self.db_key,))
            return conn
        except Exception as exc:
            raise DatabaseError("Unable to connect to encrypted database") from exc

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        """Yield a connection and commit or roll back automatically."""
        conn = self.connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self) -> None:
        """Create all required tables if they do not exist."""
        with self.session() as conn:
            for ddl in ALL_TABLES:
                conn.execute(ddl)

    @property
    def using_sqlcipher(self) -> bool:
        """Return whether the SQLCipher driver is active."""
        return sqlcipher3 is not None

