"""Custom exception classes used by the analyzer."""


class AuthError(Exception):
    """Raised when authentication or session validation fails."""


class EmailConnectionError(Exception):
    """Raised when an IMAP connection or email fetch fails."""


class ExtractionError(Exception):
    """Raised when complaint extraction cannot complete safely."""


class DatabaseError(Exception):
    """Raised when a database operation fails."""

