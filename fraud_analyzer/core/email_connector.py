"""Secure IMAP email fetching and body decoding."""

from __future__ import annotations

import email
import imaplib
import ssl
from dataclasses import dataclass
from datetime import date, datetime
from email.header import decode_header
from email.message import Message
from html.parser import HTMLParser
from typing import Callable, Iterable

from fraud_analyzer.config.config import IMAP_SERVERS
from fraud_analyzer.exceptions import EmailConnectionError
from fraud_analyzer.security.memory_wiper import wipe_string_reference


class _HTMLStripper(HTMLParser):
    """Minimal HTML-to-text parser."""

    def __init__(self) -> None:
        """Create the parser."""
        super().__init__()
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        """Collect visible text nodes."""
        self.parts.append(data)

    def text(self) -> str:
        """Return stripped text."""
        return " ".join(part.strip() for part in self.parts if part.strip())


@dataclass
class FetchedEmail:
    """Decoded email payload."""

    date_received: str
    sender: str
    subject: str
    body: str
    uid: int = 0


def strip_html(html: str) -> str:
    """Strip tags from an HTML email body."""
    parser = _HTMLStripper()
    parser.feed(html)
    return parser.text()


def decode_mime_header(value: str | None) -> str:
    """Decode RFC 2047 encoded header values."""
    if not value:
        return ""
    decoded_parts = decode_header(value)
    pieces: list[str] = []
    for part, charset in decoded_parts:
        if isinstance(part, bytes):
            pieces.append(part.decode(charset or "utf-8", errors="replace"))
        else:
            pieces.append(part)
    return "".join(pieces)


def decode_part(part: Message) -> str:
    """Decode a text email part."""
    payload = part.get_payload(decode=True)
    if payload is None:
        raw_payload = part.get_payload()
        return raw_payload if isinstance(raw_payload, str) else ""
    charset = part.get_content_charset() or "utf-8"
    text = payload.decode(charset, errors="replace")
    if part.get_content_type() == "text/html":
        return strip_html(text)
    return text


def extract_body(message: Message) -> str:
    """Return plain text from the email, skipping non-text attachments."""
    if message.is_multipart():
        parts: list[str] = []
        for part in message.walk():
            content_disposition = str(part.get("Content-Disposition", "")).lower()
            if "attachment" in content_disposition:
                continue
            if part.get_content_type() in {"text/plain", "text/html"}:
                parts.append(decode_part(part))
        return "\n".join(parts)
    return decode_part(message)


def detect_provider(email_address: str) -> str:
    """Infer the provider from an email domain."""
    domain = email_address.split("@")[-1].lower()
    if "gmail" in domain:
        return "Gmail"
    if "outlook" in domain or "hotmail" in domain or "office365" in domain:
        return "Outlook"
    if "yahoo" in domain:
        return "Yahoo"
    raise EmailConnectionError("Unsupported provider. Choose Gmail, Outlook, or Yahoo.")


class EmailConnector:
    """Connect to IMAP over TLS and fetch inbox messages."""

    def __init__(self, provider: str, progress: Callable[[float], None] | None = None) -> None:
        """Create the connector for a supported provider."""
        self.provider = provider
        self.progress = progress

    def fetch(self, email_id: str, password: str, start: date, end: date) -> list[FetchedEmail]:
        """Fetch and decode emails from the inbox for the date range."""
        if self.provider == "Auto":
            self.provider = detect_provider(email_id)
        if self.provider not in IMAP_SERVERS:
            raise EmailConnectionError("Unsupported email provider")
        host, port = IMAP_SERVERS[self.provider]
        context = ssl.create_default_context()
        messages: list[FetchedEmail] = []
        try:
            with imaplib.IMAP4_SSL(host, port, ssl_context=context) as client:
                client.login(email_id, password)
                client.select("INBOX", readonly=True)
                since = start.strftime("%d-%b-%Y")
                before = end.strftime("%d-%b-%Y")
                status, data = client.search(None, f'(SINCE "{since}" BEFORE "{before}")')
                if status != "OK":
                    raise EmailConnectionError("Unable to search inbox")
                ids = data[0].split()
                total = max(len(ids), 1)
                for idx, message_id in enumerate(ids, start=1):
                    status, message_data = client.fetch(message_id, "(RFC822)")
                    if status != "OK" or not message_data:
                        continue
                    raw = message_data[0][1]
                    msg = email.message_from_bytes(raw)
                    messages.append(
                        FetchedEmail(
                            date_received=decode_mime_header(msg.get("Date")),
                            sender=decode_mime_header(msg.get("From")),
                            subject=decode_mime_header(msg.get("Subject")),
                            body=extract_body(msg),
                        )
                    )
                    if self.progress:
                        self.progress(idx / total)
                client.logout()
        except imaplib.IMAP4.error as exc:
            raise EmailConnectionError("Email login or IMAP command failed") from exc
        except ssl.SSLError as exc:
            raise EmailConnectionError("TLS certificate verification failed") from exc
        finally:
            wipe_string_reference(password)
        return messages

    def get_latest_uid(self, email_id: str, password: str) -> int:
        """Return the highest UID currently in INBOX."""
        if self.provider == "Auto":
            self.provider = detect_provider(email_id)
        if self.provider not in IMAP_SERVERS:
            raise EmailConnectionError("Unsupported email provider")
        host, port = IMAP_SERVERS[self.provider]
        context = ssl.create_default_context()
        try:
            with imaplib.IMAP4_SSL(host, port, ssl_context=context) as client:
                client.login(email_id, password)
                client.select("INBOX", readonly=True)
                status, data = client.uid("search", None, "ALL")
                if status != "OK" or not data or not data[0]:
                    return 0
                return max(int(uid) for uid in data[0].split())
        except imaplib.IMAP4.error as exc:
            raise EmailConnectionError("Email login or IMAP command failed") from exc
        except ssl.SSLError as exc:
            raise EmailConnectionError("TLS certificate verification failed") from exc
        finally:
            wipe_string_reference(password)

    def fetch_new_since_uid(self, email_id: str, password: str, last_uid: int) -> list[FetchedEmail]:
        """Fetch messages with UID greater than last_uid from INBOX only."""
        if self.provider == "Auto":
            self.provider = detect_provider(email_id)
        if self.provider not in IMAP_SERVERS:
            raise EmailConnectionError("Unsupported email provider")
        host, port = IMAP_SERVERS[self.provider]
        context = ssl.create_default_context()
        messages: list[FetchedEmail] = []
        try:
            with imaplib.IMAP4_SSL(host, port, ssl_context=context) as client:
                client.login(email_id, password)
                client.select("INBOX", readonly=True)
                search_range = f"{last_uid + 1}:*"
                status, data = client.uid("search", None, f"UID {search_range}")
                if status != "OK" or not data or not data[0]:
                    return []
                uids = [int(uid) for uid in data[0].split() if int(uid) > last_uid]
                total = max(len(uids), 1)
                for idx, uid in enumerate(sorted(uids), start=1):
                    status, message_data = client.uid("fetch", str(uid), "(RFC822)")
                    if status != "OK" or not message_data:
                        continue
                    raw = message_data[0][1]
                    msg = email.message_from_bytes(raw)
                    messages.append(
                        FetchedEmail(
                            date_received=decode_mime_header(msg.get("Date")),
                            sender=decode_mime_header(msg.get("From")),
                            subject=decode_mime_header(msg.get("Subject")),
                            body=extract_body(msg),
                            uid=uid,
                        )
                    )
                    if self.progress:
                        self.progress(idx / total)
                client.logout()
        except imaplib.IMAP4.error as exc:
            raise EmailConnectionError("Email login or IMAP command failed") from exc
        except ssl.SSLError as exc:
            raise EmailConnectionError("TLS certificate verification failed") from exc
        finally:
            wipe_string_reference(password)
        return messages


def filter_text_emails(messages: Iterable[FetchedEmail]) -> list[FetchedEmail]:
    """Return emails with non-empty decoded text bodies."""
    return [message for message in messages if message.body.strip()]
