"""Local background inbox monitor that updates the encrypted DB and Excel workbook."""

from __future__ import annotations

import argparse
import getpass
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

if __package__ is None or __package__ == "":
    sys.path.append(str(Path(__file__).resolve().parents[1]))

from fraud_analyzer.config.config import BASE_DIR, ENV_PATH, FRAUD_KEYWORDS, IMAP_SERVERS, OUTPUT_DIR
from fraud_analyzer.core.data_extractor import extract_fields
from fraud_analyzer.core.email_connector import EmailConnector, filter_text_emails
from fraud_analyzer.core.excel_generator import ExcelReportGenerator
from fraud_analyzer.core.fraud_detector import FraudDetector
from fraud_analyzer.exceptions import EmailConnectionError
from fraud_analyzer.local_services import build_services
from fraud_analyzer.security.encryptor import load_encrypted_env
from fraud_analyzer.security.input_validator import sanitize_text, validate_email
from fraud_analyzer.security.memory_wiper import wipe_string_reference


def setup_officer(args: argparse.Namespace) -> None:
    """Register an officer from the local console."""
    from fraud_analyzer.auth.officer_registry import OfficerRegistry

    master_password = getpass.getpass("Create officer master password: ")
    confirm = getpass.getpass("Confirm master password: ")
    if master_password != confirm:
        raise SystemExit("Passwords do not match")
    services = build_services(master_password)
    registry = OfficerRegistry(services["officer_repo"])
    secret, uri = registry.register(
        officer_id=args.officer_id,
        full_name=args.full_name,
        rank=args.rank,
        station=args.station,
        email=args.email,
        password=master_password,
    )
    entry = services["audit_logger"].log(args.officer_id, "officer_registered_console", {"email": args.email})
    services["audit_repo"].insert(entry)
    print("Officer registered.")
    print("Add this TOTP secret to Google Authenticator:")
    print(secret)
    print(uri)


def setup_inbox(args: argparse.Namespace) -> None:
    """Store a monitored inbox configuration in the encrypted local DB."""
    import bcrypt

    if not validate_email(args.email):
        raise SystemExit("Invalid email address")
    master_password = getpass.getpass("Officer master password: ")
    email_password = getpass.getpass("Email app password: ")
    services = build_services(master_password)
    officer = services["officer_repo"].get(args.officer_id)
    if not officer:
        raise SystemExit("Officer is not registered")
    if not bcrypt.checkpw(master_password.encode("utf-8"), officer["password_hash"].encode("utf-8")):
        raise SystemExit("Invalid master password")
    provider = args.provider
    connector = EmailConnector(provider)
    last_uid = 0
    if args.from_now:
        last_uid = connector.get_latest_uid(args.email, email_password)
    account_id = services["monitor_repo"].upsert_account(
        officer_id=args.officer_id,
        email=args.email.strip().lower(),
        provider=provider,
        email_password=email_password,
        poll_seconds=args.poll_seconds,
        last_uid=last_uid,
    )
    wipe_string_reference(email_password)
    entry = services["audit_logger"].log(
        args.officer_id,
        "monitored_inbox_configured",
        {"email": args.email, "provider": provider, "from_now": args.from_now, "last_uid": last_uid},
    )
    services["audit_repo"].insert(entry)
    print(f"Inbox configured locally. account_id={account_id}, last_uid={last_uid}")


def run_once(args: argparse.Namespace) -> int:
    """Process new emails once for active monitored inboxes."""
    master_password = getpass.getpass("Officer master password: ")
    services = build_services(master_password)
    accounts = services["monitor_repo"].list_active_accounts(args.officer_id)
    if not accounts:
        print("No active monitored inboxes configured.")
        return 0
    env_values = load_encrypted_env(ENV_PATH, BASE_DIR / "config" / ".env_key")
    detector = FraudDetector(env_values.get("ANTHROPIC_API_KEY"))
    total_new = 0
    for account in accounts:
        total_new += process_account(services, detector, account)
    if total_new:
        refresh_live_workbooks(services, accounts)
    print(f"Processed {total_new} new email(s).")
    return total_new


def run_forever(args: argparse.Namespace) -> None:
    """Run the monitor loop until interrupted."""
    master_password = getpass.getpass("Officer master password: ")
    services = build_services(master_password)
    env_values = load_encrypted_env(ENV_PATH, BASE_DIR / "config" / ".env_key")
    detector = FraudDetector(env_values.get("ANTHROPIC_API_KEY"))
    print("Local inbox monitor started. Press Ctrl+C to stop.")
    try:
        while True:
            accounts = services["monitor_repo"].list_active_accounts(args.officer_id)
            if not accounts:
                print("No active monitored inboxes configured.")
                time.sleep(60)
                continue
            total_new = 0
            sleep_for = min(int(account.get("poll_seconds") or 60) for account in accounts)
            for account in accounts:
                total_new += process_account(services, detector, account)
            if total_new:
                refresh_live_workbooks(services, accounts)
                print(f"{datetime.now():%Y-%m-%d %H:%M:%S} processed {total_new} new email(s).")
            time.sleep(max(15, sleep_for))
    except KeyboardInterrupt:
        print("Local inbox monitor stopped.")


def process_account(services: dict[str, Any], detector: FraudDetector, account: dict[str, Any]) -> int:
    """Fetch and store new emails for one monitored account."""
    connector = EmailConnector(account["provider"])
    try:
        fetched = filter_text_emails(
            connector.fetch_new_since_uid(
                account["email"],
                account["email_password"],
                int(account.get("last_uid") or 0),
            )
        )
    except EmailConnectionError as exc:
        entry = services["audit_logger"].log(
            account["officer_id"],
            "inbox_poll_failed",
            {"email": account["email"], "reason": str(exc)},
        )
        services["audit_repo"].insert(entry)
        print(f"Email polling failed for {account['email']}: {exc}")
        return 0
    new_count = 0
    highest_uid = int(account.get("last_uid") or 0)
    for item in fetched:
        highest_uid = max(highest_uid, item.uid)
        if services["monitor_repo"].is_processed(account["account_id"], item.uid):
            continue
        extracted = extract_fields(item.body, sanitize_text(item.subject, 500), item.sender, item.date_received)
        classification = detector.classify(item.subject, item.body)
        extracted.update(classification.get("extracted_fields", {}))
        extracted["fraud_type"] = "; ".join(classification.get("fraud_types", ["Other/Unclassified"]))
        if extracted["fraud_type"] == "Other/Unclassified" and not looks_like_complaint(item.subject, item.body):
            services["monitor_repo"].mark_processed(account["account_id"], item.uid, None, extracted["raw_email_hash"])
            continue
        case_id = services["complaint_repo"].create_case_for_complaint(account["officer_id"], extracted)
        extracted["case_id"] = case_id
        complaint_id = services["complaint_repo"].insert(extracted)
        services["monitor_repo"].mark_processed(account["account_id"], item.uid, complaint_id, extracted["raw_email_hash"])
        new_count += 1
    services["monitor_repo"].update_last_uid(account["account_id"], highest_uid)
    if new_count:
        entry = services["audit_logger"].log(
            account["officer_id"],
            "new_email_complaints_processed",
            {"email": account["email"], "new_complaints": new_count, "last_uid": highest_uid},
        )
        services["audit_repo"].insert(entry)
    return new_count


def looks_like_complaint(subject: str, body: str) -> bool:
    """Return True when unclassified mail still appears to be a complaint."""
    text = f"{subject}\n{body}".lower()
    signals = ["fraud", "complaint", "cyber", "scam", "lost", "debited", "transaction", "otp", "account", "sim"]
    keyword_hit = any(keyword in text for keyword in signals)
    category_hit = any(keyword.lower() in text for keywords in FRAUD_KEYWORDS.values() for keyword in keywords)
    return keyword_hit or category_hit


def refresh_live_workbooks(services: dict[str, Any], accounts: list[dict[str, Any]]) -> None:
    """Refresh each officer's live workbook from the encrypted database."""
    generator = ExcelReportGenerator(OUTPUT_DIR)
    seen_officers: set[str] = set()
    complaints = services["complaint_repo"].list_all()
    for account in accounts:
        officer_id = account["officer_id"]
        if officer_id in seen_officers:
            continue
        officer = services["officer_repo"].get(officer_id) or {"officer_id": officer_id}
        metadata = generator.generate_live_workbook(complaints, officer, f"LiveFraudComplaints_{officer_id}.xlsx")
        services["report_repo"].insert(
            officer_id,
            {
                "date_range_from": "incremental",
                "date_range_to": "current",
                "total_complaints": len(complaints),
                "file_name": metadata["file_name"],
                "file_hash": metadata["file_hash"],
            },
        )
        seen_officers.add(officer_id)


def build_parser() -> argparse.ArgumentParser:
    """Build the local monitor CLI parser."""
    parser = argparse.ArgumentParser(description="Local cyber fraud complaint monitor")
    sub = parser.add_subparsers(dest="command", required=True)

    officer = sub.add_parser("setup-officer", help="Register an officer locally")
    officer.add_argument("--officer-id", required=True)
    officer.add_argument("--full-name", required=True)
    officer.add_argument("--rank", default="")
    officer.add_argument("--station", default="")
    officer.add_argument("--email", required=True)
    officer.set_defaults(func=setup_officer)

    inbox = sub.add_parser("setup-inbox", help="Configure the officer inbox for incremental monitoring")
    inbox.add_argument("--officer-id", required=True)
    inbox.add_argument("--email", required=True)
    inbox.add_argument("--provider", choices=["Gmail", "Outlook", "Yahoo"], required=True)
    inbox.add_argument("--poll-seconds", type=int, default=60)
    inbox.add_argument("--from-now", action="store_true", help="Start after current newest email instead of importing existing mail")
    inbox.set_defaults(func=setup_inbox)

    once = sub.add_parser("run-once", help="Poll all active inboxes once")
    once.add_argument("--officer-id", default=None)
    once.set_defaults(func=lambda args: run_once(args))

    run = sub.add_parser("run", help="Continuously monitor configured inboxes")
    run.add_argument("--officer-id", default=None)
    run.set_defaults(func=run_forever)
    return parser


def main() -> None:
    """Run the local monitor CLI."""
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
