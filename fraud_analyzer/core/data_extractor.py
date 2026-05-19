"""Regex-based extraction of complaint fields."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import Any

from fraud_analyzer.exceptions import ExtractionError


BANKS = ["SBI", "HDFC", "ICICI", "Axis", "PNB", "Kotak", "Paytm", "Yes Bank", "Bank of Baroda", "Canara Bank", "Union Bank", "IndusInd", "RBL", "Federal Bank"]
OPERATORS = ["Jio", "Airtel", "Vi", "Vodafone", "BSNL", "MTNL"]
DATE_RE = r"(\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+\d{4}|yesterday|last\s+\w+|on\s+\d{1,2}(?:st|nd|rd|th)?\s+\w+)"


def _near(pattern: str, text: str, window: int = 80) -> str:
    """Return the first regex match, preferring context-sensitive patterns."""
    match = re.search(pattern, text, re.IGNORECASE)
    if match:
        return match.group(1).strip() if match.groups() else match.group(0).strip()
    return ""


def _amount_near(text: str, label: str = "") -> float:
    """Extract an INR amount near loss or freeze keywords."""
    prefix = rf"(?:{label}.{{0,60}})?" if label else ""
    patterns = [
        prefix + r"(?:₹|Rs\.?|INR|rupees)\s*([0-9][0-9,]*(?:\.\d+)?)",
        prefix + r"([0-9][0-9,]*(?:\.\d+)?)\s*(?:rupees|Rs\.?|INR)",
        r"(?:amount|lost|debited|deducted|transferred).{0,50}?([0-9][0-9,]*(?:\.\d+)?)",
    ]
    for pattern in patterns:
        value = _near(pattern, text)
        if value:
            return float(value.replace(",", ""))
    return 0.0


def fraud_relevant_sentences(text: str, limit: int = 8) -> list[str]:
    """Return only sentences likely to contain fraud details."""
    keywords = r"fraud|otp|account|bank|upi|debit|credit|lost|freeze|frozen|sim|kyc|lottery|job|crypto|transaction|amount"
    sentences = re.split(r"(?<=[.!?])\s+", text.replace("\n", " "))
    relevant = [sentence.strip() for sentence in sentences if re.search(keywords, sentence, re.IGNORECASE)]
    return relevant[:limit]


def extract_fields(body: str, subject: str, sender: str, date_received: str) -> dict[str, Any]:
    """Extract complaint fields from email content."""
    try:
        text = re.sub(r"\s+", " ", body or "").strip()
        lower = text.lower()
        name = _near(r"(?:my name is|i am|naam hai)\s+([A-Za-z .]{2,80})", text)
        if not name:
            name = _near(r"(?:Regards|Thanks|Yours faithfully|Sincerely),?\s+([A-Za-z .]{2,80})$", text)
        date_of_fraud = _near(r"(?:date of fraud|fraud happened|on|dated).{0,40}?" + DATE_RE, text)
        bank_account = _near(r"(?:account|a/c|account no|ac no).{0,40}?(\d{9,18})", text)
        upi_id = _near(r"([A-Za-z0-9._-]+@(?:upi|okaxis|paytm|ybl|ibl|okhdfcbank|okicici|axl|oksbi))", text)
        fraudster_phone = _near(r"(?:called from|number|contact|whatsapp).{0,40}?([6-9]\d{9})", text)
        amount_lost = _amount_near(text)
        bank_name = next((bank for bank in BANKS if re.search(rf"\b{re.escape(bank)}\b", text, re.IGNORECASE)), "")
        transaction_id = _near(r"(?:transaction id|txn|ref no|reference number|UTR|UPI ref).{0,30}?([A-Za-z0-9/-]{6,40})", text)
        account_frozen = "Yes" if re.search(r"(frozen|freeze|seized|blocked by bank|lien)", lower) else "No"
        freeze_context = " ".join(sentence for sentence in fraud_relevant_sentences(text, 20) if re.search(r"freeze|frozen|seized|blocked|lien", sentence, re.I))
        frozen_by = _near(r"\b(bank|cybercrime|court|RBI|police)\b", freeze_context)
        date_of_freeze = _near(DATE_RE, freeze_context)
        freeze_ref = _near(r"(?:freeze ref|order no|notice no|lr no).{0,30}?([A-Za-z0-9/-]{4,40})", freeze_context)
        sim_context = " ".join(sentence for sentence in fraud_relevant_sentences(text, 20) if re.search(r"sim|number blocked|mobile suspended", sentence, re.I))
        sim_blocked = "Yes" if re.search(r"(sim blocked|number blocked|sim card deactivated|mobile suspended)", lower) else "No"
        telecom_operator = next((op for op in OPERATORS if re.search(rf"\b{re.escape(op)}\b", sim_context, re.IGNORECASE)), "")
        sim_number = _near(r"([6-9]\d{9})", sim_context)
        amount_frozen = _amount_near(text, "frozen amount|seized amount|held amount|lien amount")
        plea = classify_plea(lower)
        key_evidence = (fraud_relevant_sentences(text, 1) or [text[:200]])[0][:200]
        severity = classify_severity(amount_lost, account_frozen, sim_blocked)
        return {
            "date_received": date_received,
            "complainant_email": sender,
            "complainant_name": name,
            "subject": subject,
            "date_of_fraud": date_of_fraud,
            "bank_account_no": bank_account,
            "upi_id": upi_id,
            "fraudster_phone": fraudster_phone,
            "amount_lost": amount_lost,
            "bank_name": bank_name,
            "transaction_id": transaction_id,
            "account_frozen": account_frozen,
            "frozen_by": frozen_by,
            "date_of_freeze": date_of_freeze,
            "freeze_ref_no": freeze_ref,
            "sim_blocked": sim_blocked,
            "telecom_operator": telecom_operator,
            "sim_number_blocked": sim_number,
            "amount_frozen": amount_frozen,
            "complainants_plea": plea,
            "key_evidence": key_evidence,
            "severity": severity,
            "raw_email_hash": hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest(),
        }
    except Exception as exc:
        raise ExtractionError("Could not extract complaint fields") from exc


def classify_plea(lower_text: str) -> str:
    """Classify the complainant's likely requested action."""
    if "unfreeze" in lower_text or "remove lien" in lower_text:
        return "Unfreeze Account"
    if "restore sim" in lower_text or "activate sim" in lower_text:
        return "Restore SIM"
    if "recover" in lower_text or "refund" in lower_text:
        return "Recover Money"
    if "fir" in lower_text:
        return "File FIR"
    return "Just Reporting"


def classify_severity(amount: float, account_frozen: str, sim_blocked: str) -> str:
    """Classify complaint severity."""
    if amount > 50_000 or account_frozen == "Yes" or sim_blocked == "Yes":
        return "High"
    if 5_000 <= amount <= 50_000:
        return "Medium"
    return "Low"
