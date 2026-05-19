"""Two-stage fraud classification using keywords and Claude fallback."""

from __future__ import annotations

import json
import re
from typing import Any

from fraud_analyzer.config.config import FRAUD_KEYWORDS
from fraud_analyzer.core.data_extractor import fraud_relevant_sentences

try:
    from anthropic import Anthropic
except ImportError:  # pragma: no cover - dependency setup guard
    Anthropic = None  # type: ignore


class FraudDetector:
    """Classify fraud complaints by keyword score and optional Claude fallback."""

    def __init__(self, anthropic_api_key: str | None = None) -> None:
        """Create the detector."""
        self.client = Anthropic(api_key=anthropic_api_key) if anthropic_api_key and Anthropic else None

    def keyword_classify(self, subject: str, body: str) -> tuple[list[str], float]:
        """Classify text using configured keyword lists."""
        haystack = f"{subject}\n{body}".lower()
        scores: dict[str, int] = {}
        for category, keywords in FRAUD_KEYWORDS.items():
            scores[category] = sum(1 for keyword in keywords if keyword.lower() in haystack)
        matches = [category for category, score in scores.items() if score > 0]
        best = max(scores.values()) if scores else 0
        confidence = min(0.95, best / 3) if best else 0.0
        return matches or ["Other/Unclassified"], confidence

    def classify(self, subject: str, body: str) -> dict[str, Any]:
        """Classify a complaint, falling back to Claude for low-confidence results."""
        categories, confidence = self.keyword_classify(subject, body)
        result: dict[str, Any] = {
            "fraud_types": categories,
            "confidence_score": confidence,
            "summary": "",
            "extracted_fields": {},
        }
        if confidence >= 0.66 and categories != ["Other/Unclassified"]:
            return result
        claude_result = self._classify_with_claude(subject, body)
        if claude_result:
            return claude_result
        return result

    def _classify_with_claude(self, subject: str, body: str) -> dict[str, Any] | None:
        """Ask Claude to classify only relevant sentences, returning parsed JSON."""
        if not self.client:
            return None
        relevant = fraud_relevant_sentences(body)
        if not relevant:
            return None
        prompt = {
            "instruction": "Classify this citizen cyber fraud complaint. Return JSON only.",
            "allowed_fraud_types": list(FRAUD_KEYWORDS.keys()) + ["Other/Unclassified"],
            "subject": subject[:300],
            "fraud_relevant_sentences": relevant,
            "schema": {
                "fraud_type": ["one or more allowed fraud types"],
                "confidence_score": "number from 0 to 1",
                "summary": "one sentence",
                "extracted_fields": {},
            },
        }
        try:
            response = self.client.messages.create(
                model="claude-sonnet-4-20250514",
                max_tokens=600,
                temperature=0,
                messages=[{"role": "user", "content": json.dumps(prompt, ensure_ascii=True)}],
            )
            text = "".join(block.text for block in response.content if getattr(block, "type", "") == "text")
            parsed = json.loads(_extract_json(text))
            fraud_type = parsed.get("fraud_type", "Other/Unclassified")
            types = fraud_type if isinstance(fraud_type, list) else [str(fraud_type)]
            allowed = set(FRAUD_KEYWORDS.keys()) | {"Other/Unclassified"}
            types = [item for item in types if item in allowed] or ["Other/Unclassified"]
            return {
                "fraud_types": types,
                "confidence_score": float(parsed.get("confidence_score", 0.0)),
                "summary": str(parsed.get("summary", "")),
                "extracted_fields": parsed.get("extracted_fields", {}) if isinstance(parsed.get("extracted_fields", {}), dict) else {},
            }
        except Exception:
            return None


def _extract_json(text: str) -> str:
    """Extract a JSON object from a model response."""
    match = re.search(r"\{.*\}", text, re.DOTALL)
    return match.group(0) if match else text
