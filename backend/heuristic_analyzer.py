"""
Day 1 Keyword-Based Heuristic Scam Analyzer.

IMPORTANT:
This module is a deterministic, rule-based prototype created for Day 1 setup.
It does NOT use a trained machine learning model, and the returned `risk_score`
is a weighted heuristic score (0-100), NOT a calibrated probability.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Tuple


@dataclass(frozen=True)
class CategoryRule:
    """Weighted keyword rules for a specific scam category."""

    name: str
    keywords: Dict[str, int]
    recommendation: str


CATEGORY_RULES: Tuple[CategoryRule, ...] = (
    CategoryRule(
        name="Financial / Banking Fraud",
        keywords={
            "bank account": 18,
            "kyc": 20,
            "pan card": 18,
            "aadhaar": 16,
            "upi": 18,
            "otp": 24,
            "pin": 16,
            "cvv": 25,
            "account suspended": 24,
            "account blocked": 24,
            "unauthorized transaction": 22,
            "credit card": 16,
            "debit card": 16,
            "wire transfer": 20,
            "crypto": 14,
            "wallet": 12,
            "refund": 14,
            "tax refund": 20,
        },
        recommendation=(
            "Do not share OTPs, PINs, CVV numbers, or banking credentials. "
            "Verify any alert directly through your bank's official mobile app or "
            "the customer care number printed on your card."
        ),
    ),
    CategoryRule(
        name="Phishing / Account Verification",
        keywords={
            "verify your account": 24,
            "verify now": 20,
            "confirm your identity": 22,
            "reset password": 18,
            "login immediately": 22,
            "unusual sign-in": 18,
            "click here": 16,
            "update details": 16,
            "security alert": 14,
            "suspended": 18,
            "deactivated": 20,
            "bit.ly": 18,
            "tinyurl": 18,
        },
        recommendation=(
            "Avoid clicking links in unexpected SMS or WhatsApp messages. "
            "Navigate directly to the service's official website by typing the "
            "address manually in your browser."
        ),
    ),
    CategoryRule(
        name="Prize / Lottery Scam",
        keywords={
            "congratulations": 16,
            "you won": 24,
            "winner": 20,
            "lottery": 25,
            "jackpot": 24,
            "free gift": 20,
            "claim now": 22,
            "claim your prize": 25,
            "reward": 14,
            "cash prize": 24,
            "lucky draw": 22,
        },
        recommendation=(
            "Legitimate lotteries and giveaways do not ask for processing fees, "
            "gift cards, or personal bank details to release a prize. Delete and "
            "block the sender."
        ),
    ),
    CategoryRule(
        name="Job / Task Scam",
        keywords={
            "work from home": 14,
            "part time job": 18,
            "part-time job": 18,
            "daily income": 22,
            "easy money": 24,
            "earn per day": 22,
            "telegram": 14,
            "prepaid task": 25,
            "registration fee": 22,
            "guaranteed income": 22,
            "no experience needed": 14,
        },
        recommendation=(
            "Never pay an upfront registration, training, or 'task deposit' fee "
            "for a job offer. Research the company independently through official "
            "career portals before sharing personal documents."
        ),
    ),
    CategoryRule(
        name="Delivery / Parcel Scam",
        keywords={
            "parcel": 14,
            "package": 12,
            "customs fee": 24,
            "redelivery": 20,
            "delivery failed": 20,
            "tracking link": 16,
            "address incomplete": 20,
            "courier": 14,
            "shipment": 12,
        },
        recommendation=(
            "Check parcel status only on the courier's official website using the "
            "tracking number provided at checkout. Do not pay unexpected customs "
            "or redelivery charges via SMS links."
        ),
    ),
    CategoryRule(
        name="Tech Support / Impersonation",
        keywords={
            "anydesk": 25,
            "teamviewer": 25,
            "remote access": 24,
            "virus detected": 24,
            "malware": 18,
            "tech support": 18,
            "customer care": 12,
            "police": 18,
            "legal action": 22,
            "arrest warrant": 25,
        },
        recommendation=(
            "Never install remote-desktop apps (such as AnyDesk or TeamViewer) at "
            "the request of an unknown caller or message. Hang up and block the "
            "sender immediately."
        ),
    ),
)

URGENCY_KEYWORDS: Dict[str, int] = {
    "urgent": 14,
    "immediately": 14,
    "act now": 16,
    "limited time": 12,
    "expires today": 16,
    "within 24 hours": 16,
    "final warning": 18,
    "last chance": 16,
    "hurry": 12,
}

URL_PATTERN = re.compile(r"(https?://\S+|www\.\S+)", re.IGNORECASE)
PHONE_OR_CODE_PATTERN = re.compile(r"\b\d{4,6}\b")

LOW_RISK_RECOMMENDATION = (
    "No strong keyword indicators of a scam were detected by the Day 1 rule-based "
    "prototype. Always remain cautious with unexpected requests for money, links, "
    "or personal information."
)


def _find_keyword_matches(text_lower: str, keywords: Dict[str, int]) -> List[Tuple[str, int]]:
    """Match whole words/phrases using regex boundaries to reduce false positives."""
    matches: List[Tuple[str, int]] = []
    for phrase, weight in keywords.items():
        pattern = r"\b" + re.escape(phrase) + r"\b"
        if re.search(pattern, text_lower):
            matches.append((phrase, weight))
    return matches


def _determine_risk_level(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def analyze_message(message: str) -> dict:
    """
    Analyze a message using transparent Day 1 keyword heuristics.

    Returns a dictionary matching the FastAPI AnalyzeResponse schema.
    """
    normalized = message.strip().lower()
    suspicious_words: List[str] = []
    category_scores: Dict[str, int] = {}
    total_score = 0

    for rule in CATEGORY_RULES:
        matched = _find_keyword_matches(normalized, rule.keywords)
        if matched:
            cat_score = sum(weight for _, weight in matched)
            category_scores[rule.name] = cat_score
            total_score += cat_score
            for phrase, _ in matched:
                if phrase not in suspicious_words:
                    suspicious_words.append(phrase)

    urgency_matches = _find_keyword_matches(normalized, URGENCY_KEYWORDS)
    if urgency_matches:
        total_score += sum(weight for _, weight in urgency_matches)
        for phrase, _ in urgency_matches:
            if phrase not in suspicious_words:
                suspicious_words.append(phrase)

    urls_found = URL_PATTERN.findall(message)
    if urls_found:
        total_score += 15
        suspicious_words.append("external-url")

    # Small bonus if message combines urgency with multiple suspicious signals
    if len(suspicious_words) >= 3:
        total_score += 10

    risk_score = min(100, total_score)
    risk_level = _determine_risk_level(risk_score)

    if category_scores and risk_score >= 15:
        top_category = max(category_scores, key=category_scores.get)
        recommendation = next(
            rule.recommendation for rule in CATEGORY_RULES if rule.name == top_category
        )
    elif urgency_matches or urls_found:
        top_category = "Suspicious / Unverified Link or Urgency"
        recommendation = (
            "This message contains urgency cues or an unverified link. Verify the "
            "sender through a trusted channel before clicking or replying."
        )
    else:
        top_category = "Safe / Low-Signal"
        recommendation = LOW_RISK_RECOMMENDATION

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "category": top_category,
        "suspicious_words": suspicious_words,
        "recommendation": recommendation,
        "analysis_method": "keyword_heuristic_day1",
        "is_ml_prediction": False,
        "disclaimer": (
            "Day 1 keyword-based prototype only. Risk score is a rule-based "
            "heuristic (0-100), not a trained AI/ML probability."
        ),
    }
