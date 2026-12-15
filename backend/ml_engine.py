"""
Day 2/3 Machine Learning Engine for ScamShield.

Loads trained Scikit-learn + Joblib pipelines and Tranco Top-1M SQLite index from
`ScamShield/models/`:
- `sms_scam_pipeline.joblib` (UCI SMS Spam Collection: TF-IDF + Logistic Regression)
- `url_phishing_pipeline.joblib` (PhiUSIIL: Char-NGram TF-IDF + Lexical + Logistic Regression)
- `tranco_domains.sqlite` (Tranco Top-1M indexed SQLite lookup for <1s startup)
- `model_metadata.json` (Held-out evaluation metrics computed during training)

Falls back cleanly to Day 1 keyword heuristics if model artifacts are absent.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import joblib

from heuristic_analyzer import analyze_message as heuristic_analyze
from url_features import (
    describe_url_flags,
    extract_registered_domain,
    extract_url_lexical_features,
    normalize_url,
)

MODELS_DIR = Path(__file__).resolve().parent.parent / "models"
URL_EXTRACT_PATTERN = re.compile(r"(https?://[^\s<>\"']+|www\.[^\s<>\"']+)", re.IGNORECASE)


@dataclass
class MLModelStatus:
    """Represents runtime availability of Day 2/3 ML artifacts."""

    is_loaded: bool
    sms_model_loaded: bool
    url_model_loaded: bool
    tranco_loaded: bool
    tranco_domain_count: int
    note: str


def _risk_level_from_score(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def _classification_from_score(score: int) -> str:
    if score >= 50:
        return "Scam"
    if score >= 25:
        return "Suspicious"
    return "Genuine"


def _build_message_explanation(
    ml_prob: Optional[float],
    heuristic_score: int,
    suspicious_words: List[str],
    scanned_urls: List[Dict[str, Any]],
    category: str,
) -> str:
    parts: List[str] = []
    if ml_prob is not None:
        parts.append(
            f"SMS ML model (TF-IDF + Logistic Regression) estimated {(ml_prob * 100):.1f}% scam probability."
        )
    if suspicious_words:
        shown = ", ".join(suspicious_words[:6])
        parts.append(
            f"Keyword heuristics scored {heuristic_score}/100 ({category}) with signals: {shown}."
        )
    else:
        parts.append("No high-risk keyword triggers matched in the text.")

    if scanned_urls:
        url_summaries = [
            f"{u['domain']} ({u['verdict']}, {u['risk_score']}/100)"
            for u in scanned_urls
        ]
        parts.append(f"Embedded URL scan: {'; '.join(url_summaries)}.")

    return " ".join(parts)


class ScamShieldMLEngine:
    """Singleton-style wrapper managing SMS, URL, and Tranco SQLite artifacts."""

    def __init__(self, models_dir: Path = MODELS_DIR) -> None:
        self.models_dir = models_dir
        self.sms_pipeline = None
        self.url_pipeline = None
        self.tranco_db_path: Optional[Path] = None
        self.tranco_domains: Dict[str, int] = {}
        self.tranco_count: int = 0
        self.metadata: Dict[str, Any] = {}
        self._thread_local = threading.local()
        self._load_artifacts()

    def _load_artifacts(self) -> None:
        sms_path = self.models_dir / "sms_scam_pipeline.joblib"
        url_path = self.models_dir / "url_phishing_pipeline.joblib"
        sqlite_path = self.models_dir / "tranco_domains.sqlite"
        joblib_tranco_path = self.models_dir / "tranco_domains.joblib"
        meta_path = self.models_dir / "model_metadata.json"

        if sms_path.exists():
            self.sms_pipeline = joblib.load(sms_path)
        if url_path.exists():
            self.url_pipeline = joblib.load(url_path)
        if meta_path.exists():
            self.metadata = json.loads(meta_path.read_text(encoding="utf-8"))

        if sqlite_path.exists():
            self.tranco_db_path = sqlite_path
            conn = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
            try:
                row = conn.execute("SELECT COUNT(*) FROM tranco").fetchone()
                self.tranco_count = int(row[0]) if row else 0
            finally:
                conn.close()
        elif joblib_tranco_path.exists():
            self.tranco_domains = joblib.load(joblib_tranco_path)
            self.tranco_count = len(self.tranco_domains)

    def _get_sqlite_conn(self) -> Optional[sqlite3.Connection]:
        if self.tranco_db_path is None:
            return None
        conn = getattr(self._thread_local, "tranco_conn", None)
        if conn is None:
            conn = sqlite3.connect(
                f"file:{self.tranco_db_path}?mode=ro",
                uri=True,
                check_same_thread=False,
            )
            self._thread_local.tranco_conn = conn
        return conn

    def _lookup_tranco_rank(self, host: str, reg_domain: str) -> Optional[int]:
        conn = self._get_sqlite_conn()
        if conn is not None:
            for candidate in (host, reg_domain):
                if not candidate:
                    continue
                row = conn.execute(
                    "SELECT rank FROM tranco WHERE domain = ? LIMIT 1",
                    (candidate,),
                ).fetchone()
                if row is not None:
                    return int(row[0])
            return None
        return self.tranco_domains.get(host) or self.tranco_domains.get(reg_domain)

    def get_status(self) -> MLModelStatus:
        sms_ok = self.sms_pipeline is not None
        url_ok = self.url_pipeline is not None
        tranco_ok = self.tranco_count > 0
        all_loaded = sms_ok and url_ok and tranco_ok
        note = (
            "ML models loaded (SMS TF-IDF+LogReg, PhiUSIIL URL+LogReg, Tranco SQLite index)."
            if all_loaded
            else "One or more ML artifacts missing; falling back to Day 1 keyword heuristics."
        )
        return MLModelStatus(
            is_loaded=all_loaded,
            sms_model_loaded=sms_ok,
            url_model_loaded=url_ok,
            tranco_loaded=tranco_ok,
            tranco_domain_count=self.tranco_count,
            note=note,
        )

    def get_model_metadata(self) -> Dict[str, Any]:
        """Return real training/evaluation metadata saved by train_models.py."""
        return self.metadata

    def analyze_url(self, raw_url: str) -> Dict[str, Any]:
        """Score a URL using PhiUSIIL ML model, lexical flags, and Tranco lookup."""
        normalized = normalize_url(raw_url)
        parsed = urlparse(normalized)
        host = (parsed.netloc or "").split("@")[-1].split(":")[0].lower()
        reg_domain = extract_registered_domain(host)

        tranco_rank = self._lookup_tranco_rank(host, reg_domain)
        is_tranco_listed = tranco_rank is not None

        lex_feats = extract_url_lexical_features(normalized)
        flags = describe_url_flags(normalized)

        is_shortener = lex_feats["is_url_shortener"] == 1.0
        has_ip = lex_feats["has_ip_address"] == 1.0
        has_at = lex_feats["has_at_symbol"] == 1.0

        if self.url_pipeline is not None:
            raw_prob = float(self.url_pipeline.predict_proba([normalized])[0][1])
            ml_score = round(raw_prob * 100)
            is_ml = True
            method = "phiusiil_tfidf_lexical_logreg_tranco_v1"
        else:
            raw_prob = None
            ml_score = min(100, len(flags) * 20)
            is_ml = False
            method = "lexical_url_fallback"

        risk_score = ml_score
        if is_tranco_listed and not is_shortener and not has_ip and not has_at:
            if tranco_rank <= 50000:
                risk_score = min(ml_score, 15)
            elif tranco_rank <= 250000:
                risk_score = min(ml_score, 30)
            else:
                risk_score = min(ml_score, 45)
        elif is_shortener:
            risk_score = max(ml_score, 55)

        risk_level = _risk_level_from_score(risk_score)

        if risk_score >= 60:
            verdict = "High Phishing Risk"
            recommendation = (
                "Do not open or enter credentials on this URL. It exhibits strong "
                "phishing indicators or unverified shortener/domain patterns."
            )
        elif risk_score >= 30:
            verdict = "Suspicious — Verify Before Opening"
            recommendation = (
                "Proceed with caution. Verify the destination domain independently "
                "before signing in or submitting personal data."
            )
        else:
            verdict = "Low Risk / Known Domain" if is_tranco_listed else "Low Risk"
            recommendation = (
                "No strong phishing signals detected. Still confirm the domain "
                "spelling matches the service you expect before entering passwords."
            )

        return {
            "url": normalized,
            "domain": reg_domain or host,
            "risk_score": int(risk_score),
            "risk_level": risk_level,
            "verdict": verdict,
            "phishing_probability": round(raw_prob, 4) if raw_prob is not None else None,
            "is_tranco_listed": is_tranco_listed,
            "tranco_rank": tranco_rank,
            "flags": flags,
            "recommendation": recommendation,
            "analysis_method": method,
            "is_ml_prediction": is_ml,
            "disclaimer": (
                "Combines PhiUSIIL ML URL probability, lexical structure checks, "
                "and Tranco Top-1M domain reputation lookup. Does not fetch live page content."
            ),
        }

    def analyze_message(self, message: str) -> Dict[str, Any]:
        """Analyze an SMS/WhatsApp message using Day 2/3 ML + heuristics + URL scan."""
        heuristic = heuristic_analyze(message)
        heuristic_score = int(heuristic["risk_score"])

        urls_in_text = list(dict.fromkeys(URL_EXTRACT_PATTERN.findall(message)))[:5]
        scanned_urls = [self.analyze_url(u) for u in urls_in_text]
        max_url_score = max((u["risk_score"] for u in scanned_urls), default=0)

        if self.sms_pipeline is not None:
            ml_prob = float(self.sms_pipeline.predict_proba([message])[0][1])
            ml_score = round(ml_prob * 100)
            combined_score = min(100, max(ml_score, heuristic_score, max_url_score))
            risk_level = _risk_level_from_score(combined_score)

            category = heuristic["category"]
            recommendation = heuristic["recommendation"]
            if category == "Safe / Low-Signal" and combined_score >= 50:
                category = "ML-Detected Spam / Potential Scam"
                recommendation = (
                    "The trained TF-IDF + Logistic Regression model flagged strong "
                    "spam/scam phrasing. Avoid replying, clicking links, or sharing "
                    "personal or financial information."
                )

            classification = _classification_from_score(combined_score)
            explanation = _build_message_explanation(
                ml_prob=ml_prob,
                heuristic_score=heuristic_score,
                suspicious_words=heuristic["suspicious_words"],
                scanned_urls=scanned_urls,
                category=category,
            )

            return {
                "risk_score": combined_score,
                "risk_level": risk_level,
                "classification": classification,
                "category": category,
                "suspicious_words": heuristic["suspicious_words"],
                "suspicious_keywords": heuristic["suspicious_words"],
                "explanation": explanation,
                "recommendation": recommendation,
                "ml_probability": round(ml_prob, 4),
                "heuristic_score": heuristic_score,
                "extracted_urls": scanned_urls,
                "analysis_method": "hybrid_tfidf_logreg_and_heuristics_v1",
                "is_ml_prediction": True,
                "disclaimer": (
                    "Combines the trained UCI SMS Spam TF-IDF + Logistic Regression "
                    "probability with Day 1 keyword heuristics and embedded URL scanning."
                ),
            }

        heuristic["classification"] = _classification_from_score(heuristic_score)
        heuristic["suspicious_keywords"] = heuristic["suspicious_words"]
        heuristic["explanation"] = _build_message_explanation(
            ml_prob=None,
            heuristic_score=heuristic_score,
            suspicious_words=heuristic["suspicious_words"],
            scanned_urls=scanned_urls,
            category=heuristic["category"],
        )
        heuristic["ml_probability"] = None
        heuristic["heuristic_score"] = heuristic_score
        heuristic["extracted_urls"] = scanned_urls
        return heuristic

    def analyze_input(
        self,
        message: Optional[str] = None,
        url: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Unified analyzer for POST /analyze accepting SMS/WhatsApp text and/or URLs.
        """
        cleaned_msg = (message or "").strip()
        cleaned_url = (url or "").strip()

        standalone_url_match = (
            bool(cleaned_msg)
            and not cleaned_url
            and " " not in cleaned_msg
            and bool(URL_EXTRACT_PATTERN.fullmatch(cleaned_msg))
        )

        if cleaned_url and not cleaned_msg:
            target_url = cleaned_url
            url_res = self.analyze_url(target_url)
            return self._wrap_url_as_unified(url_res)

        if standalone_url_match:
            url_res = self.analyze_url(cleaned_msg)
            return self._wrap_url_as_unified(url_res)

        combined_text = cleaned_msg
        if cleaned_url and cleaned_url not in cleaned_msg:
            combined_text = f"{cleaned_msg} {cleaned_url}".strip()

        return self.analyze_message(combined_text)

    def _wrap_url_as_unified(self, url_res: Dict[str, Any]) -> Dict[str, Any]:
        """Convert a URL analysis result into the unified AnalyzeResponse shape."""
        score = int(url_res["risk_score"])
        flags = url_res.get("flags", [])
        tranco_note = (
            f"Domain {url_res['domain']} is listed in Tranco Top-1M (Rank #{url_res['tranco_rank']})."
            if url_res.get("is_tranco_listed")
            else f"Domain {url_res['domain']} is not in the Tranco Top-1M legitimate list."
        )
        prob_note = (
            f"PhiUSIIL URL model predicted {(url_res['phishing_probability'] * 100):.1f}% raw phishing probability."
            if isinstance(url_res.get("phishing_probability"), float)
            else "Evaluated with lexical URL checks."
        )
        flag_note = f" Flags: {', '.join(flags)}." if flags else " No structural risk flags detected."

        return {
            "risk_score": score,
            "risk_level": url_res["risk_level"],
            "classification": _classification_from_score(score),
            "category": url_res["verdict"],
            "suspicious_words": flags,
            "suspicious_keywords": flags,
            "explanation": f"{prob_note} {tranco_note}{flag_note}",
            "recommendation": url_res["recommendation"],
            "ml_probability": url_res.get("phishing_probability"),
            "heuristic_score": None,
            "extracted_urls": [url_res],
            "analysis_method": url_res["analysis_method"],
            "is_ml_prediction": url_res["is_ml_prediction"],
            "disclaimer": url_res["disclaimer"],
        }


_engine_instance: Optional[ScamShieldMLEngine] = None


def get_ml_engine() -> ScamShieldMLEngine:
    """Return cached ScamShieldMLEngine instance."""
    global _engine_instance
    if _engine_instance is None:
        _engine_instance = ScamShieldMLEngine()
    return _engine_instance


def get_ml_status() -> MLModelStatus:
    """Return current ML readiness status."""
    return get_ml_engine().get_status()
