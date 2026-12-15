"""Automated unit and FastAPI integration tests for ScamShield."""

from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, ImageFont

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import app  # noqa: E402
from heuristic_analyzer import analyze_message as heuristic_analyze  # noqa: E402
from history_store import (  # noqa: E402
    FirestoreHistoryStore,
    HistoryStore,
    set_history_store,
)
from url_features import describe_url_flags, extract_registered_domain  # noqa: E402

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_history_db(tmp_path):
    """Use an isolated temporary SQLite DB for every test."""
    store = HistoryStore(db_path=tmp_path / "test_history.sqlite")
    set_history_store(store)
    yield store
    set_history_store(None)


def test_heuristic_flags_bank_phishing():
    res = heuristic_analyze(
        "URGENT: Your bank account is suspended. Verify KYC and share OTP now."
    )
    assert res["risk_score"] >= 75
    assert res["risk_level"] == "Critical"
    assert res["category"] == "Financial / Banking Fraud"
    assert "otp" in res["suspicious_words"]


def test_heuristic_avoids_substring_false_positives():
    res = heuristic_analyze("In my opinion, the schedule looks completely fine.")
    assert res["risk_score"] == 0
    assert res["risk_level"] == "Low"
    assert res["suspicious_words"] == []


def test_extract_registered_domain_variants():
    assert extract_registered_domain("login.github.com") == "github.com"
    assert extract_registered_domain("www.google.com") == "google.com"
    assert extract_registered_domain("www.voicefmradio.co.uk") == "voicefmradio.co.uk"


def test_describe_url_flags_detects_risky_patterns():
    flags = describe_url_flags("http://192.168.1.10/login-verify")
    assert "Not using HTTPS" in flags
    assert "Raw IP address used instead of domain name" in flags
    assert any("phishing keywords" in f for f in flags)


def test_root_and_health_endpoints():
    root_res = client.get("/")
    assert root_res.status_code == 200
    assert root_res.json()["name"] == "ScamShield API"

    api_res = client.get("/api")
    assert api_res.status_code == 200
    assert api_res.json()["name"] == "ScamShield API"

    health_res = client.get("/health")
    assert health_res.status_code == 200
    body = health_res.json()
    assert body["status"] == "ok"
    assert body["ml_model_loaded"] is True
    assert body["tranco_domains"] == 1000000


def test_model_info_endpoint():
    res = client.get("/api/model-info")
    assert res.status_code == 200
    data = res.json()
    assert data["sms_model"]["dataset"] == "UCI SMS Spam Collection"
    assert data["url_model"]["dataset"] == "PhiUSIIL Phishing URL Dataset"
    assert data["tranco_index"]["artifact"] == "tranco_domains.sqlite"


def test_analyze_message_hybrid_and_embedded_url():
    res = client.post(
        "/api/analyze",
        json={
            "message": "URGENT: Your bank account is suspended. Share OTP at https://bit.ly/verify-kyc-now"
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["is_ml_prediction"] is True
    assert data["risk_score"] >= 75
    assert data["risk_level"] == "Critical"
    assert len(data["extracted_urls"]) == 1
    assert data["extracted_urls"][0]["domain"] == "bit.ly"
    assert data["extracted_urls"][0]["risk_score"] >= 55


def test_analyze_safe_message():
    res = client.post(
        "/api/analyze",
        json={"message": "Hi team, reminder that our project sync starts at 4:00 PM today."},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["risk_level"] == "Low"
    assert data["risk_score"] < 25


def test_analyze_empty_message_validation():
    res = client.post("/api/analyze", json={"message": "   "})
    assert res.status_code == 422
    assert res.json()["error"] == "ValidationError"


def test_analyze_url_tranco_legitimate_and_phishing():
    safe_res = client.post("/api/analyze-url", json={"url": "https://github.com/login"})
    assert safe_res.status_code == 200
    safe_data = safe_res.json()
    assert safe_data["is_tranco_listed"] is True
    assert safe_data["tranco_rank"] == 30
    assert safe_data["risk_level"] == "Low"

    phish_res = client.post(
        "/api/analyze-url",
        json={"url": "http://verify-bank-kyc-update.xyz/login"},
    )
    assert phish_res.status_code == 200
    phish_data = phish_res.json()
    assert phish_data["is_tranco_listed"] is False
    assert phish_data["risk_score"] >= 75
    assert phish_data["risk_level"] == "Critical"


def test_analyze_url_validation_errors():
    for bad in ("", "   ", "not a url", "localhost"):
        res = client.post("/api/analyze-url", json={"url": bad})
        assert res.status_code == 422
        assert res.json()["error"] == "ValidationError"


def test_analyze_image_ocr_scam_screenshot():
    img = Image.new("RGB", (960, 180), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    arial_path = Path("C:/Windows/Fonts/arial.ttf")
    font = (
        ImageFont.truetype(str(arial_path), 26)
        if arial_path.exists()
        else ImageFont.load_default(size=24)
    )
    draw.text(
        (24, 60),
        "URGENT: Your bank account is suspended. Share OTP now!",
        fill=(0, 0, 0),
        font=font,
    )
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)

    res = client.post(
        "/api/analyze-image",
        files={"file": ("scam_sms.png", buf, "image/png")},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["filename"] == "scam_sms.png"
    assert data["line_count"] >= 1
    assert data["ocr_confidence"] > 0.5
    assert "OTP" in data["extracted_text"] or "bank" in data["extracted_text"].lower()
    assert data["analysis"]["risk_score"] >= 75
    assert data["analysis"]["risk_level"] == "Critical"


def test_analyze_image_blank_and_invalid_type():
    blank = Image.new("RGB", (200, 100), color=(255, 255, 255))
    buf = io.BytesIO()
    blank.save(buf, format="PNG")
    buf.seek(0)

    blank_res = client.post(
        "/api/analyze-image",
        files={"file": ("blank.png", buf, "image/png")},
    )
    assert blank_res.status_code == 422

    txt_res = client.post(
        "/api/analyze-image",
        files={"file": ("notes.txt", io.BytesIO(b"hello"), "text/plain")},
    )
    assert txt_res.status_code == 400


def test_persistent_history_and_analytics_lifecycle():
    client.post(
        "/api/analyze",
        json={"message": "URGENT: Your bank account is suspended. Share OTP now."},
    )
    client.post(
        "/api/analyze-url",
        json={"url": "https://github.com/login"},
    )

    hist_res = client.get("/api/history?limit=10")
    assert hist_res.status_code == 200
    hist_data = hist_res.json()
    assert len(hist_data["items"]) == 2
    assert hist_data["analytics"]["total_scans"] == 2
    assert hist_data["analytics"]["by_scan_type"]["message"] == 1
    assert hist_data["analytics"]["by_scan_type"]["url"] == 1

    url_only = client.get("/api/history?scan_type=url")
    assert url_only.status_code == 200
    assert len(url_only.json()["items"]) == 1
    assert url_only.json()["items"][0]["scan_type"] == "url"

    first_id = hist_data["items"][0]["id"]
    del_res = client.delete(f"/api/history/{first_id}")
    assert del_res.status_code == 200
    assert del_res.json()["deleted"] is True

    analytics_res = client.get("/api/analytics")
    assert analytics_res.status_code == 200
    assert analytics_res.json()["total_scans"] == 1

    clear_res = client.delete("/api/history")
    assert clear_res.status_code == 200
    assert clear_res.json()["cleared"] is True
    assert client.get("/api/analytics").json()["total_scans"] == 0


class _FakeSnap:
    def __init__(self, doc_id: str, data: dict, ref=None):
        self.id = doc_id
        self._data = data
        self.exists = data is not None
        self.reference = ref

    def to_dict(self):
        return dict(self._data) if self._data is not None else {}


class _FakeDocRef:
    def __init__(self, storage: dict, doc_id: str):
        self._storage = storage
        self.id = doc_id

    def set(self, data: dict):
        self._storage[self.id] = dict(data)

    def get(self):
        return _FakeSnap(self.id, self._storage.get(self.id), self)

    def delete(self):
        self._storage.pop(self.id, None)


class _FakeQuery:
    def __init__(self, storage: dict, filter_type=None, limit_val=None):
        self._storage = storage
        self._filter_type = filter_type
        self._limit_val = limit_val

    def where(self, field: str, op: str, value):
        return _FakeQuery(self._storage, filter_type=(field, value), limit_val=self._limit_val)

    def order_by(self, field: str, direction: str = "DESCENDING"):
        return self

    def limit(self, val: int):
        return _FakeQuery(self._storage, filter_type=self._filter_type, limit_val=val)

    def select(self, fields):
        return self

    def stream(self):
        items = []
        for doc_id, data in self._storage.items():
            if self._filter_type:
                f_name, f_val = self._filter_type
                if data.get(f_name) != f_val:
                    continue
            items.append((doc_id, data))
        items.sort(key=lambda pair: pair[1].get("created_at_ms", 0), reverse=True)
        if self._limit_val is not None:
            items = items[: self._limit_val]
        return [
            _FakeSnap(doc_id, data, _FakeDocRef(self._storage, doc_id))
            for doc_id, data in items
        ]


class _FakeFirestoreCollection(_FakeQuery):
    def __init__(self):
        self._docs = {}
        self._seq = 0
        super().__init__(self._docs)

    def document(self, doc_id=None):
        if doc_id is None:
            self._seq += 1
            doc_id = f"fs-doc-{self._seq}"
        return _FakeDocRef(self._docs, doc_id)


class _FakeFirestoreClient:
    def __init__(self):
        self.collections = {}

    def collection(self, name: str):
        if name not in self.collections:
            self.collections[name] = _FakeFirestoreCollection()
        return self.collections[name]


def test_firestore_history_store_with_fastapi_routes():
    fake_store = FirestoreHistoryStore(client=_FakeFirestoreClient())
    set_history_store(fake_store)

    health = client.get("/health").json()
    assert health["history_backend"] == "firestore"

    client.post(
        "/api/analyze",
        json={"message": "URGENT: Your bank account is suspended. Share OTP now."},
    )
    client.post(
        "/api/analyze-url",
        json={"url": "https://github.com/login"},
    )

    hist = client.get("/api/history").json()
    assert hist["storage_backend"] == "firestore"
    assert len(hist["items"]) == 2
    assert hist["analytics"]["total_scans"] == 2

    url_hist = client.get("/api/history?scan_type=url").json()
    assert len(url_hist["items"]) == 1
    doc_id = url_hist["items"][0]["id"]
    assert isinstance(doc_id, str) and doc_id.startswith("fs-doc-")

    del_res = client.delete(f"/api/history/{doc_id}")
    assert del_res.status_code == 200
    assert del_res.json()["deleted"] is True

    clear_res = client.delete("/api/history")
    assert clear_res.status_code == 200
    assert clear_res.json()["removed_count"] == 1


def test_unified_post_analyze_and_firebase_cors():
    cors_res = client.options(
        "/analyze",
        headers={
            "Origin": "https://scamshield-c3858.web.app",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert cors_res.status_code == 200
    assert (
        cors_res.headers.get("access-control-allow-origin")
        == "https://scamshield-c3858.web.app"
    )

    scam_res = client.post(
        "/analyze",
        json={
            "message": "URGENT: Your bank account is suspended. Share OTP at https://bit.ly/verify-kyc-now"
        },
    )
    assert scam_res.status_code == 200
    scam_data = scam_res.json()
    assert scam_data["classification"] == "Scam"
    assert scam_data["risk_score"] >= 75
    assert "otp" in scam_data["suspicious_keywords"]
    assert len(scam_data["explanation"]) > 10
    assert len(scam_data["recommendation"]) > 10

    url_res = client.post("/analyze", json={"url": "https://github.com/login"})
    assert url_res.status_code == 200
    url_data = url_res.json()
    assert url_data["classification"] == "Genuine"
    assert url_data["risk_score"] <= 20
    assert "Tranco" in url_data["explanation"]

    empty_res = client.post("/analyze", json={"message": "   "})
    assert empty_res.status_code == 422
