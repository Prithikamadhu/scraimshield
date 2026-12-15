"""
ScamShield FastAPI Backend Application (Day 2 ML-Integrated).

Provides:
- GET /               : API welcome message
- GET /health         : Backend health & Day 2 ML model status
- GET /api/model-info : Real training & evaluation metadata from models/model_metadata.json
- POST /api/analyze   : Hybrid ML (TF-IDF + Logistic Regression) + heuristic SMS analysis + embedded URL scan
- POST /api/analyze-url : Phishing URL analysis (PhiUSIIL ML + Lexical flags + Tranco Top-1M lookup)
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator, model_validator

from history_store import get_history_store
from ml_engine import get_ml_engine, get_ml_status
from ocr_engine import extract_text_from_image_bytes

MAX_MESSAGE_LENGTH = 5000
MAX_URL_LENGTH = 2048
MAX_IMAGE_BYTES = 10 * 1024 * 1024
ALLOWED_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp"}


@asynccontextmanager
async def lifespan(fastapi_app: FastAPI):
    """Preload Day 2/3 ML models and Tranco SQLite index on startup."""
    get_ml_engine()
    yield


app = FastAPI(
    title="ScamShield API",
    description=(
        "Nexora AI Lab - ScamShield backend API. "
        "Integrates TF-IDF + Logistic Regression SMS & URL models with Tranco Top-1M SQLite lookup."
    ),
    version="0.3.0-day3",
    lifespan=lifespan,
)

DEFAULT_ORIGINS = (
    "https://scamshield-c3858.web.app,"
    "https://scamshield-c3858.firebaseapp.com,"
    "http://localhost:5173,"
    "http://127.0.0.1:5173"
)
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", DEFAULT_ORIGINS).split(",")
    if origin.strip()
]

SERVE_FRONTEND = os.getenv("SERVE_FRONTEND", "false").lower() in {"1", "true", "yes"}
FRONTEND_DIST_DIR = Path(__file__).resolve().parent.parent / "frontend" / "dist"
FRONTEND_INDEX = FRONTEND_DIST_DIR / "index.html"

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


class AnalyzeRequest(BaseModel):
    """Validated request body for POST /api/analyze."""

    message: str = Field(
        ...,
        description="SMS, WhatsApp, or suspicious text message to inspect.",
    )

    @field_validator("message")
    @classmethod
    def validate_message_not_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Message cannot be empty or whitespace only.")
        if len(cleaned) > MAX_MESSAGE_LENGTH:
            raise ValueError(
                f"Message exceeds maximum length of {MAX_MESSAGE_LENGTH} characters."
            )
        return cleaned


class UnifiedAnalyzeRequest(BaseModel):
    """Validated request body for POST /analyze (accepts SMS, WhatsApp text, and/or URLs)."""

    message: Optional[str] = Field(default=None, description="SMS or WhatsApp message text.")
    text: Optional[str] = Field(default=None, description="Alias for message text.")
    content: Optional[str] = Field(default=None, description="Alias for message text.")
    url: Optional[str] = Field(default=None, description="Suspicious URL to inspect.")

    @model_validator(mode="after")
    def validate_at_least_one_input(self) -> "UnifiedAnalyzeRequest":
        raw_msg = self.message or self.text or self.content or ""
        cleaned_msg = raw_msg.strip()
        cleaned_url = (self.url or "").strip()

        if not cleaned_msg and not cleaned_url:
            raise ValueError("Please provide non-empty message text or a URL to analyze.")
        if len(cleaned_msg) > MAX_MESSAGE_LENGTH:
            raise ValueError(
                f"Message exceeds maximum length of {MAX_MESSAGE_LENGTH} characters."
            )
        if len(cleaned_url) > MAX_URL_LENGTH:
            raise ValueError(
                f"URL exceeds maximum length of {MAX_URL_LENGTH} characters."
            )
        if cleaned_url and " " in cleaned_url:
            raise ValueError("URL must not contain spaces.")

        self.message = cleaned_msg or None
        self.url = cleaned_url or None
        return self


class AnalyzeUrlRequest(BaseModel):
    """Validated request body for POST /api/analyze-url."""

    url: str = Field(
        ...,
        description="Suspicious URL or domain to inspect.",
    )

    @field_validator("url")
    @classmethod
    def validate_url_not_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("URL cannot be empty or whitespace only.")
        if " " in cleaned:
            raise ValueError("URL must not contain spaces.")
        if "." not in cleaned and ":" not in cleaned:
            raise ValueError("Please enter a valid domain or URL (e.g. https://example.com).")
        if len(cleaned) > MAX_URL_LENGTH:
            raise ValueError(
                f"URL exceeds maximum length of {MAX_URL_LENGTH} characters."
            )
        return cleaned


class UrlAnalyzeResponse(BaseModel):
    """Structured analysis response returned by POST /api/analyze-url."""

    url: str
    domain: str
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: str
    verdict: str
    phishing_probability: Optional[float] = None
    is_tranco_listed: bool
    tranco_rank: Optional[int] = None
    flags: List[str]
    recommendation: str
    analysis_method: str
    is_ml_prediction: bool
    disclaimer: str


class AnalyzeResponse(BaseModel):
    """Structured analysis response returned by POST /analyze and POST /api/analyze."""

    risk_score: int = Field(..., ge=0, le=100)
    risk_level: str
    classification: str = "Genuine"
    category: str
    suspicious_words: List[str]
    suspicious_keywords: List[str] = []
    explanation: str = ""
    recommendation: str
    ml_probability: Optional[float] = None
    heuristic_score: Optional[int] = None
    extracted_urls: List[UrlAnalyzeResponse] = []
    analysis_method: str
    is_ml_prediction: bool
    disclaimer: str


class ImageAnalyzeResponse(BaseModel):
    """Structured OCR + scam analysis response returned by POST /api/analyze-image."""

    filename: str
    extracted_text: str
    ocr_confidence: float
    line_count: int
    analysis: AnalyzeResponse


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Return clean validation errors for empty or invalid payloads."""
    errors = exc.errors()
    first_msg = "Invalid input payload."
    if errors:
        raw_msg = errors[0].get("msg", first_msg)
        first_msg = raw_msg.replace("Value error, ", "")
    return JSONResponse(
        status_code=422,
        content={
            "error": "ValidationError",
            "detail": first_msg,
        },
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Prevent unhandled internal errors from leaking stack traces."""
    return JSONResponse(
        status_code=500,
        content={
            "error": "InternalServerError",
            "detail": "An unexpected server error occurred while processing the request.",
        },
    )


@app.get("/")
def read_root():
    """Serve built React SPA in single-service production, or API welcome JSON."""
    if SERVE_FRONTEND and FRONTEND_INDEX.exists():
        return FileResponse(FRONTEND_INDEX)
    return _api_welcome_payload()


@app.get("/api")
def read_api_info() -> dict:
    """API welcome endpoint (always returns JSON even when SPA is mounted at /)."""
    return _api_welcome_payload()


def _api_welcome_payload() -> dict:
    ml_status = get_ml_status()
    return {
        "name": "ScamShield API",
        "project": "Nexora AI Lab - ScamShield",
        "version": "0.5.0-day5",
        "message": "Welcome to the ScamShield API (Day 5 ML + OCR + Persistent Analytics).",
        "ml_model_loaded": ml_status.is_loaded,
        "endpoints": {
            "health": "/health",
            "model_info": "/api/model-info",
            "analyze": "/analyze",
            "analyze_message": "/api/analyze",
            "analyze_url": "/api/analyze-url",
            "analyze_image": "/api/analyze-image",
            "history": "/api/history",
            "analytics": "/api/analytics",
            "docs": "/docs",
        },
    }


@app.get("/health")
def health_check() -> dict:
    """Backend health and Day 2-5 ML/OCR/DB readiness check."""
    ml_status = get_ml_status()
    history_backend = getattr(get_history_store(), "backend_name", "sqlite")
    return {
        "status": "ok",
        "service": "scamshield-backend",
        "mode": "day2-ml-integrated" if ml_status.is_loaded else "day1-keyword-fallback",
        "ml_model_loaded": ml_status.is_loaded,
        "sms_model_loaded": ml_status.sms_model_loaded,
        "url_model_loaded": ml_status.url_model_loaded,
        "ocr_ready": True,
        "history_backend": history_backend,
        "tranco_domains": ml_status.tranco_domain_count,
        "ml_note": ml_status.note,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/model-info")
def model_info() -> Dict[str, Any]:
    """Return real trained model evaluation metrics and dataset statistics."""
    engine = get_ml_engine()
    metadata = engine.get_model_metadata()
    if not metadata:
        raise HTTPException(
            status_code=404,
            detail="Model metadata not found. Run train_models.py first.",
        )
    return metadata


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze_unified(payload: UnifiedAnalyzeRequest) -> AnalyzeResponse:
    """Analyze SMS text, WhatsApp messages, and/or URLs with unified classification and explanation."""
    try:
        engine = get_ml_engine()
        result = engine.analyze_input(message=payload.message, url=payload.url)
        response = AnalyzeResponse(**result)
        is_pure_url = bool(payload.url and not payload.message)
        raw_input = payload.url if is_pure_url else (
            f"{payload.message} {payload.url}".strip() if payload.url else (payload.message or "")
        )
        get_history_store().record_scan(
            scan_type="url" if is_pure_url else "message",
            full_input=raw_input,
            risk_score=response.risk_score,
            risk_level=response.risk_level,
            category=response.category,
            result_payload=response.model_dump(),
        )
        return response
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/analyze", response_model=AnalyzeResponse)
def analyze_scam_message(payload: AnalyzeRequest) -> AnalyzeResponse:
    """Analyze a text message using Day 2-5 ML + heuristics + embedded URL scanning."""
    try:
        engine = get_ml_engine()
        result = engine.analyze_message(payload.message)
        response = AnalyzeResponse(**result)
        get_history_store().record_scan(
            scan_type="message",
            full_input=payload.message,
            risk_score=response.risk_score,
            risk_level=response.risk_level,
            category=response.category,
            result_payload=response.model_dump(),
        )
        return response
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/analyze-url", response_model=UrlAnalyzeResponse)
def analyze_suspicious_url(payload: AnalyzeUrlRequest) -> UrlAnalyzeResponse:
    """Analyze a URL using PhiUSIIL ML model, lexical flags, and Tranco Top-1M."""
    try:
        engine = get_ml_engine()
        result = engine.analyze_url(payload.url)
        response = UrlAnalyzeResponse(**result)
        get_history_store().record_scan(
            scan_type="url",
            full_input=response.url,
            risk_score=response.risk_score,
            risk_level=response.risk_level,
            category=response.verdict,
            result_payload=response.model_dump(),
        )
        return response
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/analyze-image", response_model=ImageAnalyzeResponse)
async def analyze_screenshot(file: UploadFile = File(...)) -> ImageAnalyzeResponse:
    """Extract text from an uploaded SMS/WhatsApp screenshot via OCR and analyze it."""
    filename = file.filename or "screenshot.png"
    ext = Path(filename).suffix.lower()
    content_type = (file.content_type or "").lower()

    if ext and ext not in ALLOWED_IMAGE_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail="Unsupported file type. Upload a PNG, JPG, JPEG, WEBP, or BMP image.",
        )
    if content_type and not content_type.startswith("image/"):
        raise HTTPException(
            status_code=400,
            detail="Uploaded file must be an image.",
        )

    raw_bytes = await file.read()
    if len(raw_bytes) > MAX_IMAGE_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Image exceeds the 10 MB upload limit.",
        )

    try:
        ocr_data = extract_text_from_image_bytes(raw_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    extracted_text = ocr_data["extracted_text"][:MAX_MESSAGE_LENGTH]
    engine = get_ml_engine()
    analysis_result = engine.analyze_message(extracted_text)
    analysis_obj = AnalyzeResponse(**analysis_result)

    get_history_store().record_scan(
        scan_type="ocr",
        full_input=extracted_text,
        risk_score=analysis_obj.risk_score,
        risk_level=analysis_obj.risk_level,
        category=analysis_obj.category,
        result_payload=analysis_obj.model_dump(),
    )

    return ImageAnalyzeResponse(
        filename=filename,
        extracted_text=extracted_text,
        ocr_confidence=ocr_data["ocr_confidence"],
        line_count=ocr_data["line_count"],
        analysis=analysis_obj,
    )


@app.get("/api/history")
def list_scan_history(
    limit: int = Query(25, ge=1, le=100),
    scan_type: Optional[str] = Query(None, pattern="^(message|url|ocr)$"),
) -> Dict[str, Any]:
    """Return persisted scan history items and aggregate dashboard analytics."""
    store = get_history_store()
    return {
        "storage_backend": getattr(store, "backend_name", "sqlite"),
        "items": store.list_scans(limit=limit, scan_type=scan_type),
        "analytics": store.get_analytics(),
    }


@app.get("/api/analytics")
def get_scan_analytics() -> Dict[str, Any]:
    """Return aggregate risk and category analytics across persisted scans."""
    store = get_history_store()
    analytics = store.get_analytics()
    analytics["storage_backend"] = getattr(store, "backend_name", "sqlite")
    return analytics


@app.delete("/api/history/{scan_id}")
def delete_history_entry(scan_id: str) -> Dict[str, Any]:
    """Delete a single persisted scan history entry by ID (SQLite int or Firestore doc ID)."""
    removed = get_history_store().delete_scan(scan_id)
    if not removed:
        raise HTTPException(status_code=404, detail="Scan history entry not found.")
    return {"deleted": True, "id": scan_id}


@app.delete("/api/history")
def clear_all_history() -> Dict[str, Any]:
    """Clear all persisted scan history entries."""
    removed_count = get_history_store().clear_history()
    return {"cleared": True, "removed_count": removed_count}


if SERVE_FRONTEND and FRONTEND_DIST_DIR.exists():
    assets_dir = FRONTEND_DIST_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa_fallback(full_path: str):
        if full_path.startswith("api/") or full_path in {
            "api",
            "health",
            "docs",
            "redoc",
            "openapi.json",
        }:
            raise HTTPException(status_code=404, detail="Not Found")
        candidate = FRONTEND_DIST_DIR / full_path
        if candidate.is_file():
            return FileResponse(candidate)
        if FRONTEND_INDEX.exists():
            return FileResponse(FRONTEND_INDEX)
        raise HTTPException(status_code=404, detail="Not Found")
