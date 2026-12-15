"""
Day 4 OCR Engine for ScamShield Screenshot Scanner.

Uses `rapidocr_onnxruntime` and `Pillow` to extract text from uploaded SMS or
WhatsApp screenshots without requiring external system binaries (such as
Tesseract).
"""

from __future__ import annotations

import io
import threading
from typing import Any, Dict, List, Optional

import numpy as np
from PIL import Image, UnidentifiedImageError
from rapidocr_onnxruntime import RapidOCR

MAX_IMAGE_DIMENSION = 2400

_ocr_lock = threading.Lock()
_ocr_instance: Optional[RapidOCR] = None


def get_ocr_engine() -> RapidOCR:
    """Return a cached, thread-safe RapidOCR instance."""
    global _ocr_instance
    if _ocr_instance is None:
        with _ocr_lock:
            if _ocr_instance is None:
                _ocr_instance = RapidOCR()
    return _ocr_instance


def extract_text_from_image_bytes(image_bytes: bytes) -> Dict[str, Any]:
    """
    Decode image bytes, resize oversized screenshots, and extract text via RapidOCR.

    Raises ValueError for invalid images or screenshots without readable text.
    """
    if not image_bytes:
        raise ValueError("Uploaded image file is empty.")

    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            rgb_img = img.convert("RGB")
            rgb_img.thumbnail((MAX_IMAGE_DIMENSION, MAX_IMAGE_DIMENSION))
            np_img = np.asarray(rgb_img)
    except (UnidentifiedImageError, OSError) as exc:
        raise ValueError(
            "Unable to decode image. Please upload a valid PNG, JPG, or WEBP screenshot."
        ) from exc

    ocr = get_ocr_engine()
    with _ocr_lock:
        result, _ = ocr(np_img)

    if not result:
        raise ValueError("No readable text was detected in the uploaded screenshot.")

    lines: List[str] = []
    confidences: List[float] = []
    for item in result:
        if len(item) >= 3 and str(item[1]).strip():
            lines.append(str(item[1]).strip())
            try:
                confidences.append(float(item[2]))
            except (TypeError, ValueError):
                pass

    extracted_text = "\n".join(lines).strip()
    if not extracted_text:
        raise ValueError("No readable text was detected in the uploaded screenshot.")

    avg_conf = round(sum(confidences) / len(confidences), 4) if confidences else 0.0

    return {
        "extracted_text": extracted_text,
        "ocr_confidence": avg_conf,
        "line_count": len(lines),
    }
