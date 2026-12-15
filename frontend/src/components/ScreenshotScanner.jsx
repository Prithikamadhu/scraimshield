import { useEffect, useRef, useState } from "react";
import {
  ImagePlus,
  ScanText,
  Loader2,
  Trash2,
  AlertCircle,
  CheckCircle2,
  Cpu,
} from "lucide-react";
import { analyzeImageApi } from "../api";

export default function ScreenshotScanner({ onScanComplete }) {
  const [file, setFile] = useState(null);
  const [previewUrl, setPreviewUrl] = useState("");
  const [dragActive, setDragActive] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [ocrMeta, setOcrMeta] = useState(null);
  const fileInputRef = useRef(null);

  useEffect(() => {
    if (!file) {
      setPreviewUrl("");
      return;
    }
    const objUrl = URL.createObjectURL(file);
    setPreviewUrl(objUrl);
    return () => URL.revokeObjectURL(objUrl);
  }, [file]);

  const selectFile = (chosen) => {
    if (!chosen) return;
    if (!chosen.type.startsWith("image/")) {
      setError("Please select a valid image file (PNG, JPG, WEBP, or BMP).");
      return;
    }
    if (chosen.size > 10 * 1024 * 1024) {
      setError("Image file exceeds the 10 MB size limit.");
      return;
    }
    setFile(chosen);
    setError("");
    setOcrMeta(null);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setDragActive(false);
    const dropped = e.dataTransfer?.files?.[0];
    if (dropped) selectFile(dropped);
  };

  const handleScan = async () => {
    if (!file) {
      setError("Please upload an SMS or WhatsApp screenshot first.");
      return;
    }
    setError("");
    setLoading(true);
    try {
      const data = await analyzeImageApi(file);
      setOcrMeta({
        filename: data.filename,
        extracted_text: data.extracted_text,
        ocr_confidence: data.ocr_confidence,
        line_count: data.line_count,
      });
      if (onScanComplete) {
        onScanComplete(data.extracted_text, data.analysis);
      }
    } catch (err) {
      setError(err.message || "Failed to scan screenshot.");
    } finally {
      setLoading(false);
    }
  };

  const handleClear = () => {
    setFile(null);
    setError("");
    setOcrMeta(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

  return (
    <section className="card ocr-card" aria-labelledby="ocr-scanner-heading">
      <div className="card-header">
        <div className="badge-row">
          <span className="proto-badge">
            <Cpu size={13} />
            Day 4 Active • RapidOCR + ML Pipeline
          </span>
        </div>
        <h2 id="ocr-scanner-heading" className="card-title">
          <ScanText size={22} className="accent-cyan" />
          Screenshot / Image Scam Scanner (OCR)
        </h2>
        <p className="card-subtitle">
          Upload an SMS, WhatsApp, or email screenshot (PNG, JPG, WEBP).
          ScamShield extracts the text on-server with RapidOCR and runs full ML,
          keyword, and URL analysis.
        </p>
      </div>

      <div
        className={`dropzone ${dragActive ? "dropzone-active" : ""}`}
        onDragOver={(e) => {
          e.preventDefault();
          setDragActive(true);
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={handleDrop}
        onClick={() => fileInputRef.current?.click()}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            fileInputRef.current?.click();
          }
        }}
      >
        <input
          ref={fileInputRef}
          type="file"
          accept="image/png,image/jpeg,image/webp,image/bmp"
          className="sr-only"
          onChange={(e) => selectFile(e.target.files?.[0])}
        />
        <ImagePlus size={28} className="accent-cyan" />
        <p className="dropzone-title">
          {file
            ? `Selected: ${file.name} (${(file.size / 1024).toFixed(1)} KB)`
            : "Click or drag & drop a screenshot here"}
        </p>
        <span className="dropzone-hint">
          Supports PNG, JPG, WEBP, BMP up to 10 MB
        </span>
      </div>

      {previewUrl && (
        <div className="ocr-preview-grid">
          <div className="ocr-image-wrap">
            <img
              src={previewUrl}
              alt="Uploaded screenshot preview"
              className="ocr-preview-img"
            />
          </div>

          <div className="ocr-actions-col">
            <div className="form-buttons">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={handleClear}
                disabled={loading}
              >
                <Trash2 size={15} />
                Remove
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={handleScan}
                disabled={loading}
              >
                {loading ? (
                  <>
                    <Loader2 size={16} className="spin" />
                    Extracting &amp; Analyzing...
                  </>
                ) : (
                  <>
                    <ScanText size={16} />
                    Scan Screenshot
                  </>
                )}
              </button>
            </div>

            {ocrMeta && (
              <div className="ocr-extracted-box">
                <div className="ocr-meta-row">
                  <CheckCircle2 size={16} className="accent-cyan" />
                  <strong>OCR Extraction Complete</strong>
                  <span>
                    Confidence: {(ocrMeta.ocr_confidence * 100).toFixed(1)}% •{" "}
                    {ocrMeta.line_count} line(s)
                  </span>
                </div>
                <pre className="ocr-extracted-text">{ocrMeta.extracted_text}</pre>
              </div>
            )}
          </div>
        </div>
      )}

      {error && (
        <div className="alert-banner alert-error" role="alert">
          <AlertCircle size={18} />
          <span>{error}</span>
        </div>
      )}
    </section>
  );
}
