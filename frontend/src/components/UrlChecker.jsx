import { useState } from "react";
import {
  Link2,
  Search,
  Loader2,
  AlertCircle,
  Globe,
  ShieldCheck,
  ShieldAlert,
  Info,
  Cpu,
  Download,
} from "lucide-react";
import { analyzeUrlApi } from "../api";

const SAMPLE_URLS = [
  { label: "Google (Safe)", url: "https://www.google.com" },
  { label: "GitHub Login (Tranco)", url: "https://github.com/login" },
  {
    label: "Suspicious KYC Link",
    url: "http://verify-bank-kyc-update.xyz/login",
  },
  {
    label: "IP Credential Phish",
    url: "http://192.168.1.45/secure/otp-verify",
  },
  { label: "URL Shortener", url: "https://bit.ly/verify-kyc-now" },
];

function getRiskClass(level) {
  switch ((level || "").toLowerCase()) {
    case "critical":
      return "risk-critical";
    case "high":
      return "risk-high";
    case "medium":
      return "risk-medium";
    default:
      return "risk-low";
  }
}

export default function UrlChecker({
  onUrlScanComplete,
  externalUrlResult,
}) {
  const [urlInput, setUrlInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [localUrlResult, setLocalUrlResult] = useState(null);

  const urlResult = localUrlResult ?? externalUrlResult ?? null;

  const handleAnalyzeUrl = async (e) => {
    e.preventDefault();
    const trimmed = urlInput.trim();
    if (!trimmed) {
      setError("Please enter a URL or domain to inspect.");
      return;
    }

    setError("");
    setLoading(true);
    try {
      const data = await analyzeUrlApi(trimmed);
      setLocalUrlResult(data);
      if (onUrlScanComplete) {
        onUrlScanComplete(data);
      }
    } catch (err) {
      setError(err.message || "Failed to analyze URL.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="card url-card" aria-labelledby="url-checker-heading">
      <div className="card-header">
        <div className="badge-row">
          <span className="proto-badge">
            <Cpu size={13} />
            Day 2 Active • PhiUSIIL ML + Tranco Top-1M
          </span>
        </div>
        <h2 id="url-checker-heading" className="card-title">
          <Link2 size={22} className="accent-cyan" />
          Suspicious URL Checker
        </h2>
        <p className="card-subtitle">
          Inspect URLs without opening them using our PhiUSIIL-trained character
          n-gram &amp; lexical Logistic Regression model cross-checked against
          the Tranco Top-1M legitimate domain index.
        </p>
      </div>

      <div className="sample-bar">
        <span className="sample-label">Try URL:</span>
        <div className="sample-chips">
          {SAMPLE_URLS.map((item) => (
            <button
              key={item.label}
              type="button"
              className="sample-chip"
              onClick={() => {
                setUrlInput(item.url);
                setError("");
              }}
              disabled={loading}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>

      <form onSubmit={handleAnalyzeUrl} className="url-form">
        <label htmlFor="url-checker-input" className="sr-only">
          Suspicious URL input
        </label>
        <input
          id="url-checker-input"
          type="text"
          className="url-input"
          placeholder="https://example-suspicious-login.com/verify"
          value={urlInput}
          onChange={(e) => {
            setUrlInput(e.target.value);
            if (error) setError("");
          }}
          disabled={loading}
        />
        <button type="submit" className="btn btn-primary" disabled={loading}>
          {loading ? (
            <>
              <Loader2 size={16} className="spin" />
              Checking...
            </>
          ) : (
            <>
              <Search size={16} />
              Check URL
            </>
          )}
        </button>
      </form>

      {error && (
        <div className="alert-banner alert-error" role="alert">
          <AlertCircle size={18} />
          <span>{error}</span>
        </div>
      )}

      {urlResult && (
        <div className="url-result-panel" aria-live="polite">
          <div className="analysis-top">
            <div>
              <span className="eyebrow">URL Inspection Result</span>
              <h3 className="card-title" style={{ marginTop: "0.2rem" }}>
                {urlResult.risk_score >= 50 ? (
                  <ShieldAlert size={20} className="accent-cyan" />
                ) : (
                  <ShieldCheck size={20} className="accent-cyan" />
                )}
                {urlResult.verdict}
              </h3>
            </div>
            <span className={`risk-badge ${getRiskClass(urlResult.risk_level)}`}>
              {urlResult.risk_level} ({urlResult.risk_score}/100)
            </span>
          </div>

          <div className="metrics-grid">
            <div className="metric-box">
              <div className="metric-header">
                <span className="metric-label">Registered Domain</span>
                <Globe size={15} className="accent-cyan" />
              </div>
              <div className="category-value">{urlResult.domain}</div>
              <p className="metric-footnote">
                {urlResult.is_tranco_listed
                  ? `Tranco Top-1M Rank: #${urlResult.tranco_rank.toLocaleString()}`
                  : "Not found in Tranco Top-1M legitimate domains"}
              </p>
            </div>

            <div className="metric-box">
              <div className="metric-header">
                <span className="metric-label">PhiUSIIL ML Score</span>
                <span className="metric-subtag">Lexical + Char-TF-IDF</span>
              </div>
              <div className="category-value">
                {typeof urlResult.phishing_probability === "number"
                  ? `${(urlResult.phishing_probability * 100).toFixed(1)}% raw phishing prob`
                  : "Lexical fallback"}
              </div>
              <p className="metric-footnote">
                Adjusted Risk Score: <strong>{urlResult.risk_score}/100</strong>
              </p>
            </div>
          </div>

          <div className="detail-block">
            <span className="detail-label">Detected Structural Flags</span>
            {urlResult.flags && urlResult.flags.length > 0 ? (
              <div className="keyword-list">
                {urlResult.flags.map((flag) => (
                  <span key={flag} className="keyword-pill">
                    {flag}
                  </span>
                ))}
              </div>
            ) : (
              <p className="muted-text">
                No suspicious lexical URL flags detected.
              </p>
            )}
          </div>

          <div className="recommendation-box">
            <p>{urlResult.recommendation}</p>
          </div>

          <div className="report-actions no-print">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => {
                const payload = {
                  generated_by: "Nexora AI Lab - ScamShield",
                  generated_at_utc: new Date().toISOString(),
                  url_analysis: urlResult,
                };
                const blob = new Blob([JSON.stringify(payload, null, 2)], {
                  type: "application/json",
                });
                const dlUrl = URL.createObjectURL(blob);
                const link = document.createElement("a");
                link.href = dlUrl;
                link.download = `scamshield-url-report-${Date.now()}.json`;
                document.body.appendChild(link);
                link.click();
                document.body.removeChild(link);
                URL.revokeObjectURL(dlUrl);
              }}
            >
              <Download size={15} />
              Export URL Report (JSON)
            </button>
          </div>

          <div className="disclaimer-box">
            <Info size={16} />
            <span>{urlResult.disclaimer}</span>
          </div>
        </div>
      )}
    </section>
  );
}
