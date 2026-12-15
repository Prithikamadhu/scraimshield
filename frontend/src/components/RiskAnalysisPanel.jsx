import {
  ShieldAlert,
  ShieldCheck,
  Tag,
  AlertTriangle,
  CheckCircle2,
  Info,
  Radar,
  Link2,
  Download,
  Printer,
  Highlighter,
  FileText,
} from "lucide-react";
import { API_BASE_URL } from "../api";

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

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Render analyzed message safely in React JSX with suspicious keywords & URLs highlighted.
 */
function renderHighlightedMessage(text, suspiciousWords) {
  if (!text) return null;

  const phraseTokens = (suspiciousWords || [])
    .filter((w) => w && w !== "external-url")
    .sort((a, b) => b.length - a.length)
    .map((w) => `\\b${escapeRegExp(w)}\\b`);

  const patterns = [];
  if (phraseTokens.length > 0) {
    patterns.push(...phraseTokens);
  }
  if ((suspiciousWords || []).includes("external-url")) {
    patterns.push("https?:\\/\\/[^\\s<>\"']+", "www\\.[^\\s<>\"']+");
  }

  if (patterns.length === 0) {
    return <span>{text}</span>;
  }

  const combinedRegex = new RegExp(`(${patterns.join("|")})`, "gi");
  const parts = text.split(combinedRegex);

  return parts.map((part, idx) => {
    if (!part) return null;
    const isMatch = combinedRegex.test(part);
    combinedRegex.lastIndex = 0;
    if (isMatch) {
      return (
        <mark key={`${idx}-${part}`} className="highlight-signal">
          {part}
        </mark>
      );
    }
    return <span key={`${idx}-${part.slice(0, 8)}`}>{part}</span>;
  });
}

function downloadJsonReport(analyzedMessage, result) {
  const report = {
    generated_by: "Nexora AI Lab - ScamShield",
    generated_at_utc: new Date().toISOString(),
    analyzed_message: analyzedMessage,
    analysis_result: result,
  };
  const blob = new Blob([JSON.stringify(report, null, 2)], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `scamshield-message-report-${Date.now()}.json`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export default function RiskAnalysisPanel({ result, analyzedMessage, loading }) {
  if (loading) {
    return (
      <section className="card analysis-card analysis-empty">
        <Radar size={42} className="accent-cyan pulse" />
        <h3>Running ML &amp; Heuristic Analysis...</h3>
        <p>
          Evaluating text features, keyword rules, and embedded URLs via{" "}
          <code>{`${API_BASE_URL || "same-origin"}/analyze`}</code>.
        </p>
      </section>
    );
  }

  if (!result) {
    return (
      <section className="card analysis-card analysis-empty">
        <ShieldCheck size={42} className="accent-cyan" />
        <h3>Scam Risk Analysis Ready</h3>
        <p>
          Submit a message in the checker to view the TF-IDF + Logistic
          Regression scam probability, combined risk score, inline signal
          highlights, and downloadable safety report.
        </p>
      </section>
    );
  }

  const riskClass = getRiskClass(result.risk_level);
  const mlPercent =
    typeof result.ml_probability === "number"
      ? `${(result.ml_probability * 100).toFixed(1)}%`
      : null;

  return (
    <section className="card analysis-card printable-report" aria-live="polite">
      <div className="analysis-top">
        <div>
          <span className="eyebrow">Scam Risk Analysis</span>
          <h2 className="card-title">
            <ShieldAlert size={22} className="accent-cyan" />
            Inspection Report
          </h2>
        </div>

        <span className={`risk-badge ${riskClass}`}>
          {result.classification
            ? `${result.classification} • ${result.risk_level} Risk`
            : `${result.risk_level} Risk`}
        </span>
      </div>

      {result.explanation && (
        <div className="detail-block">
          <h3 className="detail-heading">
            <FileText size={16} className="accent-cyan" />
            Analysis Explanation
          </h3>
          <p className="muted-text" style={{ color: "var(--slate-200)" }}>
            {result.explanation}
          </p>
        </div>
      )}

      <div className="metrics-grid">
        <div className="metric-box">
          <div className="metric-header">
            <span className="metric-label">Combined Risk Score</span>
            <span className="metric-subtag">
              {result.is_ml_prediction ? "ML + Rules" : "Rule-Based"}
            </span>
          </div>
          <div className="score-display">
            <span className={`score-number ${riskClass}`}>
              {result.risk_score}
            </span>
            <span className="score-denom">/ 100</span>
          </div>
          <div className="progress-track" aria-hidden="true">
            <div
              className={`progress-fill ${riskClass}`}
              style={{ width: `${result.risk_score}%` }}
            />
          </div>
          {mlPercent !== null && (
            <p className="metric-footnote" style={{ marginTop: "0.55rem" }}>
              SMS ML Probability: <strong>{mlPercent}</strong> • Heuristic:{" "}
              <strong>{result.heuristic_score ?? 0}/100</strong>
            </p>
          )}
        </div>

        <div className="metric-box">
          <div className="metric-header">
            <span className="metric-label">Scam Category Detection</span>
            <Tag size={15} className="accent-cyan" />
          </div>
          <div className="category-value">{result.category}</div>
          <p className="metric-footnote">
            Engine: <code>{result.analysis_method}</code>
          </p>
        </div>
      </div>

      {analyzedMessage && (
        <div className="detail-block">
          <h3 className="detail-heading">
            <Highlighter size={16} className="accent-cyan" />
            Inline Signal Highlights
          </h3>
          <div className="highlighted-message-box">
            {renderHighlightedMessage(analyzedMessage, result.suspicious_words)}
          </div>
        </div>
      )}

      <div className="detail-block">
        <h3 className="detail-heading">
          <AlertTriangle size={16} className="accent-cyan" />
          Matched Suspicious Words &amp; Signals
        </h3>
        {result.suspicious_words && result.suspicious_words.length > 0 ? (
          <div className="keyword-list">
            {result.suspicious_words.map((word) => (
              <span key={word} className="keyword-pill">
                {word}
              </span>
            ))}
          </div>
        ) : (
          <p className="muted-text">
            No specific keyword triggers matched; classification relies on ML
            text features.
          </p>
        )}
      </div>

      {result.extracted_urls && result.extracted_urls.length > 0 && (
        <div className="detail-block">
          <h3 className="detail-heading">
            <Link2 size={16} className="accent-cyan" />
            Embedded URL Scan Results
          </h3>
          <div className="embedded-url-list">
            {result.extracted_urls.map((u) => (
              <div key={u.url} className="embedded-url-item">
                <div className="embedded-url-top">
                  <code>{u.domain}</code>
                  <span className={`risk-badge ${getRiskClass(u.risk_level)}`}>
                    {u.verdict} ({u.risk_score}/100)
                  </span>
                </div>
                <p className="metric-footnote">
                  {u.is_tranco_listed
                    ? `Tranco Top-1M Rank: #${u.tranco_rank}`
                    : "Not in Tranco Top-1M"}
                  {u.flags && u.flags.length > 0
                    ? ` • Flags: ${u.flags.join(", ")}`
                    : ""}
                </p>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="recommendation-box">
        <h3 className="detail-heading">
          <CheckCircle2 size={17} className="accent-cyan" />
          Safety Recommendations
        </h3>
        <p>{result.recommendation}</p>
      </div>

      <div className="report-actions no-print">
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => downloadJsonReport(analyzedMessage, result)}
        >
          <Download size={15} />
          Export JSON Report
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => window.print()}
        >
          <Printer size={15} />
          Print / Save PDF
        </button>
      </div>

      <div className="disclaimer-box">
        <Info size={16} />
        <span>{result.disclaimer}</span>
      </div>
    </section>
  );
}
