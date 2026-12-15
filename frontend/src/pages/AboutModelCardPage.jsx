import { useEffect, useState } from "react";
import {
  Info,
  AlertTriangle,
  Database,
  Layers,
  Code2,
  CheckCircle2,
  BarChart3,
} from "lucide-react";
import { fetchModelInfo } from "../api";

function formatPct(val) {
  return typeof val === "number" ? `${(val * 100).toFixed(2)}%` : "N/A";
}

export default function AboutModelCardPage({ onGoToDashboard }) {
  const [modelInfo, setModelInfo] = useState(null);
  const [infoError, setInfoError] = useState("");

  useEffect(() => {
    let active = true;
    fetchModelInfo()
      .then((data) => {
        if (active) setModelInfo(data);
      })
      .catch(() => {
        if (active) {
          setInfoError(
            "Unable to load live model metrics from http://127.0.0.1:8000/api/model-info."
          );
        }
      });
    return () => {
      active = false;
    };
  }, []);

  const sms = modelInfo?.sms_model;
  const url = modelInfo?.url_model;
  const tranco = modelInfo?.tranco_index;

  return (
    <div className="page-container">
      <div className="container">
        <div className="page-header">
          <div>
            <span className="eyebrow">Project Documentation &amp; Model Card</span>
            <h1>About ScamShield &amp; Day 2 Model Card</h1>
            <p>
              Nexora AI Lab – ScamShield architecture, real held-out evaluation
              metrics from trained Scikit-learn pipelines, and known limitations.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-primary"
            onClick={onGoToDashboard}
          >
            Open Dashboard
          </button>
        </div>

        <div className="about-grid">
          {/* About Project */}
          <section className="card">
            <h2 className="card-title">
              <Info size={21} className="accent-cyan" />
              About the Project
            </h2>
            <p className="body-copy">
              <strong>ScamShield</strong> is a full-stack cybersecurity web
              application developed under <strong>Nexora AI Lab</strong>.
              Day 2 upgrades the Day 1 React + FastAPI foundation with trained{" "}
              <strong>TF-IDF + Logistic Regression</strong> models for SMS
              messages and phishing URLs, backed by the{" "}
              <strong>Tranco Top-1M</strong> legitimate domain index.
            </p>

            <div className="stack-list">
              <div className="stack-item">
                <Code2 size={18} className="accent-cyan" />
                <div>
                  <strong>Frontend</strong>
                  <span>React.js, Vite, JavaScript, CSS, Lucide React</span>
                </div>
              </div>
              <div className="stack-item">
                <Layers size={18} className="accent-cyan" />
                <div>
                  <strong>Backend</strong>
                  <span>Python, FastAPI, Uvicorn, Pydantic</span>
                </div>
              </div>
              <div className="stack-item">
                <Database size={18} className="accent-cyan" />
                <div>
                  <strong>AI / ML Pipeline (Day 2)</strong>
                  <span>
                    Pandas, Scikit-learn (TF-IDF + Logistic Regression), Joblib
                  </span>
                </div>
              </div>
            </div>
          </section>

          {/* Limitations / Model Card */}
          <section className="card model-card">
            <div className="badge-row">
              <span className="proto-badge">
                <AlertTriangle size={13} />
                Day 2 Transparency &amp; Limitations
              </span>
            </div>
            <h2 className="card-title">Model Limitations</h2>

            <ul className="card-bullets">
              <li>
                <CheckCircle2 size={17} className="bullet-ok" />
                <span>
                  <strong>SMS Corpus Vintage:</strong> The UCI SMS Spam
                  Collection (5,572 messages) dates from 2012, so modern UPI/KYC
                  and Telegram task scams are reinforced with Day 1 keyword
                  heuristics in our hybrid scorer.
                </span>
              </li>
              <li>
                <CheckCircle2 size={17} className="bullet-ok" />
                <span>
                  <strong>PhiUSIIL Path Bias &amp; Tranco Safeguard:</strong>{" "}
                  In PhiUSIIL, legitimate URLs are predominantly root homepages
                  while phishing URLs include paths like <code>/login</code>.
                  We cross-check non-shortener domains against Tranco Top-1M to
                  prevent false alarms on legitimate login pages.
                </span>
              </li>
              <li>
                <CheckCircle2 size={17} className="bullet-ok" />
                <span>
                  <strong>Lexical-Only URL Inspection:</strong> URLs are
                  evaluated structurally without fetching external web pages, so
                  compromised pages hosted on reputable domains or newly
                  registered clean-looking links may require manual verification.
                </span>
              </li>
            </ul>
          </section>
        </div>

        {/* Live Evaluated Model Metrics */}
        <section className="card dashboard-section-gap">
          <h2 className="card-title">
            <BarChart3 size={21} className="accent-cyan" />
            Evaluated Held-Out Test Metrics (From{" "}
            <code>models/model_metadata.json</code>)
          </h2>

          {infoError && (
            <div className="alert-banner alert-error">{infoError}</div>
          )}

          {!modelInfo && !infoError && (
            <p className="muted-text">Loading model evaluation metrics...</p>
          )}

          {modelInfo && (
            <div className="cards-grid three-col" style={{ marginTop: "1rem" }}>
              <div className="roadmap-box">
                <h3>{sms?.dataset}</h3>
                <p>
                  <strong>Samples:</strong> {sms?.total_samples.toLocaleString()}{" "}
                  ({sms?.train_samples} train / {sms?.test_samples} test)
                </p>
                <p>
                  <strong>Algorithm:</strong> {sms?.algorithm}
                </p>
                <ul className="metric-list">
                  <li>Accuracy: {formatPct(sms?.metrics?.accuracy)}</li>
                  <li>Precision: {formatPct(sms?.metrics?.precision)}</li>
                  <li>Recall: {formatPct(sms?.metrics?.recall)}</li>
                  <li>F1 Score: {formatPct(sms?.metrics?.f1_score)}</li>
                  <li>ROC-AUC: {formatPct(sms?.metrics?.roc_auc)}</li>
                </ul>
              </div>

              <div className="roadmap-box">
                <h3>{url?.dataset}</h3>
                <p>
                  <strong>Samples:</strong> {url?.total_samples.toLocaleString()}{" "}
                  ({url?.train_samples.toLocaleString()} train /{" "}
                  {url?.test_samples.toLocaleString()} test)
                </p>
                <p>
                  <strong>Algorithm:</strong> {url?.algorithm}
                </p>
                <ul className="metric-list">
                  <li>Accuracy: {formatPct(url?.metrics?.accuracy)}</li>
                  <li>Precision: {formatPct(url?.metrics?.precision)}</li>
                  <li>Recall: {formatPct(url?.metrics?.recall)}</li>
                  <li>F1 Score: {formatPct(url?.metrics?.f1_score)}</li>
                  <li>ROC-AUC: {formatPct(url?.metrics?.roc_auc)}</li>
                </ul>
              </div>

              <div className="roadmap-box">
                <h3>{tranco?.dataset}</h3>
                <p>
                  <strong>Indexed Domains:</strong>{" "}
                  {tranco?.total_domains?.toLocaleString()}
                </p>
                <p>
                  <strong>Artifact:</strong> <code>{tranco?.artifact}</code>
                </p>
                <p style={{ marginTop: "0.5rem" }}>
                  Used as a domain reputation cross-reference alongside the
                  PhiUSIIL lexical URL classifier (excluding URL shorteners).
                </p>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
