import {
  Activity,
  Cpu,
  History,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import MessageChecker from "../components/MessageChecker";
import RiskAnalysisPanel from "../components/RiskAnalysisPanel";
import UrlChecker from "../components/UrlChecker";
import ScreenshotScanner from "../components/ScreenshotScanner";
import AnalyticsPanel from "../components/AnalyticsPanel";

const HISTORY_FILTERS = [
  { id: "", label: "All" },
  { id: "message", label: "Messages" },
  { id: "url", label: "URLs" },
  { id: "ocr", label: "OCR" },
];

export default function DashboardPage({
  backendStatus,
  mlLoaded,
  message,
  onMessageChange,
  onAnalyze,
  onClear,
  loading,
  error,
  result,
  analyzedMessage,
  onOcrScanComplete,
  onUrlScanComplete,
  externalUrlResult,
  analytics,
  history,
  historyFilter,
  onHistoryFilterChange,
  onClearHistory,
  onDeleteHistoryItem,
  onSelectHistoryItem,
}) {
  return (
    <div className="page-container">
      <div className="container">
        <div className="page-header">
          <div>
            <span className="eyebrow">Security Operations Workspace</span>
            <h1>ScamShield Detection Dashboard</h1>
            <p>
              Analyze SMS or WhatsApp messages, screenshots (OCR), and
              suspicious URLs with persistent SQLite history and threat
              analytics.
            </p>
          </div>
        </div>

        {/* Summary KPI Strip */}
        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-label">
              <Activity size={16} className="accent-cyan" />
              <span>Backend Connection</span>
            </div>
            <div className="kpi-value">
              {backendStatus === "online"
                ? "Connected (127.0.0.1:8000)"
                : backendStatus === "offline"
                ? "Disconnected"
                : "Checking..."}
            </div>
          </div>

          <div className="kpi-card">
            <div className="kpi-label">
              <Cpu size={16} className="accent-cyan" />
              <span>Active Engine</span>
            </div>
            <div className="kpi-value">
              {mlLoaded ? "ML + Heuristic + OCR" : "Day 1 Keyword Heuristic"}
            </div>
          </div>

          <div className="kpi-card">
            <div className="kpi-label">
              <History size={16} className="accent-cyan" />
              <span>Persisted Scans</span>
            </div>
            <div className="kpi-value">
              {analytics?.total_scans ?? history.length}
            </div>
          </div>

          <div className="kpi-card">
            <div className="kpi-label">
              <ShieldAlert size={16} className="accent-cyan" />
              <span>Latest Risk Level</span>
            </div>
            <div className="kpi-value">
              {result ? `${result.risk_level} (${result.risk_score}/100)` : "None yet"}
            </div>
          </div>
        </div>

        {/* Main Checker + Risk Analysis Grid */}
        <div className="dashboard-grid">
          <MessageChecker
            message={message}
            onMessageChange={onMessageChange}
            onAnalyze={onAnalyze}
            onClear={onClear}
            loading={loading}
            error={error}
            mlLoaded={mlLoaded}
          />
          <RiskAnalysisPanel
            result={result}
            analyzedMessage={analyzedMessage}
            loading={loading}
          />
        </div>

        {/* Screenshot OCR Scanner */}
        <div className="dashboard-section-gap">
          <ScreenshotScanner onScanComplete={onOcrScanComplete} />
        </div>

        {/* Live URL Checker */}
        <div className="dashboard-section-gap">
          <UrlChecker
            onUrlScanComplete={onUrlScanComplete}
            externalUrlResult={externalUrlResult}
          />
        </div>

        {/* Persistent Analytics */}
        <div className="dashboard-section-gap">
          <AnalyticsPanel analytics={analytics} />
        </div>

        {/* Persistent Scan History */}
        <section className="card history-card dashboard-section-gap">
          <div className="history-header">
            <div>
              <h2 className="card-title">
                <History size={20} className="accent-cyan" />
                Persistent Scan History
              </h2>
              <p className="card-subtitle">
                Saved in SQLite (<code>scan_history.sqlite</code>). Click any
                scan to inspect its saved result.
              </p>
            </div>

            <div className="history-controls">
              <div className="sample-chips" role="group" aria-label="Filter scan history">
                {HISTORY_FILTERS.map((f) => (
                  <button
                    key={f.id || "all"}
                    type="button"
                    className={`sample-chip ${
                      historyFilter === f.id ? "chip-active" : ""
                    }`}
                    onClick={() => onHistoryFilterChange(f.id)}
                  >
                    {f.label}
                  </button>
                ))}
              </div>

              {history.length > 0 && (
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={onClearHistory}
                >
                  <Trash2 size={15} />
                  Clear All
                </button>
              )}
            </div>
          </div>

          {history.length === 0 ? (
            <p className="muted-text">
              No persisted scans match this filter yet.
            </p>
          ) : (
            <div className="history-list">
              {history.map((item) => (
                <div key={item.id} className="history-row">
                  <button
                    type="button"
                    className="history-item"
                    onClick={() => onSelectHistoryItem(item)}
                  >
                    <div className="history-item-top">
                      <div className="history-badges">
                        <span className="history-type-tag">
                          {item.scan_type.toUpperCase()}
                        </span>
                        <span className="history-category">{item.category}</span>
                      </div>
                      <span className="history-score">
                        {item.risk_level} ({item.risk_score}/100)
                      </span>
                    </div>
                    <p className="history-snippet">{item.input_preview}</p>
                  </button>

                  <button
                    type="button"
                    className="history-delete-btn"
                    aria-label={`Delete scan ${item.id}`}
                    title="Delete scan"
                    onClick={() => onDeleteHistoryItem(item.id)}
                  >
                    <X size={16} />
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
