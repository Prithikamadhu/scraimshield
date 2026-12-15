import { BarChart3, Layers, ShieldAlert, TrendingUp } from "lucide-react";

const RISK_META = [
  { key: "Critical", label: "Critical", barClass: "risk-critical" },
  { key: "High", label: "High", barClass: "risk-high" },
  { key: "Medium", label: "Medium", barClass: "risk-medium" },
  { key: "Low", label: "Low", barClass: "risk-low" },
];

export default function AnalyticsPanel({ analytics }) {
  const total = analytics?.total_scans ?? 0;
  const avgScore = analytics?.average_risk_score ?? 0;
  const byRisk = analytics?.by_risk_level ?? {
    Low: 0,
    Medium: 0,
    High: 0,
    Critical: 0,
  };
  const byType = analytics?.by_scan_type ?? { message: 0, url: 0, ocr: 0 };
  const topCategories = analytics?.top_categories ?? [];
  const maxCatCount = Math.max(
    1,
    ...topCategories.map((c) => Number(c.count) || 0)
  );

  return (
    <section
      className="card analytics-card"
      aria-labelledby="analytics-heading"
    >
      <div className="analytics-header">
        <div>
          <span className="eyebrow">Persistent SQLite Telemetry</span>
          <h2 id="analytics-heading" className="card-title">
            <BarChart3 size={21} className="accent-cyan" />
            Threat &amp; Scan Analytics
          </h2>
          <p className="card-subtitle">
            Aggregate risk distribution, channel volume, and top scam categories
            across all stored scans.
          </p>
        </div>

        <div className="analytics-summary-pills">
          <div className="summary-stat">
            <span>Total Scans</span>
            <strong>{total}</strong>
          </div>
          <div className="summary-stat">
            <span>Avg Risk Score</span>
            <strong className="accent-cyan">{avgScore} / 100</strong>
          </div>
        </div>
      </div>

      {total === 0 ? (
        <p className="muted-text">
          Run a message, URL, or screenshot scan to populate persistent
          analytics charts.
        </p>
      ) : (
        <div className="analytics-grid">
          {/* Risk Level Distribution */}
          <div className="analytics-box">
            <h3 className="detail-heading">
              <ShieldAlert size={16} className="accent-cyan" />
              Risk Level Breakdown
            </h3>

            <div className="stacked-bar" aria-label="Risk distribution bar">
              {RISK_META.map(({ key, barClass }) => {
                const count = byRisk[key] || 0;
                if (!count) return null;
                const pct = (count / total) * 100;
                return (
                  <div
                    key={key}
                    className={`stacked-segment ${barClass}`}
                    style={{ width: `${pct}%` }}
                    title={`${key}: ${count} (${pct.toFixed(1)}%)`}
                  />
                );
              })}
            </div>

            <div className="bar-rows">
              {RISK_META.map(({ key, label, barClass }) => {
                const count = byRisk[key] || 0;
                const pct = total ? Math.round((count / total) * 100) : 0;
                return (
                  <div key={key} className="bar-row">
                    <span className="bar-row-label">{label}</span>
                    <div className="progress-track">
                      <div
                        className={`progress-fill ${barClass}`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                    <span className="bar-row-val">
                      {count} ({pct}%)
                    </span>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Scan Channels */}
          <div className="analytics-box">
            <h3 className="detail-heading">
              <Layers size={16} className="accent-cyan" />
              Scans by Channel
            </h3>
            <div className="channel-cards">
              <div className="channel-tile">
                <span>Messages</span>
                <strong>{byType.message || 0}</strong>
              </div>
              <div className="channel-tile">
                <span>URLs</span>
                <strong>{byType.url || 0}</strong>
              </div>
              <div className="channel-tile">
                <span>OCR Images</span>
                <strong>{byType.ocr || 0}</strong>
              </div>
            </div>
          </div>

          {/* Top Categories */}
          <div className="analytics-box">
            <h3 className="detail-heading">
              <TrendingUp size={16} className="accent-cyan" />
              Top Detected Categories
            </h3>
            <div className="bar-rows">
              {topCategories.map((item) => {
                const pct = Math.round((item.count / maxCatCount) * 100);
                return (
                  <div key={item.category} className="cat-row">
                    <div className="cat-row-head">
                      <span>{item.category}</span>
                      <strong>{item.count}</strong>
                    </div>
                    <div className="progress-track">
                      <div
                        className="progress-fill bar-cyan"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
