import {
  MessageSquareWarning,
  Search,
  Loader2,
  Trash2,
  AlertCircle,
  Cpu,
} from "lucide-react";

const SAMPLE_MESSAGES = [
  {
    label: "Bank KYC Phishing",
    text: "URGENT: Your bank account has been suspended due to incomplete KYC. Share your OTP or click here https://bit.ly/verify-kyc-now to avoid permanent block.",
  },
  {
    label: "Lottery Prize Scam",
    text: "Congratulations! You won a $5,000 cash prize in our lucky draw. Claim your prize immediately before it expires today!",
  },
  {
    label: "Job Task Scam",
    text: "Part-time job alert: Earn daily income from home with no experience needed. Contact on Telegram and pay a small registration fee for prepaid task access.",
  },
  {
    label: "Safe Message",
    text: "Hi team, reminder that our project sync starts at 4:00 PM today. Please review the Day 2 agenda before joining.",
  },
];

export default function MessageChecker({
  message,
  onMessageChange,
  onAnalyze,
  onClear,
  loading,
  error,
  mlLoaded,
}) {
  const handleSubmit = (e) => {
    e.preventDefault();
    onAnalyze();
  };

  return (
    <section className="card checker-card" aria-labelledby="checker-heading">
      <div className="card-header">
        <div>
          <div className="badge-row">
            <span className="proto-badge">
              <Cpu size={13} />
              {mlLoaded
                ? "Day 2 ML Active • TF-IDF + Logistic Regression"
                : "Day 1 Keyword Fallback Mode"}
            </span>
          </div>
          <h2 id="checker-heading" className="card-title">
            <MessageSquareWarning size={22} className="accent-cyan" />
            SMS / WhatsApp Message Checker
          </h2>
          <p className="card-subtitle">
            Paste any suspicious SMS, WhatsApp, or alert message to score it
            with the trained ML classifier, keyword signals, and automatic URL
            scanning.
          </p>
        </div>
      </div>

      <div className="sample-bar">
        <span className="sample-label">Try sample:</span>
        <div className="sample-chips">
          {SAMPLE_MESSAGES.map((sample) => (
            <button
              key={sample.label}
              type="button"
              className="sample-chip"
              onClick={() => onMessageChange(sample.text)}
              disabled={loading}
            >
              {sample.label}
            </button>
          ))}
        </div>
      </div>

      <form onSubmit={handleSubmit} className="checker-form">
        <label htmlFor="scam-message-input" className="sr-only">
          Message to analyze
        </label>
        <textarea
          id="scam-message-input"
          className="message-textarea"
          rows={6}
          maxLength={5000}
          placeholder="Paste suspicious SMS, WhatsApp message, or alert text here..."
          value={message}
          onChange={(e) => onMessageChange(e.target.value)}
          disabled={loading}
        />

        <div className="form-footer">
          <span className="char-count">{message.length} / 5000 characters</span>

          <div className="form-buttons">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={onClear}
              disabled={loading || !message}
            >
              <Trash2 size={16} />
              Clear
            </button>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={loading}
            >
              {loading ? (
                <>
                  <Loader2 size={17} className="spin" />
                  Analyzing...
                </>
              ) : (
                <>
                  <Search size={17} />
                  Analyze Message
                </>
              )}
            </button>
          </div>
        </div>
      </form>

      {error && (
        <div className="alert-banner alert-error" role="alert">
          <AlertCircle size={18} />
          <span>{error}</span>
        </div>
      )}
    </section>
  );
}
