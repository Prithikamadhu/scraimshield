import {
  ShieldCheck,
  ArrowRight,
  MessageSquareWarning,
  Gauge,
  Tags,
  Lightbulb,
  Link2,
  Cpu,
  Send,
  SearchCheck,
  ShieldAlert,
  Lock,
  CheckCircle2,
} from "lucide-react";

const FEATURES = [
  {
    icon: MessageSquareWarning,
    title: "SMS & WhatsApp Checker",
    description:
      "Inspect suspicious texts, OTP requests, and urgent chat messages using TF-IDF + Logistic Regression plus keyword rules.",
  },
  {
    icon: Gauge,
    title: "Hybrid Scam Risk Analysis",
    description:
      "Displays real ML scam probability alongside heuristic severity levels (Low, Medium, High, Critical) and matched trigger words.",
  },
  {
    icon: Link2,
    title: "Suspicious URL Checker (Live)",
    description:
      "Evaluates URLs using PhiUSIIL character n-gram & lexical Logistic Regression cross-checked with Tranco Top-1M domains.",
  },
  {
    icon: Tags,
    title: "Scam Category Detection",
    description:
      "Classifies suspected threats across Banking Fraud, Phishing, Prize Scams, Job Scams, Delivery Scams, and Impersonation.",
  },
  {
    icon: Lightbulb,
    title: "Safety Recommendations",
    description:
      "Actionable protective guidance tailored to the detected scam pattern so users know exactly what to do next.",
  },
  {
    icon: Cpu,
    title: "Transparent Model Card",
    description:
      "Reports actual held-out test metrics from UCI SMS Spam Collection and PhiUSIIL evaluations directly from the backend.",
  },
];

const HOW_IT_WORKS = [
  {
    step: "01",
    icon: Send,
    title: "Paste Message or URL",
    description:
      "Enter an unknown SMS, WhatsApp forward, or suspicious link into the ScamShield Dashboard.",
  },
  {
    step: "02",
    icon: SearchCheck,
    title: "FastAPI ML & Lexical Inspection",
    description:
      "FastAPI validates input with Pydantic and scores text/URLs using trained Scikit-learn Logistic Regression pipelines and Tranco lookup.",
  },
  {
    step: "03",
    icon: ShieldAlert,
    title: "Review Risk & Safety Steps",
    description:
      "Inspect the ML probability, risk score, embedded link flags, scam category, and immediate protective actions.",
  },
];

const SAFETY_TIPS = [
  {
    title: "Never Share OTPs, PINs, or CVVs",
    detail:
      "Banks and legitimate payment providers never ask for one-time passcodes, PINs, or remote access apps over SMS or WhatsApp.",
  },
  {
    title: "Beware Artificial Urgency",
    detail:
      "Phrases like 'account suspended', 'final warning', or 'expires today' are designed to make you act before verifying.",
  },
  {
    title: "Verify Links Independently",
    detail:
      "Avoid shortened URLs (`bit.ly`, `tinyurl`) in unsolicited messages. Type official website addresses manually.",
  },
  {
    title: "Reject Upfront Job or Prize Fees",
    detail:
      "No real employer or legitimate lottery requires a registration fee, prepaid task deposit, or gift card to release funds.",
  },
];

export default function HomePage({ onGetStarted, onOpenModelCard, mlLoaded }) {
  return (
    <div className="home-page">
      {/* Hero Section */}
      <section className="hero-section">
        <div className="container hero-grid">
          <div className="hero-content">
            <div className="hero-pill">
              <ShieldCheck size={15} />
              <span>
                Nexora AI Lab •{" "}
                {mlLoaded ? "Day 2 ML-Powered System" : "Full-Stack Prototype"}
              </span>
            </div>

            <h1 className="hero-title">
              <span className="hero-brand">ScamShield</span>
              <span className="hero-tagline">
                &ldquo;Stay Alert. Stay Protected. Detect Scams Before They Reach
                You.&rdquo;
              </span>
            </h1>

            <p className="hero-description">
              A responsive cybersecurity web application built with React, Vite,
              Python FastAPI, and Scikit-learn to detect suspicious SMS/WhatsApp
              messages and phishing URLs while delivering actionable digital
              safety guidance.
            </p>

            <div className="hero-actions">
              <button
                type="button"
                className="btn btn-primary btn-lg"
                onClick={onGetStarted}
              >
                Get Started
                <ArrowRight size={18} />
              </button>
              <button
                type="button"
                className="btn btn-outline btn-lg"
                onClick={onOpenModelCard}
              >
                Model Card &amp; Metrics
              </button>
            </div>
          </div>

          <div className="hero-visual">
            <div className="soc-preview-card">
              <div className="soc-preview-header">
                <span className="soc-dot cyan" />
                <span className="soc-dot blue" />
                <span className="soc-dot slate" />
                <span className="soc-preview-title">
                  ScamShield Detection Stack
                </span>
              </div>

              <div className="soc-preview-body">
                <div className="soc-stat-row">
                  <span>SMS Classifier</span>
                  <strong className="accent-cyan">
                    TF-IDF + Logistic Regression
                  </strong>
                </div>
                <div className="soc-stat-row">
                  <span>URL Classifier</span>
                  <strong>PhiUSIIL + Lexical ML</strong>
                </div>
                <div className="soc-stat-row">
                  <span>Domain Reputation</span>
                  <strong>Tranco Top-1M Index</strong>
                </div>
                <div className="soc-notice">
                  <Lock size={15} />
                  <span>
                    Trained on real UCI SMS Spam Collection &amp; PhiUSIIL
                    datasets with verified held-out metrics.
                  </span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Features Section */}
      <section className="section">
        <div className="container">
          <div className="section-header">
            <span className="eyebrow">Core Capabilities</span>
            <h2>ML-Powered Message &amp; URL Protection</h2>
            <p>
              Combines Scikit-learn text and URL models with transparent
              heuristic explanations and Tranco domain reputation verification.
            </p>
          </div>

          <div className="cards-grid three-col">
            {FEATURES.map(({ icon: Icon, title, description }) => (
              <article key={title} className="feature-card">
                <div className="icon-box">
                  <Icon size={22} />
                </div>
                <h3>{title}</h3>
                <p>{description}</p>
              </article>
            ))}
          </div>
        </div>
      </section>

      {/* How It Works */}
      <section className="section section-alt">
        <div className="container">
          <div className="section-header">
            <span className="eyebrow">Workflow</span>
            <h2>How ScamShield Works</h2>
            <p>
              Three transparent steps from pasting a suspicious message or URL
              to receiving actionable safety guidance.
            </p>
          </div>

          <div className="cards-grid three-col">
            {HOW_IT_WORKS.map(({ step, icon: Icon, title, description }) => (
              <article key={step} className="step-card">
                <div className="step-top">
                  <span className="step-num">{step}</span>
                  <Icon size={22} className="accent-cyan" />
                </div>
                <h3>{title}</h3>
                <p>{description}</p>
              </article>
            ))}
          </div>
        </div>
      </section>

      {/* Online Safety Tips */}
      <section className="section">
        <div className="container">
          <div className="section-header">
            <span className="eyebrow">Cybersecurity Hygiene</span>
            <h2>Essential Online Safety Tips</h2>
            <p>
              Machine learning assists detection, but informed habits remain
              your strongest defense against social engineering.
            </p>
          </div>

          <div className="cards-grid two-col">
            {SAFETY_TIPS.map((tip) => (
              <article key={tip.title} className="tip-card">
                <CheckCircle2 size={22} className="accent-cyan shrink-0" />
                <div>
                  <h3>{tip.title}</h3>
                  <p>{tip.detail}</p>
                </div>
              </article>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}
