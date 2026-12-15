import {
  Landmark,
  KeyRound,
  Gift,
  Briefcase,
  Package,
  Headphones,
  ShieldCheck,
} from "lucide-react";

const CATEGORIES = [
  {
    icon: Landmark,
    name: "Financial / Banking Fraud",
    signals: ["OTP", "KYC", "PAN / Aadhaar", "Account blocked", "UPI", "CVV"],
    advice:
      "Never share OTPs, PINs, or card details. Contact your bank only using official apps or numbers on the back of your card.",
  },
  {
    icon: KeyRound,
    name: "Phishing / Account Verification",
    signals: ["Verify your account", "Reset password", "bit.ly", "Login immediately"],
    advice:
      "Do not open links from unexpected alerts. Open a new tab and type the official service domain manually.",
  },
  {
    icon: Gift,
    name: "Prize / Lottery Scam",
    signals: ["You won", "Lottery", "Cash prize", "Claim now", "Lucky draw"],
    advice:
      "Legitimate promotions never require advance tax, shipping fees, or gift cards to claim winnings.",
  },
  {
    icon: Briefcase,
    name: "Job / Task Scam",
    signals: ["Daily income", "Prepaid task", "Registration fee", "Telegram"],
    advice:
      "Walk away from any job offer requiring upfront deposits or promising guaranteed daily payouts for simple tasks.",
  },
  {
    icon: Package,
    name: "Delivery / Parcel Scam",
    signals: ["Customs fee", "Delivery failed", "Address incomplete", "Tracking link"],
    advice:
      "Check tracking numbers directly on the courier's official website rather than paying fees through SMS links.",
  },
  {
    icon: Headphones,
    name: "Tech Support / Impersonation",
    signals: ["AnyDesk", "TeamViewer", "Remote access", "Virus detected", "Legal action"],
    advice:
      "Never install remote screen-sharing tools at the request of an unsolicited caller or message.",
  },
];

export default function CategoriesPage({ onGoToChecker }) {
  return (
    <div className="page-container">
      <div className="container">
        <div className="page-header">
          <div>
            <span className="eyebrow">Threat Taxonomy &amp; Guidance</span>
            <h1>Scam Categories &amp; Safety Recommendations</h1>
            <p>
              Reference guide of scam categories covered by the Day 1
              keyword-based heuristic engine, along with recommended actions.
            </p>
          </div>

          <button
            type="button"
            className="btn btn-primary"
            onClick={onGoToChecker}
          >
            Test Message in Dashboard
          </button>
        </div>

        <div className="cards-grid two-col">
          {CATEGORIES.map(({ icon: Icon, name, signals, advice }) => (
            <article key={name} className="card category-guide-card">
              <div className="category-guide-head">
                <div className="icon-box">
                  <Icon size={20} />
                </div>
                <h2>{name}</h2>
              </div>

              <div className="detail-block">
                <span className="detail-label">Common Day 1 Signal Keywords</span>
                <div className="keyword-list">
                  {signals.map((sig) => (
                    <span key={sig} className="keyword-pill">
                      {sig}
                    </span>
                  ))}
                </div>
              </div>

              <div className="recommendation-box">
                <h3 className="detail-heading">
                  <ShieldCheck size={16} className="accent-cyan" />
                  Recommended Action
                </h3>
                <p>{advice}</p>
              </div>
            </article>
          ))}
        </div>
      </div>
    </div>
  );
}
