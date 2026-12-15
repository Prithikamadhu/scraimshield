import { Shield } from "lucide-react";

export default function Footer({ onNavigate }) {
  return (
    <footer className="footer">
      <div className="container footer-inner">
        <div className="footer-brand">
          <div className="footer-logo-row">
            <Shield size={20} className="accent-cyan" />
            <strong>ScamShield</strong>
            <span className="footer-divider">|</span>
            <span>Nexora AI Lab</span>
          </div>
          <p className="footer-note">
            Day 1 Full-Stack Prototype: React + Vite + FastAPI. Keyword-based
            heuristic analysis only — prepared for Day 2 ML integration.
          </p>
        </div>

        <div className="footer-links">
          <button type="button" onClick={() => onNavigate("home")}>
            Home
          </button>
          <button type="button" onClick={() => onNavigate("dashboard")}>
            Dashboard
          </button>
          <button type="button" onClick={() => onNavigate("categories")}>
            Categories
          </button>
          <button type="button" onClick={() => onNavigate("about")}>
            Model Card
          </button>
        </div>
      </div>
    </footer>
  );
}
