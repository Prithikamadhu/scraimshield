import { useState } from "react";
import {
  LayoutDashboard,
  Home,
  Link2,
  ScanText,
  Tags,
  FileWarning,
  Menu,
  X,
  Activity,
} from "lucide-react";
import shieldLogo from "../assets/shield-logo.svg";

const NAV_ITEMS = [
  { id: "home", label: "Home", icon: Home },
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "ocr-scanner", label: "OCR Scanner", icon: ScanText },
  { id: "url-checker", label: "URL Checker", icon: Link2 },
  { id: "categories", label: "Scam Categories", icon: Tags },
  { id: "about", label: "About & Model Card", icon: FileWarning },
];

export default function Navbar({ activePage, onNavigate, backendStatus }) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleSelect = (pageId) => {
    onNavigate(pageId);
    setMobileOpen(false);
  };

  const statusLabel =
    backendStatus === "online"
      ? "API Online"
      : backendStatus === "offline"
      ? "API Offline"
      : "Checking API...";

  return (
    <header className="navbar">
      <div className="container navbar-inner">
        <button
          type="button"
          className="brand-button"
          onClick={() => handleSelect("home")}
          aria-label="Go to ScamShield Home"
        >
          <img src={shieldLogo} alt="ScamShield Logo" className="brand-logo" />
          <div className="brand-text">
            <span className="brand-name">ScamShield</span>
            <span className="brand-sub">Nexora AI Lab</span>
          </div>
        </button>

        <nav className="nav-links" aria-label="Main navigation">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              onClick={() => handleSelect(id)}
              className={`nav-link ${activePage === id ? "active" : ""}`}
            >
              <Icon size={16} />
              <span>{label}</span>
            </button>
          ))}
        </nav>

        <div className="navbar-actions">
          <div
            className={`status-pill status-${backendStatus}`}
            title="FastAPI Backend Status (http://127.0.0.1:8000/health)"
          >
            <Activity size={14} />
            <span>{statusLabel}</span>
          </div>

          <button
            type="button"
            className="mobile-menu-btn"
            onClick={() => setMobileOpen((prev) => !prev)}
            aria-label={mobileOpen ? "Close navigation menu" : "Open navigation menu"}
            aria-expanded={mobileOpen}
          >
            {mobileOpen ? <X size={22} /> : <Menu size={22} />}
          </button>
        </div>
      </div>

      {mobileOpen && (
        <div className="mobile-nav">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              onClick={() => handleSelect(id)}
              className={`mobile-nav-link ${activePage === id ? "active" : ""}`}
            >
              <Icon size={18} />
              <span>{label}</span>
            </button>
          ))}
        </div>
      )}
    </header>
  );
}
