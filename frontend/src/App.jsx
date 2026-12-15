import { useCallback, useEffect, useState } from "react";
import Navbar from "./components/Navbar";
import Footer from "./components/Footer";
import UrlChecker from "./components/UrlChecker";
import ScreenshotScanner from "./components/ScreenshotScanner";
import RiskAnalysisPanel from "./components/RiskAnalysisPanel";
import HomePage from "./pages/HomePage";
import DashboardPage from "./pages/DashboardPage";
import CategoriesPage from "./pages/CategoriesPage";
import AboutModelCardPage from "./pages/AboutModelCardPage";
import {
  analyzeMessageApi,
  checkBackendHealth,
  clearHistoryApi,
  deleteHistoryItemApi,
  fetchHistoryApi,
} from "./api";

export default function App() {
  const [activePage, setActivePage] = useState("home");
  const [backendStatus, setBackendStatus] = useState("checking");
  const [mlLoaded, setMlLoaded] = useState(false);
  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [analyzedMessage, setAnalyzedMessage] = useState("");
  const [selectedUrlResult, setSelectedUrlResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [analytics, setAnalytics] = useState(null);
  const [historyFilter, setHistoryFilter] = useState("");

  const refreshHistory = useCallback(
    async (filterValue = historyFilter) => {
      try {
        const data = await fetchHistoryApi(25, filterValue);
        setHistory(data.items || []);
        setAnalytics(data.analytics || null);
      } catch {
        // Keep current state if backend is offline
      }
    },
    [historyFilter]
  );

  useEffect(() => {
    let active = true;

    async function verifyHealth() {
      try {
        const health = await checkBackendHealth();
        if (active) {
          setBackendStatus("online");
          setMlLoaded(Boolean(health?.ml_model_loaded));
        }
      } catch {
        if (active) {
          setBackendStatus("offline");
          setMlLoaded(false);
        }
      }
    }

    verifyHealth();
    const timer = setInterval(verifyHealth, 15000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    refreshHistory(historyFilter);
  }, [historyFilter, refreshHistory]);

  const navigateTo = (page) => {
    setActivePage(page);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const handleAnalyze = async () => {
    const trimmed = message.trim();
    if (!trimmed) {
      setError("Please enter a message before clicking Analyze Message.");
      return;
    }

    setError("");
    setLoading(true);

    try {
      const data = await analyzeMessageApi(trimmed);
      setResult(data);
      setAnalyzedMessage(trimmed);
      setBackendStatus("online");
      setMlLoaded(Boolean(data?.is_ml_prediction));
      await refreshHistory();
    } catch (err) {
      setError(err.message || "Failed to analyze message.");
      if (err.message?.includes("Unable to reach")) {
        setBackendStatus("offline");
      }
    } finally {
      setLoading(false);
    }
  };

  const handleClear = () => {
    setMessage("");
    setError("");
    setResult(null);
    setAnalyzedMessage("");
  };

  const handleSelectHistoryItem = (item) => {
    if (item.scan_type === "url") {
      setSelectedUrlResult(item.result);
      return;
    }
    setMessage(item.full_input);
    setAnalyzedMessage(item.full_input);
    setResult(item.result);
    setError("");
  };

  const handleOcrScanComplete = async (extractedText, analysisResult) => {
    setMessage(extractedText);
    setAnalyzedMessage(extractedText);
    setResult(analysisResult);
    setError("");
    setBackendStatus("online");
    setMlLoaded(Boolean(analysisResult?.is_ml_prediction));
    await refreshHistory();
  };

  const handleUrlScanComplete = async (urlRes) => {
    setSelectedUrlResult(urlRes);
    await refreshHistory();
  };

  const handleDeleteHistoryItem = async (scanId) => {
    try {
      await deleteHistoryItemApi(scanId);
      await refreshHistory();
    } catch {
      // Ignore transient errors
    }
  };

  const handleClearHistory = async () => {
    try {
      await clearHistoryApi();
      await refreshHistory();
    } catch {
      // Ignore transient errors
    }
  };

  return (
    <div className="app-shell">
      <Navbar
        activePage={activePage}
        onNavigate={navigateTo}
        backendStatus={backendStatus}
      />

      <main className="main-content">
        {activePage === "home" && (
          <HomePage
            onGetStarted={() => navigateTo("dashboard")}
            onOpenModelCard={() => navigateTo("about")}
            mlLoaded={mlLoaded}
          />
        )}

        {activePage === "dashboard" && (
          <DashboardPage
            backendStatus={backendStatus}
            mlLoaded={mlLoaded}
            message={message}
            onMessageChange={(val) => {
              setMessage(val);
              if (error) setError("");
            }}
            onAnalyze={handleAnalyze}
            onClear={handleClear}
            loading={loading}
            error={error}
            result={result}
            analyzedMessage={analyzedMessage}
            onOcrScanComplete={handleOcrScanComplete}
            onUrlScanComplete={handleUrlScanComplete}
            externalUrlResult={selectedUrlResult}
            analytics={analytics}
            history={history}
            historyFilter={historyFilter}
            onHistoryFilterChange={setHistoryFilter}
            onClearHistory={handleClearHistory}
            onDeleteHistoryItem={handleDeleteHistoryItem}
            onSelectHistoryItem={handleSelectHistoryItem}
          />
        )}

        {activePage === "ocr-scanner" && (
          <div className="page-container">
            <div className="container">
              <div className="page-header">
                <div>
                  <span className="eyebrow">Day 4 Active Module</span>
                  <h1>Screenshot / Image Scam Scanner (OCR)</h1>
                  <p>
                    Upload an SMS or WhatsApp screenshot to extract text with
                    RapidOCR and inspect it with ScamShield ML models.
                  </p>
                </div>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => navigateTo("dashboard")}
                >
                  Open Full Dashboard
                </button>
              </div>
              <div className="dashboard-grid">
                <ScreenshotScanner onScanComplete={handleOcrScanComplete} />
                <RiskAnalysisPanel
                  result={result}
                  analyzedMessage={analyzedMessage}
                  loading={false}
                />
              </div>
            </div>
          </div>
        )}

        {activePage === "url-checker" && (
          <div className="page-container">
            <div className="container">
              <div className="page-header">
                <div>
                  <span className="eyebrow">Day 2 Active Module</span>
                  <h1>Suspicious URL Checker</h1>
                  <p>
                    Inspect URLs using the PhiUSIIL phishing classifier, lexical
                    risk flags, and Tranco Top-1M domain reputation index.
                  </p>
                </div>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => navigateTo("dashboard")}
                >
                  Back to Message Checker
                </button>
              </div>
              <UrlChecker
                onUrlScanComplete={handleUrlScanComplete}
                externalUrlResult={selectedUrlResult}
              />
            </div>
          </div>
        )}

        {activePage === "categories" && (
          <CategoriesPage onGoToChecker={() => navigateTo("dashboard")} />
        )}

        {activePage === "about" && (
          <AboutModelCardPage onGoToDashboard={() => navigateTo("dashboard")} />
        )}
      </main>

      <Footer onNavigate={navigateTo} />
    </div>
  );
}
