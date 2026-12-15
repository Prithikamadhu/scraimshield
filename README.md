# Nexora AI Lab – ScamShield

> **"Stay Alert. Stay Protected. Detect Scams Before They Reach You."**

## 1. Project Overview

**ScamShield** is a full-stack cybersecurity web application designed to help users inspect suspicious SMS, WhatsApp, and text messages for common scam patterns and receive immediate safety guidance.

**Day 2 Scope (Current Implementation):**
- Responsive dark-navy & white cybersecurity dashboard built with **React + Vite**.
- **Python FastAPI** backend with **Pydantic** validation, CORS support, and live ML inference.
- **SMS / WhatsApp Message Detection:** Hybrid engine combining a **TF-IDF + Logistic Regression** model trained on the **UCI SMS Spam Collection** (`98.65%` held-out test accuracy) with keyword category heuristics and automatic embedded URL scanning.
- **Suspicious URL Checker:** Live phishing URL classifier trained on the **PhiUSIIL Phishing URL Dataset** (`99.66%` held-out test accuracy) using character n-gram TF-IDF + lexical features, cross-checked against the **Tranco Top-1M** legitimate domains index.
- **Transparent Model Card:** Real evaluation metrics served directly from `models/model_metadata.json` via `GET /api/model-info`.

---

## 2. Technologies

### Frontend
- React.js
- Vite
- JavaScript (ES Modules)
- CSS
- Lucide React Icons

### Backend
- Python 3.10+
- FastAPI
- Uvicorn
- Pydantic

### Planned AI / ML (Day 2)
- Pandas
- Scikit-learn (TF-IDF + Logistic Regression)
- Joblib

---

## 3. Folder Structure

```text
ScamShield/
├── frontend/
│   ├── src/
│   │   ├── assets/
│   │   │   └── shield-logo.svg
│   │   ├── components/
│   │   │   ├── Footer.jsx
│   │   │   ├── MessageChecker.jsx
│   │   │   ├── Navbar.jsx
│   │   │   ├── RiskAnalysisPanel.jsx
│   │   │   └── UrlCheckerPlaceholder.jsx
│   │   ├── pages/
│   │   │   ├── AboutModelCardPage.jsx
│   │   │   ├── CategoriesPage.jsx
│   │   │   ├── DashboardPage.jsx
│   │   │   └── HomePage.jsx
│   │   ├── api.js
│   │   ├── App.css
│   │   ├── App.jsx
│   │   └── main.jsx
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
│
├── backend/
│   ├── app.py
│   ├── heuristic_analyzer.py
│   ├── ml_engine.py
│   ├── requirements.txt
│   └── README.md
│
├── dataset/
│   ├── raw/
│   ├── processed/
│   ├── synthetic/
│   └── README.md
│
├── models/
│   └── README.md
│
├── .gitignore
└── README.md
```

---

## 4. Installation (Windows VS Code Terminal)

Open two terminals in VS Code (starting from the `ScamShield` project root).

### Backend Setup

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Frontend Setup

```powershell
cd frontend
npm install
```

---

## 5. How to Run

### Run Backend (`http://127.0.0.1:8000`)

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
uvicorn app:app --reload --host 127.0.0.1 --port 8000
```

### Run Frontend (`http://localhost:5173`)

```powershell
cd frontend
npm run dev
```

Open `http://localhost:5173` in your browser.

---

## 6. API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/` | Returns API welcome message and available routes |
| `GET` | `/health` | Returns backend health status and Day 2 ML model readiness |
| `GET` | `/api/model-info` | Returns real dataset counts and held-out test metrics from `models/model_metadata.json` |
| `POST` | `/analyze` | Unified endpoint accepting SMS/WhatsApp text and/or URLs; returns `risk_score`, `classification`, `category`, `suspicious_keywords`, `explanation`, and `recommendation` |
| `POST` | `/api/analyze` | Validates `{ "message": "..." }` and returns ML probability, risk score/level, classification, category, suspicious words, explanation, embedded URL scan results, and recommendation |
| `POST` | `/api/analyze-url` | Validates `{ "url": "..." }` and returns PhiUSIIL ML probability, Tranco Top-1M lookup, lexical flags, risk score/level, and recommendation |
| `POST` | `/api/analyze-image` | Accepts an uploaded PNG/JPG/WEBP/BMP screenshot, extracts text via RapidOCR, and runs full ML + heuristic + URL analysis |
| `GET` | `/api/history` | Returns persisted SQLite scan history (`limit`, `scan_type`) and aggregate analytics |
| `GET` | `/api/analytics` | Returns risk-level distribution, channel counts, average risk score, and top categories |
| `DELETE` | `/api/history/{scan_id}` | Deletes a single persisted scan entry |
| `DELETE` | `/api/history` | Clears all persisted scan history entries |

Example request body for `POST /api/analyze`:

```json
{
  "message": "URGENT: Your bank account is suspended. Share OTP now."
}
```

---

## 7. Current Limitations (Day 1 Prototype)

1. **Keyword-Based Rules Only:** Day 1 detection uses deterministic keyword and pattern rules (`backend/heuristic_analyzer.py`). It is **not** a trained AI/ML model.
2. **Heuristic Score Is Not a Probability:** `risk_score` (`0–100`) reflects weighted rule matches and must not be interpreted as a statistical confidence score.
3. **False Positives & Evasion:** Legitimate notifications containing terms like `OTP` or `parcel` may score higher, while obfuscated scams without listed keywords may score low.
4. **URL Checker Inactive:** The Suspicious URL Checker is a UI placeholder on Day 1.
5. **Stateless API:** Messages are not persisted in a database; session history exists only in browser memory.

- [HOSTING.md](HOSTING.md) — Production deployment instructions for Docker, Render, and Vercel.

---

## 9. Future Improvements & Notes

- Ingest and preprocess **UCI SMS Spam Collection**, **PhiUSIIL Phishing URL**, and **Tranco Legitimate Domains List** under `dataset/`.
- Train **TF-IDF + Logistic Regression** pipelines with **Scikit-learn** and serialize models with **Joblib** into `models/`.
- Activate live URL phishing analysis in the backend and Suspicious URL Checker UI.
- Log real, reproducible validation metrics only after actual Day 2 model training and evaluation.
