# Hosting Guide — Nexora AI Lab – ScamShield

ScamShield is ready to host using **Firebase Hosting**, **Docker**, **Render (Single-Service)**, **Vercel + Render (Split Hosting)**, or **Local Production Preview**.

---

## Option 1: Firebase Hosting (Frontend) + Backend API

**Important:** Firebase Hosting serves static web assets (`frontend/dist`) globally over HTTPS. Because the ScamShield backend uses Python FastAPI + Scikit-learn + RapidOCR + ONNXRuntime + SQLite (`models/`), the Python backend must be hosted either on **Render / Railway** (free-tier friendly) or **Google Cloud Run** (Firebase Blaze plan).

### Step 1 — Create Firebase Cloud Firestore Database (Free Spark Plan)
1. Open [Firebase Console](https://console.firebase.google.com/) and select (or create) your project.
2. In the left sidebar, go to **Build → Firestore Database → Create database**.
3. Choose **Standard edition**, pick a location close to your users, and select **Start in production mode** → **Create**.
4. Deploy the repo's security rules (`firestore.rules`) and composite index (`firestore.indexes.json`):
   ```powershell
   cd "d:\scrame shield\ScamShield"
   firebase login --reauth
   firebase use --add
   firebase deploy --only firestore
   ```
5. Generate a backend Service Account key:
   - In Firebase Console, click the gear icon → **Project settings → Service accounts**.
   - Click **Generate new private key** and download the `.json` file (never commit it to Git — `serviceAccountKey.json` and `*firebase-adminsdk*.json` are already in `.gitignore`).

### Step 2 — Host the Python Backend with Firestore Enabled
Deploy `backend/` + `models/` on **Render** (`render.yaml`) and set:
- `SERVE_FRONTEND=false`
- `CORS_ORIGINS=https://<your-project-id>.web.app,https://<your-project-id>.firebaseapp.com`
- `FIREBASE_CREDENTIALS_JSON` = paste the entire contents of the downloaded Service Account `.json` file.

*(To test Firestore locally instead of SQLite, save the file as `backend/serviceAccountKey.json` and set `$env:FIREBASE_CREDENTIALS_PATH="./serviceAccountKey.json"` before running `uvicorn`.)*

### Step 3 — Point Frontend to Your Hosted Backend URL
Create `frontend/.env.production`:
```env
VITE_API_BASE_URL=https://your-scamshield-backend.onrender.com
```

### Step 4 — Deploy Frontend to Firebase Hosting (`firebase.json`)
```powershell
cd "d:\scrame shield\ScamShield"
firebase deploy --only hosting
```

*(If you deploy the `Dockerfile` to **Google Cloud Run** on a Blaze plan instead of Render, you can add `{"source": "/api/**", "run": {"serviceId": "scamshield", "region": "us-central1"}}` and `{"source": "/health", "run": {"serviceId": "scamshield", "region": "us-central1"}}` above `"source": "**"` in `firebase.json` so everything runs under one `.web.app` domain.)*

---

## Option A: Single-Command Docker / VPS Hosting (Recommended)

Runs both the built React frontend and FastAPI ML + OCR backend in one container on port `8000` with persistent SQLite history.

```powershell
cd "d:\scrame shield\ScamShield"
docker compose up --build -d
```

Open `http://localhost:8000` (or `http://<your-server-ip>:8000`).

---

## Option B: Single-Service Cloud Hosting on Render (`render.yaml`)

`render.yaml` is already configured at the project root.

1. Push the `ScamShield/` folder to a GitHub repository.
   - **Important:** `models/sms_scam_pipeline.joblib` (`0.24 MB`), `models/url_phishing_pipeline.joblib` (`0.49 MB`), and `models/tranco_domains.sqlite` (`24.19 MB`) are ignored in `.gitignore` by default. Before pushing for Render deployment, either remove those three lines from `.gitignore` (total `< 25 MB`, well within GitHub's 100 MB limit) or upload them to a persistent disk / build step so ML & Tranco models are active in production.
2. On [Render](https://render.com), click **New → Blueprint** and connect your GitHub repository.
3. Render automatically reads `render.yaml`, builds `frontend/dist`, installs `backend/requirements.txt`, sets `SERVE_FRONTEND=true`, and starts Uvicorn on `$PORT`.
4. Verify deployment at `https://<your-app>.onrender.com/health`.

> **Note on Render Free Tier:** Free instances spin down after inactivity (~50s cold start) and have 512 MB RAM. Because `tranco_domains.sqlite` uses on-disk SQLite queries rather than loading 1M rows into RAM, memory usage stays low.

---

## Option C: Split Hosting (Vercel Frontend + Render Backend)

### 1. Deploy Backend on Render
- Root Directory: `backend`
- Build Command: `pip install -r requirements.txt`
- Start Command: `uvicorn app:app --host 0.0.0.0 --port $PORT`
- Environment Variables:
  - `SERVE_FRONTEND=false`
  - `CORS_ORIGINS=https://your-frontend.vercel.app`

### 2. Deploy Frontend on Vercel
- Root Directory: `frontend` (uses `frontend/vercel.json`)
- Build Command: `npm run build`
- Output Directory: `dist`
- Environment Variable:
  - `VITE_API_BASE_URL=https://your-backend.onrender.com`

---

## Option D: Local Production Test (Without Docker)

Build the React frontend and serve everything from FastAPI on port `8000`:

```powershell
cd "d:\scrame shield\ScamShield\frontend"
npm run build

cd "..\backend"
$env:SERVE_FRONTEND = "true"
.\.venv\Scripts\uvicorn.exe app:app --host 0.0.0.0 --port 8000
```

Then open `http://127.0.0.1:8000` (or `http://<your-local-ip>:8000` on your Wi-Fi network).
