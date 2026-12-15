# ScamShield Backend (FastAPI — Day 2 ML Integrated)

## Files

- `app.py` — FastAPI application, CORS setup, Pydantic validation, error handlers, and routes (`GET /`, `GET /health`, `GET /api/model-info`, `POST /api/analyze`, `POST /api/analyze-url`).
- `ml_engine.py` — Loads trained `.joblib` pipelines and Tranco Top-1M index (`sms_scam_pipeline.joblib`, `url_phishing_pipeline.joblib`, `tranco_domains.joblib`, `model_metadata.json`).
- `train_models.py` — Preprocesses raw datasets into `dataset/processed/`, trains SMS and URL Logistic Regression models, builds Tranco index, and saves evaluated metrics to `models/model_metadata.json`.
- `url_features.py` — Shared lexical URL feature extractor used identically at training and inference time.
- `heuristic_analyzer.py` — Keyword-based rule signals & scam category classifier (also acts as fallback if ML artifacts are missing).
- `requirements.txt` — API and ML dependencies.

## Run Locally (Windows)

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
uvicorn app:app --reload --host 127.0.0.1 --port 8000
```

To run automated unit and API tests:

```powershell
pytest -v
```

To retrain models from `dataset/raw/`:

```powershell
python train_models.py
```
