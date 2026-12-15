"""
Day 2 Machine Learning Training & Preprocessing Script for ScamShield.

Trains and evaluates two genuine models on real datasets:
1. SMS Scam/Spam Classifier:
   - Dataset: UCI SMS Spam Collection (`dataset/raw/sms_spam_collection.zip`)
   - Pipeline: TF-IDF (1-2 grams) + Logistic Regression
   - Output: `models/sms_scam_pipeline.joblib`

2. Phishing URL Classifier + Tranco Reputation Index:
   - Dataset: PhiUSIIL Phishing URL (`dataset/raw/phiusiil_phishing_url.zip`)
   - Lookup: Tranco Top-1M (`dataset/raw/tranco_top_1m.csv.zip`)
   - Pipeline: Character n-gram TF-IDF + Lexical URL features -> Logistic Regression
   - Outputs: `models/url_phishing_pipeline.joblib`, `models/tranco_domains.joblib`

All held-out test metrics are written truthfully to `models/model_metadata.json`.
"""

from __future__ import annotations

import json
import sqlite3
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler

from url_features import UrlLexicalTransformer

ROOT_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT_DIR / "dataset" / "raw"
PROCESSED_DIR = ROOT_DIR / "dataset" / "processed"
MODELS_DIR = ROOT_DIR / "models"


def _compute_metrics(y_true, y_pred, y_prob) -> Dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "confusion_matrix": {
            "true_negative": int(tn),
            "false_positive": int(fp),
            "false_negative": int(fn),
            "true_positive": int(tp),
        },
    }


def train_sms_model() -> Dict[str, Any]:
    """Preprocess UCI SMS Spam Collection and train TF-IDF + Logistic Regression."""
    zip_path = RAW_DIR / "sms_spam_collection.zip"
    with zipfile.ZipFile(zip_path) as zf:
        with zf.open("SMSSpamCollection") as f:
            df = pd.read_csv(f, sep="\t", header=None, names=["label", "text"])

    df["text"] = df["text"].astype(str).str.strip()
    df = df[df["text"].str.len() > 0].copy()
    df["is_scam"] = (df["label"].str.lower() == "spam").astype(int)

    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    processed_path = PROCESSED_DIR / "sms_processed.csv"
    df[["label", "is_scam", "text"]].to_csv(processed_path, index=False)

    X_train, X_test, y_train, y_test = train_test_split(
        df["text"],
        df["is_scam"],
        test_size=0.2,
        random_state=42,
        stratify=df["is_scam"],
    )

    pipeline = Pipeline(
        steps=[
            (
                "tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    max_features=15000,
                    sublinear_tf=True,
                    lowercase=True,
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    C=2.0,
                    random_state=42,
                ),
            ),
        ]
    )

    pipeline.fit(X_train, y_train)
    y_pred = pipeline.predict(X_test)
    y_prob = pipeline.predict_proba(X_test)[:, 1]
    metrics = _compute_metrics(y_test, y_pred, y_prob)

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    model_path = MODELS_DIR / "sms_scam_pipeline.joblib"
    joblib.dump(pipeline, model_path, compress=3)

    return {
        "dataset": "UCI SMS Spam Collection",
        "total_samples": int(len(df)),
        "positive_samples_scam": int(df["is_scam"].sum()),
        "negative_samples_ham": int((1 - df["is_scam"]).sum()),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "algorithm": "TF-IDF (1-2 grams) + Logistic Regression (balanced)",
        "artifact": model_path.name,
        "metrics": metrics,
    }


def train_url_model() -> Dict[str, Any]:
    """Preprocess PhiUSIIL dataset and train URL phishing classifier."""
    zip_path = RAW_DIR / "phiusiil_phishing_url.zip"
    with zipfile.ZipFile(zip_path) as zf:
        with zf.open("PhiUSIIL_Phishing_URL_Dataset.csv") as f:
            df = pd.read_csv(f, usecols=["URL", "label"])

    df["URL"] = df["URL"].astype(str).str.strip()
    df = df[df["URL"].str.len() > 0].copy()
    # In PhiUSIIL, label == 0 indicates phishing and label == 1 indicates legitimate
    df["is_phishing"] = (df["label"] == 0).astype(int)

    processed_path = PROCESSED_DIR / "url_processed.csv"
    df[["URL", "is_phishing"]].to_csv(processed_path, index=False)

    X_train, X_test, y_train, y_test = train_test_split(
        df["URL"],
        df["is_phishing"],
        test_size=0.2,
        random_state=42,
        stratify=df["is_phishing"],
    )

    features = FeatureUnion(
        transformer_list=[
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    max_features=30000,
                    sublinear_tf=True,
                    lowercase=True,
                ),
            ),
            (
                "lexical",
                Pipeline(
                    steps=[
                        ("extract", UrlLexicalTransformer()),
                        ("scale", StandardScaler()),
                    ]
                ),
            ),
        ]
    )

    pipeline = Pipeline(
        steps=[
            ("features", features),
            (
                "clf",
                LogisticRegression(
                    max_iter=1000,
                    C=1.5,
                    random_state=42,
                ),
            ),
        ]
    )

    pipeline.fit(X_train, y_train)
    y_pred = pipeline.predict(X_test)
    y_prob = pipeline.predict_proba(X_test)[:, 1]
    metrics = _compute_metrics(y_test, y_pred, y_prob)

    model_path = MODELS_DIR / "url_phishing_pipeline.joblib"
    joblib.dump(pipeline, model_path, compress=3)

    return {
        "dataset": "PhiUSIIL Phishing URL Dataset",
        "total_samples": int(len(df)),
        "positive_samples_phishing": int(df["is_phishing"].sum()),
        "negative_samples_legitimate": int((1 - df["is_phishing"]).sum()),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "algorithm": "URL Char-NGram TF-IDF + Lexical Features + Logistic Regression",
        "artifact": model_path.name,
        "metrics": metrics,
    }


def build_tranco_index() -> Dict[str, Any]:
    """Build a fast SQLite domain -> rank lookup database from Tranco Top-1M."""
    zip_path = RAW_DIR / "tranco_top_1m.csv.zip"
    with zipfile.ZipFile(zip_path) as zf:
        with zf.open("top-1m.csv") as f:
            df = pd.read_csv(f, header=None, names=["rank", "domain"])

    df["domain"] = df["domain"].astype(str).str.strip().str.lower()
    df = df.drop_duplicates(subset=["domain"], keep="first")

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    db_path = MODELS_DIR / "tranco_domains.sqlite"
    tmp_path = MODELS_DIR / "tranco_domains.sqlite.tmp"
    if tmp_path.exists():
        tmp_path.unlink()

    conn = sqlite3.connect(tmp_path)
    try:
        conn.execute(
            "CREATE TABLE tranco (domain TEXT PRIMARY KEY, rank INTEGER NOT NULL) WITHOUT ROWID"
        )
        conn.executemany(
            "INSERT INTO tranco (domain, rank) VALUES (?, ?)",
            zip(df["domain"], df["rank"].astype(int)),
        )
        conn.commit()
    finally:
        conn.close()

    if db_path.exists():
        db_path.unlink()
    tmp_path.rename(db_path)

    return {
        "dataset": "Tranco Legitimate Domains List",
        "total_domains": int(len(df)),
        "artifact": db_path.name,
    }


def main() -> None:
    print("Training SMS Scam Classifier (UCI SMS Spam Collection)...")
    sms_info = train_sms_model()
    print("SMS Test Metrics:", sms_info["metrics"])

    print("\nTraining URL Phishing Classifier (PhiUSIIL)...")
    url_info = train_url_model()
    print("URL Test Metrics:", url_info["metrics"])

    print("\nBuilding Tranco Top-1M Domain Index...")
    tranco_info = build_tranco_index()
    print("Tranco Index Built:", tranco_info)

    metadata = {
        "project": "Nexora AI Lab - ScamShield",
        "stage": "day2-ml-integrated",
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "sms_model": sms_info,
        "url_model": url_info,
        "tranco_index": tranco_info,
    }

    meta_path = MODELS_DIR / "model_metadata.json"
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(f"\nSaved model metadata to {meta_path}")


if __name__ == "__main__":
    main()
