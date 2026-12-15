"""
Persistent Scan History & Analytics Store for ScamShield.

Supports two backends seamlessly:
1. Firebase Cloud Firestore (`FirestoreHistoryStore`) when `FIREBASE_CREDENTIALS_JSON`
   or `FIREBASE_CREDENTIALS_PATH` is configured.
2. Local SQLite (`HistoryStore`) as zero-config default for local dev & tests.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_HISTORY_DB = Path(
    os.getenv(
        "SCAMSHIELD_HISTORY_DB",
        str(Path(__file__).resolve().parent / "data" / "scan_history.sqlite"),
    )
)


def _compute_analytics_from_records(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute aggregate risk and category analytics from a list of scan dicts."""
    by_risk_level = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    by_scan_type = {"message": 0, "url": 0, "ocr": 0}
    category_counts: Counter[str] = Counter()
    score_sum = 0

    for item in records:
        score = int(item.get("risk_score", 0))
        score_sum += score

        r_level = item.get("risk_level")
        if r_level in by_risk_level:
            by_risk_level[r_level] += 1

        s_type = item.get("scan_type")
        if s_type in by_scan_type:
            by_scan_type[s_type] += 1

        cat = item.get("category")
        if cat:
            category_counts[cat] += 1

    total = len(records)
    avg_score = round(score_sum / total, 1) if total > 0 else 0.0
    top_categories = [
        {"category": cat, "count": cnt}
        for cat, cnt in sorted(
            category_counts.items(), key=lambda pair: (-pair[1], pair[0])
        )[:5]
    ]

    return {
        "total_scans": total,
        "average_risk_score": avg_score,
        "by_risk_level": by_risk_level,
        "by_scan_type": by_scan_type,
        "top_categories": top_categories,
    }


class HistoryStore:
    """Thread-safe SQLite repository for scan history and summary analytics."""

    backend_name = "sqlite"

    def __init__(self, db_path: Path = DEFAULT_HISTORY_DB) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scan_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scan_type TEXT NOT NULL,
                        input_preview TEXT NOT NULL,
                        full_input TEXT NOT NULL,
                        risk_score INTEGER NOT NULL,
                        risk_level TEXT NOT NULL,
                        category TEXT NOT NULL,
                        result_json TEXT NOT NULL,
                        created_at_utc TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_scan_created ON scan_history(id DESC)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_scan_type ON scan_history(scan_type)"
                )
                conn.commit()
            finally:
                conn.close()

    def record_scan(
        self,
        scan_type: str,
        full_input: str,
        risk_score: int,
        risk_level: str,
        category: str,
        result_payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Insert a completed scan into SQLite and return the stored record."""
        cleaned = full_input.strip()
        preview = cleaned if len(cleaned) <= 140 else f"{cleaned[:137]}..."
        created_at = datetime.now(timezone.utc).isoformat()
        serialized = json.dumps(result_payload)

        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(
                    """
                    INSERT INTO scan_history (
                        scan_type, input_preview, full_input,
                        risk_score, risk_level, category,
                        result_json, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_type,
                        preview,
                        cleaned,
                        int(risk_score),
                        risk_level,
                        category,
                        serialized,
                        created_at,
                    ),
                )
                conn.commit()
                new_id = int(cursor.lastrowid)
            finally:
                conn.close()

        return {
            "id": new_id,
            "scan_type": scan_type,
            "input_preview": preview,
            "full_input": cleaned,
            "risk_score": int(risk_score),
            "risk_level": risk_level,
            "category": category,
            "result": result_payload,
            "created_at_utc": created_at,
        }

    def list_scans(
        self, limit: int = 25, scan_type: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Return recent scans ordered newest-first."""
        safe_limit = max(1, min(int(limit), 100))
        with self._lock:
            conn = self._connect()
            try:
                if scan_type:
                    rows = conn.execute(
                        """
                        SELECT id, scan_type, input_preview, full_input,
                               risk_score, risk_level, category,
                               result_json, created_at_utc
                        FROM scan_history
                        WHERE scan_type = ?
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (scan_type, safe_limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT id, scan_type, input_preview, full_input,
                               risk_score, risk_level, category,
                               result_json, created_at_utc
                        FROM scan_history
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (safe_limit,),
                    ).fetchall()
            finally:
                conn.close()

        items: List[Dict[str, Any]] = []
        for row in rows:
            items.append(
                {
                    "id": int(row["id"]),
                    "scan_type": row["scan_type"],
                    "input_preview": row["input_preview"],
                    "full_input": row["full_input"],
                    "risk_score": int(row["risk_score"]),
                    "risk_level": row["risk_level"],
                    "category": row["category"],
                    "result": json.loads(row["result_json"]),
                    "created_at_utc": row["created_at_utc"],
                }
            )
        return items

    def get_analytics(self) -> Dict[str, Any]:
        """Compute summary statistics across all persisted scans."""
        by_risk_level = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
        by_scan_type = {"message": 0, "url": 0, "ocr": 0}

        with self._lock:
            conn = self._connect()
            try:
                summary = conn.execute(
                    "SELECT COUNT(*) AS cnt, AVG(risk_score) AS avg_score FROM scan_history"
                ).fetchone()
                total_scans = int(summary["cnt"]) if summary else 0
                avg_score = (
                    round(float(summary["avg_score"]), 1)
                    if summary and summary["avg_score"] is not None
                    else 0.0
                )

                for row in conn.execute(
                    "SELECT risk_level, COUNT(*) AS cnt FROM scan_history GROUP BY risk_level"
                ):
                    if row["risk_level"] in by_risk_level:
                        by_risk_level[row["risk_level"]] = int(row["cnt"])

                for row in conn.execute(
                    "SELECT scan_type, COUNT(*) AS cnt FROM scan_history GROUP BY scan_type"
                ):
                    if row["scan_type"] in by_scan_type:
                        by_scan_type[row["scan_type"]] = int(row["cnt"])

                top_categories = [
                    {"category": row["category"], "count": int(row["cnt"])}
                    for row in conn.execute(
                        """
                        SELECT category, COUNT(*) AS cnt
                        FROM scan_history
                        GROUP BY category
                        ORDER BY cnt DESC, category ASC
                        LIMIT 5
                        """
                    )
                ]
            finally:
                conn.close()

        return {
            "total_scans": total_scans,
            "average_risk_score": avg_score,
            "by_risk_level": by_risk_level,
            "by_scan_type": by_scan_type,
            "top_categories": top_categories,
        }

    def delete_scan(self, scan_id: Any) -> bool:
        """Delete a single scan entry by integer ID."""
        try:
            numeric_id = int(scan_id)
        except (TypeError, ValueError):
            return False

        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(
                    "DELETE FROM scan_history WHERE id = ?", (numeric_id,)
                )
                conn.commit()
                return cursor.rowcount > 0
            finally:
                conn.close()

    def clear_history(self) -> int:
        """Delete all scan history rows and return the number removed."""
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute("DELETE FROM scan_history")
                conn.commit()
                return int(cursor.rowcount)
            finally:
                conn.close()


class FirestoreHistoryStore:
    """Firebase Cloud Firestore repository for scan history & analytics."""

    backend_name = "firestore"

    def __init__(
        self,
        client: Any,
        collection_name: str = "scan_history",
    ) -> None:
        self._db = client
        self._collection = self._db.collection(collection_name)

    @classmethod
    def from_env(cls) -> Optional["FirestoreHistoryStore"]:
        """Build FirestoreHistoryStore from FIREBASE_CREDENTIALS_JSON or _PATH."""
        cred_json = os.getenv("FIREBASE_CREDENTIALS_JSON", "").strip()
        cred_path = os.getenv("FIREBASE_CREDENTIALS_PATH", "").strip()
        collection_name = os.getenv("FIRESTORE_COLLECTION", "scan_history").strip() or "scan_history"

        if not cred_json and not cred_path:
            return None

        import firebase_admin
        from firebase_admin import credentials, firestore

        if cred_json:
            cred_obj = credentials.Certificate(json.loads(cred_json))
        else:
            path_obj = Path(cred_path)
            if not path_obj.exists():
                raise FileNotFoundError(
                    f"FIREBASE_CREDENTIALS_PATH does not exist: {cred_path}"
                )
            cred_obj = credentials.Certificate(str(path_obj))

        if not firebase_admin._apps:
            firebase_admin.initialize_app(cred_obj)

        return cls(client=firestore.client(), collection_name=collection_name)

    def record_scan(
        self,
        scan_type: str,
        full_input: str,
        risk_score: int,
        risk_level: str,
        category: str,
        result_payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Persist a completed scan document in Firestore."""
        cleaned = full_input.strip()
        preview = cleaned if len(cleaned) <= 140 else f"{cleaned[:137]}..."
        created_at = datetime.now(timezone.utc).isoformat()
        created_at_ms = int(time.time() * 1000)

        doc_ref = self._collection.document()
        doc_data = {
            "scan_type": scan_type,
            "input_preview": preview,
            "full_input": cleaned,
            "risk_score": int(risk_score),
            "risk_level": risk_level,
            "category": category,
            "result": result_payload,
            "created_at_utc": created_at,
            "created_at_ms": created_at_ms,
        }
        doc_ref.set(doc_data)

        return {
            "id": doc_ref.id,
            **doc_data,
        }

    def list_scans(
        self, limit: int = 25, scan_type: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Return recent Firestore scan documents ordered newest-first."""
        safe_limit = max(1, min(int(limit), 100))
        query = self._collection
        if scan_type:
            query = query.where("scan_type", "==", scan_type)
        query = query.order_by("created_at_ms", direction="DESCENDING").limit(safe_limit)

        items: List[Dict[str, Any]] = []
        for snap in query.stream():
            data = snap.to_dict() or {}
            items.append(
                {
                    "id": snap.id,
                    "scan_type": data.get("scan_type", "message"),
                    "input_preview": data.get("input_preview", ""),
                    "full_input": data.get("full_input", ""),
                    "risk_score": int(data.get("risk_score", 0)),
                    "risk_level": data.get("risk_level", "Low"),
                    "category": data.get("category", "Unknown"),
                    "result": data.get("result", {}),
                    "created_at_utc": data.get("created_at_utc", ""),
                }
            )
        return items

    def get_analytics(self) -> Dict[str, Any]:
        """Compute analytics across stored Firestore scan documents."""
        records: List[Dict[str, Any]] = []
        for snap in self._collection.select(
            ["risk_score", "risk_level", "scan_type", "category"]
        ).stream():
            records.append(snap.to_dict() or {})
        return _compute_analytics_from_records(records)

    def delete_scan(self, scan_id: Any) -> bool:
        """Delete a single Firestore scan document by string ID."""
        doc_id = str(scan_id).strip()
        if not doc_id:
            return False
        doc_ref = self._collection.document(doc_id)
        snap = doc_ref.get()
        if not snap.exists:
            return False
        doc_ref.delete()
        return True

    def clear_history(self) -> int:
        """Delete all documents in the Firestore scan_history collection."""
        removed = 0
        for snap in self._collection.stream():
            snap.reference.delete()
            removed += 1
        return removed


_history_store: Optional[Any] = None


def get_history_store() -> Any:
    """Return active history store (Firestore when configured, else SQLite)."""
    global _history_store
    if _history_store is None:
        firestore_store = FirestoreHistoryStore.from_env()
        _history_store = firestore_store if firestore_store is not None else HistoryStore()
    return _history_store


def set_history_store(store: Optional[Any]) -> None:
    """Override the active history store (primarily for isolated tests)."""
    global _history_store
    _history_store = store
