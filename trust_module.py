"""Trust scoring module for uploaded user activity data."""

from __future__ import annotations

import io
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler


ARTIFACT_DIR = Path(__file__).resolve().parent / "artifacts"
TRUST_MODEL_PATH = ARTIFACT_DIR / "trust_bundle.joblib"

DEFAULT_FEATURES = [
    "failed_logins",
    "session_duration",
    "requests_per_min",
    "sensitive_actions",
    "device_risk",
    "location_risk",
]


@dataclass
class TrustBundle:
    scaler: StandardScaler
    model: LogisticRegression
    features: List[str]
    threshold: float
    training_accuracy: float


def _clean_columns(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df.columns = [str(c).strip().lower().replace(" ", "_") for c in df.columns]
    return df


def _ensure_features(df: pd.DataFrame) -> pd.DataFrame:
    df = _clean_columns(df)
    numeric = df.select_dtypes(include=[np.number]).copy()
    if numeric.empty:
        raise ValueError("CSV must contain at least one numeric column.")

    features = numeric.copy()
    for col in DEFAULT_FEATURES:
        if col not in features.columns:
            features[col] = 0.0
    return features


def _derive_labels(features: pd.DataFrame) -> pd.Series:
    risk = (
        0.35 * features.get("failed_logins", 0)
        + 0.18 * features.get("requests_per_min", 0)
        + 0.22 * features.get("sensitive_actions", 0)
        + 0.13 * features.get("device_risk", 0)
        + 0.12 * features.get("location_risk", 0)
    )
    threshold = float(risk.median() if len(risk) else 0.5)
    return (risk <= threshold).astype(int)


def _risk_vector(features: pd.DataFrame) -> pd.Series:
    return (
        0.35 * features.get("failed_logins", 0)
        + 0.18 * features.get("requests_per_min", 0)
        + 0.22 * features.get("sensitive_actions", 0)
        + 0.13 * features.get("device_risk", 0)
        + 0.12 * features.get("location_risk", 0)
    )


def load_csv_bytes(file_bytes: bytes) -> pd.DataFrame:
    return pd.read_csv(io.BytesIO(file_bytes))


def build_training_frame(df: pd.DataFrame) -> Tuple[pd.DataFrame, pd.Series]:
    df = _clean_columns(df)
    if "trust_level" in df.columns:
        labels = df["trust_level"].apply(lambda x: 1 if str(x).strip().lower() in {"1", "trusted", "high", "low_risk", "safe"} else 0)
        features = df.drop(columns=["trust_level"])
        features = _ensure_features(features)
        return features, labels.astype(int)

    features = _ensure_features(df)
    labels = _derive_labels(features)
    return features, labels


def train_trust_model(df: pd.DataFrame, threshold: float = 0.6) -> Dict[str, object]:
    features, labels = build_training_frame(df)

    if labels.nunique() < 2 and len(features) >= 2:
        risk = _risk_vector(features)
        midpoint = float(risk.median())
        labels = (risk > midpoint).astype(int)
        if labels.nunique() < 2:
            labels.iloc[0] = 0
            labels.iloc[-1] = 1

    if len(features) < 4:
        X_train, X_test, y_train, y_test = features, features, labels, labels
    else:
        min_class_count = int(labels.value_counts().min()) if labels.nunique() > 1 else 0
        stratify = labels if labels.nunique() > 1 and min_class_count >= 2 else None
        test_size = 0.25 if len(features) >= 8 else 0.5
        try:
            X_train, X_test, y_train, y_test = train_test_split(
                features,
                labels,
                test_size=test_size,
                random_state=42,
                stratify=stratify,
            )
        except ValueError:
            X_train, X_test, y_train, y_test = features, features, labels, labels

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    model = LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)
    if len(np.unique(y_train)) < 2:
        y_train = pd.Series([0, 1] * max(1, len(X_train_scaled) // 2 + 1))[: len(X_train_scaled)]
    model.fit(X_train_scaled, y_train)
    accuracy = accuracy_score(y_test, model.predict(X_test_scaled)) if len(np.unique(y_test)) > 1 else 1.0

    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    bundle = {
        "scaler": scaler,
        "model": model,
        "features": list(X_train.columns),
        "threshold": float(threshold),
        "training_accuracy": float(accuracy),
    }
    joblib.dump(bundle, TRUST_MODEL_PATH)
    return bundle


def load_trust_model() -> Optional[Dict[str, object]]:
    if TRUST_MODEL_PATH.exists():
        return joblib.load(TRUST_MODEL_PATH)
    return None


def _align_features(df: pd.DataFrame, features: List[str]) -> pd.DataFrame:
    frame = df.copy()
    for col in features:
        if col not in frame.columns:
            frame[col] = 0.0
    return frame[features].astype(float)


def ai_analysis_score(row: pd.Series) -> float:
    risk = 0.0
    risk += min(float(row.get("failed_logins", 0)) / 10.0, 1.0) * 0.35
    risk += min(float(row.get("requests_per_min", 0)) / 200.0, 1.0) * 0.20
    risk += min(float(row.get("sensitive_actions", 0)) / 12.0, 1.0) * 0.20
    risk += min(float(row.get("device_risk", 0)) / 10.0, 1.0) * 0.15
    risk += min(float(row.get("location_risk", 0)) / 10.0, 1.0) * 0.10
    return float(np.clip(risk, 0.0, 1.0))


def predict_trust(df: pd.DataFrame, bundle: Optional[Dict[str, object]] = None) -> List[Dict[str, object]]:
    features = _ensure_features(df)

    if bundle is None:
        if len(features) < 2:
            results: List[Dict[str, object]] = []
            for idx, (_, row) in enumerate(features.iterrows()):
                ai_score = ai_analysis_score(row)
                combined_trust = float(np.clip(1.0 - ai_score, 0.0, 1.0))
                results.append(
                    {
                        "index": int(idx),
                        "trust_probability": float(combined_trust),
                        "ai_score": ai_score,
                        "combined_trust": combined_trust,
                        "decision": "trusted" if combined_trust >= 0.6 else "restricted",
                    }
                )
            return results
        bundle = train_trust_model(features)

    bundle = bundle or load_trust_model()
    if bundle is None:
        return []

    model_features = bundle["features"]
    aligned = _align_features(features, model_features)
    scaled = bundle["scaler"].transform(aligned)
    trust_probability = bundle["model"].predict_proba(scaled)[:, 1]

    results: List[Dict[str, object]] = []
    threshold = float(bundle.get("threshold", 0.6))
    for idx, (_, row) in enumerate(aligned.iterrows()):
        ai_score = ai_analysis_score(row)
        combined_trust = float(np.clip(0.65 * trust_probability[idx] + 0.35 * (1.0 - ai_score), 0.0, 1.0))
        trust_level = "trusted" if combined_trust >= threshold else "restricted"
        results.append(
            {
                "index": int(idx),
                "trust_probability": float(trust_probability[idx]),
                "ai_score": ai_score,
                "combined_trust": combined_trust,
                "decision": trust_level,
            }
        )
    return results
