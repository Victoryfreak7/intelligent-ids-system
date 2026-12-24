"""Training utilities for the dual unsupervised IDS model."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.ensemble import IsolationForest
from sklearn.metrics import silhouette_score
from sklearn.model_selection import train_test_split

from feature_extractor import FEATURE_COLUMNS, fit_scaler
from packet_sniffer import generate_packet_batch


ARTIFACT_DIR = Path(__file__).resolve().parent / "artifacts"
MODEL_PATH = ARTIFACT_DIR / "ids_bundle.joblib"


@dataclass
class TrainingMetadata:
    best_k: int
    best_contamination: float
    cluster_silhouette: float
    train_rows: int
    validation_rows: int


def generate_normal_traffic(num_packets: int = 1200) -> pd.DataFrame:
    packets = []
    remaining = num_packets
    while remaining > 0:
        chunk = generate_packet_batch(profile="normal", count=min(200, remaining))
        packets.extend(chunk)
        remaining -= len(chunk)
    from feature_extractor import aggregate_flows

    features = aggregate_flows(packets)
    if features.empty:
        raise RuntimeError("Unable to generate baseline traffic for model training.")
    return features


def _choose_kmeans(features: pd.DataFrame) -> Tuple[KMeans, int, float]:
    best_model = None
    best_k = 2
    best_score = -1.0
    for k in range(2, min(7, len(features))):
        model = KMeans(n_clusters=k, n_init=10, random_state=42)
        labels = model.fit_predict(features[FEATURE_COLUMNS].astype(float))
        if len(set(labels)) < 2:
            continue
        score = silhouette_score(features[FEATURE_COLUMNS].astype(float), labels)
        if score > best_score:
            best_model = model
            best_k = k
            best_score = float(score)
    if best_model is None:
        best_model = KMeans(n_clusters=2, n_init=10, random_state=42)
        best_model.fit(features[FEATURE_COLUMNS].astype(float))
        best_score = 0.0
    return best_model, best_k, best_score


def _choose_isolation_forest(train: pd.DataFrame, validation: pd.DataFrame) -> Tuple[IsolationForest, float]:
    candidates = [0.01, 0.03, 0.05, 0.08, 0.1]
    best_model = None
    best_contamination = candidates[0]
    best_fp_rate = 1.0
    X_train = train[FEATURE_COLUMNS].astype(float)
    X_val = validation[FEATURE_COLUMNS].astype(float)

    for contamination in candidates:
        model = IsolationForest(
            n_estimators=250,
            contamination=contamination,
            random_state=42,
            n_jobs=1,
        )
        model.fit(X_train)
        val_predictions = model.predict(X_val)
        fp_rate = float((val_predictions == -1).mean())
        if fp_rate < best_fp_rate:
            best_fp_rate = fp_rate
            best_model = model
            best_contamination = contamination

    if best_model is None:
        best_model = IsolationForest(n_estimators=250, contamination=0.05, random_state=42, n_jobs=1)
        best_model.fit(X_train)

    return best_model, best_contamination


def train_models(save_path: Path = MODEL_PATH) -> Dict[str, object]:
    """Train the scaler, KMeans, and Isolation Forest on normal traffic only."""

    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    baseline = generate_normal_traffic()
    train_df, validation_df = train_test_split(baseline, test_size=0.25, random_state=42)

    scaler = fit_scaler(train_df)
    train_scaled = pd.DataFrame(scaler.transform(train_df[FEATURE_COLUMNS]), columns=FEATURE_COLUMNS)
    val_scaled = pd.DataFrame(scaler.transform(validation_df[FEATURE_COLUMNS]), columns=FEATURE_COLUMNS)

    kmeans, best_k, silhouette = _choose_kmeans(train_scaled)
    forest, best_contamination = _choose_isolation_forest(train_scaled, val_scaled)

    train_matrix = train_scaled[FEATURE_COLUMNS].astype(float).to_numpy()
    centers = np.asarray(kmeans.cluster_centers_, dtype=float)
    train_distances = np.min(
        np.linalg.norm(train_matrix[:, None, :] - centers[None, :, :], axis=2),
        axis=1,
    )
    forest_anomaly_train = -forest.decision_function(train_scaled[FEATURE_COLUMNS].astype(float))
    distance_p95 = float(np.percentile(train_distances, 95))
    distance_p99 = float(np.percentile(train_distances, 99))
    forest_p95 = float(np.percentile(forest_anomaly_train, 95))
    forest_p99 = float(np.percentile(forest_anomaly_train, 99))
    distance_median = float(np.median(train_distances))
    forest_median = float(np.median(forest_anomaly_train))

    metadata = TrainingMetadata(
        best_k=best_k,
        best_contamination=best_contamination,
        cluster_silhouette=silhouette,
        train_rows=int(len(train_df)),
        validation_rows=int(len(validation_df)),
    )

    bundle = {
        "scaler": scaler,
        "kmeans": kmeans,
        "forest": forest,
        "distance_p95": distance_p95,
        "forest_p95": forest_p95,
        "distance_p99": distance_p99,
        "forest_p99": forest_p99,
        "distance_median": distance_median,
        "forest_median": forest_median,
        "metadata": asdict(metadata),
        "feature_columns": FEATURE_COLUMNS,
    }
    joblib.dump(bundle, save_path)
    return bundle


def load_models(path: Path = MODEL_PATH) -> Dict[str, object]:
    if not path.exists():
        return train_models(path)
    return joblib.load(path)


def describe_training(bundle: Dict[str, object]) -> str:
    meta = bundle.get("metadata", {})
    return json.dumps(meta, indent=2)


if __name__ == "__main__":
    bundle = train_models()
    print(describe_training(bundle))
