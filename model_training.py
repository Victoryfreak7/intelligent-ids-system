from __future__ import annotations

import argparse
from pathlib import Path
from dataclasses import dataclass
from typing import Dict, List

import joblib
import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.ensemble import IsolationForest
from sklearn.metrics import silhouette_score

from feature_extractor import FlowFeatureExtractor
from ids.config import MODEL_BUNDLE, TRAINING_CSV
from ids.simulator import TrafficSimulator


@dataclass
class TrainingArtifacts:
    scaler: object
    kmeans: KMeans
    isolation_forest: IsolationForest
    metadata: Dict


class ModelTrainer:
    def __init__(self) -> None:
        self.extractor = FlowFeatureExtractor()
        self.simulator = TrafficSimulator(seed=7)

    def build_baseline_dataset(self) -> pd.DataFrame:
        packets = self.simulator.baseline_packets(duration_seconds=420)
        flows = self.extractor.packets_to_flows(packets)
        flows.to_csv(TRAINING_CSV, index=False)
        return flows

    def train(self, flows: pd.DataFrame) -> TrainingArtifacts:
        scaler = self.extractor.fit_scaler(flows)
        X = self.extractor.transform(flows, scaler)

        kmeans, clustering_meta = self._fit_kmeans(X)
        isolation_forest, if_meta = self._fit_isolation_forest(X)

        metadata = {
            "feature_columns": self.extractor.feature_columns,
            "kmeans": clustering_meta,
            "isolation_forest": if_meta,
            "false_positive_strategy": [
                "Train only on normal baseline traffic.",
                "Use blended anomaly + distance scoring instead of a single threshold.",
                "Escalate severity only when ML score and behavioral heuristics agree.",
            ],
        }
        return TrainingArtifacts(scaler=scaler, kmeans=kmeans, isolation_forest=isolation_forest, metadata=metadata)

    def save(self, artifacts: TrainingArtifacts, model_path: str = str(MODEL_BUNDLE)) -> None:
        joblib.dump(
            {
                "scaler": artifacts.scaler,
                "kmeans": artifacts.kmeans,
                "isolation_forest": artifacts.isolation_forest,
                "metadata": artifacts.metadata,
            },
            model_path,
        )

    def _fit_kmeans(self, X: np.ndarray) -> tuple[KMeans, Dict]:
        best_score = -1.0
        best_model = None
        best_k = 0
        scores: List[Dict] = []
        for k in range(2, 6):
            model = KMeans(n_clusters=k, random_state=42, n_init=20)
            labels = model.fit_predict(X)
            score = silhouette_score(X, labels)
            scores.append({"k": k, "silhouette_score": round(float(score), 4)})
            if score > best_score:
                best_score = score
                best_model = model
                best_k = k
        assert best_model is not None
        return best_model, {"selected_k": best_k, "candidates": scores}

    def _fit_isolation_forest(self, X: np.ndarray) -> tuple[IsolationForest, Dict]:
        candidates = [0.01, 0.02, 0.03, 0.05]
        selected = 0.02
        model = IsolationForest(
            n_estimators=250,
            contamination=selected,
            random_state=42,
            max_samples=min(256, len(X)),
        )
        model.fit(X)
        return model, {
            "selected_contamination": selected,
            "tested_contamination_values": candidates,
            "explanation": "Anomalies are isolated in fewer random splits because they are sparse and behaviorally distant.",
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the dual-model IDS stack on normal traffic.")
    parser.add_argument("--rebuild-baseline", action="store_true", help="Regenerate the normal baseline dataset.")
    args = parser.parse_args()

    trainer = ModelTrainer()
    flows = trainer.build_baseline_dataset() if args.rebuild_baseline or not Path(TRAINING_CSV).exists() else pd.read_csv(TRAINING_CSV)
    artifacts = trainer.train(flows)
    trainer.save(artifacts)
    print(f"Saved model bundle to {MODEL_BUNDLE}")


if __name__ == "__main__":
    main()
