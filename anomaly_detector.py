from __future__ import annotations

import argparse
from dataclasses import dataclass
from typing import Dict, List

import joblib
import numpy as np
import pandas as pd

from feature_extractor import FlowFeatureExtractor
from ids.config import MODEL_BUNDLE


@dataclass
class DetectionResult:
    records: List[Dict]


class AnomalyDetector:
    def __init__(self, model_path: str = str(MODEL_BUNDLE)) -> None:
        bundle = joblib.load(model_path)
        self.scaler = bundle["scaler"]
        self.kmeans = bundle["kmeans"]
        self.isolation_forest = bundle["isolation_forest"]
        self.metadata = bundle["metadata"]
        self.extractor = FlowFeatureExtractor()

    def score_flows(self, flows: pd.DataFrame) -> DetectionResult:
        if flows.empty:
            return DetectionResult(records=[])
        X = self.extractor.transform(flows, self.scaler)
        cluster_labels = self.kmeans.predict(X)
        cluster_distances = self.kmeans.transform(X).min(axis=1)
        raw_if_scores = -self.isolation_forest.score_samples(X)

        normalized_if = self._normalize(raw_if_scores)
        normalized_distance = self._normalize(cluster_distances)

        records: List[Dict] = []
        for idx, flow in flows.reset_index(drop=True).iterrows():
            anomaly_score = 0.65 * normalized_if[idx] + 0.35 * normalized_distance[idx]
            record = flow.to_dict()
            record.update(
                {
                    "cluster_label": int(cluster_labels[idx]),
                    "cluster_distance": float(cluster_distances[idx]),
                    "isolation_score": float(raw_if_scores[idx]),
                    "anomaly_score": round(float(anomaly_score), 4),
                }
            )
            records.append(record)
        return DetectionResult(records=records)

    @staticmethod
    def _normalize(values: np.ndarray) -> np.ndarray:
        minimum = float(np.min(values))
        maximum = float(np.max(values))
        if maximum - minimum < 1e-9:
            return np.zeros(len(values))
        return (values - minimum) / (maximum - minimum)


def main() -> None:
    parser = argparse.ArgumentParser(description="Score extracted network flows for anomalies.")
    parser.add_argument("--input", required=True, help="CSV of extracted flows")
    args = parser.parse_args()
    flows = pd.read_csv(args.input)
    detector = AnomalyDetector()
    result = detector.score_flows(flows)
    print(pd.DataFrame(result.records).head().to_string(index=False))


if __name__ == "__main__":
    main()
