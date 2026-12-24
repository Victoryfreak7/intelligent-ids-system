"""Inference pipeline for zero-day style anomaly detection."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Iterable, List

import numpy as np
import pandas as pd

from feature_extractor import FEATURE_COLUMNS, make_feature_frame


@dataclass
class DetectionResult:
    timestamp: str
    src_ip: str
    dst_ip: str
    protocol: str
    anomaly_score: float
    cluster_distance: float
    forest_score: float
    cluster_id: int
    severity: str
    reason: str
    packets_per_sec: float
    bytes_per_sec: float


SEVERITY_THRESHOLDS = {
    "LOW": 0.25,
    "MEDIUM": 0.5,
    "HIGH": 0.75,
}


def _cluster_distance(samples: pd.DataFrame, centers: np.ndarray) -> np.ndarray:
    sample_matrix = samples[FEATURE_COLUMNS].astype(float).to_numpy()
    distances = []
    for row in sample_matrix:
        dist = np.linalg.norm(centers - row, axis=1)
        distances.append(float(np.min(dist)))
    return np.asarray(distances, dtype=float)


def _severity_from_score(score: float, packets_per_sec: float, bytes_per_sec: float, reason: str) -> str:
    if score >= 0.9 or packets_per_sec > 220 or bytes_per_sec > 240000:
        return "CRITICAL"
    if score >= SEVERITY_THRESHOLDS["HIGH"] or "scan" in reason.lower() or packets_per_sec > 90:
        return "HIGH"
    if score >= SEVERITY_THRESHOLDS["MEDIUM"]:
        return "MEDIUM"
    return "LOW"


def detect_anomalies(packet_batch: Iterable[Dict[str, object]], models: Dict[str, object]) -> List[DetectionResult]:
    """Combine KMeans behavior profiling and Isolation Forest anomaly scoring."""

    packet_list = list(packet_batch)
    scaler = models["scaler"]
    kmeans = models["kmeans"]
    forest = models["forest"]

    feature_frame = make_feature_frame(packet_list, scaler=scaler)
    if feature_frame.empty:
        return []

    centers = np.asarray(kmeans.cluster_centers_, dtype=float)
    cluster_labels = kmeans.predict(feature_frame[FEATURE_COLUMNS].astype(float))
    distances = _cluster_distance(feature_frame, centers)
    forest_scores = -forest.decision_function(feature_frame[FEATURE_COLUMNS].astype(float))

    distance_p99 = float(models.get("distance_p99", models.get("distance_p95", np.percentile(distances, 95) or 1.0)))
    forest_p99 = float(models.get("forest_p99", models.get("forest_p95", np.percentile(forest_scores, 95) or 1.0)))
    distance_median = float(models.get("distance_median", np.median(distances) or 0.0))
    forest_median = float(models.get("forest_median", np.median(forest_scores) or 0.0))

    distance_norm = np.clip((distances - distance_median) / (distance_p99 - distance_median + 1e-9), 0.0, 1.0)
    forest_norm = np.clip((forest_scores - forest_median) / (forest_p99 - forest_median + 1e-9), 0.0, 1.0)

    records: List[DetectionResult] = []
    for idx, row in feature_frame.reset_index(drop=True).iterrows():
        src_ip = str(packet_list[idx].get("src_ip", "unknown"))
        dst_ip = str(packet_list[idx].get("dst_ip", "unknown"))
        protocol = str(packet_list[idx].get("protocol", "unknown"))
        scan_signal = np.clip(float(row["unique_ports_per_src"]) / 18.0, 0.0, 1.0) if row["syn_count"] > row["ack_count"] else 0.0
        ddos_signal = np.clip(float(row["unique_srcs_per_dst"]) / 15.0, 0.0, 1.0)
        brute_signal = np.clip(float(row["dst_port_count"]) / 20.0, 0.0, 1.0) if row["syn_count"] > row["ack_count"] else 0.0
        flood_signal = np.clip(float(row["packets_per_sec"]) / 180.0, 0.0, 1.0)
        bandwidth_signal = np.clip(float(row["bytes_per_sec"]) / 240000.0, 0.0, 1.0)
        behavior_signal = max(scan_signal, ddos_signal, brute_signal, flood_signal, bandwidth_signal)
        raw_ml_score = float(0.5 * forest_norm[idx] + 0.5 * distance_norm[idx])
        combined_score = float(np.clip(0.35 * raw_ml_score + 0.65 * behavior_signal, 0.0, 1.0))
        reason = "behavioral deviation"
        severity = _severity_from_score(combined_score, float(row["packets_per_sec"]), float(row["bytes_per_sec"]), reason)
        if float(row["unique_ports_per_src"]) >= 12 and row["syn_count"] > row["ack_count"]:
            reason = "possible port scanning"
            severity = "HIGH" if severity == "LOW" else severity
            combined_score = max(combined_score, 0.75)
        if float(row["unique_srcs_per_dst"]) >= 12:
            reason = "possible distributed flood"
            severity = "CRITICAL" if severity != "LOW" else "HIGH"
            combined_score = max(combined_score, 0.9)
        if float(row["packets_per_sec"]) > 180 or float(row["bytes_per_sec"]) > 240000:
            reason = "possible DDoS spike"
            severity = "CRITICAL"
            combined_score = max(combined_score, 0.95)
        if float(row["packets_per_sec"]) > 120 and row["syn_count"] > row["ack_count"] * 2:
            reason = "possible brute-force or SYN flood"
            severity = "CRITICAL" if severity in {"HIGH", "CRITICAL"} else "HIGH"
            combined_score = max(combined_score, 0.9)

        records.append(
            DetectionResult(
                timestamp=datetime.now(timezone.utc).isoformat(),
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol=protocol,
                anomaly_score=combined_score,
                cluster_distance=float(distances[idx]),
                forest_score=float(forest_norm[idx]),
                cluster_id=int(cluster_labels[idx]),
                severity=severity,
                reason=reason,
                packets_per_sec=float(row["packets_per_sec"]),
                bytes_per_sec=float(row["bytes_per_sec"]),
            )
        )

    return records
