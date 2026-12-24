from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Dict, List


@dataclass
class AlertEngine:
    medium_threshold: float = 0.48
    high_threshold: float = 0.68
    critical_threshold: float = 0.85

    def build_alerts(self, detections: List[Dict]) -> List[Dict]:
        alerts: List[Dict] = []
        for detection in detections:
            severity, rationale = self._severity_for_detection(detection)
            if severity is None:
                continue
            alerts.append(
                {
                    "timestamp": detection["timestamp"],
                    "source_ip": detection["src_ip"],
                    "destination_ip": detection["dst_ip"],
                    "protocol": detection["protocol"],
                    "anomaly_score": detection["anomaly_score"],
                    "severity": severity,
                    "scenario": detection.get("scenario", "unknown"),
                    "rationale": rationale,
                }
            )
        return alerts

    def _severity_for_detection(self, detection: Dict) -> tuple[str | None, str]:
        score = detection["anomaly_score"]
        ports = detection["unique_dst_ports"]
        packets_per_sec = detection["packets_per_sec"]
        syn_ratio = detection["syn_ratio"]
        dst_port = detection.get("dst_port", 0)

        if score >= self.critical_threshold or packets_per_sec > 120 or (syn_ratio > 0.9 and packets_per_sec > 80):
            return "CRITICAL", "Extreme deviation aligned with volumetric or SYN-heavy behavior similar to DDoS."
        if score >= self.high_threshold or ports > 18:
            return "HIGH", "Behavior resembles reconnaissance such as multi-port scanning across the same target."
        if score >= self.medium_threshold or (dst_port == 22 and packets_per_sec > 15):
            return "MEDIUM", "Suspicious deviation with repeated access attempts or uncommon traffic cadence."
        if score >= 0.28:
            return "LOW", "Minor deviation from learned baseline, similar to large transfer or bursty application traffic."
        return None, ""
