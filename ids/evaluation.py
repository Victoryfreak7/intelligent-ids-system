from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

import pandas as pd

from alert_engine import AlertEngine
from anomaly_detector import AnomalyDetector
from feature_extractor import FlowFeatureExtractor
from ids.simulator import TrafficSimulator


@dataclass
class EvaluationReport:
    detection_summary: Dict
    false_positive_analysis: Dict
    signature_comparison: Dict


class Evaluator:
    def __init__(self) -> None:
        self.simulator = TrafficSimulator(seed=99)
        self.extractor = FlowFeatureExtractor()
        self.detector = AnomalyDetector()
        self.alert_engine = AlertEngine()

    def evaluate(self) -> EvaluationReport:
        packets = []
        for batch_index, batch in enumerate(self.simulator.live_stream()):
            packets.extend(batch)
            if batch_index >= 65:
                break
        flows = self.extractor.packets_to_flows(packets)
        detections = self.detector.score_flows(flows).records
        alerts = self.alert_engine.build_alerts(detections)
        frame = pd.DataFrame(detections)
        alert_frame = pd.DataFrame(alerts)

        attack_detection = {scenario: self._rate(frame, scenario) for scenario in ["normal", "port_scan", "brute_force", "ddos"]}
        false_positives = {
            "normal_flows_flagged_rate": attack_detection["normal"],
            "reduction_strategy": [
                "Re-train baseline on business-hour and off-hour traffic separately.",
                "Suppress LOW alerts when no heuristic indicator exists.",
                "Whitelist sanctioned bulk-transfer destinations.",
            ],
        }
        signature_comparison = {
            "signature_ids_limit": "Would catch only known IOC or rule-matched traffic and miss novel behavioral anomalies.",
            "behavioral_ids_gain": "Flags zero-day style reconnaissance and DDoS surges by deviation from baseline even without signatures.",
            "alerts_generated": len(alerts),
        }
        return EvaluationReport(
            detection_summary=attack_detection,
            false_positive_analysis=false_positives,
            signature_comparison=signature_comparison,
        )

    @staticmethod
    def _rate(frame: pd.DataFrame, scenario: str) -> float:
        subset = frame[frame["scenario"] == scenario]
        if subset.empty:
            return 0.0
        return round(float((subset["anomaly_score"] > 0.48).mean()), 3)
