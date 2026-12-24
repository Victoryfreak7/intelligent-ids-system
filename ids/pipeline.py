from __future__ import annotations

import threading
import time
from collections import Counter
from statistics import mean
from typing import Dict, List, Optional

import pandas as pd

from alert_engine import AlertEngine
from anomaly_detector import AnomalyDetector
from feature_extractor import FlowFeatureExtractor
from ids.storage import SOC_STATE
from packet_sniffer import PacketSniffer


class IdsPipeline:
    def __init__(self, mode: str = "simulate", pcap_path: Optional[str] = None) -> None:
        self.mode = mode
        self.pcap_path = pcap_path
        self.extractor = FlowFeatureExtractor()
        self.detector = AnomalyDetector()
        self.alert_engine = AlertEngine()
        self.sniffer = PacketSniffer()
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
            self._thread = None

    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def _run_loop(self) -> None:
        stream = self._resolve_stream()
        for batch in stream:
            if self._stop.is_set():
                break
            self.process_batch(batch)
            time.sleep(1)

    def _resolve_stream(self):
        if self.mode == "pcap" and self.pcap_path:
            return self.sniffer.stream_pcap(self.pcap_path)
        return self.sniffer.stream_simulated()

    def process_batch(self, packets: List[Dict]) -> None:
        if not packets:
            return
        flows = self.extractor.packets_to_flows(packets)
        detections = self.detector.score_flows(flows).records
        alerts = self.alert_engine.build_alerts(detections)

        for flow in detections:
            SOC_STATE.record_flow(flow)
            SOC_STATE.record_cluster(
                {
                    "timestamp": flow["timestamp"],
                    "cluster_label": flow["cluster_label"],
                    "anomaly_score": flow["anomaly_score"],
                    "scenario": flow.get("scenario", "unknown"),
                }
            )
            SOC_STATE.record_anomaly(
                {
                    "timestamp": flow["timestamp"],
                    "source_ip": flow["src_ip"],
                    "destination_ip": flow["dst_ip"],
                    "anomaly_score": flow["anomaly_score"],
                    "cluster_label": flow["cluster_label"],
                    "scenario": flow.get("scenario", "unknown"),
                }
            )

        for alert in alerts:
            SOC_STATE.record_alert(alert)

        packets_per_sec = len(packets)
        bytes_per_sec = sum(packet["length"] for packet in packets)
        severity_counter = Counter(alert["severity"] for alert in alerts)
        SOC_STATE.record_metric(
            {
                "timestamp": detections[-1]["timestamp"] if detections else packets[-1]["timestamp"],
                "packets_per_sec": packets_per_sec,
                "bytes_per_sec": bytes_per_sec,
                "alerts": len(alerts),
                "critical_alerts": severity_counter.get("CRITICAL", 0),
                "avg_anomaly_score": round(mean([row["anomaly_score"] for row in detections]) if detections else 0.0, 4),
            }
        )
