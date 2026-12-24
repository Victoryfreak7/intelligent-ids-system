"""Alert creation and SOC triage logic."""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from threading import Lock
from typing import Deque, Dict, Iterable, List

from anomaly_detector import DetectionResult


@dataclass
class Alert:
    timestamp: str
    source_ip: str
    destination_ip: str
    protocol: str
    anomaly_score: float
    severity_level: str
    reason: str
    packets_per_sec: float
    bytes_per_sec: float

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


class AlertEngine:
    def __init__(self, capacity: int = 500):
        self._alerts: Deque[Alert] = deque(maxlen=capacity)
        self._lock = Lock()

    def ingest(self, detections: Iterable[DetectionResult]) -> List[Alert]:
        created: List[Alert] = []
        with self._lock:
            for detection in detections:
                alert = Alert(
                    timestamp=detection.timestamp,
                    source_ip=detection.src_ip,
                    destination_ip=detection.dst_ip,
                    protocol=detection.protocol,
                    anomaly_score=detection.anomaly_score,
                    severity_level=detection.severity,
                    reason=detection.reason,
                    packets_per_sec=detection.packets_per_sec,
                    bytes_per_sec=detection.bytes_per_sec,
                )
                self._alerts.appendleft(alert)
                created.append(alert)
        return created

    def all_alerts(self) -> List[Dict[str, object]]:
        with self._lock:
            return [alert.to_dict() for alert in list(self._alerts)]

    def filter_by_severity(self, severity: str | None = None) -> List[Dict[str, object]]:
        severity = (severity or "").upper()
        with self._lock:
            alerts = list(self._alerts)
        if not severity:
            return [alert.to_dict() for alert in alerts]
        return [alert.to_dict() for alert in alerts if alert.severity_level.upper() == severity]


def alert_from_detection(detection: DetectionResult) -> Alert:
    return Alert(
        timestamp=detection.timestamp,
        source_ip=detection.src_ip,
        destination_ip=detection.dst_ip,
        protocol=detection.protocol,
        anomaly_score=detection.anomaly_score,
        severity_level=detection.severity,
        reason=detection.reason,
        packets_per_sec=detection.packets_per_sec,
        bytes_per_sec=detection.bytes_per_sec,
    )

