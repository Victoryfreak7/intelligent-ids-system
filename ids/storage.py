import json
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Deque, Dict, List

from ids.config import ALERT_LOG_JSON, LIVE_SNAPSHOT_JSON


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class SocState:
    metrics: Deque[Dict] = field(default_factory=lambda: deque(maxlen=240))
    alerts: Deque[Dict] = field(default_factory=lambda: deque(maxlen=300))
    anomalies: Deque[Dict] = field(default_factory=lambda: deque(maxlen=240))
    flows: Deque[Dict] = field(default_factory=lambda: deque(maxlen=120))
    clusters: Deque[Dict] = field(default_factory=lambda: deque(maxlen=120))
    lock: Lock = field(default_factory=Lock)

    def snapshot(self) -> Dict:
        with self.lock:
            return {
                "metrics": list(self.metrics),
                "alerts": list(self.alerts),
                "anomalies": list(self.anomalies),
                "flows": list(self.flows),
                "clusters": list(self.clusters),
                "generated_at": utc_now_iso(),
            }

    def record_metric(self, metric: Dict) -> None:
        with self.lock:
            self.metrics.append(metric)
        self._persist_snapshot()

    def record_flow(self, flow: Dict) -> None:
        with self.lock:
            self.flows.append(flow)
        self._persist_snapshot()

    def record_cluster(self, cluster: Dict) -> None:
        with self.lock:
            self.clusters.append(cluster)
        self._persist_snapshot()

    def record_anomaly(self, anomaly: Dict) -> None:
        with self.lock:
            self.anomalies.append(anomaly)
        self._persist_snapshot()

    def record_alert(self, alert: Dict) -> None:
        with self.lock:
            self.alerts.appendleft(alert)
            Path(ALERT_LOG_JSON).write_text(json.dumps(list(self.alerts), indent=2))
        self._persist_snapshot()

    def _persist_snapshot(self) -> None:
        Path(LIVE_SNAPSHOT_JSON).write_text(json.dumps(self.snapshot(), indent=2))


SOC_STATE = SocState()
