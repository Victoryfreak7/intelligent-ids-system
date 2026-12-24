"""Flask SOC dashboard for the IDS pipeline."""

from __future__ import annotations

import os
import threading
import time
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Deque, Dict, List

from flask import Flask, jsonify, render_template, request

from alert_engine import AlertEngine
from anomaly_detector import detect_anomalies
from model_training import load_models, train_models
from packet_sniffer import generate_packet_batch
from trust_module import (
    load_csv_bytes,
    load_trust_model,
    predict_trust,
    train_trust_model,
)


BASE_DIR = Path(__file__).resolve().parent
ARTIFACT_DIR = BASE_DIR / "artifacts"

app = Flask(__name__, static_folder="static", template_folder="templates")

bundle = load_models()
alert_engine = AlertEngine(capacity=500)

metrics_lock = threading.Lock()
recent_metrics: Deque[Dict[str, object]] = deque(maxlen=120)
recent_anomalies: Deque[Dict[str, object]] = deque(maxlen=240)
cluster_counts: Counter[int] = Counter()
status = {
    "mode": os.getenv("IDS_CAPTURE_MODE", "simulated"),
    "profiles": ["normal", "scan", "bruteforce", "ddos"],
    "trained": bool(bundle),
}

trust_bundle = load_trust_model()
trust_threshold = float(os.getenv("TRUST_THRESHOLD", "0.60"))
uploaded_trust_data = None

worker_started = False
SAMPLE_INTERVAL = 1.5


def _metric_point(batch: List[Dict[str, object]], detections) -> Dict[str, object]:
    total_bytes = float(sum(float(pkt.get("length", 0)) for pkt in batch))
    packet_count = len(batch)
    anomaly_avg = float(sum(det.anomaly_score for det in detections) / max(len(detections), 1))
    severity_counts = Counter(det.severity for det in detections)
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "packets_per_sec": packet_count / SAMPLE_INTERVAL,
        "bytes_per_sec": total_bytes / SAMPLE_INTERVAL,
        "anomaly_score": anomaly_avg,
        "critical_count": int(severity_counts.get("CRITICAL", 0)),
    }


def _record_batch(batch: List[Dict[str, object]], detections) -> Dict[str, object]:
    """Store one processed batch in the in-memory SOC state."""

    alerts = alert_engine.ingest(detections)
    metric = _metric_point(batch, detections)

    with metrics_lock:
        recent_metrics.appendleft(metric)
        for detection in detections:
            recent_anomalies.appendleft(
                {
                    "timestamp": detection.timestamp,
                    "score": detection.anomaly_score,
                    "severity": detection.severity,
                    "reason": detection.reason,
                }
            )
            cluster_counts[detection.cluster_id] += 1

    return {
        "metric": metric,
        "alerts": [alert.to_dict() for alert in alerts],
        "detections": len(detections),
    }


def process_profile(profile: str, count: int) -> Dict[str, object]:
    batch = generate_packet_batch(profile=profile, count=count)
    detections = detect_anomalies(batch, bundle)
    result = _record_batch(batch, detections)
    result.update({"profile": profile, "count": count})
    return result


def _background_worker() -> None:
    profiles = ["normal", "normal", "scan", "normal", "bruteforce", "normal", "ddos"]
    index = 0
    while True:
        profile = profiles[index % len(profiles)]
        index += 1
        batch_size = 48 if profile == "normal" else 72
        process_profile(profile, batch_size)

        time.sleep(SAMPLE_INTERVAL)


def ensure_worker() -> None:
    global worker_started
    if worker_started:
        return
    thread = threading.Thread(target=_background_worker, daemon=True)
    thread.start()
    worker_started = True


@app.before_request
def _boot_worker():
    ensure_worker()


@app.route("/")
def index():
    return render_template(
        "index.html",
        status=status,
        metadata=bundle.get("metadata", {}),
        trust_threshold=trust_threshold,
        trust_bundle=trust_bundle or {},
    )


@app.route("/api/state")
def api_state():
    severity = request.args.get("severity")
    with metrics_lock:
        metrics = list(recent_metrics)
        anomalies = list(recent_anomalies)
        clusters = dict(cluster_counts)
    alerts = alert_engine.filter_by_severity(severity)
    return jsonify(
        {
            "status": status,
            "metrics": metrics,
            "anomalies": anomalies,
            "alerts": alerts,
            "cluster_counts": clusters,
            "summary": {
                "total_alerts": len(alert_engine.all_alerts()),
                "critical_alerts": sum(1 for item in alert_engine.all_alerts() if item["severity_level"] == "CRITICAL"),
            },
        }
    )


@app.route("/api/alerts")
def api_alerts():
    severity = request.args.get("severity")
    return jsonify(alert_engine.filter_by_severity(severity))


@app.route("/api/retrain", methods=["POST"])
def api_retrain():
    global bundle
    bundle = train_models()
    return jsonify({"status": "retrained", "metadata": bundle.get("metadata", {})})


@app.route("/api/inject", methods=["POST"])
def api_inject():
    payload = request.get_json(silent=True) or {}
    profile = str(payload.get("profile", "normal")).lower()
    count = int(payload.get("count", 32))
    count = max(1, min(count, 500))

    if profile not in status["profiles"]:
        return jsonify({"error": "invalid profile", "allowed": status["profiles"]}), 400

    result = process_profile(profile, count)
    return jsonify(
        {
            "status": "processed",
            "profile": profile,
            "count": count,
            "detections": result["detections"],
            "metric": result["metric"],
            "alerts": result["alerts"],
        }
    )


@app.route("/api/trust/upload", methods=["POST"])
def api_trust_upload():
    global uploaded_trust_data
    file = request.files.get("file")
    if file is None:
        return jsonify({"error": "CSV file is required"}), 400

    try:
        df = load_csv_bytes(file.read())
    except Exception as exc:
        return jsonify({"error": f"Failed to read CSV: {exc}"}), 400

    uploaded_trust_data = df
    return jsonify({"status": "uploaded", "rows": int(len(df)), "columns": list(df.columns)})


@app.route("/api/trust/train", methods=["POST"])
def api_trust_train():
    global trust_bundle, trust_threshold, uploaded_trust_data
    payload = request.get_json(silent=True) or {}
    threshold = float(payload.get("threshold", trust_threshold))
    trust_threshold = threshold

    if uploaded_trust_data is None:
        return jsonify({"error": "Upload CSV data first."}), 400

    trust_bundle = train_trust_model(uploaded_trust_data, threshold=threshold)
    return jsonify(
        {
            "status": "trained",
            "threshold": threshold,
            "accuracy": trust_bundle.get("training_accuracy", 0.0),
            "features": trust_bundle.get("features", []),
        }
    )


@app.route("/api/trust/predict", methods=["POST"])
def api_trust_predict():
    payload = request.get_json(silent=True) or {}
    rows = payload.get("rows")
    threshold = float(payload.get("threshold", trust_threshold))

    if rows is None:
        if uploaded_trust_data is None:
            return jsonify({"error": "Upload CSV data first or send rows payload."}), 400
        df = uploaded_trust_data
    else:
        try:
            import pandas as pd

            df = pd.DataFrame(rows)
        except Exception as exc:
            return jsonify({"error": f"Invalid rows payload: {exc}"}), 400

    active_bundle = dict(trust_bundle) if trust_bundle is not None else train_trust_model(df, threshold=threshold)
    active_bundle["threshold"] = threshold
    results = predict_trust(df, active_bundle)
    summary = {
        "trusted": sum(1 for item in results if item["decision"] == "trusted"),
        "restricted": sum(1 for item in results if item["decision"] == "restricted"),
        "threshold": threshold,
    }
    return jsonify({"status": "predicted", "results": results, "summary": summary})


@app.route("/api/trust/policy", methods=["POST"])
def api_trust_policy():
    global trust_threshold
    payload = request.get_json(silent=True) or {}
    threshold = float(payload.get("threshold", trust_threshold))
    threshold = max(0.0, min(threshold, 1.0))
    trust_threshold = threshold
    return jsonify({"status": "updated", "threshold": trust_threshold})


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.getenv("PORT", "5001")),
        debug=False,
        use_reloader=False,
    )
