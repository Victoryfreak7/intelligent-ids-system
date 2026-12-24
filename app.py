from __future__ import annotations

import argparse
from pathlib import Path

from flask import Flask, jsonify, render_template, request

from ids.config import DEFAULT_HOST, DEFAULT_PORT, MODEL_BUNDLE
from ids.pipeline import IdsPipeline
from ids.storage import SOC_STATE
from model_training import ModelTrainer


BASE_DIR = Path(__file__).resolve().parent
app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "dashboard" / "templates"),
    static_folder=str(BASE_DIR / "dashboard" / "static"),
)

PIPELINE = None


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/metrics")
def metrics():
    severity = request.args.get("severity")
    snapshot = SOC_STATE.snapshot()
    alerts = snapshot["alerts"]
    if severity:
        alerts = [alert for alert in alerts if alert["severity"] == severity.upper()]
    snapshot["alerts"] = alerts
    snapshot["pipeline_running"] = PIPELINE.is_running() if PIPELINE is not None else False
    return jsonify(snapshot)


@app.route("/api/control/start", methods=["POST"])
def start_pipeline():
    ensure_pipeline()
    PIPELINE.start()
    return jsonify({"status": "started", "pipeline_running": True})


@app.route("/api/control/stop", methods=["POST"])
def stop_pipeline():
    if PIPELINE is not None:
        PIPELINE.stop()
    return jsonify({"status": "stopped", "pipeline_running": False})


def bootstrap_models() -> None:
    trainer = ModelTrainer()
    flows = trainer.build_baseline_dataset()
    artifacts = trainer.train(flows)
    trainer.save(artifacts)


def ensure_pipeline() -> None:
    global PIPELINE
    if not MODEL_BUNDLE.exists():
        bootstrap_models()
    if PIPELINE is None:
        PIPELINE = IdsPipeline(mode="simulate")


def main() -> None:
    parser = argparse.ArgumentParser(description="Flask SOC dashboard for the Intelligent IDS.")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--bootstrap-models", action="store_true")
    args = parser.parse_args()

    if args.bootstrap_models:
        bootstrap_models()
    ensure_pipeline()
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
