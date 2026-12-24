from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
GENERATED_DIR = DATA_DIR / "generated"
MODELS_DIR = DATA_DIR / "models"
ALERTS_DIR = DATA_DIR / "alerts"
PCAP_DIR = DATA_DIR / "sample_pcaps"

FLOW_TIMEOUT_SECONDS = 15
STREAM_POLL_SECONDS = 1
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 5001

TRAINING_CSV = GENERATED_DIR / "baseline_flows.csv"
LIVE_SNAPSHOT_JSON = GENERATED_DIR / "live_snapshot.json"
ALERT_LOG_JSON = ALERTS_DIR / "alerts.json"
MODEL_BUNDLE = MODELS_DIR / "ids_model_bundle.joblib"

SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

for directory in (DATA_DIR, GENERATED_DIR, MODELS_DIR, ALERTS_DIR, PCAP_DIR):
    directory.mkdir(parents=True, exist_ok=True)
