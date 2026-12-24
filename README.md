# Intelligent Intrusion Detection System (IDS)

Behavior-based zero-day intrusion detection for a SOC workflow.

## What it does

- Captures live packets with Scapy when privileges allow
- Falls back to realistic PCAP-style simulation for development
- Engineers flow behavior features from raw packets
- Trains on normal traffic only using KMeans and Isolation Forest
- Scores anomalies and maps them to SOC severity levels
- Surfaces alerts and live metrics in a Flask dashboard

## Project Structure

```text
ids_dashboard/
  app.py
  packet_sniffer.py
  feature_extractor.py
  model_training.py
  anomaly_detector.py
  alert_engine.py
  templates/index.html
  static/app.js
  static/styles.css
  docs/
  diagrams/
```

## Architecture

1. Data acquisition
2. Feature engineering
3. Unsupervised ML
4. Detection and severity scoring
5. SOC visualization and triage

## Why unsupervised learning

Zero-day attacks have no known signature. The system therefore learns a baseline of normal behavior and flags deviations using:

- `KMeans` for behavior clusters
- `IsolationForest` for anomaly scoring

## How false positives are reduced

- Train only on normal traffic
- Tune contamination using a validation split of normal data
- Combine cluster distance with Isolation Forest score
- Raise severity only when anomaly score and traffic pattern both indicate risk

## Run locally

```bash
cd ids_dashboard
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 model_training.py
python3 app.py
```

Open `http://127.0.0.1:5000`.

## Live capture

To use Scapy capture instead of simulation:

```bash
export IDS_CAPTURE_MODE=live
python3 app.py
```

Root/admin privileges are usually required for promiscuous sniffing.

## Attack simulation

- `scan`: Nmap-like port scan
- `bruteforce`: repeated SYN attempts to a service port
- `ddos`: traffic spike against one destination

## Deployment

See `docs/deployment.md`.
