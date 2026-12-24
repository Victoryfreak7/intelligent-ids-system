# Intelligent Intrusion Detection System for Zero-Day Threat Detection

This project implements a SOC-oriented intrusion detection pipeline that learns normal network behavior, profiles traffic with K-Means, scores anomalies with Isolation Forest, maps alerts into four operational severities, and serves a real-time Flask dashboard for triage.

## Why unsupervised learning

Traditional signature IDS depends on known attack fingerprints. Zero-day threats do not have stable signatures, so this system learns baseline behavior instead of attack labels.

- `K-Means` profiles normal traffic into behavior clusters such as routine web access, DNS bursts, or internal service chatter.
- `Isolation Forest` scores outliers. Sparse, unusual flows require fewer random splits to isolate, so their anomaly score rises naturally.
- A combined decision score lowers false positives because a flow must look isolated and behaviorally distant before it escalates.

## Project structure

```text
intelligent-ids/
├── app.py
├── packet_sniffer.py
├── feature_extractor.py
├── model_training.py
├── anomaly_detector.py
├── alert_engine.py
├── requirements.txt
├── README.md
├── dashboard/
│   ├── templates/index.html
│   └── static/
│       ├── css/style.css
│       └── js/dashboard.js
├── ids/
│   ├── config.py
│   ├── evaluation.py
│   ├── pipeline.py
│   ├── simulator.py
│   └── storage.py
├── data/
│   ├── alerts/
│   ├── generated/
│   ├── models/
│   └── sample_pcaps/
├── docs/
│   ├── ARCHITECTURE.md
│   ├── UML_DIAGRAMS.md
│   ├── PPT_SLIDES.md
│   ├── PRESENTATION_SPEECH.md
│   ├── EXAM_ANSWERS.md
│   └── DEPLOYMENT.md
└── tests/smoke_test.py
```

## Core pipeline

1. Data acquisition
   - `packet_sniffer.py` supports live Scapy sniffing in promiscuous mode.
   - If live capture is unavailable, `TrafficSimulator` produces enterprise-like normal and attack traffic.
2. Feature engineering
   - Raw packets are aggregated into flows.
   - Features include flow duration, packets/sec, bytes/sec, IAT, flags, packet variance, and source/destination behavior.
   - `MinMaxScaler` normalizes all numeric features.
3. Machine learning
   - `model_training.py` generates normal baseline traffic and trains K-Means + Isolation Forest.
   - K-Means cluster count is tuned with silhouette score.
   - Isolation Forest contamination is constrained to reduce false positives.
4. Detection and alerting
   - `anomaly_detector.py` blends isolation score and cluster distance.
   - `alert_engine.py` maps score and heuristics into `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL`.
5. SOC visualization
   - `app.py` exposes a Flask dashboard and JSON endpoints.
   - Chart.js shows live traffic, anomaly trends, and cluster transitions.

## Attack simulation

- `Port scan`: one source probes many ports on a target, resulting in high fan-out and multi-port behavior.
- `Brute force`: repeated SSH attempts create suspicious repeated access flows.
- `DDoS spike`: SYN-heavy volumetric traffic causes extreme packets/sec anomalies.

## How to run

```bash
cd /Users/saksham/intelligent-ids
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 app.py --bootstrap-models
```

Open `http://127.0.0.1:5001`.

## Reducing false positives

- Train only on baseline traffic that is confirmed normal.
- Blend K-Means distance and Isolation Forest scores instead of hard-thresholding one model.
- Add severity heuristics so only strong deviations escalate to `HIGH` or `CRITICAL`.
- Segment baselines by business hour, subnet, or service role in production.
- Allow SOC-managed suppression rules for sanctioned scanners, backups, and bulk downloads.

## Evaluation

Run:

```bash
python3 tests/smoke_test.py
```

The evaluator simulates mixed normal and attack traffic, then reports zero-day style detection capability, false positive rate on normal flows, and a qualitative comparison with signature-only IDS.

## Production notes

- Live capture requires administrative privileges and a monitored interface.
- For real deployments, send flows from network taps, span ports, or Zeek/NetFlow exporters instead of relying only on host-local sniffing.
- Dashboard authentication can be layered in front of Flask using reverse-proxy auth or Flask-Login.
