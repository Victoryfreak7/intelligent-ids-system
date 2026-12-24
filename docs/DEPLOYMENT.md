# Deployment Steps

## Local deployment

1. Create a virtual environment.
2. Install the dependencies from `requirements.txt`.
3. Bootstrap the ML models.
4. Start the Flask server.

```bash
cd /Users/saksham/intelligent-ids
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 app.py --bootstrap-models
```

## Enterprise-style deployment path

1. Run packet capture on a monitored sensor host or replace host capture with NetFlow/Zeek exporters.
2. Train the baseline model on known-clean traffic windows.
3. Store model bundles in a controlled artifact repository.
4. Deploy Flask behind Nginx with TLS and authentication.
5. Forward alerts to SIEM, SOAR, or ticketing systems.
6. Retrain periodically by subnet, environment, or business-hour profile.

## Optional improvements

- Add Flask-Login or SSO for analyst authentication.
- Add Redis and WebSockets for higher-throughput real-time updates.
- Export alerts to Elasticsearch, Splunk, or Kafka.
- Add an autoencoder for deep anomaly scoring.
