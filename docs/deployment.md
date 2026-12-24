# Deployment Steps

## Local development

1. Create a virtual environment.
2. Install dependencies from `requirements.txt`.
3. Train the baseline models by running `python3 model_training.py`.
4. Start the dashboard with `python3 app.py`.
5. Open `http://127.0.0.1:5000`.

## Live capture mode

1. Run the dashboard with admin or root privileges.
2. Set `IDS_CAPTURE_MODE=live`.
3. Optionally specify the network interface in the capture code.

## Production notes

- Put the Flask app behind a reverse proxy such as Nginx.
- Use a real WSGI server such as Gunicorn.
- Add authentication before exposing the dashboard to users.
- Persist alert history in a database for long-term SOC retention.
- Replace synthetic traffic with mirrored network data or PCAP replay.

## Suggested environment variables

- `IDS_CAPTURE_MODE=simulated` or `live`
- `PORT=5000`
