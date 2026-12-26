# Vulnerable Test Site

A local Flask application with deliberate passive security check failures (missing security headers, insecure cookies) used for testing and CI scanning with WardLint.

## Running Locally

```bash
pip install flask
python app.py
```

It binds to `127.0.0.1:5001` by default with debug mode disabled.

## Scanning with WardLint

```bash
wardlint scan http://127.0.0.1:5001 --allow-private
```
