# SecureScan - Web Security Audit & Report Generator

SecureScan is a local Flask web app built for checking basic website security configurations and generating PDF audit reports without running any intrusive tests.

## Project Overview

You enter a URL in the local web interface, and the Flask backend runs passive security checks on the target site:

- Checks URL format and blocks private/internal IP ranges to prevent SSRF.
- Inspects standard HTTP response headers (CSP, HSTS, X-Frame-Options, etc.).
- Checks HTTPS support and reads TLS/SSL certificate details (validity, issuer, expiry).
- Verifies cookie security flags (`Secure`, `HttpOnly`, `SameSite`).
- Tracks HTTP-to-HTTPS redirect behavior and hop count.
- Computes a security score (0-100) and assigns a risk rating (Low, Medium, High).
- Saves scan results in a local SQLite database.
- Exports a downloadable PDF summary report using ReportLab.

## Tech Stack

- **Frontend:** HTML5, CSS3, JavaScript, Bootstrap 5.3, FontAwesome 6
- **Backend:** Python Flask 3.x
- **Database:** SQLite3 (`database/securescan.db`)
- **Networking / SSL:** Python `requests`, `ssl`, `socket`, `urllib`
- **PDF Generation:** ReportLab

## Project Structure

```text
securescan/
│
├── app.py                     # Main Flask app & routes
├── config.py                  # App config settings
├── requirements.txt           # Python dependencies
├── README.md                  # Project docs
│
├── database/
│   └── securescan.db          # SQLite database (auto-created on first run)
│
├── scanners/
│   ├── __init__.py
│   ├── url_validator.py       # URL validation & private IP block check
│   ├── info_scanner.py        # HTTP status, response time, server header, etc.
│   ├── header_scanner.py      # Security headers (CSP, HSTS, X-Frame-Options, etc.)
│   ├── ssl_scanner.py         # HTTPS, SSL cert validity, issuer, expiry
│   ├── cookie_scanner.py      # Secure, HttpOnly, SameSite cookie flags
│   ├── redirect_scanner.py    # HTTP->HTTPS redirect tracking & count
│   └── score_calculator.py    # Score out of 100 & risk rating
│
├── reports/
│   ├── __init__.py
│   └── pdf_generator.py       # ReportLab PDF generation
│
├── templates/
│   ├── base.html              # Base Bootstrap 5 layout
│   ├── index.html             # Home page & scan form
│   ├── result.html            # Scan results view
│   ├── reports.html           # Past scans history
│   └── about.html             # Safe scanning policy page
│
├── static/
│   ├── css/
│   │   └── style.css          # Custom styles & risk badges
│   ├── js/
│   │   └── main.js            # Frontend UI scripts
│   └── images/
│
└── generated_reports/         # Output folder for PDF reports
```

## Setup & Running Locally

1. Open a terminal in the project folder:
```cmd
cd E:\Projects\SecureScan
```

2. Create and activate a virtual environment (Windows PowerShell / CMD):
```cmd
python -m venv venv
venv\Scripts\activate
```

3. Install dependencies:
```cmd
pip install -r requirements.txt
```

4. Start the Flask server:
```cmd
python app.py
```

5. Open `http://localhost:5000` in your browser.

## Database

The app uses a local SQLite database at `database/securescan.db` with two tables:

- **`scans`:** Stores scan metadata, target URL, final URL, response time, score, risk level, and the generated PDF report path.
- **`findings`:** Stores each check item linked by `scan_id`, along with status, severity, description, and recommendation.

Both tables are created automatically when `app.py` starts up.

## Safe Scanning Note

SecureScan is strictly a passive/defensive assessment tool. It does **not** run any active exploits or attacks, including:

- SQL Injection (SQLi) testing
- Cross-Site Scripting (XSS) payloads
- Password or credential brute-forcing
- Directory brute-forcing or content discovery
- Port scanning or network vulnerability exploits
- Authentication / login bypass

All checks only use standard HTTP/HTTPS GET requests and SSL socket handshakes.
