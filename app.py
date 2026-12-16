import os
import sqlite3
from flask import Flask, render_template, request, redirect, url_for, flash, send_file
import urllib3

# hide warnings when scanning sites with bad/self-signed certs
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from config import SECRET_KEY, DATABASE_PATH
from scanners.url_validator import validate_url
from scanners.info_scanner import scan_info
from scanners.header_scanner import scan_headers
from scanners.ssl_scanner import scan_ssl
from scanners.cookie_scanner import scan_cookies
from scanners.redirect_scanner import scan_redirects
from scanners.score_calculator import calculate_score
from reports.pdf_generator import generate_pdf_report

app = Flask(__name__)
app.secret_key = SECRET_KEY

def get_db_connection():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

# set up sqlite tables if this is the first run
def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_url TEXT NOT NULL,
            final_url TEXT,
            status_code INTEGER,
            response_time REAL,
            server_header TEXT,
            content_type TEXT,
            https_enabled TEXT,
            ssl_valid TEXT,
            score INTEGER,
            risk_level TEXT,
            report_path TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            category TEXT,
            check_name TEXT,
            status TEXT,
            severity TEXT,
            description TEXT,
            recommendation TEXT,
            FOREIGN KEY(scan_id) REFERENCES scans(id)
        );
    ''')

    conn.commit()
    conn.close()

init_db()

@app.route('/')
def index():
    conn = get_db_connection()
    recent_scans = conn.execute('SELECT * FROM scans ORDER BY created_at DESC LIMIT 6').fetchall()
    conn.close()
    return render_template('index.html', recent_scans=recent_scans)

@app.route('/scan', methods=['POST'])
def scan():
    raw_url = request.form.get('url', '').strip()

    # check url format and block localhost/private ips
    is_valid, formatted_url, error_msg = validate_url(raw_url)
    if not is_valid:
        flash(error_msg, 'danger')
        return redirect(url_for('index'))

    # grab basic site info first so we can reuse the response object
    info_result = scan_info(formatted_url)
    if not info_result['success']:
        flash(info_result['error'], 'danger')
        return redirect(url_for('index'))

    response_obj = info_result['response_obj']

    # run the rest of the checks
    header_findings = scan_headers(response_obj.headers)

    ssl_result = scan_ssl(formatted_url)
    ssl_findings = ssl_result['findings']

    cookie_findings = scan_cookies(response_obj)
    redirect_findings = scan_redirects(info_result)

    # merge all findings and compute overall score
    all_findings = header_findings + ssl_findings + cookie_findings + redirect_findings
    score, risk_level = calculate_score(all_findings)

    # save scan summary into db
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute('''
        INSERT INTO scans (
            target_url, final_url, status_code, response_time,
            server_header, content_type, https_enabled, ssl_valid,
            score, risk_level, report_path
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        formatted_url,
        info_result['final_url'],
        info_result['status_code'],
        info_result['response_time'],
        info_result['server_header'],
        info_result['content_type'],
        ssl_result['https_enabled'],
        ssl_result['ssl_valid'],
        score,
        risk_level,
        ''
    ))

    scan_id = cursor.lastrowid

    for finding in all_findings:
        cursor.execute('''
            INSERT INTO findings (
                scan_id, category, check_name, status, severity, description, recommendation
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (
            scan_id,
            finding.get('category', ''),
            finding.get('check_name', ''),
            finding.get('status', ''),
            finding.get('severity', ''),
            finding.get('description', ''),
            finding.get('recommendation', '')
        ))

    conn.commit()

    scan_row = cursor.execute('SELECT * FROM scans WHERE id = ?', (scan_id,)).fetchone()
    scan_dict = dict(scan_row)

    # TODO: maybe generate the pdf on download instead if scans start taking too long
    try:
        pdf_path = generate_pdf_report(scan_dict, all_findings)
        cursor.execute('UPDATE scans SET report_path = ? WHERE id = ?', (pdf_path, scan_id))
        conn.commit()
    except Exception as e:
        flash(f"Scan complete, but PDF generation encountered an error: {str(e)}", "warning")

    conn.close()

    return redirect(url_for('result', scan_id=scan_id))

@app.route('/result/<int:scan_id>')
def result(scan_id):
    conn = get_db_connection()
    scan_row = conn.execute('SELECT * FROM scans WHERE id = ?', (scan_id,)).fetchone()
    
    if not scan_row:
        conn.close()
        flash('Requested scan result was not found.', 'danger')
        return redirect(url_for('index'))

    findings_rows = conn.execute('SELECT * FROM findings WHERE scan_id = ?', (scan_id,)).fetchall()
    conn.close()

    return render_template('result.html', scan=dict(scan_row), findings=[dict(f) for f in findings_rows])

@app.route('/reports')
def reports():
    # TODO: add pagination here later if history grows
    conn = get_db_connection()
    scans_rows = conn.execute('SELECT * FROM scans ORDER BY created_at DESC').fetchall()
    conn.close()
    return render_template('reports.html', scans=[dict(s) for s in scans_rows])

@app.route('/download/<int:scan_id>')
def download_report(scan_id):
    conn = get_db_connection()
    scan_row = conn.execute('SELECT * FROM scans WHERE id = ?', (scan_id,)).fetchone()
    conn.close()

    if not scan_row or not scan_row['report_path'] or not os.path.exists(scan_row['report_path']):
        flash('PDF report for this scan is not available.', 'danger')
        return redirect(url_for('index'))

    return send_file(
        scan_row['report_path'],
        as_attachment=True,
        download_name=f"securescan_report_{scan_id}.pdf",
        mimetype='application/pdf'
    )

@app.route('/about')
def about():
    return render_template('about.html')

if __name__ == '__main__':
    print("Starting SecureScan on http://localhost:5000")
    app.run(host='127.0.0.1', port=5000, debug=True)
