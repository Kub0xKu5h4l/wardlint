import json
import logging
import os
import secrets
from io import BytesIO

from flask import Flask, flash, redirect, render_template, request, send_file, url_for

from wardlint.core.config import load_config
from wardlint.core.engine import FetchError, ValidationError, run_scan
from wardlint.core.models import Finding, ScanResult
from wardlint.mapping import get_references
from wardlint.remediation import get_fix
from wardlint.reporting import generate_sarif_string
from wardlint.reporting.pdf import generate_pdf_report
from wardlint.storage.sqlite import get_db_connection, init_db


def create_app(test_config=None):
    app = Flask(__name__, template_folder='templates', static_folder='static')
    cfg = load_config()

    secret_key = (test_config or {}).get('SECRET_KEY') or cfg['SECRET_KEY']
    if not secret_key:
        secret_key = secrets.token_hex(32)
        logging.warning("WARDLINT_SECRET_KEY not set. Generated a random per-process secret key.")  # noqa: LOG015
    app.secret_key = secret_key

    debug_val = (test_config or {}).get('DEBUG') if (test_config and 'DEBUG' in test_config) else cfg['DEBUG']
    app.config['DEBUG'] = debug_val

    db_path = (test_config or {}).get('DATABASE_PATH') or cfg['DATABASE_PATH']
    reports_dir = (test_config or {}).get('REPORTS_DIR') or cfg['REPORTS_DIR']

    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    os.makedirs(reports_dir, exist_ok=True)
    init_db(db_path)

    app.config['DATABASE_PATH'] = db_path
    app.config['REPORTS_DIR'] = reports_dir

    app.jinja_env.globals['get_references'] = get_references
    app.jinja_env.globals['get_fix'] = get_fix

    @app.route('/')
    def index():
        conn = get_db_connection()
        recent_scans = conn.execute('SELECT * FROM scans ORDER BY created_at DESC LIMIT 6').fetchall()
        conn.close()
        return render_template('index.html', recent_scans=recent_scans)

    @app.route('/scan', methods=['POST'])
    def scan():
        raw_url = request.form.get('url', '').strip()

        try:
            result = run_scan(raw_url, allow_private=False)
        except ValidationError as e:
            flash(str(e), 'danger')
            return redirect(url_for('index'))
        except FetchError as e:
            flash(str(e), 'danger')
            return redirect(url_for('index'))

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
            result.url,
            result.final_url,
            result.status_code,
            result.response_time,
            result.server_header,
            result.content_type,
            result.https_enabled,
            result.ssl_valid,
            result.score,
            result.risk_level,
            ''
        ))

        scan_id = cursor.lastrowid

        all_findings = [f.to_dict() for f in result.findings]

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

        try:
            pdf_path = generate_pdf_report(scan_dict, all_findings)
            cursor.execute('UPDATE scans SET report_path = ? WHERE id = ?', (pdf_path, scan_id))
            conn.commit()
        except Exception as e:  # noqa: BLE001
            flash(f"Scan complete, but PDF generation encountered an error: {e!s}", "warning")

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
            download_name=f"wardlint_report_{scan_id}.pdf",
            mimetype='application/pdf'
        )

    @app.route('/download/json/<int:scan_id>')
    def download_json(scan_id):
        conn = get_db_connection()
        scan_row = conn.execute('SELECT * FROM scans WHERE id = ?', (scan_id,)).fetchone()
        if not scan_row:
            conn.close()
            flash('Scan result was not found.', 'danger')
            return redirect(url_for('index'))
        findings_rows = conn.execute('SELECT * FROM findings WHERE scan_id = ?', (scan_id,)).fetchall()
        conn.close()

        scan_dict = dict(scan_row)
        findings_list = [dict(f) for f in findings_rows]
        reconstructed_findings = []
        for f in findings_list:
            check_name = f.get('check_name') or f.get('title', '')
            status = f.get('status', '')
            refs = get_references(check_name, status)
            fix_dict = get_fix(check_name, status)
            f_data = dict(f)
            f_data['title'] = check_name
            f_data['references'] = refs
            f_data['fix'] = fix_dict
            reconstructed_findings.append(Finding.from_dict(f_data))

        data = {
            "url": scan_dict.get('target_url'),
            "final_url": scan_dict.get('final_url'),
            "status_code": scan_dict.get('status_code'),
            "response_time": scan_dict.get('response_time'),
            "server_header": scan_dict.get('server_header'),
            "content_type": scan_dict.get('content_type'),
            "https_enabled": scan_dict.get('https_enabled'),
            "ssl_valid": scan_dict.get('ssl_valid'),
            "score": scan_dict.get('score'),
            "risk_level": scan_dict.get('risk_level'),
            "findings": [f.to_dict() for f in reconstructed_findings]
        }
        json_bytes = json.dumps(data, indent=2).encode('utf-8')
        return send_file(
            BytesIO(json_bytes),
            as_attachment=True,
            download_name=f"wardlint_report_{scan_id}.json",
            mimetype='application/json'
        )

    @app.route('/download/sarif/<int:scan_id>')
    def download_sarif(scan_id):
        conn = get_db_connection()
        scan_row = conn.execute('SELECT * FROM scans WHERE id = ?', (scan_id,)).fetchone()
        if not scan_row:
            conn.close()
            flash('Scan result was not found.', 'danger')
            return redirect(url_for('index'))
        findings_rows = conn.execute('SELECT * FROM findings WHERE scan_id = ?', (scan_id,)).fetchall()
        conn.close()

        scan_dict = dict(scan_row)
        findings_list = [dict(f) for f in findings_rows]
        reconstructed_findings = []
        for f in findings_list:
            check_name = f.get('check_name') or f.get('title', '')
            status = f.get('status', '')
            refs = get_references(check_name, status)
            fix_dict = get_fix(check_name, status)
            f_data = dict(f)
            f_data['title'] = check_name
            f_data['references'] = refs
            f_data['fix'] = fix_dict
            reconstructed_findings.append(Finding.from_dict(f_data))

        scan_result = ScanResult(
            url=scan_dict.get('target_url', ''),
            final_url=scan_dict.get('final_url', ''),
            status_code=scan_dict.get('status_code', 0),
            response_time=scan_dict.get('response_time', 0.0),
            server_header=scan_dict.get('server_header', ''),
            content_type=scan_dict.get('content_type', ''),
            https_enabled=scan_dict.get('https_enabled', ''),
            ssl_valid=scan_dict.get('ssl_valid', ''),
            score=scan_dict.get('score', 0),
            risk_level=scan_dict.get('risk_level', ''),
            findings=reconstructed_findings
        )
        sarif_str = generate_sarif_string(scan_result)
        sarif_bytes = sarif_str.encode('utf-8')
        return send_file(
            BytesIO(sarif_bytes),
            as_attachment=True,
            download_name=f"wardlint_report_{scan_id}.sarif",
            mimetype='application/sarif+json'
        )

    @app.route('/about')
    def about():
        return render_template('about.html')

    return app


if __name__ == '__main__':
    app = create_app()
    cfg = load_config()
    print("Starting WardLint on http://localhost:5000")
    app.run(host='127.0.0.1', port=5000, debug=cfg['DEBUG'])
