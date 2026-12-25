import os


def load_config():
    this_file = os.path.abspath(__file__)  # src/wardlint/core/config.py
    proj_root = os.path.abspath(os.path.join(os.path.dirname(this_file), '..', '..', '..'))  # project root (3 levels up)
    database_path = os.getenv('WARDLINT_DATABASE_PATH', os.path.join(proj_root, 'database', 'securescan.db'))
    database_dir = os.path.dirname(database_path)
    reports_dir = os.getenv('WARDLINT_REPORTS_DIR', os.path.join(proj_root, 'generated_reports'))
    secret_key = os.getenv('WARDLINT_SECRET_KEY', None)
    debug = os.getenv('WARDLINT_DEBUG', '0') == '1'
    default_timeout = int(os.getenv('WARDLINT_DEFAULT_TIMEOUT', '10'))
    user_agent = os.getenv('WARDLINT_USER_AGENT', 'SecureScan Security Auditor/1.0 (+http://localhost:5000)')

    return {
        'SECRET_KEY': secret_key,
        'DEBUG': debug,
        'DATABASE_PATH': database_path,
        'DATABASE_DIR': database_dir,
        'REPORTS_DIR': reports_dir,
        'DEFAULT_TIMEOUT': default_timeout,
        'USER_AGENT': user_agent
    }
