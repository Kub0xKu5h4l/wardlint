# basic config paths and app settings
import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE_DIR = os.path.join(BASE_DIR, 'database')
DATABASE_PATH = os.path.join(DATABASE_DIR, 'securescan.db')
REPORTS_DIR = os.path.join(BASE_DIR, 'generated_reports')

# TODO: move secret key to env var before deploying
SECRET_KEY = 'securescan-secret-key-change-in-production'
DEFAULT_TIMEOUT = 10  # seconds
USER_AGENT = 'SecureScan Security Auditor/1.0 (+http://localhost:5000)'

os.makedirs(DATABASE_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)
