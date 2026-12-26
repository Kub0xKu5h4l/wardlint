import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import requests

from wardlint.core.fetch import scan_info
from wardlint.core.target import IPPinningAdapter, validate_url


def test_ip_pinning_validation_result(monkeypatch):
    monkeypatch.setattr('socket.getaddrinfo', lambda host, port, *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))])
    res = validate_url('https://example.com', allow_private=True)
    assert res[0] is True
    assert res.resolved_ip == '93.184.216.34'
    assert res.resolved_ips == ['93.184.216.34']


def test_global_urllib3_unchanged():
    import urllib3
    orig_cls = urllib3.HTTPSConnectionPool.ConnectionCls
    adapter = IPPinningAdapter(['127.0.0.1'])
    assert urllib3.HTTPSConnectionPool.ConnectionCls is orig_cls
    assert adapter.poolmanager.pool_classes_by_scheme['https'].ConnectionCls is not orig_cls


def test_local_server_ip_pinning(monkeypatch):
    received_headers = []

    class TestHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            received_headers.append(self.headers.get('Host'))
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"OK")

        def log_message(self, format, *args):
            pass

    server = HTTPServer(('127.0.0.1', 0), TestHandler)
    port = server.server_port
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    # Unblock socket connect for this local server test
    monkeypatch.setattr('socket.socket.connect', socket._socket.socket.connect)

    dns_lookups = 0
    orig_getaddrinfo = socket.getaddrinfo

    def mock_getaddrinfo(host, p, *args, **kwargs):
        nonlocal dns_lookups
        if host == 'pinned.test':
            dns_lookups += 1
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', port))]
        return orig_getaddrinfo(host, p, *args, **kwargs)

    monkeypatch.setattr('socket.getaddrinfo', mock_getaddrinfo)

    target_url = f"http://pinned.test:{port}/"
    res = scan_info(target_url, allow_private=True)
    server.shutdown()

    assert res.success is True
    assert received_headers[0].startswith('pinned.test')
    assert dns_lookups == 1  # Resolved once during validation, pinned thereafter with no second DNS lookup


def test_multi_ip_fallback(monkeypatch):
    class TestHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"FALLBACK_OK")

        def log_message(self, format, *args):
            pass

    server = HTTPServer(('127.0.0.1', 0), TestHandler)
    port = server.server_port
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    monkeypatch.setattr('socket.socket.connect', socket._socket.socket.connect)

    # First IP is unreachable/refused (10.255.255.1), second IP is working (127.0.0.1:port)
    adapter = IPPinningAdapter(['10.255.255.1', '127.0.0.1'])
    session = requests.Session()
    session.mount(f"http://fallback.test:{port}", adapter)

    resp = session.get(f"http://fallback.test:{port}/", timeout=(1.0, 3.0))
    server.shutdown()

    assert resp.status_code == 200
    assert resp.text == "FALLBACK_OK"
