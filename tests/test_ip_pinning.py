import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from wardlint.core.fetch import scan_info
from wardlint.core.target import validate_url


def test_ip_pinning_validation_result():
    res = validate_url('https://example.com', allow_private=True)
    assert res[0] is True
    assert res.resolved_ip is not None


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
