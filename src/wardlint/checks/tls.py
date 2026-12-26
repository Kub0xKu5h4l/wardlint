import socket
import ssl
from datetime import UTC, datetime
from urllib.parse import urlparse

from wardlint.core.config import load_config


# check https and ssl cert status for a url
def scan_ssl(url: str, resolved_ips: list[str] | str | None = None, resolved_ip: str | None = None):
    if resolved_ips is None and resolved_ip is not None:
        resolved_ips = resolved_ip
    cfg = load_config()
    timeout = cfg['DEFAULT_TIMEOUT']

    parsed = urlparse(url)
    hostname = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    https_enabled = (parsed.scheme == 'https')

    result = {
        'https_enabled': 'Yes' if https_enabled else 'No',
        'ssl_valid': 'Unknown',
        'issuer': 'N/A',
        'expiry_date': 'N/A',
        'days_remaining': 'N/A',
        'findings': []
    }

    if not https_enabled:
        result['ssl_valid'] = 'Disabled'
        result['findings'].append({
            'category': 'SSL / HTTPS',
            'check_name': 'HTTPS Encryption',
            'status': 'Disabled',
            'severity': 'High',
            'description': 'Website is using unencrypted HTTP connection.',
            'recommendation': 'Migrate website to HTTPS with an SSL/TLS certificate to secure user traffic.'
        })
        return result

    if isinstance(resolved_ips, str):
        target_ips = [resolved_ips]
    elif isinstance(resolved_ips, list) and resolved_ips:
        target_ips = resolved_ips
    else:
        target_ips = [hostname]

    context = ssl.create_default_context()
    connected = False
    last_err = None

    for target_ip in target_ips:
        try:
            with socket.create_connection((target_ip, port), timeout=timeout) as sock:  # noqa: SIM117
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()

                    issuer_dict = dict(x[0] for x in cert.get('issuer', []))
                    issuer_name = issuer_dict.get('organizationName') or issuer_dict.get('commonName') or 'Unknown Issuer'
                    result['issuer'] = issuer_name

                    not_after_str = cert.get('notAfter')
                    if not_after_str:
                        # cert date format is like 'May 17 23:59:59 2026 GMT'
                        expiry_date = datetime.strptime(not_after_str, '%b %d %H:%M:%S %Y %Z')
                        result['expiry_date'] = expiry_date.strftime('%Y-%m-%d')

                        days_remaining = (expiry_date - datetime.now(UTC).replace(tzinfo=None)).days
                        result['days_remaining'] = str(days_remaining)

                        if days_remaining <= 0:
                            result['ssl_valid'] = 'Expired'
                            result['findings'].append({
                                'category': 'SSL / HTTPS',
                                'check_name': 'SSL Certificate Expiry',
                                'status': 'Expired',
                                'severity': 'High',
                                'description': f"SSL certificate expired on {result['expiry_date']}.",
                                'recommendation': 'Renew your SSL certificate immediately.'
                            })
                        elif days_remaining < 30:
                            result['ssl_valid'] = 'Expiring Soon'
                            result['findings'].append({
                                'category': 'SSL / HTTPS',
                                'check_name': 'SSL Certificate Expiry',
                                'status': 'Expiring Soon',
                                'severity': 'Medium',
                                'description': f"SSL certificate expires in {days_remaining} days on {result['expiry_date']}.",
                                'recommendation': 'Plan certificate renewal before expiry.'
                            })
                        else:
                            result['ssl_valid'] = 'Valid'
                            result['findings'].append({
                                'category': 'SSL / HTTPS',
                                'check_name': 'SSL Certificate Validity',
                                'status': 'Valid',
                                'severity': 'Info',
                                'description': f"SSL certificate is valid. Issued by {issuer_name}. Expires in {days_remaining} days.",
                                'recommendation': 'Maintain auto-renewal for SSL certificate.'
                            })
                    else:
                        result['ssl_valid'] = 'Valid'
                    connected = True
                    break
        except Exception as e:  # noqa: BLE001
            last_err = e
            continue

    if not connected:
        e = last_err
        if isinstance(e, ssl.SSLError):
            result['ssl_valid'] = 'Invalid'
            result['findings'].append({
                'category': 'SSL / HTTPS',
                'check_name': 'SSL Certificate Verification',
                'status': 'Invalid / Error',
                'severity': 'High',
                'description': f"SSL handshake or certificate validation failed: {e!s}",
                'recommendation': 'Install a valid, trusted SSL/TLS certificate issued by a recognized Certificate Authority.'
            })
        elif isinstance(e, (TimeoutError, OSError)):
            result['ssl_valid'] = 'Connection Error'
            result['findings'].append({
                'category': 'SSL / HTTPS',
                'check_name': 'SSL Connection',
                'status': 'Failed',
                'severity': 'High',
                'description': f"Failed to connect to SSL port 443 on {hostname}: {e!s}",
                'recommendation': 'Ensure SSL service is running and port 443 is open.'
            })
        else:
            result['ssl_valid'] = 'Error'
            result['findings'].append({
                'category': 'SSL / HTTPS',
                'check_name': 'SSL Check',
                'status': 'Error',
                'severity': 'Medium',
                'description': f"SSL evaluation error: {e!s}",
                'recommendation': 'Verify web server TLS configuration.'
            })

    return result
