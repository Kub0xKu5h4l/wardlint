import ipaddress
import re
import socket
from urllib.parse import urlparse

import urllib3
from requests.adapters import HTTPAdapter


class IPPinningAdapter(HTTPAdapter):
    def __init__(self, pinned_ips: list[str], *args, **kwargs):
        self.pinned_ips = pinned_ips if isinstance(pinned_ips, list) else [pinned_ips]
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)
        pinned_ips = self.pinned_ips

        class PinnedHTTPSConnection(urllib3.connection.HTTPSConnection):
            def _new_conn(self):
                orig_host = self.host
                last_err = None
                for ip in pinned_ips:
                    self.host = ip
                    try:
                        return super()._new_conn()
                    except Exception as e:  # noqa: BLE001
                        last_err = e
                        continue
                    finally:
                        self.host = orig_host
                if last_err:
                    raise last_err
                return super()._new_conn()

        class PinnedHTTPConnection(urllib3.connection.HTTPConnection):
            def _new_conn(self):
                orig_host = self.host
                last_err = None
                for ip in pinned_ips:
                    self.host = ip
                    try:
                        return super()._new_conn()
                    except Exception as e:  # noqa: BLE001
                        last_err = e
                        continue
                    finally:
                        self.host = orig_host
                if last_err:
                    raise last_err
                return super()._new_conn()

        class PinnedHTTPSConnectionPool(urllib3.connectionpool.HTTPSConnectionPool):
            ConnectionCls = PinnedHTTPSConnection

        class PinnedHTTPConnectionPool(urllib3.connectionpool.HTTPConnectionPool):
            ConnectionCls = PinnedHTTPConnection

        self.poolmanager.pool_classes_by_scheme = {
            'http': PinnedHTTPConnectionPool,
            'https': PinnedHTTPSConnectionPool,
        }


class ValidationResult(tuple):
    def __new__(cls, valid, url, err, resolved_ips=None):
        obj = super().__new__(cls, (valid, url, err))
        obj.resolved_ip = resolved_ips[0] if resolved_ips else None
        obj.resolved_ips = resolved_ips or []
        return obj


PRIVATE_IP_RANGES = [
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('169.254.0.0/16'),
    ipaddress.ip_network('0.0.0.0/8'),
    ipaddress.ip_network('::1/128'),
    ipaddress.ip_network('fc00::/7'),
    ipaddress.ip_network('fe80::/10'),
    ipaddress.ip_network('100.64.0.0/10'),
    ipaddress.ip_network('192.0.0.0/24'),
    ipaddress.ip_network('192.0.2.0/24'),
    ipaddress.ip_network('198.51.100.0/24'),
    ipaddress.ip_network('203.0.113.0/24'),
    ipaddress.ip_network('224.0.0.0/4'),
    ipaddress.ip_network('255.255.255.255/32'),
]


def _is_private_ip(ip_obj) -> bool:
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        mapped = ip_obj.ipv4_mapped
        if mapped.is_private or mapped.is_loopback or mapped.is_link_local or mapped.is_multicast or mapped.is_unspecified:
            return True
    for private_range in PRIVATE_IP_RANGES:
        if ip_obj in private_range:
            return True
    return False


# checks URL format and blocks localhost/private IPs to avoid SSRF unless allow_private is True
def validate_url(url_input: str, allow_private: bool = False, **_kwargs):
    if not url_input or not url_input.strip():
        return ValidationResult(False, "", "URL input cannot be empty.", [])

    raw_url = url_input.strip()

    if not raw_url.startswith(('http://', 'https://')):
        formatted_url = 'https://' + raw_url
    else:
        formatted_url = raw_url

    parsed = urlparse(formatted_url)

    if not parsed.scheme or parsed.scheme not in ('http', 'https'):
        return ValidationResult(False, "", "Invalid URL scheme. Only HTTP and HTTPS are supported.", [])

    hostname = parsed.hostname
    if not hostname:
        return ValidationResult(False, "", "Invalid URL structure. Missing domain host name.", [])

    norm_hostname = hostname.lower().rstrip('.')

    # block local/internal hostnames if allow_private is False
    if not allow_private and (norm_hostname in ('localhost', '127.0.0.1', '0.0.0.0', '::1') or norm_hostname.endswith(('.local', '.localhost', '.internal', '.lan'))):
        return ValidationResult(False, "", "Scanning localhost or private/internal hostnames is prohibited.", [])

    # check if hostname is an IP address, decimal/hex IP representation, or domain
    ip_obj = None
    try:
        if norm_hostname.startswith('0x') or norm_hostname.isdigit():
            int_val = int(norm_hostname, 0)
            if 0 <= int_val <= 0xFFFFFFFF:
                ip_obj = ipaddress.ip_address(int_val)
        if ip_obj is None:
            ip_obj = ipaddress.ip_address(norm_hostname)
    except (ValueError, TypeError):
        pass

    resolved_ips = []
    if ip_obj is not None:
        if not allow_private and _is_private_ip(ip_obj):
            return ValidationResult(False, "", f"Scanning private IP address ({hostname}) is prohibited.", [])
        resolved_ips = [str(ip_obj)]
    else:
        try:
            addr_info = socket.getaddrinfo(hostname, None)
            for family, socktype, proto, canonname, sockaddr in addr_info:
                if sockaddr and sockaddr[0]:
                    ip_str = sockaddr[0]
                    if ip_str not in resolved_ips:
                        resolved_ips.append(ip_str)

            if not resolved_ips:
                return ValidationResult(False, "", f"Unable to resolve domain name '{hostname}'. Please check the URL.", [])

            for ip_str in resolved_ips:
                try:
                    resolved_ip_obj = ipaddress.ip_address(ip_str)
                    if not allow_private and _is_private_ip(resolved_ip_obj):
                        return ValidationResult(False, "", f"Domain {hostname} resolves to private IP ({ip_str}), which is prohibited.", [])
                except ValueError:
                    continue
        except socket.gaierror:
            return ValidationResult(False, "", f"Unable to resolve domain name '{hostname}'. Please check the URL.", [])

        if not allow_private:
            domain_regex = re.compile(
                r'^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$'
            )
            if not domain_regex.match(norm_hostname):
                return ValidationResult(False, "", f"Invalid domain name format: '{hostname}'", [])

    return ValidationResult(True, formatted_url, "", resolved_ips)
