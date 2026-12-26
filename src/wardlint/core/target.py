import ipaddress
import re
import socket
from urllib.parse import urlparse

import urllib3
from requests.adapters import HTTPAdapter

_PINNED_IP_CACHE = {}

def get_pinned_ip(key: str) -> str | None:
    return _PINNED_IP_CACHE.get(key)

def clear_pinned_ip_cache():
    _PINNED_IP_CACHE.clear()

class IPPinningAdapter(HTTPAdapter):
    def __init__(self, pinned_ip: str, original_hostname: str, *args, **kwargs):
        self.pinned_ip = pinned_ip
        self.original_hostname = original_hostname
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pinned_ip = self.pinned_ip
        original_hostname = self.original_hostname

        class PinningHTTPSConnection(urllib3.connection.HTTPSConnection):
            def connect(self):
                if pinned_ip:
                    self.host = pinned_ip
                if original_hostname:
                    self.server_hostname = original_hostname
                super().connect()

        class PinningHTTPConnection(urllib3.connection.HTTPConnection):
            def connect(self):
                if pinned_ip:
                    self.host = pinned_ip
                super().connect()

        class PinningPoolManager(urllib3.poolmanager.PoolManager):
            def _new_pool(self, scheme, host, port, init_pool_kwargs=None):
                pool = super()._new_pool(scheme, host, port, init_pool_kwargs=init_pool_kwargs)
                if scheme == 'https':
                    pool.ConnectionCls = PinningHTTPSConnection
                else:
                    pool.ConnectionCls = PinningHTTPConnection
                return pool

        self.poolmanager = PinningPoolManager(connections, maxsize, block=block, **pool_kwargs)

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
        return False, "", "URL input cannot be empty."

    raw_url = url_input.strip()

    if not raw_url.startswith(('http://', 'https://')):
        formatted_url = 'https://' + raw_url
    else:
        formatted_url = raw_url

    parsed = urlparse(formatted_url)

    if not parsed.scheme or parsed.scheme not in ('http', 'https'):
        return False, "", "Invalid URL scheme. Only HTTP and HTTPS are supported."

    hostname = parsed.hostname
    if not hostname:
        return False, "", "Invalid URL structure. Missing domain host name."

    norm_hostname = hostname.lower().rstrip('.')

    # block local/internal hostnames if allow_private is False
    if not allow_private and (norm_hostname in ('localhost', '127.0.0.1', '0.0.0.0', '::1') or norm_hostname.endswith(('.local', '.localhost', '.internal', '.lan'))):
        return False, "", "Scanning localhost or private/internal hostnames is prohibited."

    # check if hostname is an IP address, decimal/hex IP representation, or domain
    ip_obj = None
    try:
        # Try parsing as integer (decimal or hex)
        if norm_hostname.startswith('0x') or norm_hostname.isdigit():
            int_val = int(norm_hostname, 0)
            if 0 <= int_val <= 0xFFFFFFFF:
                ip_obj = ipaddress.ip_address(int_val)
        if ip_obj is None:
            ip_obj = ipaddress.ip_address(norm_hostname)
    except (ValueError, TypeError):
        pass

    if ip_obj is not None:
        if not allow_private and _is_private_ip(ip_obj):
            return False, "", f"Scanning private IP address ({hostname}) is prohibited."
        _PINNED_IP_CACHE[formatted_url] = str(ip_obj)
        _PINNED_IP_CACHE[norm_hostname] = str(ip_obj)
    else:
        try:
            # use socket.getaddrinfo to resolve IPv4 and IPv6 addresses
            addr_info = socket.getaddrinfo(hostname, None)
            resolved_ips = set()
            for family, socktype, proto, canonname, sockaddr in addr_info:
                if sockaddr and sockaddr[0]:
                    resolved_ips.add(sockaddr[0])

            if not resolved_ips:
                return False, "", f"Unable to resolve domain name '{hostname}'. Please check the URL."

            for ip_str in resolved_ips:
                try:
                    resolved_ip_obj = ipaddress.ip_address(ip_str)
                    if not allow_private and _is_private_ip(resolved_ip_obj):
                        return False, "", f"Domain {hostname} resolves to private IP ({ip_str}), which is prohibited."
                except ValueError:
                    continue

            first_ip = next(iter(resolved_ips))
            _PINNED_IP_CACHE[formatted_url] = first_ip
            _PINNED_IP_CACHE[norm_hostname] = first_ip
        except socket.gaierror:
            return False, "", f"Unable to resolve domain name '{hostname}'. Please check the URL."

        if not allow_private:
            domain_regex = re.compile(
                r'^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$'
            )
            if not domain_regex.match(norm_hostname):
                return False, "", f"Invalid domain name format: '{hostname}'"

    return True, formatted_url, ""

