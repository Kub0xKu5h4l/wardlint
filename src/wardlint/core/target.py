import ipaddress
import re
import socket
from urllib.parse import urlparse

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
]

# checks URL format and blocks localhost/private IPs to avoid SSRF
def validate_url(url_input: str):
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

    # block local/internal hostnames
    if hostname.lower() in ('localhost', '127.0.0.1', '0.0.0.0', '::1') or hostname.lower().endswith(('.local', '.localhost', '.internal', '.lan')):
        return False, "", "Scanning localhost or private/internal hostnames is prohibited."

    # check if it's already an IP or resolve the domain first
    try:
        ip_obj = ipaddress.ip_address(hostname)
        for private_range in PRIVATE_IP_RANGES:
            if ip_obj in private_range:
                return False, "", f"Scanning private IP address ({hostname}) is prohibited."
    except ValueError:
        try:
            # TODO: switch to socket.getaddrinfo later so IPv6 domains get checked too
            resolved_ip = socket.gethostbyname(hostname)
            ip_obj = ipaddress.ip_address(resolved_ip)
            for private_range in PRIVATE_IP_RANGES:
                if ip_obj in private_range:
                    return False, "", f"Domain {hostname} resolves to private IP ({resolved_ip}), which is prohibited."
        except socket.gaierror:
            return False, "", f"Unable to resolve domain name '{hostname}'. Please check the URL."

    # TODO: check if punycode/IDN domains need extra handling here
    domain_regex = re.compile(
        r'^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$'
    )
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        if not domain_regex.match(hostname):
            return False, "", f"Invalid domain name format: '{hostname}'"

    return True, formatted_url, ""
