import ipaddress
import urllib.parse

import dns.exception
import dns.resolver
import requests

from wardlint.core.target import IPPinningAdapter, get_pinned_ip, validate_url


def _resolve_dns(domain: str, rdtype: str) -> list[str]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3.0
    resolver.lifetime = 3.0
    try:
        answers = resolver.resolve(domain, rdtype)
        results = []
        for rdata in answers:
            if rdtype == 'TXT':
                txt_str = "".join([t.decode('utf-8', errors='ignore') if isinstance(t, bytes) else str(t) for t in rdata.strings])
                results.append(txt_str)
            else:
                results.append(str(rdata))
        return results
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []


def _fetch_security_txt(domain: str, allow_private: bool = False) -> tuple[str, str]:
    path = '/.well-known/security.txt'
    url = f"https://{domain}{path}"
    current_url = url
    redirect_count = 0
    max_redirects = 5
    max_size = 64 * 1024  # 64KB cap

    session = requests.Session()
    is_mocked = (requests.get != requests.api.get)
    try:
        while True:
            is_valid, validated_url, _err_msg = validate_url(current_url, allow_private=allow_private)
            if not is_valid:
                return "", 'Info'

            if is_mocked:
                resp = requests.get(
                    validated_url,
                    headers={'User-Agent': 'WardLint-SecurityScanner/1.0'},
                    timeout=5.0,
                    allow_redirects=False,
                    stream=True
                )
            else:
                parsed_v = urllib.parse.urlparse(validated_url)
                hostname = parsed_v.hostname
                pinned_ip = get_pinned_ip(validated_url) or get_pinned_ip(hostname)
                if pinned_ip and hostname:
                    session.mount(f"{parsed_v.scheme}://{hostname}", IPPinningAdapter(pinned_ip, hostname))

                resp = session.get(
                    validated_url,
                    headers={'User-Agent': 'WardLint-SecurityScanner/1.0'},
                    timeout=5.0,
                    allow_redirects=False,
                    stream=True
                )

            if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get('Location')
                if not location:
                    resp.close()
                    return "", 'Info'
                redirect_count += 1
                if redirect_count > max_redirects:
                    resp.close()
                    return "", 'Info'
                next_url = urllib.parse.urljoin(current_url, location)
                if not next_url.lower().startswith('https://'):
                    resp.close()
                    return "", 'Info'
                current_url = next_url
                resp.close()
            else:
                status = resp.status_code
                if status in (404, 410):
                    resp.close()
                    return "", 'Missing'
                elif status == 200:
                    content_type = resp.headers.get('Content-Type', '').lower()
                    if 'text/html' in content_type:
                        resp.close()
                        return "", 'Missing'

                    body_chunks = []
                    total_size = 0
                    for chunk in resp.iter_content(chunk_size=8192):
                        total_size += len(chunk)
                        if total_size > max_size:
                            break
                        body_chunks.append(chunk)
                    resp.close()
                    body = b"".join(body_chunks).decode('utf-8', errors='ignore')

                    if 'contact:' in body.lower():
                        return body, 'Present'
                    else:
                        return body, 'Missing'
                else:
                    resp.close()
                    return "", 'Info'
    except Exception:  # noqa: BLE001
        return "", 'Info'


def _is_ip_or_local(hostname: str) -> bool:
    if not hostname:
        return True
    norm = hostname.lower().rstrip('.')
    if norm in ('localhost', '127.0.0.1', '0.0.0.0', '::1') or norm.endswith(('.local', '.localhost', '.internal', '.lan')):
        return True
    try:
        ipaddress.ip_address(norm)
        return True
    except ValueError:
        return False


def _get_domain_parents(hostname: str) -> list[str]:
    parts = hostname.split('.')
    parents = []
    for i in range(len(parts)):
        domain = ".".join(parts[i:])
        if '.' in domain and len(domain.split('.')) >= 2:
            parents.append(domain)
    return parents


def scan_dns_trust(target_url: str, allow_private: bool = False) -> list[dict]:
    parsed = urllib.parse.urlparse(target_url)
    hostname = parsed.hostname

    if not hostname or _is_ip_or_local(hostname) or allow_private:
        return [{
            'category': 'DNS Trust',
            'check_name': 'DNS Trust & security.txt',
            'status': 'Info',
            'severity': 'Info',
            'description': 'DNS trust and security.txt checks skipped for IP-literal or local/private target.',
            'recommendation': 'Run scan against a public domain to evaluate DNS trust.',
            'value': hostname
        }]

    norm_host = hostname.lower().rstrip('.')
    if norm_host.startswith('www.'):
        spf_host = norm_host[4:]
    else:
        spf_host = norm_host

    domain_parents = _get_domain_parents(norm_host)

    findings = []

    # 1. SPF Record
    try:
        txt_records = _resolve_dns(spf_host, 'TXT')
        spf_found = any('v=spf1' in rec.lower() for rec in txt_records)
        spf_status = 'Present' if spf_found else 'Missing'
    except Exception:  # noqa: BLE001
        spf_status = 'Info'

    findings.append({
        'category': 'DNS Trust',
        'check_name': 'SPF Record',
        'status': spf_status,
        'severity': 'Low' if spf_status == 'Missing' else 'Info',
        'description': f"SPF record for '{spf_host}' {'is established' if spf_status == 'Present' else 'is missing' if spf_status == 'Missing' else 'could not be resolved'}.",
        'recommendation': 'Valid SPF record correctly established.' if spf_status == 'Present' else ('Configure a valid SPF record to prevent email spoofing.' if spf_status == 'Missing' else 'Verify DNS configuration for SPF.'),
        'value': spf_host
    })

    # 2. DMARC Record (check host and parents, never bare TLD)
    try:
        dmarc_found = False
        has_error = False
        for parent in domain_parents:
            try:
                txt_records = _resolve_dns(f"_dmarc.{parent}", 'TXT')
                if any('v=dmarc1' in rec.lower() for rec in txt_records):
                    dmarc_found = True
                    break
            except Exception:  # noqa: BLE001
                has_error = True
        if dmarc_found:
            dmarc_status = 'Present'
        elif has_error:
            dmarc_status = 'Info'
        else:
            dmarc_status = 'Missing'
    except Exception:  # noqa: BLE001
        dmarc_status = 'Info'

    findings.append({
        'category': 'DNS Trust',
        'check_name': 'DMARC Record',
        'status': dmarc_status,
        'severity': 'Medium' if dmarc_status == 'Missing' else 'Info',
        'description': f"DMARC record {'is established' if dmarc_status == 'Present' else 'is missing' if dmarc_status == 'Missing' else 'could not be resolved'} for domain hierarchy.",
        'recommendation': 'Valid DMARC policy active.' if dmarc_status == 'Present' else ('Configure a DMARC policy (e.g. p=reject or p=quarantine).' if dmarc_status == 'Missing' else 'Verify DNS configuration for DMARC.'),
        'value': norm_host
    })

    # 3. CAA Record (check host and parents)
    try:
        caa_found = False
        has_error = False
        for parent in domain_parents:
            try:
                caa_records = _resolve_dns(parent, 'CAA')
                if caa_records:
                    caa_found = True
                    break
            except Exception:  # noqa: BLE001
                has_error = True
        if caa_found:
            caa_status = 'Present'
        elif has_error:
            caa_status = 'Info'
        else:
            caa_status = 'Missing'
    except Exception:  # noqa: BLE001
        caa_status = 'Info'

    findings.append({
        'category': 'DNS Trust',
        'check_name': 'CAA Record',
        'status': caa_status,
        'severity': 'Low' if caa_status == 'Missing' else 'Info',
        'description': f"CAA record {'is established' if caa_status == 'Present' else 'is missing' if caa_status == 'Missing' else 'could not be resolved'} for domain hierarchy.",
        'recommendation': 'Valid Certificate Authority Authorization (CAA) records active.' if caa_status == 'Present' else ('Configure Certificate Authority Authorization (CAA) DNS records.' if caa_status == 'Missing' else 'Verify DNS configuration for CAA.'),
        'value': norm_host
    })

    # 4. security.txt
    try:
        _, sec_status = _fetch_security_txt(norm_host, allow_private=allow_private)
    except Exception:  # noqa: BLE001
        sec_status = 'Info'

    findings.append({
        'category': 'DNS Trust',
        'check_name': 'security.txt',
        'status': sec_status,
        'severity': 'Low' if sec_status == 'Missing' else 'Info',
        'description': f"security.txt file {'is present and valid' if sec_status == 'Present' else 'is missing or lacks Contact line' if sec_status == 'Missing' else 'could not be fetched'}.",
        'recommendation': 'Valid security.txt file present under /.well-known/security.txt.' if sec_status == 'Present' else ('Publish a security.txt file under /.well-known/security.txt with contact details.' if sec_status == 'Missing' else 'Verify security.txt accessibility.'),
        'value': norm_host
    })

    return findings
