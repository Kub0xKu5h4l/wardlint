from wardlint.checks.cookies import scan_cookies
from wardlint.checks.dns_trust import scan_dns_trust
from wardlint.checks.header_values import scan_header_values
from wardlint.checks.headers import scan_headers
from wardlint.checks.html_audit import scan_html_audit
from wardlint.checks.redirects import scan_redirects
from wardlint.checks.tls import scan_ssl
from wardlint.core.fetch import scan_info
from wardlint.core.models import Finding, ScanResult
from wardlint.core.scoring import calculate_score
from wardlint.core.target import validate_url
from wardlint.mapping import get_references
from wardlint.remediation import get_fix


class ScanError(Exception):
    """Base class for scan errors."""

class ValidationError(ScanError):
    """Raised when URL validation fails."""

class FetchError(ScanError):
    """Raised when initial fetch fails."""

def run_scan(url: str, allow_private: bool = False, **_kwargs) -> ScanResult:
    """
    Orchestrates the passive security scan sequence.

    Performs URL validation, basic info fetching, security checks (headers,
    SSL/TLS, cookies, redirects), and calculates the final score.
    """
    # 1. Validate URL
    try:
        res = validate_url(url.strip(), allow_private=allow_private)
        is_valid, formatted_url, error_msg = res[:3]
        resolved_ips = getattr(res, 'resolved_ips', [])
    except TypeError:
        res = validate_url(url.strip())
        is_valid, formatted_url, error_msg = res[:3]
        resolved_ips = getattr(res, 'resolved_ips', [])

    if not is_valid:
        raise ValidationError(error_msg)

    # 2. Fetch basic site info
    try:
        info_result = scan_info(formatted_url, allow_private=allow_private)
    except TypeError:
        info_result = scan_info(formatted_url)

    if not info_result['success']:
        raise FetchError(info_result['error'])

    response_obj = info_result['response_obj']

    # 3. Run checks
    header_findings_raw = scan_headers(response_obj.headers)
    header_values_findings_raw = scan_header_values(response_obj.headers)

    ssl_result = scan_ssl(formatted_url, resolved_ips=resolved_ips)
    ssl_findings_raw = ssl_result['findings']

    cookie_findings_raw = scan_cookies(response_obj)
    redirect_findings_raw = scan_redirects(info_result)

    html_body = getattr(info_result, 'body', None)
    if not html_body and response_obj is not None:
        html_body = getattr(response_obj, 'content', getattr(response_obj, '_content', getattr(response_obj, 'text', b'')))
    if isinstance(html_body, str):
        html_body = html_body.encode('utf-8', errors='ignore')
    elif not html_body:
        html_body = b''

    html_findings_raw = scan_html_audit(html_body, info_result['final_url'])

    dns_findings_raw = scan_dns_trust(formatted_url, allow_private=allow_private)

    # 4. Merge all findings and convert to Finding objects
    all_findings_raw = (
        header_findings_raw +
        header_values_findings_raw +
        ssl_findings_raw +
        cookie_findings_raw +
        redirect_findings_raw +
        html_findings_raw +
        dns_findings_raw
    )

    processed_findings_raw = []
    for f in all_findings_raw:
        check_name = f.get('title') or f.get('check_name', 'Unknown Check')
        status = f.get('status', 'Unknown')
        f_copy = dict(f)
        if not f_copy.get('references'):
            f_copy['references'] = get_references(check_name, status)
        if f_copy.get('fix') is None:
            f_copy['fix'] = get_fix(check_name, status)
        processed_findings_raw.append(f_copy)

    findings = [Finding.from_dict(f) for f in processed_findings_raw]

    # 5. Calculate score
    score, risk_level = calculate_score(processed_findings_raw)

    # 6. Construct and return ScanResult
    return ScanResult(
        url=formatted_url,
        final_url=info_result['final_url'],
        status_code=info_result['status_code'],
        response_time=info_result['response_time'],
        server_header=info_result['server_header'],
        content_type=info_result['content_type'],
        https_enabled=ssl_result['https_enabled'],
        ssl_valid=ssl_result['ssl_valid'],
        score=score,
        risk_level=risk_level,
        findings=findings
    )
