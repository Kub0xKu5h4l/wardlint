from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup


def scan_html_audit(body_bytes: bytes, page_url: str) -> list[dict]:
    if not body_bytes:
        return []

    # Size cap body parsing (e.g., max 2MB) to prevent resource exhaustion
    MAX_PARSE_SIZE = 2 * 1024 * 1024
    if len(body_bytes) > MAX_PARSE_SIZE:
        body_bytes = body_bytes[:MAX_PARSE_SIZE]

    try:
        soup = BeautifulSoup(body_bytes, 'html.parser')
    except Exception:  # noqa: BLE001
        return []

    findings = []
    is_https = page_url.lower().startswith('https://')
    page_netloc = urlparse(page_url).netloc.lower()

    # 1. External scripts and styles without SRI integrity attribute (different origin)
    scripts = soup.find_all('script', src=True)

    def is_stylesheet_link(x):
        if not x:
            return False
        rels = [r.lower() for r in (x if isinstance(x, list) else x.split())]
        return 'stylesheet' in rels

    def is_relevant_link(x):
        if not x:
            return False
        rels = [r.lower() for r in (x if isinstance(x, list) else x.split())]
        allowed_rels = {'stylesheet', 'preload', 'modulepreload', 'icon', 'manifest'}
        return bool(set(rels) & allowed_rels)

    styles = soup.find_all('link', rel=is_stylesheet_link, href=True)

    for tag in scripts:
        src = tag.get('src', '').strip()
        if src:
            abs_url = urljoin(page_url, src)
            parsed_abs = urlparse(abs_url)
            if (
                parsed_abs.scheme in ('http', 'https')
                and parsed_abs.netloc.lower() != page_netloc
                and not tag.get('integrity')
            ):
                findings.append({
                    'category': 'HTML / SRI Audit',
                    'check_name': 'Missing SRI Integrity',
                    'status': 'Missing',
                    'severity': 'Medium',
                    'description': f"External script '{src}' lacks Subresource Integrity (SRI) attributes.",
                    'recommendation': 'Add integrity and crossorigin attributes to external scripts.',
                    'evidence': src
                })

    for tag in styles:
        href = tag.get('href', '').strip()
        if href:
            abs_url = urljoin(page_url, href)
            parsed_abs = urlparse(abs_url)
            if (
                parsed_abs.scheme in ('http', 'https')
                and parsed_abs.netloc.lower() != page_netloc
                and not tag.get('integrity')
            ):
                findings.append({
                    'category': 'HTML / SRI Audit',
                    'check_name': 'Missing SRI Integrity',
                    'status': 'Missing',
                    'severity': 'Medium',
                    'description': f"External stylesheet '{href}' lacks Subresource Integrity (SRI) attributes.",
                    'recommendation': 'Add integrity and crossorigin attributes to external stylesheets.',
                    'evidence': href
                })

    # 2. Mixed content check (http:// resources on https pages)
    if is_https:
        resource_tags = soup.find_all(['img', 'script', 'iframe', 'video', 'audio', 'source'], src=True) + \
                        soup.find_all('link', rel=is_relevant_link, href=True) + \
                        soup.find_all(['iframe', 'object'], href=True)
        for tag in resource_tags:
            url_val = tag.get('src') or tag.get('href') or ''
            if url_val:
                abs_res_url = urljoin(page_url, url_val)
                if abs_res_url.lower().startswith('http://'):
                    findings.append({
                        'category': 'HTML / SRI Audit',
                        'check_name': 'Mixed Content',
                        'status': 'Insecure',
                        'severity': 'Medium',
                        'description': f"Insecure HTTP resource '{url_val}' loaded on HTTPS page.",
                        'recommendation': 'Ensure all embedded resources use HTTPS.',
                        'evidence': url_val
                    })

    # 3. target=_blank links without rel="noopener" / "noreferrer"
    anchors = soup.find_all('a', target=True)
    for a in anchors:
        target_val = a.get('target', '').strip().lower()
        if target_val == '_blank':
            rel_val = a.get('rel', [])
            if isinstance(rel_val, str):
                rel_tokens = [r.lower() for r in rel_val.split()]
            else:
                rel_tokens = [r.lower() for r in rel_val]
            if 'noopener' not in rel_tokens and 'noreferrer' not in rel_tokens:
                href = a.get('href', '#')
                findings.append({
                    'category': 'HTML / SRI Audit',
                    'check_name': 'Unsafe Target Blank',
                    'status': 'Insecure',
                    'severity': 'Low',
                    'description': f"Link with target='_blank' to '{href}' lacks rel='noopener' or 'noreferrer'.",
                    'recommendation': "Add rel='noopener' to links with target='_blank'.",
                    'evidence': href
                })

    # 4. Form security (forms posting over HTTP or containing password fields on non-HTTPS)
    forms = soup.find_all('form')
    for form in forms:
        action = form.get('action', '').strip()
        has_password = form.find('input', type=lambda x: x and x.lower() == 'password') is not None
        method = form.get('method', 'GET').strip().upper()

        if action.lower().startswith('http://') and is_https:
            findings.append({
                'category': 'HTML / SRI Audit',
                'check_name': 'Insecure Form Action',
                'status': 'Insecure',
                'severity': 'High',
                'description': "Form submits data over unencrypted HTTP on an HTTPS page.",
                'recommendation': 'Ensure form actions use HTTPS.',
                'evidence': action
            })
        elif has_password and not is_https:
            findings.append({
                'category': 'HTML / SRI Audit',
                'check_name': 'Insecure Form Action',
                'status': 'Insecure',
                'severity': 'High',
                'description': "Form containing password field is served over unencrypted HTTP.",
                'recommendation': 'Serve authentication pages and forms over HTTPS.',
                'evidence': action or 'page'
            })
        elif method == 'POST' and not is_https and not action.lower().startswith('https://'):
            findings.append({
                'category': 'HTML / SRI Audit',
                'check_name': 'Insecure Form Action',
                'status': 'Insecure',
                'severity': 'Medium',
                'description': "POST form on non-HTTPS page.",
                'recommendation': 'Submit POST requests over HTTPS.',
                'evidence': action
            })

    return findings
