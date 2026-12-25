from urllib.parse import urlparse


# checks if http upgrades to https and if there are too many redirects
def scan_redirects(info_res):
    findings = []
    target_url = info_res['target_url']
    final_url = info_res['final_url']
    redirect_count = info_res['redirect_count']

    target_scheme = urlparse(target_url).scheme
    final_scheme = urlparse(final_url).scheme

    # make sure plain http gets redirected to https
    if target_scheme == 'http' and final_scheme == 'https':
        findings.append({
            'category': 'Redirects & Navigation',
            'check_name': 'HTTP to HTTPS Upgrade',
            'status': 'Enabled',
            'severity': 'Info',
            'description': 'HTTP traffic is automatically upgraded to secure HTTPS.',
            'recommendation': 'Good security practice. Keep HTTP-to-HTTPS redirect enabled.'
        })
    elif target_scheme == 'http' and final_scheme == 'http':
        findings.append({
            'category': 'Redirects & Navigation',
            'check_name': 'HTTP to HTTPS Upgrade',
            'status': 'Disabled',
            'severity': 'High',
            'description': 'Website allows plain HTTP connections without redirecting to HTTPS.',
            'recommendation': 'Configure 301 Permanent Redirect from http:// to https://.'
        })

    # TODO: check intermediate hops for open redirects later
    if redirect_count > 5:
        findings.append({
            'category': 'Redirects & Navigation',
            'check_name': 'Excessive Redirects',
            'status': 'Warning',
            'severity': 'Medium',
            'description': f"Detected {redirect_count} HTTP redirects during navigation.",
            'recommendation': 'Reduce unnecessary redirect hops to improve performance and user security.'
        })
    else:
        findings.append({
            'category': 'Redirects & Navigation',
            'check_name': 'Redirect Chain Length',
            'status': 'Normal',
            'severity': 'Info',
            'description': f"Navigation produced {redirect_count} redirect(s).",
            'recommendation': 'Redirect count is within acceptable limits.'
        })

    return findings
