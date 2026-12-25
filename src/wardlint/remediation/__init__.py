def get_fix(check_name: str, status: str) -> dict[str, str] | None:
    """
    Return remediation fix snippets (nginx, apache, flask, express) for headers
    and cookies, or guidance for other findings. Returns None for passing statuses.
    """
    passing_statuses = {
        'Present', 'Info', 'Valid', 'Normal', 'No Cookies',
        'Enabled', 'Yes', 'Unknown',
    }
    if status in passing_statuses:
        return None

    # Cookie checks
    if "Secure Flag" in check_name or "HttpOnly Flag" in check_name or "SameSite Flag" in check_name:
        return {
            "nginx": "# needs nginx 1.19.3+ and applies to proxied apps only\nproxy_cookie_flags ~ secure httponly samesite=lax;",
            "apache": "# needs mod_headers and may duplicate flags already set\nHeader always edit Set-Cookie ^(.*)$ \"$1; Secure; HttpOnly; SameSite=Lax\"",
            "flask": "# Configure cookie flags in application framework code\nresponse.set_cookie('name', value, secure=True, httponly=True, samesite='Lax')",
            "express": "// Configure cookie flags in application framework code\nres.cookie('name', value, { secure: true, httpOnly: true, sameSite: 'lax' });"
        }

    # Header checks and Header Value checks
    if check_name in ("Content-Security-Policy", "CSP Security Directives"):
        return {
            "nginx": "# Starting policy - test before deploying\nadd_header Content-Security-Policy \"default-src 'self'; script-src 'self'\" always;",
            "apache": "# Starting policy - test before deploying\nHeader always set Content-Security-Policy \"default-src 'self'; script-src 'self'\"",
            "flask": "# Starting policy - test before deploying\nresponse.headers['Content-Security-Policy'] = \"default-src 'self'; script-src 'self'\"",
            "express": "// Starting policy - test before deploying\nres.setHeader('Content-Security-Policy', \"default-src 'self'; script-src 'self'\");"
        }

    if check_name in ("Strict-Transport-Security", "HSTS Configuration"):
        return {
            "nginx": "# includeSubDomains requires HTTPS on every subdomain\nadd_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
            "apache": "# includeSubDomains requires HTTPS on every subdomain\nHeader always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"",
            "flask": "# includeSubDomains requires HTTPS on every subdomain\nresponse.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'",
            "express": "// includeSubDomains requires HTTPS on every subdomain\nres.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');"
        }

    if check_name in ("X-Frame-Options", "X-Frame-Options Value"):
        return {
            "nginx": "add_header X-Frame-Options \"SAMEORIGIN\" always;",
            "apache": "Header always set X-Frame-Options \"SAMEORIGIN\"",
            "flask": "response.headers['X-Frame-Options'] = 'SAMEORIGIN'",
            "express": "res.setHeader('X-Frame-Options', 'SAMEORIGIN');"
        }

    if check_name in ("X-Content-Type-Options", "X-Content-Type-Options Value"):
        return {
            "nginx": "add_header X-Content-Type-Options \"nosniff\" always;",
            "apache": "Header always set X-Content-Type-Options \"nosniff\"",
            "flask": "response.headers['X-Content-Type-Options'] = 'nosniff'",
            "express": "res.setHeader('X-Content-Type-Options', 'nosniff');"
        }

    if check_name in ("Referrer-Policy", "Referrer-Policy Value"):
        return {
            "nginx": "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
            "apache": "Header always set Referrer-Policy \"strict-origin-when-cross-origin\"",
            "flask": "response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'",
            "express": "res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');"
        }

    if check_name == "Permissions-Policy":
        return {
            "nginx": "add_header Permissions-Policy \"geolocation=(), microphone=()\" always;",
            "apache": "Header always set Permissions-Policy \"geolocation=(), microphone=()\"",
            "flask": "response.headers['Permissions-Policy'] = 'geolocation=(), microphone=()'",
            "express": "res.setHeader('Permissions-Policy', 'geolocation=(), microphone=()');"
        }

    # Guidance for TLS, redirects, HTML audit, DNS trust
    guidance_map = {
        "HTTPS Encryption": "Migrate web server to HTTPS with a valid TLS certificate and configure automatic redirection from HTTP to HTTPS.",
        "SSL Certificate Expiry": "Renew your SSL/TLS certificate with your Certificate Authority before expiration.",
        "SSL Certificate Verification": "Ensure the server presents a trusted certificate chain issued by a recognized CA.",
        "SSL Connection": "Check server network configuration, firewall rules, and ensure HTTPS service is active on port 443.",
        "SSL Check": "Verify TLS configuration and certificate validity on the web server.",
        "HTTP to HTTPS Upgrade": "Configure 301 Permanent Redirect on the web server from port 80 (HTTP) to port 443 (HTTPS).",
        "Excessive Redirects": "Simplify application routing logic to reduce unnecessary redirect hops.",
        "Missing SRI Integrity": "Add integrity hashes (sha256/sha384/sha512) and crossorigin attributes to external script and stylesheet tags.",
        "Mixed Content": "Update all resource references (images, scripts, styles, iframes) on HTTPS pages to use HTTPS.",
        "Unsafe Target Blank": "Add rel=\"noopener\" or rel=\"noreferrer\" to all anchor tags with target=\"_blank\".",
        "Insecure Form Action": "Ensure all form submission actions use HTTPS and serve authentication forms securely.",
        "SPF Record": "Configure a TXT DNS record defining authorized mail senders (SPF).",
        "DMARC Record": "Configure a DMARC DNS record (_dmarc) with policy (p=quarantine or p=reject).",
        "CAA Record": "Configure CAA DNS records specifying which Certificate Authorities are authorized to issue certificates for your domain.",
        "security.txt": "Publish a security.txt file at /.well-known/security.txt containing vulnerability reporting contact details."
    }

    if check_name in guidance_map:
        return {"guidance": guidance_map[check_name]}

    return {"guidance": "Follow security best practices to resolve this finding."}
