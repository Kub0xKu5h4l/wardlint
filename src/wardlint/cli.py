import argparse
import json
import os
import sys

from wardlint.core.engine import FetchError, ValidationError, run_scan


def main():
    parser = argparse.ArgumentParser(description="WardLint: Passive Web Security Auditor")
    subparsers = parser.add_subparsers(dest='command', required=True)

    # scan parser
    scan_parser = subparsers.add_parser('scan', help='Scan a target URL')
    scan_parser.add_argument('url', help='Target URL to scan')
    scan_parser.add_argument('--format', choices=['text', 'json', 'sarif'], default='text', help='Output format')
    scan_parser.add_argument('--fail-under', type=int, default=None, help='Fail with exit code 1 if score is below N')
    scan_parser.add_argument('--output', type=str, default=None, help='Write output to file path')
    scan_parser.add_argument('--allow-private', action='store_true', help='Allow scanning private/local IP addresses')

    # web parser
    web_parser = subparsers.add_parser('web', help='Start Web UI')
    web_parser.add_argument('--host', default='127.0.0.1', help='Host to bind')
    web_parser.add_argument('--port', type=int, default=5000, help='Port to bind')

    args = parser.parse_args()

    if args.command == 'web':
        try:
            from wardlint.web.app import create_app
        except ImportError:
            print("Web UI needs Flask: pip install 'wardlint[web]'", file=sys.stderr)
            sys.exit(2)
        app = create_app()
        app.run(host=args.host, port=args.port)
        return 0

    if args.command == 'scan':
        allow_private = args.allow_private or os.getenv('WARDLINT_ALLOW_PRIVATE', '0') == '1'
        if allow_private:
            print("WARNING: Private and local IP scanning mode is enabled (--allow-private / WARDLINT_ALLOW_PRIVATE).", file=sys.stderr)
        try:
            try:
                result = run_scan(args.url, allow_private=allow_private)
            except TypeError:
                result = run_scan(args.url)
        except (ValidationError, FetchError, Exception) as e:  # noqa: BLE001
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(2)

        data = result.to_dict()

        if args.format == 'json':
            output_text = json.dumps(data, indent=2)
        elif args.format == 'sarif':
            from wardlint.reporting import generate_sarif_string
            output_text = generate_sarif_string(result)
        else:
            lines = [
                f"Target URL: {result.url}",
                f"Final URL: {result.final_url}",
                f"Status Code: {result.status_code}",
                f"Response Time: {result.response_time}s",
                f"Server: {result.server_header}",
                f"Content-Type: {result.content_type}",
                f"HTTPS Enabled: {result.https_enabled}",
                f"SSL Valid: {result.ssl_valid}",
                f"Score: {result.score} / 100",
                f"Risk Level: {result.risk_level}",
                f"Findings ({len(result.findings)}):"
            ]
            for f in result.findings:
                lines.append(f"  - [{f.severity}] {f.category} / {f.title}: {f.status} - {f.recommendation}")
                if f.references:
                    lines.append(f"    References: {', '.join(f.references)}")
                if f.fix:
                    lines.append("    Fix:")
                    for server, snippet in f.fix.items():
                        lines.append(f"      {server}:")
                        for line in snippet.splitlines():
                            lines.append(f"        {line}")
            output_text = "\n".join(lines)

        if args.output:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(output_text)
        else:
            print(output_text)

        if args.fail_under is not None and result.score < args.fail_under:
            sys.exit(1)

        sys.exit(0)

if __name__ == '__main__':
    main()
