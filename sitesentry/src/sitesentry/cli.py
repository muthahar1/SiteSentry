"""Command-line interface."""
import argparse
import sys
from .report import write_html, write_json
from .scanner import scan_website


def main() -> None:
    parser = argparse.ArgumentParser(description="Passive website security checks for authorized targets.")
    parser.add_argument("url", help="Website URL (only scan sites you own or are authorized to assess)")
    parser.add_argument("--timeout", type=float, default=10.0, help="Network timeout in seconds (default: 10)")
    parser.add_argument("--json", dest="json_path", default="sitesentry-report.json", help="JSON report path")
    parser.add_argument("--html", dest="html_path", default="sitesentry-report.html", help="HTML report path")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")
    try:
        report = scan_website(args.url, timeout=args.timeout)
        write_json(report, args.json_path)
        write_html(report, args.html_path)
    except ValueError as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    print(f"SiteSentry scan complete: {report['target']}")
    print(f"Checks: {report['summary']['passed']}/{report['summary']['checks']} passed")
    print(f"Findings: {report['summary']['findings']}")
    print(f"Reports: {args.json_path}, {args.html_path}")
