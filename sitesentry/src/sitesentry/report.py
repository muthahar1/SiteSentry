"""JSON and self-contained HTML report writers."""
from __future__ import annotations
import html
import json
from pathlib import Path


def write_json(report: dict, destination: str | Path) -> Path:
    path = Path(destination)
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return path


def write_html(report: dict, destination: str | Path) -> Path:
    path = Path(destination)
    rows = "\n".join(
        f"<tr><td>{html.escape(item['name'])}</td><td>{'PASS' if item['passed'] else 'REVIEW'}</td><td>{html.escape(item['detail'])}</td></tr>"
        for item in report["checks"]
    )
    findings = "\n".join(
        f"<article class='finding {html.escape(item['severity'])}'><b>{html.escape(item['severity'].upper())}: {html.escape(item['title'])}</b><p>{html.escape(item['detail'])}</p></article>"
        for item in report["findings"]
    ) or "<p>No findings were identified by the configured checks.</p>"
    document = f"""<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>SiteSentry report</title>
<style>body{{font:16px system-ui;max-width:1000px;margin:40px auto;padding:0 20px;background:#101820;color:#e8eef2}}h1{{color:#78e0a1}}.muted{{color:#aab7c0}}table{{width:100%;border-collapse:collapse}}td,th{{padding:12px;border-bottom:1px solid #34434c;text-align:left}}.finding{{padding:14px;margin:12px 0;border-left:4px solid #e5b45b;background:#1a2730}}.high{{border-color:#ff7070}}.low{{border-color:#78a9e8}}code{{color:#a8e6c1}}</style></head><body>
<h1>SiteSentry security report</h1><p class='muted'>Target: <code>{html.escape(report['target'])}</code></p><p class='muted'>Scanned: {html.escape(report['scanned_at'])}</p>
<h2>Summary</h2><p>{report['summary']['passed']} of {report['summary']['checks']} checks passed · {report['summary']['findings']} findings</p><h2>Findings</h2>{findings}<h2>Checks</h2><table><thead><tr><th>Check</th><th>Status</th><th>Details</th></tr></thead><tbody>{rows}</tbody></table>
<p class='muted'>{html.escape(report['disclaimer'])}</p></body></html>"""
    path.write_text(document, encoding="utf-8")
    return path
