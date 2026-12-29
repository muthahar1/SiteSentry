"""Passive checks for a website. No exploitation or intrusive probing is performed."""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx

SECURITY_HEADERS = {
    "strict-transport-security": "HTTP Strict Transport Security",
    "content-security-policy": "Content Security Policy",
    "x-content-type-options": "MIME-sniffing protection",
    "x-frame-options": "Clickjacking protection",
    "referrer-policy": "Referrer Policy",
    "permissions-policy": "Permissions Policy",
}


def normalize_url(value: str) -> str:
    """Normalize a user-supplied URL and reject unsupported schemes."""
    value = value.strip()
    if not value:
        raise ValueError("A target URL is required.")
    if "://" not in value:
        value = "https://" + value
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Target must be a valid HTTP or HTTPS URL.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not supported.")
    return value


def _check_severity(ok: bool) -> str:
    return "info" if ok else "medium"


def scan_website(target: str, timeout: float = 10.0) -> dict:
    """Run low-impact HTTP, header, cookie, DNS and TLS checks against target."""
    url = normalize_url(target)
    parsed = urlparse(url)
    hostname = parsed.hostname
    assert hostname is not None
    findings: list[dict] = []
    checks: list[dict] = []

    def add_check(name: str, passed: bool, detail: str, severity: str = "medium") -> None:
        checks.append({"name": name, "passed": passed, "severity": "info" if passed else severity, "detail": detail})

    try:
        response = httpx.get(
            url,
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": "SiteSentry/0.1 (+passive security assessment)"},
        )
        headers = {k.lower(): v for k, v in response.headers.items()}
        add_check("HTTP response", response.status_code < 500, f"Received HTTP {response.status_code}.", "low")

        if parsed.scheme == "http":
            is_https = response.url.scheme == "https"
            add_check("HTTPS redirect", is_https, "HTTP redirects to HTTPS." if is_https else "HTTP did not redirect to HTTPS.")
        else:
            add_check("HTTPS used", True, "Target was requested over HTTPS.")

        for header, label in SECURITY_HEADERS.items():
            present = header in headers
            add_check(label, present, f"{header} is {'present' if present else 'missing'}.")
            if not present:
                findings.append({"title": f"Missing {label}", "severity": "medium", "detail": f"The response does not include the {header} header."})

        server = headers.get("server")
        add_check("Server banner", not bool(server), f"Server header: {server}" if server else "No Server header was disclosed.", "low")
        if server:
            findings.append({"title": "Server banner disclosed", "severity": "low", "detail": f"The Server header discloses: {server}"})

        cookie_headers = response.headers.get_list("set-cookie")
        if not cookie_headers:
            add_check("Cookie attributes", True, "No Set-Cookie headers were observed.")
        else:
            for index, cookie in enumerate(cookie_headers, start=1):
                lower = cookie.lower()
                flags = {"Secure": "; secure" in lower, "HttpOnly": "httponly" in lower, "SameSite": "samesite=" in lower}
                missing = [flag for flag, present in flags.items() if not present]
                add_check(f"Cookie #{index} attributes", not missing, "All checked flags present." if not missing else "Missing: " + ", ".join(missing))
                if missing:
                    findings.append({"title": f"Cookie #{index} missing attributes", "severity": "low", "detail": "Missing cookie flags: " + ", ".join(missing)})

    except httpx.HTTPError as exc:
        add_check("HTTP connection", False, f"Request failed: {exc}", "high")
        findings.append({"title": "Could not retrieve target", "severity": "high", "detail": str(exc)})

    try:
        addresses = sorted({item[4][0] for item in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)})
        add_check("DNS resolution", bool(addresses), "Resolved to: " + ", ".join(addresses) if addresses else "No addresses returned.", "low")
    except socket.gaierror as exc:
        addresses = []
        add_check("DNS resolution", False, f"DNS lookup failed: {exc}", "high")

    tls_info = None
    if parsed.scheme == "https":
        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, parsed.port or 443), timeout=timeout) as raw:
                with context.wrap_socket(raw, server_hostname=hostname) as secure:
                    cert = secure.getpeercert()
                    expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (expires - datetime.now(timezone.utc)).days
                    tls_info = {"version": secure.version(), "expires_at": expires.isoformat(), "days_until_expiry": days_left}
                    valid = days_left >= 0
                    add_check("TLS certificate", valid, f"Certificate expires in {days_left} day(s); TLS {secure.version()}.", "high")
                    if not valid:
                        findings.append({"title": "TLS certificate expired", "severity": "high", "detail": f"Certificate expired {-days_left} day(s) ago."})
                    elif days_left <= 30:
                        findings.append({"title": "TLS certificate nearing expiry", "severity": "medium", "detail": f"Certificate expires in {days_left} day(s)."})
        except (OSError, ssl.SSLError, KeyError, ValueError) as exc:
            add_check("TLS certificate", False, f"TLS inspection failed: {exc}", "high")
            findings.append({"title": "TLS inspection failed", "severity": "high", "detail": str(exc)})

    counts = {level: sum(1 for item in findings if item["severity"] == level) for level in ("high", "medium", "low")}
    return {
        "tool": "SiteSentry",
        "version": "0.1.0",
        "target": url,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "summary": {"checks": len(checks), "passed": sum(1 for item in checks if item["passed"]), "findings": len(findings), "severity": counts},
        "checks": checks,
        "findings": findings,
        "dns": {"hostname": hostname, "addresses": addresses},
        "tls": tls_info,
        "disclaimer": "Automated results are indicative, not proof of security or vulnerability.",
    }
