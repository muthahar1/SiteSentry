# SiteSentry 🛡️

**A lightweight, passive website security assessment tool written in Python.**

SiteSentry performs low-impact checks of HTTP security headers, HTTPS use, cookie attributes, DNS resolution and TLS certificate validity. It produces JSON and standalone HTML reports.

> **Authorization:** Only assess websites you own or have explicit permission to test. SiteSentry is designed for passive configuration review. It does not exploit vulnerabilities, brute-force credentials, crawl paths or attempt bypasses.

## Features

- Checks six commonly recommended HTTP security headers.
- Reviews HTTPS use and basic redirect behavior.
- Inspects `Secure`, `HttpOnly` and `SameSite` cookie attributes.
- Resolves the target hostname and records returned addresses.
- Checks TLS certificate validity, expiry and negotiated protocol.
- Exports machine-readable JSON and readable HTML reports.
- Includes tests and a GitHub Actions CI workflow.

## Requirements

- Python 3.10 or newer
- Internet access to the authorized target

## Installation

```bash
git clone https://github.com/YOUR-USERNAME/sitesentry.git
cd sitesentry
python -m venv .venv
```

Activate the environment:

```bash
# Windows PowerShell
.venv\Scripts\Activate.ps1

# macOS / Linux
source .venv/bin/activate
```

Install SiteSentry:

```bash
python -m pip install -e ".[dev]"
```

## Usage

Scan an authorized website:

```bash
sitesentry https://example.com
```

Choose report filenames and timeout:

```bash
sitesentry https://example.com --timeout 15 --json output/report.json --html output/report.html
```

You can also run it without installing the command entry point:

```bash
python -m sitesentry.cli https://example.com
```

## Development

Run tests:

```bash
pytest
```

Run lint checks:

```bash
ruff check .
```

## Understanding results

A missing header is a configuration observation, not automatically an exploitable vulnerability. The correct policy depends on the website's functionality and deployment. Review findings manually before treating them as security defects. This tool is not a substitute for a professional penetration test or a complete security audit.

## Roadmap

- [x] Passive HTTP header checks
- [x] HTTPS and TLS certificate checks
- [x] Cookie attribute review
- [x] DNS resolution
- [x] JSON and HTML reporting
- [x] Unit tests and CI workflow
- [ ] Optional severity scoring and configurable policy profiles
- [ ] Web dashboard
- [ ] Safe scan history and report comparison

## Contributing

Issues and pull requests are welcome. Please include tests for new checks and never submit targets or data you are not authorized to assess.

## License

MIT. See [LICENSE](LICENSE).
