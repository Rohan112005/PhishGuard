# PhishGuard — Multi-layer Phishing & Threat Analysis

PhishGuard is an educational defensive-security project built with Flask. It combines explainable URL heuristics, email parsing, attachment triage, QR-code decoding, optional threat-intelligence lookups, a scan dashboard, and PDF reports.

> **Important:** PhishGuard is a triage aid, not an antivirus replacement or a guarantee of safety. A low score or a provider no-result does not mean an indicator is safe. Use synthetic samples and authorized indicators only.

## Project capabilities

### Phase 1 — URL analysis
- URL syntax and hostname parsing.
- Public Suffix List-aware registered-domain extraction with `tldextract`.
- Brand similarity checks across hostname labels, including subdomains.
- Basic Latin lookalike/character substitution normalization.
- IP-host, punycode, suspicious keyword, user-info (`@`) and subdomain indicators.
- Optional WHOIS registration-age evidence.
- Explainable 0–100 heuristic score and verdict.

### Phase 2 — Email phishing detection
- Paste sender, Reply-To, subject and body, or paste a complete RFC822 message.
- Upload `.eml` files and parse MIME text/HTML parts, headers and attachments.
- Compare sender and Reply-To domains.
- Detect urgency, credential-harvesting and payment-pressure phrases.
- Extract embedded HTTP/HTTPS links and pass them to the Phase 1 URL detector.
- Inspect SPF and DMARC DNS TXT record publication; query DKIM selector records when a DKIM-Signature header is present.
- Display copied `Authentication-Results` and `Received-SPF` fields as **reported header claims**, not trusted evidence.

**Email authentication limitation:** DNS record presence does not verify that a particular sending IP passes SPF, does not cryptographically validate the DKIM signature, and does not evaluate SPF/DKIM identifier alignment against DMARC for that message. Header result claims can be forged. The interface describes these checks as evidence, not definitive authentication.

### Phase 3 — Threat intelligence, attachment and QR
- Optional VirusTotal URL/domain reputation lookup (API key required).
- Optional URLhaus URL/host lookup (Auth-Key required). URLhaus focuses on malware-distribution URLs, not all phishing websites.
- Optional VirusTotal file-hash lookup; the file itself is **not uploaded** to VirusTotal.
- Static attachment triage: file type/signature, extension, SHA-256, risky active-content markers and archive metadata. Archives are not extracted.
- Optional ClamAV daemon scanning through the clamd `INSTREAM` protocol.
- Optional YARA rules (install `requirements-yara.txt`); a small educational ruleset is included.
- QR image decoding via OpenCV; decoded links are analyzed locally and never opened.

External reputation lookups are opt-in. VirusTotal documents that queried indicators can be added to its dataset. Never submit private URLs, signed links, session tokens, personal information, customer indicators or confidential files/indicators to external services. URLhaus `no_results` is not a clean verdict and does not rule out phishing.

### Phase 4 — Dashboard and reporting
- Dashboard metrics for total, high-risk, suspicious and low-risk scans.
- Risk distribution and scan-type charts.
- SQLite scan history.
- Detailed scan result panels.
- Downloadable PDF report per stored scan.

### Phase 5 — Testing and deployment
- Pytest tests for parsing, detector integration, uploads, attachment triage, threat-intel response handling and PDF generation.
- Security controls: upload size limits, filename sanitization, in-memory file processing, CSRF protection, security response headers, no URL fetching, and no file execution/extraction.
- Dockerfile and Docker Compose with Gunicorn and a private ClamAV service.
- GitHub Actions CI workflow.
- GitHub documentation, security notes, synthetic UI preview images and a screenshot capture checklist.

## Quick start — Windows / VS Code

Use Python 3.11 recommended (3.10+ should work). Extract the ZIP and open the `PhishGuard` folder in VS Code.

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If PowerShell blocks activation:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1
```

Create your local environment file:

```powershell
Copy-Item .env.example .env
```

Open `.env` and replace `SECRET_KEY` with a long random value. API keys can remain empty for offline/local heuristic checks. Then run:

```powershell
python -m pytest -q
python app.py
```

Open <http://127.0.0.1:5000>.

`run_windows.bat` is also included as a convenience launcher. It creates the environment and installs dependencies if needed.

## Enable external threat intelligence (optional)

Edit `.env`:

```dotenv
VT_API_KEY=your_virustotal_api_key
URLHAUS_AUTH_KEY=your_urlhaus_auth_key
```

- VirusTotal: create an account and use the API v3 key from the account page. API quotas vary by plan. PhishGuard performs report lookups, not URL submission/rescanning.
- URLhaus: create an abuse.ch account and obtain an Auth-Key. The integration calls the URL and host lookup endpoints.
- In the web form, tick the external lookup checkbox for that scan. By ticking it, you confirm the indicator can be shared with the configured providers. VirusTotal warns that queried indicators may be added to its dataset.

Do not put keys in source code or commit `.env` to GitHub. An `.env.example` file is included instead.

## Enable attachment scanning

### ClamAV (recommended)

Docker Compose starts a ClamAV daemon on an internal-only Docker network. The daemon port is not published to the host.

```powershell
Copy-Item .env.example .env
# Set a strong SECRET_KEY in .env first
docker compose up --build
```

Open <http://127.0.0.1:5000>. On first startup, ClamAV may need time to initialize/update its signature database. If it is unavailable, the app reports that explicitly instead of calling the file clean.

For a local native ClamAV installation, configure `CLAMAV_HOST` and `CLAMAV_PORT` in `.env`. Do not expose the clamd TCP port to untrusted networks; the ClamAV protocol has no transport authentication/encryption.

### YARA (optional)

```powershell
pip install -r requirements-yara.txt
```

The `yara_rules/` folder contains a benign EICAR test-string rule and a small suspicious PowerShell heuristic. Treat YARA matches as investigation leads; they are not necessarily proof of malware.

## Local data retention

Scan metadata and findings are stored in local SQLite. Original uploaded attachment bytes and complete raw email bodies are not stored. Reports may retain sender/subject, URLs, hashes, selected header fields and extracted findings. Use synthetic samples and delete `instance/phishguard.sqlite3` to clear local history.

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Dashboard |
| POST | `/scan` or `/scan/url` | Analyze URL form |
| POST | `/scan/email` | Analyze pasted email fields / raw email |
| POST | `/scan/email/upload` | Parse and analyze `.eml` upload |
| POST | `/scan/attachment` | Analyze an attachment |
| POST | `/scan/qr` | Decode and analyze a QR image |
| GET | `/api/history` | Recent scan metadata |
| GET | `/api/scan/<id>` | Stored scan report JSON |
| GET | `/report/<id>.pdf` | Download PDF report |

All browser POST forms use CSRF tokens. The JSON API endpoints shown above are read-only.

## Tests

```powershell
python -m pytest -q
```

The tests mock external providers and DNS where appropriate. They do not require API keys or a running ClamAV daemon. QR decoding tests gracefully skip/return unavailable when native image dependencies are absent.

## Docker deployment

The Compose setup runs the app with Gunicorn, binds it to `127.0.0.1:5000` on the host, persists SQLite and ClamAV signature data in named volumes, and keeps ClamAV on the private Compose network. The Windows `python app.py` path uses Flask's development server for local work only. For public production, place the WSGI app behind HTTPS, add authentication and rate limiting, apply a documented data-retention policy, and review the provider terms/privacy impact. ClamAV can use several gigabytes of RAM while loading signatures; allocate sufficient Docker memory.

## Repository structure

```text
PhishGuard/
├── app.py
├── detector.py
├── email_analyzer.py
├── threat_intel.py
├── attachment_scanner.py
├── qr_scanner.py
├── reporting.py
├── brands.json
├── requirements.txt
├── requirements-yara.txt
├── .env.example
├── Dockerfile
├── docker-compose.yml
├── templates/index.html
├── tests/
├── yara_rules/
├── sample_data/suspicious_sample.eml
├── docs/screenshots/README.md
└── .github/workflows/tests.yml
```

## Safe test cases

- Legitimate test domain: `https://example.com`.
- Reserved phishing-like sample: `http://paypa1-login.example/verify`.
- Embedded URL sample is in `sample_data/suspicious_sample.eml`.
- The EICAR test string is a standard harmless antivirus test marker; do not download or execute malware samples to test this app.

## Screenshots for GitHub

After running the app, follow `docs/screenshots/README.md` and capture the dashboard, URL scan, email scan, attachment, QR and PDF report views using synthetic data. Do not include private emails, API keys or personal URLs.

## Credits / provider documentation

- VirusTotal API v3 URL lookup: <https://docs.virustotal.com/reference/url-info>
- VirusTotal API v3 URL identifiers: <https://docs.virustotal.com/reference/url>
- VirusTotal API v3 domain lookup: <https://docs.virustotal.com/reference/domain-info>
- URLhaus community API: <https://urlhaus.abuse.ch/api/>
- ClamAV clamd protocol: <https://docs.clamav.net/manual/Usage/ClamdProtocol.html>
- OpenCV QRCodeDetector: <https://docs.opencv.org/4.x/de/dc3/classcv_1_1QRCodeDetector.html>
