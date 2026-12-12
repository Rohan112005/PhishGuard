# Security notes

- PhishGuard does not fetch submitted URLs, follow redirects, or browse remote sites.
- Treat uploads as hostile input. The app enforces size limits, scans bytes in memory, does not execute files, and does not extract archive contents.
- ClamAV and YARA are optional scanners. If unavailable, their state is displayed as unavailable/not installed rather than clean.
- VirusTotal and URLhaus lookups are opt-in. URL/domain indicators may be disclosed to those providers. VirusTotal documents that queried indicators may be added to its dataset.
- URLhaus focuses on malware-distribution URLs; a no-result does not mean a site is legitimate or non-phishing.
- DNS record presence is not equivalent to SPF authorization, DKIM signature verification, or DMARC alignment for a specific message. Authentication-Results headers can be forged when copied or injected.
- Keep API keys in `.env`, never commit them. Set a strong `SECRET_KEY` before deployment.
- Do not expose the ClamAV daemon port publicly. Docker Compose keeps it on the private service network.
- For production, deploy behind HTTPS with a production WSGI server, authentication, rate limiting, logging/retention controls and an explicit privacy policy.
