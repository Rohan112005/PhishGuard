"""Email parsing and explainable phishing heuristics; never opens embedded links."""
from __future__ import annotations

import html
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

import detector

try:
    import dns.resolver
except Exception:  # optional dependency
    dns = None

URGENCY_PHRASES = [
    "act immediately", "immediate action", "account suspended", "account will be closed",
    "within 24 hours", "verify your account", "verify immediately", "urgent action",
    "limited time", "final warning", "unusual activity", "confirm your identity",
]
CREDENTIAL_PHRASES = [
    "enter your password", "confirm your password", "verify your password",
    "login to your account", "sign in to verify", "provide your credentials",
    "update your banking details", "social security number", "one-time password", "otp code",
]
PAYMENT_PHRASES = [
    "gift card", "wire transfer", "bank transfer", "crypto wallet", "pay immediately",
    "invoice overdue", "payment failed", "change of bank details",
]


class LinkExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            for key, value in attrs:
                if key.lower() == "href" and value:
                    self.links.append(value.strip())


def _normalize_url(raw: str) -> str | None:
    value = html.unescape((raw or "").strip().strip("<>\"'()[]{}.,;"))
    if not value or len(value) > 4096:
        return None
    if value.lower().startswith(("javascript:", "data:", "mailto:", "tel:")):
        return None
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        if re.match(r"^(?:www\.)?[^\s/]+\.[a-zA-Z]{2,}(?:/|$)", value):
            value = "http://" + value
        else:
            return None
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        _ = parsed.port
        return value
    except ValueError:
        return None


def extract_urls(text: str, html_content: str = "") -> list[str]:
    candidates = []
    if text:
        candidates.extend(re.findall(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+", text))
    if html_content:
        parser = LinkExtractor()
        try:
            parser.feed(html_content)
            candidates.extend(parser.links)
        except Exception:
            pass
        candidates.extend(re.findall(r"(?i)\bhttps?://[^\s<>\"']+", html_content))
    unique = []
    seen = set()
    for candidate in candidates:
        normalized = _normalize_url(candidate)
        if normalized and normalized not in seen:
            unique.append(normalized)
            seen.add(normalized)
    return unique[:30]


def _safe_header(msg, name: str) -> str:
    try:
        return str(msg.get(name, "") or "")[:2000]
    except Exception:
        return ""


def parse_eml(data: bytes) -> dict:
    if not data:
        raise ValueError("The uploaded .eml file is empty.")
    if len(data) > 10 * 1024 * 1024:
        raise ValueError("The .eml file exceeds the 10 MB limit.")
    try:
        msg = BytesParser(policy=policy.default).parsebytes(data)
    except Exception as exc:
        raise ValueError("Unable to parse this email file.") from exc
    text_parts, html_parts, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        payload = part.get_payload(decode=True) or b""
        if filename or disposition == "attachment":
            safe_name = str(filename or "unnamed-attachment")[:180]
            attachments.append({"filename": safe_name, "content_type": part.get_content_type(), "data": payload})
            continue
        content_type = part.get_content_type()
        try:
            content = part.get_content()
            if isinstance(content, bytes):
                charset = part.get_content_charset() or "utf-8"
                content = content.decode(charset, errors="replace")
        except Exception:
            charset = part.get_content_charset() or "utf-8"
            content = payload.decode(charset, errors="replace")
        if content_type == "text/plain":
            text_parts.append(str(content))
        elif content_type == "text/html":
            html_parts.append(str(content))
    return {
        "sender": _safe_header(msg, "From"), "reply_to": _safe_header(msg, "Reply-To"),
        "return_path": _safe_header(msg, "Return-Path"), "subject": _safe_header(msg, "Subject"),
        "date": _safe_header(msg, "Date"), "message_id": _safe_header(msg, "Message-ID"),
        "authentication_results": [str(v)[:2000] for v in msg.get_all("Authentication-Results", [])[:5]],
        "received_spf": [str(v)[:1000] for v in msg.get_all("Received-SPF", [])[:5]],
        "dkim_signatures": [str(v)[:2000] for v in msg.get_all("DKIM-Signature", [])[:5]],
        "text": "\n".join(text_parts)[:500_000], "html": "\n".join(html_parts)[:500_000],
        "attachments": attachments,
    }


def _address_domain(value: str) -> str:
    _name, address = parseaddr(value or "")
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().strip(">. ").lower()


def _dns_txt(name: str) -> list[str] | None:
    if dns is None:
        return None
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 3.0
        answers = resolver.resolve(name, "TXT")
        results = []
        for answer in answers:
            try:
                results.append(b"".join(answer.strings).decode("utf-8", errors="replace"))
            except Exception:
                results.append(answer.to_text().strip('"'))
        return results
    except Exception:
        return []


def check_authentication(sender_domain: str, dkim_signatures: list[str]) -> dict:
    """Check DNS publication only; this is NOT message cryptographic validation."""
    result = {"spf": "not_checked", "dkim": [], "dmarc": "not_checked", "dmarc_domain": None,
              "note": "DNS checks confirm record publication only. They do not authenticate this message or verify alignment."}
    if not sender_domain:
        result["note"] = "Sender domain could not be parsed; DNS authentication checks were skipped."
        return result
    spf_records = _dns_txt(sender_domain)
    if spf_records is None:
        result["spf"] = "dns_library_unavailable"
    elif spf_records:
        result["spf"] = "record_found" if any(x.lower().startswith("v=spf1") for x in spf_records) else "no_spf_record"
    else:
        result["spf"] = "no_spf_record"

    # DMARC can be published at the exact From domain or inherited from its
    # organizational domain for subdomains.
    dmarc_domain = sender_domain
    dmarc_records = _dns_txt("_dmarc." + dmarc_domain)
    if dmarc_records == []:
        try:
            org_domain = detector.registrable_domain(sender_domain)
        except Exception:
            org_domain = sender_domain
        if org_domain and org_domain != sender_domain:
            parent_records = _dns_txt("_dmarc." + org_domain)
            if parent_records:
                dmarc_domain, dmarc_records = org_domain, parent_records
    if dmarc_records is None:
        result["dmarc"] = "dns_library_unavailable"
    elif dmarc_records:
        result["dmarc"] = "record_found" if any(x.lower().startswith("v=dmarc1") for x in dmarc_records) else "no_dmarc_record"
        result["dmarc_domain"] = dmarc_domain
    else:
        result["dmarc"] = "no_dmarc_record"

    for signature in dkim_signatures[:5]:
        selector_match = re.search(r"(?:^|;)\s*s\s*=\s*([^;\s]+)", signature, re.I)
        domain_match = re.search(r"(?:^|;)\s*d\s*=\s*([^;\s]+)", signature, re.I)
        if not selector_match or not domain_match:
            result["dkim"].append({"status": "selector_or_domain_missing"})
            continue
        selector, domain = selector_match.group(1).strip(), domain_match.group(1).strip().lower()
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,63}", selector) or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", domain):
            result["dkim"].append({"status": "invalid_selector_or_domain"})
            continue
        records = _dns_txt(f"{selector}._domainkey.{domain}")
        if records is None:
            status = "dns_library_unavailable"
        elif records:
            joined = "".join(records).lower()
            status = "revoked_key" if re.search(r"(?:^|;)\s*p\s*=\s*(?:;|$)", joined) else ("record_found" if "p=" in joined else "malformed_record")
        else:
            status = "no_dkim_record"
        result["dkim"].append({"selector": selector, "domain": domain, "status": status})
    if not dkim_signatures:
        result["dkim"].append({"status": "no_dkim_signature_header"})
    return result


def _reported_auth_claims(authentication_results: list[str], received_spf: list[str]) -> dict:
    """Extract outcomes as claims in headers; do not treat these as trusted validation."""
    combined = "\n".join((authentication_results or []) + (received_spf or []))[:10000]
    claims = {}
    for protocol in ("spf", "dkim", "dmarc"):
        values = re.findall(rf"\b{protocol}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|policy|bestguesspass)\b", combined, re.I)
        if protocol == "spf":
            for header in (received_spf or []):
                match = re.match(r"\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", header, re.I)
                if match:
                    values.append(match.group(1))
        claims[protocol] = [value.lower() for value in values[:5]]
    return claims


def analyze_email(email_data: dict, url_check_fn=None) -> dict:
    sender = (email_data.get("sender") or "").strip()
    reply_to = (email_data.get("reply_to") or "").strip()
    subject = (email_data.get("subject") or "").strip()
    text = email_data.get("text") or email_data.get("body") or ""
    html_body = email_data.get("html") or ""
    sender_name, sender_addr = parseaddr(sender)
    reply_name, reply_addr = parseaddr(reply_to)
    sender_domain = _address_domain(sender)
    reply_domain = _address_domain(reply_to)
    flags = []

    def add(name, points, detail, category):
        flags.append({"flag": name, "points": points, "detail": detail, "category": category})

    if not sender_addr or not sender_domain:
        add("Missing or Invalid Sender", 20, "A valid sender email address could not be parsed.", "Header Analysis")
    if reply_to and not reply_domain:
        add("Invalid Reply-To Address", 10, "A Reply-To header is present but no valid email domain could be parsed.", "Header Analysis")
    if reply_to and reply_domain and sender_domain and reply_domain != sender_domain:
        add("Reply-To Domain Mismatch", 25,
            f"Sender domain '{sender_domain}' differs from Reply-To domain '{reply_domain}'. This can be legitimate but warrants review.",
            "Header Analysis")
    if sender_name and sender_domain and sender_name.lower().replace(" ", "") in {"paypal", "microsoft", "google", "apple", "amazon", "netflix", "bank", "ithelpdesk", "securityteam"}:
        # Display name alone is not proof, but a brand-like display name with an unrelated domain is a useful lead.
        if not any(sender_domain == brand or sender_domain.endswith("." + brand) for brand in ("paypal.com", "microsoft.com", "google.com", "apple.com", "amazon.com", "netflix.com")):
            add("Brand-like Display Name", 15,
                f"Display name '{sender_name}' does not use the expected brand domain (sender domain: {sender_domain}).",
                "Header Analysis")

    sender_domain_report = None
    if sender_domain and url_check_fn:
        sender_domain_report = url_check_fn("https://" + sender_domain)
        if sender_domain_report and sender_domain_report.get("score", 0) >= 20:
            add("Suspicious Sender Domain", min(35, int(sender_domain_report.get("score", 0))),
                "The sender domain triggered local URL indicators: " + ", ".join(f.get("flag", "indicator") for f in sender_domain_report.get("flags", [])[:4]) + ".",
                "Sender Domain Analysis")
    reply_domain_report = None
    if reply_domain and url_check_fn and reply_domain != sender_domain:
        reply_domain_report = url_check_fn("https://" + reply_domain)
        if reply_domain_report and reply_domain_report.get("score", 0) >= 20:
            add("Suspicious Reply-To Domain", min(30, int(reply_domain_report.get("score", 0))),
                "The Reply-To domain triggered local URL indicators: " + ", ".join(f.get("flag", "indicator") for f in reply_domain_report.get("flags", [])[:4]) + ".",
                "Sender Domain Analysis")

    combined = (subject + "\n" + text + "\n" + html_body).lower()
    matched_urgency = [p for p in URGENCY_PHRASES if p in combined]
    matched_credentials = [p for p in CREDENTIAL_PHRASES if p in combined]
    matched_payment = [p for p in PAYMENT_PHRASES if p in combined]
    if matched_urgency:
        add("Urgency / Threat Language", min(18, 6 + 3 * (len(matched_urgency) - 1)),
            "Detected phrases: " + ", ".join(matched_urgency[:6]) + ".", "Content Analysis")
    if matched_credentials:
        add("Credential Solicitation Language", min(25, 10 + 4 * (len(matched_credentials) - 1)),
            "Detected phrases: " + ", ".join(matched_credentials[:6]) + ".", "Content Analysis")
    if matched_payment:
        add("Payment / Financial Pressure", min(18, 7 + 3 * (len(matched_payment) - 1)),
            "Detected phrases: " + ", ".join(matched_payment[:6]) + ".", "Content Analysis")
    if re.search(r"\b(password|passcode|otp|one[- ]time code)\b", combined) and re.search(r"\b(reply|send|share|provide|enter|submit)\b", combined):
        add("Sensitive Information Request", 12, "Message appears to request a password, passcode, or one-time code.", "Content Analysis")

    urls = extract_urls(text, html_body)
    link_reports = []
    for url in urls:
        report = url_check_fn(url) if url_check_fn else None
        if report:
            link_reports.append({"url": url, "score": report.get("score", 0), "verdict": report.get("verdict"),
                                 "flags": report.get("flags", [])})
    high_links = [x for x in link_reports if x.get("score", 0) >= 20]
    if high_links:
        add("Suspicious Embedded Link(s)", min(35, 12 + 7 * (len(high_links) - 1)),
            f"{len(high_links)} embedded link(s) triggered local URL risk indicators.", "Link Analysis")

    dkim_headers = email_data.get("dkim_signatures") or []
    authentication = check_authentication(sender_domain, dkim_headers)
    # Report Authentication-Results and Received-SPF only as untrusted header claims.
    reported_auth = email_data.get("authentication_results") or []
    received_spf = email_data.get("received_spf") or []
    header_claims = {"authentication_results": reported_auth[:5], "received_spf": received_spf[:5],
                     "parsed_claims": _reported_auth_claims(reported_auth, received_spf),
                     "warning": "These header fields are claims from the message's header chain and may be forged when copied or injected. They are not independently trusted."}
    for protocol, outcomes in header_claims["parsed_claims"].items():
        if any(value in {"fail", "softfail", "permerror"} for value in outcomes):
            add(f"Reported {protocol.upper()} Failure", 8,
                f"The message headers report {protocol.upper()} outcome(s): {', '.join(outcomes)}. Header claims are not independently verified.",
                "Email Authentication Evidence")
    if not subject:
        add("Missing Subject", 2, "Email has no subject header.", "Header Analysis")
    if not email_data.get("date"):
        add("Missing Date Header", 2, "Email has no Date header.", "Header Analysis")
    if not email_data.get("message_id"):
        add("Missing Message-ID", 2, "Email has no Message-ID header.", "Header Analysis")

    # Sum only local evidence, cap; DNS record presence does not increase safety or score.
    score = min(100, sum(int(f["points"]) for f in flags))
    verdict = "High Risk" if score >= 50 else "Suspicious" if score >= 20 else "Low Risk"
    return {
        "scan_type": "email", "sender": sender[:250], "sender_domain": sender_domain,
        "reply_to": reply_to[:250], "reply_to_domain": reply_domain,
        "subject": subject[:250], "score": score, "verdict": verdict,
        "flags": flags, "links": link_reports, "extracted_urls": urls,
        "sender_domain_analysis": sender_domain_report, "reply_domain_analysis": reply_domain_report,
        "authentication": authentication, "reported_authentication_headers": header_claims,
        "attachment_names": [a.get("filename", "attachment") for a in email_data.get("attachments", [])],
        "note": "Heuristic analysis, not a determination of authenticity. DNS publication checks do not validate SPF/DKIM/DMARC for this message. A low score does not prove an email is safe.",
    }
