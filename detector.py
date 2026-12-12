"""PhishGuard URL analysis engine.

Deterministic, explainable heuristics. This module does not visit submitted URLs.
WHOIS is optional and failures are reported as unavailable evidence, never as safe.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import time
from datetime import datetime, timezone
from difflib import SequenceMatcher
from urllib.parse import urlsplit, unquote

try:
    import whois
except ImportError:  # WHOIS is optional
    whois = None

try:
    import tldextract
    _EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)
except ImportError:
    _EXTRACTOR = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BRANDS_FILE = os.path.join(BASE_DIR, "brands.json")
with open(BRANDS_FILE, encoding="utf-8") as _f:
    PROTECTED_BRANDS = json.load(_f)

HIGH_ABUSE_TLDS = {
    "zip", "mov", "top", "xyz", "click", "work", "gq", "tk", "ml", "cf",
    "country", "kim", "men", "loan", "online", "site"
}
SUSPICIOUS_WORDS = {
    "login", "signin", "verify", "verification", "secure", "account",
    "update", "password", "wallet", "billing", "confirm", "authenticate",
    "support", "recover", "unlock", "webscr"
}
# A small conservative mapping for common Latin lookalikes. This is not a
# complete Unicode confusables database; punycode is also surfaced separately.
CONFUSABLES = str.maketrans({
    "0": "o", "1": "l", "3": "e", "5": "s", "7": "t",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "х": "x", "і": "i", "у": "y", "ј": "j",
})
MAX_URL_LENGTH = 4096


def normalize_domain(hostname: str) -> str:
    """Normalize hostname for comparisons without removing meaningful labels."""
    host = (hostname or "").strip().strip(".").lower()
    if host.startswith("[") and host.endswith("]"):
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def domain_parts(hostname: str) -> dict:
    """Return subdomain, registered domain and suffix using the Public Suffix List."""
    host = normalize_domain(hostname)
    if _is_ip(host):
        return {"subdomain": "", "domain": host, "suffix": "", "registered_domain": host}
    if _EXTRACTOR:
        result = _EXTRACTOR(host)
        registered = ".".join(x for x in (result.domain, result.suffix) if x)
        return {
            "subdomain": result.subdomain,
            "domain": result.domain,
            "suffix": result.suffix,
            "registered_domain": registered or host,
        }
    labels = host.split(".")
    # Offline fallback for common multi-label public suffixes. The preferred
    # path is tldextract; this list is intentionally small, not a PSL substitute.
    multi_label_suffixes = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au",
                            "net.au", "org.au", "co.in", "firm.in", "net.in",
                            "org.in", "com.br", "com.cn", "com.sg", "co.jp"}
    suffix = ".".join(labels[-2:]) if len(labels) >= 2 and ".".join(labels[-2:]) in multi_label_suffixes else (labels[-1] if len(labels) >= 2 else "")
    suffix_count = len(suffix.split(".")) if suffix else 0
    domain_index = len(labels) - suffix_count - 1
    if domain_index < 0:
        registered = host
        domain = labels[0]
        subdomain = ""
    else:
        domain = labels[domain_index]
        registered = ".".join(labels[domain_index:])
        subdomain = ".".join(labels[:domain_index])
    return {"subdomain": subdomain, "domain": domain,
            "suffix": suffix, "registered_domain": registered}


def registrable_domain(hostname: str) -> str:
    return domain_parts(hostname)["registered_domain"]


def _flag(name: str, points: int, detail: str, category: str) -> dict:
    return {"flag": name, "points": points, "detail": detail, "category": category}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _brand_candidates(host: str) -> list[str]:
    """Inspect every hostname label, not just the registered domain label."""
    return [label for label in normalize_domain(host).split(".") if label]


def _clean_label(label: str) -> str:
    return re.sub(r"[^a-z0-9]", "", label.lower().translate(CONFUSABLES))


def _brand_names() -> list[str]:
    return sorted({x.split(".")[0].lower() for x in PROTECTED_BRANDS})


def _check_ip_host(hostname: str):
    if _is_ip(hostname):
        return _flag("IP-Based Hostname", 30,
                     f"Hostname '{hostname}' is an IP address rather than a recognizable domain.",
                     "Infrastructure")
    return None


def _check_brand_typosquat(hostname: str):
    host = normalize_domain(hostname)
    parts = domain_parts(host)
    registered = parts["registered_domain"]
    registered_clean = _clean_label(parts["domain"])
    protected = _brand_names()

    # Exact registered brand domains (including their normal subdomains) are not flagged.
    exact_registered_brand = any(
        registered.lower() == brand.lower() for brand in PROTECTED_BRANDS
    )
    if exact_registered_brand:
        return None

    best = None
    for label in _brand_candidates(host):
        candidate = _clean_label(label)
        if not candidate:
            continue
        # Also compare a label after removing common lure suffixes. This catches
        # paypa1-login / paypal-secure without relying on one exact spelling.
        variants = {candidate}
        for suffix_word in ("securelogin", "secure", "login", "signin", "verify", "verification", "account", "support", "auth", "online"):
            if candidate.endswith(suffix_word) and len(candidate) - len(suffix_word) >= 4:
                variants.add(candidate[:-len(suffix_word)])
        for variant in variants:
            for brand in protected:
                target = _clean_label(brand)
                if len(variant) < 4 or len(target) < 4:
                    continue
                if variant == target:
                    # Exact brand label in a different registered domain is a strong
                    # impersonation signal (e.g. paypal.attacker.example).
                    ratio = 1.0
                else:
                    ratio = SequenceMatcher(None, variant, target).ratio()
                if ratio >= 0.78:
                    if best is None or ratio > best[0]:
                        best = (ratio, label, brand, variant)

    if best:
        ratio, label, brand, candidate = best
        brand_label = brand.split(".")[0]
        return _flag(
            "Brand Impersonation / Typosquatting", 35,
            f"Hostname label '{label}' resembles protected brand '{brand_label}' "
            f"({ratio:.0%} similarity), while the registered domain is '{registered}'.",
            "Impersonation",
        )
    return None


def _check_suspicious_subdomains(hostname: str):
    parts = domain_parts(hostname)
    sub = parts["subdomain"]
    if not sub:
        return None
    labels = sub.split(".")
    matched = sorted({word for label in labels for word in SUSPICIOUS_WORDS
                      if word in label.lower()})
    if matched:
        return _flag("Suspicious Subdomain Keywords", 10,
                     "Subdomain contains phishing-associated terms: " + ", ".join(matched) + ".",
                     "Lexical Analysis")
    return None


def _check_suspicious_words(url: str, hostname: str):
    # Inspect hostname and path, not query values (which can contain arbitrary text).
    parsed = urlsplit(url)
    text = (hostname + " " + unquote(parsed.path)).lower()
    matched = sorted(word for word in SUSPICIOUS_WORDS if re.search(rf"(?<![a-z]){re.escape(word)}(?![a-z])", text))
    if matched:
        return _flag("Suspicious URL Keywords", 8,
                     "URL contains phishing-associated terms: " + ", ".join(matched) + ".",
                     "Lexical Analysis")
    return None


def _check_at_symbol(url: str):
    parsed = urlsplit(url)
    if "@" in parsed.netloc:
        return _flag("@ Symbol Obfuscation", 25,
                     "The URL contains user-info syntax; text before '@' may mislead users about the actual host.",
                     "URL Obfuscation")
    return None


def _check_excessive_subdomains(hostname: str):
    parts = domain_parts(hostname)
    count = len([x for x in (parts["subdomain"] or "").split(".") if x])
    if count >= 3:
        return _flag("Excessive Subdomains", 12,
                     f"Hostname contains {count} subdomain labels, which can obscure the registered domain.",
                     "Lexical Analysis")
    return None


def _check_scheme_tld(url: str, hostname: str):
    parsed = urlsplit(url)
    flags = []
    if parsed.scheme.lower() == "http":
        flags.append(_flag("Insecure HTTP", 5,
                           "Connection uses unencrypted HTTP. This alone does not prove phishing.",
                           "Transport"))
    suffix = domain_parts(hostname)["suffix"].lower()
    if suffix in HIGH_ABUSE_TLDS:
        flags.append(_flag("Higher-Risk TLD", 5,
                           f"Domain uses the TLD '.{suffix}', which is treated as a weak risk signal only.",
                           "Domain"))
    return flags


def _check_punycode(hostname: str):
    if "xn--" in normalize_domain(hostname):
        return _flag("Internationalized / Punycode Hostname", 12,
                     "Hostname contains an IDN punycode label. Review for Unicode lookalike characters.",
                     "URL Obfuscation")
    return None


def _check_domain_age(hostname: str):
    if whois is None:
        return None, None, "WHOIS library is not installed."
    registered = registrable_domain(hostname)
    try:
        record = whois.whois(registered)
        created = record.get("creation_date") if record else None
        if isinstance(created, list):
            created = next((d for d in created if d), None)
        if not created:
            return None, None, "WHOIS creation date unavailable."
        if isinstance(created, str):
            created = datetime.fromisoformat(created.replace("Z", "+00:00"))
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        age_days = max(0, (datetime.now(timezone.utc) - created.astimezone(timezone.utc)).total_seconds() / 86400)
        if age_days < 30:
            return _flag("Newly Registered Domain", 20,
                         f"Domain registration age is approximately {age_days:.0f} days (WHOIS).",
                         "Domain Age"), round(age_days, 1), None
        return None, round(age_days, 1), None
    except Exception as exc:
        return None, None, f"WHOIS lookup unavailable ({type(exc).__name__})."


def _score_verdict(score: int) -> str:
    if score >= 50:
        return "High Risk"
    if score >= 20:
        return "Suspicious"
    return "Low Risk"


def analyze_url(url: str, check_whois: bool = True) -> dict:
    """Analyze a URL without fetching or opening it."""
    original = (url or "").strip()
    report = {
        "url": original, "score": 0, "flags": [], "verdict": "Not Analyzed",
        "whois_age_days": None, "whois_status": "not_checked",
        "registered_domain": None, "hostname": None,
        "checks_run": 0, "error": None,
    }
    if not original:
        report["error"] = "Please enter a URL."
        return report
    if len(original) > MAX_URL_LENGTH:
        report["error"] = f"URL is too long (maximum {MAX_URL_LENGTH} characters)."
        return report
    if re.search(r"[\s<>\"'\x00-\x1f]", original):
        report["error"] = "URL contains whitespace, control characters, or invalid delimiters."
        return report

    candidate = original if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", original) else "http://" + original
    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname or ""
        # Accessing .port validates malformed port syntax.
        _ = parsed.port
    except ValueError:
        report["error"] = "Could not parse URL or invalid port."
        return report
    if parsed.scheme.lower() not in {"http", "https"}:
        report["error"] = "Only HTTP and HTTPS URLs are supported."
        return report
    if not hostname:
        report["error"] = "No hostname found in URL."
        return report
    hostname = normalize_domain(hostname)
    if not _is_ip(hostname) and ("." not in hostname or len(hostname) < 4):
        report["error"] = "Enter a fully qualified domain name."
        return report

    report["hostname"] = hostname
    report["registered_domain"] = registrable_domain(hostname)
    flags = []
    for result in (
        _check_ip_host(hostname),
        _check_brand_typosquat(hostname),
        _check_suspicious_subdomains(hostname),
        _check_suspicious_words(candidate, hostname),
        _check_at_symbol(candidate),
        _check_excessive_subdomains(hostname),
        _check_punycode(hostname),
    ):
        report["checks_run"] += 1
        if result:
            flags.append(result)
    flags.extend(_check_scheme_tld(candidate, hostname))
    report["checks_run"] += 2

    if check_whois and not _is_ip(hostname):
        age_flag, age, status = _check_domain_age(hostname)
        report["whois_age_days"] = age
        report["whois_status"] = "available" if status is None else "unavailable"
        if age_flag:
            flags.append(age_flag)
        if status:
            report["whois_note"] = status
    else:
        report["whois_status"] = "skipped"

    # Combine duplicate flags by flag name; cap total to 100.
    report["flags"] = flags
    report["score"] = min(100, sum(item["points"] for item in flags))
    report["verdict"] = _score_verdict(report["score"])
    report["note"] = (
        "Heuristic assessment only. A low score does not guarantee that a URL is safe. "
        "PhishGuard does not open or fetch the submitted URL."
    )
    return report


def resolve_dns(hostname: str) -> bool:
    """Optional DNS sanity check. Does not establish whether a domain is safe."""
    import socket
    try:
        socket.getaddrinfo(hostname, None)
        return True
    except OSError:
        return False


if __name__ == "__main__":
    samples = [
        "https://www.paypal.com/signin",
        "http://192.168.1.5/login",
        "http://paypa1-login.example.com",
        "https://login.secure.bank.evil.com/auth",
        "http://google.com@phishing-site.xyz/steal",
        "https://github.com/anthropics",
        "https://example.co.uk",
    ]
    for sample in samples:
        result = analyze_url(sample, check_whois=False)
        print(f"{result['score']:>3}  {result['verdict']:<12} {sample}")
        for item in result["flags"]:
            print(f"     - {item['flag']} (+{item['points']})")
