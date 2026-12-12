"""Optional lookups against VirusTotal and URLhaus.

These are reputation lookups only. PhishGuard never fetches the submitted URL.
Check API terms and privacy implications before sending indicators to providers.
"""
from __future__ import annotations

import base64
import os
from urllib.parse import urlsplit

import requests

TIMEOUT = (4, 12)
USER_AGENT = "PhishGuard-Research/1.0"


def _request_error(exc: Exception) -> dict:
    return {"status": "unavailable", "message": f"Provider request failed ({type(exc).__name__})."}


def lookup_virustotal_url(url: str) -> dict:
    api_key = os.getenv("VT_API_KEY", "").strip()
    if not api_key:
        return {"provider": "VirusTotal", "status": "not_configured", "message": "Set VT_API_KEY in .env to enable this lookup."}
    # VT uses unpadded URL-safe Base64 as a URL identifier.
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": api_key, "Accept": "application/json", "User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        if response.status_code == 404:
            return {"provider": "VirusTotal", "status": "no_report", "message": "No existing URL report was found. This is not a clean verdict."}
        if response.status_code == 429:
            return {"provider": "VirusTotal", "status": "rate_limited", "message": "Provider rate limit reached."}
        response.raise_for_status()
        attrs = response.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {}) or {}
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        total = sum(int(v or 0) for v in stats.values())
        return {
            "provider": "VirusTotal", "status": "reported",
            "malicious": malicious, "suspicious": suspicious,
            "harmless": int(stats.get("harmless", 0) or 0),
            "undetected": int(stats.get("undetected", 0) or 0),
            "total_engines": total,
            "last_analysis_date": attrs.get("last_analysis_date"),
            "reputation": attrs.get("reputation"),
            "message": f"{malicious} malicious and {suspicious} suspicious engine verdict(s) out of {total} reported engines.",
        }
    except requests.RequestException as exc:
        return {"provider": "VirusTotal", **_request_error(exc)}
    except (ValueError, TypeError, KeyError) as exc:
        return {"provider": "VirusTotal", **_request_error(exc)}


def lookup_virustotal_domain(domain: str) -> dict:
    api_key = os.getenv("VT_API_KEY", "").strip()
    if not api_key:
        return {"provider": "VirusTotal", "status": "not_configured", "message": "Set VT_API_KEY in .env to enable this lookup."}
    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}",
            headers={"x-apikey": api_key, "Accept": "application/json", "User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        if response.status_code == 404:
            return {"provider": "VirusTotal", "status": "no_report", "message": "No existing domain report was found. This is not a clean verdict."}
        if response.status_code == 429:
            return {"provider": "VirusTotal", "status": "rate_limited", "message": "Provider rate limit reached."}
        response.raise_for_status()
        attrs = response.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {}) or {}
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        total = sum(int(v or 0) for v in stats.values())
        return {
            "provider": "VirusTotal", "status": "reported",
            "malicious": malicious, "suspicious": suspicious,
            "harmless": int(stats.get("harmless", 0) or 0),
            "undetected": int(stats.get("undetected", 0) or 0),
            "total_engines": total,
            "reputation": attrs.get("reputation"),
            "last_analysis_date": attrs.get("last_analysis_date"),
            "message": f"{malicious} malicious and {suspicious} suspicious engine verdict(s) out of {total} reported engines.",
        }
    except requests.RequestException as exc:
        return {"provider": "VirusTotal", **_request_error(exc)}
    except (ValueError, TypeError, KeyError) as exc:
        return {"provider": "VirusTotal", **_request_error(exc)}


def lookup_urlhaus_url(url: str) -> dict:
    auth_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    if not auth_key:
        return {"provider": "URLhaus", "status": "not_configured", "message": "Set URLHAUS_AUTH_KEY in .env to enable this lookup."}
    try:
        response = requests.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            data={"url": url}, headers={"Auth-Key": auth_key, "User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        if response.status_code == 429:
            return {"provider": "URLhaus", "status": "rate_limited", "message": "Provider rate limit reached."}
        response.raise_for_status()
        body = response.json()
        status = body.get("query_status")
        if status == "no_results":
            return {"provider": "URLhaus", "status": "no_report", "message": "URL not currently listed in URLhaus. URLhaus focuses on malware distribution, not all phishing."}
        if status != "ok":
            return {"provider": "URLhaus", "status": "unavailable", "message": f"URLhaus query status: {status or 'unknown'}."}
        return {
            "provider": "URLhaus", "status": "listed", "url_status": body.get("url_status"),
            "threat": body.get("threat"), "date_added": body.get("date_added"),
            "reference": body.get("urlhaus_reference"),
            "message": f"URL is listed by URLhaus ({body.get('url_status') or 'status unknown'}).",
        }
    except requests.RequestException as exc:
        return {"provider": "URLhaus", **_request_error(exc)}
    except (ValueError, TypeError, KeyError) as exc:
        return {"provider": "URLhaus", **_request_error(exc)}


def lookup_urlhaus_host(host: str) -> dict:
    auth_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    if not auth_key:
        return {"provider": "URLhaus", "status": "not_configured", "message": "Set URLHAUS_AUTH_KEY in .env to enable this lookup."}
    try:
        response = requests.post(
            "https://urlhaus-api.abuse.ch/v1/host/",
            data={"host": host}, headers={"Auth-Key": auth_key, "User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        if response.status_code == 429:
            return {"provider": "URLhaus", "status": "rate_limited", "message": "Provider rate limit reached."}
        response.raise_for_status()
        body = response.json()
        status = body.get("query_status")
        if status == "no_results":
            return {"provider": "URLhaus", "status": "no_report", "message": "No URLhaus malware-distribution record found for this host."}
        if status != "ok":
            return {"provider": "URLhaus", "status": "unavailable", "message": f"URLhaus query status: {status or 'unknown'}."}
        return {
            "provider": "URLhaus", "status": "listed",
            "url_count": body.get("url_count"), "first_seen": body.get("firstseen"),
            "reference": body.get("urlhaus_reference"),
            "message": f"Host is associated with {body.get('url_count', 'one or more')} URLhaus record(s).",
        }
    except requests.RequestException as exc:
        return {"provider": "URLhaus", **_request_error(exc)}
    except (ValueError, TypeError, KeyError) as exc:
        return {"provider": "URLhaus", **_request_error(exc)}


def enrich_domain(domain: str, include_vt: bool = True, include_urlhaus: bool = True) -> dict:
    results = []
    if not domain:
        return {"checked": False, "results": [], "known_bad": False, "notice": "No valid domain was available."}
    if include_vt:
        results.append(lookup_virustotal_domain(domain))
    if include_urlhaus:
        results.append(lookup_urlhaus_host(domain))
    known_bad = any(r.get("status") == "listed" or (r.get("status") == "reported" and (r.get("malicious", 0) > 0 or r.get("suspicious", 0) > 0)) for r in results)
    return {"checked": True, "results": results, "known_bad": known_bad,
            "notice": "External reputation queries disclose this domain to the configured providers."}


def enrich_url(url: str, hostname: str, include_vt: bool = True, include_urlhaus: bool = True) -> dict:
    """Lookup an indicator only after the user explicitly opts in.

    VirusTotal notes that queried indicators may be added to its dataset. Never
    call this on private, signed, token-bearing or otherwise confidential URLs.
    """
    results = []
    if include_vt:
        results.append(lookup_virustotal_url(url))
        if hostname:
            results.append(lookup_virustotal_domain(hostname))
    if include_urlhaus:
        results.append(lookup_urlhaus_url(url))
        if hostname:
            results.append(lookup_urlhaus_host(hostname))
    known_bad = any(r.get("status") == "listed" or (r.get("status") == "reported" and (r.get("malicious", 0) > 0 or r.get("suspicious", 0) > 0)) for r in results)
    return {"checked": True, "results": results, "known_bad": known_bad,
            "notice": "External reputation queries share the submitted URL/domain with selected providers. Use only public indicators you are permitted to disclose."}


def lookup_file_hash(sha256: str) -> dict:
    api_key = os.getenv("VT_API_KEY", "").strip()
    if not api_key:
        return {"provider": "VirusTotal", "status": "not_configured", "message": "Set VT_API_KEY to enable hash reputation lookups."}
    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": api_key, "Accept": "application/json", "User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        if response.status_code == 404:
            return {"provider": "VirusTotal", "status": "no_report", "message": "No file-hash report found."}
        if response.status_code == 429:
            return {"provider": "VirusTotal", "status": "rate_limited", "message": "Provider rate limit reached."}
        response.raise_for_status()
        attrs = response.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {}) or {}
        mal = int(stats.get("malicious", 0) or 0)
        sus = int(stats.get("suspicious", 0) or 0)
        return {"provider": "VirusTotal", "status": "reported", "malicious": mal,
                "suspicious": sus, "harmless": int(stats.get("harmless", 0) or 0),
                "message": f"File hash: {mal} malicious / {sus} suspicious engine verdict(s)."}
    except requests.RequestException as exc:
        return {"provider": "VirusTotal", **_request_error(exc)}
    except (ValueError, TypeError, KeyError) as exc:
        return {"provider": "VirusTotal", **_request_error(exc)}
