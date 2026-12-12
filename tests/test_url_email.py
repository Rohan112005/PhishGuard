from pathlib import Path

import detector
import email_analyzer


def test_registered_domain_with_multi_label_suffix():
    assert detector.registrable_domain("mail.example.co.uk") == "example.co.uk"


def test_legitimate_brand_domain_not_marked_as_impersonation():
    report = detector.analyze_url("https://www.paypal.com/signin", check_whois=False)
    assert "Brand Impersonation / Typosquatting" not in {f["flag"] for f in report["flags"]}


def test_brand_impersonation_detected_in_subdomain():
    report = detector.analyze_url("https://paypal.attacker.example", check_whois=False)
    assert "Brand Impersonation / Typosquatting" in {f["flag"] for f in report["flags"]}


def test_typosquatting_detected():
    report = detector.analyze_url("http://paypa1-login.example/verify", check_whois=False)
    assert report["score"] >= 35
    assert report["verdict"] in {"Suspicious", "High Risk"}


def test_at_symbol_obfuscation():
    report = detector.analyze_url("http://google.com@attacker.example", check_whois=False)
    assert "@ Symbol Obfuscation" in {f["flag"] for f in report["flags"]}


def test_invalid_scheme_rejected():
    assert detector.analyze_url("javascript:alert(1)", check_whois=False)["error"]


def test_eml_parser_and_embedded_links():
    path = Path(__file__).parents[1] / "sample_data" / "suspicious_sample.eml"
    email_data = email_analyzer.parse_eml(path.read_bytes())
    report = email_analyzer.analyze_email(
        email_data,
        url_check_fn=lambda url: detector.analyze_url(url, check_whois=False),
    )
    assert email_data["sender"]
    assert email_data["reply_to"]
    assert "http://paypa1-login.example/verify" in report["extracted_urls"]
    assert report["score"] >= 20


def test_reported_auth_failures_are_labeled_as_untrusted_claims(monkeypatch):
    monkeypatch.setattr(email_analyzer, "check_authentication", lambda *_: {
        "spf": "record_found", "dkim": [], "dmarc": "record_found", "note": "DNS record presence only."
    })
    report = email_analyzer.analyze_email({
        "sender": "sender@example.com", "subject": "Hello", "text": "Normal message",
        "date": "today", "message_id": "<x@example.com>",
        "authentication_results": ["mx.example; spf=fail dkim=pass dmarc=fail"],
        "received_spf": [], "dkim_signatures": [], "attachments": [],
    })
    assert "Reported SPF Failure" in {f["flag"] for f in report["flags"]}
    assert "Reported DMARC Failure" in {f["flag"] for f in report["flags"]}
    assert "may be forged" in report["reported_authentication_headers"]["warning"]
