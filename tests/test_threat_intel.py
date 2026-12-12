from unittest.mock import Mock
import threat_intel


def test_urlhaus_positive_lookup(monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")
    response = Mock()
    response.status_code = 200
    response.json.return_value = {"query_status": "ok", "url_status": "online", "threat": "malware_download", "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/"}
    response.raise_for_status.return_value = None
    monkeypatch.setattr(threat_intel.requests, "post", lambda *a, **kw: response)
    result = threat_intel.lookup_urlhaus_url("http://bad.example/payload")
    assert result["status"] == "listed"


def test_urlhaus_no_results_is_not_safe(monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")
    response = Mock()
    response.status_code = 200
    response.json.return_value = {"query_status": "no_results"}
    response.raise_for_status.return_value = None
    monkeypatch.setattr(threat_intel.requests, "post", lambda *a, **kw: response)
    result = threat_intel.lookup_urlhaus_url("https://example.com")
    assert result["status"] == "no_report"
    assert "not a clean" in result["message"].lower() or "not currently" in result["message"].lower()


def test_virustotal_not_configured(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    result = threat_intel.lookup_virustotal_url("https://example.com")
    assert result["status"] == "not_configured"
