import io
from pathlib import Path
import pytest

pytest.importorskip("flask")
pytest.importorskip("flask_wtf")
import app as app_module


def test_dashboard_url_email_and_pdf_routes(monkeypatch, tmp_path):
    monkeypatch.setattr(app_module, "DB_PATH", str(tmp_path / "test.sqlite3"))
    app_module.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    app_module.init_db()
    monkeypatch.setattr(app_module.email_analyzer, "check_authentication", lambda *_: {
        "spf": "no_spf_record", "dkim": [], "dmarc": "no_dmarc_record", "note": "Test DNS data."
    })
    client = app_module.app.test_client()

    home = client.get("/")
    assert home.status_code == 200

    url_response = client.post("/scan/url", data={"url": "https://example.com"})
    assert url_response.status_code == 200

    email_response = client.post("/scan/email", data={
        "sender": "sender@example.com", "subject": "Hello", "body": "Just a sample message."
    })
    assert email_response.status_code == 200

    history = client.get("/api/history")
    assert history.status_code == 200
    records = history.get_json()
    assert len(records) >= 2
    scan_id = records[0]["id"]
    pdf = client.get(f"/report/{scan_id}.pdf")
    assert pdf.status_code == 200
    assert pdf.data.startswith(b"%PDF-")


def test_eml_upload_rejects_other_extensions(monkeypatch, tmp_path):
    monkeypatch.setattr(app_module, "DB_PATH", str(tmp_path / "test.sqlite3"))
    app_module.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    app_module.init_db()
    client = app_module.app.test_client()
    response = client.post("/scan/email/upload", data={"eml_file": (io.BytesIO(b"test"), "note.txt")}, content_type="multipart/form-data")
    assert response.status_code == 200
    assert b"Only .eml files" in response.data
