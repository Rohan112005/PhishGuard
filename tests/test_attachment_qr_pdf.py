import attachment_scanner
import qr_scanner
from reporting import build_pdf_report


def test_attachment_hash_and_file_signature():
    report = attachment_scanner.scan_attachment("sample.pdf", b"%PDF-1.7\n/JavaScript")
    assert len(report["sha256"]) == 64
    assert report["detected_type"] == "PDF document"
    assert "Active Content Marker" in {f["flag"] for f in report["flags"]}


def test_attachment_size_limit():
    report = attachment_scanner.scan_attachment("large.bin", b"x" * (attachment_scanner.MAX_ATTACHMENT_BYTES + 1))
    assert "8 MB" in report["error"]


def test_eicar_test_string_flag():
    report = attachment_scanner.scan_attachment("test.txt", b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE")
    assert "EICAR Test Signature" in {f["flag"] for f in report["flags"]}


def test_qr_invalid_image_returns_error():
    report = qr_scanner.scan_qr_image("invalid.png", b"not an image")
    assert report.get("error")


def test_pdf_report_is_generated():
    pdf = build_pdf_report({
        "id": 3, "scan_type": "url", "title": "https://example.com", "created_at": "2026-12-12",
        "report": {"score": 0, "verdict": "Low Risk", "flags": [], "note": "Test report."},
    })
    assert pdf.getvalue().startswith(b"%PDF-")
