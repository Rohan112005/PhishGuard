"""PhishGuard Flask app: URLs, email, threat intel, attachments, QR, dashboard and PDF."""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from functools import wraps
from io import BytesIO

from dotenv import load_dotenv
from flask import Flask, abort, flash, g, jsonify, redirect, render_template, request, send_file, url_for
from flask_wtf.csrf import CSRFProtect
from werkzeug.utils import secure_filename

import detector
import email_analyzer
import attachment_scanner
import qr_scanner
import threat_intel
from reporting import build_pdf_report

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
os.makedirs(INSTANCE_DIR, exist_ok=True)
DB_PATH = os.getenv("DATABASE_PATH", os.path.join(INSTANCE_DIR, "phishguard.sqlite3"))
MAX_UPLOAD_BYTES = 10 * 1024 * 1024

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.getenv("SECRET_KEY", "local-dev-key-change-before-deployment"),
    MAX_CONTENT_LENGTH=12 * 1024 * 1024,
    WTF_CSRF_ENABLED=os.getenv("WTF_CSRF_ENABLED", "true").lower() not in {"0", "false", "no"},
)
csrf = CSRFProtect(app)


@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Cache-Control", "no-store")
    return response


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    with sqlite3.connect(DB_PATH) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT NOT NULL,
            title TEXT NOT NULL,
            score INTEGER NOT NULL,
            verdict TEXT NOT NULL,
            report_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_scans_type ON scans(scan_type)")


def json_safe(value):
    if isinstance(value, (bytes, bytearray)):
        return f"[binary content: {len(value)} bytes omitted]"
    raise TypeError(f"Cannot serialize {type(value).__name__}")


def store_scan(scan_type: str, title: str, report: dict) -> int:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with get_db() as db:
        cur = db.execute(
            "INSERT INTO scans (scan_type,title,score,verdict,report_json,created_at) VALUES (?,?,?,?,?,?)",
            (scan_type, (title or scan_type)[:250], int(report.get("score", 0)),
             str(report.get("verdict", "Not Analyzed"))[:40],
             json.dumps(report, ensure_ascii=False, default=json_safe), now),
        )
        db.commit()
        return int(cur.lastrowid)


def recent_scans(limit=12):
    rows = get_db().execute(
        "SELECT id,scan_type,title,score,verdict,created_at FROM scans ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [dict(row) for row in rows]


def get_scan(scan_id: int):
    row = get_db().execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        return None
    result = dict(row)
    result["report"] = json.loads(result.pop("report_json"))
    return result


def dashboard_stats():
    rows = get_db().execute("SELECT scan_type, verdict, COUNT(*) AS n FROM scans GROUP BY scan_type, verdict").fetchall()
    risk = {"Low Risk": 0, "Suspicious": 0, "High Risk": 0, "Not Analyzed": 0}
    types = {"URL": 0, "Email": 0, "Attachment": 0, "QR": 0}
    for row in rows:
        risk[row["verdict"] if row["verdict"] in risk else "Not Analyzed"] += row["n"]
        key = {"url": "URL", "email": "Email", "attachment": "Attachment", "qr": "QR"}.get(row["scan_type"])
        if key:
            types[key] += row["n"]
    total = sum(types.values())
    return {"risk_counts": risk, "type_counts": types, "total": total}


def _apply_intel_to_report(report: dict, intel: dict):
    report["threat_intelligence"] = intel
    if intel.get("known_bad"):
        report.setdefault("flags", []).append({
            "flag": "Threat Intelligence Match", "points": 70,
            "detail": "At least one configured reputation provider returned a positive listing or malicious/suspicious verdict. Review provider evidence.",
            "category": "Threat Intelligence",
        })
        report["score"] = min(100, sum(int(f.get("points", 0)) for f in report.get("flags", [])))
        report["verdict"] = "High Risk" if report["score"] >= 50 else "Suspicious" if report["score"] >= 20 else "Low Risk"


def _local_url_report(url: str):
    return detector.analyze_url(url, check_whois=False)


def _external_enabled() -> bool:
    # The form's explicit checkbox is required for every external query.
    return request.form.get("check_external") == "yes"


def _enrich_url_if_requested(report: dict, url: str, enabled: bool):
    if not enabled or report.get("error"):
        return report
    host = report.get("hostname") or ""
    intel = threat_intel.enrich_url(url, host)
    _apply_intel_to_report(report, intel)
    return report


def _scan_email_attachments(email_data: dict, external: bool) -> list[dict]:
    results = []
    for attachment in (email_data.get("attachments") or [])[:10]:
        data = attachment.get("data") or b""
        result = attachment_scanner.scan_attachment(attachment.get("filename", "attachment"), data)
        if external and result.get("sha256"):
            result["threat_intelligence"] = threat_intel.lookup_file_hash(result["sha256"])
            ti = result["threat_intelligence"]
            if ti.get("status") == "reported" and (ti.get("malicious", 0) or ti.get("suspicious", 0)):
                result["flags"].append({"flag": "VirusTotal File Hash Match", "points": 70,
                                        "detail": ti.get("message", "File hash reputation indicates risk.")})
                result["score"] = min(100, sum(x["points"] for x in result["flags"]))
                result["verdict"] = "High Risk" if result["score"] >= 50 else "Suspicious" if result["score"] >= 20 else "Low Risk"
        results.append(result)
    return results


def _analyze_email(email_data: dict, external: bool) -> dict:
    report = email_analyzer.analyze_email(email_data, url_check_fn=_local_url_report)
    attachment_results = _scan_email_attachments(email_data, external)
    report["attachments"] = [{k: v for k, v in item.items() if k not in {"raw_data"}} for item in attachment_results]
    # Attachment flags contribute to an email's risk; a missing scanner is unknown, not clean.
    for item in attachment_results:
        for flag in item.get("flags", []):
            points = int(flag.get("points", 0))
            if flag.get("flag") in {"Potentially Risky File Type", "File Extension / Signature Mismatch", "Archive Contains Risky Extensions", "Unusual Archive Expansion Ratio"}:
                points = min(30, points)
            if points:
                report["flags"].append({"flag": f"Attachment: {flag['flag']}", "points": points,
                                        "detail": f"{item.get('filename', 'Attachment')}: {flag.get('detail', '')}",
                                        "category": "Attachment Analysis"})
    # Optionally check up to five extracted links against external providers.
    intel_results = []
    if external:
        for domain in dict.fromkeys([report.get("sender_domain"), report.get("reply_to_domain")]):
            if domain:
                intel = threat_intel.enrich_domain(domain)
                intel_results.append({"indicator": domain, "results": intel.get("results", []), "known_bad": intel.get("known_bad", False)})
                if intel.get("known_bad"):
                    report["flags"].append({"flag": "Threat Intelligence Match — Email Domain", "points": 70,
                                            "detail": f"Threat intelligence returned a positive match for {domain}.",
                                            "category": "Threat Intelligence"})
        for url in report.get("extracted_urls", [])[:3]:
            local = _local_url_report(url)
            intel = threat_intel.enrich_url(url, local.get("hostname") or "")
            intel_results.append({"indicator": url, "results": intel.get("results", []), "known_bad": intel.get("known_bad", False)})
            if intel.get("known_bad"):
                report["flags"].append({"flag": "Known Malicious Embedded Link", "points": 70,
                                        "detail": f"Threat intelligence returned a positive match for {url}.",
                                        "category": "Threat Intelligence"})
    if external:
        report["threat_intelligence"] = {
            "checked": True, "known_bad": any(x.get("known_bad") for x in intel_results),
            "results": intel_results,
            "notice": "External reputation queries share submitted indicators with selected providers. Do not use private or token-bearing URLs.",
        }
    report["score"] = min(100, sum(int(f.get("points", 0)) for f in report.get("flags", [])))
    report["verdict"] = "High Risk" if report["score"] >= 50 else "Suspicious" if report["score"] >= 20 else "Low Risk"
    report["attachment_scans"] = len(attachment_results)
    return report


def _load_pasted_email() -> dict:
    raw = request.form.get("raw_email", "").strip()
    if raw:
        return email_analyzer.parse_eml(raw.encode("utf-8", errors="replace"))
    sender = request.form.get("sender", "").strip()
    reply_to = request.form.get("reply_to", "").strip()
    subject = request.form.get("subject", "").strip()
    body = request.form.get("body", "")
    auth_results = request.form.get("authentication_results", "").strip()
    return {
        "sender": sender, "reply_to": reply_to, "return_path": "", "subject": subject,
        "date": "", "message_id": "", "authentication_results": [auth_results] if auth_results else [],
        "received_spf": [], "dkim_signatures": [], "text": body, "html": "", "attachments": [],
    }


def _render_dashboard(result=None, result_id=None, result_title=None):
    return render_template("index.html", history=recent_scans(), stats=dashboard_stats(),
                           result=result, result_id=result_id, result_title=result_title)


@app.route("/", methods=["GET"])
def index():
    return _render_dashboard()


@app.route("/scan", methods=["POST"])
@app.route("/scan/url", methods=["POST"])
def scan_url():
    url = request.form.get("url", "").strip()
    report = detector.analyze_url(url)
    _enrich_url_if_requested(report, url, _external_enabled())
    scan_id = None if report.get("error") else store_scan("url", url or "URL scan", report)
    return _render_dashboard(report, scan_id, "URL analysis")


@app.route("/scan/email", methods=["POST"])
def scan_email_paste():
    try:
        email_data = _load_pasted_email()
        report = _analyze_email(email_data, _external_enabled())
        title = report.get("subject") or report.get("sender") or "Pasted email"
        scan_id = store_scan("email", title, report)
        return _render_dashboard(report, scan_id, "Email analysis")
    except ValueError as exc:
        return _render_dashboard({"error": str(exc), "scan_type": "email"}, None, "Email analysis")


@app.route("/scan/email/upload", methods=["POST"])
def scan_email_upload():
    upload = request.files.get("eml_file")
    if not upload or not upload.filename:
        return _render_dashboard({"error": "Choose an .eml file to upload."}, None, "Email analysis")
    filename = secure_filename(upload.filename)
    if not filename.lower().endswith(".eml"):
        return _render_dashboard({"error": "Only .eml files are supported for email uploads."}, None, "Email analysis")
    raw = upload.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        return _render_dashboard({"error": "The .eml file exceeds the 10 MB limit."}, None, "Email analysis")
    try:
        email_data = email_analyzer.parse_eml(raw)
        report = _analyze_email(email_data, _external_enabled())
        title = report.get("subject") or report.get("sender") or filename
        scan_id = store_scan("email", title, report)
        return _render_dashboard(report, scan_id, "Email analysis")
    except ValueError as exc:
        return _render_dashboard({"error": str(exc)}, None, "Email analysis")


@app.route("/scan/attachment", methods=["POST"])
def scan_attachment_route():
    upload = request.files.get("attachment")
    if not upload or not upload.filename:
        return _render_dashboard({"error": "Choose an attachment to scan."}, None, "Attachment analysis")
    filename = secure_filename(upload.filename) or "uploaded-file"
    data = upload.read(attachment_scanner.MAX_ATTACHMENT_BYTES + 1)
    report = attachment_scanner.scan_attachment(filename, data)
    if report.get("sha256") and _external_enabled():
        intel = threat_intel.lookup_file_hash(report["sha256"])
        report["threat_intelligence"] = intel
        if intel.get("status") == "reported" and (intel.get("malicious", 0) or intel.get("suspicious", 0)):
            report["flags"].append({"flag": "VirusTotal File Hash Match", "points": 70,
                                    "detail": intel.get("message", "File hash reputation indicates risk.")})
            report["score"] = min(100, sum(x["points"] for x in report["flags"]))
            report["verdict"] = "High Risk" if report["score"] >= 50 else "Suspicious"
    scan_id = None if report.get("error") else store_scan("attachment", filename, report)
    return _render_dashboard(report, scan_id, "Attachment analysis")


@app.route("/scan/qr", methods=["POST"])
def scan_qr_route():
    upload = request.files.get("qr_image")
    if not upload or not upload.filename:
        return _render_dashboard({"error": "Choose a QR-code image."}, None, "QR analysis")
    filename = secure_filename(upload.filename) or "qr-image"
    data = upload.read(qr_scanner.MAX_QR_IMAGE_BYTES + 1)
    report = qr_scanner.scan_qr_image(filename, data, url_check_fn=_local_url_report)
    known_bad = False
    if report.get("codes") and _external_enabled():
        for code in report["codes"][:5]:
            if code.get("type") == "url":
                local = _local_url_report(code["content"])
                code["threat_intelligence"] = threat_intel.enrich_url(code["content"], local.get("hostname") or "")
                known_bad = known_bad or bool(code["threat_intelligence"].get("known_bad"))
    risk_scores = [x.get("url_analysis", {}).get("score", 0) for x in report.get("codes", [])]
    report["score"] = max(risk_scores, default=0)
    if not report.get("codes"):
        report["verdict"] = "Not Analyzed"
        report["note"] = "No QR code could be decoded from this image. No safety conclusion can be made."
    if known_bad:
        report["flags"] = [{"flag": "Threat Intelligence Match", "points": 70,
                            "detail": "At least one decoded URL has a positive external reputation match.",
                            "category": "Threat Intelligence"}]
        report["score"] = max(report["score"], 70)
    if report.get("codes"):
        report["verdict"] = "High Risk" if report["score"] >= 50 else "Suspicious" if report["score"] >= 20 else "Low Risk"
    scan_id = None if report.get("error") else store_scan("qr", filename, report)
    return _render_dashboard(report, scan_id, "QR analysis")


@app.route("/report/<int:scan_id>.pdf", methods=["GET"])
def download_report(scan_id):
    scan = get_scan(scan_id)
    if not scan:
        abort(404)
    pdf = build_pdf_report(scan)
    return send_file(pdf, mimetype="application/pdf", as_attachment=True,
                     download_name=f"phishguard-report-{scan_id}.pdf")


@app.route("/api/history", methods=["GET"])
def api_history():
    return jsonify(recent_scans(50))


@app.route("/api/scan/<int:scan_id>", methods=["GET"])
def api_scan(scan_id):
    scan = get_scan(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found."}), 404
    return jsonify(scan)


@app.errorhandler(413)
def too_large(_error):
    return _render_dashboard({"error": "Upload is too large. The request limit is 12 MB."}, None, "Upload error"), 413


@app.errorhandler(400)
def bad_request(_error):
    # Also handles invalid CSRF token submissions with a user-friendly message.
    return _render_dashboard({"error": "The request could not be validated. Refresh the page and try again."}, None, "Request error"), 400


init_db()

if __name__ == "__main__":
    host = os.getenv("FLASK_HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5000"))
    app.run(host=host, port=port, debug=False)
