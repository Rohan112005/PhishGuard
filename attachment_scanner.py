"""Defensive attachment triage without executing or extracting uploaded files."""
from __future__ import annotations

import hashlib
import mimetypes
import os
import re
import socket
import struct
import zipfile
from io import BytesIO

MAX_ATTACHMENT_BYTES = 8 * 1024 * 1024
RISKY_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".jar", ".lnk", ".iso",
    ".img", ".one", ".xlsm", ".docm", ".pptm", ".xlam", ".html", ".htm", ".svg",
}
EXPECTED_MAGIC = {
    ".pdf": (b"%PDF-",), ".exe": (b"MZ",), ".dll": (b"MZ",), ".scr": (b"MZ",),
    ".png": (b"\x89PNG\r\n\x1a\n",), ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",), ".gif": (b"GIF87a", b"GIF89a"),
    ".zip": (b"PK\x03\x04",), ".docx": (b"PK\x03\x04",),
    ".xlsx": (b"PK\x03\x04",), ".pptx": (b"PK\x03\x04",),
}
MAGIC = [
    (b"MZ", "Windows PE executable"), (b"\x7fELF", "ELF executable"),
    (b"%PDF-", "PDF document"), (b"PK\x03\x04", "ZIP-based file/container"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound document"),
    (b"\x1f\x8b", "Gzip archive"),
]


def _clamav_scan(data: bytes) -> dict:
    host = os.getenv("CLAMAV_HOST", "").strip()
    port_text = os.getenv("CLAMAV_PORT", "3310").strip()
    if not host:
        return {"status": "not_configured", "message": "ClamAV is not configured. Configure CLAMAV_HOST or use the supplied Docker Compose setup."}
    try:
        port = int(port_text)
        with socket.create_connection((host, port), timeout=5) as sock:
            sock.settimeout(20)
            sock.sendall(b"zINSTREAM\0")
            chunk_size = 64 * 1024
            for start in range(0, len(data), chunk_size):
                chunk = data[start:start + chunk_size]
                sock.sendall(struct.pack("!I", len(chunk)) + chunk)
            sock.sendall(struct.pack("!I", 0))
            chunks = []
            while True:
                try:
                    block = sock.recv(4096)
                except socket.timeout:
                    break
                if not block:
                    break
                chunks.append(block)
                if sum(map(len, chunks)) > 16_384:
                    break
        response = b"".join(chunks).decode("utf-8", errors="replace").strip("\0\r\n ")
        if " FOUND" in response:
            return {"status": "infected", "message": response[:500]}
        if response.endswith(" OK") or "stream: OK" in response:
            return {"status": "clean_by_clamav", "message": "ClamAV did not detect a signature in this file. This is not proof of safety."}
        if "ERROR" in response or not response:
            return {"status": "error", "message": response[:500] or "ClamAV returned no response."}
        return {"status": "unknown", "message": response[:500]}
    except (OSError, ValueError) as exc:
        return {"status": "unavailable", "message": f"ClamAV scan unavailable ({type(exc).__name__})."}


def _yara_scan(data: bytes) -> dict:
    try:
        import yara
    except ImportError:
        return {"status": "not_installed", "matches": [], "message": "Optional yara-python package is not installed."}
    rules_dir = os.path.join(os.path.dirname(__file__), "yara_rules")
    rule_files = {f"rule_{i}": os.path.join(rules_dir, n) for i, n in enumerate(os.listdir(rules_dir)) if n.endswith((".yar", ".yara"))} if os.path.isdir(rules_dir) else {}
    if not rule_files:
        return {"status": "no_rules", "matches": [], "message": "No YARA rules are configured."}
    try:
        rules = yara.compile(filepaths=rule_files)
        matches = [m.rule for m in rules.match(data=data, timeout=3)]
        return {"status": "matched" if matches else "no_match", "matches": matches,
                "message": "YARA matched: " + ", ".join(matches) if matches else "No configured YARA rules matched."}
    except Exception as exc:
        return {"status": "error", "matches": [], "message": f"YARA scan error ({type(exc).__name__})."}


def scan_attachment(filename: str, data: bytes, run_clamav: bool = True, run_yara: bool = True) -> dict:
    if not data:
        return {"filename": (filename or "unnamed")[:180], "error": "File is empty.", "score": 0, "verdict": "Not Analyzed"}
    if len(data) > MAX_ATTACHMENT_BYTES:
        return {"filename": (filename or "unnamed")[:180], "error": "File exceeds the 8 MB limit.", "score": 0, "verdict": "Not Analyzed"}
    name = os.path.basename(filename or "unnamed-attachment")[:180]
    ext = os.path.splitext(name.lower())[1]
    sha256 = hashlib.sha256(data).hexdigest()
    declared_mime, _ = mimetypes.guess_type(name)
    detected_type = "Unknown / unrecognized"
    for magic, label in MAGIC:
        if data.startswith(magic):
            detected_type = label
            break
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        detected_type = "PNG image"
    elif data.startswith(b"\xff\xd8\xff"):
        detected_type = "JPEG image"
    elif data.startswith((b"GIF87a", b"GIF89a")):
        detected_type = "GIF image"
    elif data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        detected_type = "WebP image"

    flags = []
    if ext in RISKY_EXTENSIONS:
        flags.append({"flag": "Potentially Risky File Type", "points": 20,
                      "detail": f"The filename extension '{ext}' can be used for executable or active content. Extension alone is not proof of malware."})
    expected = EXPECTED_MAGIC.get(ext)
    if expected and not any(data.startswith(prefix) for prefix in expected):
        flags.append({"flag": "File Extension / Signature Mismatch", "points": 20,
                      "detail": f"The file content does not match the usual signature for '{ext}'. This can indicate mislabeling or concealment."})
    if ext in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx"}:
        if re.search(rb"/JavaScript|/JS\b|/OpenAction|/Launch|AutoOpen|Document_Open", data[:2_000_000], re.I):
            flags.append({"flag": "Active Content Marker", "points": 20,
                          "detail": "Static marker associated with scripts or automatic actions was found. Manual review is needed."})
    if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in data:
        flags.append({"flag": "EICAR Test Signature", "points": 100,
                      "detail": "The file contains the standard antivirus test string (not a real malware sample)."})
    # Inspect archive metadata only; do not extract archive contents.
    if data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(BytesIO(data)) as archive:
                infos = archive.infolist()[:1000]
                suspicious_names = [i.filename for i in infos if os.path.splitext(i.filename.lower())[1] in RISKY_EXTENSIONS]
                if suspicious_names:
                    flags.append({"flag": "Archive Contains Risky Extensions", "points": 15,
                                  "detail": f"Archive includes {len(suspicious_names)} entry name(s) with executable or active-content extensions."})
                if any(i.file_size > 50_000_000 or (i.compress_size and i.file_size / i.compress_size > 200) for i in infos):
                    flags.append({"flag": "Unusual Archive Expansion Ratio", "points": 15,
                                  "detail": "Archive metadata indicates a very large or highly compressed entry. Contents were not extracted."})
        except (zipfile.BadZipFile, OSError, RuntimeError):
            flags.append({"flag": "Malformed Archive", "points": 10,
                          "detail": "The file begins with a ZIP signature but its central directory could not be parsed."})

    clamav = _clamav_scan(data) if run_clamav else {"status": "skipped", "message": "ClamAV scan skipped."}
    yara = _yara_scan(data) if run_yara else {"status": "skipped", "matches": [], "message": "YARA scan skipped."}
    if clamav.get("status") == "infected":
        flags.append({"flag": "ClamAV Detection", "points": 100, "detail": clamav.get("message", "ClamAV detected a threat.")})
    if yara.get("status") == "matched":
        flags.append({"flag": "YARA Rule Match", "points": 60, "detail": yara.get("message", "YARA rule matched.")})

    score = min(100, sum(x["points"] for x in flags))
    verdict = "High Risk" if score >= 50 else "Suspicious" if score >= 20 else "Low Risk"
    return {
        "filename": name, "size_bytes": len(data), "sha256": sha256,
        "declared_mime": declared_mime or "unknown", "detected_type": detected_type,
        "flags": flags, "score": score, "verdict": verdict,
        "clamav": clamav, "yara": yara,
        "note": "Static triage only. File content was not executed or extracted. A clean result does not guarantee safety.",
    }
