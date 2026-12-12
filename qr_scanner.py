"""Decode QR codes from user-uploaded images and analyze decoded URLs locally."""
from __future__ import annotations
from io import BytesIO
from email_analyzer import _normalize_url

MAX_QR_IMAGE_BYTES = 5 * 1024 * 1024


def scan_qr_image(filename: str, data: bytes, url_check_fn=None) -> dict:
    if not data:
        return {"error": "Image is empty."}
    if len(data) > MAX_QR_IMAGE_BYTES:
        return {"error": "Image exceeds the 5 MB limit."}
    try:
        from PIL import Image
        import cv2
        import numpy as np
    except ImportError:
        return {"error": "QR scanning dependencies are unavailable. Install Pillow and opencv-python-headless."}
    try:
        image = Image.open(BytesIO(data))
        if image.format not in {"PNG", "JPEG", "WEBP", "BMP"}:
            return {"error": "Unsupported image format. Upload PNG, JPG, WEBP, or BMP."}
        if image.width > 6000 or image.height > 6000 or image.width * image.height > 20_000_000:
            return {"error": "Image dimensions exceed the safe processing limit."}
        image.verify()
        image = Image.open(BytesIO(data)).convert("RGB")
        array = cv2.cvtColor(np.array(image), cv2.COLOR_RGB2BGR)
        detector = cv2.QRCodeDetector()
        decoded = []
        try:
            ok, infos, _points, _straight = detector.detectAndDecodeMulti(array)
            if ok:
                decoded.extend([x for x in infos if x])
        except Exception:
            pass
        if not decoded:
            value, _points, _straight = detector.detectAndDecode(array)
            if value:
                decoded.append(value)
        # De-duplicate without attempting to visit QR payloads.
        decoded = list(dict.fromkeys(x.strip() for x in decoded if x.strip()))[:20]
        entries = []
        for value in decoded:
            normalized_url = _normalize_url(value)
            item = {"content": (normalized_url or value)[:2000], "type": "url" if normalized_url else "text"}
            if item["type"] == "url" and url_check_fn:
                report = url_check_fn(item["content"])
                item["url_analysis"] = {"score": report.get("score"), "verdict": report.get("verdict"), "flags": report.get("flags", [])}
            entries.append(item)
        return {"filename": filename[:180], "decoded_count": len(entries), "codes": entries,
                "note": "QR contents are decoded only. PhishGuard never opens a decoded link."}
    except Exception as exc:
        return {"error": f"Unable to process image ({type(exc).__name__})."}
