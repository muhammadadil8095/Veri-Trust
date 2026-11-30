"""VeriTrust traceable disclosure: build the artifact, watermark it, sign a receipt.

Redaction strategy (and why):
- Structured / generated documents: the disclosure PDF is BUILT FROM the approved
  fields only. Excluded values are never read into the file, so there is nothing
  to un-redact. This is stronger than any "remove it afterwards" approach.
- Legacy scanned images: excluded regions are overwritten at pixel level and the
  image is re-encoded from raw pixels (no EXIF/metadata carried over).
- NOT implemented here: in-place redaction of an existing text-layer PDF. That
  needs a PDF redaction engine (e.g. PyMuPDF apply_redactions) and must be
  verified by re-extracting text; drawing black boxes does not remove text.

The receipt is Ed25519-signed by the platform. It binds the request, recipient,
released field NAMES, policy version, authenticity status, artifact hash and
validity window. It does not contain field values.
"""

import hashlib
import io
import json
from datetime import datetime

import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PIL import Image
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

CLAIM_TYPES = {"issuer_signed", "zk_proven", "platform_derived", "extracted_unverified"}


# ------------------------------------------------------------ receipts ---

def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def issue_receipt(signing_key, *, receipt_number, request_id, recipient_id,
                  released_fields, policy_version, authenticity_status,
                  artifact_sha256, issued_at, expires_at, claim_types=None):
    if issued_at.tzinfo is None or expires_at.tzinfo is None:
        raise ValueError("timestamps must be timezone-aware")
    if expires_at <= issued_at:
        raise ValueError("expires_at must be after issued_at")
    claim_types = dict(claim_types or {})
    unknown = set(claim_types.values()) - CLAIM_TYPES
    if unknown:
        raise ValueError(f"unknown claim types: {sorted(unknown)}")
    body = {
        "receipt_number": receipt_number,
        "request_id": request_id,
        "recipient_id": recipient_id,
        "released_fields": sorted(released_fields),
        "claim_types": {f: claim_types.get(f, "extracted_unverified")
                        for f in sorted(released_fields)},
        "policy_version": policy_version,
        "authenticity_status": authenticity_status,
        "artifact_sha256": artifact_sha256,
        "issued_at": issued_at.isoformat(),
        "expires_at": expires_at.isoformat(),
    }
    return {"body": body, "signature": signing_key.sign(_canonical(body)).hex()}


def verify_receipt(public_key, receipt, artifact_bytes=None, now=None):
    """Return {"valid": bool, "reason": str}. Checks signature, hash, expiry."""
    try:
        public_key.verify(bytes.fromhex(receipt["signature"]),
                          _canonical(receipt["body"]))
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return {"valid": False, "reason": "BAD_SIGNATURE"}
    body = receipt["body"]
    if artifact_bytes is not None and sha256_hex(artifact_bytes) != body["artifact_sha256"]:
        return {"valid": False, "reason": "ARTIFACT_MODIFIED"}
    if now is not None and now >= datetime.fromisoformat(body["expires_at"]):
        return {"valid": False, "reason": "RECEIPT_EXPIRED"}
    return {"valid": True, "reason": "OK"}


# --------------------------------------------------- disclosure artifact --

def assemble_released_values(document_values, authorization):
    """The single choke point: only authorized fields ever leave this function."""
    if not authorization.get("authorized"):
        raise PermissionError(f"disclosure not authorized: {authorization.get('reason_code')}")
    missing = [f for f in authorization["release_fields"] if f not in document_values]
    if missing:
        raise KeyError(f"authorized fields missing from document: {missing}")
    return {f: document_values[f] for f in authorization["release_fields"]}


def build_disclosure_pdf(released_values, *, receipt_number, recipient_label,
                         issued_at, authenticity_status, claim_types=None):
    """Return PDF bytes containing ONLY `released_values`, visibly watermarked."""
    claim_types = claim_types or {}
    stamp = (f"Disclosed to {recipient_label} | Receipt {receipt_number} | "
             f"{issued_at.strftime('%Y-%m-%d %H:%M UTC')}")
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4, pageCompression=0, invariant=1)
    c.setTitle(f"VeriTrust disclosure {receipt_number}")
    c.setAuthor("VeriTrust")
    c.setSubject(f"receipt:{receipt_number}")   # weak marker: trivially strippable
    width, height = A4

    c.saveState()                                # visible tiled watermark
    c.setFillColorRGB(0.86, 0.86, 0.86)
    c.setFont("Helvetica", 11)
    for y in range(-int(height), int(height) * 2, 110):
        c.saveState()
        c.translate(0, y)
        c.rotate(35)
        c.drawString(0, 0, stamp)
        c.restoreState()
    c.restoreState()

    c.setFillColorRGB(0, 0, 0)
    c.setFont("Helvetica-Bold", 16)
    c.drawString(50, height - 60, "Verified disclosure")
    c.setFont("Helvetica", 10)
    c.drawString(50, height - 80, f"Authenticity status: {authenticity_status}")
    y = height - 120
    c.setFont("Helvetica", 12)
    for name in sorted(released_values):
        label = claim_types.get(name, "extracted_unverified")
        c.drawString(50, y, f"{name}: {released_values[name]}")
        c.setFont("Helvetica-Oblique", 8)
        c.drawString(60, y - 12, f"claim type: {label}")
        c.setFont("Helvetica", 12)
        y -= 34
    c.setFont("Helvetica-Oblique", 8)
    c.drawString(50, 40, "Only the fields above were approved by the document owner "
                         "for the declared purpose.")
    c.showPage()
    c.save()
    return buf.getvalue()


# ------------------------------------------------------- scan redaction ---

def redact_image_regions(image, boxes, fill=(0, 0, 0)):
    """Overwrite boxes (left, top, right, bottom) and drop all metadata.

    Rebuilt from raw pixels, so EXIF/ICC/text chunks from the source are not carried.
    """
    out = Image.fromarray(np.array(image.convert("RGB")))
    for left, top, right, bottom in boxes:
        if not (0 <= left < right <= out.width and 0 <= top < bottom <= out.height):
            raise ValueError(f"box outside image: {(left, top, right, bottom)}")
        out.paste(fill, (left, top, right, bottom))
    return out


def region_is_blank(image, box, fill=(0, 0, 0)):
    """Verification: every pixel in the box equals the fill colour."""
    region = np.asarray(image.convert("RGB").crop(box))
    return bool(np.all(region == np.array(fill, dtype=region.dtype)))


# ------------------------------------------------- forensic PDF pipeline ---

def rasterize_pdf(pdf_bytes, dpi=150):
    """Render PDF pages to PIL images with poppler's pdftoppm."""
    import glob
    import os
    import subprocess
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "in.pdf")
        with open(src, "wb") as fh:
            fh.write(pdf_bytes)
        subprocess.run(["pdftoppm", "-r", str(dpi), "-png", src, os.path.join(tmp, "pg")],
                       check=True, capture_output=True, timeout=60)
        pages = sorted(glob.glob(os.path.join(tmp, "pg*.png")))
        return [Image.open(p).convert("RGB").copy() for p in pages]


def forensic_pdf(pdf_bytes, watermark_key, receipt_number, dpi=150):
    """Rasterise, embed the invisible receipt watermark in every page, and rebuild an
    image-only PDF at high JPEG quality (the watermark survives q>=60).

    The result has no text layer, so nothing excluded can hide in it and the receiver
    gets claims through the separate verification bundle.
    """
    import watermark
    pages = [watermark.embed(p, watermark_key, receipt_number)
             for p in rasterize_pdf(pdf_bytes, dpi)]
    out = io.BytesIO()
    pages[0].save(out, "PDF", resolution=float(dpi), save_all=True,
                  append_images=pages[1:], quality=95)
    return out.getvalue()


def trace_pdf(pdf_bytes, watermark_key):
    """Recover the receipt number from a leaked forensic PDF, or None (inconclusive)."""
    import logging
    import watermark
    from pypdf import PdfReader
    logging.getLogger("pypdf").setLevel(logging.CRITICAL)   # leaked files are often malformed
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
        for page in reader.pages:
            for image in page.images:
                result = watermark.detect(Image.open(io.BytesIO(image.data)).convert("RGB"),
                                          watermark_key)
                if result["found"]:
                    return result["receipt_number"]
    except Exception:
        return None
    return None
