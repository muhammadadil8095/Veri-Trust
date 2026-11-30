"""Legacy-document processing: OCR and field extraction.

OCR EXTRACTS text. It does not verify anything. Nothing in this module can
produce a verification status; authenticity.py decides that from independent
evidence (issuer signature, issuer record, trusted reference hash).

Tesseract is an optional dependency. If not installed, digital-PDF text
extraction via pypdf still works; image/scanned-PDF paths return a clear
OCR_UNAVAILABLE error instead of crashing.
"""

import hashlib
import io
import os
import re

from PIL import Image, ImageOps

ALIASES = {
    "academic_document": {
        "student_name": ("student name", "name of the student", "name"),
        "registration_number": ("registration number", "registration no", "reg no",
                                "reg. no", "usn"),
        "degree": ("degree", "programme", "program"),
        "university": ("university",),
        "college": ("college",),
        "graduation_year": ("graduation year", "year of passing", "year of graduation"),
        "percentage": ("percentage", "aggregate percentage"),
        "cgpa": ("cgpa",),
        "date_of_issue": ("date of issue", "issued on"),
    },
    "student_id_card": {
        "student_name": ("student name", "name"),
        "student_id": ("student id", "id number", "usn"),
        "college_name": ("college name", "college"),
        "department": ("department", "branch"),
        "course": ("course",),
        "valid_from": ("valid from",),
        "valid_until": ("valid until", "valid upto", "valid up to", "valid till"),
    },
}
NUMERIC_FIELDS = {"percentage", "cgpa"}
INT_FIELDS = {"graduation_year"}

# Supported image MIME signatures (magic bytes)
_MAGIC = {
    b"\xff\xd8\xff": "image/jpeg",
    b"\x89PNG\r\n\x1a\n": "image/png",
    b"%PDF": "application/pdf",
}

SUPPORTED_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg"}
MAX_PDF_PAGES = 10          # safety limit for multipage PDFs


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _detect_mime(data: bytes) -> str | None:
    """Return MIME type from magic bytes, or None if unsupported."""
    for magic, mime in _MAGIC.items():
        if data[:len(magic)] == magic:
            return mime
    return None


def _tesseract_cmd() -> str:
    """Return configured or discovered tesseract executable path."""
    # 1. Explicit env var override
    cmd = os.environ.get("TESSERACT_CMD", "")
    if cmd:
        return cmd
    # 2. Well-known Windows install path
    win_path = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
    if os.path.isfile(win_path):
        return win_path
    # 3. Fall back to PATH lookup
    return "tesseract"


def _tesseract_available() -> bool:
    """Return True if the tesseract binary can be found and executed."""
    import subprocess
    try:
        subprocess.check_output([_tesseract_cmd(), "--version"],
                                stderr=subprocess.STDOUT, timeout=5)
        return True
    except Exception:
        return False


def ocr_text(image_bytes: bytes) -> str:
    """Run Tesseract OCR on image bytes. Raises RuntimeError if unavailable."""
    try:
        import pytesseract
        pytesseract.pytesseract.tesseract_cmd = _tesseract_cmd()
        img = Image.open(io.BytesIO(image_bytes))
        img = ImageOps.exif_transpose(img)
        if img.mode not in ("RGB", "L"):
            img = img.convert("RGB")
        return pytesseract.image_to_string(img)
    except Exception as exc:
        cls = type(exc).__name__
        if "TesseractNotFound" in cls or "FileNotFoundError" in str(exc):
            raise RuntimeError(
                "Tesseract OCR binary is not installed or not in PATH. "
                "Install from https://github.com/UB-Mannheim/tesseract/wiki "
                "or set the TESSERACT_CMD environment variable to its full path."
            ) from exc
        raise


def _extract_pdf_text(pdf_bytes: bytes) -> str:
    """Extract embedded text from a digitally-generated PDF via pypdf."""
    try:
        import pypdf
    except ImportError:
        return ""
    text_parts = []
    try:
        reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
        # Respect MAX_PDF_PAGES
        for page in reader.pages[:MAX_PDF_PAGES]:
            try:
                text_parts.append(page.extract_text() or "")
            except Exception:
                pass
    except Exception:
        return ""
    return "\n".join(text_parts)


def _ocr_pdf_pages(pdf_bytes: bytes) -> str:
    """Render PDF pages as images and OCR each one (for scanned PDFs)."""
    # Try pdf2image first; fall back to Pillow's PDF support
    text_parts = []
    try:
        from pdf2image import convert_from_bytes
        images = convert_from_bytes(pdf_bytes, first_page=1,
                                    last_page=MAX_PDF_PAGES, dpi=200)
        for img in images:
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            try:
                text_parts.append(ocr_text(buf.getvalue()))
            except RuntimeError:
                raise
            except Exception:
                pass
        return "\n".join(text_parts)
    except ImportError:
        pass
    # Pillow can open the first page of a PDF when poppler is available
    try:
        img = Image.open(io.BytesIO(pdf_bytes))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return ocr_text(buf.getvalue())
    except RuntimeError:
        raise
    except Exception:
        return ""


def _clean_number(text):
    m = re.search(r"\d+(?:\.\d+)?", text.replace(",", "."))
    return float(m.group()) if m else None


def parse_fields(text, document_type):
    """Parse 'Label: value' lines into canonical fields.

    Returns {"fields": {...}, "unparsed_lines": [...]}. Unrecognised lines are
    reported, never guessed at.
    """
    aliases = ALIASES[document_type]
    lookup = {a: field for field, names in aliases.items() for a in names}
    fields, unparsed = {}, []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if ":" not in line:
            unparsed.append(line)
            continue
        label, value = (p.strip() for p in line.split(":", 1))
        field = lookup.get(label.lower().rstrip("."))
        if field is None or not value:
            unparsed.append(line)
            continue
        if field in NUMERIC_FIELDS:
            number = _clean_number(value)
            if number is None:
                unparsed.append(line)
                continue
            fields[field] = number
        elif field in INT_FIELDS:
            m = re.search(r"\d{4}", value)
            if not m:
                unparsed.append(line)
                continue
            fields[field] = int(m.group())
        else:
            fields.setdefault(field, value)   # first occurrence wins
    return {"fields": fields, "unparsed_lines": unparsed}


def process_scan(file_bytes: bytes, document_type: str) -> dict:
    """OCR + parse + fingerprint a legacy scanned document or PDF.

    Returns a dict with keys: fields, unparsed_lines, file_sha256,
    extraction_method, ocr_available.

    Raises:
        ValueError  — unsupported file format or corrupt file
        RuntimeError — Tesseract unavailable (image/scanned-PDF path)
    """
    if not file_bytes:
        raise ValueError("Empty file")

    mime = _detect_mime(file_bytes)
    if mime is None:
        raise ValueError(
            "Unsupported file format. Accepted: PDF, PNG, JPG/JPEG."
        )

    fingerprint = sha256_hex(file_bytes)
    ocr_avail = _tesseract_available()

    if mime == "application/pdf":
        # Try digital-text extraction first (no Tesseract needed)
        pdf_text = _extract_pdf_text(file_bytes)
        if pdf_text.strip():
            parsed = parse_fields(pdf_text, document_type)
            return {**parsed, "file_sha256": fingerprint,
                    "extraction_method": "pdf_text", "ocr_available": ocr_avail}
        # Scanned PDF — needs OCR
        if not ocr_avail:
            raise RuntimeError(
                "This PDF appears to be a scanned document with no embedded text. "
                "Tesseract OCR is required to process it but is not installed. "
                "Install Tesseract and set TESSERACT_CMD if needed, or upload "
                "a digitally-generated PDF or image file."
            )
        pdf_ocr_text = _ocr_pdf_pages(file_bytes)
        parsed = parse_fields(pdf_ocr_text, document_type)
        return {**parsed, "file_sha256": fingerprint,
                "extraction_method": "pdf_ocr", "ocr_available": ocr_avail}

    # Image file (JPEG / PNG)
    try:
        img = Image.open(io.BytesIO(file_bytes))
        img.verify()
    except Exception as exc:
        raise ValueError(f"Corrupt or unreadable image: {exc}") from exc

    if not ocr_avail:
        raise RuntimeError(
            "Tesseract OCR is not installed or not in PATH. "
            "Install from https://github.com/UB-Mannheim/tesseract/wiki "
            "or set the TESSERACT_CMD environment variable. "
            "Alternatively, upload a digitally-generated PDF to use text extraction."
        )

    text = ocr_text(file_bytes)
    parsed = parse_fields(text, document_type)
    return {**parsed, "file_sha256": fingerprint,
            "extraction_method": "image_ocr", "ocr_available": ocr_avail}
