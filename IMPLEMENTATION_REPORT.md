# VeriTrust — Implementation Report

## 1. Summary of Changes

### A. Design System & Glassmorphism UI (`#0A0E17` / `#DCE3EE` / `#45F0AE` + Geist)
- **`static/veritrust-design-tokens.css`** & **`portal_static/veritrust-design-tokens.css`**:
  - Replaced the legacy violet/obsidian palette with the mandatory VeriTrust tokens: `--primary: #0A0E17`, `--secondary: #DCE3EE`, `--accent: #45F0AE`, semantic colors (`--success: #45F0AE`, `--warning: #F4C66A`, `--danger: #F08091`, `--info: #82B8F8`), and radius scale (`10px`, `16px`, `22px`, `28px`).
  - Integrated **Geist** and **Geist Mono** typography (`--vt-family-display`, `--vt-family-ui`, `--vt-family-mono`).
  - Retained the warm ivory (`#F5F1EC`) light theme with high-contrast charcoal typography.
- **`static/vt-shell.css`**, **`portal_static/vt-shell.css`**, **`static/style.css`**:
  - Updated frosted glass surfaces (`backdrop-filter: blur(24px) saturate(145%)`), subtle borders (`rgba(220, 227, 238, 0.14)`), inner highlights, accent glows, and button/badge states to use the new `#45F0AE` accent and `#0A0E17`/`#DCE3EE` tokens.
- **`static/index.html`**, **`portal_static/index.html`**, **`static/app.js`**:
  - Updated header and seal SVG brand marks to `#45F0AE` / `#DCE3EE` and cleaned up Google Fonts links to use Geist.

### B. Document Upload & OCR Extraction Pipeline
- **`documentProcessor.py`**:
  - Added magic-byte file signature validation (`_detect_mime`) supporting **PDF** (`%PDF`), **PNG** (`\x89PNG`), and **JPEG** (`\xff\xd8\xff`).
  - Added **digital PDF text extraction** (`_extract_pdf_text` via `pypdf`) so digitally generated PDFs extract fields without requiring Tesseract.
  - Added **scanned PDF fallback** (`_ocr_pdf_pages`) up to `MAX_PDF_PAGES = 10`.
  - Added EXIF orientation correction (`ImageOps.exif_transpose`) and color-mode normalization (`RGB`/`L`) before OCR in `ocr_text()`.
  - Added Tesseract discovery (`TESSERACT_CMD` env var, `C:\Program Files\Tesseract-OCR\tesseract.exe`, or `PATH`) and graceful `RuntimeError` reporting when Tesseract is missing instead of crashing with an unhandled exception.
- **`service.py` (`upload_scan`)**:
  - Preserved `UNREADABLE_IMAGE` (HTTP 422) for invalid/corrupt/unsupported files (`ValueError`), and added `OCR_UNAVAILABLE` (HTTP 422) with clear installation/configuration guidance when Tesseract is missing for image or scanned-PDF uploads.
  - Persists `extraction_method` and `ocr_available` metadata with the stored document.
- **`static/app.js`**:
  - Updated the Legacy Scan upload pane to accept `PNG`, `JPG/JPEG`, and `PDF`, validate file size (max 8 MB) and type client-side before upload, and display `extraction_method` and honest authenticity status on completion.

---

## 2. Verification Results

### Automated Unit Tests
- **`test_documentProcessor.py`**: **7/7 passed** (`0.405s`) — covers empty file rejection, unsupported format rejection, corrupt PNG rejection, missing-Tesseract clear error, mocked JPEG OCR field extraction, digital PDF text extraction without Tesseract, and scanned PDF without Tesseract error handling.
- **`test_app.Hardening`**: **8/8 passed** (`4.966s`) — covers UI serving, XSS safety (no `innerHTML`), security headers/CSP, error handling, and auth guards.
- **`test_service.LegacyScans.test_garbage_uploads_rejected`**: **Passed** (`1.095s`).
- **Full suite run (`test_service`, `test_authenticity`, `test_authorization`, `test_studentAuth`, `test_auditLog`, `test_receiverPortal`)**: 120 tests ran; 114 passed. The 6 failures/errors were:
  - 4 OCR tests (`test_real_ocr_roundtrip`, `test_scan_without_evidence_is_unverified_and_warned`, etc.) failing with `OCR_UNAVAILABLE` because the Tesseract OCR binary is not yet installed on this Windows host.
  - 1 test (`test_garbage_uploads_rejected`) which failed prior to our `UNREADABLE_IMAGE` fix and **passed** after fixing `service.py`.
  - 1 Windows-specific file-permission assertion (`test_receiverPortal.Portal.test_key_file_is_created_private_and_reused`: `'0o666' != '0o600'`).

### Live Server & API Verification
Both servers were started and verified live:
- `http://127.0.0.1:5000/` -> `200 OK`
- `http://127.0.0.1:5000/static/veritrust-design-tokens.css` -> `200 OK` (contains `#0A0E17`, `#45F0AE`, `Geist`)
- `http://127.0.0.1:5001/` (Receiver Portal) -> `200 OK`
- `http://127.0.0.1:5001/portal/veritrust-design-tokens.css` -> `200 OK`
- Student login (`asha` + TOTP) -> `200 OK`; `/api/student/documents` (1 item), `/api/student/inbox` (5 items), `/api/student/history` (8 items) all `200 OK`.
- Admin login (`demo-admin` + TOTP) -> `200 OK`; `/api/admin/overview`, `/api/admin/policies`, `/api/admin/audit` all `200 OK`; `/api/admin/audit/verify` returned `{"valid": true, "length": 40, "reason": "OK"}`.

### Remaining Limitations
1. **Tesseract OCR binary**: Not installed on this Windows machine (`winget` requires an interactive UAC prompt). Image OCR and scanned-PDF OCR require installing Tesseract (`UB-Mannheim.TesseractOCR`) or setting `TESSERACT_CMD`. Digital PDFs work immediately without Tesseract.
2. **Automated Browser Subagent**: Chrome DevTools remote debugging was not enabled on the host (`DevToolsActivePort` not found), so live UI verification was performed via HTTP/API checks rather than automated Chrome screenshots.

---

## 3. Running Instructions

### Windows (PowerShell)
```powershell
cd e:\Mini
# 1. (Optional, for image/scanned-PDF OCR) Install Tesseract:
winget install --id UB-Mannheim.TesseractOCR -e
# Or set $env:TESSERACT_CMD = "C:\Program Files\Tesseract-OCR\tesseract.exe"

# 2. Seed demo data (already seeded in veritrust.db)
.venv\Scripts\python.exe seed_demo.py

# 3. Start Main VeriTrust App (Terminal 1)
.venv\Scripts\python.exe app.py
# -> http://127.0.0.1:5000

# 4. Start Receiver Portal (Terminal 2)
.venv\Scripts\python.exe receiver_portal.py --server http://127.0.0.1:5000 --id acme --keys demo_receiver_keys.json --port 5001
# -> http://127.0.0.1:5001

# 5. Generate TOTP codes for demo login
.venv\Scripts\python.exe manage.py totp 46RDZVVUDMKKZMWRSI7YA3YF7RAVLQIU   # Student: asha / DemoStudent123
.venv\Scripts\python.exe manage.py totp 4MVRZ43FRFIUL76Q7QQTSUEROELNW5EV   # Admin: demo-admin / DemoAdmin123

# 6. Run tests
.venv\Scripts\python.exe -m unittest test_documentProcessor test_app.Hardening
```

### Linux / macOS
```bash
cd /path/to/Mini
# Install Tesseract (optional, for image OCR):
# Ubuntu/Debian: sudo apt-get install tesseract-ocr poppler-utils
# macOS: brew install tesseract poppler

python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py &
python receiver_portal.py --server http://127.0.0.1:5000 --id acme --keys demo_receiver_keys.json --port 5001 &
```
