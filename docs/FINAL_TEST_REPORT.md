# Final Test Report — VeriTrust

**Date:** 2026-12-20  
**Environment:** Windows 11, Python 3.13.7 (`.venv`), SQLite (`veritrust.db` / `:memory:`)

---

## 1. Executed Test Commands & Actual Results

### A. Unified Two-Door, Document Upload/OCR & App Hardening Suite
```powershell
.venv\Scripts\python.exe -m unittest test_twoDoor test_documentProcessor test_app.Hardening
```
- **Total:** 20 tests ran in `21.986s`
- **Passed:** **20** (`test_twoDoor`: 5/5, `test_documentProcessor`: 7/7, `test_app.Hardening`: 8/8)
- **Failed:** **0**
- **Verified scenarios:**
  - Full Two-Door recruitment workflow (Admin approval -> Owner opening -> Requester request -> Viewer RBAC denial -> Student consent with PNG steganography -> Receiver PNG extraction, decryption & 4-state Trust Report `PASSED` -> shared Audit chain verification).
  - Credential correction & supersession (Campus Issuer v2 replacement -> v1 marked `superseded` -> Bank org blocked from receiving superseded credential).
  - Suspended org immediate block & cross-org isolation.
  - 4-state Trust Report fail-safe rule (failed receipt signature forces `overall_status = FAILED` even when issuer check passes).
  - Public Verify Digital Content & Receipt lookup endpoints without login.
  - UI XSS safety (`test_ui_never_uses_innerhtml` — zero `innerHTML`/`eval`/`localStorage` in `static/app.js`).

### B. Core Unit Test Suite (Baseline + Post-Audit)
```powershell
.venv\Scripts\python.exe -m unittest test_documentProcessor test_purposeEngine test_authorization test_disclosure test_auditLog test_authenticity test_overreach test_predicates test_policyAdmin test_secureChannel test_storeContract test_studentAuth test_watermark test_zkIntegration test_zkrange
```
- **Total:** 269 tests ran in `87.540s`
- **Passed:** **262**
- **Skipped:** **6** (PostgreSQL tests skipped because `VERITRUST_TEST_PG` is not configured)
- **Errors:** **1** (`test_authenticity.Parsing.test_real_ocr_roundtrip` — fails with `OCR_UNAVAILABLE` because the Tesseract OCR binary is not installed on the Windows host).

### C. Browser & Live Server Verification
- Automated Chrome DevTools subagent could not attach because `DevToolsActivePort` was not enabled on the host browser.
- Live HTTP/API checks against `http://127.0.0.1:5000` and `http://127.0.0.1:5001` verified `200 OK` responses on all static assets, design tokens, Student/Admin auth, and audit chain verification.
