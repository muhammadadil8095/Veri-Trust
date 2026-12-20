# Known Limitations — VeriTrust

1. **Tesseract OCR Binary**: Image OCR and scanned-PDF OCR require the Tesseract binary on the host (`winget install --id UB-Mannheim.TesseractOCR -e` on Windows, `apt install tesseract-ocr` on Linux). Digitally generated PDFs and Ed25519-signed JSON credentials work without Tesseract.
2. **Digital Content Tampering Datasets**: `kriyam-ai/kriyam-tamperflow` and `ai.meta.com/datasets/dfdc/` are referenced as external evaluation benchmarks; their large model weights/datasets are not bundled locally. `contentAuth.py` provides metadata + ELA heuristic inspection and clearly states that heuristic checks are not cryptographic proof.
3. **Persistence Engine**: Uses the existing lightweight SQLite/PostgreSQL KV store (`store.py` / `store_postgres.py`) rather than SQLAlchemy/Alembic; PostgreSQL tests skip unless `VERITRUST_TEST_PG` is configured.
4. **Email / SMTP & HTTPS**: No live SMTP server is configured; production deployment should run behind an HTTPS reverse proxy (e.g. `deploy/Caddyfile`).
5. **Windows File Permissions**: Windows NTFS does not enforce POSIX `0o600` mode bits (`test_key_file_is_created_private_and_reused` reports `0o666` on Windows).
6. **Watermarking**: Forensic PDF watermarks (`watermark.py`) aid attribution on re-encoded PDFs but can be destroyed by cropping, resizing, or screenshots.
