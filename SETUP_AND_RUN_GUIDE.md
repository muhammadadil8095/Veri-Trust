# VeriTrust — Setup, Installation & Running Guide

This guide explains how to clone the repository, install dependencies, and run **VeriTrust** (both the main web application and the local Receiver Portal) on Windows, macOS, and Linux.

---

## 1. Prerequisites

- **Git**
- **Python 3.10+** (tested on Python 3.13)
- **Tesseract OCR** *(optional — only needed for OCR on PNG/JPG images and scanned PDFs; digitally generated PDFs and signed JSON credentials work without it)*
  - **Windows:**
    ```powershell
    winget install --id UB-Mannheim.TesseractOCR -e
    ```
    *(Default install path `C:\Program Files\Tesseract-OCR\tesseract.exe` is auto-detected, or set `TESSERACT_CMD`.)*
  - **Ubuntu / Debian:**
    ```bash
    sudo apt-get update && sudo apt-get install -y tesseract-ocr poppler-utils
    ```
  - **macOS:**
    ```bash
    brew install tesseract poppler
    ```

---

## 2. Clone the Repository

```bash
git clone <YOUR_GITHUB_REPO_URL>
cd Mini
```
*(Replace `<YOUR_GITHUB_REPO_URL>` and folder name if you cloned into a different directory.)*

---

## 3. Create Virtual Environment & Install Packages

### Windows (PowerShell)
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
```

### macOS / Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

> **Note:** If PowerShell blocks script activation, you can run commands directly with `.venv\Scripts\python.exe` instead of activating the venv, or run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

---

## 4. Seed Demo Data (Recommended)

This creates `veritrust.db`, `veritrust_keys.json`, `demo_receiver_keys.json`, and sample student/admin/issuer/request records:

```bash
python seed_demo.py
```

---

## 5. Run the Project

VeriTrust consists of two local servers:
1. **Main VeriTrust Server** (`http://127.0.0.1:5000`) — Landing page, Student Workspace, and Admin Console.
2. **Receiver Portal** (`http://127.0.0.1:5001`) — Separate local gateway where receiver private keys stay on the receiver's machine.

### Terminal 1 — Start Main Server
```bash
python app.py
```
Open **http://127.0.0.1:5000** in your browser.

### Terminal 2 — Start Receiver Portal
```bash
python receiver_portal.py --server http://127.0.0.1:5000 --id acme --keys demo_receiver_keys.json --port 5001
```
Open **http://127.0.0.1:5001** in your browser.

### One-Command Shortcut (Linux/macOS)
```bash
./start.sh --seed
```
To stop both servers:
```bash
./start.sh --stop
```

---

## 6. Demo Login Credentials & TOTP Codes

After running `seed_demo.py`, use these demo accounts:

| Role | ID | Password | Generate 6-digit TOTP Command |
|---|---|---|---|
| **Student** | `asha` | `DemoStudent123` | `python manage.py totp 46RDZVVUDMKKZMWRSI7YA3YF7RAVLQIU` |
| **Administrator** | `demo-admin` | `DemoAdmin123` | `python manage.py totp 4MVRZ43FRFIUL76Q7QQTSUEROELNW5EV` |

Run the `manage.py totp ...` command right before signing in (codes rotate every 30 seconds).

---

## 7. Run Automated Tests

```bash
# Run document upload & OCR unit tests
python -m unittest test_documentProcessor

# Run security & hardening tests
python -m unittest test_app.Hardening

# Run the full test suite
python -m unittest
```

---

## 8. Environment Variables (Optional)

| Variable | Default | Purpose |
|---|---|---|
| `HOST` | `127.0.0.1` | Bind host for `app.py` |
| `PORT` | `5000` | Port for `app.py` |
| `VERITRUST_DB` | `veritrust.db` | SQLite DB path (or Postgres DSN) |
| `VERITRUST_KEYS` | `veritrust_keys.json` | Master/watermark/platform key file |
| `TESSERACT_CMD` | Auto-detected | Full path to `tesseract` executable |
