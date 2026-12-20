# VeriTrust — Step-by-Step Clone & Installation Guide

This guide walks you through cloning the **VeriTrust** repository from GitHub, creating an isolated Python virtual environment, installing all required packages, seeding demo data, and verifying your setup.

- **GitHub Repository:** https://github.com/muhammadadil8095/Veri-Trust

---

## Step 1: Check Prerequisites

Before cloning, ensure the following are installed on your machine:

1. **Git** (`git --version`)
2. **Python 3.10 or higher** (`python --version` on Windows, `python3 --version` on macOS/Linux; tested on Python 3.13)
3. **Tesseract OCR** *(optional — only needed for OCR on PNG/JPG images and scanned PDFs; digitally generated PDFs and Ed25519-signed JSON credentials work without it)*:
   - **Windows (PowerShell):**
     ```powershell
     winget install --id UB-Mannheim.TesseractOCR -e
     ```
     *(Default path `C:\Program Files\Tesseract-OCR\tesseract.exe` is auto-detected, or set `$env:TESSERACT_CMD`.)*
   - **Ubuntu / Debian:**
     ```bash
     sudo apt-get update && sudo apt-get install -y tesseract-ocr poppler-utils
     ```
   - **macOS:**
     ```bash
     brew install tesseract poppler
     ```

---

## Step 2: Clone the Repository

Open your terminal / PowerShell and run:

```bash
git clone https://github.com/muhammadadil8095/Veri-Trust.git
cd Veri-Trust
```

---

## Step 3: Create and Activate a Virtual Environment

### Windows (PowerShell)
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```
> **Note:** If PowerShell blocks script execution, run:
> ```powershell
> Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
> ```
> Or skip activation and invoke `.venv\Scripts\python.exe` directly.

### macOS / Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
```

---

## Step 4: Upgrade `pip` and Install Required Packages

Install all runtime and evaluation dependencies from `requirements.txt`:

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### Packages Installed (`requirements.txt`)
| Package | Version | Purpose |
|---|---|---|
| `Flask` | `3.1.3` | Web framework & REST API (`app.py`, `receiver_portal.py`) |
| `Werkzeug` | `3.1.9` | WSGI utilities & HTTP handling |
| `cryptography` | `50.0.1` | Ed25519, X25519, HKDF, AES-GCM |
| `Pillow` | `12.3.0` | Image processing, PNG steganography & content inspection |
| `numpy` | `2.5.3` | Pixel array math for steganography, watermarking & ELA |
| `scipy` | `1.18.1` | DCT transforms for forensic PDF watermarking |
| `reportlab` | `5.0.1` | Minimal disclosure PDF generation |
| `pypdf` | `6.17.0` | Digital PDF text extraction & metadata inspection |
| `pytesseract` | `0.3.13` | Python wrapper for Tesseract OCR |
| `matplotlib` | `3.11.2` | Evaluation charts (`evaluation/run_evaluation.py`) |

---

## Step 5: Seed the Demo Database

Populate `veritrust.db` with the demo Student (`asha`), Campus Admin (`demo-admin`), trusted issuer (`vtu`), signed credential, and sample verification requests:

```bash
python seed_demo.py
```

---

## Step 6: Start Both Servers

VeriTrust runs two local servers sharing the same backend and trust ecosystem:

### Terminal 1 — Main Unified Two-Door Server (`http://127.0.0.1:5000`)
```bash
python app.py
```

### Terminal 2 — Local Receiver Portal (`http://127.0.0.1:5001`)
```bash
python receiver_portal.py --server http://127.0.0.1:5000 --id acme --keys demo_receiver_keys.json --port 5001
```

*(On Linux/macOS you can also run `./start.sh --seed` to do Steps 3–6 in one command, and `./start.sh --stop` to stop.)*

---

## Step 7: Verify Installation with Automated Tests

```bash
# Run Unified Two-Door, Document Upload/OCR & App Hardening tests (20 tests)
python -m unittest test_twoDoor test_documentProcessor test_app.Hardening

# Run the full test suite
python -m unittest
```
