# VeriTrust — Project Demonstration Steps

**Tagline:** *Trust Before You Share*  
**Architecture:** One building, two doors — one Flask backend (`http://127.0.0.1:5000`), one database (`veritrust.db`), one Campus Admin, and one SHA-256 hash-chained audit record book, paired with the Local Receiver Portal (`http://127.0.0.1:5001`).

---

## Pre-Demo Checklist

1. Start **Terminal 1**: `.venv\Scripts\python.exe app.py` → `http://127.0.0.1:5000`
2. Start **Terminal 2**: `.venv\Scripts\python.exe receiver_portal.py --server http://127.0.0.1:5000 --id acme --keys demo_receiver_keys.json --port 5001` → `http://127.0.0.1:5001`
3. Keep a third terminal handy to generate 6-digit TOTP codes:
   - **Student (`asha` / `DemoStudent123`):**
     ```powershell
     .venv\Scripts\python.exe manage.py totp 46RDZVVUDMKKZMWRSI7YA3YF7RAVLQIU
     ```
   - **Campus Admin (`demo-admin` / `DemoAdmin123`):**
     ```powershell
     .venv\Scripts\python.exe manage.py totp 4MVRZ43FRFIUL76Q7QQTSUEROELNW5EV
     ```

---

## Demo 1: Two-Door Architecture & Campus Admin Governance (2 min)

1. Open **http://127.0.0.1:5000** in your browser.
   - Point out **Door 1: I SEND (Campus Side)** and **Door 2: I RECEIVE (Organisation Side)** plus **Public Verify**.
2. Click **Admin** in the top navigation bar and sign in as `demo-admin` / `DemoAdmin123` + the 6-digit TOTP code.
3. Show the **Overview** dashboard (live store metrics), **Organisations** tab (approve, reject, suspend, reactivate, revoke), **Policies** tab (versioned field rules & `predicate_only` thresholds), **Issuers** tab, **Audit** tab (click **Verify hash chain** to prove tamper-evidence), and **Security** tab.
4. *(Optional)* Under **Issuers → Create Campus Issuer login (Door 1)**, create a Campus Issuer account (e.g., `registrar1`, issuer `vtu`, password `IssuerPass123!`) and copy its one-time Base32 TOTP secret.

---

## Demo 2: Door 1 — Campus Issuer Signs & Corrects Credentials (2 min)

1. Click **Issuer** in the top navigation bar and sign in with `registrar1` + password + 6-digit TOTP.
2. Fill in the **Issue digitally signed student credential** form for student `asha` (e.g., `B.E. Computer Science`, `VTU`, `2025`, `84.5%`, `8.9 CGPA`) and click **Sign & issue credential**.
   - Emphasize that the Ed25519 private signing key never leaves the server.
3. Click **Correct / Replace** on an issued credential, update a field, and submit:
   - Point out that `v2` is created and `v1` is automatically marked **Superseded** (blocked from any new disclosures).

---

## Demo 3: Door 2 — Organisation Registration, Opening & Employee Permissions (2 min)

1. Click **I Receive: Org** in the top navigation bar and switch to **Register organisation**.
2. Register a new organisation (e.g., ID `zenith-bank`, Name `Zenith Student Loans`, Category `Bank / Financial Institution`, Owner `zen-owner`). Save the one-time Owner TOTP secret.
3. Sign in as **Admin** (`demo-admin`) → **Organisations** → click **Approve** on `Zenith Student Loans`.
4. Return to **I Receive: Org**, sign in as `zen-owner`, create an **Opening** (e.g. `Student Loan Verification`, `academic_document`, `student_status_financial`) and note the generated **Opening Code** (e.g. `OPN-...`).
5. Under **Team & permissions**, add a `viewer` employee and a `requester` employee to demonstrate role separation.

---

## Demo 4: Door 1 — Student Applies, Reviews Consent & Chooses PNG Steganography (3 min)

1. Click **I Send: Student** and sign in as `asha` / `DemoStudent123` + 6-digit TOTP.
2. Open **Documents** tab:
   - Show signed credentials (`Signature Verified`), superseded badges, and the **Legacy Scan** uploader (supports PNG, JPG, and digital PDF text extraction).
3. Open **Openings** tab:
   - Click **Use code** on the organisation's opening, select your non-superseded credential, and click **Apply with selected document**.
4. Switch to Door 2 (**I Receive: Org**), see the student's application (notice organisations can *only* see students who applied — never enumerate all students), and click **Request verification**.
5. Switch back to **Student → Requests** tab and click **Review & decide**:
   - Point out the **Requester Overreach Score**, **Will be shared** ledger, **Not necessary — will not be shared** ledger, **Duration (days)**, and **Delivery Mode**.
   - Select **Deliver as Image (PNG Steganography)** and click **Approve exactly this**.

---

## Demo 5: Door 2 — Receiver Extraction, Decryption & 4-State Trust Report (2 min)

1. In **I Receive: Org → Disclosure requests & encrypted packages**:
   - Click **Download PNG** to show the ordinary-looking PNG steganographic carrier.
   - Click **Open & verify** to extract, decrypt (X25519 + HKDF + AES-GCM), verify the Ed25519 receipt and issuer signatures, and display the **Four-State Trust Report** (`PASSED`, `FAILED`, `INCONCLUSIVE`, `NOT_APPLICABLE`).
2. *(Optional)* Open the standalone **Local Receiver Portal** at `http://127.0.0.1:5001`:
   - Demonstrate local key separation (private keys stay on `:5001`), upload the PNG carrier under **Extract PNG & verify**, and download the **forensic watermarked PDF**.

---

## Demo 6: Public Verify Digital Content & Audit Chain (1 min)

1. Click **Public Verify** in the top navigation bar (no login required).
2. Upload any PNG/JPG/PDF to inspect its **SHA-256 digest**, **registry match**, **metadata**, and **ELA heuristic assessment** (with explicit `kriyam-tamperflow` / `Meta DFDC` benchmark boundary notice).
3. Enter receipt number `1` under **Verify disclosure receipt #** to confirm `VERIFIED` status without exposing student PII.
4. Return to **Admin → Audit** and click **Verify hash chain** to confirm all Door 1 and Door 2 actions are recorded in the same tamper-evident SHA-256 chain.
