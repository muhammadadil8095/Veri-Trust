# VeriTrust — College Demonstration Guide

A 10-minute live walkthrough. Everything below uses real backend operations —
nothing on screen is faked. Read the "Before the demo" section once, then follow
the script.

## Before the demo (5 minutes)

```bash
./start.sh --seed        # starts main app :5000 + portal :5001, seeds demo data
```

Requirements: Python 3.11+, `tesseract-ocr` + `poppler-utils` installed
(`sudo apt install tesseract-ocr poppler-utils`) for the legacy-scan step.
Without them, skip step 7 — the app shows a clear error instead of failing
silently, but the scan will not verify.

Add the admin TOTP secret to an authenticator app. The seed prints it; it is
also in `demo_state.json` (`admin_secret_base32`).

Demo accounts (all in `demo_state.json`):

| Role | Login | Password |
|---|---|---|
| Student | `asha` | `DemoStudent123` |
| Administrator | `demo-admin` | `DemoAdmin123` |
| Receiver (portal) | Acme — keys in `demo_receiver_keys.json` | — |

Demo world: Asha's signed credential (VTU, B.E. Computer Science, 82.0%,
CGPA 8.1) is already uploaded and SIGNATURE_VERIFIED. Acme Recruiters has
one clean pending request. Shady Data Co already tried an overreaching request
and was auto-closed by policy.

## The script (~10 minutes)

### 1. Landing page (1 min) — http://127.0.0.1:5000
Point at the three principles: **Genuine. Necessary. Authorized.** Say what
VeriTrust does *not* claim: extracted fields are labelled extracted, never
verified; the watermark identifies a leak, it does not prevent copying.

### 2. Student: dashboard (1 min)
Sign in as `asha` (password + authenticator code). The dashboard shows live
counts: 1 document, 1 pending request, activity events. Open **Documents** —
the credential shows SIGNATURE_VERIFIED with its field list, including the
two zero-knowledge fields (percentage, CGPA).

### 3. Student: the consent decision (2 min) — the heart of the demo
Open **Requests** → **Review** on Acme's request. Walk through it slowly:
- The requester-history note (Acme's overreach level).
- "Will be shared": student_name, degree, university, graduation_year —
  all issuer-signed raw values.
- "Not necessary": percentage, CGPA, home address — *not included*.
- Uncheck the optional `registration_number` to show the student can narrow
  the release further.
- Approve with 7 days. The toast shows a receipt number. **This is the
  selective-disclosure story: the recruiter learns the degree, never the
  marks or the address.**

Then open Shady's request in the inbox: status CLOSED_NEEDS_REVISION. Say:
"Shady asked for the raw percentage and the home address. The policy
rejected the request before Asha ever saw it."

Finally, open Future Fund's request (scholarship eligibility). It asks for
`percentage_ge_70` — a threshold the credential did not pre-attest — so the
review shows it as **zk_proven** with the note "Threshold result only — the
receiver learns whether the threshold is met, never the raw value." Say:
"The fund learns Asha scored above 70%. It never learns 82.0, and the proof
is zero-knowledge."

### 4. Receiver portal (2 min) — http://127.0.0.1:5001
The portal is Acme's local gateway; its keys never leave this machine.
Click **Status** → RELEASED. Click **Fetch**: the decrypted disclosure shows
exactly the approved fields, with per-claim verification results. Download
the watermarked PDF and say: "This copy is watermarked with the receipt
number. If it leaks, we can trace it."

### 5. Admin: overview + receivers (1.5 min)
Sign in as `demo-admin`. **Overview** shows live totals and the status
distribution. **Receivers** shows Acme (APPROVED) and Shady with its
overreach score. Say: "Approval does not verify future requests — every
request is still evaluated, and overreach is tracked."

### 6. Admin: policy, trust, audit, trace (2 min)
- **Policies**: open the qualification-verification policy; show Required /
  Optional / Prohibited / Predicate-only. Edit one optional field, watch the
  dirty warning, press **Discard** — the saved values return. (Do not save
  during the demo; it creates a new version.)
- **Issuer trust**: the registered `vtu` issuer with its public key.
- **Audit log**: **Verify hash chain** — "Chain intact: N events."
- **Trace a leak**: upload the PDF downloaded in step 4. The result names
  the receipt, request, receiver and student.

### 7. Optional: legacy scan (1 min, needs tesseract)
As Asha, **Documents → Legacy scan**, upload a photo/scan of a marksheet.
A matching issuer record verifies it as ISSUER_VERIFIED; a mismatched one is
flagged. Skip this step if tesseract is not installed.

## If something goes wrong

| Problem | Recovery |
|---|---|
| Fonts look like system fonts | The room has no internet — Google Fonts fall back gracefully. Nothing breaks. |
| TOTP code rejected | Codes are 30-second windows and cannot be reused; wait for the next code. |
| "Session expired" toast | Sign in again — sessions last 30 minutes. |
| The app will not start | Check `.demo_main.log`; the usual cause is a port already in use — run `./start.sh --stop` first. |
| Everything fails | Run `python demo.py` — the scripted end-to-end demo (no server, same code paths). |

## After the demo

`./start.sh --stop` stops both servers. Demo data lives in `veritrust.db`;
delete it (and `demo_state.json` / `demo_receiver_keys.json`) to reset, then
re-run `./start.sh --seed` for a fresh world.
