# Existing Project Audit — VeriTrust

**Audit Date:** 2026-12-20  
**Repository:** `e:\Mini` (branch `main`, commit `f94df51`)  
**Scope:** Full inspection of source code, persistence, cryptography, frontend, receiver portal, and test baseline prior to implementing the VerityGrid Campus Unified Two-Door requirements.

---

## 1. Existing Architecture

VeriTrust is currently structured as a modular Python/Flask application with a framework-independent service layer:

- **Presentation Layer (`static/`, `portal_static/`)**:
  - Main SPA (`static/index.html`, `static/app.js`, `static/vt-shell.js`, `static/veritrust-design-tokens.css`, `static/vt-shell.css`, `static/style.css`) built strictly with `document.createElement` / `textContent` (no `innerHTML`) under a strict Content-Security-Policy.
  - Separate local Receiver Portal (`receiver_portal.py` + `portal_static/`) running on port `5001` so receiver private keys never leave the receiving machine.
- **Route Layer (`app.py`, `receiver_portal.py`)**:
  - `app.py` provides 28+ REST endpoints for public info, student auth/documents/inbox/consent/history, receiver signed requests/status/fetch, and admin oversight/policies/issuers/audit/trace, plus IP-based rate limiting and security headers.
- **Service Layer (`service.py` + domain modules)**:
  - `VeriTrustService` in `service.py` enforces all authentication, authorisation, policy evaluation, consent narrowing, release packaging, and audit logging.
- **Persistence Layer (`store.py`, `store_postgres.py`)**:
  - SQLite JSON document store (`kv(kind, id, data, ts)`) with thread-safe `RLock` and optional PostgreSQL adapter (`store_postgres.py`). Not yet using SQLAlchemy/Alembic.
- **CLI & Seed Utilities (`manage.py`, `seed_demo.py`, `demo.py`, `demo_zk.py`)**:
  - CLI for admin creation, issuer key generation, credential signing, and TOTP generation.

---

## 2. Existing Modules

| Module | Responsibility | Status |
|---|---|---|
| `app.py` | Flask HTTP API, rate limiter, CSP & security headers | Working |
| `service.py` | Core workflow orchestration & server-side RBAC | Working (needs Door 2 org/owner/employee, Issuer, Openings, Stego, Content Verify extensions) |
| `store.py` / `store_postgres.py` | Thread-safe KV persistence (SQLite / PostgreSQL) | Working |
| `studentAuth.py` | `scrypt` password hashing, RFC 6238 TOTP, lockout, replay protection | Working |
| `purposeEngine.py` | Versioned policy engine `(document_type, purpose, role)` + predicates | Working (needs broader org categories & generic purpose templates) |
| `authorization.py` | Student consent narrowing (cannot expand policy) & expiry | Working |
| `authenticity.py` | 5-state document authenticity (`SIGNATURE_VERIFIED`, `ISSUER_VERIFIED`, `INTEGRITY_CHECKED`, `UNVERIFIED`, `FLAGGED`) | Working |
| `predicates.py` | Ed25519 credential verification, selective disclosure digests, platform-derived claims | Working |
| `zkrange.py` | Pedersen commitments + Sigma OR range proofs | Working |
| `secureChannel.py` | Ed25519 request/action signing, persistent nonce replay guard, X25519+HKDF+AES-GCM | Working |
| `disclosure.py` | Minimal PDF builder, visible & forensic watermark integration, Ed25519 signed receipts | Working (needs optional PNG steganography packaging) |
| `watermark.py` | Forensic YCbCr DCT-domain PDF watermarking & leak tracing | Working |
| `overreach.py` | Volume/severity/correction-aware requester overreach scoring | Working |
| `auditLog.py` | Append-only SHA-256 hash-chained audit log | Working |
| `documentProcessor.py` | Magic-byte validation, `pypdf` digital PDF extraction, `pytesseract` OCR | Working (image OCR requires Tesseract binary on host) |
| `receiver_client.py` / `receiver_portal.py` | Local receiver SDK & web gateway (`:5001`) | Working (needs 4-state Trust Report, PNG stego extraction, org dashboard) |

---

## 3. Existing Roles & Database Entities

- **Existing Roles**: `student` (in-app login), `admin` (in-app login, bootstrapped via CLI), `receiver` (machine/org Ed25519+X25519 keys via SDK/Portal). Missing in-app UI logins for: **Campus Issuer**, **Organisation Owner**, **Organisation Employee (Requester / Viewer)**.
- **Existing KV Kinds in `veritrust.db`**: `student`, `admin`, `receiver`, `issuer`, `issuer_record`, `trusted_hash`, `revoked`, `policy`, `policy_history`, `document`, `credential_id`, `request`, `artifact`, `receipt`, `history`, `audit`, `nonce`, `counter`.

---

## 4. Baseline Test Results

Executed `python -m unittest` across core unit test modules (`test_documentProcessor`, `test_purposeEngine`, `test_authorization`, `test_disclosure`, `test_auditLog`, `test_authenticity`, `test_overreach`, `test_predicates`, `test_policyAdmin`, `test_secureChannel`, `test_storeContract`, `test_studentAuth`, `test_watermark`, `test_zkIntegration`, `test_zkrange`) plus `test_app.Hardening`:
- **Core unit suite**: 269 tests ran — **262 passed**, **6 skipped** (PostgreSQL tests skipped when `VERITRUST_TEST_PG` is unset), **1 error** (`test_real_ocr_roundtrip` because Tesseract binary is not installed on Windows PATH).
- **App hardening suite (`test_app.Hardening`)**: **8/8 passed**.

---

## 5. Gap Analysis Against New VerityGrid Campus Requirements

| Requirement | Current State | Required Modification |
|---|---|---|
| Unified Two-Door Landing (`I SEND` / `I RECEIVE`) | 4-tab landing (`Home`, `Student`, `Admin`, `Receivers`) | Redesign landing with prominent **Door 1: I SEND** and **Door 2: I RECEIVE** entry experiences on one shared backend |
| Broad Organisation Categories | `recruiter`, `scholarship_provider`, `educational_institution` | Add `bank_financial_institution`, `other_institution` + org profiles, `SUSPENDED` state, and suspension/reactivation |
| Organisation Owner & Employee Roles | Only machine `receiver_id` keypair | Add in-app **Organisation Owner** & **Organisation Employee** (`requester`/`viewer`) accounts with TOTP, org-scoped isolation, employee management |
| Campus Issuer Dashboard & Credential Supersession | CLI-only issuance (`manage.py`); no supersession chain | Add in-app **Campus Issuer** role, credential creation/signing (keys kept server-side), search/filter, correction + `superseded` status blocking new shares |
| Openings & Applications | Direct `document_id` requests | Add **Openings** (recruitment/scholarship with opening codes) and **Student Applications** so orgs cannot enumerate students |
| Generic Purpose-Based Request Engine | 4 default policies | Add configurable policies for Bank, College/University, Scholarship, Recruitment, and Other Institutions |
| Optional PNG Steganography Delivery | PDF + AES-GCM only | Add `stego.py` (PNG LSB steganography on already-encrypted package + receipt) + Receiver Portal extraction |
| Four-State Structured Trust Report | Boolean/reason verification dict | Upgrade Receiver Portal & verification output to explicit `PASSED`, `FAILED`, `INCONCLUSIVE`, `NOT APPLICABLE` per-check trust report |
| Public Verify Digital Content Page | Not present | Add public `/verify` / modal view + `contentAuth.py` for receipt/hash lookup and digital content manipulation/metadata inspection with documented dataset boundaries (`kriyam-tamperflow`, `dfdc`) |
| Unified Audit Record Book | Hash-chained `auditLog.py` | Ensure all new Door 1 & Door 2 actions (issuer issuance/correction, org suspension, employee changes, openings, applications, stego extraction, public verify) log to the same SHA-256 chain |
