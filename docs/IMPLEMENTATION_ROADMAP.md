# VeriTrust — Implementation Roadmap

**Target:** Unified Two-Door Privacy-First Digital Trust Platform (*VerityGrid Campus — "Trust Before You Share"*)  
**Architecture Rule:** One Flask backend (`app.py`), one shared service layer (`service.py`), one logical database (`store.py` / `store_postgres.py`), one Campus Admin governance system, and one SHA-256 hash-chained audit record book.

---

## Dependency-Ordered Implementation Plan

### Step 1: Data & Domain Extensions (`purposeEngine.py`, `service.py`, `stego.py`, `contentAuth.py`)
1. **Expand Organisation Categories & States**:
   - Support `recruiter`, `scholarship_provider`, `educational_institution`, `bank_financial_institution`, `other_institution`.
   - Support `PENDING`, `APPROVED`, `REJECTED`, `SUSPENDED`, `REVOKED` organisation states.
   - Enforce that `SUSPENDED` or `REVOKED` organisations are immediately blocked from creating openings, submitting requests, checking status, or fetching packages.
2. **Organisation Owner & Employee Accounts**:
   - Add `org_user` accounts (`owner`, `requester`, `viewer`) authenticated with `scrypt` + TOTP (reusing `StudentAuthenticator`), strictly scoped to `receiver_id`.
   - Owner can manage organisation profile, create openings, invite/add employees, assign `requester`/`viewer` permissions, and deactivate employees.
3. **Campus Issuer Role & Credential Correction / Supersession**:
   - Add `campus_issuer` role authenticated with `scrypt` + TOTP, mapped to an institutional issuer key managed server-side (never exposed to browser JS).
   - Support issuing signed credentials directly to students, searching/filtering issued credentials, and correcting credentials (creating v2, marking v1 `superseded`, blocking `superseded` credentials from new requests/releases, and logging to audit).
4. **Openings, Student Applications & Generic Purpose Engine**:
   - Add `opening` records (recruitment, scholarship, transfer, financial, general verification) with unique opening codes.
   - Add `application` records linking a student, opening code, and chosen credential/document, preventing student enumeration.
   - Extend `purposeEngine.DEFAULT_POLICIES` with policies for `bank_financial_institution` and `other_institution`.
5. **Optional PNG Steganography (`stego.py`)**:
   - Embed encrypted disclosure envelope (already X25519+AES-GCM encrypted and Ed25519 receipt-signed) into a PNG carrier via LSB steganography; extract cleanly for decryption.
6. **Public Digital Content Authenticity (`contentAuth.py`)**:
   - Support public verification of receipt hashes, credential fingerprints, and uploaded digital images/documents (SHA-256 hash, metadata/EXIF inspection, ELA/noise heuristic indicators, honest `INCONCLUSIVE` / `PASSED` / `FAILED` / `NOT APPLICABLE` framing, and documented `kriyam-tamperflow` / `dfdc` evaluation boundaries).
7. **Four-State Structured Trust Report**:
   - Build a unified `build_trust_report()` helper producing per-check `PASSED`, `FAILED`, `INCONCLUSIVE`, `NOT APPLICABLE` results where any mandatory `FAILED` check forces an overall failed outcome.

### Step 2: Unified Flask API Routes (`app.py`) & Receiver Portal (`receiver_portal.py`)
- Add routes in `app.py` for:
  - **Campus Issuer**: `/api/issuer/login`, `/api/issuer/logout`, `/api/issuer/credentials` (GET/POST), `/api/issuer/credentials/<doc_id>/correct` (POST).
  - **Organisation Owner & Employee (Door 2)**: `/api/org/login`, `/api/org/logout`, `/api/org/profile`, `/api/org/employees` (GET/POST), `/api/org/employees/<uid>/status` (POST), `/api/org/openings` (GET/POST), `/api/org/applications` (GET), `/api/org/requests` (GET/POST), `/api/org/packages` (GET), `/api/org/packages/<rid>/open` (POST — supports normal or PNG stego extraction via local/portal key or org-scoped verification).
  - **Student Openings & Applications**: `/api/student/openings` (GET), `/api/student/applications` (GET/POST).
  - **Admin Governance Extensions**: `/api/admin/receivers/<rid>/suspend`, `/api/admin/receivers/<rid>/reactivate`, `/api/admin/issuers/create-user` (POST), `/api/admin/security-events` (GET).
  - **Public Verify**: `/api/public/verify-content` (POST), `/api/public/verify-receipt/<receipt_number>` (GET).
- Upgrade `receiver_portal.py` & `portal_static/` to support PNG stego carrier upload/extraction and render the 4-state Structured Trust Report.

### Step 3: Unified Two-Door Frontend (`static/index.html`, `static/app.js`, `static/style.css`)
- Redesign the landing page around **VERITRUST — Trust Before You Share** with two clear entry cards: **Door 1: I SEND (Campus Side)** (Student, Campus Issuer, Campus Admin) and **Door 2: I RECEIVE (Organisation Side)** (Organisation Owner/Employee & Local Receiver Portal), plus **Public Verify Digital Content**.
- Build full interactive workspaces for **Campus Issuer** and **Organisation Owner / Employee**, enhance **Student** (Openings & Applications + Consent + Supersession status), **Admin** (Suspension, Issuer User Management, Security Events), and **Public Verify**.
- Maintain `#0A0E17` / `#DCE3EE` / `#45F0AE` + Geist design system, `createElement`/`textContent` XSS safety, and full keyboard/mobile responsiveness.

### Step 4: Testing & Documentation
- Add comprehensive unit, integration, negative security, and Playwright browser tests covering all 14+ workflow steps and all 16 negative security scenarios.
- Run `seed_demo.py` (extended with demo issuer user, org owner/employee, and openings) and verify live servers.
- Produce all required documentation under `docs/` and update `README.md`.
