# VeriTrust: hand-off brief (paste this + the zip into ChatGPT)

> UPDATE: Task 1 (policy editor), the ZK integration, the receiver portal and the PostgreSQL store are now implemented (323 tests). Remaining: verify PostgreSQL on a real server, optional FastAPI port, audits/polish. The task text below is kept for history.

## Context
VeriTrust is a privacy-preserving document-sharing platform for a campus: before a document is shared it checks Genuine (authenticity), Necessary (policy by document type x purpose x receiver role), Authorized (approved receiver + student consent). Flask + sqlite3, vanilla JS UI, 273 passing tests (`python3 -m unittest`). Read README.md, docs/DESIGN_AND_COMPARISON.md and EVALUATION.md first.

## Architecture rules to keep
- Business logic lives in `service.py` (framework independent); `app.py` is a thin Flask layer. Keep it that way.
- `purposeEngine.py` policy decisions; `authorization.py` consent can only NARROW policy.
- Disclosure is built from approved fields only (`disclosure.py`), never redacted afterwards.
- Never claim zero-knowledge unless it is real. Claim labels: issuer_signed / platform_derived / extracted_unverified.
- Every change needs tests; keep all 273 green; re-run `python3 evaluation/run_evaluation.py`.

## Task 1: Admin policy-editing screen (do first, ~1-2 h)
Policies are `Policy` dataclasses in `purposeEngine.DEFAULT_POLICIES` (versioned). Needed:
1. Store policies in `Store` (kind "policy"), seeded from DEFAULT_POLICIES; `service.list_policies/update_policy` (admin only, validates: no GLOBAL_PROHIBITED field in required/optional, predicate_only fields parse, version auto-increments, old versions kept).
2. Routes `GET/PUT /api/admin/policies`; audit-log every change.
3. Admin UI tab: edit required/optional/prohibited/predicate_only/roles per (document type, purpose). Use textContent only (no innerHTML).
4. Receipts must record the policy version actually used. Tests: non-admin denied, invalid edit rejected, version bump, audit entry written, engine uses new policy.

## Task 2: FastAPI + PostgreSQL migration (optional, ~2-3 h)
Replace `store.py` with SQLAlchemy models behind the same method names (put/get/all/insert_new/next_counter) so `service.py` does not change, then port the 28 routes in `app.py` to FastAPI (same paths, same JSON). Use Alembic. Keep sessions/nonces persistent. Do this LAST; it adds risk and no new capability. Hackathon tip: say "storage layer is swappable" instead.

## Task 3: Zero-knowledge range proofs (stretch; only if done correctly)
Goal: prove `percentage >= T` for an arbitrary T from a committed value without revealing it. Approach: Pedersen commitment on the issuer-signed value + Bulletproofs-style range proof (or bit-decomposition with Sigma OR-proofs). Use a vetted library (e.g. a Bulletproofs implementation, or `py_ecc`/`libsodium` bindings); do NOT hand-roll. Add a fourth claim type `zk_proven`, verifier in `receiver_client.py`, tests with a forged-proof case. If no vetted library is usable, leave it as documented future work.

## Known limitations (do not hide)
Self-authored evaluation; no literature review (verify novelty table); credential ownership is a demo mapping (sub == student_id); no holder key binding; no in-place text-PDF redaction; watermark fails on resize/crop; scrypt not Argon2; HTTPS via reverse proxy; no receiver web portal.

## Suggested order for the hackathon
Task 1 -> rehearse demo (`python3 demo.py`, screenshots in docs/screenshots) -> viva Q&A in the design doc -> Tasks 2/3 only with spare time.
