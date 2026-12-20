# VeriTrust — Trust Before You Share

**Unified Two-Door Privacy-First Digital Trust Platform for VerityGrid Campus.**

Think of one building with two doors, backed by one Flask backend, one shared service layer, one logical database, one Campus Admin, and one SHA-256 hash-chained audit record book:

- **Door 1 — I SEND (Campus Side)**: Campus Issuer signs genuine Ed25519 credentials (and issues corrected replacements marking old versions `superseded`). Students apply to approved openings and explicitly approve, narrow, or reject disclosures (with optional PNG steganography delivery). Campus Admin governs approvals, suspensions, policies, and audit trails.
- **Door 2 — I RECEIVE (Organisation Side)**: Approved companies, colleges/universities, banks, scholarship trusts, and other institutions (Owner, Requester, Viewer roles) request only necessary fields, open encrypted or PNG-stego packages (in Door 2 or the local Receiver Portal `:5001`), and inspect a four-state Trust Report (`PASSED`, `FAILED`, `INCONCLUSIVE`, `NOT_APPLICABLE`).
- **Public Verify Digital Content**: Anyone can inspect digital files (SHA-256 registry match, metadata, ELA heuristic) or verify a disclosure receipt number without logging in.

See [`SETUP_AND_RUN_GUIDE.md`](SETUP_AND_RUN_GUIDE.md) for cloning, installation, and startup commands, and `docs/` for architecture, role permissions, security, and test reports.

VeriTrust answers three questions before any student document is shared:

| Question | How VeriTrust answers it |
|---|---|
| **Genuine?** Is the document authentic and unaltered? | Issuer-signed credentials (Ed25519), or for legacy scans an issuer-record match / trusted-hash check. Every result carries an honest status: `SIGNATURE_VERIFIED`, `ISSUER_VERIFIED`, `INTEGRITY_CHECKED`, `UNVERIFIED`, `FLAGGED`. OCR never creates a status. |
| **Necessary?** Does this receiver need these fields for this purpose? | A versioned, explainable policy engine (document type x purpose x receiver role). Fields are required / optional / unnecessary / prohibited. Receivers can be required to ask for a threshold (`percentage_ge_60`) instead of exact marks. |
| **Authorized?** Is the receiver approved, and did the student approve this exact disclosure? | Admin-approved organisations, Ed25519-signed requests, student password + TOTP, per-request consent that can only *narrow* what policy allows, expiry, revocation, recipient-bound encryption. |

## What is different (honest version)

Every building block exists elsewhere (see `docs/DESIGN_AND_COMPARISON.md`). What this project contributes is the **combination**, implemented and measured end to end:

1. **Verifier-side necessity evaluation with explainable per-field decisions**, including a `predicate_only` tier that refuses raw values when a yes/no result would do.
2. **Trust-labelled claims** carried all the way to the receiver: `issuer_signed` vs `platform_derived` vs `extracted_unverified`, so a platform-computed answer is never passed off as a university's attestation.
3. **Requester overreach scoring** (severity, volume-aware, correction-aware, decaying) shown to the student at consent time and to the admin.
4. **Traceable disclosure**: the disclosure is *built from approved fields only*, visibly and invisibly watermarked per receipt, covered by a signed receipt, and a leaked PDF can be traced back to the receipt.
5. **Mutual authentication with key separation**: Ed25519 request signing, X25519 encryption to the receiver, replay protection that survives restarts.

It is **not** claimed to be globally novel. A literature/product review has not been done by me; do one before making a novelty claim.

## Run it

**Fastest — demo ready in one command** (creates `.venv`, installs deps,
starts the main app on :5000 and the receiver portal on :5001, seeds a
complete demo world — student Asha, admin, issuer VTU, a signed credential,
an approved recruiter with a pending request, and an overreaching request
that policy auto-closes):

```bash
./start.sh --seed
```

Then open http://127.0.0.1:5000 and follow **`DEMO_GUIDE.md`** (10-minute
scripted walkthrough). `./start.sh --stop` stops both servers.

**Manual setup:**

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
sudo apt install tesseract-ocr poppler-utils        # OCR + PDF rasterising

python -m unittest                                   # 273 tests, ~25 s
python demo.py                                       # scripted end-to-end story, no server
python evaluation/run_evaluation.py                  # regenerates EVALUATION.md + charts (~1 min)

# the real application
python manage.py create-admin admin                  # prints an authenticator secret (base32)
python manage.py new-issuer vtu                      # makes issuers/vtu.key, prints the PUBLIC key
python manage.py issue-credential --issuer vtu --student asha --name "Asha Rao" \
       --reg 2K21CS001 --percentage 78.4 --cgpa 8.1 --out asha_credential.json
python app.py                                        # http://127.0.0.1:5000
```

Then in the browser:

1. **Administrator** tab: sign in (admin ID, password, 6-digit code from `python manage.py totp <secret>` or any authenticator app), register issuer `vtu` with the public key printed above.
2. **Student** tab: create account (note the authenticator secret), sign in, upload `asha_credential.json`.
3. A receiver registers and requests using the SDK (see the **Receivers** tab), the admin approves it, the student reviews and approves, and the receiver fetches and verifies:

```python
from receiver_client import ReceiverClient, HttpTransport
c = ReceiverClient("acme", HttpTransport("http://127.0.0.1:5000"))
c.register("Acme Recruiters", "recruiter")             # admin approves in the UI
r = c.request("asha", "doc-000001", "academic_document", "qualification_verification",
              ["student_name", "degree", "university", "graduation_year"])
# student approves in the UI, then:
result = c.fetch(r["request_id"])                      # decrypts and VERIFIES
print(result["claims"], result["verification"])
```

Production notes: run behind an HTTPS reverse proxy; keep `veritrust_keys.json` (master, watermark and platform keys) **outside** the database and backed up separately; set `HOST`, `PORT`, `VERITRUST_DB`, `VERITRUST_KEYS`.

## Layout

```
purposeEngine.py     policy evaluation (no consent inside)       authorization.py   consent + expiry, can only narrow policy
predicates.py        issuer-signed predicates, platform claims    authenticity.py    the five statuses and what each proves
documentProcessor.py OCR + field parsing (extraction only)        overreach.py       requester overreach scoring
secureChannel.py     signed requests, replay guard, X25519 box    studentAuth.py     scrypt + TOTP, lockout, sessions
disclosure.py        PDF build, redaction, receipts, forensic PDF watermark.py       invisible forensic watermark
auditLog.py          hash-chained audit log                       store.py           SQLite JSON store
service.py           the whole workflow (framework independent)   app.py + static/   Flask API + student/admin UI
receiver_client.py   receiver SDK (signs, decrypts, verifies)     manage.py          admin / issuer / TOTP tools
testkit.py           shared fixtures        demo.py   story        evaluation/   experiments A-F -> EVALUATION.md
test_*.py            273 tests (unit, service, HTTP)
```

## Results (measured; see `EVALUATION.md` for method and limits)

| | |
|---|---|
| Engine, 47 labelled scenarios | 100% correct decisions, 0 false acceptances, 0 false rejections (static-lookup ablation: 42.6%, 12 false acceptances) |
| Authenticity, 20 cases | 100% correct status, 0 false verifications |
| Security, 27 scripted attacks | 27 blocked |
| End to end, 60 randomised flows | all invariants held on all 25 flows that reached release |
| Overreach simulation | honest and sloppy orgs: 0 flagged; abusive orgs: 20 of 20 flagged |
| Invisible watermark | survives JPEG down to q40, noise, mild blur; **does not survive resize or crop** |

The 100% figures are measured against scenarios written by the same author as the policy, so they show the code does what the policy says, not that the policy is right. Treat them accordingly when presenting.

## Screens

`docs/screenshots/` has the student review (trust labels, requester history, what will and will not be shared), the admin console (approvals, overreach levels, audit verification, leak tracing), and the activity log.

## Added in the final pass
- **Admin policy editor** (Administrator tab): versioned, validated, audit-logged (`test_policyAdmin.py`).
- **Zero-knowledge range proofs, integrated** (`zkrange.py`, `test_zkrange.py`, `test_zkIntegration.py`): the issuer signs Pedersen commitments with the credential (`manage.py issue-credential` writes them); a request for any threshold outside the issuer's catalog (e.g. `percentage_ge_62.5`) is released as a `zk_proven` claim that the receiver verifies against the issuer's key; the value is never sent. A false statement cannot be proven and falls back to a `platform_derived` "no". Reference implementation, **not audited**; ~1.5 s per proof; the same commitment appears in every proof for a document, so a receiver colluding with another can link requests.
- **Receiver browser portal** (`receiver_portal.py`, `portal_static/`): a local gateway that holds the receiver's private keys (0600 file), signs requests, decrypts and verifies, and shows results at http://127.0.0.1:5001. Run: `python receiver_portal.py --server http://localhost:5000 --id acme --keys acme_keys.json`.
- **PostgreSQL backend** (`store_postgres.py`, selected by `VERITRUST_DB=postgresql://...`): written to the same interface, **not executed in the build environment**. Run `VERITRUST_PG_DSN=postgresql://... python3 -m unittest test_storeContract` to verify it.
- **HTTPS notes**: `deploy/Caddyfile`, `deploy/README.md`.
- Not done: FastAPI port of `app.py` (Flask is kept; the logic is in `service.py` so a port is mechanical).
- Tests: 323 passing (6 PostgreSQL contract tests skip unless a DSN is set).
