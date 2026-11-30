# VeriTrust: design, threat model, comparison and limitations

## 1. Architecture

```
Student (browser, password+TOTP)        Receiver (API client, Ed25519 + X25519 keys)        Administrator (browser, password+TOTP)
        |                                         |                                                   |
        +------------------ Flask API (app.py): thin, rate-limited, security headers ----------------+
                                                  |
                                       service.py  (every method re-checks authorization)
   +----------+-----------+-----------+-----------+-----------+------------+-------------+-----------+
   studentAuth secureChannel authenticity purposeEngine authorization overreach disclosure+watermark auditLog
   (scrypt,   (signed req, (5 statuses, (policy:       (consent can  (score)    (build, receipt,   (hash
    TOTP)      replay,      issuer sig,   required/      only narrow)             forensic PDF)      chain)
               X25519 box)  records,hash) optional/
                                          prohibited/
                                          predicate_only)
                                                  |
                                   store.py (SQLite JSON store; secrets sealed with AES-GCM under a master key kept outside the DB)
```

**Workflow.** Student uploads a signed credential (or a legacy scan) -> authenticity status is computed and stored -> a receiver sends a signed request naming student, document, purpose and fields -> the engine classifies each field and decides -> the student sees a review (who, why, what will and will not be shared, trust label per claim, requester history) -> approval (can only narrow the policy result) builds a PDF from the approved fields only, watermarks it, signs a receipt, and encrypts everything to the receiver -> the receiver fetches (signed, replay-protected, limited, expiring, revocable), decrypts and verifies -> every step is in the hash-chained audit log.

## 2. Key design decisions (and why)

| Decision | Reason |
|---|---|
| Consent is **outside** the policy engine | "What is appropriate to disclose" and "did the owner agree" are different questions; mixing them hid a bug in the first design. |
| Consent can only **narrow** policy | A student cannot be socially engineered into releasing a field the policy forbids. |
| Prohibited fields **reject the whole request** | Silently dropping them would hide the attempt; it is recorded as an overreach signal. |
| Disclosure is **built from approved fields**, not redacted from the original | Nothing excluded can be recovered because it was never written. Pixel-level redaction is used only for legacy scans. |
| Three claim trust labels | A platform-computed result is never presented as the university's attestation. |
| Separate Ed25519 (sign) and X25519 (encrypt) keys | One key, one job. |
| Nonce recorded only after the signature verifies | Forged messages cannot burn a real receiver's nonces. |
| Credential validity re-checked at request **and** release time | Found by the evaluation: an expired credential produced disclosures the receiver could not verify. |

## 3. Threat model summary

| Threat | Control | Tested in |
|---|---|---|
| Forged / altered document | Issuer signature, record match, trusted hash; honest statuses | Exp. B |
| Unapproved or revoked receiver | Admin approval, registry check on every call | Exp. C |
| Request replay (also after restart) | Signed nonce + timestamp window, persisted | Exp. C, test_service |
| Request redirected to another student's document | Student and document IDs inside the signature | Exp. C |
| Another receiver or student reads data | Server-side ownership checks; encryption to the receiver key | Exp. C |
| Over-requesting | Policy engine, predicate_only, overreach score | Exp. A, E |
| Student coerced into oversharing | Consent can only narrow policy | Exp. C, D |
| Use after expiry / revocation / source revocation | Checked on every fetch and at release | Exp. C, D |
| Leaked copy | Visible + invisible per-receipt watermark, signed receipt | Exp. F |
| Audit log editing | Hash chain (tamper-evident) | Exp. C |
| Secrets at rest | AES-GCM envelope encryption; master key outside the DB; TOTP seeds sealed | test_service |
| XSS via hostile organisation names | UI builds DOM with text nodes only; CSP | UI test, test_app |

## 4. Comparison with existing work

*Written from my understanding of these standards and products. I did not run a literature search in building this; verify each row against the specifications before you cite it.*

| Capability | W3C VC 2.0 | SD-JWT | OpenID4VP | ISO 18013-5 (mDL) | DigiLocker / NAD | OPA / Cedar | **VeriTrust** |
|---|---|---|---|---|---|---|---|
| Issuer-signed credentials | Yes | Yes | n/a (presentation protocol) | Yes | Issuer-sourced documents | No | Yes (own simplified format) |
| Holder selects which claims to reveal | Via suites | Yes | Wallet-driven | Yes (data elements) | Consent-based sharing | No | Yes |
| Issuer-attested yes/no predicates | Not by itself | Only if issuer includes them as claims | Request side only | Yes in practice (e.g. `age_over_NN` elements) | Unknown | No | Yes, pre-computed catalog |
| Arbitrary-threshold zero-knowledge proof | Possible with some suites | No | No | No | No | No | **Yes, `zkrange.py` integrated end to end (own implementation, not audited)** |
| Verifier states what it wants | Out of scope | Out of scope | Yes (request language) | Reader requests elements | Requester flows | n/a | Yes (signed request) |
| **Independent check that the request is necessary for the stated purpose** | Out of scope | Out of scope | Not in the protocol as I understand it | Reader authentication, no necessity judgement | Unknown | Can express such rules if someone writes them | **Yes (built-in policy semantics)** |
| Requester behaviour history shown to the holder | No | No | No | No | No | No | **Yes (overreach score)** |
| Per-disclosure traceable copy | No | No | No | No | No | No | **Yes (visible + invisible watermark + receipt)** |
| Trust label per released claim | No | No | No | No | No | No | **Yes** |

**What is honestly new:** the integration of necessity evaluation, overreach history, trust labelling and traceable disclosure in one verified workflow. **What is not new:** selective disclosure, issuer-signed predicates (mDL's age-over elements are precedent), signed requests, consent, audit chains, watermarking. **OPA/Cedar** could express this project's policy rules; this project's contribution there is the domain-specific semantics (required/optional/prohibited/predicate_only, per-field explanations, document-type and role scoping) and their integration, not a more expressive policy language.

## 5. Limitations (say these before a judge asks)

- **Evaluation is self-referential.** Scenarios and policy matrix share an author; 100% means "implements the intended policy". The policy matrix itself is illustrative and needs validation with real institutions.
- **Policy administration:** an admin UI/API edits versioned policies; the default matrix is still illustrative and needs validation with real institutions.
- **Predicates in the live flow are pre-computed by the issuer** for a fixed catalog of thresholds; others are `platform_derived`. Thresholds outside the catalog are served by a real ZK range proof (`zkrange.py`: Pedersen commitment signed by the issuer + bit-decomposition OR-proofs, 2048-bit group, ~1.5 s per proof; claim type `zk_proven`). It is my own implementation of textbook techniques and has not been audited or compared with Bulletproofs; it also leaks that the value lies in [T, T+1024) on a x10 scale, and reuses one commitment per document, so proofs for the same document are linkable.
- **Credential format** is a simplified SD-JWT-*style* scheme, not the standard wire format, and has no holder key binding (the recipient-bound encrypted envelope provides the binding).
- **Credential ownership** is demo-mapped: the credential's subject must equal the student's account ID. A real deployment needs identity proofing (issuer-verified email/phone, institutional SSO or DigiLocker-style identity).
- **Legacy scans:** ownership cannot be proven; `ISSUER_VERIFIED` means fields match the issuer's record, not that the image is the issued document. OCR was only checked on clean synthetic scans.
- **No in-place PDF redaction** of existing text-layer PDFs (PyMuPDF was not available). The design avoids the need by rebuilding the disclosure from approved fields.
- **Watermark** survives re-encoding but not resize/crop; screenshots usually defeat it. It is an attribution aid, not prevention. It also tints white slightly.
- **An approved receiver can still copy what it legitimately received.** Nothing technical stops that; traceability and the audit trail are deterrents.
- **Declared purpose cannot be verified.** A dropdown is not proof of intent; the system restricts purposes per receiver category, scores behaviour and records everything.
- **Audit log is tamper-evident, not tamper-proof.** Whoever controls the database can recompute the chain; anchor the head hash outside it. Truncation is only detectable against such an anchor.
- **Infrastructure:** Flask + `sqlite3` were used (FastAPI/SQLAlchemy were not installable here) and scrypt instead of Argon2id. Logic is in `service.py`, independent of the framework. Run behind HTTPS; use a real KMS/HSM for the master key; rate limiting is in-memory per process.
- **Receiver portal** is a local gateway (keys stay on the receiver's machine), not a hosted website; **PostgreSQL** backend exists but was never run here.
- **Not built:** ISO 18013-5 / OpenID4VP wire compatibility, ML tamper detection, notifications, multi-institution administration.

## 6. Deliberately excluded

Blockchain (a hash chain plus an external anchor gives the needed tamper evidence without it); steganography as a standalone feature (it appears only as the forensic watermark); the DFDC dataset (deepfake *video*, a poor fit for document authenticity); an ML tamper detector as an authenticity proof (it could only ever be a heuristic warning).

## 7. Likely viva questions

**"Isn't this just ABAC?"** The enforcement mechanism is deliberately conventional; the claim is about the semantics and integration (see section 4), and that is measured against a static-lookup ablation, not against ABAC engines.
**"Why can't I get exact marks?"** The scholarship policy is `predicate_only` for marks: a yes/no threshold meets the purpose with less exposure. Policies for other purposes can allow raw values.
**"Can the platform lie?"** For `issuer_signed` claims the receiver verifies the university's signature itself. For `platform_derived` claims it trusts VeriTrust's signature, and the label says so.
**"What stops a leak?"** Nothing; it deters and attributes. Watermark limits are measured, not claimed away.
**"Why trust your scores?"** Section 5, first bullet.
