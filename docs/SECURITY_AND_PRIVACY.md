# Security, Privacy & Database Changes — VeriTrust

## Cryptographic & Security Controls (`docs/SECURITY_AND_PRIVACY.md`)
- **Password & MFA**: `scrypt` memory-hard password hashing (`studentAuth.py`) + RFC 6238 6-digit TOTP with step-replay prevention and 5-failure lockout.
- **Signatures & Integrity**: Ed25519 signatures on institutional credentials (`predicates.py`), receiver API requests/actions (`secureChannel.py`), and platform disclosure receipts (`disclosure.py`), plus SHA-256 artifact digests and append-only hash-chained audit logs (`auditLog.py`).
- **Recipient-Bound Encryption**: X25519 key agreement + HKDF + AES-GCM authenticated encryption (`secureChannel.py`) bound to `(receipt_number, request_id, recipient_id)`.
- **Zero-Knowledge Thresholds**: Pedersen commitments + Sigma OR-proofs (`zkrange.py`) allow proving `percentage >= T` or `cgpa >= T` without revealing raw scores.
- **Steganography Boundary**: PNG LSB steganography (`stego.py`) wraps an *already encrypted and receipt-signed* envelope; it is strictly a transport container, never a security boundary.
- **Public Content Verification Boundary**: `contentAuth.py` inspects SHA-256 hashes, EXIF/PDF metadata, and JPEG/PNG Error Level Analysis (ELA) variance. It explicitly frames heuristic outputs as supporting evidence, never cryptographic proof, and documents `kriyam-ai/kriyam-tamperflow` and `Meta DFDC` as external benchmark datasets not bundled locally.

## Persistence Schema Extensions (`docs/DATABASE_CHANGES.md`)
The existing `Store` (`store.py` / `store_postgres.py`) KV model (`kind, id, data, ts`) was extended cleanly without breaking existing records or requiring destructive resets:
- `issuer_user`: Campus Issuer user credentials, sealed TOTP secrets, `issuer_id`, `active`.
- `issuer_signing_key`: Server-side sealed Ed25519 signing keys per `issuer_id`.
- `org_user`: Organisation Owner & Employee credentials, sealed TOTP secrets, `receiver_id`, `org_role` (`owner`/`requester`/`viewer`), `active`.
- `opening` & `opening_code`: Organisation openings with unique opening codes and purpose bindings.
- `application`: Student applications linking `(opening_id, receiver_id, student_id, document_id)`.
- `artifact_stego`: Optional base64 PNG steganographic carrier per `request_id`.
- `document` fields extended with `version`, `superseded`, `superseded_by`, `replaces_doc_id`, `extraction_method`, `ocr_available`.
