# Database & Persistence Changes — VeriTrust

VeriTrust preserves its single logical database (`store.py` SQLite / `store_postgres.py` PostgreSQL) so Door 1 and Door 2 share one source of truth and one audit record book.

## Extended Record Kinds (`kv(kind, id, data, ts)`)
- `issuer_user`: Campus Issuer accounts (`scrypt` password hash, sealed TOTP secret, `issuer_id`, `active`).
- `issuer_signing_key`: Server-side sealed Ed25519 private signing keys per `issuer_id` (never exposed to browser JS).
- `org_user`: Door 2 Organisation Owner and Employee accounts (`scrypt` password hash, sealed TOTP secret, `receiver_id`, `org_role`, `active`).
- `opening` & `opening_code`: Organisation openings across recruitment, scholarship, transfer, financial, and general verification.
- `application`: Student applications connecting `(opening_id, receiver_id, student_id, document_id)`.
- `artifact_stego`: Optional base64-encoded PNG steganography carrier per `request_id`.
- `document` (extended fields): `version`, `superseded`, `superseded_by`, `replaces_doc_id`, `extraction_method`, `ocr_available`.
- `receiver` (extended status): Supports `SUSPENDED` alongside `PENDING`, `APPROVED`, `REJECTED`, `REVOKED`.
