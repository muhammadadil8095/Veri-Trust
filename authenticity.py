"""Document authenticity verification.

Statuses (strongest evidence first):
  SIGNATURE_VERIFIED  valid signature from a registered, active issuer key,
                      credential current and not revoked
  ISSUER_VERIFIED     legacy document whose extracted fields all match the
                      issuing institution's own record
  INTEGRITY_CHECKED   file hash equals a trusted reference fingerprint
  UNVERIFIED          insufficient evidence either way
  FLAGGED             verification failed or evidence conflicts

What each method proves, and does not:
- Signature: the issuer attested these claims. Strongest. Needs a signed credential.
- Issuer record: the issuer's database agrees with what was extracted. It does NOT
  prove this particular image is the document the issuer issued.
- Hash match: the file equals a trusted reference. It proves sameness with that
  reference, not that the reference was genuinely issued.
- OCR (documentProcessor.py): extraction only. It cannot create any status here.
"""

import predicates

SIGNATURE_VERIFIED = "SIGNATURE_VERIFIED"
ISSUER_VERIFIED = "ISSUER_VERIFIED"
INTEGRITY_CHECKED = "INTEGRITY_CHECKED"
UNVERIFIED = "UNVERIFIED"
FLAGGED = "FLAGGED"
TRUSTED_STATUSES = frozenset({SIGNATURE_VERIFIED, ISSUER_VERIFIED, INTEGRITY_CHECKED})
MIN_FIELDS_TO_COMPARE = 3

_FLAGGING_REASONS = {
    "BAD_ISSUER_SIGNATURE", "DISCLOSURE_NOT_IN_SIGNED_DIGESTS", "DUPLICATE_DISCLOSURE",
    "CREDENTIAL_REVOKED", "CREDENTIAL_NOT_CURRENTLY_VALID", "MALFORMED_PRESENTATION",
}


def _out(status, method, evidence, limitations):
    return {"status": status, "method": method, "evidence": evidence,
            "limitations": limitations}


def _same(a, b):
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return abs(float(a) - float(b)) < 0.01
    return " ".join(str(a).lower().split()) == " ".join(str(b).lower().split())


def verify_document(*, issuer_registry, now, credential_presentation=None,
                    claimed_issuer_id=None, extracted_fields=None, file_sha256=None,
                    issuer_records=None, trusted_hashes=(), revoked_ids=frozenset()):
    """Return {"status", "method", "evidence", "limitations"}."""
    # 1. cryptographic path
    if credential_presentation is not None:
        r = predicates.verify_presentation(credential_presentation, issuer_registry,
                                           revoked_ids, now)
        if r["valid"]:
            return _out(SIGNATURE_VERIFIED, "issuer_signature",
                        [f"valid signature by issuer '{r['issuer']}'",
                         f"credential {r['credential_id']} current and not revoked"],
                        ["attests the signed claims only"])
        status = FLAGGED if r["reason"] in _FLAGGING_REASONS else UNVERIFIED
        return _out(status, "issuer_signature", [r["reason"]], [])

    # 2. legacy path: issuer record, then trusted hash. OCR output is only an input.
    records = issuer_records or {}
    fields = extracted_fields or {}
    issuer_active = (claimed_issuer_id is not None
                     and issuer_registry.key_for(claimed_issuer_id) is not None)
    reg_no = fields.get("registration_number")
    record = (records.get((claimed_issuer_id, reg_no))
              if issuer_active and reg_no is not None else None)

    if record is not None:
        if record.get("status") == "revoked":
            return _out(FLAGGED, "issuer_record", ["issuer record marks this revoked"], [])
        shared = [f for f in fields if f in record and f != "status"]
        mismatched = sorted(f for f in shared if not _same(fields[f], record[f]))
        if mismatched:
            return _out(FLAGGED, "issuer_record",
                        [f"fields differ from issuer record: {mismatched}"], [])
        if len(shared) >= MIN_FIELDS_TO_COMPARE:
            return _out(ISSUER_VERIFIED, "issuer_record",
                        [f"{len(shared)} extracted fields match the issuer's record"],
                        ["does not prove this image is the document the issuer issued"])

    if file_sha256 is not None and file_sha256 in set(trusted_hashes):
        return _out(INTEGRITY_CHECKED, "reference_hash",
                    ["file fingerprint matches a trusted reference"],
                    ["proves sameness with the reference, not that it was genuinely issued"])

    return _out(UNVERIFIED, "none", ["no issuer signature, record match or trusted hash"],
                ["OCR extraction alone cannot establish authenticity"])
