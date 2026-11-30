"""VeriTrust authorization step: owner consent and access validity.

Takes the engine's policy decision and the student's consent and decides what
may actually be released. Consent can only NARROW a policy decision, never widen
it, and a student cannot approve fields the policy did not permit.
"""

from dataclasses import dataclass
from datetime import datetime, timezone

from purposeEngine import RELEASABLE_DECISIONS


@dataclass(frozen=True)
class Consent:
    request_id: str
    granted: bool
    approved_fields: frozenset
    expires_at: datetime
    revoked: bool = False


def _deny(code, reason, **extra):
    result = {"authorized": False, "reason_code": code, "reason": reason,
              "release_fields": [], "withheld_fields": [],
              "ignored_consent_fields": []}
    result.update(extra)
    return result


def authorize_release(evaluation, consent, now=None):
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")

    if evaluation["decision"] not in RELEASABLE_DECISIONS:
        return _deny("POLICY_NOT_RELEASABLE",
                     "Policy evaluation does not permit any disclosure.")
    if consent is None:
        return _deny("PENDING_CONSENT", "Awaiting the student's decision.")
    if consent.expires_at.tzinfo is None:
        raise ValueError("consent.expires_at must be timezone-aware")

    if consent.revoked:
        return _deny("CONSENT_REVOKED", "The student revoked this permission.")
    if not consent.granted:
        return _deny("CONSENT_REJECTED", "The student rejected the request.")
    if now >= consent.expires_at:
        return _deny("CONSENT_EXPIRED", "The permission has expired.")

    policy_fields = frozenset(evaluation["approved_fields"])
    consented = frozenset(consent.approved_fields)
    release = policy_fields & consented
    required = frozenset(evaluation["necessary_fields"])

    if not release:
        return _deny("NO_FIELDS_CONSENTED",
                     "The student approved none of the permitted fields.")
    if required - release:
        return _deny("REQUIRED_FIELDS_WITHHELD",
                     "A field required for this purpose was not approved.",
                     withheld_fields=sorted(policy_fields - release))

    return {
        "authorized": True,
        "reason_code": "AUTHORIZED",
        "reason": "Disclosure authorized.",
        "request_id": consent.request_id,
        "release_fields": sorted(release),
        "withheld_fields": sorted(policy_fields - release),
        "ignored_consent_fields": sorted(consented - policy_fields),
    }
