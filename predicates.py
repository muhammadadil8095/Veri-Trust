"""Issuer-signed predicate claims and selective disclosure.

Three kinds of claim, kept strictly apart (trust label travels with every claim):
  issuer_signed     the ISSUER attested it (raw claim or issuer-computed predicate,
                    e.g. "percentage_ge_60"); verifiable offline with the issuer key
  platform_derived  VeriTrust computed it from a verified issuer value and signed it
                    with the PLATFORM key; the issuer did not attest it, so the
                    receiver is trusting VeriTrust, not the university
  (not implemented) zero-knowledge range proof: a verifier learns "value >= t" for
                    an ARBITRARY t without the issuer pre-computing it. Future work
                    (needs BBS+/Bulletproofs-class cryptography).

Scheme (SD-JWT-style, simplified; NOT the standard SD-JWT wire format):
  the issuer signs a list of salted digests, sha256([salt, name, value]). The holder
  keeps the (salt, name, value) disclosures and reveals only chosen ones. The verifier
  recomputes digests and checks them against the signed list. Undisclosed claims stay
  hidden because each digest is salted (low-entropy values like marks cannot be
  brute-forced from the digest).

Known limits (stated, not hidden):
- Predicates exist only for thresholds the issuer chose at issuance (the catalog).
- Several disclosed predicates on one field narrow the value; see implied_range().
- No holder-key binding here: presentations are delivered by the platform inside the
  recipient-bound encrypted envelope (secureChannel.py), which supplies the binding.
"""

import hashlib
import json
import os
from datetime import datetime

from cryptography.exceptions import InvalidSignature

CREDENTIAL_DOMAIN = b"veritrust-credential-v1\x00"
PLATFORM_CLAIM_DOMAIN = b"veritrust-derived-claim-v1\x00"
OPS = {"ge": lambda v, t: v >= t, "le": lambda v, t: v <= t}
TRUST_ORDER = {"platform_derived": 1, "issuer_signed": 2}


def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def predicate_name(field, op, threshold):
    if op not in OPS:
        raise ValueError(f"unsupported operator: {op}")
    return f"{field}_{op}_{threshold:g}"


def evaluate_predicate(value, op, threshold):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError("predicates apply to numeric values only")
    return OPS[op](value, threshold)


def _digest(salt, name, value):
    return hashlib.sha256(_canon([salt, name, value])).hexdigest()


# ------------------------------------------------------------- registry ---

class IssuerRegistry:
    def __init__(self):
        self._issuers = {}

    def add(self, issuer_id, public_key):
        self._issuers[issuer_id] = {"key": public_key, "active": True}

    def deactivate(self, issuer_id):
        self._issuers[issuer_id]["active"] = False

    def key_for(self, issuer_id):
        e = self._issuers.get(issuer_id)
        return e["key"] if e and e["active"] else None


# -------------------------------------------------------------- issuing ---

def issue_credential(issuer_key, *, issuer_id, credential_id, subject_id, claims,
                     predicate_catalog, issued_at, expires_at):
    """Return (credential, disclosures). The holder stores both; verifiers see only
    what the holder chooses to present. predicate_catalog: [(field, op, threshold)]."""
    if issued_at.tzinfo is None or expires_at.tzinfo is None or expires_at <= issued_at:
        raise ValueError("need timezone-aware issued_at < expires_at")
    items = dict(claims)
    for field, op, threshold in predicate_catalog:
        if field not in claims:
            raise KeyError(f"predicate on missing claim: {field}")
        items[predicate_name(field, op, threshold)] = evaluate_predicate(
            claims[field], op, threshold)
    disclosures = [[os.urandom(16).hex(), name, value] for name, value in items.items()]
    payload = {
        "iss": issuer_id, "jti": credential_id, "sub": subject_id,
        "iat": issued_at.isoformat(), "exp": expires_at.isoformat(),
        "digests": sorted(_digest(*d) for d in disclosures),
    }
    sig = issuer_key.sign(CREDENTIAL_DOMAIN + _canon(payload)).hex()
    return {"payload": payload, "signature": sig}, disclosures


# ----------------------------------------------------------- presenting ---

def present(credential, disclosures, names):
    """Holder-side: reveal only the named claims."""
    wanted = set(names)
    chosen = [d for d in disclosures if d[1] in wanted]
    missing = wanted - {d[1] for d in chosen}
    if missing:
        raise KeyError(f"claims not held: {sorted(missing)}")
    return {"credential": credential, "disclosed": chosen}


def verify_presentation(presentation, registry, revoked_ids, now):
    """Return {"valid", "reason", "issuer", "credential_id", "claims"}; every claim
    comes back labelled trust="issuer_signed"."""
    def fail(reason):
        return {"valid": False, "reason": reason, "issuer": None,
                "credential_id": None, "claims": {}}

    try:
        cred, disclosed = presentation["credential"], presentation["disclosed"]
        payload, sig = cred["payload"], bytes.fromhex(cred["signature"])
        issuer = payload["iss"]
        expires = datetime.fromisoformat(payload["exp"])
        issued = datetime.fromisoformat(payload["iat"])
        digests = set(payload["digests"])
    except (KeyError, TypeError, ValueError, AttributeError):
        return fail("MALFORMED_PRESENTATION")
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")

    key = registry.key_for(issuer)
    if key is None:
        return fail("UNKNOWN_OR_INACTIVE_ISSUER")
    try:
        key.verify(sig, CREDENTIAL_DOMAIN + _canon(payload))
    except InvalidSignature:
        return fail("BAD_ISSUER_SIGNATURE")
    if now >= expires or now < issued:
        return fail("CREDENTIAL_NOT_CURRENTLY_VALID")
    if payload["jti"] in revoked_ids:
        return fail("CREDENTIAL_REVOKED")

    claims = {}
    for item in disclosed:
        try:
            salt, name, value = item
        except (TypeError, ValueError):
            return fail("MALFORMED_PRESENTATION")
        if _digest(salt, name, value) not in digests:
            return fail("DISCLOSURE_NOT_IN_SIGNED_DIGESTS")
        if name in claims:
            return fail("DUPLICATE_DISCLOSURE")
        claims[name] = {"value": value, "trust": "issuer_signed"}
    return {"valid": True, "reason": "OK", "issuer": issuer,
            "credential_id": payload["jti"], "claims": claims}


# ------------------------------------------------- platform-derived claim --

def derive_platform_claim(platform_key, *, source_credential_id, field, op, threshold,
                          source_value, derived_at):
    """Platform computes a predicate for ANY threshold from a value it has already
    verified. Weaker than issuer_signed and labelled as such. The source value is
    not included in the claim."""
    body = {
        "claim": predicate_name(field, op, threshold),
        "value": evaluate_predicate(source_value, op, threshold),
        "trust": "platform_derived",
        "basis": {"source_credential_id": source_credential_id, "field": field,
                  "op": op, "threshold": threshold},
        "derived_at": derived_at.isoformat(),
        "note": "Computed by VeriTrust; not attested by the issuing institution.",
    }
    return {"body": body,
            "signature": platform_key.sign(PLATFORM_CLAIM_DOMAIN + _canon(body)).hex()}


def verify_platform_claim(platform_public, claim):
    try:
        platform_public.verify(bytes.fromhex(claim["signature"]),
                               PLATFORM_CLAIM_DOMAIN + _canon(claim["body"]))
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return {"valid": False, "reason": "BAD_PLATFORM_SIGNATURE"}
    if claim["body"].get("trust") != "platform_derived":
        return {"valid": False, "reason": "WRONG_TRUST_LABEL"}
    return {"valid": True, "reason": "OK"}


# ----------------------------------------------------------- planning -----

def plan_minimal_disclosure(need, issuer_claim_names, can_derive_on_platform,
                            min_trust="issuer_signed", allow_raw_fallback=False):
    """Pick the least-revealing way to satisfy one need such as
    {"field": "percentage", "op": "ge", "threshold": 60}.

    Preference: issuer-signed predicate > platform-derived predicate (only if the
    receiver accepts that trust level) > raw value (only if explicitly allowed).
    """
    field, op, threshold = need["field"], need["op"], need["threshold"]
    name = predicate_name(field, op, threshold)
    if name in issuer_claim_names:
        return {"method": "issuer_signed_predicate", "claim": name,
                "trust": "issuer_signed", "reveals": "result only"}
    if (can_derive_on_platform
            and TRUST_ORDER["platform_derived"] >= TRUST_ORDER[min_trust]):
        return {"method": "platform_derived_predicate", "claim": name,
                "trust": "platform_derived", "reveals": "result only"}
    if allow_raw_fallback and field in issuer_claim_names:
        return {"method": "raw_value", "claim": field, "trust": "issuer_signed",
                "reveals": "exact value"}
    return {"method": "UNSATISFIABLE", "claim": name, "trust": None, "reveals": None}


def implied_range(disclosed_claims, field):
    """What a receiver can infer about `field` from disclosed predicate results.
    Returns (low, high) with None for unbounded; approximate (ignores inclusivity)."""
    low, high = None, None
    for name, info in disclosed_claims.items():
        parts = name.rsplit("_", 2)
        if len(parts) != 3 or parts[0] != field or parts[1] not in OPS:
            continue
        op, t, result = parts[1], float(parts[2]), info["value"]
        if (op == "ge") == bool(result):          # ge true or le false -> lower bound
            low = t if low is None else max(low, t)
        else:                                     # ge false or le true -> upper bound
            high = t if high is None else min(high, t)
    return (low, high)
