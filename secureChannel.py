"""VeriTrust receiver authentication and recipient-bound encryption.

Key separation (one key, one job):
  receiver Ed25519  -> signs disclosure requests (authentication, non-repudiation)
  receiver X25519   -> receives encrypted disclosures (confidentiality)
  platform Ed25519  -> signs receipts and ciphertext envelopes
  master key (AES)  -> wraps per-document keys at rest; kept apart from the data
Ed25519 is never used for encryption.

What this does NOT do: it cannot stop an approved receiver from copying what
they legitimately decrypted. Traceability (watermark/receipt) covers that.
"""

import hashlib
import json
import os
from datetime import datetime, timedelta

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

REQUEST_DOMAIN = b"veritrust-request-v1\x00"
ENVELOPE_DOMAIN = b"veritrust-envelope-v1\x00"
MAX_CLOCK_SKEW = timedelta(minutes=5)
REQUEST_FIELDS = ("request_id", "receiver_id", "student_id", "document_id",
                  "document_type", "purpose", "requested_fields", "timestamp", "nonce")
ACTION_DOMAIN = b"veritrust-action-v1\x00"
ACTION_FIELDS = ("action", "receiver_id", "request_id", "timestamp", "nonce")
ACTIONS = frozenset({"fetch", "status"})


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def raw_public_bytes(public_key):
    return public_key.public_bytes(serialization.Encoding.Raw,
                                   serialization.PublicFormat.Raw)


# ------------------------------------------------------ receiver registry --

class ReceiverRegistry:
    """Public keys of receivers. Keys only become usable after admin approval."""

    def __init__(self):
        self._entries = {}

    def register(self, receiver_id, signing_public, encryption_public):
        if receiver_id in self._entries:
            raise ValueError("receiver already registered")
        self._entries[receiver_id] = {
            "signing": signing_public, "encryption": encryption_public,
            "approved": False, "revoked": False}

    def approve(self, receiver_id):
        self._entries[receiver_id]["approved"] = True

    def revoke(self, receiver_id):
        self._entries[receiver_id]["revoked"] = True

    def active(self, receiver_id):
        e = self._entries.get(receiver_id)
        return e if e and e["approved"] and not e["revoked"] else None


# ----------------------------------------------------------- replay guard --

class ReplayGuard:
    """Remembers (receiver, nonce) for as long as a timestamp could still pass."""

    def __init__(self, window=MAX_CLOCK_SKEW * 2):
        self._seen = {}
        self._window = window

    def check_and_record(self, receiver_id, nonce, now):
        self._seen = {k: t for k, t in self._seen.items() if now - t < self._window}
        key = (receiver_id, nonce)
        if key in self._seen:
            return False
        self._seen[key] = now
        return True


# -------------------------------------------------------- signed requests --

def new_nonce():
    return os.urandom(16).hex()


def sign_request(signing_key, *, request_id, receiver_id, student_id, document_id,
                 document_type, purpose, requested_fields, timestamp, nonce=None):
    """Sign a disclosure request. Target student and document are signed too, so a
    valid request cannot be redirected to someone else's document."""
    body = {
        "request_id": request_id, "receiver_id": receiver_id,
        "student_id": student_id, "document_id": document_id,
        "document_type": document_type, "purpose": purpose,
        "requested_fields": sorted(requested_fields),
        "timestamp": timestamp.isoformat(), "nonce": nonce or new_nonce(),
    }
    sig = signing_key.sign(REQUEST_DOMAIN + canonical(body))
    return {"body": body, "signature": sig.hex()}


def sign_action(signing_key, *, action, receiver_id, request_id, timestamp, nonce=None):
    """Sign a follow-up action on an existing request (fetch the disclosure, poll status)."""
    if action not in ACTIONS:
        raise ValueError(f"unknown action: {action}")
    body = {"action": action, "receiver_id": receiver_id, "request_id": request_id,
            "timestamp": timestamp.isoformat(), "nonce": nonce or new_nonce()}
    sig = signing_key.sign(ACTION_DOMAIN + canonical(body))
    return {"body": body, "signature": sig.hex()}


def _verify_signed(registry, replay_guard, signed, now, domain, fields):
    """Shared verifier. Order matters: the nonce is consumed only after the signature
    verifies, so forged messages cannot burn a real receiver's nonces."""
    def fail(reason):
        return {"valid": False, "reason": reason, "body": None}

    try:
        body, sig = signed["body"], bytes.fromhex(signed["signature"])
        if set(body) != set(fields):
            return fail("MALFORMED_REQUEST")
        sent_at = datetime.fromisoformat(body["timestamp"])
        if sent_at.tzinfo is None or now.tzinfo is None:
            return fail("MALFORMED_REQUEST")
    except (KeyError, TypeError, ValueError, AttributeError):
        return fail("MALFORMED_REQUEST")

    entry = registry.active(body["receiver_id"])
    if entry is None:
        return fail("RECEIVER_NOT_ACTIVE")
    try:
        entry["signing"].verify(sig, domain + canonical(body))
    except InvalidSignature:
        return fail("BAD_SIGNATURE")
    if abs(now - sent_at) > MAX_CLOCK_SKEW:
        return fail("TIMESTAMP_OUT_OF_WINDOW")
    if not replay_guard.check_and_record(body["receiver_id"], body["nonce"], now):
        return fail("REPLAYED_NONCE")
    return {"valid": True, "reason": "OK", "body": body}


def verify_request(registry, replay_guard, signed, now):
    """Return {"valid", "reason", "body"} for a signed disclosure request."""
    return _verify_signed(registry, replay_guard, signed, now,
                          REQUEST_DOMAIN, REQUEST_FIELDS)


def verify_action(registry, replay_guard, signed, now, expected_action):
    """Return {"valid", "reason", "body"} for a signed follow-up action."""
    result = _verify_signed(registry, replay_guard, signed, now,
                            ACTION_DOMAIN, ACTION_FIELDS)
    if result["valid"] and result["body"]["action"] != expected_action:
        return {"valid": False, "reason": "WRONG_ACTION", "body": None}
    return result


# ------------------------------------------- recipient-bound encryption ----

def _kdf(shared, eph_pub, recipient_pub):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=eph_pub + recipient_pub,
                info=b"veritrust-disclosure-v1").derive(shared)


def encrypt_for_receiver(recipient_public, plaintext, binding, platform_signing_key):
    """Ephemeral X25519 + HKDF + AES-256-GCM; `binding` (receipt, request, recipient)
    is authenticated as AAD; the envelope is signed by the platform."""
    eph = X25519PrivateKey.generate()
    eph_pub = raw_public_bytes(eph.public_key())
    recipient_raw = raw_public_bytes(recipient_public)
    key = _kdf(eph.exchange(recipient_public), eph_pub, recipient_raw)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, canonical(binding))
    envelope = {"binding": binding, "ephemeral_public": eph_pub.hex(),
                "nonce": nonce.hex(), "ciphertext": ct.hex()}
    sig = platform_signing_key.sign(ENVELOPE_DOMAIN + canonical(envelope))
    return {"envelope": envelope, "signature": sig.hex()}


def decrypt_as_receiver(recipient_private, platform_public, package,
                        expected_binding=None):
    """Return plaintext, or raise ValueError (wrong key / tampered / wrong binding)."""
    env = package["envelope"]
    try:
        platform_public.verify(bytes.fromhex(package["signature"]),
                               ENVELOPE_DOMAIN + canonical(env))
    except (InvalidSignature, ValueError):
        raise ValueError("ENVELOPE_SIGNATURE_INVALID")
    if expected_binding is not None and env["binding"] != expected_binding:
        raise ValueError("BINDING_MISMATCH")
    eph_pub = bytes.fromhex(env["ephemeral_public"])
    recipient_raw = raw_public_bytes(recipient_private.public_key())
    key = _kdf(recipient_private.exchange(X25519PublicKey.from_public_bytes(eph_pub)),
               eph_pub, recipient_raw)
    try:
        return AESGCM(key).decrypt(bytes.fromhex(env["nonce"]),
                                   bytes.fromhex(env["ciphertext"]),
                                   canonical(env["binding"]))
    except InvalidTag:
        raise ValueError("DECRYPTION_FAILED")


# ------------------------------------------------- encryption at rest ------

def seal_document(master_key, document_id, plaintext):
    """Envelope encryption: random per-document key, wrapped under the master key.
    document_id is AAD, so ciphertexts cannot be swapped between records."""
    if len(master_key) != 32:
        raise ValueError("master key must be 32 bytes")
    dek, aad = os.urandom(32), document_id.encode()
    n1, n2 = os.urandom(12), os.urandom(12)
    return {"document_id": document_id,
            "wrapped_key": (n1 + AESGCM(master_key).encrypt(n1, dek, aad)).hex(),
            "ciphertext": (n2 + AESGCM(dek).encrypt(n2, plaintext, aad)).hex()}


def unseal_document(master_key, sealed, document_id):
    aad = document_id.encode()
    try:
        w = bytes.fromhex(sealed["wrapped_key"])
        dek = AESGCM(master_key).decrypt(w[:12], w[12:], aad)
        c = bytes.fromhex(sealed["ciphertext"])
        return AESGCM(dek).decrypt(c[:12], c[12:], aad)
    except (InvalidTag, ValueError):
        raise ValueError("UNSEAL_FAILED")


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()
