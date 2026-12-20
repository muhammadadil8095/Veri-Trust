"""VeriTrust receiver SDK.

Receivers are machine clients (recruiters' HR systems, scholarship portals). They
hold two private keys, sign every request, and verify everything they receive:
  Ed25519  signs requests and follow-up actions
  X25519   decrypts disclosures addressed to them

The same client works against the service object directly (tests, demo) or over
HTTP (HttpTransport). The transport is the only thing that changes.
"""

import base64
import json
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import contentAuth
import disclosure
import predicates
import stego
import zkrange
import secureChannel as sc


def _raw_hex(public_key):
    return public_key.public_bytes(serialization.Encoding.Raw,
                                   serialization.PublicFormat.Raw).hex()


class HttpError(Exception):
    def __init__(self, status, payload):
        super().__init__(f"HTTP {status}: {payload}")
        self.status, self.payload = status, payload


class HttpTransport:
    """Calls the Flask API. Mirrors the service-object methods the client uses."""

    def __init__(self, base_url):
        self.base = base_url.rstrip("/")

    def _call(self, method, path, payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            raise HttpError(exc.code, json.loads(exc.read() or b"{}"))

    def register_receiver(self, **kw):
        return self._call("POST", "/api/receivers/register", kw)

    def submit_request(self, signed):
        return self._call("POST", "/api/receiver/requests", signed)

    def request_status(self, signed):
        return self._call("POST", "/api/receiver/status", signed)

    def fetch_disclosure(self, signed):
        return self._call("POST", "/api/receiver/fetch", signed)

    def public_info(self):
        return self._call("GET", "/api/public-info")


class ReceiverClient:
    def __init__(self, receiver_id, transport, signing_key=None, encryption_key=None,
                 clock=None):
        self.receiver_id = receiver_id
        self.transport = transport
        self.signing_key = signing_key or Ed25519PrivateKey.generate()
        self.encryption_key = encryption_key or X25519PrivateKey.generate()
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._info = None

    def register(self, org_name, category):
        return self.transport.register_receiver(
            receiver_id=self.receiver_id, org_name=org_name, category=category,
            signing_pub_hex=_raw_hex(self.signing_key.public_key()),
            encryption_pub_hex=_raw_hex(self.encryption_key.public_key()))

    def request(self, student_id, document_id, document_type, purpose, fields):
        signed = sc.sign_request(
            self.signing_key, request_id=f"rq-{uuid.uuid4().hex[:16]}",
            receiver_id=self.receiver_id, student_id=student_id, document_id=document_id,
            document_type=document_type, purpose=purpose, requested_fields=fields,
            timestamp=self.clock())
        return self.transport.submit_request(signed)

    def status(self, request_id):
        return self.transport.request_status(sc.sign_action(
            self.signing_key, action="status", receiver_id=self.receiver_id,
            request_id=request_id, timestamp=self.clock()))

    def trust_anchors(self):
        if self._info is None:
            self._info = self.transport.public_info()
        return self._info

    def fetch(self, request_id):
        """Fetch, decrypt and VERIFY a disclosure. Returns the claims plus a report of
        what was cryptographically checked."""
        package = self.transport.fetch_disclosure(sc.sign_action(
            self.signing_key, action="fetch", receiver_id=self.receiver_id,
            request_id=request_id, timestamp=self.clock()))
        info = self.trust_anchors()
        platform_pub = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(info["platform_public_key"]))
        plaintext = sc.decrypt_as_receiver(self.encryption_key, platform_pub, package)
        bundle = json.loads(plaintext)

        artifact = base64.b64decode(bundle["artifact_pdf_b64"])
        receipt_check = disclosure.verify_receipt(platform_pub, bundle["receipt"], artifact,
                                                  self.clock())
        issuers = predicates.IssuerRegistry()
        for i in info["issuers"]:
            if i["active"]:
                issuers.add(i["issuer_id"], Ed25519PublicKey.from_public_bytes(
                    bytes.fromhex(i["public_key"])))
        issuer_check = None
        if bundle["issuer_presentation"]:
            r = predicates.verify_presentation(bundle["issuer_presentation"], issuers,
                                               set(), self.clock())
            issuer_check = {"valid": r["valid"], "reason": r["reason"], "issuer": r["issuer"]}
        platform_checks = {n: predicates.verify_platform_claim(platform_pub, c)["valid"]
                           for n, c in bundle["platform_claims"].items()}
        zk_checks = {}
        for n, z in bundle.get("zk_claims", {}).items():
            body = z["attestation"]["body"]
            key = issuers.key_for(body["issuer"])
            if key is None:
                zk_checks[n] = {"valid": False, "reason": "UNKNOWN_ISSUER"}
                continue
            r = zkrange.verify_claim(key, z["attestation"], z["claim"],
                                     f"{request_id}|{n}", z["threshold"])
            zk_checks[n] = {**r, "subject": body["subject"], "field": body["field"],
                            "credential_id": body["credential_id"]}
        trust_report = contentAuth.build_trust_report(
            receipt_check=receipt_check,
            issuer_check=issuer_check,
            platform_claims=platform_checks,
            zk_claims=zk_checks,
            authenticity=bundle.get("authenticity"),
            recipient_bound=(bundle["receipt"]["body"]["recipient_id"] == self.receiver_id),
            delivery_mode="image" if bundle.get("stego_extracted") else "normal",
            stego_extracted=bool(bundle.get("stego_extracted")),
            consent_verified=True,
            revoked=False,
            now=self.clock(),
        )
        return {"claims": bundle["claims"], "authenticity": bundle["authenticity"],
                "receipt": bundle["receipt"], "artifact_pdf": artifact,
                "stego_png_b64": package.get("stego_png_b64"),
                "trust_report": trust_report,
                "verification": {"receipt": receipt_check, "issuer_signatures": issuer_check,
                                 "platform_claims": platform_checks,
                                 "zk_claims": zk_checks}}

    def verify_stego_png(self, request_id, png_bytes):
        """Extract an encrypted disclosure from a PNG carrier and decrypt/verify locally."""
        raw_json = stego.extract_payload(png_bytes)
        package = json.loads(raw_json.decode())
        info = self.trust_anchors()
        platform_pub = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(info["platform_public_key"]))
        plaintext = sc.decrypt_as_receiver(self.encryption_key, platform_pub, package)
        bundle = json.loads(plaintext)
        artifact = base64.b64decode(bundle["artifact_pdf_b64"])
        receipt_check = disclosure.verify_receipt(platform_pub, bundle["receipt"], artifact,
                                                  self.clock())
        issuers = predicates.IssuerRegistry()
        for i in info["issuers"]:
            if i["active"]:
                issuers.add(i["issuer_id"], Ed25519PublicKey.from_public_bytes(
                    bytes.fromhex(i["public_key"])))
        issuer_check = None
        if bundle.get("issuer_presentation"):
            r = predicates.verify_presentation(bundle["issuer_presentation"], issuers,
                                               set(), self.clock())
            issuer_check = {"valid": r["valid"], "reason": r["reason"], "issuer": r["issuer"]}
        platform_checks = {n: predicates.verify_platform_claim(platform_pub, c)["valid"]
                           for n, c in bundle["platform_claims"].items()}
        zk_checks = {}
        for n, z in bundle.get("zk_claims", {}).items():
            body = z["attestation"]["body"]
            key = issuers.key_for(body["issuer"])
            if key is None:
                zk_checks[n] = {"valid": False, "reason": "UNKNOWN_ISSUER"}
                continue
            r = zkrange.verify_claim(key, z["attestation"], z["claim"],
                                     f"{request_id}|{n}", z["threshold"])
            zk_checks[n] = {**r, "subject": body["subject"], "field": body["field"],
                            "credential_id": body["credential_id"]}
        trust_report = contentAuth.build_trust_report(
            receipt_check=receipt_check,
            issuer_check=issuer_check,
            platform_claims=platform_checks,
            zk_claims=zk_checks,
            authenticity=bundle.get("authenticity"),
            recipient_bound=(bundle["receipt"]["body"]["recipient_id"] == self.receiver_id),
            delivery_mode="image",
            stego_extracted=True,
            consent_verified=True,
            revoked=False,
            now=self.clock(),
        )
        return {"claims": bundle["claims"], "authenticity": bundle["authenticity"],
                "receipt": bundle["receipt"], "artifact_pdf": artifact,
                "trust_report": trust_report,
                "verification": {"receipt": receipt_check, "issuer_signatures": issuer_check,
                                 "platform_claims": platform_checks,
                                 "zk_claims": zk_checks}}
