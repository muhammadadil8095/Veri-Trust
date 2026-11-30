"""Shared fixtures: a complete VeriTrust world with a controllable clock.

Used by the service tests, the end-to-end demo and the evaluation harness so all
three exercise exactly the same code paths.
"""

import io
import os
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PIL import Image, ImageDraw, ImageFont

import predicates
import zkrange
import studentAuth
from receiver_client import ReceiverClient, _raw_hex
from service import VeriTrustService

START = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
PASSWORD = "correct horse battery"
FONT = "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"
CATALOG = [("percentage", "ge", 40), ("percentage", "ge", 60), ("percentage", "ge", 75),
           ("cgpa", "ge", 7)]


def sample_claims(name="Asha Rao", reg="2K21CS001", percentage=78.4, cgpa=8.1):
    return {"student_name": name, "registration_number": reg, "degree": "B.E. Computer Science",
            "university": "VTU", "graduation_year": 2025, "percentage": percentage,
            "cgpa": cgpa, "home_address": "12 Secret Lane, Hubballi"}


def render_scan(lines):
    font = (ImageFont.truetype(FONT, 30) if os.path.exists(FONT)
            else ImageFont.load_default(size=30))
    img = Image.new("RGB", (1000, 60 * len(lines) + 40), "white")
    d = ImageDraw.Draw(img)
    for i, line in enumerate(lines):
        d.text((40, 30 + i * 60), line, fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


class Env:
    def __init__(self, store=None, keys=None):
        self.t = START
        self.svc = VeriTrustService(store=store, keys=keys, clock=lambda: self.t)
        self.issuer_key = Ed25519PrivateKey.generate()
        self.secrets = {}
        self.admin_secret = self.svc.bootstrap_admin("admin", PASSWORD)["totp_secret_hex"]
        self.admin = self.login("admin", self.admin_secret, admin=True)
        self.svc.register_issuer(self.admin, "vtu", _raw_hex(self.issuer_key.public_key()))

    def advance(self, **kw):
        self.t += timedelta(**kw)

    def otp(self, secret_hex):
        return studentAuth.totp_code(bytes.fromhex(secret_hex), int(self.t.timestamp()) // 30)

    def login(self, ident, secret_hex, admin=False):
        self.advance(seconds=31)                      # fresh TOTP step each login
        fn = self.svc.admin_login if admin else self.svc.student_login
        return fn(ident, PASSWORD, self.otp(secret_hex))["session_token"]

    def new_student(self, student_id):
        self.secrets[student_id] = self.svc.student_register(student_id, PASSWORD)["totp_secret_hex"]
        return self.login(student_id, self.secrets[student_id])

    def issue(self, student_id, claims=None, credential_id=None, days=365, catalog=CATALOG):
        claims = claims or sample_claims()
        return predicates.issue_credential(
            self.issuer_key, issuer_id="vtu", credential_id=credential_id or f"cred-{student_id}",
            subject_id=student_id, claims=claims, predicate_catalog=catalog,
            issued_at=self.t - timedelta(days=1), expires_at=self.t + timedelta(days=days))

    def issue_zk(self, student_id, claims, credential_id, fields=("percentage", "cgpa")):
        out = []
        for f in fields:
            if f in claims:
                att, opening = zkrange.issue_commitment(
                    self.issuer_key, "vtu", student_id, f, claims[f], credential_id=credential_id)
                out.append({"attestation": att,
                            "opening": {"x": str(opening["x"]), "r": str(opening["r"])}})
        return out

    def upload(self, token, student_id, document_type="academic_document", zk=False, **kw):
        cred, discs = self.issue(student_id, **kw)
        commitments = None
        if zk:
            claims = kw.get("claims") or sample_claims()
            commitments = self.issue_zk(student_id, claims, cred["payload"]["jti"])
        return self.svc.upload_credential(token, document_type, cred, discs, commitments)

    def receiver(self, receiver_id, category, approve=True, org=None):
        client = ReceiverClient(receiver_id, self.svc, clock=lambda: self.t)
        client.register(org or receiver_id.title(), category)
        if approve:
            self.svc.approve_receiver(self.admin, receiver_id)
        return client
