import io
import unittest
from datetime import datetime, timedelta, timezone

import numpy as np
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pypdf import PdfReader
from PIL import Image, ImageDraw

import disclosure as ds
from authorization import Consent, authorize_release
from purposeEngine import evaluate_disclosure

NOW = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
DOC = {
    "student_name": "Asha Rao", "degree": "B.E. CSE", "university": "VTU",
    "graduation_year": "2025", "registration_number": "2K21CS001",
    "home_address": "12 Secret Lane, Hubballi", "percentage": "78.4",
}
REQUIRED = {"student_name", "degree", "university", "graduation_year"}


def authorized(consented=REQUIRED):
    ev = evaluate_disclosure("academic_document", "qualification_verification",
                             "recruiter", True, REQUIRED, set(DOC))
    c = Consent("req-1", True, frozenset(consented), NOW + timedelta(hours=1))
    return authorize_release(ev, c, NOW)


def pdf_text(data):
    reader = PdfReader(io.BytesIO(data))
    return "\n".join(p.extract_text() for p in reader.pages) + str(reader.metadata)


def build(released=None):
    return ds.build_disclosure_pdf(
        released or ds.assemble_released_values(DOC, authorized()),
        receipt_number=777, recipient_label="Acme Recruiters", issued_at=NOW,
        authenticity_status="SIGNATURE_VERIFIED")


class Assembly(unittest.TestCase):
    def test_only_authorized_fields_are_assembled(self):
        released = ds.assemble_released_values(DOC, authorized())
        self.assertEqual(set(released), REQUIRED)
        self.assertNotIn("home_address", released)

    def test_unauthorized_cannot_assemble(self):
        denied = authorize_release(
            evaluate_disclosure("academic_document", "qualification_verification",
                                "recruiter", True, REQUIRED, set(DOC)), None, NOW)
        with self.assertRaises(PermissionError):
            ds.assemble_released_values(DOC, denied)

    def test_missing_source_value_raises(self):
        with self.assertRaises(KeyError):
            ds.assemble_released_values({"student_name": "x"}, authorized())


class DisclosurePdf(unittest.TestCase):
    def test_contains_released_values(self):
        text = pdf_text(build())
        for value in ("Asha Rao", "B.E. CSE", "VTU", "2025"):
            self.assertIn(value, text)

    def test_excluded_values_absent_from_text_metadata_and_raw_bytes(self):
        data = build()
        text = pdf_text(data)
        for secret in ("Secret Lane", "2K21CS001", "78.4"):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret.encode(), data)

    def test_visible_watermark_carries_receipt_and_recipient(self):
        text = pdf_text(build())
        self.assertIn("Receipt 777", text)
        self.assertIn("Acme Recruiters", text)

    def test_authenticity_and_claim_type_are_labelled(self):
        text = pdf_text(build())
        self.assertIn("SIGNATURE_VERIFIED", text)
        self.assertIn("extracted_unverified", text)


class Receipts(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.pdf = build()
        self.receipt = ds.issue_receipt(
            self.key, receipt_number=777, request_id="req-1", recipient_id="org-1",
            released_fields=REQUIRED, policy_version="1.0",
            authenticity_status="SIGNATURE_VERIFIED",
            artifact_sha256=ds.sha256_hex(self.pdf), issued_at=NOW,
            expires_at=NOW + timedelta(days=7),
            claim_types={"degree": "issuer_signed"})

    def test_valid_receipt_verifies_against_artifact(self):
        r = ds.verify_receipt(self.key.public_key(), self.receipt, self.pdf, NOW)
        self.assertTrue(r["valid"])

    def test_receipt_holds_field_names_not_values(self):
        raw = str(self.receipt)
        self.assertNotIn("Asha Rao", raw)
        self.assertEqual(self.receipt["body"]["claim_types"]["degree"], "issuer_signed")
        self.assertEqual(self.receipt["body"]["claim_types"]["university"],
                         "extracted_unverified")

    def test_tampered_receipt_rejected(self):
        self.receipt["body"]["released_fields"].append("home_address")
        r = ds.verify_receipt(self.key.public_key(), self.receipt)
        self.assertEqual(r["reason"], "BAD_SIGNATURE")

    def test_wrong_platform_key_rejected(self):
        other = Ed25519PrivateKey.generate().public_key()
        self.assertFalse(ds.verify_receipt(other, self.receipt)["valid"])

    def test_modified_artifact_rejected(self):
        r = ds.verify_receipt(self.key.public_key(), self.receipt, self.pdf + b"x", NOW)
        self.assertEqual(r["reason"], "ARTIFACT_MODIFIED")

    def test_expired_receipt_rejected(self):
        r = ds.verify_receipt(self.key.public_key(), self.receipt, self.pdf,
                              NOW + timedelta(days=8))
        self.assertEqual(r["reason"], "RECEIPT_EXPIRED")

    def test_input_validation(self):
        kw = dict(receipt_number=1, request_id="r", recipient_id="o",
                  released_fields=["a"], policy_version="1", authenticity_status="X",
                  artifact_sha256="0", issued_at=NOW)
        with self.assertRaises(ValueError):
            ds.issue_receipt(self.key, expires_at=NOW, **kw)
        with self.assertRaises(ValueError):
            ds.issue_receipt(self.key, expires_at=NOW + timedelta(days=1),
                             claim_types={"a": "made_up"}, **kw)


class ScanRedaction(unittest.TestCase):
    def setUp(self):
        self.img = Image.new("RGB", (400, 200), "white")
        d = ImageDraw.Draw(self.img)
        d.text((20, 20), "Name: Asha Rao", fill="black")
        d.text((20, 120), "Address: 12 Secret Lane", fill="black")
        self.img.info["comment"] = "scanner-serial-12345"
        self.box = (10, 110, 390, 140)

    def test_region_pixels_replaced_and_verifiable(self):
        out = ds.redact_image_regions(self.img, [self.box])
        self.assertTrue(ds.region_is_blank(out, self.box))
        self.assertFalse(ds.region_is_blank(self.img, self.box))

    def test_unredacted_area_preserved(self):
        out = ds.redact_image_regions(self.img, [self.box])
        top = (0, 0, 400, 100)
        self.assertTrue((np.asarray(out.crop(top)) == np.asarray(self.img.crop(top))).all())

    def test_source_metadata_not_carried_over(self):
        out = ds.redact_image_regions(self.img, [self.box])
        self.assertEqual(out.info, {})

    def test_original_not_modified(self):
        before = np.array(self.img)
        ds.redact_image_regions(self.img, [self.box])
        self.assertTrue((np.asarray(self.img) == before).all())

    def test_box_outside_image_rejected(self):
        with self.assertRaises(ValueError):
            ds.redact_image_regions(self.img, [(0, 0, 500, 50)])


if __name__ == "__main__":
    unittest.main()
