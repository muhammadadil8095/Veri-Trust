import io
import os
import unittest
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PIL import Image, ImageDraw, ImageFont

import authenticity as au
import documentProcessor as dp
import predicates as pr

NOW = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
FONT = "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"
CLAIMS = {"student_name": "Asha Rao", "registration_number": "2K21CS001",
          "degree": "B.E. Computer Science", "university": "VTU",
          "graduation_year": 2025, "percentage": 78.4}


def render(lines, size=(1000, 460)):
    font = ImageFont.truetype(FONT, 30) if os.path.exists(FONT) else ImageFont.load_default(size=30)
    img = Image.new("RGB", size, "white")
    d = ImageDraw.Draw(img)
    for i, line in enumerate(lines):
        d.text((40, 30 + i * 60), line, fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


class Parsing(unittest.TestCase):
    TEXT = ("Student Name: Asha Rao\nReg No: 2K21CS001\nDegree: B.E. CSE\n"
            "University: VTU\nGraduation Year: 2025\nPercentage: 78.4 %\nRandom heading")

    def test_fields_parsed_and_typed(self):
        f = dp.parse_fields(self.TEXT, "academic_document")["fields"]
        self.assertEqual(f["registration_number"], "2K21CS001")
        self.assertEqual(f["graduation_year"], 2025)
        self.assertEqual(f["percentage"], 78.4)

    def test_unrecognised_lines_reported_not_guessed(self):
        r = dp.parse_fields(self.TEXT + "\nFavourite colour: blue", "academic_document")
        self.assertIn("Random heading", r["unparsed_lines"])
        self.assertIn("Favourite colour: blue", r["unparsed_lines"])
        self.assertNotIn("favourite_colour", r["fields"])

    def test_bad_number_not_invented(self):
        r = dp.parse_fields("Percentage: abc", "academic_document")
        self.assertEqual(r["fields"], {})
        self.assertEqual(r["unparsed_lines"], ["Percentage: abc"])

    def test_id_card_aliases(self):
        r = dp.parse_fields("Name: Asha\nUSN: 2K21CS001\nCollege: KLS VDIT\nValid upto: 2026",
                            "student_id_card")["fields"]
        self.assertEqual(set(r), {"student_name", "student_id", "college_name", "valid_until"})

    def test_real_ocr_roundtrip(self):
        png = render(["Student Name: Asha Rao", "Registration Number: 2K21CS001",
                      "Degree: B.E. Computer Science", "University: VTU",
                      "Graduation Year: 2025", "Percentage: 78.4"])
        r = dp.process_scan(png, "academic_document")
        self.assertEqual(r["fields"]["registration_number"], "2K21CS001")
        self.assertEqual(r["fields"]["percentage"], 78.4)
        self.assertEqual(r["file_sha256"], dp.sha256_hex(png))


class Authenticity(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.registry = pr.IssuerRegistry()
        self.registry.add("vtu", self.key.public_key())
        self.cred, self.discs = pr.issue_credential(
            self.key, issuer_id="vtu", credential_id="c1", subject_id="asha",
            claims=CLAIMS, predicate_catalog=[("percentage", "ge", 60)],
            issued_at=NOW - timedelta(days=1), expires_at=NOW + timedelta(days=365))
        self.records = {("vtu", "2K21CS001"): dict(CLAIMS)}

    def verify(self, **kw):
        return au.verify_document(issuer_registry=self.registry, now=NOW, **kw)

    def presentation(self, cred=None, discs=None):
        return {"credential": cred or self.cred, "disclosed": discs or self.discs}

    # -- signed credentials
    def test_valid_signed_credential(self):
        self.assertEqual(self.verify(credential_presentation=self.presentation())["status"],
                         au.SIGNATURE_VERIFIED)

    def test_modified_signed_credential_flagged(self):
        discs = [list(d) for d in self.discs]
        for d in discs:
            if d[1] == "percentage":
                d[2] = 95.0
        r = self.verify(credential_presentation=self.presentation(discs=discs))
        self.assertEqual(r["status"], au.FLAGGED)

    def test_tampered_credential_payload_flagged(self):
        import copy
        cred = copy.deepcopy(self.cred)
        cred["payload"]["sub"] = "mallory"
        self.assertEqual(self.verify(credential_presentation=self.presentation(cred))["status"],
                         au.FLAGGED)

    def test_unknown_issuer_unverified_not_flagged(self):
        r = au.verify_document(issuer_registry=pr.IssuerRegistry(), now=NOW,
                               credential_presentation=self.presentation())
        self.assertEqual(r["status"], au.UNVERIFIED)

    def test_wrong_key_for_known_issuer_flagged(self):
        cred, discs = pr.issue_credential(
            Ed25519PrivateKey.generate(), issuer_id="vtu", credential_id="c9",
            subject_id="x", claims=CLAIMS, predicate_catalog=[],
            issued_at=NOW - timedelta(days=1), expires_at=NOW + timedelta(days=1))
        self.assertEqual(self.verify(credential_presentation=self.presentation(cred, discs))["status"],
                         au.FLAGGED)

    def test_expired_and_revoked_flagged(self):
        late = au.verify_document(issuer_registry=self.registry, now=NOW + timedelta(days=500),
                                  credential_presentation=self.presentation())
        self.assertEqual(late["status"], au.FLAGGED)
        revoked = self.verify(credential_presentation=self.presentation(),
                              revoked_ids={"c1"})
        self.assertEqual(revoked["status"], au.FLAGGED)

    def test_signed_credential_never_downgraded_by_missing_legacy_evidence(self):
        r = self.verify(credential_presentation=self.presentation(), extracted_fields={})
        self.assertEqual(r["status"], au.SIGNATURE_VERIFIED)

    # -- legacy documents
    def test_issuer_record_match(self):
        r = self.verify(claimed_issuer_id="vtu", extracted_fields=dict(CLAIMS),
                        issuer_records=self.records)
        self.assertEqual(r["status"], au.ISSUER_VERIFIED)
        self.assertTrue(r["limitations"])

    def test_issuer_record_with_one_altered_field_flagged(self):
        f = dict(CLAIMS, percentage=88.4)
        r = self.verify(claimed_issuer_id="vtu", extracted_fields=f,
                        issuer_records=self.records)
        self.assertEqual(r["status"], au.FLAGGED)
        self.assertIn("percentage", r["evidence"][0])

    def test_issuer_record_revoked_flagged(self):
        rec = {("vtu", "2K21CS001"): dict(CLAIMS, status="revoked")}
        r = self.verify(claimed_issuer_id="vtu", extracted_fields=dict(CLAIMS),
                        issuer_records=rec)
        self.assertEqual(r["status"], au.FLAGGED)

    def test_too_few_matching_fields_not_enough(self):
        r = self.verify(claimed_issuer_id="vtu",
                        extracted_fields={"registration_number": "2K21CS001",
                                          "degree": "B.E. Computer Science"},
                        issuer_records=self.records)
        self.assertEqual(r["status"], au.UNVERIFIED)

    def test_record_of_unregistered_issuer_ignored(self):
        r = self.verify(claimed_issuer_id="fake-univ", extracted_fields=dict(CLAIMS),
                        issuer_records={("fake-univ", "2K21CS001"): dict(CLAIMS)})
        self.assertEqual(r["status"], au.UNVERIFIED)

    def test_trusted_hash_gives_integrity_only(self):
        r = self.verify(file_sha256="ab" * 32, trusted_hashes={"ab" * 32})
        self.assertEqual(r["status"], au.INTEGRITY_CHECKED)
        self.assertIn("not that it was genuinely issued", r["limitations"][0])

    def test_altered_file_does_not_match_trusted_hash(self):
        r = self.verify(file_sha256="cd" * 32, trusted_hashes={"ab" * 32})
        self.assertEqual(r["status"], au.UNVERIFIED)

    def test_issuer_conflict_beats_hash_match(self):
        f = dict(CLAIMS, percentage=88.4)
        r = self.verify(claimed_issuer_id="vtu", extracted_fields=f, issuer_records=self.records,
                        file_sha256="ab" * 32, trusted_hashes={"ab" * 32})
        self.assertEqual(r["status"], au.FLAGGED)

    def test_ocr_output_alone_is_never_verified(self):
        r = self.verify(extracted_fields=dict(CLAIMS))
        self.assertEqual(r["status"], au.UNVERIFIED)
        self.assertIn("OCR", r["limitations"][0])

    def test_empty_inputs_unverified(self):
        self.assertEqual(self.verify()["status"], au.UNVERIFIED)


if __name__ == "__main__":
    unittest.main()
