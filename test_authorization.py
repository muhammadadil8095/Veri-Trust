import unittest
from datetime import datetime, timedelta, timezone

from authorization import Consent, authorize_release
from purposeEngine import evaluate_disclosure

NOW = datetime(2026, 11, 24, 12, 0, tzinfo=timezone.utc)
ACADEMIC = {
    "student_name", "registration_number", "degree", "university", "college",
    "graduation_year", "semester_marks", "percentage", "cgpa", "date_of_issue",
}
REQUIRED = {"student_name", "degree", "university", "graduation_year"}


def evaluation(requested=REQUIRED | {"registration_number"}):
    return evaluate_disclosure(
        "academic_document", "qualification_verification", "recruiter", True,
        requested, ACADEMIC)


def consent(fields, **kw):
    defaults = dict(request_id="req-1", granted=True,
                    approved_fields=frozenset(fields),
                    expires_at=NOW + timedelta(hours=1))
    defaults.update(kw)
    return Consent(**defaults)


class Authorization(unittest.TestCase):
    def test_no_consent_yet_is_pending(self):
        r = authorize_release(evaluation(), None, NOW)
        self.assertFalse(r["authorized"])
        self.assertEqual(r["reason_code"], "PENDING_CONSENT")

    def test_full_consent_releases_policy_fields(self):
        ev = evaluation()
        r = authorize_release(ev, consent(ev["approved_fields"]), NOW)
        self.assertTrue(r["authorized"])
        self.assertEqual(r["release_fields"], ev["approved_fields"])

    def test_student_can_decline_optional_field(self):
        r = authorize_release(evaluation(), consent(REQUIRED), NOW)
        self.assertTrue(r["authorized"])
        self.assertEqual(r["withheld_fields"], ["registration_number"])

    def test_student_cannot_widen_beyond_policy(self):
        r = authorize_release(evaluation(REQUIRED),
                              consent(REQUIRED | {"home_address"}), NOW)
        self.assertTrue(r["authorized"])
        self.assertNotIn("home_address", r["release_fields"])
        self.assertEqual(r["ignored_consent_fields"], ["home_address"])

    def test_withholding_required_field_denies(self):
        r = authorize_release(evaluation(), consent(REQUIRED - {"degree"}), NOW)
        self.assertFalse(r["authorized"])
        self.assertEqual(r["reason_code"], "REQUIRED_FIELDS_WITHHELD")

    def test_rejected_consent(self):
        r = authorize_release(evaluation(), consent(REQUIRED, granted=False), NOW)
        self.assertEqual(r["reason_code"], "CONSENT_REJECTED")

    def test_revoked_consent(self):
        r = authorize_release(evaluation(), consent(REQUIRED, revoked=True), NOW)
        self.assertEqual(r["reason_code"], "CONSENT_REVOKED")

    def test_expired_consent(self):
        c = consent(REQUIRED, expires_at=NOW - timedelta(seconds=1))
        self.assertEqual(authorize_release(evaluation(), c, NOW)["reason_code"],
                         "CONSENT_EXPIRED")

    def test_expiry_boundary_is_exclusive(self):
        c = consent(REQUIRED, expires_at=NOW)
        self.assertFalse(authorize_release(evaluation(), c, NOW)["authorized"])

    def test_consent_cannot_rescue_rejected_policy_decision(self):
        bad = evaluation(REQUIRED | {"password"})
        r = authorize_release(bad, consent(REQUIRED | {"password"}), NOW)
        self.assertFalse(r["authorized"])
        self.assertEqual(r["reason_code"], "POLICY_NOT_RELEASABLE")

    def test_consent_cannot_rescue_needs_revision(self):
        bad = evaluation(REQUIRED | {"home_address"})
        r = authorize_release(bad, consent(REQUIRED | {"home_address"}), NOW)
        self.assertEqual(r["reason_code"], "POLICY_NOT_RELEASABLE")

    def test_no_overlap_between_consent_and_policy(self):
        r = authorize_release(evaluation(), consent({"cgpa"}), NOW)
        self.assertEqual(r["reason_code"], "NO_FIELDS_CONSENTED")

    def test_naive_datetimes_rejected(self):
        with self.assertRaises(ValueError):
            authorize_release(evaluation(), consent(REQUIRED), datetime(2026, 1, 1))
        with self.assertRaises(ValueError):
            authorize_release(
                evaluation(),
                consent(REQUIRED, expires_at=datetime(2027, 1, 1)), NOW)


if __name__ == "__main__":
    unittest.main()
