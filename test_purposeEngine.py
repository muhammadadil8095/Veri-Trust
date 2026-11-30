import inspect
import unittest

from purposeEngine import (
    APPROVED, INCOMPLETE_DOCUMENT, NEEDS_REVISION, PARTIAL_APPROVAL, REJECTED,
    evaluate_disclosure, make_policy,
)

ACADEMIC = {
    "student_name", "registration_number", "degree", "university", "college",
    "graduation_year", "semester_marks", "percentage", "cgpa", "date_of_issue",
}
ID_CARD = {
    "student_name", "student_id", "college_name", "department", "course",
    "valid_from", "valid_until", "photo",
}
QV_REQUIRED = {"student_name", "degree", "university", "graduation_year"}


def qv(requested, available=ACADEMIC, role="recruiter", approved=True, **kw):
    return evaluate_disclosure(
        "academic_document", "qualification_verification",
        role, approved, requested, available, **kw)


class ValidRequests(unittest.TestCase):
    def test_exact_required_fields_approved(self):
        r = qv(QV_REQUIRED)
        self.assertEqual(r["decision"], APPROVED)
        self.assertEqual(r["approved_fields"], sorted(QV_REQUIRED))
        self.assertEqual(r["policy_version"], "1.1")
        self.assertTrue(r["requires_consent"])

    def test_optional_field_included(self):
        r = qv(QV_REQUIRED | {"registration_number"})
        self.assertEqual(r["decision"], APPROVED)
        self.assertEqual(r["optional_fields"], ["registration_number"])
        self.assertIn("registration_number", r["approved_fields"])

    def test_optional_field_missing_from_document_is_unavailable_not_error(self):
        r = qv(QV_REQUIRED | {"registration_number"},
               available=ACADEMIC - {"registration_number"})
        self.assertEqual(r["decision"], APPROVED)
        self.assertEqual(r["unavailable_fields"], ["registration_number"])
        self.assertNotIn("registration_number", r["approved_fields"])

    def test_student_id_card_valid(self):
        r = evaluate_disclosure(
            "student_id_card", "student_identity", "educational_institution",
            True, {"student_name", "student_id", "college_name"}, ID_CARD)
        self.assertEqual(r["decision"], APPROVED)

    def test_every_requested_field_has_explanation(self):
        requested = QV_REQUIRED | {"home_address"}
        r = qv(requested)
        self.assertEqual(set(r["explanations"]), requested)


class ExcessiveRequests(unittest.TestCase):
    def test_strict_policy_needs_revision(self):
        r = qv(QV_REQUIRED | {"home_address"})
        self.assertEqual(r["decision"], NEEDS_REVISION)
        self.assertEqual(r["reason_code"], "UNNECESSARY_FIELDS_REQUESTED")
        self.assertEqual(r["unnecessary_fields"], ["home_address"])
        self.assertEqual(r["approved_fields"], [])

    def test_lenient_policy_partial_approval(self):
        r = evaluate_disclosure(
            "academic_document", "scholarship_eligibility", "scholarship_provider",
            True, {"student_name", "university", "percentage_ge_60", "parent_name"},
            ACADEMIC)
        self.assertEqual(r["decision"], PARTIAL_APPROVAL)
        self.assertEqual(r["approved_fields"],
                         ["percentage_ge_60", "student_name", "university"])
        self.assertEqual(r["unnecessary_fields"], ["parent_name"])
        self.assertNotIn("parent_name", r["approved_fields"])

    def test_overreach_signals_counted(self):
        r = qv(QV_REQUIRED | {"home_address", "parent_name"})
        self.assertEqual(r["overreach_signals"]["unnecessary_count"], 2)
        self.assertEqual(r["overreach_signals"]["prohibited_count"], 0)

    def test_unnecessary_field_never_leaks_into_approved(self):
        r = evaluate_disclosure(
            "academic_document", "internship_eligibility", "recruiter", True,
            {"student_name", "degree", "graduation_year", "percentage"}, ACADEMIC)
        self.assertEqual(r["decision"], PARTIAL_APPROVAL)
        self.assertNotIn("percentage", r["approved_fields"])


class ProhibitedFields(unittest.TestCase):
    def test_global_prohibited_rejects_whole_request(self):
        r = qv(QV_REQUIRED | {"password"})
        self.assertEqual(r["decision"], REJECTED)
        self.assertEqual(r["prohibited_fields"], ["password"])
        self.assertEqual(r["approved_fields"], [])
        self.assertEqual(r["overreach_signals"]["prohibited_count"], 1)

    def test_prohibited_not_treated_as_merely_unnecessary(self):
        r = qv(QV_REQUIRED | {"bank_account_number", "home_address"})
        self.assertEqual(r["prohibited_fields"], ["bank_account_number"])
        self.assertEqual(r["unnecessary_fields"], ["home_address"])

    def test_prohibited_takes_precedence_over_incomplete_document(self):
        r = qv(QV_REQUIRED | {"password"}, available=ACADEMIC - {"degree"})
        self.assertEqual(r["decision"], REJECTED)

    def test_policy_specific_prohibition(self):
        policy = make_policy(
            "academic_document", "qualification_verification", version="1.1",
            required=QV_REQUIRED, prohibited={"cgpa"},
            roles={"recruiter"}, on_excess=PARTIAL_APPROVAL)
        registry = {("academic_document", "qualification_verification"): policy}
        r = qv(QV_REQUIRED | {"cgpa"}, policies=registry)
        self.assertEqual(r["decision"], REJECTED)
        self.assertEqual(r["prohibited_fields"], ["cgpa"])

    def test_policy_rejects_overlapping_field_sets(self):
        with self.assertRaises(ValueError):
            make_policy("academic_document", "x", version="1", required={"a"},
                        prohibited={"a"}, roles={"recruiter"})
        with self.assertRaises(ValueError):
            make_policy("academic_document", "x", version="1", required={"a"},
                        optional={"password"}, roles={"recruiter"})


class InvalidContext(unittest.TestCase):
    def test_unknown_purpose(self):
        r = evaluate_disclosure("academic_document", "unknown_purpose",
                                "recruiter", True, {"student_name"}, ACADEMIC)
        self.assertEqual(r["decision"], REJECTED)
        self.assertEqual(r["reason_code"], "UNAPPROVED_PURPOSE")

    def test_purpose_valid_only_for_other_document_type(self):
        r = evaluate_disclosure("student_id_card", "qualification_verification",
                                "recruiter", True, QV_REQUIRED, ID_CARD)
        self.assertEqual(r["reason_code"], "UNAPPROVED_PURPOSE")

    def test_unknown_document_type(self):
        r = evaluate_disclosure("passport", "student_identity", "recruiter",
                                True, {"student_name"}, ACADEMIC)
        self.assertEqual(r["reason_code"], "UNKNOWN_DOCUMENT_TYPE")

    def test_unapproved_requester(self):
        r = qv(QV_REQUIRED, approved=False)
        self.assertEqual(r["decision"], REJECTED)
        self.assertEqual(r["reason_code"], "REQUESTER_NOT_APPROVED")

    def test_role_not_permitted_for_purpose(self):
        r = qv(QV_REQUIRED, role="scholarship_provider")
        self.assertEqual(r["reason_code"], "ROLE_NOT_PERMITTED")

    def test_empty_request(self):
        r = qv(set())
        self.assertEqual(r["reason_code"], "EMPTY_REQUEST")


class MissingInformation(unittest.TestCase):
    def test_required_field_missing_from_document(self):
        r = qv(QV_REQUIRED, available=ACADEMIC - {"graduation_year"})
        self.assertEqual(r["decision"], INCOMPLETE_DOCUMENT)
        self.assertEqual(r["missing_required_fields"], ["graduation_year"])
        self.assertEqual(r["approved_fields"], [])

    def test_required_field_missing_from_request(self):
        r = qv(QV_REQUIRED - {"degree"})
        self.assertEqual(r["decision"], NEEDS_REVISION)
        self.assertEqual(r["reason_code"], "MISSING_REQUIRED_IN_REQUEST")
        self.assertEqual(r["missing_request_fields"], ["degree"])


class InputHandling(unittest.TestCase):
    def test_lists_and_messy_names_are_normalised(self):
        r = qv([" Student Name ", "DEGREE", "university", "Graduation-Year"])
        self.assertEqual(r["decision"], APPROVED)

    def test_string_instead_of_collection_raises(self):
        with self.assertRaises(TypeError):
            qv("student_name")

    def test_non_string_field_raises(self):
        with self.assertRaises(TypeError):
            qv([1, 2])

    def test_blank_field_raises(self):
        with self.assertRaises(ValueError):
            qv({"  "})

    def test_requester_approved_must_be_bool(self):
        with self.assertRaises(TypeError):
            qv(QV_REQUIRED, approved="yes")

    def test_inputs_not_mutated(self):
        requested, available = set(QV_REQUIRED), set(ACADEMIC)
        qv(requested, available)
        self.assertEqual(requested, QV_REQUIRED)
        self.assertEqual(available, ACADEMIC)


def scholarship(requested, available=ACADEMIC, **kw):
    return evaluate_disclosure(
        "academic_document", "scholarship_eligibility", "scholarship_provider",
        True, requested, available, **kw)


class PredicateClaims(unittest.TestCase):
    BASE = {"student_name", "university"}

    def test_predicate_satisfies_required_field(self):
        r = scholarship(self.BASE | {"percentage_ge_60"})
        self.assertEqual(r["decision"], APPROVED)
        self.assertIn("percentage_ge_60", r["necessary_fields"])
        self.assertEqual(r["predicate_claims"]["percentage_ge_60"],
                         {"base": "percentage", "op": "ge", "threshold": 60.0})

    def test_raw_value_refused_when_policy_is_predicate_only(self):
        r = scholarship(self.BASE | {"percentage"})
        self.assertEqual(r["decision"], NEEDS_REVISION)
        self.assertEqual(r["reason_code"], "PREDICATE_REQUIRED")
        self.assertIn("percentage", r["unnecessary_fields"])
        self.assertIn("threshold", r["explanations"]["percentage"])
        self.assertEqual(r["approved_fields"], [])

    def test_raw_alongside_predicate_is_excluded_not_released(self):
        r = scholarship(self.BASE | {"percentage", "percentage_ge_60"})
        self.assertEqual(r["decision"], PARTIAL_APPROVAL)
        self.assertNotIn("percentage", r["approved_fields"])
        self.assertIn("percentage_ge_60", r["approved_fields"])

    def test_raw_value_still_allowed_where_policy_is_not_predicate_only(self):
        r = qv(QV_REQUIRED | {"registration_number"})
        self.assertEqual(r["decision"], APPROVED)

    def test_predicate_is_available_when_document_holds_base_value(self):
        r = scholarship(self.BASE | {"percentage_ge_62.5"},
                        available={"student_name", "university", "percentage"})
        self.assertEqual(r["decision"], APPROVED)

    def test_predicate_unavailable_when_neither_predicate_nor_base_present(self):
        r = scholarship(self.BASE | {"percentage_ge_60"},
                        available={"student_name", "university"})
        self.assertEqual(r["decision"], INCOMPLETE_DOCUMENT)
        self.assertEqual(r["missing_required_fields"], ["percentage"])

    def test_predicate_on_prohibited_base_is_prohibited(self):
        r = scholarship(self.BASE | {"percentage_ge_60", "password_ge_1"})
        self.assertEqual(r["decision"], REJECTED)

    def test_predicate_on_unknown_field_is_just_unnecessary(self):
        r = scholarship(self.BASE | {"percentage_ge_60", "income_ge_50000"})
        self.assertEqual(r["decision"], PARTIAL_APPROVAL)
        self.assertIn("income_ge_50000", r["unnecessary_fields"])

    def test_optional_predicate_released_only_if_available(self):
        r = scholarship(self.BASE | {"percentage_ge_60", "cgpa_ge_7"},
                        available={"student_name", "university", "percentage"})
        self.assertEqual(r["unavailable_fields"], ["cgpa_ge_7"])
        self.assertNotIn("cgpa_ge_7", r["approved_fields"])

    def test_predicate_only_must_be_required_or_optional(self):
        with self.assertRaises(ValueError):
            make_policy("academic_document", "x", version="1", required={"a"},
                        roles={"recruiter"}, predicate_only={"zzz"})


class ConsentSeparation(unittest.TestCase):
    def test_engine_takes_no_consent_parameter(self):
        params = inspect.signature(evaluate_disclosure).parameters
        self.assertNotIn("owner_consent", params)
        self.assertNotIn("consent", " ".join(params))

    def test_policy_decision_is_independent_of_consent(self):
        r = qv(QV_REQUIRED)
        self.assertEqual(r["decision"], APPROVED)
        self.assertNotIn("disclosure_permitted", r)
        self.assertTrue(r["requires_consent"])

    def test_policy_version_recorded_from_injected_policy(self):
        policy = make_policy(
            "academic_document", "qualification_verification", version="2.0",
            required=QV_REQUIRED, roles={"recruiter"})
        registry = {("academic_document", "qualification_verification"): policy}
        self.assertEqual(qv(QV_REQUIRED, policies=registry)["policy_version"], "2.0")


if __name__ == "__main__":
    unittest.main()
