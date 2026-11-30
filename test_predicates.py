import copy
import unittest
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import predicates as pr

NOW = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
CLAIMS = {"student_name": "Asha Rao", "university": "VTU", "degree": "B.E. CSE",
          "percentage": 78.4, "cgpa": 8.1}
CATALOG = [("percentage", "ge", 40), ("percentage", "ge", 60), ("percentage", "ge", 75),
           ("percentage", "ge", 85), ("cgpa", "ge", 7)]


class Setup(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.registry = pr.IssuerRegistry()
        self.registry.add("vtu", self.key.public_key())
        self.cred, self.discs = pr.issue_credential(
            self.key, issuer_id="vtu", credential_id="cred-1", subject_id="asha",
            claims=CLAIMS, predicate_catalog=CATALOG, issued_at=NOW - timedelta(days=1),
            expires_at=NOW + timedelta(days=365))

    def verify(self, names, now=NOW, revoked=frozenset(), registry=None):
        p = pr.present(self.cred, self.discs, names)
        return pr.verify_presentation(p, registry or self.registry, revoked, now)


class Predicates(unittest.TestCase):
    def test_boundaries(self):
        self.assertTrue(pr.evaluate_predicate(60, "ge", 60))
        self.assertFalse(pr.evaluate_predicate(59.99, "ge", 60))
        self.assertTrue(pr.evaluate_predicate(60, "le", 60))
        self.assertFalse(pr.evaluate_predicate(60.01, "le", 60))

    def test_non_numeric_rejected(self):
        for bad in ("78", True, None):
            with self.assertRaises(TypeError):
                pr.evaluate_predicate(bad, "ge", 60)

    def test_unknown_operator_rejected(self):
        with self.assertRaises(ValueError):
            pr.predicate_name("percentage", "approx", 60)

    def test_naming(self):
        self.assertEqual(pr.predicate_name("percentage", "ge", 60), "percentage_ge_60")
        self.assertEqual(pr.predicate_name("cgpa", "ge", 7.5), "cgpa_ge_7.5")


class IssuerSignedDisclosure(Setup):
    def test_predicate_only_presentation_verifies(self):
        r = self.verify(["percentage_ge_60"])
        self.assertTrue(r["valid"])
        self.assertEqual(r["claims"]["percentage_ge_60"],
                         {"value": True, "trust": "issuer_signed"})
        self.assertEqual(r["issuer"], "vtu")

    def test_false_predicates_are_correct(self):
        r = self.verify(["percentage_ge_75", "percentage_ge_85"])
        self.assertTrue(r["claims"]["percentage_ge_75"]["value"])
        self.assertFalse(r["claims"]["percentage_ge_85"]["value"])

    def test_raw_value_not_present_in_predicate_presentation(self):
        p = pr.present(self.cred, self.discs, ["percentage_ge_60"])
        blob = str(p)
        self.assertNotIn("78.4", blob)
        self.assertNotIn("Asha Rao", blob)
        self.assertNotIn("percentage\"", blob)
        self.assertEqual(len(p["disclosed"]), 1)

    def test_undisclosed_claims_cannot_be_guessed_from_digests(self):
        # same value, different salt -> different digest: no dictionary attack on marks
        a = pr._digest("aa" * 16, "percentage", 78.4)
        b = pr._digest("bb" * 16, "percentage", 78.4)
        self.assertNotEqual(a, b)
        self.assertNotIn(pr._digest("", "percentage", 78.4), self.cred["payload"]["digests"])

    def test_raw_claims_also_selectively_disclosable(self):
        r = self.verify(["student_name", "university"])
        self.assertEqual(set(r["claims"]), {"student_name", "university"})

    def test_asking_for_unheld_claim_raises(self):
        with self.assertRaises(KeyError):
            pr.present(self.cred, self.discs, ["percentage_ge_99"])

    def test_catalog_on_missing_claim_rejected(self):
        with self.assertRaises(KeyError):
            pr.issue_credential(self.key, issuer_id="vtu", credential_id="c",
                                subject_id="s", claims={"a": 1},
                                predicate_catalog=[("b", "ge", 1)],
                                issued_at=NOW, expires_at=NOW + timedelta(days=1))


class Attacks(Setup):
    def test_holder_cannot_flip_a_predicate_result(self):
        p = pr.present(self.cred, self.discs, ["percentage_ge_85"])
        p["disclosed"][0][2] = True
        self.assertEqual(pr.verify_presentation(p, self.registry, set(), NOW)["reason"],
                         "DISCLOSURE_NOT_IN_SIGNED_DIGESTS")

    def test_holder_cannot_invent_a_claim(self):
        p = pr.present(self.cred, self.discs, ["percentage_ge_60"])
        p["disclosed"].append(["00" * 16, "percentage_ge_99", True])
        self.assertEqual(pr.verify_presentation(p, self.registry, set(), NOW)["reason"],
                         "DISCLOSURE_NOT_IN_SIGNED_DIGESTS")

    def test_disclosure_from_another_credential_rejected(self):
        _, other_discs = pr.issue_credential(
            self.key, issuer_id="vtu", credential_id="cred-2", subject_id="bob",
            claims=dict(CLAIMS, percentage=90.0), predicate_catalog=CATALOG,
            issued_at=NOW, expires_at=NOW + timedelta(days=1))
        p = pr.present(self.cred, other_discs, ["percentage_ge_85"])
        self.assertFalse(pr.verify_presentation(p, self.registry, set(), NOW)["valid"])

    def test_tampered_credential_payload_rejected(self):
        p = pr.present(self.cred, self.discs, ["percentage_ge_60"])
        p = copy.deepcopy(p)
        p["credential"]["payload"]["sub"] = "mallory"
        self.assertEqual(pr.verify_presentation(p, self.registry, set(), NOW)["reason"],
                         "BAD_ISSUER_SIGNATURE")

    def test_credential_signed_by_unregistered_key_rejected(self):
        forged, discs = pr.issue_credential(
            Ed25519PrivateKey.generate(), issuer_id="vtu", credential_id="x",
            subject_id="s", claims=CLAIMS, predicate_catalog=CATALOG,
            issued_at=NOW, expires_at=NOW + timedelta(days=1))
        p = pr.present(forged, discs, ["percentage_ge_85"])
        self.assertEqual(pr.verify_presentation(p, self.registry, set(), NOW)["reason"],
                         "BAD_ISSUER_SIGNATURE")

    def test_unknown_and_deactivated_issuer(self):
        self.assertEqual(self.verify(["percentage_ge_60"], registry=pr.IssuerRegistry())["reason"],
                         "UNKNOWN_OR_INACTIVE_ISSUER")
        self.registry.deactivate("vtu")
        self.assertEqual(self.verify(["percentage_ge_60"])["reason"],
                         "UNKNOWN_OR_INACTIVE_ISSUER")

    def test_expired_not_yet_valid_and_revoked(self):
        self.assertEqual(self.verify(["percentage_ge_60"], now=NOW + timedelta(days=400))["reason"],
                         "CREDENTIAL_NOT_CURRENTLY_VALID")
        self.assertEqual(self.verify(["percentage_ge_60"], now=NOW - timedelta(days=5))["reason"],
                         "CREDENTIAL_NOT_CURRENTLY_VALID")
        self.assertEqual(self.verify(["percentage_ge_60"], revoked={"cred-1"})["reason"],
                         "CREDENTIAL_REVOKED")

    def test_duplicate_disclosure_rejected(self):
        p = pr.present(self.cred, self.discs, ["percentage_ge_60"])
        p["disclosed"].append(p["disclosed"][0])
        self.assertEqual(pr.verify_presentation(p, self.registry, set(), NOW)["reason"],
                         "DUPLICATE_DISCLOSURE")

    def test_malformed_presentations_rejected_not_crashing(self):
        for bad in ({}, {"credential": None, "disclosed": []},
                    {"credential": self.cred, "disclosed": [["only-one"]]}):
            self.assertEqual(pr.verify_presentation(bad, self.registry, set(), NOW)["reason"],
                             "MALFORMED_PRESENTATION")


class PlatformDerived(unittest.TestCase):
    def setUp(self):
        self.pkey = Ed25519PrivateKey.generate()
        self.claim = pr.derive_platform_claim(
            self.pkey, source_credential_id="cred-1", field="percentage", op="ge",
            threshold=62.5, source_value=78.4, derived_at=NOW)

    def test_arbitrary_threshold_supported_and_labelled(self):
        b = self.claim["body"]
        self.assertEqual(b["claim"], "percentage_ge_62.5")
        self.assertTrue(b["value"])
        self.assertEqual(b["trust"], "platform_derived")
        self.assertIn("not attested", b["note"])

    def test_source_value_not_leaked(self):
        self.assertNotIn("78.4", str(self.claim))

    def test_signature_verifies_and_detects_tampering(self):
        self.assertTrue(pr.verify_platform_claim(self.pkey.public_key(), self.claim)["valid"])
        forged = copy.deepcopy(self.claim)
        forged["body"]["value"] = False
        self.assertFalse(pr.verify_platform_claim(self.pkey.public_key(), forged)["valid"])

    def test_cannot_be_relabelled_as_issuer_signed(self):
        forged = copy.deepcopy(self.claim)
        forged["body"]["trust"] = "issuer_signed"
        self.assertFalse(pr.verify_platform_claim(self.pkey.public_key(), forged)["valid"])

    def test_platform_claim_is_not_accepted_as_issuer_claim(self):
        registry = pr.IssuerRegistry()
        registry.add("vtu", Ed25519PrivateKey.generate().public_key())
        fake = {"credential": {"payload": {"iss": "vtu", "jti": "x", "iat": NOW.isoformat(),
                                           "exp": (NOW + timedelta(days=1)).isoformat(),
                                           "digests": []},
                               "signature": self.claim["signature"]},
                "disclosed": []}
        self.assertFalse(pr.verify_presentation(fake, registry, set(), NOW)["valid"])


class Planner(unittest.TestCase):
    NEED = {"field": "percentage", "op": "ge", "threshold": 60}

    def test_prefers_issuer_signed_predicate(self):
        r = pr.plan_minimal_disclosure(self.NEED, {"percentage_ge_60", "percentage"}, True)
        self.assertEqual((r["method"], r["trust"]), ("issuer_signed_predicate", "issuer_signed"))

    def test_falls_back_to_platform_derived_when_receiver_accepts(self):
        r = pr.plan_minimal_disclosure(self.NEED, {"percentage"}, True,
                                       min_trust="platform_derived")
        self.assertEqual(r["method"], "platform_derived_predicate")

    def test_platform_derived_refused_when_receiver_demands_issuer_trust(self):
        r = pr.plan_minimal_disclosure(self.NEED, {"percentage"}, True)
        self.assertEqual(r["method"], "UNSATISFIABLE")

    def test_raw_value_only_when_explicitly_allowed(self):
        r = pr.plan_minimal_disclosure(self.NEED, {"percentage"}, False,
                                       allow_raw_fallback=True)
        self.assertEqual((r["method"], r["reveals"]), ("raw_value", "exact value"))
        r = pr.plan_minimal_disclosure(self.NEED, {"percentage"}, False)
        self.assertEqual(r["method"], "UNSATISFIABLE")


class Leakage(unittest.TestCase):
    def claims(self, **kv):
        return {k: {"value": v} for k, v in kv.items()}

    def test_single_predicate_leaves_wide_range(self):
        self.assertEqual(pr.implied_range(self.claims(percentage_ge_60=True), "percentage"),
                         (60.0, None))

    def test_multiple_predicates_narrow_the_value(self):
        c = self.claims(percentage_ge_75=True, percentage_ge_85=False)
        self.assertEqual(pr.implied_range(c, "percentage"), (75.0, 85.0))

    def test_other_fields_ignored(self):
        self.assertEqual(pr.implied_range(self.claims(cgpa_ge_7=True), "percentage"),
                         (None, None))

    def test_le_operator(self):
        self.assertEqual(pr.implied_range(self.claims(percentage_le_50=True), "percentage"),
                         (None, 50.0))


if __name__ == "__main__":
    unittest.main()
