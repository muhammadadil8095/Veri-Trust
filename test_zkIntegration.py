import copy
import json
import unittest

import testkit
import zkrange
from test_service import SCH, code_of
from testkit import Env


class ZKFlow(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.svc = self.env.svc
        self.tok = self.env.new_student("asha")
        self.doc = self.env.upload(self.tok, "asha", zk=True)
        self.provider = self.env.receiver("fund", "scholarship_provider", org="Future Fund")

    def ask(self, fields):
        return self.provider.request("asha", self.doc["id"], SCH[0], SCH[1], fields)

    def test_arbitrary_threshold_is_zk_proven_end_to_end(self):
        self.assertEqual(self.doc["zk_fields"], ["cgpa", "percentage"])
        r = self.ask(["student_name", "university", "percentage_ge_62.5"])
        review = self.svc.review(self.tok, r["request_id"])
        self.assertEqual(review["claim_trust"]["percentage_ge_62.5"], "zk_proven")
        self.svc.decide(self.tok, r["request_id"], True)
        got = self.provider.fetch(r["request_id"])
        self.assertEqual(got["claims"]["percentage_ge_62.5"], {"value": True, "trust": "zk_proven"})
        check = got["verification"]["zk_claims"]["percentage_ge_62.5"]
        self.assertTrue(check["valid"])
        self.assertEqual((check["subject"], check["field"]), ("asha", "percentage"))
        self.assertEqual(got["verification"]["platform_claims"], {})
        self.assertNotIn("78.4", json.dumps(got["claims"]))
        self.assertNotIn("784", json.dumps(got["claims"]))

    def test_catalog_threshold_still_issuer_signed(self):
        r = self.ask(["student_name", "university", "percentage_ge_60"])
        self.assertEqual(self.svc.review(self.tok, r["request_id"])["claim_trust"]["percentage_ge_60"],
                         "issuer_signed")

    def test_false_statement_falls_back_to_platform_derived_false(self):
        r = self.ask(["student_name", "university", "percentage_ge_90"])
        self.assertEqual(self.svc.review(self.tok, r["request_id"])["claim_trust"]["percentage_ge_90"],
                         "platform_derived")
        self.svc.decide(self.tok, r["request_id"], True)
        got = self.provider.fetch(r["request_id"])
        self.assertEqual(got["claims"]["percentage_ge_90"], {"value": False, "trust": "platform_derived"})

    def test_without_commitments_stays_platform_derived(self):
        tok2 = self.env.new_student("ravi")
        doc2 = self.env.upload(tok2, "ravi")
        r = self.provider.request("ravi", doc2["id"], SCH[0], SCH[1],
                                  ["student_name", "university", "percentage_ge_62.5"])
        self.assertEqual(self.svc.review(tok2, r["request_id"])["claim_trust"]["percentage_ge_62.5"],
                         "platform_derived")

    def test_upload_rejects_bad_commitments(self):
        env = self.env
        tok = env.new_student("meena")
        claims = testkit.sample_claims()
        cred, discs = env.issue("meena", claims=claims)
        good = env.issue_zk("meena", claims, cred["payload"]["jti"])
        # opening that does not match the committed value
        bad_open = copy.deepcopy(good)
        bad_open[0]["opening"]["x"] = "999"
        # commitment issued for another student
        other = env.issue_zk("asha", claims, cred["payload"]["jti"])
        # commitment issued for another credential
        wrong_cred = env.issue_zk("meena", claims, "some-other-credential")
        # unsigned/forged: student's own commitment to an inflated value
        att, opening = zkrange.issue_commitment(env.issuer_key, "vtu", "meena", "percentage", 99.0,
                                                credential_id=cred["payload"]["jti"])
        inflated = [{"attestation": att, "opening": {"x": str(opening["x"]), "r": str(opening["r"])}}]
        forged = copy.deepcopy(good)
        forged[0]["attestation"]["body"]["commitment"] = hex(zkrange.commit(990)[0])
        for name, items in (("bad_open", bad_open), ("other", other), ("wrong_cred", wrong_cred),
                            ("inflated", inflated), ("forged", forged)):
            self.assertEqual(code_of(self.svc.upload_credential, tok, "academic_document",
                                     cred, discs, items), "BAD_ZK_COMMITMENT", name)

    def test_rejected_upload_does_not_burn_the_credential(self):
        tok = self.env.new_student("kiran")
        claims = testkit.sample_claims()
        cred, discs = self.env.issue("kiran", claims=claims)
        bad = self.env.issue_zk("kiran", claims, "wrong")
        self.assertEqual(code_of(self.svc.upload_credential, tok, "academic_document",
                                 cred, discs, bad), "BAD_ZK_COMMITMENT")
        good = self.env.issue_zk("kiran", claims, cred["payload"]["jti"])
        out = self.svc.upload_credential(tok, "academic_document", cred, discs, good)
        self.assertEqual(out["zk_fields"], ["cgpa", "percentage"])

    def test_proof_cannot_be_replayed_into_another_request(self):
        r = self.ask(["student_name", "university", "percentage_ge_62.5"])
        self.svc.decide(self.tok, r["request_id"], True)
        plain = __import__("json").loads(__import__("secureChannel").unseal_document(
            self.svc._master, self.svc.store.get("document", self.doc["id"])["sealed"], self.doc["id"]))
        att = plain["zk"]["percentage"]["attestation"]
        opening = {k: int(v) for k, v in plain["zk"]["percentage"]["opening"].items()}
        claim = zkrange.prove_claim(att, opening, 62.5, ctx=f"{r['request_id']}|percentage_ge_62.5")
        pub = self.env.issuer_key.public_key()
        self.assertTrue(zkrange.verify_claim(pub, att, claim, f"{r['request_id']}|percentage_ge_62.5", 62.5)["valid"])
        self.assertFalse(zkrange.verify_claim(pub, att, claim, "req-other|percentage_ge_62.5", 62.5)["valid"])


if __name__ == "__main__":
    unittest.main()
