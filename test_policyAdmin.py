import unittest

from test_service import Base, QV, QV_FIELDS, code_of
from service import ServiceError, VeriTrustService


class PolicyAdmin(Base):
    def edit(self, **over):
        args = dict(required=["student_name", "degree"], roles=["recruiter"],
                    optional=["university"])
        args.update(over)
        return self.svc.update_policy(self.env.admin, *QV, **args)

    def test_non_admin_cannot_edit(self):
        self.assertEqual(code_of(self.svc.update_policy, self.tok, *QV,
                                 required=["student_name"], roles=["recruiter"]),
                         "UNAUTHENTICATED")
        self.assertEqual(code_of(self.svc.update_policy, None, *QV,
                                 required=["student_name"], roles=["recruiter"]),
                         "UNAUTHENTICATED")

    def test_version_bumps_and_history_kept(self):
        before = {(p["document_type"], p["purpose"]): p["version"]
                  for p in self.svc.list_policies()}[QV]
        rec = self.edit()
        self.assertNotEqual(rec["version"], before)
        self.edit(optional=[])
        hist = self.svc.policy_history(self.env.admin, *QV)
        self.assertEqual(before, "1.1")
        self.assertEqual([h["version"] for h in hist], ["1.2", "1.3"])

    def test_invalid_edits_rejected(self):
        bad = [dict(required=[]),
               dict(required=["student_name", "password"]),          # globally prohibited
               dict(optional=["student_name"]),                      # overlaps required
               dict(roles=["hacker"]),
               dict(predicate_only=["degree_ge_5"]),                 # not in required/optional
               dict(on_excess="ALLOW_ALL"),
               dict(required="student_name")]
        for over in bad:
            self.assertEqual(code_of(self.edit, **over), "BAD_POLICY", over)

    def test_unknown_document_type_rejected(self):
        self.assertEqual(code_of(self.svc.update_policy, self.env.admin, "passport", "x",
                                 required=["a"], roles=["recruiter"]),
                         "UNSUPPORTED_DOCUMENT_TYPE")

    def test_engine_uses_new_policy_and_receipt_records_version(self):
        # narrow qualification policy: the old four-field request is now excessive
        self.edit(required=["student_name", "degree"], optional=[])
        r = self.ask()
        self.assertEqual(r["decision"], "NEEDS_REVISION")
        r2 = self.ask(fields=["student_name", "degree"])
        self.assertEqual(r2["decision"], "APPROVED")
        self.grant(r2["request_id"])
        got = self.recruiter.fetch(r2["request_id"])
        self.assertTrue(got["verification"]["receipt"]["valid"])
        self.assertEqual(got["receipt"]["body"]["policy_version"], "1.2")

    def test_change_is_audit_logged_and_persists_across_restart(self):
        rec = self.edit()
        events = [e for e in self.svc.audit_events(self.env.admin) if e["action"] == "POLICY_UPDATED"]
        self.assertEqual(events[-1]["details"]["version"], rec["version"])
        reborn = VeriTrustService(store=self.svc.store, keys={
            "master": self.svc._master, "watermark": self.svc._wm_key,
            "platform": self.svc._platform}, clock=self.svc.clock)
        got = {(p["document_type"], p["purpose"]): p for p in reborn.list_policies()}[QV]
        self.assertEqual(got["version"], rec["version"])
        self.assertEqual(got["required"], sorted(["student_name", "degree"]))


if __name__ == "__main__":
    unittest.main()
