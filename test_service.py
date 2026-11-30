import copy
import json
import unittest
from datetime import timedelta

import secureChannel as sc
import testkit
from service import ServiceError, VeriTrustService
from testkit import Env

QV = ("academic_document", "qualification_verification")
QV_FIELDS = ["student_name", "degree", "university", "graduation_year"]
SCH = ("academic_document", "scholarship_eligibility")


def code_of(fn, *a, **kw):
    try:
        fn(*a, **kw)
    except ServiceError as exc:
        return exc.code
    return None


class Base(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.svc = self.env.svc
        self.tok = self.env.new_student("asha")
        self.doc = self.env.upload(self.tok, "asha")
        self.recruiter = self.env.receiver("acme", "recruiter", org="Acme Recruiters")
        self.provider = self.env.receiver("fund", "scholarship_provider", org="Future Fund")

    def ask(self, client=None, fields=QV_FIELDS, kind=QV, student="asha", doc=None):
        client = client or self.recruiter
        return client.request(student, doc or self.doc["id"], kind[0], kind[1], fields)

    def grant(self, request_id, **kw):
        return self.svc.decide(self.tok, request_id, True, **kw)


class HappyPath(Base):
    def test_full_qualification_workflow(self):
        r = self.ask()
        self.assertEqual((r["decision"], r["status"]), ("APPROVED", "PENDING_CONSENT"))
        review = self.svc.review(self.tok, r["request_id"])
        self.assertEqual(review["receiver"]["organisation"], "Acme Recruiters")
        self.assertEqual(review["document"]["authenticity"]["status"], "SIGNATURE_VERIFIED")
        self.assertEqual(set(review["claim_trust"].values()), {"issuer_signed"})
        out = self.grant(r["request_id"])
        self.assertEqual(out["status"], "RELEASED")

        got = self.recruiter.fetch(r["request_id"])
        self.assertEqual(set(got["claims"]), set(QV_FIELDS))
        self.assertEqual(got["claims"]["student_name"]["value"], "Asha Rao")
        v = got["verification"]
        self.assertTrue(v["receipt"]["valid"])
        self.assertTrue(v["issuer_signatures"]["valid"])
        self.assertEqual(got["authenticity"]["status"], "SIGNATURE_VERIFIED")

    def test_unrequested_and_excluded_values_never_reach_receiver(self):
        r = self.ask()
        self.grant(r["request_id"])
        got = self.recruiter.fetch(r["request_id"])
        blob = json.dumps({k: got[k] for k in ("claims", "authenticity", "receipt")})
        for secret in ("Secret Lane", "78.4", "2K21CS001", "8.1"):
            self.assertNotIn(secret, blob)
        self.assertNotIn(b"Secret Lane", got["artifact_pdf"])

    def test_scholarship_predicates_issuer_signed_and_platform_derived(self):
        r = self.ask(self.provider, ["student_name", "university", "percentage_ge_60",
                                     "percentage_ge_62.5"], SCH)
        self.assertEqual(r["decision"], "PARTIAL_APPROVAL" if r["unnecessary_fields"] else "APPROVED")
        review = self.svc.review(self.tok, r["request_id"])
        self.assertEqual(review["claim_trust"]["percentage_ge_60"], "issuer_signed")
        self.assertEqual(review["claim_trust"]["percentage_ge_62.5"], "platform_derived")
        self.assertTrue(any("VeriTrust" in w for w in review["warnings"]))
        self.grant(r["request_id"])
        got = self.provider.fetch(r["request_id"])
        self.assertEqual(got["claims"]["percentage_ge_60"], {"value": True, "trust": "issuer_signed"})
        self.assertEqual(got["claims"]["percentage_ge_62.5"]["trust"], "platform_derived")
        self.assertTrue(got["verification"]["issuer_signatures"]["valid"])
        self.assertEqual(got["verification"]["platform_claims"], {"percentage_ge_62.5": True})
        self.assertNotIn("78.4", json.dumps(got["claims"]))

    def test_raw_marks_refused_for_scholarship(self):
        r = self.ask(self.provider, ["student_name", "university", "percentage"], SCH)
        self.assertEqual(r["reason_code"], "PREDICATE_REQUIRED")
        self.assertEqual(r["status"], "CLOSED_NEEDS_REVISION")

    def test_student_can_withhold_optional_but_not_required(self):
        r = self.ask(fields=QV_FIELDS + ["registration_number"])
        self.assertEqual(code_of(self.svc.decide, self.tok, r["request_id"], True,
                                 ["student_name", "degree"]), "REQUIRED_FIELDS_WITHHELD")
        out = self.grant(r["request_id"], approved_fields=QV_FIELDS)
        self.assertNotIn("registration_number", out["released_fields"])

    def test_student_cannot_widen_beyond_policy(self):
        r = self.ask()
        out = self.grant(r["request_id"], approved_fields=QV_FIELDS + ["home_address"])
        self.assertNotIn("home_address", out["released_fields"])

    def test_student_rejects(self):
        r = self.ask()
        self.svc.decide(self.tok, r["request_id"], False)
        self.assertEqual(code_of(self.recruiter.fetch, r["request_id"]), "NOT_AVAILABLE")


class Overreach(Base):
    def test_excess_request_closed_and_scored_then_correction_recognised(self):
        r1 = self.ask(fields=QV_FIELDS + ["home_address"])
        self.assertEqual(r1["decision"], "NEEDS_REVISION")
        self.assertEqual(code_of(self.svc.decide, self.tok, r1["request_id"], True), "NOT_PENDING")
        before = self.svc._overreach("acme")
        self.assertEqual(before["uncorrected_excessive_requests"], 1)
        self.ask()                                   # honest correction
        after = self.svc._overreach("acme")
        self.assertEqual(after["uncorrected_excessive_requests"], 0)
        self.assertLess(after["score"], before["score"])

    def test_repeated_prohibited_attempts_flag_receiver_high(self):
        for _ in range(3):
            self.ask(fields=QV_FIELDS + ["password"])
        rows = {r["receiver_id"]: r for r in self.svc.list_receivers(self.env.admin)}
        self.assertEqual(rows["acme"]["overreach"]["level"], "HIGH")
        review = self.svc.review(self.tok, self.ask()["request_id"])
        self.assertEqual(review["overreach"]["level"], "HIGH")


class ReceiverSecurity(Base):
    def test_unapproved_receiver_rejected(self):
        pending = self.env.receiver("newco", "recruiter", approve=False)
        self.assertEqual(code_of(self.ask, pending), "RECEIVER_NOT_ACTIVE")

    def test_revoked_receiver_cannot_act(self):
        r = self.ask()
        self.grant(r["request_id"])
        self.svc.revoke_receiver(self.env.admin, "acme")
        self.assertEqual(code_of(self.recruiter.fetch, r["request_id"]), "RECEIVER_NOT_ACTIVE")

    def test_replayed_request_rejected_even_after_restart(self):
        signed = sc.sign_request(self.recruiter.signing_key, request_id="rq-replay",
                                 receiver_id="acme", student_id="asha", document_id=self.doc["id"],
                                 document_type=QV[0], purpose=QV[1], requested_fields=QV_FIELDS,
                                 timestamp=self.env.t)
        self.svc.submit_request(signed)
        self.assertEqual(code_of(self.svc.submit_request, signed), "REPLAYED_NONCE")
        reborn = VeriTrustService(self.svc.store, {"master": self.svc._master,
                                                    "watermark": self.svc._wm_key,
                                                    "platform": self.svc._platform},
                                  clock=lambda: self.env.t)
        self.assertEqual(code_of(reborn.submit_request, signed), "REPLAYED_NONCE")

    def test_duplicate_request_id_rejected(self):
        def mk():
            return sc.sign_request(self.recruiter.signing_key, request_id="rq-dup",
                                   receiver_id="acme", student_id="asha",
                                   document_id=self.doc["id"], document_type=QV[0],
                                   purpose=QV[1], requested_fields=QV_FIELDS, timestamp=self.env.t)
        self.svc.submit_request(mk())
        self.assertEqual(code_of(self.svc.submit_request, mk()), "DUPLICATE_REQUEST_ID")

    def test_request_cannot_be_redirected_to_another_students_document(self):
        tok2 = self.env.new_student("bob")
        doc2 = self.env.upload(tok2, "bob", claims=testkit.sample_claims("Bob", "2K21CS002"))
        self.assertEqual(code_of(self.ask, student="asha", doc=doc2["id"]), "DOCUMENT_NOT_FOUND")
        self.assertEqual(code_of(self.ask, student="ghost"), "DOCUMENT_NOT_FOUND")
        signed = sc.sign_request(self.recruiter.signing_key, request_id="rq-x", receiver_id="acme",
                                 student_id="asha", document_id=self.doc["id"],
                                 document_type=QV[0], purpose=QV[1], requested_fields=QV_FIELDS,
                                 timestamp=self.env.t)
        tampered = copy.deepcopy(signed)
        tampered["body"]["student_id"] = "bob"
        tampered["body"]["document_id"] = doc2["id"]
        self.assertEqual(code_of(self.svc.submit_request, tampered), "BAD_SIGNATURE")

    def test_other_receiver_cannot_fetch_or_poll(self):
        r = self.ask()
        self.grant(r["request_id"])
        self.assertEqual(code_of(self.provider.fetch, r["request_id"]), "NOT_FOUND")
        self.assertEqual(code_of(self.provider.status, r["request_id"]), "NOT_FOUND")

    def test_fetch_before_consent_refused(self):
        r = self.ask()
        self.assertEqual(code_of(self.recruiter.fetch, r["request_id"]), "NOT_AVAILABLE")

    def test_disclosure_encrypted_to_intended_receiver_only(self):
        r = self.ask()
        self.grant(r["request_id"])
        package = self.svc.store.get("artifact", r["request_id"])
        self.assertNotIn("Asha Rao", json.dumps(package))
        with self.assertRaises(ValueError):
            sc.decrypt_as_receiver(self.provider.encryption_key,
                                   self.svc._platform.public_key(), package)

    def test_expiry_enforced(self):
        r = self.ask()
        self.grant(r["request_id"], duration_days=2)
        self.env.advance(days=1)
        self.assertEqual(self.recruiter.fetch(r["request_id"])["verification"]["receipt"]["valid"], True)
        self.env.advance(days=2)
        self.assertEqual(code_of(self.recruiter.fetch, r["request_id"]), "EXPIRED")

    def test_revocation_enforced(self):
        r = self.ask()
        self.grant(r["request_id"])
        self.svc.revoke(self.tok, r["request_id"])
        self.assertEqual(code_of(self.recruiter.fetch, r["request_id"]), "NOT_AVAILABLE")
        self.assertEqual(self.recruiter.status(r["request_id"])["status"], "REVOKED")

    def test_fetch_limit(self):
        r = self.ask()
        self.grant(r["request_id"])
        for _ in range(3):
            self.recruiter.fetch(r["request_id"])
        self.assertEqual(code_of(self.recruiter.fetch, r["request_id"]), "FETCH_LIMIT_REACHED")

    def test_source_credential_revocation_blocks_fetch_and_new_requests(self):
        r = self.ask()
        self.grant(r["request_id"])
        self.svc.revoke_credential(self.env.admin, self.doc["credential_id"])
        self.assertEqual(code_of(self.recruiter.fetch, r["request_id"]), "SOURCE_CREDENTIAL_REVOKED")
        self.assertEqual(self.ask()["reason_code"], "DOCUMENT_REVOKED")

    def test_expired_source_credential_cannot_be_shared(self):
        tok = self.env.new_student("zoe")
        self.env.upload(tok, "zoe", days=10)
        zoe_doc = self.svc.list_documents(tok)[0]
        r = self.recruiter.request("zoe", zoe_doc["id"], QV[0], QV[1], QV_FIELDS)
        self.assertEqual(r["status"], "PENDING_CONSENT")
        self.env.advance(days=11)                       # credential expires before consent
        tok = self.env.login("zoe", self.env.secrets["zoe"])
        self.assertEqual(code_of(self.svc.decide, tok, r["request_id"], True), "DOCUMENT_EXPIRED")
        self.assertEqual(self.recruiter.request("zoe", zoe_doc["id"], QV[0], QV[1], QV_FIELDS)["reason_code"],
                         "DOCUMENT_EXPIRED")

    def test_receiver_sees_reasons_but_never_student_data(self):
        r = self.ask(fields=QV_FIELDS + ["home_address"])
        view = self.recruiter.status(r["request_id"])
        self.assertIn("home_address", view["unnecessary_fields"])
        self.assertNotIn("Asha", json.dumps(view))


class StudentSecurity(Base):
    def test_endpoints_need_a_valid_session(self):
        for fn, args in ((self.svc.inbox, ()), (self.svc.list_documents, ()),
                         (self.svc.review, ("x",)), (self.svc.decide, ("x", True))):
            self.assertEqual(code_of(fn, "bad-token", *args), "UNAUTHENTICATED")
            self.assertEqual(code_of(fn, None, *args), "UNAUTHENTICATED")

    def test_session_expiry(self):
        self.env.advance(minutes=31)
        self.assertEqual(code_of(self.svc.inbox, self.tok), "UNAUTHENTICATED")

    def test_student_cannot_touch_another_students_requests_or_documents(self):
        r = self.ask()
        tok2 = self.env.new_student("bob")
        self.assertEqual(code_of(self.svc.review, tok2, r["request_id"]), "NOT_FOUND")
        self.assertEqual(code_of(self.svc.decide, tok2, r["request_id"], True), "NOT_FOUND")
        self.assertEqual(code_of(self.svc.revoke, tok2, r["request_id"]), "NOT_FOUND")
        self.assertEqual(code_of(self.svc.get_document, tok2, self.doc["id"]), "NOT_FOUND")
        self.assertEqual(self.svc.inbox(tok2), [])

    def test_student_session_cannot_use_admin_functions(self):
        self.assertEqual(code_of(self.svc.approve_receiver, self.tok, "acme"), "UNAUTHENTICATED")
        self.assertEqual(code_of(self.svc.audit_events, self.tok), "UNAUTHENTICATED")
        self.assertEqual(code_of(self.svc.overview, self.tok), "UNAUTHENTICATED")

    def test_cannot_upload_someone_elses_credential(self):
        tok2 = self.env.new_student("bob")
        cred, discs = self.env.issue("asha", credential_id="cred-stolen")
        self.assertEqual(code_of(self.svc.upload_credential, tok2, QV[0], cred, discs),
                         "CREDENTIAL_NOT_YOURS")

    def test_same_credential_cannot_be_uploaded_twice(self):
        cred, discs = self.env.issue("asha", credential_id="cred-asha")
        self.assertEqual(code_of(self.svc.upload_credential, self.tok, QV[0], cred, discs),
                         "CREDENTIAL_ALREADY_UPLOADED")

    def test_forged_and_tampered_credentials_rejected(self):
        cred, discs = self.env.issue("asha", credential_id="cred-t")
        bad = [list(d) for d in discs]
        for d in bad:
            if d[1] == "percentage":
                d[2] = 99.0
        self.assertEqual(code_of(self.svc.upload_credential, self.tok, QV[0], cred, bad),
                         "CREDENTIAL_REJECTED")
        self.assertIn(code_of(self.svc.upload_credential, self.tok, QV[0], {}, []),
                      ("MALFORMED_CREDENTIAL", "CREDENTIAL_REJECTED"))

    def test_weak_password_and_bad_ids_rejected(self):
        self.assertEqual(code_of(self.svc.student_register, "newuser", "short"), "WEAK_PASSWORD")
        self.assertEqual(code_of(self.svc.student_register, "A b", testkit.PASSWORD), "BAD_ID")
        self.assertEqual(code_of(self.svc.student_register, "asha", testkit.PASSWORD), "ID_TAKEN")

    def test_login_failures_are_uniform_and_lock(self):
        for _ in range(5):
            self.assertEqual(code_of(self.svc.student_login, "asha", "wrong password!", "000000"),
                             "INVALID_CREDENTIALS")
        self.assertEqual(code_of(self.svc.student_login, "asha", testkit.PASSWORD,
                                 self.env.otp(self.env.secrets["asha"])), "ACCOUNT_LOCKED")
        self.assertEqual(code_of(self.svc.student_login, "ghost", "whatever password", "000000"),
                         "INVALID_CREDENTIALS")


class LegacyScans(Base):
    LINES = ["Student Name: Asha Rao", "Registration Number: 2K21CS001",
             "Degree: B.E. Computer Science", "University: VTU", "Graduation Year: 2025",
             "Percentage: 78.4"]

    def record(self, **over):
        return dict({"student_name": "Asha Rao", "registration_number": "2K21CS001",
                     "degree": "B.E. Computer Science", "university": "VTU",
                     "graduation_year": 2025, "percentage": 78.4}, **over)

    def test_scan_verified_against_issuer_record_and_shared_with_correct_labels(self):
        self.svc.load_issuer_records(self.env.admin, "vtu", [self.record()])
        doc = self.svc.upload_scan(self.tok, "academic_document", testkit.render_scan(self.LINES), "vtu")
        self.assertEqual(doc["authenticity"]["status"], "ISSUER_VERIFIED")
        r = self.ask(self.provider, ["student_name", "university", "percentage_ge_60"], SCH, doc=doc["id"])
        self.grant(r["request_id"])
        got = self.provider.fetch(r["request_id"])
        self.assertEqual(got["claims"]["university"]["trust"], "extracted_unverified")
        self.assertEqual(got["claims"]["percentage_ge_60"]["trust"], "platform_derived")
        self.assertEqual(got["authenticity"]["status"], "ISSUER_VERIFIED")

    def test_altered_scan_is_flagged_and_unshareable(self):
        self.svc.load_issuer_records(self.env.admin, "vtu", [self.record(percentage=58.4)])
        doc = self.svc.upload_scan(self.tok, "academic_document", testkit.render_scan(self.LINES), "vtu")
        self.assertEqual(doc["authenticity"]["status"], "FLAGGED")
        self.assertFalse(doc["shareable"])
        r = self.ask(doc=doc["id"])
        self.assertEqual(r["reason_code"], "DOCUMENT_FLAGGED")

    def test_scan_without_evidence_is_unverified_and_warned(self):
        doc = self.svc.upload_scan(self.tok, "academic_document", testkit.render_scan(self.LINES))
        self.assertEqual(doc["authenticity"]["status"], "UNVERIFIED")
        r = self.ask(doc=doc["id"])
        review = self.svc.review(self.tok, r["request_id"])
        self.assertTrue(any("unverified" in w for w in review["warnings"]))

    def test_garbage_uploads_rejected(self):
        self.assertEqual(code_of(self.svc.upload_scan, self.tok, "academic_document", b"not an image"),
                         "UNREADABLE_IMAGE")
        self.assertEqual(code_of(self.svc.upload_scan, self.tok, "academic_document", b""), "BAD_UPLOAD")
        self.assertEqual(code_of(self.svc.upload_scan, self.tok, "passport", b"x"),
                         "UNSUPPORTED_DOCUMENT_TYPE")


class AuditAndTrace(Base):
    def run_flow(self):
        r = self.ask()
        self.grant(r["request_id"])
        return r, self.recruiter.fetch(r["request_id"])

    def test_audit_chain_valid_and_records_every_step(self):
        r, _ = self.run_flow()
        self.assertTrue(self.svc.verify_audit(self.env.admin)["valid"])
        actions = {e["action"] for e in self.svc.audit_events(self.env.admin, r["request_id"])}
        self.assertTrue({"REQUEST_EVALUATED", "CONSENT_GRANTED", "DISCLOSURE_RELEASED",
                         "DISCLOSURE_FETCHED"} <= actions)

    def test_audit_log_stores_field_names_not_values(self):
        self.run_flow()
        blob = json.dumps(self.svc.audit_events(self.env.admin))
        for secret in ("Asha Rao", "Secret Lane", "78.4"):
            self.assertNotIn(secret, blob)

    def test_tampering_with_stored_audit_event_is_detected_after_restart(self):
        self.run_flow()
        key, ev = self.svc.store.all("audit")[3]
        ev["actor_id"] = "mallory"
        self.svc.store.put("audit", key, ev)
        reborn = VeriTrustService(self.svc.store, {"master": self.svc._master,
                                                    "watermark": self.svc._wm_key,
                                                    "platform": self.svc._platform},
                                  clock=lambda: self.env.t)
        check = reborn.audit.verify()
        self.assertFalse(check["valid"])
        self.assertEqual(check["reason"], "CONTENT_MODIFIED")

    def test_leaked_copy_traced_to_receiver(self):
        r, got = self.run_flow()
        found = self.svc.trace_leak(self.env.admin, got["artifact_pdf"])
        self.assertTrue(found["found"])
        self.assertEqual((found["receiver_id"], found["student_id"], found["request_id"]),
                         ("acme", "asha", r["request_id"]))

    def test_trace_of_unrelated_file_is_inconclusive(self):
        out = self.svc.trace_leak(self.env.admin, b"%PDF-1.4 not ours")
        self.assertFalse(out["found"])
        self.assertIn("inconclusive", out["note"])

    def test_trace_requires_admin(self):
        self.assertEqual(code_of(self.svc.trace_leak, self.tok, b"x"), "UNAUTHENTICATED")


class PersistenceAndSecrets(Base):
    def test_state_survives_restart(self):
        r = self.ask()
        self.grant(r["request_id"])
        reborn = VeriTrustService(self.svc.store, {"master": self.svc._master,
                                                    "watermark": self.svc._wm_key,
                                                    "platform": self.svc._platform},
                                  clock=lambda: self.env.t)
        self.env.advance(seconds=31)
        tok = reborn.student_login("asha", testkit.PASSWORD, self.env.otp(self.env.secrets["asha"]))["session_token"]
        self.assertEqual(len(reborn.list_documents(tok)), 1)
        self.assertEqual(reborn.inbox(tok)[0]["status"], "RELEASED")
        self.assertTrue(reborn.audit.verify()["valid"])
        self.recruiter.transport = reborn
        self.assertTrue(self.recruiter.fetch(r["request_id"])["verification"]["receipt"]["valid"])

    def test_no_plaintext_secrets_in_database(self):
        r = self.ask(self.provider, ["student_name", "university", "percentage_ge_60"], SCH)
        self.grant(r["request_id"])
        dump = self.svc.store.raw_dump()
        for secret in ("Secret Lane", "78.4", "2K21CS001", "Asha Rao", self.env.secrets["asha"],
                       self.env.admin_secret, testkit.PASSWORD):
            self.assertNotIn(secret, dump)

    def test_wrong_master_key_cannot_open_documents(self):
        with self.assertRaises(Exception):
            VeriTrustService(self.svc.store, {"master": b"x" * 32, "watermark": self.svc._wm_key,
                                               "platform": self.svc._platform})


if __name__ == "__main__":
    unittest.main()
