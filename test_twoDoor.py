"""Integration and negative-security tests for the Unified Two-Door VeriTrust platform."""

import io
import json
import unittest
from datetime import datetime, timezone

from PIL import Image

import contentAuth
import stego
import studentAuth
import testkit
from app import create_app
from service import ServiceError, VeriTrustService


def _totp(secret_hex, now=None):
    now = now or datetime.now(timezone.utc)
    step = int(now.timestamp()) // studentAuth.TOTP_STEP
    return studentAuth.totp_code(bytes.fromhex(secret_hex), step)


class TwoDoorWorkflowAndSecurityTests(unittest.TestCase):
    def setUp(self):
        self.svc = VeriTrustService()
        self.admin_info = self.svc.bootstrap_admin("admin1", "AdminSecret123!")
        self.admin_tok = self.svc.admin_login(
            "admin1", "AdminSecret123!", _totp(self.admin_info["totp_secret_hex"])
        )["session_token"]

        self.stu_info = self.svc.student_register("asha", "StudentPass123!")
        self.stu_tok = self.svc.student_login(
            "asha", "StudentPass123!", _totp(self.stu_info["totp_secret_hex"])
        )["session_token"]

        # Create Campus Issuer user (server-side Ed25519 key)
        self.iss_info = self.svc.create_issuer_user(
            self.admin_tok, "registrar1", "IssuerPass123!", "vtu"
        )
        self.iss_tok = self.svc.issuer_login(
            "registrar1", "IssuerPass123!", _totp(self.iss_info["totp_secret_hex"])
        )["session_token"]

    def test_full_two_door_recruitment_and_stego_trust_report(self):
        # 1. Org registers (Door 2) -> unapproved org blocked
        org_reg = self.svc.register_organisation_with_owner(
            "acme", "Acme Corp", "recruiter", "acme-owner", "OwnerPass123!"
        )
        owner_tok = self.svc.org_login(
            "acme-owner", "OwnerPass123!", _totp(org_reg["totp_secret_hex"])
        )["session_token"]
        with self.assertRaises(ServiceError) as ctx:
            self.svc.create_opening(owner_tok, "SWE 2026", "academic_document", "qualification_verification")
        self.assertEqual(ctx.exception.code, "ORG_NOT_APPROVED")

        # 2. Campus Admin approves org
        self.svc.approve_receiver(self.admin_tok, "acme")

        # 3. Owner creates opening & adds requester + viewer employees
        opn = self.svc.create_opening(
            owner_tok, "SWE 2026", "academic_document", "qualification_verification",
            requested_fields=["student_name", "degree", "university", "graduation_year"],
            opening_code="OPN-SWE26",
        )
        req_emp = self.svc.add_org_employee(owner_tok, "acme-req", "EmpPass12345!", "requester")
        view_emp = self.svc.add_org_employee(owner_tok, "acme-view", "EmpPass12345!", "viewer")

        # Login as requester & viewer (using fresh TOTP via service secret)
        req_secret = self.svc.org_users.export_user("acme-req")["totp_secret"]
        view_secret = self.svc.org_users.export_user("acme-view")["totp_secret"]
        req_tok = self.svc.org_login("acme-req", "EmpPass12345!", _totp(req_secret))["session_token"]
        view_tok = self.svc.org_login("acme-view", "EmpPass12345!", _totp(view_secret))["session_token"]

        # 4. Campus Issuer issues signed credential
        doc = self.svc.issue_credential_by_issuer(
            self.iss_tok, "asha", "academic_document",
            {"student_name": "Asha Rao", "registration_number": "2K21CS001",
             "degree": "B.E. Computer Science", "university": "VTU",
             "graduation_year": 2025, "percentage": 84.5, "cgpa": 8.9},
        )
        self.assertEqual(doc["authenticity"]["status"], "SIGNATURE_VERIFIED")
        self.assertFalse(doc["superseded"])

        # 5. Student applies to opening
        app_rec = self.svc.apply_to_opening(self.stu_tok, "OPN-SWE26", doc["id"])

        # 6. Viewer cannot submit request (RBAC)
        with self.assertRaises(ServiceError) as vctx:
            self.svc.org_submit_request(view_tok, app_rec["application_id"])
        self.assertEqual(vctx.exception.code, "FORBIDDEN")

        # 7. Requester submits request
        rq = self.svc.org_submit_request(req_tok, app_rec["application_id"])
        self.assertEqual(rq["status"], "PENDING_CONSENT")

        # 8. Student approves with PNG steganography delivery
        dec = self.svc.decide(self.stu_tok, rq["request_id"], True, delivery_mode="image")
        self.assertEqual(dec["status"], "RELEASED")
        self.assertEqual(dec["delivery_mode"], "image")

        # 9. Receiver downloads PNG stego carrier, extracts, decrypts & gets 4-state Trust Report
        png = self.svc.get_stego_png_for_org(req_tok, rq["request_id"])
        opened = self.svc.org_open_package(req_tok, rq["request_id"], stego_png_bytes=png)
        self.assertEqual(opened["claims"]["student_name"]["value"], "Asha Rao")
        self.assertNotIn("cgpa", opened["claims"])
        self.assertEqual(opened["trust_report"]["overall_status"], contentAuth.TRUST_PASSED)

        # 10. Tampered PNG stego carrier is rejected
        tampered_png = png[:-20] + b"\x00" * 20
        with self.assertRaises(ValueError):
            stego.extract_payload(tampered_png)

        # 11. Shared audit log contains both Door 1 and Door 2 events
        events = self.svc.audit_events(self.admin_tok)
        actions = {e["action"] for e in events}
        self.assertIn("CREDENTIAL_ISSUED", actions)
        self.assertIn("STUDENT_APPLIED", actions)
        self.assertIn("CONSENT_GRANTED", actions)
        self.assertIn("STEGO_EXTRACTED", actions)
        self.assertTrue(self.svc.verify_audit(self.admin_tok)["valid"])

    def test_credential_correction_supersedes_and_blocks_old(self):
        doc1 = self.svc.issue_credential_by_issuer(
            self.iss_tok, "asha", "academic_document",
            {"student_name": "Asha Rao", "degree": "B.E.", "university": "VTU",
             "graduation_year": 2025, "percentage": 75.0},
        )
        doc2 = self.svc.correct_credential_by_issuer(
            self.iss_tok, doc1["id"],
            {"student_name": "Asha Rao", "degree": "B.E.", "university": "VTU",
             "graduation_year": 2025, "percentage": 81.0},
            reason="Revaluation update",
        )
        self.assertEqual(doc2["version"], 2)
        self.assertEqual(doc2["replaces_doc_id"], doc1["id"])

        old_pub = self.svc.get_document(self.stu_tok, doc1["id"])
        self.assertTrue(old_pub["superseded"])
        self.assertFalse(old_pub["shareable"])

        # Bank organisation cannot receive superseded credential
        bank = self.svc.register_organisation_with_owner(
            "zenith", "Zenith Bank", "bank_financial_institution", "zen-owner", "OwnerPass123!"
        )
        self.svc.approve_receiver(self.admin_tok, "zenith")
        btok = self.svc.org_login("zen-owner", "OwnerPass123!", _totp(bank["totp_secret_hex"]))["session_token"]
        opn = self.svc.create_opening(btok, "Edu Loan Check", "academic_document", "student_status_financial")
        with self.assertRaises(ServiceError) as ctx:
            self.svc.apply_to_opening(self.stu_tok, opn["opening_code"], doc1["id"])
        self.assertEqual(ctx.exception.code, "DOCUMENT_SUPERSEDED")

    def test_suspended_org_and_cross_org_isolation(self):
        o1 = self.svc.register_organisation_with_owner("org1", "Org One", "recruiter", "o1-owner", "OwnerPass123!")
        o2 = self.svc.register_organisation_with_owner("org2", "Org Two", "recruiter", "o2-owner", "OwnerPass123!")
        self.svc.approve_receiver(self.admin_tok, "org1")
        self.svc.approve_receiver(self.admin_tok, "org2")
        t1 = self.svc.org_login("o1-owner", "OwnerPass123!", _totp(o1["totp_secret_hex"]))["session_token"]
        t2 = self.svc.org_login("o2-owner", "OwnerPass123!", _totp(o2["totp_secret_hex"]))["session_token"]

        opn1 = self.svc.create_opening(t1, "Role 1", "academic_document", "qualification_verification")
        doc = self.svc.issue_credential_by_issuer(
            self.iss_tok, "asha", "academic_document",
            {"student_name": "Asha Rao", "degree": "B.E.", "university": "VTU", "graduation_year": 2025},
        )
        app1 = self.svc.apply_to_opening(self.stu_tok, opn1["opening_code"], doc["id"])

        # Org 2 cannot see Org 1's application or submit request against it
        self.assertEqual(self.svc.list_org_applications(t2), [])
        with self.assertRaises(ServiceError) as ctx:
            self.svc.org_submit_request(t2, app1["application_id"])
        self.assertEqual(ctx.exception.code, "NOT_FOUND")

        # Admin suspends Org 1 -> Org 1 immediately blocked
        self.svc.suspend_receiver(self.admin_tok, "org1")
        with self.assertRaises(ServiceError) as sctx:
            self.svc.list_org_applications(t1)
        self.assertEqual(sctx.exception.code, "ORG_SUSPENDED")

    def test_trust_report_never_overrides_failed_check(self):
        rep = contentAuth.build_trust_report(
            receipt_check={"valid": False, "reason": "BAD_SIGNATURE"},
            issuer_check={"valid": True, "issuer": "vtu"},
            authenticity={"status": "SIGNATURE_VERIFIED"},
        )
        self.assertEqual(rep["overall_status"], contentAuth.TRUST_FAILED)

    def test_public_verify_content_and_receipt_endpoints(self):
        app = create_app(self.svc, rate_limit=False)
        client = app.test_client()
        buf = io.BytesIO()
        Image.new("RGB", (64, 64), color=(20, 40, 60)).save(buf, format="PNG")
        resp = client.post("/api/public/verify-content",
                           data={"file": (io.BytesIO(buf.getvalue()), "sample.png")},
                           content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["registry_status"], "NOT_REGISTERED")
        self.assertEqual(len(data["sha256"]), 64)

        rc_resp = client.get("/api/public/verify-receipt/99999")
        self.assertEqual(rc_resp.status_code, 200)
        self.assertEqual(rc_resp.get_json()["status"], "NOT_REGISTERED")


if __name__ == "__main__":
    unittest.main()
