import io
import json
import threading
import unittest
import urllib.error
import urllib.request

from werkzeug.serving import make_server

import testkit
from app import create_app
from receiver_client import HttpError, HttpTransport, ReceiverClient
from testkit import Env

QV_FIELDS = ["student_name", "degree", "university", "graduation_year"]


class LiveServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = Env()
        cls.app = create_app(service=cls.env.svc, rate_limit=False)
        cls.server = make_server("127.0.0.1", 0, cls.app, threaded=True)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def call(self, method, path, body=None, token=None):
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return resp.status, json.loads(resp.read()), resp.headers
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}"), exc.headers


class Hardening(LiveServer):
    def test_security_headers_on_page_and_api(self):
        for path in ("/", "/api/public-info"):
            _, _, h = self.call("GET", path) if path != "/" else (None, None, urllib.request.urlopen(self.base + "/").headers)
            self.assertEqual(h["X-Content-Type-Options"], "nosniff")
            self.assertEqual(h["X-Frame-Options"], "DENY")
            self.assertIn("default-src 'self'", h["Content-Security-Policy"])
        self.assertEqual(self.call("GET", "/api/public-info")[2]["Cache-Control"], "no-store")

    def test_ui_served(self):
        html = urllib.request.urlopen(self.base + "/").read().decode()
        self.assertIn("VeriTrust", html)
        self.assertEqual(urllib.request.urlopen(self.base + "/static/app.js").status, 200)

    def test_ui_never_uses_innerhtml(self):
        import re
        js = open("static/app.js").read()
        self.assertIsNone(re.search(r"\.(innerHTML|outerHTML)\b|insertAdjacentHTML|document\.write", js))
        self.assertIsNone(re.search(r"\beval\(|new Function\(|localStorage|sessionStorage", js))

    def test_protected_routes_need_a_session(self):
        for path in ("/api/student/inbox", "/api/student/documents", "/api/admin/overview",
                     "/api/admin/audit"):
            status, body, _ = self.call("GET", path)
            self.assertEqual((status, body["error"]), (401, "UNAUTHENTICATED"), path)
        status, body, _ = self.call("GET", "/api/student/inbox", token="forged")
        self.assertEqual(status, 401)

    def test_bad_json_and_unknown_routes(self):
        req = urllib.request.Request(self.base + "/api/student/login", data=b"not json",
                                     method="POST", headers={"Content-Type": "application/json"})
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 400)
        self.assertEqual(self.call("GET", "/api/nope")[0], 404)
        self.assertEqual(self.call("DELETE", "/api/student/inbox")[0], 405)

    def test_unhandled_errors_do_not_leak_internals(self):
        original = self.env.svc.inbox
        self.env.svc.inbox = lambda token: (_ for _ in ()).throw(RuntimeError("secret path /etc/x"))
        try:
            status, body, _ = self.call("GET", "/api/student/inbox", token="x")
        finally:
            self.env.svc.inbox = original
        self.assertEqual((status, body), (500, {"error": "INTERNAL_ERROR"}))

    def test_oversized_upload_rejected(self):
        client = self.app.test_client()
        resp = client.post("/api/student/documents/scan", headers={"Authorization": "Bearer x"},
                           data={"file": (io.BytesIO(b"0" * (13 * 1024 * 1024)), "big.png")},
                           content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 413)

    def test_rate_limiting_on_auth_endpoints(self):
        app = create_app(service=self.env.svc, rate_limit=True)
        client = app.test_client()
        codes = [client.post("/api/student/login", json={"student_id": "x", "password": "y", "otp": "0"}).status_code
                 for _ in range(25)]
        self.assertIn(429, codes)
        self.assertEqual(codes[0], 401)


class FullFlowOverHttp(LiveServer):
    def test_complete_workflow_through_the_network(self):
        env = self.env
        # student registers and signs in over HTTP
        s, reg, _ = self.call("POST", "/api/student/register",
                              {"student_id": "netasha", "password": testkit.PASSWORD})
        self.assertEqual(s, 201)
        self.assertTrue(reg["totp_secret_base32"])
        env.advance(seconds=31)
        s, login, _ = self.call("POST", "/api/student/login", {
            "student_id": "netasha", "password": testkit.PASSWORD, "otp": env.otp(reg["totp_secret_hex"])})
        self.assertEqual(s, 200)
        tok = login["session_token"]

        # credential upload
        cred, discs = env.issue("netasha")
        s, doc, _ = self.call("POST", "/api/student/documents/credential", {
            "document_type": "academic_document", "credential": cred, "disclosures": discs}, tok)
        self.assertEqual((s, doc["authenticity"]["status"]), (201, "SIGNATURE_VERIFIED"))

        # receiver registers (hostile org name stays plain data), admin approves over HTTP
        transport = HttpTransport(self.base)
        client = ReceiverClient("netco", transport, clock=lambda: env.t)
        client.register("<img src=x onerror=alert(1)>", "recruiter")
        env.advance(seconds=31)
        s, adm, _ = self.call("POST", "/api/admin/login", {
            "admin_id": "admin", "password": testkit.PASSWORD, "otp": env.otp(env.admin_secret)})
        self.assertEqual(s, 200)
        self.assertEqual(self.call("POST", "/api/admin/receivers/netco/approve", token=adm["session_token"])[0], 200)
        s, overview, _ = self.call("GET", "/api/admin/overview", token=adm["session_token"])
        self.assertIn("<img src=x onerror=alert(1)>", [r["org_name"] for r in overview["receivers"]])

        # signed request -> student review/consent -> verified fetch
        r = client.request("netasha", doc["id"], "academic_document", "qualification_verification", QV_FIELDS)
        self.assertEqual(r["status"], "PENDING_CONSENT")
        s, review, _ = self.call("GET", "/api/student/requests/" + r["request_id"], token=tok)
        self.assertEqual(review["claim_trust"]["degree"], "issuer_signed")
        s, out, _ = self.call("POST", f"/api/student/requests/{r['request_id']}/decision",
                              {"approve": True, "approved_fields": QV_FIELDS, "duration_days": 3}, tok)
        self.assertEqual((s, out["status"]), (200, "RELEASED"))
        got = client.fetch(r["request_id"])
        self.assertEqual(got["claims"]["student_name"]["value"], "Asha Rao")
        self.assertTrue(got["verification"]["receipt"]["valid"])
        self.assertTrue(got["verification"]["issuer_signatures"]["valid"])

        # a different student session cannot read it; revocation cuts off the receiver
        self.assertEqual(self.call("GET", "/api/student/requests/" + r["request_id"], token="forged")[0], 401)
        self.assertEqual(self.call("POST", f"/api/student/requests/{r['request_id']}/revoke", token=tok)[0], 200)
        with self.assertRaises(HttpError) as ctx:
            client.fetch(r["request_id"])
        self.assertEqual((ctx.exception.status, ctx.exception.payload["error"]), (403, "NOT_AVAILABLE"))

        # audit verifiable over HTTP; leak traceable via multipart upload
        s, chk, _ = self.call("POST", "/api/admin/audit/verify", {}, adm["session_token"])
        self.assertTrue(chk["valid"])
        resp = self.app.test_client().post(
            "/api/admin/trace", headers={"Authorization": "Bearer " + adm["session_token"]},
            data={"file": (io.BytesIO(got["artifact_pdf"]), "leak.pdf")}, content_type="multipart/form-data")
        self.assertTrue(resp.get_json()["found"])
        self.assertEqual(resp.get_json()["receiver_id"], "netco")

    def test_scan_upload_multipart(self):
        env = self.env
        reg = self.call("POST", "/api/student/register", {"student_id": "scanner", "password": testkit.PASSWORD})[1]
        env.advance(seconds=31)
        tok = self.call("POST", "/api/student/login", {"student_id": "scanner", "password": testkit.PASSWORD,
                                                        "otp": env.otp(reg["totp_secret_hex"])})[1]["session_token"]
        png = testkit.render_scan(["Student Name: Sam Roy", "Registration Number: 2K21CS777",
                                   "Degree: B.E. Computer Science", "University: VTU"])
        resp = self.app.test_client().post(
            "/api/student/documents/scan", headers={"Authorization": "Bearer " + tok},
            data={"file": (io.BytesIO(png), "scan.png"), "document_type": "academic_document"},
            content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 201)
        self.assertEqual(resp.get_json()["authenticity"]["status"], "UNVERIFIED")


if __name__ == "__main__":
    unittest.main()
