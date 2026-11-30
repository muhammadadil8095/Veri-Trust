import json
import os
import tempfile
import unittest

from test_service import QV, QV_FIELDS
from testkit import Env
import receiver_portal as rp


class Portal(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.tok = self.env.new_student("asha")
        self.doc = self.env.upload(self.tok, "asha")
        self.client = self.env.receiver("acme", "recruiter", org="Acme")
        self.app = rp.create_portal(self.client).test_client()
        self.h = {"X-Portal": "1", "Host": "127.0.0.1:5001"}

    def post(self, path, body, headers=None):
        return self.app.post(path, json=body, headers=headers or self.h)

    def test_end_to_end_through_the_portal(self):
        r = self.post("/api/portal/request", {"student_id": "asha", "document_id": self.doc["id"],
                      "document_type": QV[0], "purpose": QV[1], "fields": QV_FIELDS})
        self.assertEqual(r.status_code, 200, r.data)
        rid = r.get_json()["request_id"]
        self.env.svc.decide(self.tok, rid, True)
        self.assertEqual(self.post("/api/portal/status", {"request_id": rid}).get_json()["status"], "RELEASED")
        got = self.post("/api/portal/fetch", {"request_id": rid}).get_json()
        self.assertTrue(got["verification"]["receipt"]["valid"])
        self.assertEqual(got["claims"]["student_name"]["value"], "Asha Rao")
        pdf = self.app.get(got["artifact_url"], headers=self.h)
        self.assertTrue(pdf.data.startswith(b"%PDF"))

    def test_api_requires_custom_header_and_local_host(self):
        self.assertEqual(self.app.get("/api/portal/me", headers={"Host": "127.0.0.1"}).status_code, 403)
        self.assertEqual(self.app.get("/api/portal/me", headers={"X-Portal": "1", "Host": "evil.example"}).status_code, 403)
        self.assertEqual(self.app.get("/api/portal/me", headers=self.h).status_code, 200)

    def test_private_keys_never_returned(self):
        text = self.app.get("/api/portal/me", headers=self.h).data.decode()
        raw = self.client.signing_key.private_bytes_raw().hex()
        self.assertNotIn(raw, text)
        self.assertEqual(set(json.loads(text)), {"receiver_id", "signing_public_key", "encryption_public_key"})

    def test_page_and_security_headers(self):
        r = self.app.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
        js = open(os.path.join(rp.HERE, "portal_static", "portal.js")).read()
        self.assertNotIn("innerHTML", js)

    def test_key_file_is_created_private_and_reused(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "k.json")
            a = rp.load_or_create_client("x", None, path)
            self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
            b = rp.load_or_create_client("x", None, path)
            self.assertEqual(a.signing_key.public_key().public_bytes_raw(),
                             b.signing_key.public_key().public_bytes_raw())

    def test_bad_input_does_not_crash(self):
        self.assertEqual(self.post("/api/portal/request", {"fields": "nope"}).status_code, 400)


if __name__ == "__main__":
    unittest.main()
