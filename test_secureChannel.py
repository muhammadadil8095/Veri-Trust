import copy
import os
import unittest
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import secureChannel as sc

NOW = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)


class World:
    def __init__(self, approve=True):
        self.sign = Ed25519PrivateKey.generate()
        self.enc = X25519PrivateKey.generate()
        self.platform = Ed25519PrivateKey.generate()
        self.registry = sc.ReceiverRegistry()
        self.registry.register("org-1", self.sign.public_key(), self.enc.public_key())
        if approve:
            self.registry.approve("org-1")
        self.guard = sc.ReplayGuard()

    def request(self, **over):
        args = dict(request_id="req-1", receiver_id="org-1",
                    student_id="alice", document_id="doc-1",
                    document_type="academic_document",
                    purpose="qualification_verification",
                    requested_fields=["degree", "student_name"], timestamp=NOW)
        args.update(over)
        return sc.sign_request(self.sign, **args)

    def verify(self, signed, now=NOW):
        return sc.verify_request(self.registry, self.guard, signed, now)


class SignedRequests(unittest.TestCase):
    def test_valid_request_accepted(self):
        w = World()
        r = w.verify(w.request())
        self.assertTrue(r["valid"])
        self.assertEqual(r["body"]["requested_fields"], ["degree", "student_name"])

    def test_unapproved_receiver_rejected(self):
        w = World(approve=False)
        self.assertEqual(w.verify(w.request())["reason"], "RECEIVER_NOT_ACTIVE")

    def test_revoked_receiver_rejected(self):
        w = World()
        w.registry.revoke("org-1")
        self.assertEqual(w.verify(w.request())["reason"], "RECEIVER_NOT_ACTIVE")

    def test_unknown_receiver_rejected(self):
        w = World()
        self.assertEqual(w.verify(w.request(receiver_id="ghost"))["reason"],
                         "RECEIVER_NOT_ACTIVE")

    def test_signature_from_other_key_rejected(self):
        w = World()
        forged = sc.sign_request(
            Ed25519PrivateKey.generate(), request_id="req-1", receiver_id="org-1",
            student_id="alice", document_id="doc-1",
            document_type="academic_document", purpose="qualification_verification",
            requested_fields=["degree"], timestamp=NOW)
        self.assertEqual(w.verify(forged)["reason"], "BAD_SIGNATURE")

    def test_each_signed_field_is_tamper_evident(self):
        edits = {"purpose": "scholarship_eligibility",
                 "student_id": "bob", "document_id": "doc-2",
                 "document_type": "student_id_card",
                 "requested_fields": ["degree", "student_name", "home_address"],
                 "request_id": "req-2", "receiver_id": "org-2"}
        for name, value in edits.items():
            w = World()
            w.registry.register("org-2", Ed25519PrivateKey.generate().public_key(),
                                X25519PrivateKey.generate().public_key())
            w.registry.approve("org-2")
            signed = w.request()
            signed["body"][name] = value
            self.assertEqual(w.verify(signed)["reason"], "BAD_SIGNATURE", name)

    def test_replayed_request_rejected(self):
        w = World()
        signed = w.request()
        self.assertTrue(w.verify(signed)["valid"])
        self.assertEqual(w.verify(signed)["reason"], "REPLAYED_NONCE")

    def test_forged_request_cannot_burn_a_real_nonce(self):
        w = World()
        good = w.request()
        forged = copy.deepcopy(good)
        forged["body"]["purpose"] = "other"
        self.assertEqual(w.verify(forged)["reason"], "BAD_SIGNATURE")
        self.assertTrue(w.verify(good)["valid"])

    def test_stale_and_future_timestamps_rejected(self):
        w = World()
        old = w.request(timestamp=NOW - timedelta(minutes=10))
        future = w.request(timestamp=NOW + timedelta(minutes=10))
        self.assertEqual(w.verify(old)["reason"], "TIMESTAMP_OUT_OF_WINDOW")
        self.assertEqual(w.verify(future)["reason"], "TIMESTAMP_OUT_OF_WINDOW")

    def test_same_nonce_allowed_again_after_window(self):
        guard = sc.ReplayGuard()
        self.assertTrue(guard.check_and_record("o", "n", NOW))
        self.assertTrue(guard.check_and_record("o", "n", NOW + timedelta(minutes=11)))

    def test_same_nonce_different_receivers_independent(self):
        guard = sc.ReplayGuard()
        self.assertTrue(guard.check_and_record("a", "n", NOW))
        self.assertTrue(guard.check_and_record("b", "n", NOW))

    def test_malformed_requests_rejected_not_crashing(self):
        w = World()
        for bad in ({}, {"body": {}, "signature": "zz"}, {"body": None, "signature": ""},
                    {"body": {"x": 1}, "signature": "00"}):
            self.assertEqual(w.verify(bad)["reason"], "MALFORMED_REQUEST")

    def test_naive_timestamp_rejected(self):
        w = World()
        signed = w.request(timestamp=datetime(2026, 11, 25, 12, 0))
        self.assertEqual(w.verify(signed)["reason"], "MALFORMED_REQUEST")


class SignedActions(unittest.TestCase):
    def action(self, w, kind="fetch", **over):
        args = dict(action=kind, receiver_id="org-1", request_id="req-1", timestamp=NOW)
        args.update(over)
        return sc.sign_action(w.sign, **args)

    def test_valid_action_accepted(self):
        w = World()
        r = sc.verify_action(w.registry, w.guard, self.action(w), NOW, "fetch")
        self.assertTrue(r["valid"])

    def test_action_cannot_be_used_as_a_request_or_vice_versa(self):
        w = World()
        self.assertEqual(w.verify(self.action(w))["reason"], "MALFORMED_REQUEST")
        r = sc.verify_action(w.registry, w.guard, w.request(), NOW, "fetch")
        self.assertEqual(r["reason"], "MALFORMED_REQUEST")

    def test_fetch_signature_cannot_be_replayed_as_status(self):
        w = World()
        fetch = self.action(w, "fetch")
        r = sc.verify_action(w.registry, w.guard, fetch, NOW, "status")
        self.assertEqual(r["reason"], "WRONG_ACTION")

    def test_replayed_action_rejected(self):
        w = World()
        a = self.action(w)
        self.assertTrue(sc.verify_action(w.registry, w.guard, a, NOW, "fetch")["valid"])
        self.assertEqual(sc.verify_action(w.registry, w.guard, a, NOW, "fetch")["reason"],
                         "REPLAYED_NONCE")

    def test_tampered_request_id_rejected(self):
        w = World()
        a = self.action(w)
        a["body"]["request_id"] = "req-other"
        self.assertEqual(sc.verify_action(w.registry, w.guard, a, NOW, "fetch")["reason"],
                         "BAD_SIGNATURE")

    def test_unknown_action_cannot_be_signed(self):
        w = World()
        with self.assertRaises(ValueError):
            self.action(w, "delete")


class RecipientBoundEncryption(unittest.TestCase):
    BINDING = {"receipt_number": 777, "request_id": "req-1", "recipient_id": "org-1"}

    def setUp(self):
        self.w = World()
        self.pkg = sc.encrypt_for_receiver(
            self.w.enc.public_key(), b"secret disclosure", self.BINDING, self.w.platform)

    def test_intended_receiver_decrypts(self):
        out = sc.decrypt_as_receiver(self.w.enc, self.w.platform.public_key(),
                                     self.pkg, self.BINDING)
        self.assertEqual(out, b"secret disclosure")

    def test_other_receiver_cannot_decrypt(self):
        with self.assertRaises(ValueError):
            sc.decrypt_as_receiver(X25519PrivateKey.generate(),
                                   self.w.platform.public_key(), self.pkg)

    def test_ciphertext_does_not_contain_plaintext(self):
        self.assertNotIn(b"secret", str(self.pkg).encode())

    def test_tampered_ciphertext_rejected(self):
        pkg = copy.deepcopy(self.pkg)
        ct = bytearray(bytes.fromhex(pkg["envelope"]["ciphertext"]))
        ct[0] ^= 1
        pkg["envelope"]["ciphertext"] = ct.hex()
        with self.assertRaises(ValueError):
            sc.decrypt_as_receiver(self.w.enc, self.w.platform.public_key(), pkg)

    def test_rebinding_to_another_request_rejected(self):
        pkg = copy.deepcopy(self.pkg)
        pkg["envelope"]["binding"]["request_id"] = "req-2"
        with self.assertRaises(ValueError):       # signature no longer matches
            sc.decrypt_as_receiver(self.w.enc, self.w.platform.public_key(), pkg)

    def test_expected_binding_mismatch_rejected(self):
        other = dict(self.BINDING, receipt_number=1)
        with self.assertRaises(ValueError):
            sc.decrypt_as_receiver(self.w.enc, self.w.platform.public_key(),
                                   self.pkg, other)

    def test_envelope_from_other_platform_key_rejected(self):
        with self.assertRaises(ValueError):
            sc.decrypt_as_receiver(self.w.enc, Ed25519PrivateKey.generate().public_key(),
                                   self.pkg)

    def test_encryption_is_randomised(self):
        again = sc.encrypt_for_receiver(self.w.enc.public_key(), b"secret disclosure",
                                        self.BINDING, self.w.platform)
        self.assertNotEqual(self.pkg["envelope"]["ciphertext"],
                            again["envelope"]["ciphertext"])


class EncryptionAtRest(unittest.TestCase):
    def setUp(self):
        self.master = os.urandom(32)
        self.sealed = sc.seal_document(self.master, "doc-1", b"marks card bytes")

    def test_roundtrip(self):
        self.assertEqual(sc.unseal_document(self.master, self.sealed, "doc-1"),
                         b"marks card bytes")

    def test_wrong_master_key_fails(self):
        with self.assertRaises(ValueError):
            sc.unseal_document(os.urandom(32), self.sealed, "doc-1")

    def test_ciphertext_cannot_be_swapped_between_documents(self):
        with self.assertRaises(ValueError):
            sc.unseal_document(self.master, self.sealed, "doc-2")

    def test_tampering_detected(self):
        bad = dict(self.sealed)
        c = bytearray(bytes.fromhex(bad["ciphertext"]))
        c[-1] ^= 1
        bad["ciphertext"] = c.hex()
        with self.assertRaises(ValueError):
            sc.unseal_document(self.master, bad, "doc-1")

    def test_each_document_gets_a_fresh_key(self):
        other = sc.seal_document(self.master, "doc-1", b"marks card bytes")
        self.assertNotEqual(self.sealed["wrapped_key"], other["wrapped_key"])

    def test_bad_master_key_length_rejected(self):
        with self.assertRaises(ValueError):
            sc.seal_document(b"short", "d", b"x")


if __name__ == "__main__":
    unittest.main()
