import hashlib
import unittest
from datetime import datetime, timedelta, timezone

import studentAuth as sa

NOW = datetime(2026, 11, 25, 12, 0, 0, tzinfo=timezone.utc)
PW = "correct horse battery"


class Totp(unittest.TestCase):
    RFC_SECRET = b"12345678901234567890"

    def test_rfc6238_sha1_vectors(self):
        # RFC 6238 Appendix B, 8-digit SHA-1 values
        for t, expected in ((59, "94287082"), (1111111109, "07081804"),
                            (1234567890, "89005924"), (2000000000, "69279037")):
            self.assertEqual(
                sa.totp_code(self.RFC_SECRET, t // 30, digits=8, algorithm=hashlib.sha1),
                expected)

    def test_current_code_accepted_and_returns_step(self):
        step = int(NOW.timestamp()) // 30
        code = sa.totp_code(self.RFC_SECRET, step)
        self.assertEqual(sa.verify_totp(self.RFC_SECRET, code, NOW), step)

    def test_adjacent_step_tolerated_far_step_rejected(self):
        step = int(NOW.timestamp()) // 30
        self.assertIsNotNone(sa.verify_totp(self.RFC_SECRET,
                                            sa.totp_code(self.RFC_SECRET, step - 1), NOW))
        self.assertIsNone(sa.verify_totp(self.RFC_SECRET,
                                         sa.totp_code(self.RFC_SECRET, step - 3), NOW))

    def test_used_step_cannot_be_replayed(self):
        step = int(NOW.timestamp()) // 30
        code = sa.totp_code(self.RFC_SECRET, step)
        self.assertIsNone(sa.verify_totp(self.RFC_SECRET, code, NOW, last_used_step=step))

    def test_malformed_codes_rejected(self):
        for bad in ("", "12345", "1234567", "abcdef", None, 123456):
            self.assertIsNone(sa.verify_totp(self.RFC_SECRET, bad, NOW))

    def test_provisioning_uri(self):
        uri = sa.provisioning_uri(self.RFC_SECRET, "alice")
        self.assertTrue(uri.startswith("otpauth://totp/VeriTrust:alice?secret="))


class Passwords(unittest.TestCase):
    def test_hash_verifies_and_is_salted(self):
        a, b = sa.hash_password(PW), sa.hash_password(PW)
        self.assertTrue(sa.verify_password(PW, a))
        self.assertFalse(sa.verify_password("wrong password!", a))
        self.assertNotEqual(a["hash"], b["hash"])

    def test_plaintext_not_stored(self):
        self.assertNotIn(PW, str(sa.hash_password(PW)))

    def test_short_or_nonstring_password_rejected(self):
        for bad in ("short", "", None, 12345678901):
            with self.assertRaises(ValueError):
                sa.hash_password(bad)


class Login(unittest.TestCase):
    def setUp(self):
        self.auth = sa.StudentAuthenticator()
        self.secret = self.auth.register("alice", PW)["totp_secret"]

    def code(self, now=NOW):
        return sa.totp_code(self.secret, int(now.timestamp()) // 30)

    def test_valid_login_issues_session(self):
        r = self.auth.login("alice", PW, self.code(), NOW)
        self.assertTrue(r["ok"])
        self.assertEqual(self.auth.session_student(r["session_token"], NOW), "alice")

    def test_session_expires_and_logout_works(self):
        token = self.auth.login("alice", PW, self.code(), NOW)["session_token"]
        self.assertIsNone(self.auth.session_student(token, NOW + sa.SESSION_TTL))
        t2 = self.auth.login("alice", PW, self.code(NOW + timedelta(seconds=60)),
                             NOW + timedelta(seconds=60))["session_token"]
        self.auth.logout(t2)
        self.assertIsNone(self.auth.session_student(t2, NOW + timedelta(seconds=61)))

    def test_password_alone_is_not_enough(self):
        self.assertFalse(self.auth.login("alice", PW, "000000", NOW)["ok"])

    def test_otp_alone_is_not_enough(self):
        self.assertFalse(self.auth.login("alice", "wrong password!", self.code(), NOW)["ok"])

    def test_unknown_user_gives_same_error_as_wrong_password(self):
        a = self.auth.login("nobody", PW, "000000", NOW)
        b = self.auth.login("alice", "wrong password!", "000000", NOW)
        self.assertEqual(a["reason"], b["reason"])

    def test_captured_otp_cannot_be_reused(self):
        code = self.code()
        self.assertTrue(self.auth.login("alice", PW, code, NOW)["ok"])
        self.assertFalse(self.auth.login("alice", PW, code, NOW + timedelta(seconds=5))["ok"])

    def test_lockout_after_repeated_failures_even_with_correct_credentials(self):
        for _ in range(sa.MAX_FAILURES):
            self.auth.login("alice", "wrong password!", "000000", NOW)
        r = self.auth.login("alice", PW, self.code(), NOW)
        self.assertEqual(r["reason"], "ACCOUNT_LOCKED")
        later = NOW + sa.LOCKOUT + timedelta(seconds=1)
        self.assertTrue(self.auth.login("alice", PW, self.code(later), later)["ok"])

    def test_duplicate_registration_rejected(self):
        with self.assertRaises(ValueError):
            self.auth.register("alice", PW)

    def test_session_token_stored_only_as_hash(self):
        token = self.auth.login("alice", PW, self.code(), NOW)["session_token"]
        self.assertNotIn(token, self.auth._sessions)


if __name__ == "__main__":
    unittest.main()
