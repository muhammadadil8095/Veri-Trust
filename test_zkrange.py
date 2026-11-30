import copy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import zkrange as zk


def probably_prime(n, rounds=8):
    import random
    if n % 2 == 0:
        return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = random.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


class Setup(unittest.TestCase):
    def test_group_is_a_safe_prime_group(self):
        self.assertEqual(zk.P.bit_length(), 2048)
        self.assertTrue(probably_prime(zk.P))
        self.assertTrue(probably_prime(zk.Q))
        self.assertEqual(pow(zk.G, zk.Q, zk.P), 1)
        self.assertEqual(pow(zk.H, zk.Q, zk.P), 1)
        self.assertNotIn(zk.H, (1, zk.G))


class RangeProof(unittest.TestCase):
    def setUp(self):
        self.x = 784                       # 78.4 scaled by 10
        self.c, self.r = zk.commit(self.x)

    def prove(self, t=600, ctx="req-1"):
        return zk.prove_ge(self.x, self.r, t, ctx)

    def test_valid_proof_accepted(self):
        self.assertTrue(zk.verify_ge(self.c, 600, self.prove(), "req-1"))

    def test_exact_boundary_accepted(self):
        self.assertTrue(zk.verify_ge(self.c, 784, zk.prove_ge(784, self.r, 784, "c"), "c"))

    def test_honest_prover_cannot_prove_false_statement(self):
        with self.assertRaises(ValueError):
            zk.prove_ge(self.x, self.r, 785, "c")

    def test_proof_for_one_threshold_fails_for_another(self):
        self.assertFalse(zk.verify_ge(self.c, 700, self.prove(600), "req-1"))
        self.assertFalse(zk.verify_ge(self.c, 500, self.prove(600), "req-1"))

    def test_replay_to_other_context_fails(self):
        self.assertFalse(zk.verify_ge(self.c, 600, self.prove(), "req-2"))

    def test_proof_for_other_commitment_fails(self):
        other, _ = zk.commit(self.x)
        self.assertFalse(zk.verify_ge(other, 600, self.prove(), "req-1"))

    def test_forged_low_value_cannot_pass(self):
        # a value below the threshold: borrow another value's proof structure
        c_low, r_low = zk.commit(500)
        proof = zk.prove_ge(784, self.r, 600, "req-1")      # proof about the high value
        self.assertFalse(zk.verify_ge(c_low, 600, proof, "req-1"))

    def test_tampered_proof_parts_rejected(self):
        base = self.prove()
        for mutate in (
            lambda p: p["bit_commitments"].__setitem__(0, hex(int(p["bit_commitments"][0], 16) * 4 % zk.P)),
            lambda p: p["bit_proofs"][3]["z"].__setitem__(0, hex(1)),
            lambda p: p["bit_proofs"][2]["e"].__setitem__(1, hex(5)),
            lambda p: p.__setitem__("n_bits", 9),
        ):
            bad = copy.deepcopy(base)
            mutate(bad)
            self.assertFalse(zk.verify_ge(self.c, 600, bad, "req-1"))

    def test_malformed_input_rejected_not_crashing(self):
        for bad in ({}, {"n_bits": 10}, {"n_bits": 999, "bit_commitments": [], "bit_proofs": []},
                    {"n_bits": 1, "bit_commitments": ["zz"], "bit_proofs": [{}]}, None):
            self.assertFalse(zk.verify_ge(self.c, 600, bad, "x"))

    def test_out_of_group_commitments_rejected(self):
        proof = self.prove()
        self.assertFalse(zk.verify_ge(zk.P - 1, 600, proof, "req-1"))    # order-2 element
        bad = copy.deepcopy(proof)
        bad["bit_commitments"][0] = hex(zk.P - 1)
        self.assertFalse(zk.verify_ge(self.c, 600, bad, "req-1"))

    def test_proof_structure_has_no_value_field(self):
        proof = self.prove()
        self.assertEqual(set(proof), {"n_bits", "bit_commitments", "bit_proofs"})

    def test_proofs_are_randomised(self):
        self.assertNotEqual(self.prove()["bit_commitments"], self.prove()["bit_commitments"])


class IssuerAttestedClaim(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.att, self.opening = zk.issue_commitment(self.key, "vtu", "asha", "percentage", 78.4)

    def test_end_to_end(self):
        claim = zk.prove_claim(self.att, self.opening, 60, "req-9")
        r = zk.verify_claim(self.key.public_key(), self.att, claim, "req-9", 60)
        self.assertEqual(r, {"valid": True, "reason": "OK"})

    def test_cannot_claim_a_higher_threshold(self):
        with self.assertRaises(ValueError):
            zk.prove_claim(self.att, self.opening, 80, "req-9")

    def test_receiver_detects_threshold_swap(self):
        claim = zk.prove_claim(self.att, self.opening, 60, "req-9")
        r = zk.verify_claim(self.key.public_key(), self.att, claim, "req-9", 75)
        self.assertEqual(r["reason"], "THRESHOLD_MISMATCH")

    def test_commitment_not_signed_by_issuer_rejected(self):
        claim = zk.prove_claim(self.att, self.opening, 60, "req-9")
        forger = Ed25519PrivateKey.generate()
        self.assertEqual(zk.verify_claim(forger.public_key(), self.att, claim, "req-9")["reason"],
                         "BAD_ISSUER_SIGNATURE")

    def test_student_cannot_swap_in_their_own_commitment(self):
        mine, my_open = zk.commit(990)
        forged = copy.deepcopy(self.att)
        forged["body"]["commitment"] = hex(mine)         # signature no longer matches
        claim = zk.prove_claim({"body": forged["body"]}, {"x": 990, "r": my_open}, 90, "req-9")
        self.assertEqual(zk.verify_claim(self.key.public_key(), forged, claim, "req-9")["reason"],
                         "BAD_ISSUER_SIGNATURE")

    def test_wrong_context_rejected(self):
        claim = zk.prove_claim(self.att, self.opening, 60, "req-9")
        self.assertEqual(zk.verify_claim(self.key.public_key(), self.att, claim, "req-10")["reason"],
                         "BAD_RANGE_PROOF")


if __name__ == "__main__":
    unittest.main()
