"""Zero-knowledge range proofs: prove "value >= T" without revealing the value.

Construction (textbook, all standard building blocks):
- Group: the RFC 3526 2048-bit MODP safe-prime group, order-q subgroup (q = (p-1)/2).
  g = 4. h is derived by hashing a fixed label and squaring (nothing-up-my-sleeve),
  so nobody knows log_g(h).
- Pedersen commitment C = g^x * h^r (perfectly hiding, computationally binding).
- The ISSUER signs C (Ed25519), binding it to subject and field. The holder knows the
  opening (x, r).
- Proof of x >= T: D = C * g^-T commits to d = x - T. Commit to the n bits of d,
  show each bit commitment hides 0 or 1 (Chaum-Pedersen OR-proof, Fiat-Shamir), and
  show prod(C_i^(2^i)) == D. So 0 <= d < 2^n, hence T <= x < T + 2^n.
- A caller-supplied context (e.g. request id + verifier nonce) is hashed into every
  challenge so a proof cannot be replayed to another request.

What it leaks: that x lies in [T, T + 2^n). Choose n so the upper end exceeds the
maximum possible value (the demo uses scaled percentages <= 1000 and n = 10).

NOT audited. This is a clear, tested reference implementation for a student project,
not production cryptography; for production use a vetted Bulletproofs library.
"""

import hashlib
import json
import secrets

from cryptography.exceptions import InvalidSignature

P = int(
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff", 16)
Q = (P - 1) // 2
G = 4
MAX_BITS = 32


def _hash_to_int(*parts):
    data = b"".join(len(x).to_bytes(4, "big") + x for x in
                    (s if isinstance(s, bytes) else str(s).encode() for s in parts))
    out = b""
    counter = 0
    while len(out) < 300:
        out += hashlib.sha256(counter.to_bytes(4, "big") + data).digest()
        counter += 1
    return int.from_bytes(out, "big")


H = pow(_hash_to_int("VeriTrust Pedersen generator h v1") % P, 2, P)


def _in_group(v):
    return isinstance(v, int) and 1 < v < P and pow(v, Q, P) == 1


def _inv(v):
    return pow(v, -1, P)


def _challenge(ctx, *elements):
    return _hash_to_int("VeriTrust zk v1", ctx, *[hex(e) for e in elements]) % Q


def commit(x, r=None):
    if not (isinstance(x, int) and 0 <= x < Q):
        raise ValueError("value out of range")
    r = secrets.randbelow(Q) if r is None else r
    return (pow(G, x, P) * pow(H, r, P)) % P, r


# ---- OR-proof that C commits to 0 or 1 ------------------------------------

def _prove_bit(c, bit, r, ctx):
    y = [c, (c * _inv(G)) % P]                       # Y_0 = h^r if bit 0; Y_1 = h^r if bit 1
    fake = 1 - bit
    e_f, z_f = secrets.randbelow(Q), secrets.randbelow(Q)
    a = [0, 0]
    a[fake] = (pow(H, z_f, P) * pow(y[fake], Q - e_f, P)) % P
    k = secrets.randbelow(Q)
    a[bit] = pow(H, k, P)
    e = _challenge(ctx, c, a[0], a[1])
    e_b = (e - e_f) % Q
    z_b = (k + e_b * r) % Q
    es, zs = [0, 0], [0, 0]
    es[bit], zs[bit], es[fake], zs[fake] = e_b, z_b, e_f, z_f
    return {"e": [hex(es[0]), hex(es[1])], "z": [hex(zs[0]), hex(zs[1])]}


def _verify_bit(c, proof, ctx):
    try:
        e0, e1 = (int(v, 16) for v in proof["e"])
        z0, z1 = (int(v, 16) for v in proof["z"])
    except (KeyError, ValueError, TypeError):
        return False
    if not all(0 <= v < Q for v in (e0, e1, z0, z1)):
        return False
    y = [c, (c * _inv(G)) % P]
    a = [(pow(H, z, P) * pow(yy, Q - e, P)) % P for z, e, yy in ((z0, e0, y[0]), (z1, e1, y[1]))]
    return (e0 + e1) % Q == _challenge(ctx, c, a[0], a[1])


# ---- range proof: x >= threshold -------------------------------------------

def prove_ge(x, r, threshold, ctx, n_bits=10):
    """Return a proof that the committed x satisfies threshold <= x < threshold + 2^n."""
    if not (1 <= n_bits <= MAX_BITS):
        raise ValueError("n_bits out of range")
    d = x - threshold
    if d < 0:
        raise ValueError("value is below the threshold: no honest proof exists")
    if d >= 1 << n_bits:
        raise ValueError("value too far above threshold for n_bits")
    bits = [(d >> i) & 1 for i in range(n_bits)]
    rs = [secrets.randbelow(Q) for _ in range(n_bits - 1)]
    last = (r - sum((1 << i) * rs[i] for i in range(n_bits - 1))) * pow(1 << (n_bits - 1), -1, Q) % Q
    rs.append(last)
    cs = [(pow(G, b, P) * pow(H, ri, P)) % P for b, ri in zip(bits, rs)]
    c_full, _ = commit(x, r)
    full_ctx = f"{ctx}|{c_full:x}|{threshold}|{n_bits}"
    return {"n_bits": n_bits,
            "bit_commitments": [hex(c) for c in cs],
            "bit_proofs": [_prove_bit(c, b, ri, full_ctx) for c, b, ri in zip(cs, bits, rs)]}


def verify_ge(commitment, threshold, proof, ctx):
    try:
        n = proof["n_bits"]
        cs = [int(c, 16) for c in proof["bit_commitments"]]
        proofs = proof["bit_proofs"]
    except (KeyError, ValueError, TypeError):
        return False
    if not (isinstance(n, int) and 1 <= n <= MAX_BITS and len(cs) == n and len(proofs) == n):
        return False
    if not _in_group(commitment) or not all(_in_group(c) for c in cs):
        return False
    if not isinstance(threshold, int) or threshold < 0:
        return False
    full_ctx = f"{ctx}|{commitment:x}|{threshold}|{n}"
    if not all(_verify_bit(c, pr, full_ctx) for c, pr in zip(cs, proofs)):
        return False
    d_commit = (commitment * _inv(pow(G, threshold, P))) % P
    acc = 1
    for i, c in enumerate(cs):
        acc = (acc * pow(c, 1 << i, P)) % P
    return acc == d_commit


# ---- issuer attestation of a commitment -------------------------------------

def _canonical(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()


def issue_commitment(issuer_key, issuer_id, subject, field, value, scale=10, credential_id=None):
    """Issuer commits to value*scale (an integer) and signs the commitment.
    Returns (attestation, opening); the opening goes ONLY to the holder."""
    x = int(round(value * scale))
    c, r = commit(x)
    body = {"type": "pedersen_commitment", "group": "modp2048", "issuer": issuer_id,
            "subject": subject, "field": field, "scale": scale, "credential_id": credential_id,
            "commitment": hex(c)}
    return ({"body": body, "signature": issuer_key.sign(_canonical(body)).hex()},
            {"x": x, "r": r})


def prove_claim(attestation, opening, threshold_value, ctx, n_bits=10):
    t = int(round(threshold_value * attestation["body"]["scale"]))
    return {"threshold_scaled": t,
            "proof": prove_ge(opening["x"], opening["r"], t, ctx, n_bits)}


def verify_claim(issuer_public_key, attestation, claim, ctx, expected_threshold_value=None):
    """Receiver-side check: issuer signature on the commitment + valid range proof.
    Returns {"valid": bool, "reason": str}. The receiver learns only 'value >= threshold'."""
    try:
        issuer_public_key.verify(bytes.fromhex(attestation["signature"]),
                                 _canonical(attestation["body"]))
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return {"valid": False, "reason": "BAD_ISSUER_SIGNATURE"}
    body = attestation["body"]
    if expected_threshold_value is not None and \
            claim.get("threshold_scaled") != int(round(expected_threshold_value * body["scale"])):
        return {"valid": False, "reason": "THRESHOLD_MISMATCH"}
    try:
        commitment = int(body["commitment"], 16)
        ok = verify_ge(commitment, claim["threshold_scaled"], claim["proof"], ctx)
    except (KeyError, ValueError, TypeError):
        return {"valid": False, "reason": "MALFORMED"}
    return {"valid": ok, "reason": "OK" if ok else "BAD_RANGE_PROOF"}
