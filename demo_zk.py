"""Zero-knowledge demo: prove 'percentage >= 60' without revealing 78.4."""
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import zkrange as zk

issuer = Ed25519PrivateKey.generate()
attestation, opening = zk.issue_commitment(issuer, "vtu", "asha", "percentage", 78.4)
t = time.time()
claim = zk.prove_claim(attestation, opening, 60, ctx="req-42")
print(f"proof built in {time.time()-t:.2f}s; contains no value field:", sorted(claim["proof"]))
t = time.time()
print("receiver verifies:", zk.verify_claim(issuer.public_key(), attestation, claim, "req-42", 60),
      f"({time.time()-t:.2f}s)")
try:
    zk.prove_claim(attestation, opening, 80, ctx="req-42")
except ValueError as e:
    print("claiming >= 80 is impossible:", e)
