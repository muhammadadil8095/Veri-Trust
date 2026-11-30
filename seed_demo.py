#!/usr/bin/env python3
"""Seed a ready-to-demonstrate VeriTrust world (demo data only).

Usage:
    ./start.sh --seed            # the supported path: bootstraps the admin,
                                 # starts both servers, then seeds everything
    python seed_demo.py --bootstrap-admin   # create demo-admin first (before
                                 # the server starts), then start the server
                                 # and run: python seed_demo.py
    python seed_demo.py --admin-secret <base32>   # use an existing admin

Creates, against a running main app:
  - student  "asha"        (password DemoStudent123)
  - admin    "demo-admin"  (password DemoAdmin123; TOTP secret printed + saved)
  - issuer   "vtu"         (Ed25519 key generated here, public key registered)
  - one signed credential for Asha (with zero-knowledge commitments for
    percentage and cgpa), uploaded and verified
  - receiver "acme" (Acme Recruiters, approved) with one clean PENDING
    request the presenter can approve live in the student UI
  - receiver "fund" (Future Fund, scholarship provider, approved) with one
    PENDING request for a threshold the credential did not pre-attest
    (percentage_ge_70) — its review shows the zero-knowledge result
  - receiver "shady" (Shady Data Co, approved) with one overreaching request
    that the policy auto-closes — visible in the inbox as CLOSED_NEEDS_REVISION

Writes demo_state.json (logins, TOTP secret, ids) and
demo_receiver_keys.json (Acme's keys, for the local receiver portal).
Safe to re-run: existing accounts, issuer and document are reused.
Demo data only — never run against a real deployment.
"""
import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import studentAuth
import predicates
import zkrange
from receiver_client import HttpTransport, ReceiverClient
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

STUDENT_ID, STUDENT_PW = "asha", "DemoStudent123"
ADMIN_ID, ADMIN_PW = "demo-admin", "DemoAdmin123"
ISSUER_ID = "vtu"


def call(base, method, path, payload=None, token=None):
    req = urllib.request.Request(base + path, method=method)
    data = json.dumps(payload).encode() if payload is not None else None
    if data:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, data=data, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def totp(secret_hex):
    return studentAuth.totp_code(bytes.fromhex(secret_hex), int(time.time()) // 30)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default=os.environ.get("VERITRUST_URL", "http://127.0.0.1:5000"))
    ap.add_argument("--bootstrap-admin", action="store_true",
                    help="Create the demo admin directly in the store and exit. "
                         "Run this BEFORE the server starts (that is what "
                         "start.sh --seed does): a running server only loads "
                         "users at startup, so an admin created afterwards "
                         "cannot log in until it restarts.")
    ap.add_argument("--admin-secret", default=None,
                    help="Base32 TOTP secret of an existing demo-admin "
                         "(alternative to --bootstrap-admin).")
    args = ap.parse_args()
    base = args.url.rstrip("/")
    state_path = os.path.join(HERE, "demo_state.json")
    prev = json.load(open(state_path)) if os.path.exists(state_path) else {}

    # --- admin -------------------------------------------------------------
    # Bootstrap is a direct store write, so it must happen before the server
    # starts. Normal seeding only logs in over HTTP.
    if args.bootstrap_admin:
        from service import VeriTrustService, load_or_create_keys
        from store import open_store
        svc = VeriTrustService(open_store(os.environ.get("VERITRUST_DB", "veritrust.db")),
                               load_or_create_keys(os.environ.get("VERITRUST_KEYS", "veritrust_keys.json")))
        if prev.get("admin_secret_hex"):
            print("demo admin already bootstrapped; secret is in demo_state.json")
            return
        try:
            info = svc.bootstrap_admin(ADMIN_ID, ADMIN_PW)
        except Exception as e:
            sys.exit(f"could not create demo admin: {e}")
        admin_secret_hex = info["totp_secret_hex"]
        admin_b32 = base64.b32encode(bytes.fromhex(admin_secret_hex)).decode().rstrip("=")
        prev.update({"admin_id": ADMIN_ID, "admin_password": ADMIN_PW,
                     "admin_secret_hex": admin_secret_hex, "admin_secret_base32": admin_b32})
        json.dump(prev, open(state_path, "w"), indent=2)
        print(f"demo admin created. TOTP secret (add to an authenticator app): {admin_b32}")
        return

    if args.admin_secret:
        admin_secret_hex = base64.b32decode(
            args.admin_secret + "=" * ((8 - len(args.admin_secret) % 8) % 8)).hex()
        admin_b32 = args.admin_secret
    elif prev.get("admin_secret_hex"):
        admin_secret_hex = prev["admin_secret_hex"]
        admin_b32 = prev.get("admin_secret_base32", "")
    else:
        sys.exit("No demo admin yet. Run: python seed_demo.py --bootstrap-admin "
                 "(before starting the server), or start.sh --seed, or pass "
                 "--admin-secret <base32> for an existing demo-admin.")
    st, alogin = call(base, "POST", "/api/admin/login",
                      {"admin_id": ADMIN_ID, "password": ADMIN_PW, "otp": totp(admin_secret_hex)})
    if st != 200:
        sys.exit(f"admin login failed ({st} {alogin}). If the admin was created "
                 "after the server started, restart the server so it loads "
                 "the new user, then re-run seed_demo.py.")
    admin_token = alogin["session_token"]

    # --- student ----------------------------------------------------------
    st, info = call(base, "POST", "/api/student/register",
                    {"student_id": STUDENT_ID, "password": STUDENT_PW})
    if st == 409:
        student_secret_hex = prev["student_secret_hex"]
    else:
        assert st == 201, (st, info)
        student_secret_hex = info["totp_secret_hex"]
    st, login = call(base, "POST", "/api/student/login",
                     {"student_id": STUDENT_ID, "password": STUDENT_PW,
                      "otp": totp(student_secret_hex)})
    assert st == 200, (st, login)
    student_token = login["session_token"]

    # --- issuer + signed credential (with ZK commitments) -----------------
    if prev.get("issuer_priv_hex"):
        issuer_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(prev["issuer_priv_hex"]))
    else:
        issuer_key = Ed25519PrivateKey.generate()
    issuer_priv_hex = issuer_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption()).hex()
    pub_hex = issuer_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    st, pubinfo = call(base, "GET", "/api/public-info")
    if not any(i.get("issuer_id") == ISSUER_ID for i in pubinfo.get("issuers", [])):
        st, r = call(base, "POST", "/api/admin/issuers",
                     {"issuer_id": ISSUER_ID, "public_key_hex": pub_hex}, token=admin_token)
        assert st == 201, (st, r)

    claims = {"student_name": "Asha Rao", "registration_number": "2K21CS001",
              "degree": "B.E. Computer Science", "university": "VTU",
              "graduation_year": 2025, "percentage": 82.0, "cgpa": 8.1,
              "home_address": "12 Secret Lane, Hubballi"}
    catalog = [("percentage", "ge", 40), ("percentage", "ge", 50), ("percentage", "ge", 60),
               ("percentage", "ge", 75), ("cgpa", "ge", 6), ("cgpa", "ge", 7), ("cgpa", "ge", 8)]
    now = datetime.now(timezone.utc)
    cred, discs = predicates.issue_credential(
        issuer_key, issuer_id=ISSUER_ID, credential_id="cred-demo-asha",
        subject_id=STUDENT_ID, claims=claims, predicate_catalog=catalog,
        issued_at=now - timedelta(days=1), expires_at=now + timedelta(days=365))
    zk = []
    for field in ("percentage", "cgpa"):
        att, opening = zkrange.issue_commitment(issuer_key, ISSUER_ID, STUDENT_ID, field,
                                                claims[field], credential_id=cred["payload"]["jti"])
        zk.append({"attestation": att, "opening": {"x": str(opening["x"]), "r": str(opening["r"])}})
    st, docs = call(base, "GET", "/api/student/documents", token=student_token)
    doc_id = docs[0]["id"] if docs else None
    if not doc_id:
        st, up = call(base, "POST", "/api/student/documents/credential",
                      {"document_type": "academic_document", "credential": cred,
                       "disclosures": discs, "zk_commitments": zk}, token=student_token)
        assert st == 201, (st, up)
        doc_id = up["id"]

    # --- receivers ---------------------------------------------------------
    # Each receiver has its own keys. Acme's keys are saved for the portal
    # demo; Shady's are generated in memory (it only needs one request).
    def gen_keys():
        return {
            "signing": Ed25519PrivateKey.generate().private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                serialization.NoEncryption()).hex(),
            "encryption": X25519PrivateKey.generate().private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                serialization.NoEncryption()).hex(),
        }

    keys_path = os.path.join(HERE, "demo_receiver_keys.json")
    if os.path.exists(keys_path):
        acme_keys = json.load(open(keys_path))
    else:
        acme_keys = gen_keys()
        with open(keys_path, "w") as fh:
            json.dump(acme_keys, fh, indent=2)
        os.chmod(keys_path, 0o600)
    shady_keys = gen_keys()

    def ensure_receiver(rid, org, category, keys):
        sign_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["signing"]))
        enc_key = X25519PrivateKey.from_private_bytes(bytes.fromhex(keys["encryption"]))
        client = ReceiverClient(rid, HttpTransport(base), signing_key=sign_key, encryption_key=enc_key)
        try:
            client.register(org, category)
        except Exception as e:
            print(f"receiver {rid} register (may already exist):", e)
        st, r = call(base, "POST", f"/api/admin/receivers/{rid}/approve", {}, token=admin_token)
        if st not in (200, 409):
            print(f"approve {rid}: {st} {r}")
        return client

    acme = ensure_receiver("acme", "Acme Recruiters", "recruiter", acme_keys)
    shady = ensure_receiver("shady", "Shady Data Co", "recruiter", shady_keys)
    # Future Fund (scholarship provider) asks for a threshold the credential
    # did NOT pre-attest (percentage_ge_70 is not in the credential's
    # predicate catalog), so the review shows it as zk_proven: the receiver
    # learns only whether the threshold is met, never the raw value.
    fund = ensure_receiver("fund", "Future Fund", "scholarship_provider", gen_keys())

    # --- requests ----------------------------------------------------------
    st, inbox = call(base, "GET", "/api/student/inbox", token=student_token)
    pending = [i for i in inbox if i["status"] == "PENDING_CONSENT"]
    if not pending:
        req = acme.request(STUDENT_ID, doc_id, "academic_document",
                           "qualification_verification",
                           ["student_name", "degree", "university", "graduation_year"])
        pending_id = req["request_id"]
        # Overreaching request: raw percentage/cgpa + home address are outside
        # the policy, so the platform closes it automatically.
        shady_req = shady.request(STUDENT_ID, doc_id, "academic_document",
                                  "qualification_verification",
                                  ["student_name", "percentage", "cgpa", "home_address"])
        shady_id = shady_req["request_id"]
        fund_req = fund.request(STUDENT_ID, doc_id, "academic_document",
                                "scholarship_eligibility",
                                ["student_name", "university", "percentage_ge_70"])
        fund_id = fund_req["request_id"]
    else:
        pending_id = pending[0]["request_id"]
        shady_id = prev.get("shady_request_id")
        fund_id = prev.get("fund_request_id")

    state = {"student_id": STUDENT_ID, "student_password": STUDENT_PW,
             "student_secret_hex": student_secret_hex,
             "admin_id": ADMIN_ID, "admin_password": ADMIN_PW,
             "admin_secret_hex": admin_secret_hex, "admin_secret_base32": admin_b32,
             "issuer_priv_hex": issuer_priv_hex, "issuer_pub_hex": pub_hex,
             "doc_id": doc_id, "pending_request_id": pending_id,
             "shady_request_id": shady_id, "fund_request_id": fund_id}
    json.dump(state, open(state_path, "w"), indent=2)
    print("Demo world ready.")
    print(f"  student: {STUDENT_ID} / {STUDENT_PW}")
    print(f"  admin:   {ADMIN_ID} / {ADMIN_PW}   (add this TOTP secret to an authenticator app: {admin_b32})")
    print(f"  document: {doc_id}   pending request: {pending_id}")
    print("  receiver keys: demo_receiver_keys.json (Acme — start the portal with --id acme)")


if __name__ == "__main__":
    main()
