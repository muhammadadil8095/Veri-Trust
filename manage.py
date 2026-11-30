#!/usr/bin/env python3
"""VeriTrust management tool.

  python manage.py create-admin admin             # prompts for a password, prints the TOTP secret
  python manage.py new-issuer vtu                 # makes issuers/vtu.key, prints the PUBLIC key
  python manage.py issue-credential --issuer vtu --student asha --name "Asha Rao" \
        --reg 2K21CS001 --percentage 78.4 --cgpa 8.1 --out asha_credential.json
  python manage.py totp <base32-secret>           # current 6-digit code (for testing)

The "university" tools here stand in for a real issuing institution. In production the
issuer signs credentials in its own systems and only its PUBLIC key is registered.
"""

import argparse
import base64
import getpass
import json
import os
import sys
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import predicates
import zkrange
import studentAuth

DEFAULT_CATALOG = [("percentage", "ge", 40), ("percentage", "ge", 50), ("percentage", "ge", 60),
                   ("percentage", "ge", 75), ("cgpa", "ge", 6), ("cgpa", "ge", 7), ("cgpa", "ge", 8)]


def cmd_create_admin(args):
    from service import VeriTrustService, load_or_create_keys
    from store import Store, open_store
    svc = VeriTrustService(open_store(args.db), load_or_create_keys(args.keys))
    password = os.environ.get("VERITRUST_ADMIN_PASSWORD") or getpass.getpass("Admin password (10+ chars): ")
    info = svc.bootstrap_admin(args.admin_id, password)
    b32 = base64.b32encode(bytes.fromhex(info["totp_secret_hex"])).decode().rstrip("=")
    print(f"Admin '{args.admin_id}' created.\nAuthenticator secret (base32): {b32}")


def cmd_new_issuer(args):
    os.makedirs(args.dir, exist_ok=True)
    path = os.path.join(args.dir, f"{args.issuer_id}.key")
    if os.path.exists(path):
        sys.exit(f"{path} already exists")
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                            serialization.NoEncryption()).hex()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(raw)
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    print(f"Private key saved to {path} (keep it secret).\nPublic key to register in the admin UI:\n{pub}")


def cmd_issue(args):
    path = os.path.join(args.dir, f"{args.issuer}.key")
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(open(path).read().strip()))
    claims = {"student_name": args.name, "registration_number": args.reg, "degree": args.degree,
              "university": args.university, "graduation_year": args.year}
    if args.percentage is not None:
        claims["percentage"] = args.percentage
    if args.cgpa is not None:
        claims["cgpa"] = args.cgpa
    catalog = [c for c in DEFAULT_CATALOG if c[0] in claims]
    now = datetime.now(timezone.utc)
    cred, discs = predicates.issue_credential(
        key, issuer_id=args.issuer, credential_id=args.credential_id or f"{args.issuer}-{args.reg}",
        subject_id=args.student, claims=claims, predicate_catalog=catalog,
        issued_at=now - timedelta(minutes=1), expires_at=now + timedelta(days=3650))
    zk = []
    for field in ("percentage", "cgpa"):
        if field in claims:
            att, opening = zkrange.issue_commitment(key, args.issuer, args.student, field,
                                                    claims[field], credential_id=cred["payload"]["jti"])
            zk.append({"attestation": att, "opening": {"x": str(opening["x"]), "r": str(opening["r"])}})
    with open(args.out, "w") as fh:
        json.dump({"document_type": "academic_document", "credential": cred, "disclosures": discs,
                   "zk_commitments": zk}, fh, indent=1)
    print(f"Wrote {args.out}: upload it in the student UI.")


def cmd_totp(args):
    secret = base64.b32decode(args.secret.upper() + "=" * (-len(args.secret) % 8))
    print(studentAuth.totp_code(secret, int(datetime.now(timezone.utc).timestamp()) // 30))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=os.environ.get("VERITRUST_DB", "veritrust.db"))
    p.add_argument("--keys", default=os.environ.get("VERITRUST_KEYS", "veritrust_keys.json"))
    p.add_argument("--dir", default="issuers")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("create-admin"); s.add_argument("admin_id"); s.set_defaults(fn=cmd_create_admin)
    s = sub.add_parser("new-issuer"); s.add_argument("issuer_id"); s.set_defaults(fn=cmd_new_issuer)
    s = sub.add_parser("issue-credential"); s.set_defaults(fn=cmd_issue)
    s.add_argument("--issuer", required=True); s.add_argument("--student", required=True)
    s.add_argument("--name", required=True); s.add_argument("--reg", required=True)
    s.add_argument("--degree", default="B.E. Computer Science"); s.add_argument("--university", default="VTU")
    s.add_argument("--year", type=int, default=2025); s.add_argument("--percentage", type=float)
    s.add_argument("--cgpa", type=float); s.add_argument("--credential-id"); s.add_argument("--out", required=True)
    s = sub.add_parser("totp"); s.add_argument("secret"); s.set_defaults(fn=cmd_totp)
    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
