#!/usr/bin/env python3
"""Scripted end-to-end demonstration (no server needed): python demo.py

Walks one realistic story and prints what each party sees, including the attacks
that are stopped. Uses the same code paths as the tests and the web app.
"""

import json

from service import ServiceError
from testkit import Env, sample_claims

env = Env()
svc = env.svc


def step(title):
    print(f"\n=== {title}")


def attempt(label, fn, *a, **kw):
    try:
        fn(*a, **kw)
        print(f"  !! {label}: unexpectedly succeeded")
    except ServiceError as exc:
        print(f"  blocked: {label} -> {exc.code}")


step("1. Setup: administrator, trusted issuer (university), two receivers")
tok = env.new_student("asha")
recruiter = env.receiver("acme", "recruiter", org="Acme Recruiters")
fund = env.receiver("fund", "scholarship_provider", org="Future Fund")
shady = env.receiver("shady", "recruiter", org="Shady Data Co")
print("  receivers approved by admin; university key registered")

step("2. Asha uploads her university-signed credential")
doc = env.upload(tok, "asha")
print(f"  {doc['id']}: {doc['authenticity']['status']} ({doc['authenticity']['evidence'][0]})")
attempt("Bob uploading Asha's credential", svc.upload_credential, env.new_student("bob"),
        "academic_document", *env.issue("asha", credential_id="stolen"))

step("3. Recruiter asks for what it needs (qualification verification)")
r = recruiter.request("asha", doc["id"], "academic_document", "qualification_verification",
                      ["student_name", "degree", "university", "graduation_year"])
print(f"  decision={r['decision']} status={r['status']}")
review = svc.review(tok, r["request_id"])
print("  Asha sees:", review["receiver"]["organisation"], "| history:", review["overreach"]["level"])
print("  trust labels:", review["claim_trust"])
svc.decide(tok, r["request_id"], True)
got = recruiter.fetch(r["request_id"])
print("  receiver got:", {k: v["value"] for k, v in got["claims"].items()})
print("  verified:", json.dumps({k: (v if not isinstance(v, dict) else v.get("valid", v))
                                  for k, v in got["verification"].items()}))
print("  home address, marks and registration number never left the platform")

step("4. Scholarship provider: threshold results instead of marks")
r = fund.request("asha", doc["id"], "academic_document", "scholarship_eligibility",
                 ["student_name", "university", "percentage_ge_60", "percentage_ge_62.5"])
svc.decide(tok, r["request_id"], True)
got = fund.fetch(r["request_id"])
for name, c in got["claims"].items():
    print(f"  {name}: {c['value']}  [{c['trust']}]")
print("  exact percentage never disclosed; 62.5 is platform-derived (not issuer-attested)")
bad = fund.request("asha", doc["id"], "academic_document", "scholarship_eligibility",
                   ["student_name", "university", "percentage"])
print(f"  asking for the exact marks -> {bad['reason_code']}")

step("5. A receiver that over-requests")
for _ in range(3):
    shady.request("asha", doc["id"], "academic_document", "qualification_verification",
                  ["student_name", "degree", "university", "graduation_year", "home_address", "password"])
row = [x for x in svc.list_receivers(env.admin) if x["receiver_id"] == "shady"][0]
print(f"  admin sees Shady Data Co: {row['overreach']['level']} (score {row['overreach']['score']}, "
      f"prohibited attempts {row['overreach']['prohibited_attempts_recent']})")

step("6. Attacks that are stopped")
r = recruiter.request("asha", doc["id"], "academic_document", "qualification_verification",
                      ["student_name", "degree", "university", "graduation_year"])
svc.decide(tok, r["request_id"], True, duration_days=1)
attempt("another receiver fetching Asha's disclosure", fund.fetch, r["request_id"])
env.advance(days=2)
attempt("fetch after expiry", recruiter.fetch, r["request_id"])
tok = env.login("asha", env.secrets["asha"])      # 30-minute sessions expired meanwhile
env.admin = env.login("admin", env.admin_secret, admin=True)

step("7. Revocation and leak tracing")
r = recruiter.request("asha", doc["id"], "academic_document", "qualification_verification",
                      ["student_name", "degree", "university", "graduation_year"])
svc.decide(tok, r["request_id"], True)
leaked = recruiter.fetch(r["request_id"])["artifact_pdf"]
print("  admin traces a leaked PDF:", svc.trace_leak(env.admin, leaked))
svc.revoke(tok, r["request_id"])
attempt("fetch after revocation", recruiter.fetch, r["request_id"])

step("8. Audit trail")
check = svc.verify_audit(env.admin)
print(f"  hash chain valid={check['valid']} over {check['length']} events")
print("  (tamper-evident, not tamper-proof: anchor the head hash outside the database)")
