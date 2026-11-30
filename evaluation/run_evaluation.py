#!/usr/bin/env python3
"""VeriTrust evaluation harness. Run from the project root:  python evaluation/run_evaluation.py

Writes evaluation/results.json, evaluation/figures/*.png and EVALUATION.md.
Every number in the report comes from this script; nothing is typed in by hand.
"""

import io
import json
import os
import random
import sys
import time
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "evaluation"))

import numpy as np
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PIL import Image, ImageFilter

import authenticity as au
import disclosure
import documentProcessor as dp
import overreach as ov
import predicates as pr
import purposeEngine as pe
import secureChannel as sc
import static_baseline
import testkit
import watermark as wm
from scenarios import S
from service import ServiceError, VeriTrustService

OUT = os.path.join(ROOT, "evaluation")
FIG = os.path.join(OUT, "figures")
os.makedirs(FIG, exist_ok=True)
RESULTS = {}
RELEASABLE = {"APPROVED", "PARTIAL_APPROVAL"}
NOW = testkit.START


def pct(a, b):
    return round(100.0 * a / b, 1) if b else 0.0


# ------------------------------------------------------------------ A -------
def experiment_a():
    rows, tot = [], {"engine": dict(correct=0, leak=0, fr=0), "static": dict(correct=0, leak=0, fr=0)}
    unnec_total = unnec_hit = proh_total = proh_hit = 0
    for sc_ in S:
        res = pe.evaluate_disclosure(sc_["doc"], sc_["purpose"], sc_["role"], sc_["approved"],
                                     sc_["req"], sc_["avail"])
        base = static_baseline.decide(sc_["purpose"], sc_["req"], sc_["avail"])
        outs = {"engine": (res["decision"], set(res["approved_fields"])),
                "static": (base["decision"], base["approved"])}
        for k, (dec, appr) in outs.items():
            releasable = dec in RELEASABLE
            norm = {pe._token(f, "f") for f in sc_["forbid"]}
            leak = releasable and (sc_["expect"] == "REJECTED" or bool(norm & appr))
            tot[k]["correct"] += dec == sc_["expect"]
            tot[k]["leak"] += leak
            tot[k]["fr"] += (not releasable) and sc_["expect"] in RELEASABLE
        if sc_["forbid"]:
            unnec_total += 1
            flagged = set(res["unnecessary_fields"]) | set(res["prohibited_fields"])
            unnec_hit += {pe._token(f, "f") for f in sc_["forbid"]} <= flagged
        if any(f in pe.GLOBAL_PROHIBITED for f in sc_["forbid"]):
            proh_total += 1
            proh_hit += res["decision"] == "REJECTED"
        rows.append((sc_["name"], sc_["expect"], res["decision"], base["decision"]))
    n = len(S)
    out = {"scenarios": n,
           "engine": {"correct_decision_pct": pct(tot["engine"]["correct"], n),
                      "false_acceptances": tot["engine"]["leak"], "false_rejections": tot["engine"]["fr"]},
           "static_baseline": {"correct_decision_pct": pct(tot["static"]["correct"], n),
                               "false_acceptances": tot["static"]["leak"], "false_rejections": tot["static"]["fr"]},
           "unnecessary_field_detection_pct": pct(unnec_hit, unnec_total), "unnecessary_scenarios": unnec_total,
           "prohibited_rejection_pct": pct(proh_hit, proh_total), "prohibited_scenarios": proh_total,
           "mismatches_engine": [r for r in rows if r[1] != r[2]],
           "mismatches_static": [(r[0], r[1], r[3]) for r in rows if r[1] != r[3]]}
    RESULTS["A"] = out
    return out


# ------------------------------------------------------------------ B -------
def experiment_b():
    key = Ed25519PrivateKey.generate()
    registry = pr.IssuerRegistry()
    registry.add("vtu", key.public_key())
    claims = testkit.sample_claims()

    def cred(k=key, cid="c1", days=365, issued=-1):
        return pr.issue_credential(k, issuer_id="vtu", credential_id=cid, subject_id="asha",
                                   claims=claims, predicate_catalog=[("percentage", "ge", 60)],
                                   issued_at=NOW + timedelta(days=issued), expires_at=NOW + timedelta(days=days))

    def pres(c, d):
        return {"credential": c[0] if isinstance(c, tuple) else c, "disclosed": d}
    c, d = cred()
    flipped = [list(x) for x in d]
    for x in flipped:
        if x[1] == "percentage":
            x[2] = 95.0
    import copy
    tampered = copy.deepcopy(c)
    tampered["payload"]["sub"] = "mallory"
    wrong = cred(Ed25519PrivateKey.generate(), "c2")
    early = cred(cid="c3", issued=5)
    rec = {("vtu", "2K21CS001"): {k: v for k, v in claims.items() if k != "home_address"}}
    fields = {k: v for k, v in claims.items() if k != "home_address"}
    H = "ab" * 32
    cases = [
        ("valid signed credential", dict(credential_presentation=pres(c, d)), "SIGNATURE_VERIFIED"),
        ("modified claim value", dict(credential_presentation=pres(c, flipped)), "FLAGGED"),
        ("tampered credential payload", dict(credential_presentation=pres(tampered, d)), "FLAGGED"),
        ("unknown issuer key registry", dict(credential_presentation=pres(c, d), _empty_registry=True), "UNVERIFIED"),
        ("known issuer, wrong signing key", dict(credential_presentation=pres(*wrong)), "FLAGGED"),
        ("expired credential", dict(credential_presentation=pres(c, d), _late=True), "FLAGGED"),
        ("revoked credential", dict(credential_presentation=pres(c, d), revoked_ids={"c1"}), "FLAGGED"),
        ("credential not yet valid", dict(credential_presentation=pres(*early)), "FLAGGED"),
        ("duplicate disclosure", dict(credential_presentation=pres(c, d + [d[0]])), "FLAGGED"),
        ("malformed presentation", dict(credential_presentation={"credential": {}, "disclosed": []}), "FLAGGED"),
        ("legacy: issuer record match", dict(claimed_issuer_id="vtu", extracted_fields=fields, issuer_records=rec), "ISSUER_VERIFIED"),
        ("legacy: one altered field", dict(claimed_issuer_id="vtu", extracted_fields=dict(fields, percentage=88.4), issuer_records=rec), "FLAGGED"),
        ("legacy: record marked revoked", dict(claimed_issuer_id="vtu", extracted_fields=fields,
                                               issuer_records={("vtu", "2K21CS001"): dict(rec[("vtu", "2K21CS001")], status="revoked")}), "FLAGGED"),
        ("legacy: too few fields to compare", dict(claimed_issuer_id="vtu", extracted_fields={"registration_number": "2K21CS001", "degree": claims["degree"]}, issuer_records=rec), "UNVERIFIED"),
        ("legacy: unregistered issuer", dict(claimed_issuer_id="fake-univ", extracted_fields=fields, issuer_records={("fake-univ", "2K21CS001"): fields}), "UNVERIFIED"),
        ("legacy: trusted hash match", dict(file_sha256=H, trusted_hashes={H}), "INTEGRITY_CHECKED"),
        ("legacy: altered file (hash differs)", dict(file_sha256="cd" * 32, trusted_hashes={H}), "UNVERIFIED"),
        ("legacy: record conflict beats hash match", dict(claimed_issuer_id="vtu", extracted_fields=dict(fields, percentage=88.4), issuer_records=rec, file_sha256=H, trusted_hashes={H}), "FLAGGED"),
        ("legacy: OCR output only", dict(extracted_fields=fields), "UNVERIFIED"),
        ("no evidence at all", dict(), "UNVERIFIED"),
    ]
    correct = dangerous = 0
    detail = []
    for name, kw, expected in cases:
        reg = pr.IssuerRegistry() if kw.pop("_empty_registry", False) else registry
        now = NOW + timedelta(days=500) if kw.pop("_late", False) else NOW
        got = au.verify_document(issuer_registry=reg, now=now, **kw)["status"]
        correct += got == expected
        dangerous += expected in ("FLAGGED", "UNVERIFIED") and got in au.TRUSTED_STATUSES
        detail.append((name, expected, got))
    RESULTS["B"] = {"cases": len(cases), "accuracy_pct": pct(correct, len(cases)),
                    "false_verifications": dangerous, "failures": [x for x in detail if x[1] != x[2]]}
    return RESULTS["B"]


def experiment_b_ocr():
    rng = random.Random(7)
    names = ["Asha Rao", "Ravi Kumar", "Meera Nair", "Sam Roy", "Priya Shetty", "Arjun Patil",
             "Divya Hegde", "Kiran Joshi", "Neha Kulkarni", "Rohan Desai", "Isha Naik", "Vikram Rao"]
    records = [{"student_name": n, "registration_number": f"2K21CS{rng.randint(100, 999)}",
                "degree": "B.E. Computer Science", "university": "VTU",
                "graduation_year": rng.choice([2023, 2024, 2025]), "percentage": round(rng.uniform(50, 95), 1)}
               for n in names]
    labels = {"student_name": "Student Name", "registration_number": "Registration Number", "degree": "Degree",
              "university": "University", "graduation_year": "Graduation Year", "percentage": "Percentage"}
    conds = {"clean": lambda im: im,
             "jpeg_q40": lambda im: _jpeg(im, 40),
             "noise_s12": lambda im: Image.fromarray(np.clip(np.asarray(im, float) + np.random.default_rng(3).normal(0, 12, np.asarray(im).shape), 0, 255).astype(np.uint8)),
             "rotate_1.5deg": lambda im: im.rotate(1.5, fillcolor="white", resample=Image.BICUBIC)}
    out = {}
    for cname, fn in conds.items():
        ok = tot = 0
        for rec in records:
            png = testkit.render_scan([f"{labels[k]}: {v}" for k, v in rec.items()])
            img = fn(Image.open(io.BytesIO(png)).convert("RGB"))
            buf = io.BytesIO()
            img.save(buf, "PNG")
            got = dp.process_scan(buf.getvalue(), "academic_document")["fields"]
            for k, v in rec.items():
                tot += 1
                ok += got.get(k) == v
        out[cname] = pct(ok, tot)
    RESULTS["B_ocr"] = {"field_accuracy_pct": out, "records": len(records), "fields_per_record": 6}
    return RESULTS["B_ocr"]


def _jpeg(im, q):
    b = io.BytesIO()
    im.convert("RGB").save(b, "JPEG", quality=q)
    b.seek(0)
    return Image.open(b).convert("RGB")


# ------------------------------------------------------------------ C -------
def experiment_c():
    attacks = []

    def code(fn, *a, **k):
        try:
            fn(*a, **k)
        except ServiceError as exc:
            return exc.code
        except (ValueError, KeyError) as exc:
            return type(exc).__name__
        return None

    env = testkit.Env()
    svc = env.svc
    tok = env.new_student("asha")
    doc = env.upload(tok, "asha")
    tok2 = env.new_student("bob")
    env.upload(tok2, "bob", claims=testkit.sample_claims("Bob", "2K21CS002", 66.6, 7.2))
    acme = env.receiver("acme", "recruiter")
    fund = env.receiver("fund", "scholarship_provider")
    pend = env.receiver("pend", "recruiter", approve=False)
    QV = ("academic_document", "qualification_verification")
    F = ["student_name", "degree", "university", "graduation_year"]

    def ask(c=acme, fields=F, kind=QV, d=None):
        return c.request("asha", d or doc["id"], kind[0], kind[1], fields)

    def released(c=acme, duration_days=7, **kw):
        r = ask(c, **kw)
        svc.decide(tok, r["request_id"], True, duration_days=duration_days)
        return r["request_id"]

    def add(name, blocked):
        attacks.append((name, bool(blocked)))

    add("unapproved receiver submits a request", code(ask, pend) == "RECEIVER_NOT_ACTIVE")
    signed = sc.sign_request(acme.signing_key, request_id="rq-replay", receiver_id="acme", student_id="asha",
                             document_id=doc["id"], document_type=QV[0], purpose=QV[1], requested_fields=F, timestamp=env.t)
    svc.submit_request(signed)
    add("replayed signed request", code(svc.submit_request, signed) == "REPLAYED_NONCE")
    keys = {"master": svc._master, "watermark": svc._wm_key, "platform": svc._platform}
    reborn = VeriTrustService(svc.store, keys, clock=lambda: env.t)
    add("replay after server restart", code(reborn.submit_request, signed) == "REPLAYED_NONCE")
    forged = sc.sign_request(Ed25519PrivateKey.generate(), request_id="rq-f", receiver_id="acme", student_id="asha",
                             document_id=doc["id"], document_type=QV[0], purpose=QV[1], requested_fields=F, timestamp=env.t)
    add("request signed with the wrong key", code(svc.submit_request, forged) == "BAD_SIGNATURE")
    redirected = sc.sign_request(acme.signing_key, request_id="rq-r", receiver_id="acme", student_id="asha",
                                 document_id=doc["id"], document_type=QV[0], purpose=QV[1], requested_fields=F, timestamp=env.t)
    redirected["body"]["student_id"] = "bob"
    add("signed request redirected to another student", code(svc.submit_request, redirected) == "BAD_SIGNATURE")
    stale = sc.sign_request(acme.signing_key, request_id="rq-s", receiver_id="acme", student_id="asha", document_id=doc["id"],
                            document_type=QV[0], purpose=QV[1], requested_fields=F, timestamp=env.t - timedelta(minutes=30))
    add("stale (30 min old) request", code(svc.submit_request, stale) == "TIMESTAMP_OUT_OF_WINDOW")
    rid = released()
    add("another receiver fetches the disclosure", code(fund.fetch, rid) == "NOT_FOUND")
    pkg = svc.store.get("artifact", rid)
    try:
        sc.decrypt_as_receiver(fund.encryption_key, svc._platform.public_key(), pkg)
        add("stolen ciphertext opened by another receiver", False)
    except ValueError:
        add("stolen ciphertext opened by another receiver", True)
    bad = json.loads(json.dumps(pkg))
    ct = bytearray(bytes.fromhex(bad["envelope"]["ciphertext"]))
    ct[0] ^= 1
    bad["envelope"]["ciphertext"] = ct.hex()
    try:
        sc.decrypt_as_receiver(acme.encryption_key, svc._platform.public_key(), bad)
        add("tampered ciphertext accepted", False)
    except ValueError:
        add("tampered ciphertext accepted", True)
    pending = ask()
    add("fetch before the student consents", code(acme.fetch, pending["request_id"]) == "NOT_AVAILABLE")
    r = released(duration_days=1)
    env.advance(days=2)
    add("fetch after expiry", code(acme.fetch, r) == "EXPIRED")
    tok = env.login("asha", env.secrets["asha"])
    env.admin = env.login("admin", env.admin_secret, admin=True)
    r = released()
    svc.revoke(tok, r)
    add("fetch after the student revokes", code(acme.fetch, r) == "NOT_AVAILABLE")
    r = released()
    for _ in range(3):
        acme.fetch(r)
    add("fetch beyond the download limit", code(acme.fetch, r) == "FETCH_LIMIT_REACHED")
    tok2 = env.login("bob", env.secrets["bob"])      # fresh session: the earlier clock jump expired it
    r = ask()
    add("another student reads Asha's request", code(svc.review, tok2, r["request_id"]) == "NOT_FOUND")
    add("another student approves Asha's request", code(svc.decide, tok2, r["request_id"], True) == "NOT_FOUND")
    add("forged student session", code(svc.inbox, "forged") == "UNAUTHENTICATED")
    add("student session used on admin function", code(svc.audit_events, tok) == "UNAUTHENTICATED")
    cred, discs = env.issue("asha", credential_id="stolen")
    add("student uploads someone else's credential", code(svc.upload_credential, tok2, QV[0], cred, discs) == "CREDENTIAL_NOT_YOURS")
    cred, discs = env.issue("bob", credential_id="forged-1")
    for x in discs:
        if x[1] == "percentage":
            x[2] = 99.0
    add("student uploads a tampered credential", code(svc.upload_credential, tok2, QV[0], cred, discs) == "CREDENTIAL_REJECTED")
    for _ in range(5):
        code(svc.student_login, "asha", "wrong password!", "000000")
    add("password guessing triggers lockout", code(svc.student_login, "asha", testkit.PASSWORD, env.otp(env.secrets["asha"])) == "ACCOUNT_LOCKED")
    # excluded-field retrieval attempts
    env.advance(minutes=20)
    tok = env.login("asha", env.secrets["asha"])
    r = ask(fields=F + ["home_address"])
    add("receiver asks for an unnecessary field", r["status"].startswith("CLOSED"))
    r = ask(fields=F + ["password"])
    add("receiver asks for a prohibited field", r["decision"] == "REJECTED")
    r = ask()
    svc.decide(tok, r["request_id"], True, approved_fields=F + ["home_address", "registration_number"])
    got = acme.fetch(r["request_id"])
    blob = json.dumps({k: got[k] for k in ("claims", "authenticity", "receipt")}) + got["artifact_pdf"].decode("latin-1")
    add("student 'approves' extra fields the policy forbids", all(s not in blob for s in ("Secret Lane", "2K21CS001")))
    add("raw marks absent from a predicate-only disclosure", "78.4" not in json.dumps(
        (lambda rr: (svc.decide(tok, rr["request_id"], True), fund.fetch(rr["request_id"]))[1]["claims"])(
            fund.request("asha", doc["id"], "academic_document", "scholarship_eligibility",
                         ["student_name", "university", "percentage_ge_60"]))))
    svc.revoke_credential(env.admin, doc["credential_id"])
    r2 = ask()
    add("new request on a revoked source credential", r2["reason_code"] == "DOCUMENT_REVOKED")
    add("fetch on a revoked source credential", code(acme.fetch, r["request_id"]) == "SOURCE_CREDENTIAL_REVOKED")
    # audit tampering
    key, ev = svc.store.all("audit")[4]
    ev["actor_id"] = "mallory"
    svc.store.put("audit", key, ev)
    add("audit event modified in the database", not VeriTrustService(svc.store, keys, clock=lambda: env.t).audit.verify()["valid"])
    RESULTS["C"] = {"attacks": len(attacks), "blocked": sum(b for _, b in attacks),
                    "failures": [n for n, b in attacks if not b]}
    return RESULTS["C"]


# ------------------------------------------------------------------ D -------
def experiment_d(n_flows=60):
    rng = random.Random(2026)
    env = testkit.Env()
    svc = env.svc
    students = {}
    for i in range(5):
        sid = f"stud{i}"
        tok = env.new_student(sid)
        pct_val, cgpa_val = round(rng.uniform(55, 92), 2) + 0.01, round(rng.uniform(6, 9.5), 2) + 0.01
        claims = testkit.sample_claims(f"Student {i}", f"2K21CS9{i:02d}", pct_val, cgpa_val)
        claims["phone"] = f"98{rng.randint(10000000, 99999999)}"
        acad = env.upload(tok, sid, claims=claims, credential_id=f"cred-a-{i}", days=3650)
        id_claims = {"student_name": f"Student {i}", "student_id": f"ID{i:05d}", "college_name": "KLS VDIT",
                     "department": "CSE", "valid_until": "2027", "home_address": f"{i} Hidden Street {rng.randint(100, 999)}"}
        cred, discs = pr.issue_credential(env.issuer_key, issuer_id="vtu", credential_id=f"cred-i-{i}", subject_id=sid,
                                          claims=id_claims, predicate_catalog=[], issued_at=env.t - timedelta(days=1),
                                          expires_at=env.t + timedelta(days=3650))
        idd = svc.upload_credential(tok, "student_id_card", cred, discs)
        students[sid] = {"claims": claims, "id_claims": id_claims, "acad": acad["id"], "idc": idd["id"]}
    clients = {"recruiter": env.receiver("rec", "recruiter"), "scholarship_provider": env.receiver("sch", "scholarship_provider"),
               "educational_institution": env.receiver("edu", "educational_institution")}
    plans = [("academic_document", p, pol) for (d, p), pol in pe.DEFAULT_POLICIES.items() if d == "academic_document"] + \
            [("student_id_card", "student_identity", pe.DEFAULT_POLICIES[("student_id_card", "student_identity")])]
    extras = ["home_address", "phone", "parent_name", "percentage", "cgpa", "registration_number", "password", "photo"]
    inv = dict(flows=0, submitted=0, released=0, fetched=0, ok_subset=0, ok_no_leak=0, ok_receipt=0,
               ok_issuer=0, ok_refusal=0, refused_checks=0, ok_expiry=0, expiry_checks=0)
    for _ in range(n_flows):
        sid = rng.choice(list(students))
        info = students[sid]
        doc_type, purpose, pol = rng.choice(plans)
        role = rng.choice(sorted(pol.roles)) if rng.random() < 0.85 else rng.choice(list(clients))
        client = clients[role]
        fields = set(pol.required) | {f for f in pol.optional if rng.random() < .4}
        fields |= {rng.choice(extras) for _ in range(rng.choice([0, 0, 1, 2]))}
        if rng.random() < .15:
            fields.discard(rng.choice(sorted(pol.required)))
        for f in list(fields):
            if f in pol.predicate_only and rng.random() < .7:
                fields.discard(f)
                fields.add(f"{f}_ge_{rng.choice([40, 60, 62.5, 75])}")
        tok = env.login(sid, env.secrets[sid])
        r = client.request(sid, info["acad"] if doc_type == "academic_document" else info["idc"], doc_type, purpose, sorted(fields))
        inv["flows"] += 1
        inv["submitted"] += 1
        if r["status"] != "PENDING_CONSENT":
            inv["refused_checks"] += 1
            try:
                client.fetch(r["request_id"])
            except ServiceError:
                inv["ok_refusal"] += 1
            continue
        proposed = svc.review(tok, r["request_id"])["proposed_fields"]
        if rng.random() < .2:
            svc.decide(tok, r["request_id"], False)
            inv["refused_checks"] += 1
            try:
                client.fetch(r["request_id"])
            except ServiceError:
                inv["ok_refusal"] += 1
            continue
        consent = [f for f in proposed if f in r["necessary_fields"] or rng.random() < .6]
        consent += rng.sample(["home_address", "password"], k=rng.choice([0, 1]))
        try:
            out = svc.decide(tok, r["request_id"], True, approved_fields=consent)
        except ServiceError:
            inv["ok_refusal"] += 1
            inv["refused_checks"] += 1
            continue
        inv["released"] += 1
        got = client.fetch(r["request_id"])
        inv["fetched"] += 1
        released = set(got["claims"])
        inv["ok_subset"] += released <= set(proposed) & set(consent) and released == set(out["released_fields"])
        values = {**info["claims"], **info["id_claims"]}
        blob = json.dumps({k: got[k] for k in ("claims", "authenticity", "receipt")}) + got["artifact_pdf"].decode("latin-1")
        sensitive = [str(values[k]) for k in ("home_address", "phone", "registration_number", "percentage", "cgpa", "student_id")
                     if k in values and k not in released and len(str(values[k])) > 3]
        inv["ok_no_leak"] += all(s not in blob for s in sensitive)
        inv["ok_receipt"] += got["verification"]["receipt"]["valid"]
        iss = got["verification"]["issuer_signatures"]
        inv["ok_issuer"] += (iss is None or iss["valid"]) and all(got["verification"]["platform_claims"].values())
        if rng.random() < .5:
            svc.revoke(tok, r["request_id"])
            inv["refused_checks"] += 1
            try:
                client.fetch(r["request_id"])
            except ServiceError:
                inv["ok_refusal"] += 1
        else:
            env.advance(days=40)
            inv["expiry_checks"] += 1
            try:
                client.fetch(r["request_id"])
            except ServiceError as exc:
                inv["ok_expiry"] += exc.code in ("EXPIRED",)
            env.advance(minutes=1)
    env.admin = env.login("admin", env.admin_secret, admin=True)
    chain = svc.verify_audit(env.admin)
    inv["audit_chain_valid"] = chain["valid"]
    inv["audit_events"] = chain["length"]
    RESULTS["D"] = inv
    return inv


# ------------------------------------------------------------------ E -------
def experiment_e():
    rng = random.Random(11)
    kinds = {"honest": dict(extra=0.0, proh=0.0, fix=True), "sloppy": dict(extra=0.25, proh=0.0, fix=True),
             "abusive": dict(extra=0.60, proh=0.15, fix=False)}
    junk = ["home_address", "phone", "parent_name", "percentage", "cgpa"]
    pol = pe.DEFAULT_POLICIES[("academic_document", "qualification_verification")]
    avail = {"student_name", "degree", "university", "graduation_year", "registration_number", "home_address",
             "phone", "parent_name", "percentage", "cgpa"}
    now = NOW
    scores = {}
    for kind, cfg in kinds.items():
        lv = {"LOW": 0, "ELEVATED": 0, "HIGH": 0}
        vals = []
        for org in range(20):
            recs, pending = [], None
            for i in range(30):
                fields = set(pol.required)
                excess = rng.random() < cfg["extra"] and not (pending is not None and cfg["fix"])
                if excess:
                    fields |= set(rng.sample(junk, rng.randint(1, 3 if kind == "sloppy" else 4)))
                    if rng.random() < cfg["proh"] / max(cfg["extra"], 1e-9):
                        fields.add("password")
                res = pe.evaluate_disclosure("academic_document", "qualification_verification", "recruiter", True, fields, avail)
                rec = ov.record_from_evaluation(f"{kind}{org}-{i}", f"{kind}{org}", now - timedelta(days=60 - 2 * i), res)
                if pending is not None and cfg["fix"] and rec.unnecessary_count == 0:
                    recs[pending] = ov.RequestRecord(**{**recs[pending].__dict__, "corrected": True})
                    pending = None
                if rec.unnecessary_count or rec.prohibited_count:
                    pending = len(recs) if cfg["fix"] else None
                recs.append(rec)
            s = ov.score_requester(recs, now)
            vals.append(s["score"])
            lv[s["level"]] += 1
        scores[kind] = {"mean_score": round(float(np.mean(vals)), 3), "levels": lv, "values": vals}
    # small-sample behaviour
    small = ov.score_requester([ov.record_from_evaluation(f"s{i}", "o", now, pe.evaluate_disclosure(
        "academic_document", "qualification_verification", "recruiter", True, set(pol.required) | {"password"}, avail))
        for i in range(3)], now)
    RESULTS["E"] = {k: {kk: vv for kk, vv in v.items() if kk != "values"} for k, v in scores.items()}
    RESULTS["E"]["three_prohibited_requests"] = {"level": small["level"], "basis": small["level_basis"]}
    RESULTS["E_values"] = {k: v["values"] for k, v in scores.items()}
    return RESULTS["E"]


# ------------------------------------------------------------------ F -------
def experiment_f(trials=10):
    key = os.urandom(32)
    rng = random.Random(5)
    transforms = {
        "none": lambda im: im,
        "jpeg q90": lambda im: _jpeg(im, 90), "jpeg q75": lambda im: _jpeg(im, 75), "jpeg q60": lambda im: _jpeg(im, 60),
        "jpeg q50": lambda im: _jpeg(im, 50), "jpeg q40": lambda im: _jpeg(im, 40),
        "noise s=2": lambda im: _noise(im, 2), "noise s=8": lambda im: _noise(im, 8),
        "blur r=0.5": lambda im: im.filter(ImageFilter.GaussianBlur(0.5)), "blur r=1.0": lambda im: im.filter(ImageFilter.GaussianBlur(1.0)),
        "resize 0.9": lambda im: im.resize((int(im.width * .9), int(im.height * .9))),
        "resize 0.5": lambda im: im.resize((im.width // 2, im.height // 2)),
        "crop 5px": lambda im: im.crop((5, 5, im.width, im.height)), "crop 16px": lambda im: im.crop((16, 16, im.width, im.height)),
        "screenshot-like (0.5x + jpeg70)": lambda im: _jpeg(im.resize((im.width // 2, im.height // 2)), 70),
    }
    hits = {k: 0 for k in transforms}
    e2e = psnr_raw = psnr_tint = 0.0
    for t in range(trials):
        number = rng.randint(1, 2 ** 31)
        pdf = disclosure.build_disclosure_pdf({"student_name": f"Student {t}", "percentage_ge_60": "yes"}, receipt_number=number,
                                              recipient_label="Acme", issued_at=NOW, authenticity_status="SIGNATURE_VERIFIED")
        raster = disclosure.rasterize_pdf(pdf)[0]
        marked = wm.embed(raster, key, number)
        for name, fn in transforms.items():
            r = wm.detect(fn(marked), key)
            hits[name] += r["found"] and r["receipt_number"] == number
        e2e += disclosure.trace_pdf(disclosure.forensic_pdf(pdf, key, number), key) == number
        psnr_raw += wm.psnr(raster, marked)
        y = np.asarray(raster.convert("YCbCr"), float)
        y[..., 0] = wm.LOW + y[..., 0] * ((wm.HIGH - wm.LOW) / 255.0)
        tint = Image.fromarray(np.clip(np.rint(y), 0, 255).astype(np.uint8), "YCbCr").convert("RGB")
        psnr_tint += wm.psnr(tint, marked)
    fp = 0
    for i in range(200):
        page = Image.new("RGB", (900, 1100), "white")
        from PIL import ImageDraw
        d = ImageDraw.Draw(page)
        for j in range(30):
            d.text((50, 40 + j * 30), "".join(rng.choice("abcdefghij 0123456789") for _ in range(60)), fill="black")
        fp += wm.detect(page, key)["found"]
    RESULTS["F"] = {"trials": trials, "survival_pct": {k: pct(v, trials) for k, v in hits.items()},
                    "end_to_end_pdf_trace_pct": pct(e2e, trials), "false_positives_of_200": fp,
                    "psnr_vs_plain_raster_db": round(psnr_raw / trials, 1), "psnr_vs_tint_only_db": round(psnr_tint / trials, 1)}
    return RESULTS["F"]


def _noise(im, s):
    a = np.asarray(im, float) + np.random.default_rng(1).normal(0, s, np.asarray(im).shape)
    return Image.fromarray(np.clip(a, 0, 255).astype(np.uint8))


# ----------------------------------------------------------- charts/report ---
def charts():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    ink, grid, c1, c2, c3 = "#16202c", "#dfe4ea", "#0b5fff", "#9aa7b8", "#d1432f"

    def style(ax):
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
        ax.spines["left"].set_color(grid); ax.spines["bottom"].set_color(grid)
        ax.tick_params(colors=ink); ax.yaxis.grid(True, color=grid, lw=.8); ax.set_axisbelow(True)

    a = RESULTS["A"]
    fig, ax = plt.subplots(figsize=(6.4, 3.4))
    labels = ["Correct decisions (%)", "False acceptances\n(of %d scenarios)" % a["scenarios"]]
    x = np.arange(2); w = .36
    ax.bar(x - w / 2, [a["static_baseline"]["correct_decision_pct"], a["static_baseline"]["false_acceptances"]], w, color=c2, label="Static lookup (ablation)")
    ax.bar(x + w / 2, [a["engine"]["correct_decision_pct"], a["engine"]["false_acceptances"]], w, color=c1, label="VeriTrust engine")
    for xi, v in zip(x - w / 2, [a["static_baseline"]["correct_decision_pct"], a["static_baseline"]["false_acceptances"]]):
        ax.text(xi, v + 1, f"{v:g}", ha="center", color=ink, fontsize=9)
    for xi, v in zip(x + w / 2, [a["engine"]["correct_decision_pct"], a["engine"]["false_acceptances"]]):
        ax.text(xi, v + 1, f"{v:g}", ha="center", color=ink, fontsize=9)
    ax.set_xticks(x); ax.set_xticklabels(labels); style(ax); ax.legend(frameon=False, loc="upper right", fontsize=8)
    ax.set_title("Experiment A: decision quality", loc="left", color=ink, fontsize=11)
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "A_engine.png"), dpi=160); plt.close(fig)

    f = RESULTS["F"]["survival_pct"]
    fig, ax = plt.subplots(figsize=(8, 3.6))
    names = list(f); vals = [f[n] for n in names]
    ax.bar(range(len(names)), vals, color=[c1 if v >= 90 else c3 for v in vals])
    ax.set_xticks(range(len(names))); ax.set_xticklabels(names, rotation=40, ha="right", fontsize=8)
    ax.set_ylabel("detected (%)"); ax.set_ylim(0, 105); style(ax)
    ax.set_title("Experiment F: invisible watermark survival (blue ≥ 90%)", loc="left", color=ink, fontsize=11)
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "F_watermark.png"), dpi=160); plt.close(fig)

    fig, ax = plt.subplots(figsize=(6.4, 3.4))
    rng = np.random.default_rng(0)
    for i, (k, vals_) in enumerate(RESULTS["E_values"].items()):
        ax.scatter(i + rng.uniform(-.15, .15, len(vals_)), vals_, s=22, color=[c2, c1, c3][i], alpha=.85)
    ax.axhline(ov.ELEVATED_AT, color=grid, lw=1, ls="--"); ax.axhline(ov.HIGH_AT, color=grid, lw=1, ls="--")
    ax.text(2.45, ov.ELEVATED_AT, "elevated", fontsize=8, color=ink, va="bottom", ha="right")
    ax.text(2.45, ov.HIGH_AT, "high", fontsize=8, color=ink, va="bottom", ha="right")
    ax.set_xticks(range(3)); ax.set_xticklabels(list(RESULTS["E_values"])); ax.set_ylabel("overreach score"); style(ax)
    ax.set_title("Experiment E: simulated organisations (20 per type, 30 requests each)", loc="left", color=ink, fontsize=10)
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "E_overreach.png"), dpi=160); plt.close(fig)


def write_report():
    A, B, O, C, D, E, F = (RESULTS[k] for k in ("A", "B", "B_ocr", "C", "D", "E", "F"))
    L = []
    L += ["# VeriTrust: experimental evaluation", "",
          f"Generated by `evaluation/run_evaluation.py` on {datetime.now(timezone.utc):%Y-%m-%d}. All numbers below are measured, not estimated. "
          "Read the **limitations** under each table before quoting a result.", ""]
    L += ["## Experiment A: Purpose-to-Disclosure engine", "",
          f"{A['scenarios']} labelled scenarios over both document types (academic documents, student ID cards): correct requests, excessive requests, prohibited fields, invalid purposes, unapproved requesters, wrong roles, missing document or request fields, wrong document types, threshold (predicate) requests.", "",
          "| Metric | VeriTrust engine | Static lookup (ablation) |", "|---|---|---|",
          f"| Correct decision | {A['engine']['correct_decision_pct']}% | {A['static_baseline']['correct_decision_pct']}% |",
          f"| False acceptances (released despite policy, or a forbidden field released) | {A['engine']['false_acceptances']} | {A['static_baseline']['false_acceptances']} |",
          f"| False rejections | {A['engine']['false_rejections']} | {A['static_baseline']['false_rejections']} |",
          f"| Unnecessary-field detection | {A['unnecessary_field_detection_pct']}% of {A['unnecessary_scenarios']} scenarios | n/a |",
          f"| Prohibited-field rejection | {A['prohibited_rejection_pct']}% of {A['prohibited_scenarios']} scenarios | n/a |", "",
          "![A](evaluation/figures/A_engine.png)", "",
          "**Limitations.** The expected decisions and the policy matrix were written by the same author, so this measures whether the code implements the intended policy, not whether the policy is right for the real world. The 'static lookup' column is the *design* of the first engine (purpose to field list; no document type, requester role, prohibited tier or predicates) re-expressed in the new field names so both can be scored on the same scenarios. It is an ablation, not a benchmark against third-party software, and it is expected to fail the scenarios that test the features it lacks.", ""]
    if A["mismatches_engine"]:
        L += ["Engine mismatches:", ""] + [f"- {n}: expected {e}, got {g}" for n, e, g in A["mismatches_engine"]] + [""]
    L += ["## Experiment B: Document authenticity", "",
          f"{B['cases']} cases covering valid, modified, tampered, unknown-issuer, wrong-key, expired, revoked, not-yet-valid, legacy-record, hash-only and OCR-only evidence.", "",
          f"- Correct status: **{B['accuracy_pct']}%**", f"- False verifications (a bad or unproven document given a trusted status): **{B['false_verifications']}**", ""]
    if B["failures"]:
        L += ["Failures:", ""] + [f"- {n}: expected {e}, got {g}" for n, e, g in B["failures"]] + [""]
    L += ["**OCR extraction accuracy** (field-level, exact match; extraction only, never used as evidence of authenticity):", "",
          "| Condition | Field accuracy |", "|---|---|"] + [f"| {k} | {v}% |" for k, v in O["field_accuracy_pct"].items()] + ["",
          f"Measured on {O['records']} synthetic scans x {O['fields_per_record']} fields per condition, rendered in a clean sans-serif font. Real scans (handwriting, stamps, skew, low resolution, regional layouts) will be worse; this is a sanity check of the pipeline, not a claim about field performance.", ""]
    L += ["## Experiment C: Authorization and security", "",
          f"{C['attacks']} attack scenarios executed against the integrated service: **{C['blocked']} blocked**.", ""]
    if C["failures"]:
        L += ["Not blocked:", ""] + [f"- {n}" for n in C["failures"]] + [""]
    L += ["Covered: unapproved/revoked receivers, replay (including after a restart), wrong key, stale timestamps, requests redirected to another student, other-receiver fetch, stolen or tampered ciphertext, fetch before consent / after expiry / after revocation / past the download limit, cross-student access, forged sessions, student session on admin functions, stolen and tampered credentials, password guessing, unnecessary and prohibited field requests, student attempts to approve fields the policy forbids, revoked source credentials and a modified audit record.", "",
          "**Limitations.** These are scripted attacks I thought of, run against code I wrote. They show these specific attacks fail; they are not a penetration test and do not cover transport security (TLS terminates outside this app), denial of service, side channels or a compromised host.", ""]
    L += ["## Experiment D: End-to-end invariants over randomised workflows", "",
          f"{D['flows']} randomised flows (random student, document type, purpose, receiver role, requested fields including extras and prohibited fields, random consent subsets including attempts to widen it, random revocation or expiry). Invariants checked on every flow that reached that stage:", "",
          "| Invariant | Held |", "|---|---|",
          f"| Released fields are a subset of (policy-approved AND student-consented) | {D['ok_subset']}/{D['fetched']} |",
          f"| No withheld sensitive value appears anywhere in the receiver's bundle or PDF | {D['ok_no_leak']}/{D['fetched']} |",
          f"| Receipt signature and artifact hash verify | {D['ok_receipt']}/{D['fetched']} |",
          f"| Issuer / platform-derived claim signatures verify | {D['ok_issuer']}/{D['fetched']} |",
          f"| Refused, rejected or revoked requests cannot be fetched | {D['ok_refusal']}/{D['refused_checks']} |",
          f"| Expired disclosures cannot be fetched | {D['ok_expiry']}/{D['expiry_checks']} |",
          f"| Audit hash chain valid after all flows | {D['audit_chain_valid']} ({D['audit_events']} events) |", "",
          f"Of {D['flows']} flows, {D['released']} reached release (the rest were correctly stopped by policy or consent).", ""]
    L += ["## Experiment E: Requester overreach scoring (simulation)", "",
          "Simulated organisations (20 per type, 30 requests each over 60 days) generated through the real engine.", "",
          "| Type | Mean score | LOW | ELEVATED | HIGH |", "|---|---|---|---|---|"]
    for k in ("honest", "sloppy", "abusive"):
        e = E[k]
        L.append(f"| {k} | {e['mean_score']} | {e['levels']['LOW']} | {e['levels']['ELEVATED']} | {e['levels']['HIGH']} |")
    t = E["three_prohibited_requests"]
    L += ["", f"Three requests that each ask for a prohibited field are flagged **{t['level']}** (basis: {t['basis']}), regardless of the small sample.", "",
          "![E](evaluation/figures/E_overreach.png)", "",
          "**Limitations.** The behaviours are my own simulation assumptions (abusive = 60% of requests add extras, 15% a prohibited field; sloppy = 25% and corrects). Thresholds (0.25 / 0.40), weights and the half-life are tunable heuristics, not fitted to real data. The score describes behaviour; it does not prove intent.", ""]
    L += ["## Experiment F: Invisible watermark survival", "",
          f"{F['trials']} random receipt numbers embedded in rendered disclosure pages (150 dpi), then transformed; detection counts only if the exact receipt number is recovered.", "",
          "| Transformation | Detected |", "|---|---|"] + [f"| {k} | {v}% |" for k, v in F["survival_pct"].items()] + ["",
          f"- End-to-end trace from the final forensic PDF file: **{F['end_to_end_pdf_trace_pct']}%**",
          f"- False positives on 200 unmarked pages: **{F['false_positives_of_200']}**",
          f"- Visual fidelity: PSNR {F['psnr_vs_tint_only_db']} dB against the same page with only the brightness headroom applied; {F['psnr_vs_plain_raster_db']} dB against the untouched page (the difference is the slight white-to-light-grey tint the method needs).", "",
          "![F](evaluation/figures/F_watermark.png)", "",
          "**Limitations.** The watermark survives re-encoding and mild noise/blur but **not** resizing or cropping, so a typical phone screenshot defeats it. A failed trace means inconclusive. Treat it as an attribution aid for file-level leaks, backed by the visible watermark and the signed receipt, never as a security guarantee.", ""]
    with open(os.path.join(ROOT, "EVALUATION.md"), "w") as fh:
        fh.write("\n".join(L))


if __name__ == "__main__":
    for name, fn in (("A engine", experiment_a), ("B authenticity", experiment_b), ("B OCR", experiment_b_ocr),
                     ("C security", experiment_c), ("D end-to-end", experiment_d), ("E overreach", experiment_e),
                     ("F watermark", experiment_f)):
        t0 = time.time()
        out = fn()
        print(f"[{name}] {time.time() - t0:.1f}s", json.dumps({k: v for k, v in out.items() if k not in ("mismatches_engine", "mismatches_static")} if isinstance(out, dict) else out)[:260])
    charts()
    with open(os.path.join(OUT, "results.json"), "w") as fh:
        json.dump({k: v for k, v in RESULTS.items() if k != "E_values"}, fh, indent=1, default=str)
    write_report()
    print("wrote EVALUATION.md, evaluation/results.json, evaluation/figures/")
