"""VeriTrust service layer: the whole workflow, independent of any web framework.

Wires together: studentAuth, secureChannel, predicates, authenticity,
documentProcessor, purposeEngine, authorization, overreach, auditLog, disclosure,
watermark. Every method re-checks authorization itself; the web layer is thin and
must not be trusted to enforce anything (the frontend never is).

State lives in a SQLite document store (store.py). Secrets are encrypted before
they reach it: document contents and TOTP seeds are sealed under a master key that
is kept OUTSIDE the database (see load_or_create_keys).
"""

import base64
import json
import os
import re
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

import authenticity
import authorization
import disclosure
import documentProcessor
import overreach
import predicates
import zkrange
import purposeEngine
import secureChannel as sc
import studentAuth
from auditLog import AuditLog
from store import Store

ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,39}$")
RECEIVER_CATEGORIES = frozenset({"recruiter", "scholarship_provider",
                                 "educational_institution"})
DEFAULT_DURATION_DAYS, MAX_DURATION_DAYS = 7, 30
MAX_FETCHES = 3
MAX_UPLOAD_BYTES = 8 * 1024 * 1024
CORRECTION_WINDOW = timedelta(days=7)


class ServiceError(Exception):
    def __init__(self, code, message="", status=400):
        super().__init__(f"{code}: {message}" if message else code)
        self.code, self.message, self.status = code, message, status


def _need(cond, code, message="", status=400):
    if not cond:
        raise ServiceError(code, message, status)


def load_or_create_keys(path):
    """Keys live in a file separate from the database. Created 0600 on first use."""
    if os.path.exists(path):
        with open(path) as fh:
            raw = json.load(fh)
    else:
        raw = {"master": os.urandom(32).hex(), "watermark": os.urandom(32).hex(),
               "platform": os.urandom(32).hex()}
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(raw, fh)
    return {"master": bytes.fromhex(raw["master"]),
            "watermark": bytes.fromhex(raw["watermark"]),
            "platform": Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw["platform"]))}


class PersistentReplayGuard(sc.ReplayGuard):
    """Nonce memory that survives restarts (a replay after a restart must still fail)."""

    def __init__(self, store):
        super().__init__()
        self._store = store

    def check_and_record(self, receiver_id, nonce, now):
        self._store.delete_older_than("nonce", (now - self._window).timestamp())
        return self._store.insert_new("nonce", f"{receiver_id}|{nonce}", {},
                                      ts=now.timestamp())


class VeriTrustService:
    def __init__(self, store=None, keys=None, clock=None):
        self.store = store or Store()
        keys = keys or {"master": os.urandom(32), "watermark": os.urandom(32),
                        "platform": Ed25519PrivateKey.generate()}
        self._master, self._wm_key, self._platform = (
            keys["master"], keys["watermark"], keys["platform"])
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.students = studentAuth.StudentAuthenticator()
        self.admins = studentAuth.StudentAuthenticator()
        self.receivers = sc.ReceiverRegistry()
        self.issuers = predicates.IssuerRegistry()
        self.replay = PersistentReplayGuard(self.store)
        self.audit = AuditLog([e for _, e in self.store.all("audit")])
        self.policies = dict(purposeEngine.DEFAULT_POLICIES)
        self._load_state()

    # ------------------------------------------------------------- setup ---

    def _load_state(self):
        for _, p in self.store.all("policy"):
            pol = purposeEngine.make_policy(
                p["document_type"], p["purpose"], version=p["version"],
                required=p["required"], optional=p["optional"],
                prohibited=p["prohibited"], roles=p["roles"],
                on_excess=p["on_excess"], predicate_only=p["predicate_only"])
            self.policies[(pol.document_type, pol.purpose)] = pol
        for kind, auth in (("student", self.students), ("admin", self.admins)):
            for ident, data in self.store.all(kind):
                data = dict(data)
                data["totp_secret"] = sealed_secret = sc.unseal_document(
                    self._master, data["totp_sealed"], f"totp:{ident}").hex()
                auth.load_user(ident, data)
        for rid, r in self.store.all("receiver"):
            self.receivers.register(rid, Ed25519PublicKey.from_public_bytes(
                bytes.fromhex(r["signing_pub"])), X25519PublicKey.from_public_bytes(
                bytes.fromhex(r["encryption_pub"])))
            if r["status"] in ("APPROVED", "REVOKED"):
                self.receivers.approve(rid)
            if r["status"] == "REVOKED":
                self.receivers.revoke(rid)
        for iid, i in self.store.all("issuer"):
            self.issuers.add(iid, Ed25519PublicKey.from_public_bytes(bytes.fromhex(i["pub"])))
            if not i["active"]:
                self.issuers.deactivate(iid)

    def now(self):
        return self.clock()

    def _audit(self, actor, request_id, action, details=None):
        event = self.audit.append(actor, request_id, action, self.now(), details or {})
        self.store.put("audit", f"{event['event_id']:012d}", event)

    def _persist_user(self, kind, ident, auth):
        data = auth.export_user(ident)
        secret = bytes.fromhex(data.pop("totp_secret"))
        data["totp_sealed"] = sc.seal_document(self._master, f"totp:{ident}", secret)
        self.store.put(kind, ident, data)

    # ----------------------------------------------------- authentication ---

    def student_register(self, student_id, password):
        _need(ID_PATTERN.match(student_id or ""), "BAD_ID", "3-40 chars: a-z 0-9 _ . -")
        _need(not self.students.exists(student_id) and not self.admins.exists(student_id),
              "ID_TAKEN", status=409)
        try:
            info = self.students.register(student_id, password)
        except ValueError as exc:
            raise ServiceError("WEAK_PASSWORD", str(exc))
        self._persist_user("student", student_id, self.students)
        self._audit(student_id, None, "STUDENT_REGISTERED")
        return {"totp_secret_hex": info["totp_secret"].hex(),
                "provisioning_uri": info["provisioning_uri"]}

    def bootstrap_admin(self, admin_id, password):
        """Create an administrator. Not exposed over HTTP; used by the setup script."""
        _need(not self.admins.exists(admin_id), "ID_TAKEN", status=409)
        info = self.admins.register(admin_id, password)
        self._persist_user("admin", admin_id, self.admins)
        self._audit(admin_id, None, "ADMIN_CREATED")
        return {"totp_secret_hex": info["totp_secret"].hex(),
                "provisioning_uri": info["provisioning_uri"]}

    def _login(self, auth, kind, ident, password, otp, role):
        result = auth.login(ident, password, otp, self.now())
        if auth.exists(ident):
            self._persist_user(kind, ident, auth)
        self._audit(ident, None, f"{role}_LOGIN_{'OK' if result['ok'] else 'FAILED'}",
                    {"reason": result["reason"]})
        if not result["ok"]:
            raise ServiceError(result["reason"], "login failed", 401)
        return {"session_token": result["session_token"]}

    def student_login(self, student_id, password, otp):
        return self._login(self.students, "student", student_id, password, otp, "STUDENT")

    def admin_login(self, admin_id, password, otp):
        return self._login(self.admins, "admin", admin_id, password, otp, "ADMIN")

    def logout(self, token):
        """End a session server-side. The token is valid for students and
        administrators alike, so it is removed from both authenticators;
        logout is idempotent — an unknown or already-ended token is a no-op."""
        if token:
            self.students.logout(token)
            self.admins.logout(token)

    def deactivate_issuer(self, admin_token, issuer_id):
        """Deactivate a trusted issuer. Credentials it already signed keep the
        authenticity they had, but new uploads verified against it are
        rejected (the registry checks the active flag on verify). This is
        one-way from the API: re-registration is blocked while the record
        exists, matching the existing ISSUER_EXISTS rule."""
        admin = self._admin(admin_token)
        rec = self.store.get("issuer", issuer_id)
        _need(rec is not None, "UNKNOWN_ISSUER", status=404)
        _need(rec.get("active"), "ISSUER_ALREADY_INACTIVE", status=409)
        self.store.put("issuer", issuer_id, {"pub": rec["pub"], "active": False})
        self.issuers.deactivate(issuer_id)
        self._audit(admin, None, "ISSUER_DEACTIVATED", {"issuer_id": issuer_id})

    def _student(self, token):
        ident = self.students.session_student(token or "", self.now())
        _need(ident, "UNAUTHENTICATED", "valid student session required", 401)
        return ident

    def _admin(self, token):
        ident = self.admins.session_student(token or "", self.now())
        _need(ident, "UNAUTHENTICATED", "valid administrator session required", 401)
        return ident

    # ------------------------------------------------------- admin: trust ---

    def register_issuer(self, admin_token, issuer_id, public_key_hex):
        admin = self._admin(admin_token)
        _need(ID_PATTERN.match(issuer_id or ""), "BAD_ID")
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        except (ValueError, TypeError):
            raise ServiceError("BAD_KEY", "expected 32-byte Ed25519 public key (hex)")
        _need(self.store.get("issuer", issuer_id) is None, "ISSUER_EXISTS", status=409)
        self.store.put("issuer", issuer_id, {"pub": public_key_hex, "active": True})
        self.issuers.add(issuer_id, pub)
        self._audit(admin, None, "ISSUER_REGISTERED", {"issuer_id": issuer_id})

    def load_issuer_records(self, admin_token, issuer_id, records):
        """Authoritative records used for legacy-document (ISSUER_VERIFIED) checks."""
        admin = self._admin(admin_token)
        _need(self.issuers.key_for(issuer_id) is not None, "UNKNOWN_ISSUER", status=404)
        for rec in records:
            self.store.put("issuer_record", f"{issuer_id}|{rec['registration_number']}", rec)
        self._audit(admin, None, "ISSUER_RECORDS_LOADED",
                    {"issuer_id": issuer_id, "count": len(records)})

    def revoke_credential(self, admin_token, credential_id):
        admin = self._admin(admin_token)
        self.store.put("revoked", credential_id, {"at": self.now().isoformat()})
        self._audit(admin, None, "CREDENTIAL_REVOKED", {"credential_id": credential_id})

    def _sharing_block(self, doc):
        """Reason code if this document can no longer be shared, else None. Checked at
        request time AND at release time: a credential that expired or was revoked after
        upload must not produce a disclosure the receiver cannot verify."""
        if doc["credential_id"] in self._revoked_ids():
            return "DOCUMENT_REVOKED"
        exp = doc.get("credential_expires_at")
        if exp and self.now() >= datetime.fromisoformat(exp):
            return "DOCUMENT_EXPIRED"
        return None

    def _revoked_ids(self):
        return {i for i, _ in self.store.all("revoked")}

    def list_issuers(self):
        return [{"issuer_id": i, "public_key": d["pub"], "active": d["active"]}
                for i, d in self.store.all("issuer")]

    def public_info(self):
        """Public trust anchors a receiver needs to verify what it receives."""
        from cryptography.hazmat.primitives import serialization
        pub = self._platform.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        return {"platform_public_key": pub, "issuers": self.list_issuers(),
                "policies": self.list_policies()}

    def list_policies(self):
        return [{"document_type": p.document_type, "purpose": p.purpose,
                 "version": p.version, "required": sorted(p.required),
                 "optional": sorted(p.optional), "prohibited": sorted(p.prohibited),
                 "predicate_only": sorted(p.predicate_only),
                 "roles": sorted(p.roles), "on_excess": p.on_excess}
                for p in self.policies.values()]

    def update_policy(self, admin_token, document_type, purpose, *, required, roles,
                      optional=(), prohibited=(), predicate_only=(),
                      on_excess=purposeEngine.NEEDS_REVISION):
        """Create or change a policy. Versions are bumped automatically, every previous
        version is kept, and the change is audit-logged. Validation reuses make_policy."""
        admin = self._admin(admin_token)
        _need(document_type in {d for d, _ in self.policies}, "UNSUPPORTED_DOCUMENT_TYPE",
              "policies can only be defined for supported document types")
        for name, value in (("required", required), ("optional", optional),
                            ("prohibited", prohibited), ("predicate_only", predicate_only),
                            ("roles", roles)):
            _need(isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value),
                  "BAD_POLICY", f"{name} must be a list of strings")
        _need(set(roles) <= RECEIVER_CATEGORIES, "BAD_POLICY",
              f"roles must be among {sorted(RECEIVER_CATEGORIES)}")
        current = self.policies.get((document_type, purpose))
        major, _, minor = (current.version if current else "1.0").partition(".")
        try:
            version = f"{int(major)}.{int(minor or 0) + 1}"
            pol = purposeEngine.make_policy(
                document_type, purpose, version=version, required=required, optional=optional,
                prohibited=prohibited, roles=roles, on_excess=on_excess,
                predicate_only=predicate_only)
        except ValueError as exc:
            raise ServiceError("BAD_POLICY", str(exc))
        record = {"document_type": document_type, "purpose": purpose, "version": version,
                  "required": sorted(pol.required), "optional": sorted(pol.optional),
                  "prohibited": sorted(pol.prohibited), "roles": sorted(pol.roles),
                  "on_excess": on_excess, "predicate_only": sorted(pol.predicate_only),
                  "changed_by": admin, "changed_at": self.now().isoformat()}
        self.store.put("policy", f"{document_type}|{purpose}", record)
        self.store.put("policy_history", f"{document_type}|{purpose}|{version}", record)
        self.policies[(document_type, purpose)] = pol
        self._audit(admin, None, "POLICY_UPDATED",
                    {"document_type": document_type, "purpose": purpose, "version": version})
        return record

    def policy_history(self, admin_token, document_type, purpose):
        self._admin(admin_token)
        prefix = f"{document_type}|{purpose}|"
        return [d for i, d in self.store.all("policy_history") if i.startswith(prefix)]

    # --------------------------------------------------- receivers (admin) ---

    def register_receiver(self, receiver_id, org_name, category, signing_pub_hex,
                          encryption_pub_hex):
        _need(ID_PATTERN.match(receiver_id or ""), "BAD_ID")
        _need(category in RECEIVER_CATEGORIES, "BAD_CATEGORY",
              f"one of {sorted(RECEIVER_CATEGORIES)}")
        _need(isinstance(org_name, str) and 2 <= len(org_name) <= 80, "BAD_ORG_NAME")
        try:
            sign_pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(signing_pub_hex))
            enc_pub = X25519PublicKey.from_public_bytes(bytes.fromhex(encryption_pub_hex))
        except (ValueError, TypeError):
            raise ServiceError("BAD_KEY", "signing key: Ed25519, encryption key: X25519 (32-byte hex)")
        _need(self.store.insert_new("receiver", receiver_id, {
            "org_name": org_name, "category": category, "signing_pub": signing_pub_hex,
            "encryption_pub": encryption_pub_hex, "status": "PENDING",
            "registered_at": self.now().isoformat()}), "RECEIVER_EXISTS", status=409)
        self.receivers.register(receiver_id, sign_pub, enc_pub)
        self._audit(receiver_id, None, "RECEIVER_REGISTERED", {"category": category})

    def _set_receiver_status(self, admin_token, receiver_id, status):
        admin = self._admin(admin_token)
        r = self.store.get("receiver", receiver_id)
        _need(r, "NOT_FOUND", status=404)
        r["status"] = status
        self.store.put("receiver", receiver_id, r)
        if status == "APPROVED":
            self.receivers.approve(receiver_id)
        elif status == "REVOKED":
            self.receivers.revoke(receiver_id)
        self._audit(admin, None, f"RECEIVER_{status}", {"receiver_id": receiver_id})

    def approve_receiver(self, admin_token, receiver_id):
        self._admin(admin_token)                      # authenticate BEFORE revealing state
        r = self.store.get("receiver", receiver_id)
        _need(r and r["status"] == "PENDING", "NOT_PENDING", status=409)
        self._set_receiver_status(admin_token, receiver_id, "APPROVED")

    def reject_receiver(self, admin_token, receiver_id):
        self._admin(admin_token)                      # authenticate BEFORE revealing state
        r = self.store.get("receiver", receiver_id)
        _need(r and r["status"] == "PENDING", "NOT_PENDING", status=409)
        self._set_receiver_status(admin_token, receiver_id, "REJECTED")

    def revoke_receiver(self, admin_token, receiver_id):
        self._set_receiver_status(admin_token, receiver_id, "REVOKED")

    def list_receivers(self, admin_token):
        self._admin(admin_token)
        out = []
        for rid, r in self.store.all("receiver"):
            score = self._overreach(rid)
            out.append({"receiver_id": rid, "org_name": r["org_name"],
                        "category": r["category"], "status": r["status"],
                        "overreach": {k: score[k] for k in
                                      ("level", "score", "confidence", "total_requests",
                                       "excessive_requests", "prohibited_attempts_recent")}})
        return out

    # ----------------------------------------------------------- overreach ---

    def _history(self, receiver_id):
        return [h for _, h in self.store.all("history") if h["receiver_id"] == receiver_id]

    def _overreach(self, receiver_id):
        records = [overreach.RequestRecord(
            h["request_id"], h["receiver_id"], datetime.fromisoformat(h["timestamp"]),
            h["unnecessary_count"], h["prohibited_count"], h["corrected"])
            for h in self._history(receiver_id)]
        return overreach.score_requester(records, self.now())

    def _record_history(self, rq, evaluation):
        sig = evaluation["overreach_signals"]
        excess = sig.get("unnecessary_count", 0) + sig.get("prohibited_count", 0)
        now = self.now()
        if excess == 0 and evaluation["decision"] in purposeEngine.RELEASABLE_DECISIONS:
            for key, h in self.store.all("history"):          # an honest correction
                if (h["receiver_id"] == rq["receiver_id"] and h["student_id"] == rq["student_id"]
                        and h["document_id"] == rq["document_id"] and h["purpose"] == rq["purpose"]
                        and h["decision"] == purposeEngine.NEEDS_REVISION
                        and (h["unnecessary_count"] or h["prohibited_count"])
                        and not h["corrected"]
                        and now - datetime.fromisoformat(h["timestamp"]) <= CORRECTION_WINDOW):
                    h["corrected"] = True
                    self.store.put("history", key, h)
        self.store.put("history", f"{rq['receiver_id']}|{rq['request_id']}", {
            "request_id": rq["request_id"], "receiver_id": rq["receiver_id"],
            "student_id": rq["student_id"], "document_id": rq["document_id"],
            "purpose": rq["purpose"], "timestamp": now.isoformat(),
            "unnecessary_count": sig.get("unnecessary_count", 0),
            "prohibited_count": sig.get("prohibited_count", 0),
            "corrected": False, "decision": evaluation["decision"]})

    # ------------------------------------------------------------ documents ---

    def _store_document(self, student_id, document_type, source, raw_claims, pred_claims,
                        authenticity_result, issuer_id, credential_id, extra):
        doc_id = f"doc-{self.store.next_counter('document'):06d}"
        plain = {"claims": raw_claims, "predicates": pred_claims, **extra}
        doc = {"id": doc_id, "student_id": student_id, "document_type": document_type,
               "source": source, "raw_names": sorted(raw_claims),
               "predicate_names": sorted(pred_claims), "authenticity": authenticity_result,
               "issuer_id": issuer_id, "credential_id": credential_id,
               "sealed": sc.seal_document(self._master, doc_id, json.dumps(plain).encode()),
               "created_at": self.now().isoformat()}
        self.store.put("document", doc_id, doc)
        return doc

    def _public_doc(self, doc, include_values=False):
        out = {k: doc[k] for k in ("id", "document_type", "source", "raw_names",
                                   "predicate_names", "authenticity", "issuer_id",
                                   "credential_id", "created_at")}
        out["zk_fields"] = doc.get("zk_fields", [])
        out["shareable"] = doc["authenticity"]["status"] != authenticity.FLAGGED
        if include_values:
            out["values"] = json.loads(sc.unseal_document(self._master, doc["sealed"], doc["id"]))["claims"]
        return out

    def upload_credential(self, token, document_type, credential, disclosures,
                          zk_commitments=None):
        student = self._student(token)
        _need(document_type in {d for d, _ in self.policies},
              "UNSUPPORTED_DOCUMENT_TYPE")
        try:
            presentation = {"credential": credential, "disclosed": disclosures}
            auth = authenticity.verify_document(
                issuer_registry=self.issuers, now=self.now(),
                credential_presentation=presentation, revoked_ids=self._revoked_ids())
            _need(auth["status"] == authenticity.SIGNATURE_VERIFIED, "CREDENTIAL_REJECTED",
                  f"{auth['status']}: {'; '.join(auth['evidence'])}", 422)
            payload = credential["payload"]
            _need(payload["sub"] == student, "CREDENTIAL_NOT_YOURS",
                  "credential subject does not match this account", 403)
            names = {d[1] for d in disclosures}
            values = {d[1]: d[2] for d in disclosures}
        except (KeyError, TypeError, IndexError):
            raise ServiceError("MALFORMED_CREDENTIAL", status=400)
        preds = {n: v for n in names if (p := purposeEngine.parse_predicate(n))
                 and p[0] in names for v in [values[n]]}
        raw = {n: v for n, v in values.items() if n not in preds}
        zk = self._check_zk_commitments(student, payload, raw, zk_commitments)
        # claim the credential id only after every check passed, so a rejected upload
        # does not burn the credential
        _need(self.store.insert_new("credential_id", payload["jti"], {"student": student}),
              "CREDENTIAL_ALREADY_UPLOADED", status=409)
        doc = self._store_document(student, document_type, "credential", raw, preds, auth,
                                   payload["iss"], payload["jti"],
                                   {"credential": credential, "disclosures": disclosures,
                                    "zk": zk})
        doc["zk_fields"] = sorted(zk)
        doc["credential_expires_at"] = payload["exp"]
        self.store.put("document", doc["id"], doc)
        self._audit(student, None, "DOCUMENT_UPLOADED",
                    {"document_id": doc["id"], "source": "credential",
                     "status": auth["status"]})
        return self._public_doc(doc)

    def _check_zk_commitments(self, student, payload, raw, items):
        """Validate issuer-signed Pedersen commitments (and the holder's openings)."""
        out = {}
        if not items:
            return out
        _need(isinstance(items, list) and len(items) <= 8, "BAD_ZK_COMMITMENT", status=400)
        issuer_key = self.issuers.key_for(payload["iss"])
        for item in items:
            try:
                att, opening = item["attestation"], item["opening"]
                body = att["body"]
                field = body["field"]
                x, r = int(opening["x"]), int(opening["r"])
                issuer_key.verify(bytes.fromhex(att["signature"]), zkrange._canonical(body))
                ok = (body["type"] == "pedersen_commitment" and body["issuer"] == payload["iss"]
                      and body["subject"] == student and body["credential_id"] == payload["jti"]
                      and body["scale"] == 10 and field in raw
                      and not isinstance(raw[field], bool)
                      and isinstance(raw[field], (int, float))
                      and x == int(round(raw[field] * 10))
                      and zkrange.commit(x, r)[0] == int(body["commitment"], 16))
            except Exception:
                ok = False
            _need(ok, "BAD_ZK_COMMITMENT",
                  "commitment is not issuer-signed for this credential or does not open to its value", 422)
            out[field] = {"attestation": att, "opening": {"x": str(x), "r": str(r)}}
        return out

    def _zk_applicable(self, plain, info):
        """A zero-knowledge proof can be built for 'base >= T' when the credential carries
        an issuer-signed commitment and the statement is TRUE (a false one cannot be proven)."""
        zk = plain.get("zk") or {}
        if info["op"] != "ge" or info["base"] not in zk:
            return False
        value = plain["claims"].get(info["base"])
        return (isinstance(value, (int, float)) and not isinstance(value, bool)
                and round(value * 10) >= round(info["threshold"] * 10) >= 0)

    def upload_scan(self, token, document_type, file_bytes, claimed_issuer_id=None):
        student = self._student(token)
        _need(document_type in documentProcessor.ALIASES, "UNSUPPORTED_DOCUMENT_TYPE")
        _need(isinstance(file_bytes, (bytes, bytearray)) and 0 < len(file_bytes) <= MAX_UPLOAD_BYTES,
              "BAD_UPLOAD", f"file must be 1..{MAX_UPLOAD_BYTES} bytes", 413)
        try:
            parsed = documentProcessor.process_scan(bytes(file_bytes), document_type)
        except ValueError as exc:
            raise ServiceError("UNREADABLE_IMAGE", str(exc), 422)
        except RuntimeError as exc:
            # OCR unavailable or scanned PDF with no Tesseract
            raise ServiceError("OCR_UNAVAILABLE", str(exc), 422)
        except Exception as exc:
            raise ServiceError("UNREADABLE_IMAGE", f"could not process file: {exc}", 422)
        fields = parsed["fields"]
        _need(fields, "NO_FIELDS_EXTRACTED",
              "no recognisable fields found in the document. "
              "Ensure the document contains labelled fields (e.g. 'Name: John'). "
              f"Extraction method: {parsed.get('extraction_method', 'unknown')}.", 422)
        records = {tuple(k.split("|", 1)): v for k, v in self.store.all("issuer_record")}
        auth = authenticity.verify_document(
            issuer_registry=self.issuers, now=self.now(), claimed_issuer_id=claimed_issuer_id,
            extracted_fields=fields, file_sha256=parsed["file_sha256"],
            issuer_records=records,
            trusted_hashes={h for h, _ in self.store.all("trusted_hash")})
        doc = self._store_document(student, document_type, "scan", fields, {}, auth,
                                   claimed_issuer_id, None,
                                   {"file_sha256": parsed["file_sha256"],
                                    "extraction_method": parsed.get("extraction_method"),
                                    "ocr_available": parsed.get("ocr_available", False)})
        self._audit(student, None, "DOCUMENT_UPLOADED",
                    {"document_id": doc["id"], "source": "scan", "status": auth["status"]})
        return {**self._public_doc(doc),
                "unparsed_lines": len(parsed["unparsed_lines"]),
                "extraction_method": parsed.get("extraction_method"),
                "ocr_available": parsed.get("ocr_available", False)}

    def add_trusted_hash(self, admin_token, sha256_hex):
        admin = self._admin(admin_token)
        self.store.put("trusted_hash", sha256_hex, {})
        self._audit(admin, None, "TRUSTED_HASH_ADDED")

    def list_documents(self, token):
        student = self._student(token)
        return [self._public_doc(d) for _, d in self.store.all("document")
                if d["student_id"] == student]

    def get_document(self, token, document_id):
        student = self._student(token)
        doc = self.store.get("document", document_id)
        _need(doc and doc["student_id"] == student, "NOT_FOUND", status=404)
        return self._public_doc(doc, include_values=True)

    # ------------------------------------------------- receiver: requests ---

    def submit_request(self, signed):
        now = self.now()
        verified = sc.verify_request(self.receivers, self.replay, signed, now)
        if not verified["valid"]:
            self._audit("unknown", None, "REQUEST_AUTH_FAILED", {"reason": verified["reason"]})
            raise ServiceError(verified["reason"], "request authentication failed", 401)
        body = verified["body"]
        rid = body["receiver_id"]
        receiver = self.store.get("receiver", rid)
        doc = self.store.get("document", body["document_id"])
        if not (doc and doc["student_id"] == body["student_id"]
                and doc["document_type"] == body["document_type"]):
            raise ServiceError("DOCUMENT_NOT_FOUND", status=404)   # one answer for every miss

        rq = {"request_id": body["request_id"], "receiver_id": rid,
              "student_id": body["student_id"], "document_id": doc["id"],
              "document_type": body["document_type"], "purpose": body["purpose"],
              "requested_fields": body["requested_fields"], "created_at": now.isoformat()}
        if doc["authenticity"]["status"] == authenticity.FLAGGED:
            evaluation = purposeEngine._result(
                purposeEngine.REJECTED, "DOCUMENT_FLAGGED",
                "The source document failed verification and cannot be shared.")
        elif self._sharing_block(doc):
            code = self._sharing_block(doc)
            evaluation = purposeEngine._result(
                purposeEngine.REJECTED, code,
                "The source credential was revoked." if code == "DOCUMENT_REVOKED"
                else "The source credential has expired and can no longer be verified.")
        else:
            evaluation = purposeEngine.evaluate_disclosure(
                doc["document_type"], body["purpose"], receiver["category"], True,
                body["requested_fields"], set(doc["raw_names"]) | set(doc["predicate_names"]),
                policies=self.policies)
        rq["evaluation"] = evaluation
        rq["status"] = ("PENDING_CONSENT" if evaluation["requires_consent"]
                        else f"CLOSED_{evaluation['decision']}")
        _need(self.store.insert_new("request", body["request_id"], rq), "DUPLICATE_REQUEST_ID",
              "request ids must be unique", 409)
        self._record_history(rq, evaluation)
        self._audit(rid, body["request_id"], "REQUEST_EVALUATED",
                    {"decision": evaluation["decision"], "reason_code": evaluation["reason_code"],
                     "policy_version": evaluation["policy_version"],
                     "requested_field_names": body["requested_fields"]})
        return self._receiver_view(rq)

    def _receiver_view(self, rq):
        e = rq["evaluation"]
        view = {"request_id": rq["request_id"], "status": rq["status"],
                "decision": e["decision"], "reason_code": e["reason_code"],
                "reason": e["reason"], "policy_version": e["policy_version"],
                "necessary_fields": e["necessary_fields"],
                "unnecessary_fields": e["unnecessary_fields"],
                "prohibited_fields": e["prohibited_fields"],
                "missing_request_fields": e["missing_request_fields"],
                "missing_required_fields": e["missing_required_fields"],
                "explanations": e["explanations"]}
        if rq["status"] == "RELEASED":
            view["expires_at"] = rq["expires_at"]
            view["fetches_remaining"] = max(0, MAX_FETCHES - rq["fetches"])
        return view

    def request_status(self, signed):
        verified = sc.verify_action(self.receivers, self.replay, signed, self.now(), "status")
        _need(verified["valid"], verified["reason"], "authentication failed", 401)
        rq = self.store.get("request", verified["body"]["request_id"])
        _need(rq and rq["receiver_id"] == verified["body"]["receiver_id"], "NOT_FOUND", status=404)
        return self._receiver_view(rq)

    def fetch_disclosure(self, signed):
        now = self.now()
        verified = sc.verify_action(self.receivers, self.replay, signed, now, "fetch")
        _need(verified["valid"], verified["reason"], "authentication failed", 401)
        body = verified["body"]
        rq = self.store.get("request", body["request_id"])
        _need(rq and rq["receiver_id"] == body["receiver_id"], "NOT_FOUND", status=404)
        _need(rq["status"] == "RELEASED", "NOT_AVAILABLE", f"request is {rq['status']}", 403)
        _need(now < datetime.fromisoformat(rq["expires_at"]), "EXPIRED", status=403)
        _need(rq["fetches"] < MAX_FETCHES, "FETCH_LIMIT_REACHED", status=403)
        doc = self.store.get("document", rq["document_id"])
        _need(doc["credential_id"] not in self._revoked_ids(), "SOURCE_CREDENTIAL_REVOKED", status=403)
        rq["fetches"] += 1
        self.store.put("request", rq["request_id"], rq)
        self._audit(rq["receiver_id"], rq["request_id"], "DISCLOSURE_FETCHED",
                    {"fetch_number": rq["fetches"]})
        return self.store.get("artifact", rq["request_id"])

    # ---------------------------------------------------- student: consent ---

    def _own_request(self, student, request_id):
        rq = self.store.get("request", request_id)
        _need(rq and rq["student_id"] == student, "NOT_FOUND", status=404)
        return rq

    def _planned_trust(self, doc, name, evaluation):
        if name in doc["raw_names"]:
            return "issuer_signed" if doc["source"] == "credential" else "extracted_unverified"
        if name in doc["predicate_names"]:
            return "issuer_signed"
        info = evaluation["predicate_claims"].get(name) if evaluation else None
        if info and doc.get("zk_fields"):
            plain = json.loads(sc.unseal_document(self._master, doc["sealed"], doc["id"]))
            if self._zk_applicable(plain, info):
                return "zk_proven"
        return "platform_derived"

    def inbox(self, token):
        student = self._student(token)
        out = []
        for _, rq in self.store.all("request"):
            if rq["student_id"] != student:
                continue
            receiver = self.store.get("receiver", rq["receiver_id"])
            out.append({"request_id": rq["request_id"], "organisation": receiver["org_name"],
                        "purpose": rq["purpose"], "status": rq["status"],
                        "decision": rq["evaluation"]["decision"], "created_at": rq["created_at"]})
        out.sort(key=lambda i: i["created_at"], reverse=True)       # newest first
        return out

    def review(self, token, request_id):
        student = self._student(token)
        rq = self._own_request(student, request_id)
        e, doc = rq["evaluation"], self.store.get("document", rq["document_id"])
        receiver = self.store.get("receiver", rq["receiver_id"])
        trust = {n: self._planned_trust(doc, n, e) for n in e["approved_fields"]}
        warnings = []
        by_base = {}
        for n in e["approved_fields"]:
            info = e["predicate_claims"].get(n)
            if info:
                by_base.setdefault(info["base"], []).append(n)
        for base, names in by_base.items():
            if len(names) > 1:
                warnings.append(f"Several thresholds on '{base}' together narrow its value.")
        if any(t == "zk_proven" for t in trust.values()):
            warnings.append("Some results are proven in zero knowledge: the receiver learns only that a threshold is met, never the value.")
        if any(t == "platform_derived" for t in trust.values()):
            warnings.append("Some results are computed by VeriTrust, not attested by your institution.")
        if doc["authenticity"]["status"] in (authenticity.UNVERIFIED,):
            warnings.append("This document is unverified; the receiver will be told so.")
        score = self._overreach(rq["receiver_id"])
        return {"request_id": request_id, "status": rq["status"],
                "receiver": {"id": rq["receiver_id"], "organisation": receiver["org_name"],
                             "category": receiver["category"]},
                "overreach": {k: score[k] for k in ("level", "score", "confidence")}
                              | {"message": score["student_message"]},
                "purpose": rq["purpose"], "document": self._public_doc(doc),
                "decision": e["decision"], "reason": e["reason"], "policy_version": e["policy_version"],
                "necessary_fields": e["necessary_fields"], "optional_fields": e["optional_fields"],
                "excluded_fields": sorted(set(e["unnecessary_fields"])),
                "explanations": e["explanations"], "proposed_fields": e["approved_fields"],
                "claim_trust": trust, "warnings": warnings,
                "default_duration_days": DEFAULT_DURATION_DAYS,
                "max_duration_days": MAX_DURATION_DAYS}

    def decide(self, token, request_id, approve, approved_fields=None,
               duration_days=DEFAULT_DURATION_DAYS):
        student = self._student(token)
        rq = self._own_request(student, request_id)
        _need(rq["status"] == "PENDING_CONSENT", "NOT_PENDING", f"request is {rq['status']}", 409)
        now = self.now()
        if not approve:
            rq["status"] = "CONSENT_REJECTED"
            self.store.put("request", request_id, rq)
            self._audit(student, request_id, "CONSENT_REJECTED")
            return {"status": rq["status"]}
        _need(isinstance(duration_days, int) and 1 <= duration_days <= MAX_DURATION_DAYS,
              "BAD_DURATION", f"1..{MAX_DURATION_DAYS} days")
        evaluation = rq["evaluation"]
        chosen = (frozenset(evaluation["approved_fields"]) if approved_fields is None
                  else frozenset(approved_fields))
        consent = authorization.Consent(request_id, True, chosen, now + timedelta(days=duration_days))
        decision = authorization.authorize_release(evaluation, consent, now)
        _need(decision["authorized"], decision["reason_code"], decision["reason"], 422)

        doc = self.store.get("document", rq["document_id"])
        block = self._sharing_block(doc)
        _need(block is None, "SOURCE_CREDENTIAL_REVOKED" if block == "DOCUMENT_REVOKED" else block, status=409)
        package_info = self._build_release(rq, doc, decision, consent.expires_at)   # may raise
        rq.update(status="RELEASED", expires_at=consent.expires_at.isoformat(), fetches=0,
                  consented_fields=decision["release_fields"],
                  receipt_number=package_info["receipt_number"])
        self.store.put("artifact", request_id, package_info["encrypted"])
        self.store.put("receipt", f"{package_info['receipt_number']:010d}",
                       {"receipt": package_info["receipt"], "request_id": request_id,
                        "receiver_id": rq["receiver_id"]})
        self.store.put("request", request_id, rq)
        self._audit(student, request_id, "CONSENT_GRANTED",
                    {"fields": decision["release_fields"], "withheld": decision["withheld_fields"],
                     "duration_days": duration_days})
        self._audit("platform", request_id, "DISCLOSURE_RELEASED",
                    {"receipt_number": package_info["receipt_number"]})
        return {"status": "RELEASED", "receipt_number": package_info["receipt_number"],
                "released_fields": decision["release_fields"],
                "expires_at": rq["expires_at"]}

    def revoke(self, token, request_id):
        student = self._student(token)
        rq = self._own_request(student, request_id)
        _need(rq["status"] in ("RELEASED", "PENDING_CONSENT"), "NOT_REVOCABLE",
              f"request is {rq['status']}", 409)
        rq["status"] = "REVOKED"
        self.store.put("request", request_id, rq)
        self._audit(student, request_id, "CONSENT_REVOKED")
        return {"status": "REVOKED"}

    def access_history(self, token):
        student = self._student(token)
        mine = {rq["request_id"] for _, rq in self.store.all("request") if rq["student_id"] == student}
        return [{k: e[k] for k in ("event_id", "timestamp", "action", "request_id", "actor_id")}
                for e in self.audit.export() if e["request_id"] in mine]

    # ---------------------------------------------------- release pipeline ---

    def _build_release(self, rq, doc, decision, expires_at):
        now = self.now()
        plain = json.loads(sc.unseal_document(self._master, doc["sealed"], doc["id"]))
        names, evaluation = decision["release_fields"], rq["evaluation"]
        receiver = self.store.get("receiver", rq["receiver_id"])
        values, trust, derived, issuer_names, zk_claims = {}, {}, {}, [], {}
        for name in names:
            if name in plain["claims"]:
                values[name] = plain["claims"][name]
                trust[name] = self._planned_trust(doc, name, evaluation)
                if doc["source"] == "credential":
                    issuer_names.append(name)
            elif name in plain["predicates"]:
                values[name], trust[name] = plain["predicates"][name], "issuer_signed"
                issuer_names.append(name)
            elif self._zk_applicable(plain, evaluation["predicate_claims"][name]):
                info = evaluation["predicate_claims"][name]
                att = plain["zk"][info["base"]]
                opening = {"x": int(att["opening"]["x"]), "r": int(att["opening"]["r"])}
                proof = zkrange.prove_claim(att["attestation"], opening, info["threshold"],
                                            ctx=f"{rq['request_id']}|{name}")
                values[name], trust[name] = True, "zk_proven"
                zk_claims[name] = {"attestation": att["attestation"], "claim": proof,
                                   "threshold": info["threshold"]}
            else:
                info = evaluation["predicate_claims"][name]
                try:
                    claim = predicates.derive_platform_claim(
                        self._platform, source_credential_id=doc["credential_id"] or doc["id"],
                        field=info["base"], op=info["op"], threshold=info["threshold"],
                        source_value=plain["claims"][info["base"]], derived_at=now)
                except (TypeError, KeyError):
                    raise ServiceError("PREDICATE_NOT_COMPUTABLE",
                                       f"cannot compute {name} from this document", 422)
                values[name], trust[name], derived[name] = claim["body"]["value"], "platform_derived", claim

        receipt_number = self.store.next_counter("receipt")
        display = {k: ("yes" if v is True else "no" if v is False else v) for k, v in values.items()}
        pdf = disclosure.build_disclosure_pdf(
            display, receipt_number=receipt_number, recipient_label=receiver["org_name"],
            issued_at=now, authenticity_status=doc["authenticity"]["status"], claim_types=trust)
        forensic = disclosure.forensic_pdf(pdf, self._wm_key, receipt_number)
        receipt = disclosure.issue_receipt(
            self._platform, receipt_number=receipt_number, request_id=rq["request_id"],
            recipient_id=rq["receiver_id"], released_fields=names,
            policy_version=evaluation["policy_version"],
            authenticity_status=doc["authenticity"]["status"],
            artifact_sha256=disclosure.sha256_hex(forensic), issued_at=now,
            expires_at=expires_at, claim_types=trust)
        bundle = {"receipt": receipt,
                  "claims": {n: {"value": values[n], "trust": trust[n]} for n in names},
                  "authenticity": doc["authenticity"], "platform_claims": derived,
                  "zk_claims": zk_claims,
                  "issuer_presentation": (predicates.present(plain["credential"],
                                                             plain["disclosures"], issuer_names)
                                          if issuer_names else None),
                  "artifact_pdf_b64": base64.b64encode(forensic).decode()}
        binding = {"receipt_number": receipt_number, "request_id": rq["request_id"],
                   "recipient_id": rq["receiver_id"]}
        enc_pub = X25519PublicKey.from_public_bytes(bytes.fromhex(receiver["encryption_pub"]))
        encrypted = sc.encrypt_for_receiver(enc_pub, json.dumps(bundle).encode(), binding,
                                            self._platform)
        return {"receipt_number": receipt_number, "receipt": receipt, "encrypted": encrypted}

    # ----------------------------------------------------- admin: oversight ---

    def audit_events(self, admin_token, request_id=None):
        self._admin(admin_token)
        return self.audit.events(request_id)

    def verify_audit(self, admin_token, expected_head=None, expected_length=None):
        self._admin(admin_token)
        return {**self.audit.verify(expected_head, expected_length),
                "head_hash": self.audit.head_hash(), "length": len(self.audit.export())}

    def overview(self, admin_token):
        self._admin(admin_token)
        reqs = [r for _, r in self.store.all("request")]
        by_status = {}
        for r in reqs:
            by_status[r["status"]] = by_status.get(r["status"], 0) + 1
        return {"requests": len(reqs), "by_status": by_status,
                "receivers": self.list_receivers(admin_token),
                "students": len(self.store.all("student")),
                "documents": len(self.store.all("document"))}

    def trace_leak(self, admin_token, pdf_bytes):
        admin = self._admin(admin_token)
        number = disclosure.trace_pdf(bytes(pdf_bytes), self._wm_key)
        if number is None:
            self._audit(admin, None, "LEAK_TRACE_INCONCLUSIVE")
            return {"found": False,
                    "note": "inconclusive: no watermark recovered (cropping, resizing or "
                            "screenshots can destroy it); this does not show the copy is not ours"}
        entry = self.store.get("receipt", f"{number:010d}")
        _need(entry, "UNKNOWN_RECEIPT", status=404)
        rq = self.store.get("request", entry["request_id"])
        self._audit(admin, rq["request_id"], "LEAK_TRACED", {"receipt_number": number})
        return {"found": True, "receipt_number": number, "request_id": rq["request_id"],
                "receiver_id": rq["receiver_id"], "student_id": rq["student_id"]}
