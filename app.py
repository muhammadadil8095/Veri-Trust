"""VeriTrust HTTP API (Flask). A thin layer: every rule lives in service.py.

Authentication: students and admins send "Authorization: Bearer <session token>"
(obtained with password + TOTP). Receivers authenticate each call by Ed25519
signature, not by token. Nothing here trusts the browser: field filtering, ownership
and consent are enforced in the service layer.
"""

import base64
import os
import threading
import time
from functools import wraps

from flask import Flask, jsonify, request, send_from_directory

from service import ServiceError, VeriTrustService, load_or_create_keys
from store import Store, open_store

RATE_LIMITS = {"auth": (20, 60), "register": (10, 600)}   # (calls, seconds) per IP


class RateLimiter:
    def __init__(self):
        self._hits, self._lock = {}, threading.Lock()

    def allow(self, bucket, ip):
        limit, window = RATE_LIMITS[bucket]
        now = time.monotonic()
        with self._lock:
            hits = [t for t in self._hits.get((bucket, ip), []) if now - t < window]
            if len(hits) >= limit:
                self._hits[(bucket, ip)] = hits
                return False
            hits.append(now)
            self._hits[(bucket, ip)] = hits
            return True


def create_app(service=None, rate_limit=True):
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 12 * 1024 * 1024
    svc = service or VeriTrustService(
        open_store(os.environ.get("VERITRUST_DB", "veritrust.db")),
        load_or_create_keys(os.environ.get("VERITRUST_KEYS", "veritrust_keys.json")))
    app.svc = svc
    limiter = RateLimiter()
    static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

    def limited(bucket):
        def deco(fn):
            @wraps(fn)
            def wrapper(*a, **kw):
                if rate_limit and not limiter.allow(bucket, request.remote_addr):
                    return jsonify(error="RATE_LIMITED", message="too many attempts"), 429
                return fn(*a, **kw)
            return wrapper
        return deco

    def token():
        header = request.headers.get("Authorization", "")
        return header[7:] if header.startswith("Bearer ") else None

    def body():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ServiceError("BAD_JSON", "JSON object expected")
        return data

    @app.errorhandler(ServiceError)
    def service_error(exc):
        return jsonify(error=exc.code, message=exc.message), exc.status

    @app.errorhandler(413)
    def too_big(_):
        return jsonify(error="TOO_LARGE", message="upload too large"), 413

    @app.errorhandler(404)
    def not_found(_):
        return jsonify(error="NOT_FOUND"), 404

    @app.errorhandler(405)
    def bad_method(_):
        return jsonify(error="METHOD_NOT_ALLOWED"), 405

    @app.errorhandler(Exception)
    def unexpected(exc):
        app.logger.exception("unhandled error")
        return jsonify(error="INTERNAL_ERROR"), 500        # never leak internals

    @app.after_request
    def secure_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; script-src 'self'; "
            "frame-ancestors 'none'")
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    # ------------------------------------------------------------- static ---
    @app.get("/")
    def index():
        return send_from_directory(static_dir, "index.html")

    @app.get("/static/<path:name>")
    def static_files(name):
        return send_from_directory(static_dir, name)

    # ------------------------------------------------------------- public ---
    @app.get("/api/public-info")
    def public_info():
        return jsonify(svc.public_info())

    @app.post("/api/receivers/register")
    @limited("register")
    def receiver_register():
        b = body()
        svc.register_receiver(b.get("receiver_id"), b.get("org_name"), b.get("category"),
                              b.get("signing_pub_hex"), b.get("encryption_pub_hex"))
        return jsonify(status="PENDING_ADMIN_APPROVAL"), 201

    # ------------------------------------------------------------ student ---
    @app.post("/api/student/register")
    @limited("register")
    def student_register():
        b = body()
        info = svc.student_register(b.get("student_id"), b.get("password"))
        info["totp_secret_base32"] = base64.b32encode(
            bytes.fromhex(info["totp_secret_hex"])).decode().rstrip("=")
        return jsonify(info), 201

    @app.post("/api/student/login")
    @limited("auth")
    def student_login():
        b = body()
        return jsonify(svc.student_login(b.get("student_id"), b.get("password"), b.get("otp")))

    @app.post("/api/student/logout")
    def student_logout():
        svc.logout(token())
        return jsonify(status="OK")

    @app.post("/api/admin/logout")
    def admin_logout():
        svc.logout(token())
        return jsonify(status="OK")

    @app.get("/api/student/documents")
    def student_documents():
        return jsonify(svc.list_documents(token()))

    @app.get("/api/student/documents/<doc_id>")
    def student_document(doc_id):
        return jsonify(svc.get_document(token(), doc_id))

    @app.post("/api/student/documents/credential")
    def upload_credential():
        b = body()
        return jsonify(svc.upload_credential(token(), b.get("document_type"), b.get("credential"),
                                             b.get("disclosures"), b.get("zk_commitments"))), 201

    @app.post("/api/student/documents/scan")
    def upload_scan():
        f = request.files.get("file")
        if f is None:
            raise ServiceError("BAD_UPLOAD", "multipart field 'file' required")
        return jsonify(svc.upload_scan(token(), request.form.get("document_type"), f.read(),
                                       request.form.get("claimed_issuer_id") or None)), 201

    @app.get("/api/student/inbox")
    def inbox():
        return jsonify(svc.inbox(token()))

    @app.get("/api/student/requests/<request_id>")
    def review(request_id):
        return jsonify(svc.review(token(), request_id))

    @app.post("/api/student/requests/<request_id>/decision")
    def decide(request_id):
        b = body()
        kwargs = {}
        if "duration_days" in b:
            kwargs["duration_days"] = b["duration_days"]
        return jsonify(svc.decide(token(), request_id, bool(b.get("approve")),
                                  b.get("approved_fields"), **kwargs))

    @app.post("/api/student/requests/<request_id>/revoke")
    def revoke(request_id):
        return jsonify(svc.revoke(token(), request_id))

    @app.get("/api/student/history")
    def history():
        return jsonify(svc.access_history(token()))

    # ----------------------------------------------------------- receiver ---
    @app.post("/api/receiver/requests")
    def receiver_request():
        return jsonify(svc.submit_request(body())), 201

    @app.post("/api/receiver/status")
    def receiver_status():
        return jsonify(svc.request_status(body()))

    @app.post("/api/receiver/fetch")
    def receiver_fetch():
        return jsonify(svc.fetch_disclosure(body()))

    # -------------------------------------------------------------- admin ---
    @app.post("/api/admin/login")
    @limited("auth")
    def admin_login():
        b = body()
        return jsonify(svc.admin_login(b.get("admin_id"), b.get("password"), b.get("otp")))

    @app.get("/api/admin/overview")
    def admin_overview():
        return jsonify(svc.overview(token()))

    @app.post("/api/admin/receivers/<receiver_id>/<action>")
    def admin_receiver_action(receiver_id, action):
        fn = {"approve": svc.approve_receiver, "reject": svc.reject_receiver,
              "revoke": svc.revoke_receiver}.get(action)
        if fn is None:
            raise ServiceError("NOT_FOUND", status=404)
        fn(token(), receiver_id)
        return jsonify(status="OK")

    @app.get("/api/admin/policies")
    def admin_policies():
        svc._admin(token())
        return jsonify(svc.list_policies())

    @app.put("/api/admin/policies")
    def admin_update_policy():
        b = body()
        rec = svc.update_policy(
            token(), b.get("document_type"), b.get("purpose"),
            required=b.get("required"), optional=b.get("optional", []),
            prohibited=b.get("prohibited", []), predicate_only=b.get("predicate_only", []),
            roles=b.get("roles"), on_excess=b.get("on_excess", "NEEDS_REVISION"))
        return jsonify(rec)

    @app.get("/api/admin/policies/history")
    def admin_policy_history():
        return jsonify(svc.policy_history(token(), request.args.get("document_type", ""),
                                          request.args.get("purpose", "")))

    @app.post("/api/admin/issuers")
    def admin_issuer():
        b = body()
        svc.register_issuer(token(), b.get("issuer_id"), b.get("public_key_hex"))
        return jsonify(status="OK"), 201

    @app.post("/api/admin/issuers/<issuer_id>/deactivate")
    def admin_issuer_deactivate(issuer_id):
        svc.deactivate_issuer(token(), issuer_id)
        return jsonify(status="OK")

    @app.post("/api/admin/issuer-records")
    def admin_records():
        b = body()
        svc.load_issuer_records(token(), b.get("issuer_id"), b.get("records") or [])
        return jsonify(status="OK")

    @app.post("/api/admin/credentials/<credential_id>/revoke")
    def admin_revoke_credential(credential_id):
        svc.revoke_credential(token(), credential_id)
        return jsonify(status="OK")

    @app.post("/api/admin/trusted-hashes")
    def admin_hash():
        svc.add_trusted_hash(token(), body().get("sha256"))
        return jsonify(status="OK")

    @app.get("/api/admin/audit")
    def admin_audit():
        return jsonify(svc.audit_events(token(), request.args.get("request_id")))

    @app.post("/api/admin/audit/verify")
    def admin_audit_verify():
        b = request.get_json(silent=True) or {}
        return jsonify(svc.verify_audit(token(), b.get("expected_head"), b.get("expected_length")))

    @app.post("/api/admin/trace")
    def admin_trace():
        f = request.files.get("file")
        if f is None:
            raise ServiceError("BAD_UPLOAD", "multipart field 'file' required")
        return jsonify(svc.trace_leak(token(), f.read()))

    return app


if __name__ == "__main__":
    create_app().run(host=os.environ.get("HOST", "127.0.0.1"),
                     port=int(os.environ.get("PORT", "5000")))
