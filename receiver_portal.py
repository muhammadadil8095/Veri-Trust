"""VeriTrust receiver portal: a browser UI for receiving organisations.

Design: the receiver's PRIVATE keys never enter a web page or leave the receiver's own
machine. This small local gateway holds the keys (in a 0600 key file), signs requests,
decrypts and VERIFIES disclosures, and shows the result in a browser at
http://127.0.0.1:5001. It talks to the VeriTrust server over HTTP(S) with ReceiverClient.

Run:  python receiver_portal.py --server http://localhost:5000 --id acme --keys acme_keys.json
"""

import argparse
import base64
import json
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from flask import Flask, Response, jsonify, request, send_from_directory

from receiver_client import HttpError, HttpTransport, ReceiverClient, _raw_hex

HERE = os.path.dirname(os.path.abspath(__file__))


def load_or_create_client(receiver_id, transport, key_path):
    if os.path.exists(key_path):
        data = json.load(open(key_path))
        sign = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(data["signing"]))
        enc = X25519PrivateKey.from_private_bytes(bytes.fromhex(data["encryption"]))
    else:
        sign, enc = Ed25519PrivateKey.generate(), X25519PrivateKey.generate()
        raw = serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"signing": sign.private_bytes(*raw).hex(),
                       "encryption": enc.private_bytes(*raw).hex()}, fh)
    return ReceiverClient(receiver_id, transport, signing_key=sign, encryption_key=enc)


def create_portal(client):
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 12 * 1024 * 1024
    last = {}                                   # request_id -> verified result (memory only)

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; connect-src 'self'; "
            "img-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.before_request
    def guard():
        if request.path.startswith("/api/"):
            # custom header: cannot be sent cross-site without a CORS preflight we never allow
            if request.headers.get("X-Portal") != "1":
                return jsonify(error="FORBIDDEN"), 403
            if request.host.split(":")[0] not in ("127.0.0.1", "localhost"):
                return jsonify(error="FORBIDDEN"), 403

    @app.errorhandler(HttpError)
    def upstream(exc):
        return jsonify(error="UPSTREAM", status=exc.status, detail=exc.payload), 502

    @app.errorhandler(Exception)
    def other(exc):
        app.logger.exception("portal error")
        return jsonify(error="PORTAL_ERROR"), 500

    @app.get("/")
    def index():
        return send_from_directory(os.path.join(HERE, "portal_static"), "index.html")

    @app.get("/portal/<path:name>")
    def assets(name):
        return send_from_directory(os.path.join(HERE, "portal_static"), name)

    @app.get("/api/portal/me")
    def me():
        return jsonify(receiver_id=client.receiver_id,
                       signing_public_key=_raw_hex(client.signing_key.public_key()),
                       encryption_public_key=_raw_hex(client.encryption_key.public_key()))

    @app.post("/api/portal/register")
    def register():
        b = request.get_json(silent=True) or {}
        return jsonify(client.register(b.get("org_name"), b.get("category")))

    @app.post("/api/portal/request")
    def make_request():
        b = request.get_json(silent=True) or {}
        fields = b.get("fields")
        if not isinstance(fields, list):
            return jsonify(error="BAD_REQUEST", detail="fields must be a list"), 400
        return jsonify(client.request(b.get("student_id"), b.get("document_id"),
                                      b.get("document_type"), b.get("purpose"), fields))

    @app.post("/api/portal/status")
    def status():
        b = request.get_json(silent=True) or {}
        return jsonify(client.status(b.get("request_id")))

    @app.post("/api/portal/fetch")
    def fetch():
        b = request.get_json(silent=True) or {}
        rid = b.get("request_id")
        result = client.fetch(rid)
        last[rid] = result["artifact_pdf"]
        out = {k: v for k, v in result.items() if k != "artifact_pdf"}
        out["artifact_url"] = f"/api/portal/artifact/{rid}"
        return jsonify(out)

    @app.post("/api/portal/verify-stego")
    def verify_stego():
        f = request.files.get("file")
        rid = request.form.get("request_id") or "stego"
        if f is None:
            return jsonify(error="BAD_REQUEST", detail="multipart field 'file' required"), 400
        try:
            result = client.verify_stego_png(rid, f.read())
        except Exception as exc:
            return jsonify(error="STEGO_VERIFY_FAILED", detail=str(exc)), 422
        last[rid] = result["artifact_pdf"]
        out = {k: v for k, v in result.items() if k != "artifact_pdf"}
        out["artifact_url"] = f"/api/portal/artifact/{rid}"
        return jsonify(out)

    @app.get("/api/portal/artifact/<rid>")
    def artifact(rid):
        if rid not in last:
            return jsonify(error="NOT_FETCHED"), 404
        return Response(last[rid], mimetype="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{rid}.pdf"'})

    return app


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--server", default="http://localhost:5000")
    p.add_argument("--id", required=True)
    p.add_argument("--keys", required=True)
    p.add_argument("--port", type=int, default=5001)
    a = p.parse_args()
    client = load_or_create_client(a.id, HttpTransport(a.server), a.keys)
    create_portal(client).run(host="127.0.0.1", port=a.port)


if __name__ == "__main__":
    main()
