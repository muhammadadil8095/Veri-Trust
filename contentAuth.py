"""Digital Content Authenticity & Structured Four-State Trust Report.

Distinguishes three verification domains:
  1. Document authenticity  — Ed25519 issuer signatures, trusted hashes, records
  2. Identity authenticity  — Org approval, RBAC, Argon2id/TOTP, Ed25519 receiver keys
  3. Digital content auth   — SHA-256 hash, container/EXIF metadata, ELA/noise heuristics

Dataset boundary notice:
  - kriyam-ai/kriyam-tamperflow (Hugging Face)
  - ai.meta.com/datasets/dfdc/ (Meta DeepFake Detection Challenge)
  Neither dataset is bundled or downloaded automatically due to size and licensing;
  the content detector provides honest heuristic/metadata indicators and explicitly
  states that AI/heuristic checks are supporting evidence, never cryptographic proof.
"""

import hashlib
import io
from datetime import datetime, timezone

import numpy as np
from PIL import ExifTags, Image

TRUST_PASSED = "PASSED"
TRUST_FAILED = "FAILED"
TRUST_INCONCLUSIVE = "INCONCLUSIVE"
TRUST_NOT_APPLICABLE = "NOT_APPLICABLE"

DATASET_REFERENCES = [
    {
        "name": "kriyam-ai/kriyam-tamperflow",
        "url": "https://huggingface.co/datasets/kriyam-ai/kriyam-tamperflow",
        "domain": "Document & image tampering detection",
        "status": "External evaluation benchmark (not bundled due to size/licensing)",
    },
    {
        "name": "Meta DFDC (DeepFake Detection Challenge)",
        "url": "https://ai.meta.com/datasets/dfdc/",
        "domain": "Synthetic / manipulated media detection",
        "status": "External evaluation benchmark (not bundled due to size/licensing)",
    },
]


def _check(name, state, explanation, evidence_ref="", ts=None):
    return {
        "check_name": name,
        "result": state,
        "explanation": explanation,
        "evidence_reference": evidence_ref,
        "verified_at": ts or datetime.now(timezone.utc).isoformat(),
    }


def build_trust_report(*, receipt_check, issuer_check, platform_claims=None,
                       zk_claims=None, authenticity=None, recipient_bound=True,
                       delivery_mode="normal", stego_extracted=False,
                       consent_verified=True, revoked=False, now=None):
    """Build a structured 4-state Trust Report where failed mandatory checks
    can never be overridden by other passing checks."""
    ts = (now or datetime.now(timezone.utc)).isoformat()
    checks = []

    # 1. Recipient binding (mandatory)
    checks.append(_check(
        "Recipient Key Binding (X25519 + AES-GCM)",
        TRUST_PASSED if recipient_bound else TRUST_FAILED,
        "Package decrypted exclusively with this receiver's local X25519 private key."
        if recipient_bound else "Package is not bound to this receiver's encryption key.",
        "X25519+HKDF+AES-GCM", ts,
    ))

    # 2. Signed receipt & integrity (mandatory)
    rc_ok = bool(receipt_check and receipt_check.get("valid"))
    rc_reason = (receipt_check or {}).get("reason", "MISSING_RECEIPT")
    checks.append(_check(
        "Platform Signed Receipt & Artifact Integrity",
        TRUST_PASSED if rc_ok else TRUST_FAILED,
        "Ed25519 platform receipt signature, artifact SHA-256, and expiry window verified."
        if rc_ok else f"Receipt verification failed: {rc_reason}.",
        f"reason={rc_reason}", ts,
    ))

    # 3. Consent & revocation (mandatory)
    if revoked:
        checks.append(_check(
            "Student Consent & Revocation Status",
            TRUST_FAILED,
            "Access was revoked or source credential was revoked.",
            "revocation_check", ts,
        ))
    elif consent_verified:
        checks.append(_check(
            "Student Consent & Policy Necessity",
            TRUST_PASSED,
            "Disclosure contains only fields approved by campus policy and explicit student consent.",
            "policy+consent", ts,
        ))
    else:
        checks.append(_check(
            "Student Consent & Policy Necessity",
            TRUST_INCONCLUSIVE,
            "Consent evidence could not be independently confirmed.",
            "policy+consent", ts,
        ))

    # 4. Issuer signature check
    if issuer_check is None:
        checks.append(_check(
            "Institution Issuer Signature (Ed25519)",
            TRUST_NOT_APPLICABLE if not (platform_claims or zk_claims) else TRUST_NOT_APPLICABLE,
            "No raw issuer-signed claims were included in this disclosure (threshold-only or legacy scan).",
            "issuer_presentation=none", ts,
        ))
    elif issuer_check.get("valid"):
        checks.append(_check(
            "Institution Issuer Signature (Ed25519)",
            TRUST_PASSED,
            f"All disclosed raw claims verified under active key for issuer '{issuer_check.get('issuer')}'.",
            f"issuer={issuer_check.get('issuer')}", ts,
        ))
    else:
        checks.append(_check(
            "Institution Issuer Signature (Ed25519)",
            TRUST_FAILED,
            f"Issuer signature check failed: {issuer_check.get('reason')}.",
            f"reason={issuer_check.get('reason')}", ts,
        ))

    # 5. Zero-knowledge range proofs
    zk = zk_claims or {}
    if not zk:
        checks.append(_check(
            "Zero-Knowledge Threshold Proofs (Pedersen + OR-Proof)",
            TRUST_NOT_APPLICABLE,
            "No zero-knowledge range proofs were requested in this disclosure.",
            "zk_claims=0", ts,
        ))
    else:
        all_zk = all(v.get("valid") for v in zk.values())
        checks.append(_check(
            "Zero-Knowledge Threshold Proofs (Pedersen + OR-Proof)",
            TRUST_PASSED if all_zk else TRUST_FAILED,
            f"Verified {len(zk)} zero-knowledge threshold proof(s) without exposing raw numbers."
            if all_zk else "One or more zero-knowledge threshold proofs failed verification.",
            f"zk_count={len(zk)}", ts,
        ))

    # 6. Platform-derived threshold claims
    plat = platform_claims or {}
    if not plat:
        checks.append(_check(
            "Platform-Derived Threshold Claims",
            TRUST_NOT_APPLICABLE,
            "No platform-derived threshold predicates in this disclosure.",
            "platform_claims=0", ts,
        ))
    else:
        all_plat = all(bool(v) for v in plat.values())
        checks.append(_check(
            "Platform-Derived Threshold Claims",
            TRUST_PASSED if all_plat else TRUST_FAILED,
            f"Verified {len(plat)} platform-signed threshold claim(s)."
            if all_plat else "A platform-derived threshold claim failed signature verification.",
            f"platform_count={len(plat)}", ts,
        ))

    # 7. Optional PNG steganography container
    if delivery_mode == "image" or stego_extracted:
        checks.append(_check(
            "Steganographic PNG Container Extraction",
            TRUST_PASSED if stego_extracted else TRUST_INCONCLUSIVE,
            "Encrypted envelope extracted cleanly from PNG carrier and passed container SHA-256 check."
            if stego_extracted else "Image delivery selected, awaiting PNG carrier extraction.",
            "VTSTEG01", ts,
        ))
    else:
        checks.append(_check(
            "Steganographic PNG Container Extraction",
            TRUST_NOT_APPLICABLE,
            "Delivered as standard encrypted package (image steganography not used).",
            "delivery_mode=normal", ts,
        ))

    # 8. Source document authenticity status
    auth_status = (authenticity or {}).get("status", "UNVERIFIED")
    if auth_status in ("SIGNATURE_VERIFIED", "ISSUER_VERIFIED"):
        auth_state = TRUST_PASSED
    elif auth_status == "FLAGGED":
        auth_state = TRUST_FAILED
    else:
        auth_state = TRUST_INCONCLUSIVE
    checks.append(_check(
        "Source Document Authenticity",
        auth_state,
        f"Source document status is {auth_status}.",
        f"authenticity={auth_status}", ts,
    ))

    # Overall status: any FAILED -> FAILED; else any INCONCLUSIVE -> INCONCLUSIVE; else PASSED
    results = [c["result"] for c in checks]
    if TRUST_FAILED in results:
        overall = TRUST_FAILED
        summary = "One or more mandatory verification checks FAILED. Do not trust this package."
    elif TRUST_INCONCLUSIVE in results:
        overall = TRUST_INCONCLUSIVE
        summary = "No failures detected, but some evidence is INCONCLUSIVE (e.g. unverified source scan)."
    else:
        overall = TRUST_PASSED
        summary = "All applicable cryptographic, policy, and authenticity checks PASSED."

    return {
        "overall_status": overall,
        "summary": summary,
        "generated_at": ts,
        "checks": checks,
    }


def inspect_digital_content(file_bytes: bytes, filename: str = "") -> dict:
    """Inspect uploaded digital content (image or PDF) for metadata, integrity hash,
    and heuristic tampering indicators. Never claims cryptographic certainty."""
    if not file_bytes:
        raise ValueError("Empty file uploaded")

    sha = hashlib.sha256(file_bytes).hexdigest()
    size = len(file_bytes)

    if file_bytes[:4] == b"%PDF":
        kind = "application/pdf"
    elif file_bytes[:8] == b"\x89PNG\r\n\x1a\n":
        kind = "image/png"
    elif file_bytes[:3] == b"\xff\xd8\xff":
        kind = "image/jpeg"
    else:
        raise ValueError("Unsupported file type. Upload PNG, JPG/JPEG, or PDF.")

    metadata = {"filename": filename or "upload", "mime": kind, "size_bytes": size}
    signals = []
    risk_score = 0.0

    if kind in ("image/png", "image/jpeg"):
        try:
            img = Image.open(io.BytesIO(file_bytes))
            img.verify()
            img = Image.open(io.BytesIO(file_bytes))
            metadata["dimensions"] = f"{img.width}x{img.height}"
            metadata["color_mode"] = img.mode

            # EXIF / software tag inspection
            exif_data = {}
            raw_exif = img.getexif()
            if raw_exif:
                for tag_id, val in raw_exif.items():
                    tag = ExifTags.TAGS.get(tag_id, str(tag_id))
                    if tag in ("Software", "Make", "Model", "DateTime", "Artist"):
                        exif_data[tag] = str(val)[:120]
            if img.info:
                for k in ("Software", "Comment", "Author", "Creation Time"):
                    if k in img.info:
                        exif_data[k] = str(img.info[k])[:120]
            metadata["embedded_metadata"] = exif_data

            software = str(exif_data.get("Software", "")).lower()
            if any(ed in software for ed in ("photoshop", "gimp", "canva", "pixlr", "illustrator")):
                signals.append(f"Editing software signature detected in metadata ({exif_data.get('Software')}).")
                risk_score += 0.35

            # Error Level Analysis (ELA) variance heuristic for JPEG / re-saved images
            rgb = img.convert("RGB")
            buf = io.BytesIO()
            rgb.save(buf, format="JPEG", quality=90)
            recomp = Image.open(io.BytesIO(buf.getvalue())).convert("RGB")
            diff = np.abs(np.asarray(rgb, dtype=np.float32) - np.asarray(recomp, dtype=np.float32))
            ela_mean = float(np.mean(diff))
            ela_std = float(np.std(diff))
            metadata["ela_mean"] = round(ela_mean, 3)
            metadata["ela_std"] = round(ela_std, 3)

            if ela_std > 14.0:
                signals.append(f"Elevated compression-residual variance (ELA std={ela_std:.2f}); localised edits possible.")
                risk_score += 0.30
            else:
                signals.append(f"Uniform compression-residual profile (ELA std={ela_std:.2f}).")
        except Exception as exc:
            raise ValueError(f"Corrupt or unreadable image: {exc}") from exc
    else:
        # PDF inspection via pypdf
        try:
            import pypdf
            reader = pypdf.PdfReader(io.BytesIO(file_bytes))
            metadata["page_count"] = len(reader.pages)
            info = reader.metadata or {}
            pdf_meta = {str(k).lstrip("/"): str(v)[:120] for k, v in info.items() if v}
            metadata["embedded_metadata"] = pdf_meta
            producer = (pdf_meta.get("Producer", "") + " " + pdf_meta.get("Creator", "")).lower()
            if any(ed in producer for ed in ("photoshop", "illustrator", "acrobat", "foxit", "sejda")):
                signals.append(f"PDF post-processing tool detected ({pdf_meta.get('Producer') or pdf_meta.get('Creator')}).")
                risk_score += 0.25
        except Exception as exc:
            raise ValueError(f"Corrupt or unreadable PDF: {exc}") from exc

    risk_score = min(1.0, round(risk_score, 2))
    assessment = (
        "SUSPICIOUS_INDICATORS" if risk_score >= 0.30
        else "NO_OBVIOUS_HEURISTIC_ANOMALIES"
    )
    return {
        "sha256": sha,
        "metadata": metadata,
        "heuristic_assessment": assessment,
        "risk_score": risk_score,
        "signals": signals,
        "dataset_benchmarks": DATASET_REFERENCES,
        "limitation": (
            "Heuristic & metadata inspection is supporting evidence ONLY, never cryptographic proof. "
            "Deepfake/tampering ML models trained on kriyam-tamperflow or Meta DFDC are not bundled locally."
        ),
    }
