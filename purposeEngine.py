"""VeriTrust Purpose-to-Disclosure Engine (policy evaluation only).

Answers ONE question: "What is appropriate to disclose for this document type,
purpose and requester?"  It knows nothing about student consent, tokens or
expiry. Those live in authorization.py.

Decisions
---------
APPROVED             policy permits the request as submitted
PARTIAL_APPROVAL     policy permits a subset; unnecessary fields are dropped
                     (only for policies with on_excess=PARTIAL_APPROVAL)
NEEDS_REVISION       request must be corrected (unnecessary fields under a strict
                     policy, or required fields missing from the request)
INCOMPLETE_DOCUMENT  the source document lacks fields the purpose requires
REJECTED             purpose, document type, requester or prohibited fields make
                     the request invalid

Prohibited fields are never auto-approved or silently dropped: requesting one
rejects the whole request and is recorded as an overreach signal.

Predicate claims
----------------
A requester may ask for a threshold result such as "percentage_ge_60" instead of
the exact value. A predicate on a required field satisfies that requirement while
revealing less. A policy can mark fields predicate_only: the raw value is then
treated as unnecessary and the requester is told to ask for a threshold instead.
The engine only decides what is appropriate; how a predicate is attested (issuer-
signed vs platform-derived) is decided at release time (predicates.py).
"""

import re
from dataclasses import dataclass

APPROVED = "APPROVED"
PARTIAL_APPROVAL = "PARTIAL_APPROVAL"
NEEDS_REVISION = "NEEDS_REVISION"
INCOMPLETE_DOCUMENT = "INCOMPLETE_DOCUMENT"
REJECTED = "REJECTED"
RELEASABLE_DECISIONS = frozenset({APPROVED, PARTIAL_APPROVAL})

# Never disclosable under any policy.
GLOBAL_PROHIBITED = frozenset(
    {"password", "bank_account_number", "otp", "aadhaar_number"}
)

_PREDICATE = re.compile(r"^(?P<base>[a-z0-9_]+)_(?P<op>ge|le)_(?P<t>\d+(?:\.\d+)?)$")


def parse_predicate(name):
    """'percentage_ge_60' -> ('percentage', 'ge', 60.0); None if not a predicate."""
    m = _PREDICATE.match(name)
    return (m.group("base"), m.group("op"), float(m.group("t"))) if m else None


# ---------------------------------------------------------------- helpers --

def _token(value, name):
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string, got {type(value).__name__}")
    token = value.strip().lower().replace(" ", "_").replace("-", "_")
    if not token:
        raise ValueError(f"{name} must not be blank")
    return token


def _field_set(values, name):
    if isinstance(values, (str, bytes)) or not hasattr(values, "__iter__"):
        raise TypeError(f"{name} must be a collection of field names")
    return frozenset(_token(v, f"{name} item") for v in values)


# ----------------------------------------------------------------- policy --

@dataclass(frozen=True)
class Policy:
    document_type: str
    purpose: str
    version: str
    required: frozenset
    optional: frozenset
    prohibited: frozenset
    roles: frozenset
    on_excess: str
    predicate_only: frozenset = frozenset()


def make_policy(document_type, purpose, *, version, required, roles,
                optional=(), prohibited=(), on_excess=NEEDS_REVISION,
                predicate_only=()):
    if on_excess not in (NEEDS_REVISION, PARTIAL_APPROVAL):
        raise ValueError("on_excess must be NEEDS_REVISION or PARTIAL_APPROVAL")
    req = _field_set(required, "required")
    opt = _field_set(optional, "optional")
    proh = _field_set(prohibited, "prohibited")
    pred_only = _field_set(predicate_only, "predicate_only")
    if not req:
        raise ValueError("a policy needs at least one required field")
    if (req & opt) or ((req | opt) & (proh | GLOBAL_PROHIBITED)):
        raise ValueError("required, optional and prohibited fields must not overlap")
    if not pred_only <= (req | opt):
        raise ValueError("predicate_only fields must be required or optional fields")
    return Policy(
        document_type=_token(document_type, "document_type"),
        purpose=_token(purpose, "purpose"),
        version=str(version),
        required=req,
        optional=opt,
        prohibited=proh,
        roles=_field_set(roles, "roles"),
        on_excess=on_excess,
        predicate_only=pred_only,
    )


def _registry(*policies):
    return {(p.document_type, p.purpose): p for p in policies}


# Illustrative policies. The real matrix must be justified against realistic
# requirements and reviewed by the administrator. Field names match the
# extractable fields of each document type.
DEFAULT_POLICIES = _registry(
    make_policy(
        "academic_document", "qualification_verification", version="1.1",
        required={"student_name", "degree", "university", "graduation_year"},
        optional={"registration_number", "date_of_issue"},
        roles={"recruiter", "educational_institution", "other_institution"},
        on_excess=NEEDS_REVISION,
    ),
    make_policy(
        "academic_document", "scholarship_eligibility", version="1.1",
        required={"student_name", "university", "percentage"},
        optional={"cgpa", "semester_marks", "degree"},
        roles={"scholarship_provider"},
        on_excess=PARTIAL_APPROVAL,
        predicate_only={"percentage", "cgpa", "semester_marks"},
    ),
    make_policy(
        "academic_document", "internship_eligibility", version="1.1",
        required={"student_name", "degree", "graduation_year"},
        optional={"cgpa"},
        roles={"recruiter"},
        on_excess=PARTIAL_APPROVAL,
        predicate_only={"cgpa"},
    ),
    make_policy(
        "academic_document", "academic_transfer_verification", version="1.0",
        required={"student_name", "degree", "university", "graduation_year"},
        optional={"registration_number", "cgpa"},
        roles={"educational_institution"},
        on_excess=NEEDS_REVISION,
        predicate_only={"cgpa"},
    ),
    make_policy(
        "academic_document", "student_status_financial", version="1.0",
        required={"student_name", "university", "degree"},
        optional={"graduation_year"},
        roles={"bank_financial_institution"},
        on_excess=NEEDS_REVISION,
    ),
    make_policy(
        "student_id_card", "student_identity", version="1.1",
        required={"student_name", "student_id", "college_name"},
        optional={"valid_until", "department", "photo"},
        roles={"educational_institution", "recruiter", "bank_financial_institution", "other_institution"},
        on_excess=NEEDS_REVISION,
    ),
)


# ----------------------------------------------------------------- result --

def _result(decision, reason_code, reason, **extra):
    result = {
        "decision": decision,
        "reason_code": reason_code,
        "reason": reason,
        "policy_version": None,
        "necessary_fields": [],
        "optional_fields": [],
        "unnecessary_fields": [],
        "prohibited_fields": [],
        "unavailable_fields": [],
        "missing_required_fields": [],   # absent from the source document
        "missing_request_fields": [],    # required, but omitted from the request
        "approved_fields": [],           # proposed disclosure, pending consent
        "predicate_claims": {},          # name -> {"base","op","threshold"}
        "explanations": {},
        "overreach_signals": {},
        "requires_consent": decision in RELEASABLE_DECISIONS,
    }
    result.update(extra)
    return result


def _explain(bucket, policy, name=None):
    purpose = policy.purpose.replace("_", " ")
    texts = {
        "required": f"Required for {purpose}.",
        "optional": f"Permitted for {purpose} but not essential; the student decides.",
        "unnecessary": f"Not necessary for {purpose}.",
        "prohibited": "Prohibited: may never be disclosed for this purpose.",
        "predicate_required": (
            f"The exact value is not necessary for {purpose}; request a threshold "
            f"result instead (for example {name}_ge_60)."),
        "predicate_required_field": (
            "Threshold result: reveals less than the exact value."),
    }
    return texts[bucket]


# ----------------------------------------------------------------- engine --

def evaluate_disclosure(
    document_type,
    purpose,
    requester_role,
    requester_approved,
    requested_fields,
    available_fields,
    policies=None,
):
    """Evaluate a request against a versioned policy. Consent is NOT an input.

    available_fields may include raw field names and issuer-attested predicate
    names. A predicate on a field the document holds is also considered available
    (the platform can derive it, labelled as platform-derived at release time).
    """
    if not isinstance(requester_approved, bool):
        raise TypeError("requester_approved must be a bool")
    requested = _field_set(requested_fields, "requested_fields")
    available = _field_set(available_fields, "available_fields")
    doc_type = _token(document_type, "document_type")
    purpose_key = _token(purpose, "purpose")
    role = _token(requester_role, "requester_role")
    registry = DEFAULT_POLICIES if policies is None else policies

    if doc_type not in {d for d, _ in registry}:
        return _result(REJECTED, "UNKNOWN_DOCUMENT_TYPE",
                       f"Unsupported document type: {doc_type}.")

    policy = registry.get((doc_type, purpose_key))
    if policy is None:
        return _result(REJECTED, "UNAPPROVED_PURPOSE",
                       f"Purpose '{purpose_key}' is not approved for {doc_type}.")

    if not requester_approved:
        return _result(REJECTED, "REQUESTER_NOT_APPROVED",
                       "The requesting organisation is not approved.",
                       policy_version=policy.version)

    if role not in policy.roles:
        return _result(REJECTED, "ROLE_NOT_PERMITTED",
                       f"Requester role '{role}' may not use this purpose.",
                       policy_version=policy.version)

    if not requested:
        return _result(REJECTED, "EMPTY_REQUEST", "No fields were requested.",
                       policy_version=policy.version)

    all_prohibited = policy.prohibited | GLOBAL_PROHIBITED
    known_bases = policy.required | policy.optional | all_prohibited

    necessary, optional, unnecessary, prohibited = set(), set(), set(), set()
    predicates = {}            # predicate name -> {"base","op","threshold"}
    covered_required = set()   # required fields satisfied (raw or via predicate)
    predicate_required = set() # raw names that should have been predicates
    explanations = {}

    for name in sorted(requested):
        parsed = parse_predicate(name)
        if parsed and parsed[0] in known_bases:
            base, op, threshold = parsed
            predicates[name] = {"base": base, "op": op, "threshold": threshold}
            if base in all_prohibited:
                prohibited.add(name)
                explanations[name] = _explain("prohibited", policy)
            elif base in policy.required:
                necessary.add(name)
                covered_required.add(base)
                explanations[name] = _explain("predicate_required_field", policy)
            else:
                optional.add(name)
                explanations[name] = _explain("predicate_required_field", policy)
        elif name in all_prohibited:
            prohibited.add(name)
            explanations[name] = _explain("prohibited", policy)
        elif name in policy.predicate_only:
            unnecessary.add(name)
            predicate_required.add(name)
            explanations[name] = _explain("predicate_required", policy, name)
        elif name in policy.required:
            necessary.add(name)
            covered_required.add(name)
            explanations[name] = _explain("required", policy)
        elif name in policy.optional:
            optional.add(name)
            explanations[name] = _explain("optional", policy)
        else:
            unnecessary.add(name)
            explanations[name] = _explain("unnecessary", policy)

    base_fields = dict(
        policy_version=policy.version,
        necessary_fields=sorted(necessary),
        optional_fields=sorted(optional),
        unnecessary_fields=sorted(unnecessary),
        prohibited_fields=sorted(prohibited),
        predicate_claims={k: predicates[k] for k in sorted(predicates)},
        explanations=explanations,
        overreach_signals={
            "unnecessary_count": len(unnecessary),
            "prohibited_count": len(prohibited),
        },
    )

    if prohibited:
        return _result(REJECTED, "PROHIBITED_FIELDS_REQUESTED",
                       "Request includes prohibited fields.", **base_fields)

    def effective_available(name):
        if name in available:
            return True
        info = predicates.get(name)
        return bool(info and info["base"] in available)

    missing_doc = set()
    for req in policy.required:
        wanted = {n for n, i in predicates.items() if i["base"] == req}
        if not (req in available or any(n in available for n in wanted)):
            missing_doc.add(req)
    if missing_doc:
        return _result(INCOMPLETE_DOCUMENT, "REQUIRED_FIELDS_ABSENT_FROM_DOCUMENT",
                       "The document lacks fields this purpose requires.",
                       missing_required_fields=sorted(missing_doc), **base_fields)

    missing_request = policy.required - covered_required
    if missing_request:
        code = ("PREDICATE_REQUIRED"
                if missing_request <= predicate_required
                else "MISSING_REQUIRED_IN_REQUEST")
        reason = ("Request a threshold result instead of the exact value."
                  if code == "PREDICATE_REQUIRED"
                  else "Request omits fields required for this purpose.")
        return _result(NEEDS_REVISION, code, reason,
                       missing_request_fields=sorted(missing_request), **base_fields)

    if unnecessary and policy.on_excess == NEEDS_REVISION:
        return _result(NEEDS_REVISION, "UNNECESSARY_FIELDS_REQUESTED",
                       "Request includes fields not necessary for this purpose.",
                       **base_fields)

    unavailable = {n for n in optional if not effective_available(n)}
    approved = necessary | (optional - unavailable)
    decision = PARTIAL_APPROVAL if unnecessary else APPROVED
    reason_code = "UNNECESSARY_FIELDS_EXCLUDED" if unnecessary else "POLICY_SATISFIED"
    return _result(decision, reason_code,
                   "Policy permits the proposed disclosure; owner consent required.",
                   approved_fields=sorted(approved),
                   unavailable_fields=sorted(unavailable), **base_fields)
