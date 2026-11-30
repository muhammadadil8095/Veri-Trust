"""VeriTrust requester overreach analysis.

Turns the engine's per-request overreach_signals into a per-organisation score.
It is a transparent heuristic, not a proof of bad intent: the output says how
a requester has behaved, and the student/admin judge what that means.

Design choices (each addresses a failure of a raw percentage):
- Severity: a prohibited field counts far more than an unnecessary one.
- Volume / confidence: a Bayesian prior pulls small samples toward a mild
  baseline, so 1 excessive request out of 2 is not equated with 50 out of 100.
- Repetition: requests the requester later corrected are down-weighted, which
  separates an honest fix from persistent over-requesting.
- Recency: old behaviour decays (half-life), so organisations can recover.
- Hard rule: repeated prohibited-field attempts flag HIGH regardless of volume.
"""

from dataclasses import dataclass
from datetime import datetime

UNNECESSARY_WEIGHT = 0.25
PROHIBITED_WEIGHT = 0.6
CORRECTED_FACTOR = 0.4
HALF_LIFE_DAYS = 30.0
PRIOR_EXCESS, PRIOR_CLEAN = 0.5, 4.5        # prior mean overreach rate = 0.10
ELEVATED_AT, HIGH_AT = 0.25, 0.40
MIN_EFFECTIVE_N_FOR_HIGH = 5.0
PROHIBITED_HARD_LIMIT = 3


@dataclass(frozen=True)
class RequestRecord:
    request_id: str
    requester_id: str
    timestamp: datetime
    unnecessary_count: int
    prohibited_count: int
    corrected: bool = False   # a later request fixed this one (same purpose/student)


def record_from_evaluation(request_id, requester_id, timestamp, evaluation,
                           corrected=False):
    """Build a record from evaluate_disclosure()'s result."""
    signals = evaluation["overreach_signals"]
    return RequestRecord(
        request_id=request_id,
        requester_id=requester_id,
        timestamp=timestamp,
        unnecessary_count=signals.get("unnecessary_count", 0),
        prohibited_count=signals.get("prohibited_count", 0),
        corrected=corrected,
    )


def request_severity(record):
    """Severity in [0, 1]; 0 means the request was clean."""
    raw = (UNNECESSARY_WEIGHT * record.unnecessary_count
           + PROHIBITED_WEIGHT * record.prohibited_count)
    severity = min(1.0, raw)
    if record.corrected:
        severity *= CORRECTED_FACTOR
    return severity


def score_requester(records, now):
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    n_eff = excess = 0.0
    total = len(records)
    excessive = prohibited_attempts = unnecessary_total = uncorrected = 0

    for rec in records:
        if rec.timestamp.tzinfo is None:
            raise ValueError("record timestamps must be timezone-aware")
        age_days = max(0.0, (now - rec.timestamp).total_seconds() / 86400)
        weight = 0.5 ** (age_days / HALF_LIFE_DAYS)
        n_eff += weight
        excess += weight * request_severity(rec)
        unnecessary_total += rec.unnecessary_count
        if rec.unnecessary_count or rec.prohibited_count:
            excessive += 1
            if not rec.corrected:
                uncorrected += 1
        if rec.prohibited_count and age_days <= HALF_LIFE_DAYS * 2:
            prohibited_attempts += rec.prohibited_count

    score = (excess + PRIOR_EXCESS) / (n_eff + PRIOR_EXCESS + PRIOR_CLEAN)
    confident = n_eff >= MIN_EFFECTIVE_N_FOR_HIGH

    if prohibited_attempts >= PROHIBITED_HARD_LIMIT:
        level, basis = "HIGH", "REPEATED_PROHIBITED_ATTEMPTS"
    elif score >= HIGH_AT and confident:
        level, basis = "HIGH", "SCORE"
    elif score >= ELEVATED_AT:
        level, basis = "ELEVATED", "SCORE"
    else:
        level, basis = "LOW", "SCORE"

    return {
        "score": round(score, 3),
        "level": level,
        "level_basis": basis,
        "confidence": "ADEQUATE" if confident else "LOW_SAMPLE",
        "total_requests": total,
        "excessive_requests": excessive,
        "uncorrected_excessive_requests": uncorrected,
        "unnecessary_fields_requested": unnecessary_total,
        "prohibited_attempts_recent": prohibited_attempts,
        "student_message": _message(level, excessive, total, unnecessary_total,
                                    prohibited_attempts, confident),
    }


def _message(level, excessive, total, unnecessary, prohibited, confident):
    if total == 0:
        return "No request history for this organisation yet."
    if level == "LOW":
        return (f"This organisation has no significant pattern of over-requesting "
                f"({excessive} of {total} past requests asked for extra fields).")
    parts = [f"In {excessive} of {total} past requests this organisation asked "
             f"for information beyond what the purpose needed"]
    if unnecessary:
        parts.append(f"{unnecessary} unnecessary field(s) in total")
    if prohibited:
        parts.append(f"{prohibited} attempt(s) to request prohibited fields")
    note = "" if confident else " (small sample, treat with caution)"
    return "; ".join(parts) + "." + note
