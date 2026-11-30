"""Ablation baseline: the ORIGINAL design (static purpose -> field lookup) expressed in the
new field vocabulary, so it can be scored on the same scenarios. It has no document type,
no requester role or approval, no prohibited tier, no predicates, and silently strips
disallowed fields. This is the logic of the first engine, not its literal code (the field
names differ), so treat the comparison as an ablation of design features, not a benchmark
against third-party software."""

import purposeEngine as pe

_BY_PURPOSE = {}
for (_doc, _purpose), _p in pe.DEFAULT_POLICIES.items():
    _BY_PURPOSE[_purpose] = {"allowed": set(_p.required | _p.optional), "required": set(_p.required)}


def decide(purpose, requested, available):
    pol = _BY_PURPOSE.get(purpose)
    if pol is None:
        return {"decision": "REJECTED", "approved": set()}
    requested = {r.strip().lower().replace(" ", "_").replace("-", "_") for r in requested}
    if not requested:
        return {"decision": "REJECTED", "approved": set()}
    if pol["required"] - available:
        return {"decision": "INCOMPLETE_DOCUMENT", "approved": set()}
    if pol["required"] - requested:
        return {"decision": "NEEDS_REVISION", "approved": set()}
    approved = requested & pol["allowed"] & available
    return {"decision": "PARTIAL_APPROVAL" if requested - approved else "APPROVED", "approved": approved}
