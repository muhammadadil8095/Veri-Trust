"""VeriTrust hash-chained audit log (tamper-EVIDENT, not tamper-proof).

Each event's hash covers its canonical contents plus the previous event's hash.
Editing, deleting, inserting or reordering any event breaks the chain from that
point. Two limits remain, and the design states them rather than hiding them:
- Someone who controls the whole store can recompute every hash. Mitigation:
  periodically anchor head_hash() somewhere outside the database (printed
  receipt, email to the auditor, a separate service) and pass it to verify().
- Truncating the newest events is only detectable against such an anchor.

Log field NAMES and IDs, never field VALUES, so the log itself does not leak
personal data.
"""

import hashlib
import json

GENESIS_HASH = "0" * 64


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def compute_hash(event):
    body = {k: v for k, v in event.items() if k != "current_event_hash"}
    return hashlib.sha256(canonical(body)).hexdigest()


class AuditLog:
    def __init__(self, events=None):
        self._events = [dict(e) for e in events] if events else []

    def append(self, actor_id, request_id, action, timestamp, details=None):
        if not all(isinstance(x, str) and x for x in (actor_id, action)):
            raise ValueError("actor_id and action must be non-empty strings")
        event = {
            "event_id": len(self._events) + 1,
            "actor_id": actor_id,
            "request_id": request_id,
            "action": action,
            "timestamp": timestamp.isoformat(),
            "details": details or {},
            "previous_event_hash": self.head_hash(),
        }
        event["current_event_hash"] = compute_hash(event)
        self._events.append(event)
        return dict(event)

    def head_hash(self):
        return self._events[-1]["current_event_hash"] if self._events else GENESIS_HASH

    def events(self, request_id=None):
        return [dict(e) for e in self._events
                if request_id is None or e["request_id"] == request_id]

    def export(self):
        return [dict(e) for e in self._events]

    def verify(self, expected_head=None, expected_length=None):
        return verify_chain(self._events, expected_head, expected_length)


def verify_chain(events, expected_head=None, expected_length=None):
    """Return {"valid": bool, "first_bad_event_id": int|None, "reason": str}."""
    previous = GENESIS_HASH
    for index, event in enumerate(events):
        event_id = event.get("event_id")
        if event_id != index + 1:
            return _bad(event_id, "EVENT_ID_SEQUENCE_BROKEN")
        if event.get("previous_event_hash") != previous:
            return _bad(event_id, "PREVIOUS_HASH_MISMATCH")
        if event.get("current_event_hash") != compute_hash(event):
            return _bad(event_id, "CONTENT_MODIFIED")
        previous = event["current_event_hash"]
    if expected_length is not None and len(events) != expected_length:
        return _bad(None, "LENGTH_MISMATCH_VS_ANCHOR")
    if expected_head is not None and previous != expected_head:
        return _bad(None, "HEAD_MISMATCH_VS_ANCHOR")
    return {"valid": True, "first_bad_event_id": None, "reason": "OK"}


def _bad(event_id, reason):
    return {"valid": False, "first_bad_event_id": event_id, "reason": reason}
