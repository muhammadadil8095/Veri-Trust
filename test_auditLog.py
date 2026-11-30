import copy
import unittest
from datetime import datetime, timedelta, timezone

from auditLog import GENESIS_HASH, AuditLog, verify_chain

T0 = datetime(2026, 11, 25, 9, 0, tzinfo=timezone.utc)


def build(n=5):
    log = AuditLog()
    for i in range(n):
        log.append(f"actor-{i % 2}", f"req-{i % 3}", "REQUEST_EVALUATED",
                   T0 + timedelta(minutes=i), {"decision": "APPROVED"})
    return log


class AuditChain(unittest.TestCase):
    def test_empty_log_is_valid(self):
        self.assertTrue(AuditLog().verify()["valid"])
        self.assertEqual(AuditLog().head_hash(), GENESIS_HASH)

    def test_intact_chain_valid(self):
        self.assertTrue(build().verify()["valid"])

    def test_first_event_links_to_genesis(self):
        self.assertEqual(build().export()[0]["previous_event_hash"], GENESIS_HASH)

    def test_each_event_links_to_previous(self):
        ev = build().export()
        for a, b in zip(ev, ev[1:]):
            self.assertEqual(b["previous_event_hash"], a["current_event_hash"])

    def test_modified_content_detected(self):
        ev = build().export()
        ev[2]["actor_id"] = "mallory"
        r = verify_chain(ev)
        self.assertFalse(r["valid"])
        self.assertEqual((r["first_bad_event_id"], r["reason"]), (3, "CONTENT_MODIFIED"))

    def test_modified_details_detected(self):
        ev = build().export()
        ev[1]["details"]["decision"] = "REJECTED"
        self.assertEqual(verify_chain(ev)["first_bad_event_id"], 2)

    def test_modified_and_rehashed_event_breaks_next_link(self):
        from auditLog import compute_hash
        ev = build().export()
        ev[1]["action"] = "FORGED"
        ev[1]["current_event_hash"] = compute_hash(ev[1])
        r = verify_chain(ev)
        self.assertEqual((r["first_bad_event_id"], r["reason"]),
                         (3, "PREVIOUS_HASH_MISMATCH"))

    def test_deleted_middle_event_detected(self):
        ev = build().export()
        del ev[2]
        self.assertFalse(verify_chain(ev)["valid"])

    def test_reordered_events_detected(self):
        ev = build().export()
        ev[1], ev[2] = ev[2], ev[1]
        self.assertFalse(verify_chain(ev)["valid"])

    def test_inserted_event_detected(self):
        ev = build().export()
        fake = copy.deepcopy(ev[1])
        fake["action"] = "INSERTED"
        ev.insert(2, fake)
        self.assertFalse(verify_chain(ev)["valid"])

    def test_truncation_undetected_without_anchor_detected_with_it(self):
        log = build()
        head, length = log.head_hash(), len(log.export())
        truncated = log.export()[:-2]
        self.assertTrue(verify_chain(truncated)["valid"])   # honest limitation
        r = verify_chain(truncated, expected_head=head)
        self.assertEqual(r["reason"], "HEAD_MISMATCH_VS_ANCHOR")
        self.assertEqual(verify_chain(truncated, expected_length=length)["reason"],
                         "LENGTH_MISMATCH_VS_ANCHOR")

    def test_anchor_matches_when_untouched(self):
        log = build()
        self.assertTrue(log.verify(log.head_hash(), 5)["valid"])

    def test_export_roundtrip(self):
        log = build()
        self.assertTrue(AuditLog(log.export()).verify(log.head_hash())["valid"])

    def test_export_is_a_copy(self):
        log = build()
        log.export()[0]["actor_id"] = "mallory"
        self.assertTrue(log.verify()["valid"])

    def test_filter_by_request(self):
        self.assertEqual({e["request_id"] for e in build().events("req-1")}, {"req-1"})

    def test_rejects_blank_actor_or_action(self):
        with self.assertRaises(ValueError):
            AuditLog().append("", "r", "A", T0)


if __name__ == "__main__":
    unittest.main()
