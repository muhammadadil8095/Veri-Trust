import unittest
from datetime import datetime, timedelta, timezone

from overreach import RequestRecord, record_from_evaluation, score_requester
from purposeEngine import evaluate_disclosure

NOW = datetime(2026, 11, 25, tzinfo=timezone.utc)
ACADEMIC = {"student_name", "degree", "university", "graduation_year",
            "percentage", "cgpa", "registration_number", "date_of_issue"}


def rec(i, unnecessary=0, prohibited=0, corrected=False, age_days=0):
    return RequestRecord(f"r{i}", "org-1", NOW - timedelta(days=age_days),
                         unnecessary, prohibited, corrected)


class Overreach(unittest.TestCase):
    def test_no_history(self):
        r = score_requester([], NOW)
        self.assertEqual(r["level"], "LOW")
        self.assertEqual(r["total_requests"], 0)

    def test_clean_history_is_low(self):
        r = score_requester([rec(i) for i in range(20)], NOW)
        self.assertEqual(r["level"], "LOW")
        self.assertEqual(r["excessive_requests"], 0)

    def test_one_of_two_differs_from_fifty_of_hundred(self):
        small = [rec(0, 1), rec(1)]
        large = [rec(i, 1) for i in range(50)] + [rec(100 + i) for i in range(50)]
        a, b = score_requester(small, NOW), score_requester(large, NOW)
        self.assertEqual(a["confidence"], "LOW_SAMPLE")
        self.assertEqual(b["confidence"], "ADEQUATE")
        self.assertGreater(b["score"], a["score"])

    def test_small_sample_cannot_reach_high_by_score(self):
        r = score_requester([rec(0, 4), rec(1, 4)], NOW)
        self.assertNotEqual(r["level_basis"], "REPEATED_PROHIBITED_ATTEMPTS")
        self.assertNotEqual(r["level"], "HIGH")

    def test_persistent_overreach_reaches_high(self):
        r = score_requester([rec(i, 3) for i in range(10)], NOW)
        self.assertEqual(r["level"], "HIGH")
        self.assertEqual(r["uncorrected_excessive_requests"], 10)

    def test_corrected_requests_score_lower_than_uncorrected(self):
        fixed = [rec(i, 3, corrected=True) for i in range(10)]
        stubborn = [rec(i, 3) for i in range(10)]
        self.assertLess(score_requester(fixed, NOW)["score"],
                        score_requester(stubborn, NOW)["score"])
        self.assertEqual(
            score_requester(fixed, NOW)["uncorrected_excessive_requests"], 0)

    def test_prohibited_weighs_more_than_unnecessary(self):
        self.assertGreater(score_requester([rec(0, prohibited=1)], NOW)["score"],
                           score_requester([rec(0, unnecessary=1)], NOW)["score"])

    def test_repeated_prohibited_attempts_flag_high_even_with_few_requests(self):
        r = score_requester([rec(0, prohibited=2), rec(1, prohibited=1)], NOW)
        self.assertEqual(r["level"], "HIGH")
        self.assertEqual(r["level_basis"], "REPEATED_PROHIBITED_ATTEMPTS")

    def test_old_behaviour_decays(self):
        recent = [rec(i, 3) for i in range(10)]
        old = [rec(i, 3, age_days=365) for i in range(10)]
        self.assertLess(score_requester(old, NOW)["score"],
                        score_requester(recent, NOW)["score"])
        self.assertEqual(score_requester(old, NOW)["level"], "LOW")

    def test_student_message_mentions_counts(self):
        r = score_requester([rec(i, 3) for i in range(10)], NOW)
        self.assertIn("10 of 10", r["student_message"])
        self.assertIn("30 unnecessary", r["student_message"])

    def test_naive_datetimes_rejected(self):
        with self.assertRaises(ValueError):
            score_requester([], datetime(2026, 1, 1))
        naive = RequestRecord("r", "o", datetime(2026, 1, 1), 0, 0)
        with self.assertRaises(ValueError):
            score_requester([naive], NOW)

    def test_integrates_with_engine_output(self):
        ev = evaluate_disclosure(
            "academic_document", "qualification_verification", "recruiter", True,
            {"student_name", "degree", "university", "graduation_year",
             "home_address", "password"}, ACADEMIC)
        record = record_from_evaluation("r1", "org-1", NOW, ev)
        self.assertEqual((record.unnecessary_count, record.prohibited_count), (1, 1))


if __name__ == "__main__":
    unittest.main()
