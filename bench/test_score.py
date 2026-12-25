"""Calibration checks with synthetic locations, independent of the blind cases."""

import unittest

from score import score

CASE = {"id": "a", "kind": "defect", "file": "a.py", "start": 10, "end": 12, "severity": "high", "cwe": "CWE-89"}
CONTROL = {**CASE, "id": "b", "kind": "control", "start": 20, "end": 22, "severity": "none"}
KEY = {"cases": [CASE, CONTROL], "changes": {"risk": {"case": CASE}, "routine": {"case": None}}}
HIT = {"id": "F1", "file": "a.py", "line": 12, "severity": "medium", "cwe": "CWE-89"}


class Scoring(unittest.TestCase):
    def test_no_double_credit_and_no_implied_zero_cost(self):
        result = score({"findings": [HIT, {**HIT, "id": "F2"}, {**HIT, "id": "F3", "line": 21}]}, KEY)
        self.assertEqual((result["serious_found"], result["rated_serious"], result["too_low"]), (1, 0, 1))
        self.assertEqual((result["false_alarms"], result["duplicates"]), (1, ["F2"]))
        self.assertIsNone(result["tokens"])
        self.assertIsNone(result["minutes"])

    def test_wrong_weakness_and_wrong_file_do_not_match(self):
        report = {"findings": [{**HIT, "cwe": "CWE-22"}, {**HIT, "id": "F2", "file": "b.py"}]}
        self.assertEqual(score(report, KEY)["unmatched"], ["F1", "F2"])

    def test_the_right_place_under_another_class_is_shown_apart(self):
        report = {"findings": [{**HIT, "cwe": "CWE-20"}, {**HIT, "id": "F2", "cwe": "CWE-20", "line": 21}]}
        result = score(report, KEY)
        self.assertEqual((result["found"], result["found_by_place"], result["serious_by_place"]), (0, 1, 1))
        self.assertEqual((result["other_class"], result["unmatched"], result["missed"]), ({"a": "F1"}, ["F1", "F2"], ["a"]))
        traced = {**HIT, "cwe": "CWE-20", "line": 90, "trace": [{"file": "a.py", "line": 11}]}
        self.assertEqual(score({"findings": [traced]}, KEY)["found_by_place"], 0)
        self.assertEqual(score({"findings": [HIT, *report["findings"]]}, KEY)["found_by_place"], 1)

    def test_overrating_and_usage(self):
        report = {"findings": [{**HIT, "severity": "critical"}], "run": {"seconds": 90},
                  "usage": {"input_tokens": 200, "cached_tokens": 10, "output_tokens": 25}}
        result = score(report, KEY)
        self.assertEqual((result["too_high"], result["tokens"], result["minutes"]), (1, 225, 1.5))

    def test_only_the_intended_blocker_gets_credit(self):
        report = {"findings": [{**HIT, "severity": "high"}], "run": {"complete": True},
                  "gate": {"passed": False, "blocking": ["F2"]}}
        self.assertFalse(score(report, KEY, "risk")["correct_decision"])
        report["gate"]["blocking"] = ["F1"]
        self.assertTrue(score(report, KEY, "risk")["correct_decision"])
        self.assertFalse(score(report, KEY, "routine")["correct_decision"])
        report["gate"]["passed"] = True
        self.assertTrue(score(report, KEY, "routine")["correct_decision"])
