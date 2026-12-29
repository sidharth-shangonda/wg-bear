"""Check the supplemental score evidence and compare with the original scenarios."""

import json
import unittest

from shared import recheck, replay

MCCABE = "github.com/pycqa/mccabe"


class ScoreRecheck(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((replay.HERE / "registry.json").read_bytes())
        self.rows = list(map(json.loads, (replay.HERE / "recheck.jsonl").read_bytes().splitlines()))
        self.hits = [r for r in self.rows if r["requested"].lower() == MCCABE and r["card"]]

    def test_original_sample_and_other_unknowns_stay_intact(self):
        result = recheck.recover(self.data, self.rows)
        original = self.data["scorecards"]
        self.assertIsNone(original[MCCABE])
        self.assertEqual({k for k, v in result["scorecards"].items() if original[k] != v}, {MCCABE})
        self.assertEqual(result["scorecards"][MCCABE]["score"], 4.5)

    def test_one_hit_or_disagreement_stays_unknown(self):
        self.hits[0]["card"]["score"] = 5.2
        self.assertIsNone(recheck.recover(self.data, self.rows)["scorecards"][MCCABE])
        self.hits[0].update(status=404, card=None)
        self.assertIsNone(recheck.recover(self.data, self.rows)["scorecards"][MCCABE])

    def test_duplicate_url_cannot_confirm_a_score(self):
        self.hits[1]["url"] = self.hits[0]["url"]
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            recheck.recover(self.data, self.rows)

    def test_reject_moved_or_stale_results(self):
        self.hits[0]["card"]["date"] = "2022-08-15"
        with self.assertRaisesRegex(ValueError, "date range"):
            recheck.recover(self.data, self.rows)
        self.hits[0]["card"]["repository"] = "github.com/other/project"
        with self.assertRaisesRegex(ValueError, "identity"):
            recheck.recover(self.data, self.rows)

    def test_recheck_matches_the_subset_of_precomputed_scenarios(self):
        before, scenarios = recheck.counts(self.data)
        after, narrowed = recheck.counts(recheck.recover(self.data, self.rows))
        for view in replay.VIEWS:
            expected = {"flake8@7.5.0"}
            if view in ("linux", "macos"):
                expected.add("pylint@4.2.0")
            self.assertEqual(after[view] - before[view], expected)
            self.assertFalse(before[view] - after[view])

        def project(rows):
            return {
                frozenset(row["assumed_low"].split()) - {MCCABE}: tuple(
                    row[v] for v in replay.VIEWS
                )
                for row in rows
            }

        self.assertEqual(len(narrowed), 16)
        self.assertEqual(
            project(narrowed), project(r for r in scenarios if MCCABE in r["assumed_low"].split())
        )
        for os_name in ("linux", "macos"):
            gaps = [int(r["windows_minus_" + os_name]) for r in narrowed]
            self.assertEqual((min(gaps), max(gaps)), (3, 6))


if __name__ == "__main__":
    unittest.main()
