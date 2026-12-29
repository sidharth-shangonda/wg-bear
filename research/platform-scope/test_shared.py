"""Offline checks for unit choice, incomplete scores and cross-target comparisons."""

import csv
import io
import json
import unittest
from unittest.mock import patch

import collect_shared
import study
from shared import replay


class Counting(unittest.TestCase):
    def test_diamond_and_cycle_count_once(self):
        graph = {
            "root": "a@1",
            "universal": ["a@1 -> b@1", "a@1 -> c@1", "b@1 -> d@1", "c@1 -> d@1", "d@1 -> a@1"],
        }
        result = replay.usage({"a": graph}, "universal")
        self.assertEqual(result["d@1"], {"a@1"})
        self.assertNotIn("a@1", result)

    def test_merge_by_repository_before_testing_for_sharing(self):
        users = {"a@1": {"x", "y"}, "a@2": {"x", "z"}, "b@1": {"x", "z"}}
        candidates = {"a@1": ["r"], "a@2": ["r"], "b@1": ["r1", "r2"]}
        repos, versions, unknown = replay.group(users, candidates)
        self.assertEqual(repos, {"r": {"x", "y", "z"}})
        self.assertEqual(versions["r"], {"a@1", "a@2"})
        self.assertEqual(unknown, {"b@1"})

    def test_cutoff_is_strict_and_unknown_is_separate(self):
        roots = {"a": {"x", "y"}, "b": {"x", "y"}, "c": {"z"}}
        scores = {"a": {"score": 5}, "b": None, "c": {"score": 3}}
        result = replay.summarize(roots, {r: r for r in roots}, scores, 5)
        self.assertEqual(result["below_cutoff_shared"], 0)
        self.assertEqual(result["unscored_shared"], 1)
        self.assertEqual(result["roots_if_unknown_low"], 2)

    def test_one_missing_score_has_one_status_across_targets(self):
        scenarios = replay.paired_scenarios(
            {t: {"r": {"a", "b"}} for t in replay.VIEWS}, {"r": None}
        )
        self.assertEqual([(r["windows"], r["linux"]) for r in scenarios], [(0, 0), (2, 2)])

    def test_funding_and_issues_are_not_repository_candidates(self):
        urls = {
            "Source": "https://github.com/Owner/Lib.git",
            "Homepage": "https://github.com/owner/lib/",
            "Funding": "https://github.com/sponsors/owner",
            "Code": "https://github.com/unrelated/tool/issues",
        }
        self.assertEqual(collect_shared.candidates(urls), ["github.com/owner/lib"])

    @patch("collect_shared.fetch")
    def test_unknown_and_wrong_identity_cannot_become_a_score(self, fetch):
        fetch.return_value = None
        self.assertIsNone(collect_shared.card("github.com/owner/lib"))
        fetch.return_value = {"repo": {"name": "github.com/owner/other"}}
        with self.assertRaisesRegex(ValueError, "different repository"):
            collect_shared.card("github.com/owner/lib")


class FrozenSample(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((replay.HERE / "registry.json").read_bytes())
        cls.reports = replay.render(cls.data)

    def test_all_three_native_selections_are_present_for_both_cohorts(self):
        for folder in (study.HERE, study.HERE / "extension"):
            for target in study.TARGETS:
                evidence = study.read(f"pip-{target}.json", folder)
                self.assertEqual(evidence["target"], target)
                self.assertEqual(evidence["pip"], "25.1.1")
                self.assertEqual(evidence["python"], "3.13.5")

    def test_reproduces_all_outputs(self):
        for file, body in self.reports.items():
            self.assertEqual((replay.HERE / file).read_bytes(), body.encode())

    def test_colorama_remains_in_tox(self):
        rows = list(csv.DictReader(io.StringIO(self.reports["reach.csv"])))
        colorama = {r["view"]: r for r in rows if r["repository"] == "github.com/tartley/colorama"}
        self.assertEqual(colorama["windows"]["n_roots"], "7")
        for target in ("linux", "macos"):
            self.assertEqual(colorama[target]["roots"], "tox@4.68.3")

    def test_paired_bounds_include_every_assignment(self):
        rows = list(csv.DictReader(io.StringIO(self.reports["paired.csv"])))
        full = [row for row in rows if row["cohort"] == "all"]
        self.assertEqual(len({r["assumed_low"] for r in full}), 32)
        for column in ("windows_minus_linux", "windows_minus_macos"):
            self.assertEqual({int(r[column]) for r in full}, set(range(3, 8)))

    def test_missing_record_is_distinct_from_an_unsuccessful_lookup(self):
        broken = {**self.data, "scorecards": dict(self.data["scorecards"])}
        del broken["scorecards"]["github.com/pytest-dev/iniconfig"]
        with self.assertRaisesRegex(ValueError, "lookup"):
            replay.render(broken)


if __name__ == "__main__":
    unittest.main()
