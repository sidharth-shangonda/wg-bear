import csv
import io
import json
import tomllib
import unittest

import capture
import study


class LogicTests(unittest.TestCase):
    def test_unknown_does_not_mean_zero(self):
        self.assertEqual(study.classify([None, 6], 5), "indeterminate")
        self.assertEqual(study.classify([None, 0], 5), "observed")
        self.assertEqual(study.classify([5, 6], 5), "none observed")

    def test_no_score_for_unmapped_package(self):
        self.assertIsNone(study.score({"scorecards": {}}, "absent@1", "direct"))

    def test_cycle_and_shared_dependency(self):
        graph = {
            "x": [("a", ""), ("b", "")],
            "a": [("z", "")],
            "b": [("z", "")],
            "z": [("x", "")],
            "unreachable": [],
        }
        edges = capture.rooted("x", graph)
        self.assertEqual(len(edges), 5)
        self.assertEqual(study.depths("x", edges), {"x": 0, "a": 1, "b": 1, "z": 2})
        graph["a"].clear()
        self.assertEqual(study.depths("x", capture.rooted("x", graph))["z"], 2)

    def test_disconnected_graph_is_rejected(self):
        with self.assertRaises(ValueError):
            study.depths("x", ["a -> b"])

    def test_empty_graph_and_missing_root_are_distinct(self):
        self.assertEqual(capture.rooted("a", {"a": []}), {})
        with self.assertRaises(KeyError):
            capture.rooted("a", {})


class SnapshotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.graphs, cls.files = study.render()
        cls.obs = list(csv.DictReader(io.StringIO(cls.files["observations.csv"])))

    def test_independent_marker_projection_from_lock(self):
        # Deliberately limited to the one marker in these locks. Fail on new syntax.
        for name, case in self.graphs["cases"].items():
            lock = study.HERE / "locks" / name / "uv.lock"
            data = tomllib.loads(lock.read_text())
            self.assertEqual(data["requires-python"], "==3.13.5")
            ids = {p["name"]: p["name"] + "@" + p["version"] for p in data["package"]}
            self.assertEqual(len(ids), len(data["package"]))
            for platform in ("universal", *study.TARGETS):
                edges = {}
                for p in data["package"]:
                    if p["name"] == "scope-probe":
                        continue
                    for dep in p.get("dependencies", []):
                        marker = dep.get("marker", "")
                        self.assertIn(marker, ("", "sys_platform == 'win32'"))
                        if not marker or platform in ("windows", "universal"):
                            edges[ids[p["name"]] + " -> " + ids[dep["name"]]] = marker
                if platform == "universal":
                    self.assertEqual(edges, case["universal"])
                else:
                    self.assertEqual(sorted(edges), case["targets"][platform])

    def test_complete_cohort_and_versioned_osv(self):
        self.assertEqual(len(self.obs), 8 * 4 * 2 * 3)
        self.assertTrue(all(r["osv_unknown"] == "0" for r in self.obs))
        self.assertTrue(all(r["osv_matched_packages"] == "0" for r in self.obs))

    def test_syft_inventory_and_edges(self):
        for row in json.loads(self.files["audit.json"]):
            self.assertFalse(row["syft_package_difference"])
            self.assertFalse(row["syft_edge_difference"])

    def test_missing_target_is_not_empty(self):
        graphs = study.read("graphs.json")
        del graphs["cases"]["pytest"]["targets"]["linux"]
        with self.assertRaisesRegex(ValueError, "incomplete capture"):
            study.validate(graphs, study.read("reference.json"), [study.read("pip-macos.json")])

    def test_cannot_drop_a_required_dependency(self):
        graphs = study.read("graphs.json")
        graphs["cases"]["pytest"]["targets"]["linux"] = []
        with self.assertRaisesRegex(ValueError, "Missing unconditional edge"):
            study.validate(graphs, study.read("reference.json"), [study.read("pip-macos.json")])

    def test_native_input_is_required(self):
        with self.assertRaisesRegex(ValueError, "pip cross-check is missing"):
            study.validate(self.graphs, study.read("reference.json"), [])

    def test_native_mac_check_is_included(self):
        native = study.read("pip-macos.json")
        self.assertEqual(native["target"], "macos")
        self.assertEqual(len(native["packages"]), 8)
        native["packages"]["pytest"].append("colorama@0.4.6")
        with self.assertRaises(ValueError):
            study.validate(self.graphs, study.read("reference.json"), [native])

    def test_pytest_is_the_only_primary_transition(self):
        primary = [r for r in self.obs if r["cutoff"] == "5" and r["eligible"] == "True"]
        for source in study.SOURCES:

            def outcomes(target):
                return {
                    r["root"]: r["classification"]
                    for r in primary
                    if r["source"] == source and r["target"] == target
                }

            self.assertEqual(outcomes("universal"), outcomes("windows"))
            self.assertEqual(outcomes("linux"), outcomes("macos"))
            changed = set(outcomes("windows").items()) - set(outcomes("linux").items())
            self.assertEqual(changed, {("pytest@9.2.0", "observed")})
            self.assertEqual(outcomes("linux")["pytest@9.2.0"], "indeterminate")

    def test_denominator_depends_on_score_source(self):
        rows = list(csv.DictReader(io.StringIO(self.files["totals.csv"])))
        primary = {
            (r["source"], r["target"]): (r["eligible"], r["observed"])
            for r in rows
            if r["cohort"] == "all" and r["cutoff"] == "5"
        }
        self.assertEqual(primary["guac", "linux"], ("3", "0"))
        self.assertEqual(primary["guac", "windows"], ("3", "1"))
        self.assertEqual(primary["direct", "linux"], ("4", "1"))
        self.assertEqual(primary["direct", "windows"], ("4", "2"))

    def test_paired_changes_are_threshold_sensitive(self):
        rows = list(csv.DictReader(io.StringIO(self.files["paired.csv"])))
        self.assertEqual(len(rows), 3 * (3 + 4))
        changed = [(r["source"], r["cutoff"]) for r in rows if r["changed_on"]]
        self.assertCountEqual(changed, [("guac", "5"), ("direct", "5"), ("guac", "6")])
        for row in rows:
            if row["changed_on"]:
                self.assertEqual(row["root"], "pytest@9.2.0")
                self.assertEqual(row["changed_on"], "linux macos")
                self.assertEqual(row["low_only_on_windows"], "colorama@0.4.6")

    def test_cyclonedx_round_trip_local_identities_and_edges(self):
        for case in self.graphs["cases"].values():
            for target, edges in case["targets"].items():
                doc = study.cyclonedx(case, target, self.graphs)
                nodes = [doc["metadata"]["component"], *doc["components"]]
                self.assertEqual(len(nodes), len(study.depths(case["root"], edges)))
                refs = {x["bom-ref"] for x in nodes}
                self.assertEqual(refs, {x["ref"] for x in doc["dependencies"]})
                output = set()
                for e in doc["dependencies"]:
                    for child in e["dependsOn"]:
                        self.assertIn(child, refs)
                        output.add(
                            e["ref"].removeprefix("pkg:pypi/")
                            + " -> "
                            + child.removeprefix("pkg:pypi/")
                        )
                self.assertEqual(output, set(edges))


if __name__ == "__main__":
    unittest.main()
