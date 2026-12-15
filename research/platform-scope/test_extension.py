import csv
import io
import json
import unittest

import check_guac as guac
import study


class ExtensionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = study.HERE / "extension"
        cls.graphs, files = study.render(cls.base)
        cls.ref = study.read("reference.json", cls.base)
        cls.audit = json.loads(files["audit.json"])
        cls.pairs = list(csv.DictReader(io.StringIO(files["paired.csv"])))
        cls.totals = list(csv.DictReader(io.StringIO(files["totals.csv"])))

    def test_independent_cohorts(self):
        self.assertEqual(len(self.ref["roots"]), 45)
        self.assertTrue(self.ref["roots"].keys().isdisjoint(study.read("reference.json")["roots"]))
        self.assertEqual(
            set(self.ref["excluded"]), {"odoo", "sphinx", "requests", "httpx", "pytest"}
        )
        self.assertEqual(len(study.read("pip-macos.json", self.base)["packages"]), 45)

    def test_syft_graphs_and_reference_differences(self):
        self.assertFalse(
            any(r["syft_package_difference"] or r["syft_edge_difference"] for r in self.audit)
        )
        self.assertEqual(sum(r["edges"] for r in self.audit), 236)
        self.assertEqual(
            sum(bool(r["only_in_reference"] or r["only_in_lock"]) for r in self.audit), 5
        )

    def test_changed_edges_and_changed_package_sets_are_different(self):
        edges = set()
        packages = set()
        for name, c in self.graphs["cases"].items():
            universal = study.depths(c["root"], c["universal"])
            for target in c["targets"].values():
                if set(target) != set(c["universal"]):
                    edges.add(name)
                if set(universal) != set(study.depths(c["root"], target)):
                    packages.add(name)
        self.assertEqual(len(edges), 9)
        self.assertEqual(len(packages), 7)
        self.assertEqual(edges - packages, {"pandas", "seaborn"})

    def test_cuda_extras_do_not_create_self_edges(self):
        case = self.graphs["cases"]["torch"]
        self.assertFalse(any(a == b for a, b in (e.split(" -> ") for e in case["universal"])))
        for t, n in [("linux", 28), ("macos", 9), ("windows", 9)]:
            self.assertEqual(len(study.depths(case["root"], case["targets"][t])) - 1, n)

    def test_equal_aggregates_hide_different_roots(self):
        primary = [r for r in self.pairs if r["cutoff"] == "5"]
        transitions = {(r["source"], r["root"], r["linux"]) for r in primary if r["changed_on"]}
        self.assertEqual(
            transitions,
            {("guac", "tqdm@4.70.1", "none observed"), ("direct", "build@1.6.1", "indeterminate")},
        )
        for r in self.totals:
            if r["cutoff"] != "5":
                continue
            if r["cohort"] == "all":
                self.assertEqual(r["eligible"], "16")
                self.assertEqual(r["observed"], "6" if r["target"] in ("linux", "macos") else "7")
            else:
                self.assertEqual(r["eligible"], "13")
                self.assertEqual(r["observed"], "6" if r["source"] == "guac" else "5")
        shared = set.intersection(
            *[{r["root"] for r in primary if r["source"] == s} for s in study.SOURCES]
        )
        self.assertEqual(len(shared), 13)
        self.assertFalse(any(r["changed_on"] for r in primary if r["root"] in shared))

    def test_version_specific_missing_osv(self):
        deps = set()
        for c in self.graphs["cases"].values():
            deps.update(study.depths(c["root"], c["universal"]).keys() - {c["root"]})
        self.assertEqual(len(deps), 133)
        self.assertEqual({p for p in deps if self.ref["osv"].get(p) is None}, {"filelock@4.5.3"})


class GuacTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = {o: guac.inputs(o) for o in guac.ORDERS}
        cls.captures = {o: json.loads((guac.SAVED / f"{o}.json").read_bytes()) for o in guac.ORDERS}
        cls.results = {o: guac.compare(cls.inputs[o], cls.captures[o]) for o in guac.ORDERS}

    def test_round_trip_and_pooling(self):
        for order, rows in self.results.items():
            self.assertEqual(len(rows), 159)
            self.assertEqual(sum(r["direct"] for r in rows), 821)
            self.assertEqual(sum(r["packages"] for r in rows), 834)
            self.assertEqual(sum(r["pooled_extras"] > 0 for r in rows), 21)
            self.assertEqual(sum(r["pooled_extras"] for r in rows), 66)
            self.assertEqual(sum(r["shorter_if_pooled"] for r in rows), 4)
            self.assertEqual(
                sum(r["shorter_if_pooled"] > 0 and not r["pooled_extras"] for r in rows), 4
            )
            self.assertEqual(sum(r["shorter_if_all_edges"] for r in rows), 236)
            self.assertEqual(sum(r["shorter_if_all_edges"] > 0 for r in rows), 53)
            self.assertEqual(study.table(rows).encode(), (guac.SAVED / f"{order}.csv").read_bytes())

    def test_only_row_order_changed(self):
        changed = 0
        for name, content in self.inputs["alphabetical"].items():
            original = json.loads(content)
            reordered = json.loads(self.inputs["depth"][name])
            changed += original != reordered
            for doc in (original, reordered):
                doc["dependencies"].sort(key=lambda d: d["ref"])
            self.assertEqual(original, reordered)
        self.assertEqual(changed, 45)
        self.assertEqual(sum(r["unknown"] for r in self.results["alphabetical"]), 154)
        self.assertEqual(sum(r["unknown"] for r in self.results["depth"]), 0)

    def test_digest_or_origin_loss_fails(self):
        files = self.inputs["alphabetical"]
        records = dict(self.captures["alphabetical"])
        key = "tqdm-linux.cdx.json"
        records[key] = records["tqdm-windows.cdx.json"]
        with self.assertRaisesRegex(ValueError, "mismatch"):
            guac.compare(files, records)
        del records[key]
        with self.assertRaisesRegex(ValueError, "origins"):
            guac.compare(files, records)

    def test_boto3_shortcut(self):
        doc = self.captures["alphabetical"]["boto3-linux.cdx.json"]
        for target in ("python-dateutil@2.9.0.post0", "six@1.17.0"):
            self.assertIn(doc["root"] + " -> " + target, doc["INDIRECT"])
            self.assertNotIn(doc["root"] + " -> " + target, doc["DIRECT"])
        distance = study.depths(doc["root"], doc["DIRECT"])
        self.assertEqual(distance["python-dateutil@2.9.0.post0"], 2)
        self.assertEqual(distance["six@1.17.0"], 3)

    def test_pytest_gains_a_windows_only_package_if_origins_are_pooled(self):
        records = self.captures["alphabetical"]
        linux = records["pytest-linux.cdx.json"]
        windows = records["pytest-windows.cdx.json"]
        self.assertEqual(linux["root"], windows["root"])
        scoped = study.depths(linux["root"], linux["DIRECT"])
        pooled = study.depths(linux["root"], linux["DIRECT"] + windows["DIRECT"])
        self.assertEqual(pooled.keys() - scoped.keys(), {"colorama@0.4.6"})

    def test_pandas_package_count_can_hide_an_incorrect_depth(self):
        records = self.captures["alphabetical"]
        linux = records["pandas-linux.cdx.json"]
        windows = records["pandas-windows.cdx.json"]
        scoped = study.depths(linux["root"], linux["DIRECT"])
        pooled = study.depths(linux["root"], linux["DIRECT"] + windows["DIRECT"])
        self.assertEqual(scoped.keys(), pooled.keys())
        self.assertEqual(scoped["tzdata@2026.6"], 2)
        self.assertEqual(pooled["tzdata@2026.6"], 1)
