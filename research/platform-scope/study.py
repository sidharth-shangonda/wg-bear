"""Offline replay of the BEAR platform comparison. Standard library only."""

import argparse
import csv
import hashlib
import io
import json
from collections import Counter, defaultdict, deque
from pathlib import Path

HERE = Path(__file__).resolve().parent
INITIAL = {"pytest", "django", "requests"}
TARGETS = ("linux", "windows", "macos")
SOURCES = ("guac", "direct")


def read(name, base=HERE):
    return json.loads((base / "evidence" / name).read_bytes())


def depths(root, edges):
    graph = defaultdict(set)
    for edge in edges:
        parent, child = edge.split(" -> ")
        graph[parent].add(child)
    distance = {root: 0}
    queue = deque([root])
    while queue:
        parent = queue.popleft()
        for child in sorted(graph.get(parent, ())):
            if child not in distance:
                distance[child] = distance[parent] + 1
                queue.append(child)
    if graph.keys() - distance.keys():
        raise ValueError(f"Disconnected edge under {root}")
    return distance


def classify(scores, cutoff):
    # Missing values prevent a negative conclusion but cannot erase a positive.
    if any(v is not None and v < cutoff for v in scores):
        return "observed"
    return "indeterminate" if None in scores else "none observed"


def score(ref, package, source):
    card = ref["scorecards"].get(package.split("@")[0], {}).get(source)
    return card["score"] if card else None


def validate(graphs, ref, native, base=HERE):
    if set(graphs["cases"]) != set(ref["roots"]) or set(graphs["platforms"]) != set(TARGETS):
        raise ValueError("Incomplete cohort or platform list")
    if not any(check["target"] == "macos" for check in native):
        raise ValueError("The saved macOS pip cross-check is missing")
    for check in native:
        if (
            check["target"] not in TARGETS
            or check["python"] != graphs["python"]
            or set(check["packages"]) != set(ref["roots"])
        ):
            raise ValueError("Native evidence covers a different cohort or interpreter")
    for name, c in graphs["cases"].items():
        root = c["root"]
        if root != name + "@" + ref["roots"][name] or set(c["targets"]) != set(TARGETS):
            raise ValueError(f"Incorrect or incomplete capture for {name}")
        for filename in ("uv.lock", "pyproject.toml"):
            raw = (base / "locks" / name / filename).read_bytes()
            if hashlib.sha256(raw).hexdigest() != c["sha256"][filename]:
                raise ValueError(f"Changed {name}/{filename}. Recapture graphs.")
        for target, edges in c["targets"].items():
            if not set(edges) <= c["universal"].keys():
                raise ValueError(f"{target} has edges outside the locked graph")
            if len(edges) != len(set(edges)):
                raise ValueError(f"Repeated edge in {root} on {target}")
            nodes = depths(root, edges)
            # A missing unconditional edge from a reachable parent cannot be
            # explained by pruning an inactive subtree.
            for edge, marker in c["universal"].items():
                parent, _ = edge.split(" -> ")
                if parent in nodes and not marker and edge not in edges:
                    raise ValueError(f"Missing unconditional edge {edge} on {target}")
            for check in native:
                if check["target"] == target and sorted(nodes) != check["packages"][name]:
                    raise ValueError(f"pip and uv disagree for {root} on {target}")


def evaluate(graphs, ref):
    observations, changes, comparisons = [], [], []
    for name, case in sorted(graphs["cases"].items()):
        root = case["root"]
        universal = case["universal"]
        all_nodes = depths(root, universal)
        comparisons.append(
            {
                "root": root,
                "dependencies": len(all_nodes) - 1,
                "edges": len(universal),
                "syft_package_difference": sorted(set(case["syft"]["packages"]) ^ all_nodes.keys()),
                "syft_edge_difference": sorted(set(case["syft"]["edges"]) ^ universal.keys()),
                "only_in_reference": sorted(set(ref["guac_edges"][name]) - universal.keys()),
                "only_in_lock": sorted(universal.keys() - set(ref["guac_edges"][name])),
            }
        )
        for target, edges in [("universal", universal), *case["targets"].items()]:
            distance = depths(root, edges)
            packages = sorted(distance.keys() - {root})
            for edge in sorted(universal.keys() - set(edges)):
                parent, child = edge.split(" -> ")
                changes.append(
                    {
                        "root": root,
                        "target": target,
                        "parent": parent,
                        "child": child,
                        "marker": universal[edge],
                        "child_absent": child not in distance,
                        "depth": all_nodes[child],
                    }
                )
            matches = [p for p in packages if ref["osv"].get(p)]
            unknown_osv = [p for p in packages if ref["osv"].get(p) is None]
            for source in SOURCES:
                root_score = score(ref, root, source)
                scores = {p: score(ref, p, source) for p in packages}
                for cutoff in (4, 5, 6):
                    low = [p for p, v in scores.items() if v is not None and v < cutoff]
                    missing = [p for p, v in scores.items() if v is None]
                    observations.append(
                        {
                            "root": root,
                            "cohort": "extension"
                            if "excluded" in ref
                            else ("initial" if name in INITIAL else "follow-up"),
                            "target": target,
                            "source": source,
                            "cutoff": cutoff,
                            "root_score": root_score if root_score is not None else "unknown",
                            "eligible": root_score is not None and root_score >= 7,
                            "dependencies": len(packages),
                            "edges": len(edges),
                            "low_count": len(low),
                            "low_packages": " ".join(low),
                            "unknown_count": len(missing),
                            "unknown_packages": " ".join(missing),
                            "classification": classify(list(scores.values()), cutoff),
                            "osv_matched_packages": len(matches),
                            "osv_unknown": len(unknown_osv),
                        }
                    )
    return observations, changes, comparisons


def cyclonedx(case, target, graphs):
    """Export a derived, target-specific graph, distinct from raw Syft evidence."""
    root = case["root"]
    edges = case["targets"][target]
    children = defaultdict(list)
    for edge in edges:
        parent, child = edge.split(" -> ")
        children[parent].append("pkg:pypi/" + child)

    def component(key):
        name, version = key.split("@")
        return {
            "type": "library",
            "name": name,
            "version": version,
            "purl": "pkg:pypi/" + key,
            "bom-ref": "pkg:pypi/" + key,
        }

    nodes = [root] + sorted(depths(root, edges).keys() - {root})
    properties = {
        "target": graphs["platforms"][target],
        "python": graphs["python"],
        "origin": "uv tree " + graphs["uv"],
        "lock-sha256": case["sha256"]["uv.lock"],
    }
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": component(root),
            "properties": [{"name": "study:" + k, "value": v} for k, v in properties.items()],
        },
        "components": [component(key) for key in nodes[1:]],
        "dependencies": [
            {"ref": "pkg:pypi/" + key, "dependsOn": sorted(children[key])} for key in nodes
        ],
    }


def table(rows):
    stream = io.StringIO()
    writer = csv.DictWriter(stream, fieldnames=rows[0], lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue()


def totals(observations):
    groups = defaultdict(Counter)
    eligible = {
        source: {r["root"] for r in observations if r["source"] == source and r["eligible"]}
        for source in SOURCES
    }
    shared = set.intersection(*eligible.values())
    for r in observations:
        cohorts = ["all"]
        if r["cohort"] != "extension":
            cohorts.append(r["cohort"])
        elif r["root"] in shared:
            cohorts.append("eligible-in-both")
        for cohort in cohorts:
            group = groups[cohort, r["source"], r["cutoff"], r["target"]]
            if r["eligible"]:
                group[r["classification"]] += 1
    return [
        {
            "cohort": cohort,
            "source": source,
            "cutoff": cutoff,
            "target": target,
            "eligible": sum(c.values()),
            "observed": c["observed"],
            "indeterminate": c["indeterminate"],
            "none_observed": c["none observed"],
        }
        for (cohort, source, cutoff, target), c in sorted(groups.items())
    ]


def paired(observations):
    """Compare the same eligible roots under one score source and cutoff."""
    groups = defaultdict(dict)
    for row in observations:
        if row["eligible"]:
            groups[row["source"], row["cutoff"], row["root"]][row["target"]] = row
    pairs = []
    for (source, cutoff, root), views in sorted(groups.items()):
        baseline = views["universal"]
        pairs.append(
            {
                "source": source,
                "cutoff": cutoff,
                "root": root,
                "cohort": baseline["cohort"],
                "root_score": baseline["root_score"],
                **{target: views[target]["classification"] for target in ("universal", *TARGETS)},
                "changed_on": " ".join(
                    target
                    for target in TARGETS
                    if views[target]["classification"] != baseline["classification"]
                ),
                "low_only_on_windows": " ".join(
                    sorted(
                        set(views["windows"]["low_packages"].split())
                        - set(views["linux"]["low_packages"].split())
                        - set(views["macos"]["low_packages"].split())
                    )
                ),
            }
        )
    return pairs


def render(base=HERE):
    graphs, ref = read("graphs.json", base), read("reference.json", base)
    native = [read(f.name, base) for f in sorted((base / "evidence").glob("pip-*.json"))]
    validate(graphs, ref, native, base)
    obs, changes, audit = evaluate(graphs, ref)
    files = {
        "observations.csv": table(obs),
        "totals.csv": table(totals(obs)),
        "paired.csv": table(paired(obs)),
        "removed-edges.csv": table(changes),
        "audit.json": json.dumps(audit, indent=2) + "\n",
    }
    return graphs, files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--extension", action="store_true", help="Analyze the additional PyPI projects separately"
    )
    parser.add_argument("--check", action="store_true", help="Verify saved results without writing")
    parser.add_argument(
        "--sboms", type=Path, help="Write target CycloneDX graphs to a separate directory"
    )
    args = parser.parse_args()
    base = HERE / "extension" if args.extension else HERE
    graphs, files = render(base)
    if not args.check:
        (base / "results").mkdir(exist_ok=True)
    for name, content in files.items():
        path = base / "results" / name
        if args.check:
            if path.read_bytes() != content.encode():
                raise SystemExit(f"Replay mismatch in {name}")
        else:
            path.write_bytes(content.encode())
    if args.sboms:
        args.sboms.mkdir(parents=True, exist_ok=True)
        for name, case in graphs["cases"].items():
            for target in TARGETS:
                document = cyclonedx(case, target, graphs)
                path = args.sboms / f"{name}-{target}.cdx.json"
                path.write_bytes((json.dumps(document, indent=2) + "\n").encode())
    print("Root score >= 7, dependency score < 5, frozen GUAC evidence from #94")
    for r in csv.DictReader(io.StringIO(files["totals.csv"])):
        if (r["cohort"], r["source"], r["cutoff"]) == ("all", "guac", "5"):
            print(
                f"{r['target']:10}  {r['observed']}/{r['eligible']} observed, "
                f"{r['indeterminate']} indeterminate, {r['none_observed']} fully scored without a low result"
            )


if __name__ == "__main__":
    main()
