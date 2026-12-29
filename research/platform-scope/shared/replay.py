"""BEAR Q3. Count distinct roots per shared dependency in one deployment context."""

import argparse
import json
import sys
from collections import defaultdict
from itertools import product
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import study  # noqa: E402

VIEWS = ("universal", "windows", "linux", "macos")


def read_cases():
    """Preserve a common set of roots and verify the saved document-scoped edges."""
    export = json.loads((study.HERE / "guac/alphabetical.json").read_bytes())
    cases, extension = {}, set()
    for folder in (study.HERE, study.HERE / "extension"):
        graphs, _ = study.render(folder)
        for name, case in graphs["cases"].items():
            if name in cases:
                raise ValueError(f"Duplicate study root {name}")
            cases[name] = case
            if folder != study.HERE:
                extension.add(name)
            for target, edges in case["targets"].items():
                doc = export[f"{name}-{target}.cdx.json"]
                if sorted(doc["DIRECT"]) != sorted(edges):
                    raise ValueError(f"Unexpected GUAC edges for {name} on {target}")
    return cases, extension


def usage(cases, view):
    """One vote per root, even if several paths lead to the same version."""
    users = defaultdict(set)
    for case in cases.values():
        root = case["root"]
        edges = case["universal"] if view == "universal" else case["targets"][view]
        for key in study.depths(root, edges).keys() - {root}:
            users[key].add(root)
    return users


def group(users, candidates):
    repos, versions, unknown = defaultdict(set), defaultdict(set), set()
    for package, roots in users.items():
        urls = candidates[package]
        if not urls or len(urls) != 1:
            unknown.add(package)
            continue
        repo = urls[0]
        repos[repo].update(roots)
        versions[repo].add(package)
    return repos, versions, unknown


def summarize(units, keys, cards, cutoff):
    # Only repositories shared by >=2 roots in this view qualify for the ranking.
    shared = {unit for unit, roots in units.items() if len(roots) >= 2}
    missing = {u for u in shared if not cards.get(keys.get(u))}
    low = {u for u in shared - missing if cards[keys[u]]["score"] < cutoff}
    peak = max((len(units[u]) for u in low), default=0)
    leaders = sorted(u for u in low if len(units[u]) == peak)
    return {
        "shared": len(shared),
        "unscored_shared": len(missing),
        "below_cutoff_shared": len(low),
        "roots_with_shared_low": len(set().union(*(units[u] for u in low))),
        "roots_if_unknown_low": len(set().union(*(units[u] for u in low | missing))),
        "most_roots": peak,
        "leaders": " ".join(leaders),
    }


def paired_scenarios(views, cards, cutoff=5):
    """The same repository gets the same assumed status in every target."""
    missing = sorted(repo for repo, card in cards.items() if card is None)
    if len(missing) > 12:
        raise ValueError("Too many unknowns for exhaustive enumeration")
    observed = {repo for repo, card in cards.items() if card and card["score"] < cutoff}
    for choices in product((False, True), repeat=len(missing)):
        assumed = {r for r, yes in zip(missing, choices, strict=True) if yes}
        counts = {}
        for view, repos in views.items():
            selected = [repos[r] for r in observed | assumed if len(repos.get(r, ())) >= 2]
            counts[view] = len(set().union(*selected))
        yield {
            "assumed_low": " ".join(sorted(assumed)),
            **counts,
            "windows_minus_linux": counts["windows"] - counts["linux"],
            "windows_minus_macos": counts["windows"] - counts["macos"],
        }


def render(data):
    cases, extension = read_cases()
    candidates, cards = data["candidates"], data["scorecards"]
    whole = usage(cases, "universal")
    if set(whole) != set(candidates):
        raise ValueError("Registry extract does not match the frozen dependency universe")
    universal, _, _ = group(whole, candidates)
    if set(cards) != {r for r, roots in universal.items() if len(roots) >= 2}:
        raise ValueError("Missing or unexpected Scorecard lookup")
    package_repo = {p: urls[0] for p, urls in candidates.items() if urls and len(urls) == 1}
    summary, detail, paired = [], [], []
    for cohort, sample in [("all", cases), ("extension", {k: cases[k] for k in extension})]:
        views = {}
        for view in VIEWS:
            packages = usage(sample, view)
            repos, versions, unknown = group(packages, candidates)
            views[view] = repos
            for kind, units, keys in [
                ("version", packages, package_repo),
                ("repository", repos, {k: k for k in repos}),
            ]:
                for cutoff in (4, 5, 6):
                    summary.append(
                        {
                            "cohort": cohort,
                            "roots": len(sample),
                            "view": view,
                            "unit": kind,
                            "cutoff": cutoff,
                            "unmapped_versions": len(unknown),
                            **summarize(units, keys, cards, cutoff),
                        }
                    )
            if cohort == "all":
                for repo, card in sorted(cards.items()):
                    roots = repos.get(repo, set())
                    detail.append(
                        {
                            "view": view,
                            "repository": repo,
                            "n_roots": len(roots),
                            "versions": " ".join(sorted(versions.get(repo, set()))),
                            "score": card["score"] if card else "unknown",
                            "score_date": card["date"] if card else "",
                            "roots": " ".join(sorted(roots)),
                        }
                    )
        active_cards = {k: v for k, v in cards.items() if len(views["universal"].get(k, ())) >= 2}
        paired.extend({"cohort": cohort, **row} for row in paired_scenarios(views, active_cards))
    return {
        "summary.csv": study.table(summary),
        "reach.csv": study.table(detail),
        "paired.csv": study.table(paired),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = json.loads((HERE / "registry.json").read_bytes())
    for name, content in render(data).items():
        output = HERE / name
        if args.check:
            if output.read_bytes() != content.encode():
                raise SystemExit(f"Replay mismatch in {name}")
        else:
            output.write_bytes(content.encode())
        print("Verified" if args.check else "Wrote", name)


if __name__ == "__main__":
    main()
