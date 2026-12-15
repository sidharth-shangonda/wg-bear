"""Collect platform graphs from frozen locks. No project dependencies are installed."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE / "evidence"
CACHE = HERE / ".scratch"
REV = "ab92d22a4bc3d4681ee09670097ea631bde297cd"
SOURCE = f"https://raw.githubusercontent.com/Anuragkumar-687/guac-inherited-risk/{REV}/results/"
HASHES = {
    "roots.lock": "943de9bf48193775c0ac2c280d7649887d037d01892f7bb288853c80548f79b4",
    "snapshot": "7cede8b1e2720d95e77fb644f8cad70a8c58e96c2cf846a852e0ad5ff40a2350",
    "direct": "75128b0087e2acd369fed9dba1f52c12a25eede10957861dd0123279dbac6ee7",
}
EXTENSION_SOURCE = SOURCE.rstrip("/") + "-top50/"
EXTENSION_HASHES = {
    "roots.lock": "e96e4d82e4195e5a4c3177ca8b7cef888050a38697942cd690ed2fec7b249d00",
    "snapshot": "c0dc2abc2c172afd11cffcf804607157db6385a194fab516f60f92a3509351cc",
    "direct": "48ea7f140cf2450a319d45737e5221bba669c474206f8f15c2ac6f85640939e0",
    "skipped": "d486c163932501990a20dab836a6d23425131b0acdeeaa6bba280e8595a05eee",
}
PLATFORMS = {
    "linux": "x86_64-unknown-linux-gnu",
    "windows": "x86_64-pc-windows-msvc",
    "macos": "aarch64-apple-darwin",
}
PYTHON = "3.13.5"


def save(path, value):
    path.write_bytes((json.dumps(value, indent=2, sort_keys=True) + "\n").encode())


def reference(extension=False):
    """Extract only the facts for the PyPI cohort, preserving source-specific missingness."""
    cache, source_url, hashes = (
        (CACHE / "top50", EXTENSION_SOURCE, EXTENSION_HASHES)
        if extension
        else (CACHE, SOURCE, HASHES)
    )
    cache.mkdir(parents=True, exist_ok=True)
    pilot = json.loads((DATA / "reference.json").read_bytes())["roots"] if extension else {}
    raw = {}
    for key, digest in hashes.items():
        path = cache / (key + ".json")
        if not path.exists():
            with urllib.request.urlopen(source_url + path.name, timeout=60) as response:
                content = response.read()
        else:
            content = path.read_bytes()
        if hashlib.sha256(content).hexdigest() != digest:
            raise ValueError(f"Unexpected {path.name} digest")
        if not path.exists():
            path.write_bytes(content)
        raw[key] = json.loads(content)
    guac = raw["snapshot"]
    scores = {}
    for key, repo in guac["sources"].items():
        if not key.startswith("pkg:pypi/"):
            continue
        record = {"repo": repo}
        for source, doc in [("guac", guac), ("direct", raw["direct"])]:
            card = doc["scorecards"].get(repo)
            record[source] = {k: card[k] for k in ("date", "score")} if card else None
        scores[key.removeprefix("pkg:pypi/")] = record
    roots, edges = {}, {}
    excluded = {
        i["name"]: "unresolved in source"
        for i in raw.get("skipped", [])
        if i["ecosystem"] == "pypi"
    }
    for item in raw["roots.lock"]:
        if item["ecosystem"] != "pypi":
            continue
        name = item["name"]
        if name in pilot:
            excluded[name] = "in pilot"
            continue
        roots[name] = item["version"]
        edges[name] = sorted(
            {
                e["from"].removeprefix("pkg:pypi/") + " -> " + e["to"].removeprefix("pkg:pypi/")
                for e in guac["edges"]
                if e["origin"] == item["origin"]
                and e["type"] == "DIRECT"
                and e["from"].startswith("pkg:pypi/")
                and e["to"].startswith("pkg:pypi/")
                and not e["from"].startswith("pkg:pypi/gir-root@")
            }
        )
    osv = {
        k.removeprefix("pkg:pypi/"): v
        for k, v in raw["direct"]["vulns"].items()
        if k.startswith("pkg:pypi/") and not k.startswith("pkg:pypi/gir-root@")
    }
    return {
        "source": source_url,
        "sha256": hashes,
        **({"excluded": excluded} if extension else {}),
        "roots": roots,
        "guac_edges": edges,
        "scorecards": scores,
        "osv": osv,
    }


def rooted(root, graph):
    """Keep the full reachable graph, including shared children and cycles."""
    todo, seen, edges = [root], set(), {}
    while todo:
        node = todo.pop()
        if node in seen:
            continue
        seen.add(node)
        for child, condition in graph[node]:
            edges[f"{node} -> {child}"] = condition
            todo.append(child)
    return edges


def resolve(folder, root, target=None):
    cmd = [
        "uv",
        "tree",
        "--quiet",
        "--offline",
        "--frozen",
        "--no-config",
        "--no-default-groups",
        "--no-python-downloads",
        "--format",
        "json",
        "--preview-features",
        "json-output",
    ]
    if target:
        cmd += ["--python-version", PYTHON, "--python-platform", target]
    else:
        cmd += ["--universal"]
    resolution = json.loads(subprocess.check_output(cmd, cwd=folder))["resolution"]
    ids = {
        i: p["name"] + "@" + p["version"]
        for i, p in resolution.items()
        if "registry" in p.get("source", {})
    }
    # uv emits a node for each selected extra plus the base package. Collect
    # their edges before collapsing to versioned packages for CycloneDX.
    graph = {key: set() for key in ids.values()}
    for i, parent in ids.items():
        for edge in resolution[i]["dependencies"]:
            child = ids[edge["id"]]
            if parent == child and i != edge["id"]:
                continue
            graph[parent].add((child, edge.get("marker", "")))
    for parent, children in graph.items():
        if len({child for child, _ in children}) != len(children):
            raise ValueError(f"Conflicting conditions under {parent}")
    return rooted(root, graph)


def scan(folder, root):
    """Keep original Syft files local, exporting only normalized identities and edges."""
    out = CACHE / (folder.name + ".cdx.json")
    subprocess.run(
        ["syft", "scan", f"dir:{folder}", "-q", "-o", f"cyclonedx-json@1.6={out}"],
        env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"},
        check=True,
    )
    bom = json.loads(out.read_bytes())
    ids = {
        c["bom-ref"]: c["purl"].removeprefix("pkg:pypi/")
        for c in bom["components"]
        if c.get("purl", "").startswith("pkg:pypi/") and c["name"] != "scope-probe"
    }
    graph = {key: [] for key in ids.values()}
    for edge in bom.get("dependencies", []):
        if edge["ref"] in ids:
            graph[ids[edge["ref"]]] = [
                (ids[ref], "") for ref in edge.get("dependsOn", []) if ref in ids
            ]
    return {"packages": sorted(graph), "edges": sorted(rooted(root, graph))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--extension",
        action="store_true",
        help="Use non-overlapping PyPI projects from the Top 50 snapshot",
    )
    parser.add_argument("--reference", action="store_true", help="Rebuild frozen inputs from #94")
    args = parser.parse_args()
    CACHE.mkdir(exist_ok=True)
    base = HERE / "extension" if args.extension else HERE
    data = base / "evidence"
    data.mkdir(exist_ok=True, parents=True)
    if args.reference:
        save(data / "reference.json", reference(args.extension))
    ref = json.loads((data / "reference.json").read_bytes())
    uv = subprocess.check_output(["uv", "--version"], text=True).split()[1]
    syft = json.loads(
        subprocess.check_output(
            ["syft", "version", "-o", "json"],
            env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"},
        )
    )["version"]
    if uv != "0.13.15" or syft != "1.57.2" or sys.version.split()[0] != PYTHON:
        sys.exit("Use CPython 3.13.5, uv 0.13.15 and Syft 1.57.2 for this snapshot.")
    cases = {}
    for name, version in ref["roots"].items():
        folder = base / "locks" / name
        root = f"{name}@{version}"
        universal = resolve(folder, root)
        targets = {key: sorted(resolve(folder, root, target)) for key, target in PLATFORMS.items()}
        if any(set(edges) - universal.keys() for edges in targets.values()):
            raise ValueError(f"Unexpected edge outside universal graph in {root}")
        cases[name] = {
            "root": root,
            "universal": universal,
            "targets": targets,
            "syft": scan(folder, root),
            "sha256": {
                f: hashlib.sha256((folder / f).read_bytes()).hexdigest()
                for f in ("uv.lock", "pyproject.toml")
            },
        }
        print(root, "edge counts", len(universal), {k: len(v) for k, v in targets.items()})
    save(
        data / "graphs.json",
        {"python": PYTHON, "uv": uv, "syft": syft, "platforms": PLATFORMS, "cases": cases},
    )


if __name__ == "__main__":
    main()
