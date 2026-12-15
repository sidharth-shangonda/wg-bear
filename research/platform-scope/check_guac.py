"""Compare CycloneDX inputs to document-scoped GUAC v1.1.0 GraphQL results."""

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from urllib.request import Request, urlopen

from study import HERE, TARGETS, cyclonedx, depths, render, table

QUERY = """
fragment p on Package { namespaces { names { versions { purl } } } }
query {
  HasSBOM(hasSBOMSpec: {}) {
    origin algorithm digest subject { ...p }
    includedSoftware { ...p }
    includedDependencies {
      origin dependencyType package { ...p } dependencyPackage { ...p }
    }
  }
}
"""
ORDERS = ("alphabetical", "depth")
SAVED = HERE / "guac"


def inputs(order):
    result = {}
    for folder in (HERE, HERE / "extension"):
        graphs, _ = render(folder)
        for name, case in graphs["cases"].items():
            for target in TARGETS:
                filename = f"{name}-{target}.cdx.json"
                if filename in result:
                    raise ValueError(f"Project overlap between cohorts: {name}")
                doc = cyclonedx(case, target, graphs)
                if order == "depth":
                    # Reorder only the dependency rows, leaving every edge unchanged.
                    dist = depths(case["root"], case["targets"][target])
                    doc["dependencies"].sort(key=lambda d: dist[d["ref"].removeprefix("pkg:pypi/")])
                result[filename] = (json.dumps(doc, indent=2) + "\n").encode()
    return result


def package(node):
    keys = [v["purl"] for ns in node["namespaces"] for n in ns["names"] for v in n["versions"]]
    if len(keys) != 1 or not keys[0].startswith("pkg:pypi/"):
        raise ValueError(f"Ambiguous package identity {keys}")
    return keys[0].removeprefix("pkg:pypi/")


def normalize(documents):
    result = {}
    for doc in documents:
        origin = doc["origin"]
        name = origin.removeprefix("file:///input/")
        if name in result or name == origin or doc["algorithm"] != "sha256":
            raise ValueError(f"Unexpected origin or digest for {origin}")
        edges = {"DIRECT": [], "INDIRECT": [], "UNKNOWN": []}
        for e in doc["includedDependencies"]:
            if e["origin"] != origin:
                raise ValueError(f"Mixed origins for {origin}")
            edges[e["dependencyType"]].append(
                package(e["package"]) + " -> " + package(e["dependencyPackage"])
            )
        result[name] = {
            "root": package(doc["subject"]),
            "sha256": doc["digest"],
            "packages": sorted(package(x) for x in doc["includedSoftware"]),
            **{kind: sorted(rows) for kind, rows in edges.items()},
        }
    return result


def query(endpoint, text, field="HasSBOM"):
    req = Request(
        endpoint,
        data=json.dumps({"query": text}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urlopen(req, timeout=90) as resp:
        data = json.load(resp)
    if data.get("errors"):
        raise ValueError(data["errors"])
    return data["data"][field]


def ingest(port, guacone, files):
    endpoint = f"http://127.0.0.1:{port}/query"
    if query(endpoint, "{ HasSBOM(hasSBOMSpec: {}) { id } }"):
        raise ValueError("Use a fresh, disposable GUAC database for each order")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp) / "input"
        folder.mkdir()
        for name, content in files.items():
            (folder / name).write_bytes(content)
        subprocess.run(
            [guacone, "collect", "files", "--gql-addr", endpoint, "input"],
            cwd=tmp,
            check=True,
            timeout=180,
        )
    scoped = normalize(query(endpoint, QUERY))
    # A separate GraphQL query starts with every DIRECT relationship in the
    # database. Check its origin partition before running the pooling control.
    unscoped = query(
        endpoint,
        """
        fragment p on Package { namespaces { names { versions { purl } } } }
        query { IsDependency(isDependencySpec: {dependencyType: DIRECT}) {
           origin package { ...p } dependencyPackage { ...p }
        } }""",
        "IsDependency",
    )
    actual = Counter(
        (e["origin"], package(e["package"]) + " -> " + package(e["dependencyPackage"]))
        for e in unscoped
    )
    expected = Counter(
        ("file:///input/" + k, edge) for k, row in scoped.items() for edge in row["DIRECT"]
    )
    if actual != expected:
        raise ValueError("IsDependency and HasSBOM disagree on explicit edges by origin")
    return scoped


def compare(files, actual):
    if files.keys() != actual.keys():
        raise ValueError(f"Missing or unexpected origins: {files.keys() ^ actual.keys()}")
    rows = []
    by_root = {}
    for doc in actual.values():
        by_root.setdefault(doc["root"], set()).update(doc["DIRECT"])
    for name, content in sorted(files.items()):
        doc = json.loads(content)
        record = actual[name]
        root = doc["metadata"]["component"]["purl"].removeprefix("pkg:pypi/")
        nodes = sorted([root] + [c["purl"].removeprefix("pkg:pypi/") for c in doc["components"]])
        direct = sorted(
            d["ref"].removeprefix("pkg:pypi/") + " -> " + child.removeprefix("pkg:pypi/")
            for d in doc["dependencies"]
            for child in d["dependsOn"]
        )
        if (
            record["sha256"] != hashlib.sha256(content).hexdigest()
            or record["root"] != root
            or nodes != record["packages"]
            or direct != record["DIRECT"]
        ):
            raise ValueError(f"Digest, root, package or direct edge mismatch for {name}")
        original = depths(root, direct)
        naive = depths(root, direct + record["INDIRECT"] + record["UNKNOWN"])
        if sorted(naive) != nodes:
            raise ValueError(f"Unexpected inferred package in {name}")
        pooled = depths(root, by_root[root])
        extras = sorted(pooled.keys() - original.keys())
        rows.append(
            {
                "document": name,
                "packages": len(nodes),
                "direct": len(direct),
                "indirect": len(record["INDIRECT"]),
                "unknown": len(record["UNKNOWN"]),
                "pooled_extras": len(extras),
                "extra_versions": " ".join(extras),
                "shorter_if_pooled": sum(pooled[k] < v for k, v in original.items()),
                "shorter_if_all_edges": sum(naive[k] < v for k, v in original.items()),
            }
        )
    return rows


def report(order, rows):
    totals = Counter()
    for row in rows:
        totals.update({k: v for k, v in row.items() if isinstance(v, int)})
    affected = sum(r["pooled_extras"] > 0 for r in rows)
    print(f"{order} order matched {len(rows)} documents and {totals['direct']} direct links")
    print(
        f"  Pooling added {totals['pooled_extras']} package occurrences in {affected} documents"
        f" and shortened {totals['shorter_if_pooled']} paths."
    )
    print(
        f"  Counting all relationships as direct shortened {totals['shorter_if_all_edges']} paths"
        f" ({totals['indirect']} INDIRECT and {totals['unknown']} UNKNOWN records)."
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--port", type=int, help="Live ingest on loopback into a new disposable database"
    )
    parser.add_argument("--guacone", default="guacone")
    parser.add_argument("--order", choices=ORDERS)
    args = parser.parse_args()
    if args.port and not args.order:
        parser.error("Select one order for each live run")
    for order in [args.order] if args.order else ORDERS:
        files = inputs(order)
        evidence = SAVED / f"{order}.json"
        output = SAVED / f"{order}.csv"
        if args.port:
            tool = shutil.which(args.guacone)
            if not tool:
                parser.error("guacone binary not found")
            actual = ingest(args.port, str(Path(tool).resolve()), files)
        else:
            actual = json.loads(evidence.read_bytes())
        rows = compare(files, actual)
        if args.port:
            SAVED.mkdir(exist_ok=True)
            evidence.write_bytes((json.dumps(actual, indent=2, sort_keys=True) + "\n").encode())
            output.write_bytes(table(rows).encode())
        elif table(rows).encode() != output.read_bytes():
            raise ValueError(f"Replay mismatch for {order}")
        report(order, rows)


if __name__ == "__main__":
    main()
