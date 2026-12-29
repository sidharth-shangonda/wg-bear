"""Compare two Syft lock scans with observed npm installation graphs."""

import argparse
import csv
import hashlib
import io
import json
import os
import subprocess

from check_npm import HERE, ROOTS
from check import cyclonedx

TARGETS = ("linux", "windows", "macos")
VERSIONS = ("1.57.2", "1.58.0")


def collect(binaries):
    graphs = {}
    for name in ROOTS:
        folder = HERE / "locks" / name
        if {p.name for p in folder.iterdir()} != {"package.json", "package-lock.json"}:
            raise ValueError(f"Scan a clean lock directory for {name}")
        for binary, version in zip(binaries, VERSIONS, strict=True):
            bom = json.loads(
                subprocess.check_output(
                    [binary.resolve(), "scan", "dir:.", "-q", "-o", "cyclonedx-json@1.6"],
                    env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"},
                    cwd=folder,
                    timeout=60,
                )
            )
            tools = bom["metadata"]["tools"]["components"]
            if not any(t["name"] == "syft" and t["version"] == version for t in tools):
                raise ValueError(f"Expected Syft {version}")
            nodes, links = cyclonedx(bom)
            normalized = {
                "packages": sorted(nodes),
                "edges": sorted(a + " -> " + b for a, b in links),
            }
            if graphs.setdefault(name, normalized) != normalized:
                raise ValueError(f"The two scanners returned different graphs for {name}")
    return {"syft_versions": VERSIONS, "graphs": graphs}


def compare(scan, observed):
    installed = set(observed["packages"]) | {observed["root"]}
    if installed - set(scan["packages"]):
        raise ValueError(f"Missing SBOM components: {installed - set(scan['packages'])}")
    expected = set(observed["edges"])
    active = {e for e in scan["edges"] if set(e.split(" -> ")) <= installed}
    return {
        "npm_edges": len(expected),
        "syft_edges_on_target": len(active),
        "matched": len(active & expected),
        "missing": " | ".join(sorted(expected - active)),
        "extra": " | ".join(sorted(active - expected)),
    }


def replay():
    predictions = json.loads((HERE / "predicted.json").read_bytes())
    scans = json.loads((HERE / "syft.json").read_bytes())
    if scans["syft_versions"] != list(VERSIONS) or not predictions["overrides"]:
        raise ValueError("Unexpected scanner versions or prediction metadata")
    rows = []
    for target in TARGETS:
        record = json.loads((HERE / "observed" / f"npm-{target}.json").read_bytes())
        if record["host"] != target or record["overrides"]:
            raise ValueError(f"Expected native {target} evidence")
        for key in ("node", "npm"):
            if record[key] != predictions[key]:
                raise ValueError(f"Unexpected {key} version for {target}")
        actual = record["graphs"][target]
        if sorted(actual) != sorted(ROOTS) or actual != predictions["graphs"][target]:
            raise ValueError(f"Native and predicted graphs differ on {target}")
        for name in ROOTS:
            lock = (HERE / "locks" / name / "package-lock.json").read_bytes()
            if hashlib.sha256(lock).hexdigest() != actual[name]["lock_sha256"]:
                raise ValueError(f"Changed lock for {name}")
            result = compare(scans["graphs"][name], actual[name])
            rows.append({"target": target, "root": actual[name]["root"], **result})
    stream = io.StringIO()
    writer = csv.DictWriter(stream, fieldnames=rows[0], lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode()


if __name__ == "__main__":
    from pathlib import Path

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--syft", type=Path, nargs=2, metavar=VERSIONS)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.syft:
        data = (json.dumps(collect(args.syft), indent=1, sort_keys=True) + "\n").encode()
        path = HERE / "syft.json"
        if args.check:
            if path.read_bytes() != data:
                raise SystemExit("The Syft extracts changed")
        else:
            path.write_bytes(data)
    report = HERE / "comparisons.csv"
    result = replay()
    if args.check:
        if report.read_bytes() != result:
            raise SystemExit("Comparison replay differs")
    else:
        report.write_bytes(result)
    print("Verified 15 native npm graphs against the three Mac predictions and both lock scans.")
