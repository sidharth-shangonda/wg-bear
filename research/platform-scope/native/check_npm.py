"""Compare npm target overrides on macOS with installs on native runners."""

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "npm-sbom-check"))
from check import compare, installation  # noqa: E402

FLAGS = {
    "linux": ["--os=linux", "--cpu=x64", "--libc=glibc"],
    "windows": ["--os=win32", "--cpu=x64"],
    "macos": ["--os=darwin", "--cpu=arm64"],
}
HOSTS = {"linux-x64": "linux", "win32-x64": "windows", "darwin-arm64": "macos"}
ROOTS = ("express", "gulp", "react-dom", "rollup", "typescript")


def run(cmd, work):
    return subprocess.check_output(cmd, cwd=work, timeout=180, encoding="utf-8").strip()


def measure(name, flags):
    """Only the lock and manifest enter the throwaway installation directory."""
    folder = HERE / "locks" / name
    lock = (folder / "package-lock.json").read_bytes()
    for path, pkg in json.loads(lock)["packages"].items():
        if path and not (
            pkg.get("resolved", "").startswith("https://registry.npmjs.org/")
            and pkg.get("integrity", "").startswith("sha512-")
        ):
            raise ValueError(f"Unexpected registry or missing integrity at {path}")
    npm = shutil.which("npm")
    if not npm:
        raise ValueError("npm is required")
    with tempfile.TemporaryDirectory() as work:
        for file in ("package.json", "package-lock.json"):
            shutil.copyfile(folder / file, Path(work) / file)
        base = [npm, "--ignore-scripts", "--userconfig=" + os.devnull, "--no-audit", "--no-fund"]
        run([*base, "ci", "--omit=dev", "--include=optional", "--include=peer", *flags], work)
        rows = json.loads(run([*base, "query", "*", "--json"], work))
        bom = json.loads(
            run(
                [
                    *base,
                    "sbom",
                    "--sbom-format=cyclonedx",
                    "--omit=dev",
                    "--include=optional",
                    "--include=peer",
                ],
                work,
            )
        )
        if (Path(work) / "package-lock.json").read_bytes() != lock:
            raise ValueError(f"Changed lock for {name}")
    location = "node_modules/" + name
    root, nodes, links = installation(rows, location)
    control = compare(rows, bom, location)
    if not control["target_matches"] or control["outside_target_links"]:
        raise ValueError(f"npm CycloneDX control differed for {root}: {control}")
    # No absolute paths or registry metadata in the saved query extract.
    return {
        "root": root,
        "lock_sha256": hashlib.sha256(lock).hexdigest(),
        "packages": sorted(nodes - {root}),
        "edges": sorted(a + " -> " + b for a, b in links),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--predict", action="store_true", help="create macOS override predictions")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    host = HOSTS[run(["node", "-p", "process.platform+'-'+process.arch"], HERE)]
    if args.predict and host != "macos":
        parser.error("predictions use macOS arm64")
    if host == "linux" and platform.libc_ver()[0] != "glibc":
        parser.error("Linux comparison requires glibc")
    overrides = {"npm_config_" + name for name in ("os", "cpu", "libc", "platform", "arch")}
    if any(k.lower() in overrides for k in os.environ):
        parser.error("remove npm platform overrides from the environment")
    versions = [run([shutil.which(tool), "--version"], HERE) for tool in ("node", "npm")]
    if versions != ["v22.22.3", "10.9.8"]:
        parser.error(f"expected Node 22.22.3 and npm 10.9.8, got {versions}")
    actual = {}
    for target in FLAGS if args.predict else [host]:
        actual[target] = {}
        for name in ROOTS:
            result = measure(name, FLAGS[target] if args.predict else [])
            actual[target][name] = result
            print(
                target,
                result["root"],
                len(result["packages"]),
                "dependencies,",
                len(result["edges"]),
                "links, npm control matched",
                flush=True,
            )
    report = {
        "node": versions[0],
        "npm": versions[1],
        "host": host,
        "overrides": args.predict,
        "graphs": actual,
    }
    args.output.write_bytes((json.dumps(report, indent=1, sort_keys=True) + "\n").encode())
    if not args.predict:
        prediction = json.loads((HERE / "predicted.json").read_bytes())
        if not prediction["overrides"] or prediction["host"] != "macos":
            raise ValueError("Expected predictions made on macOS")
        for name, graph in actual[host].items():
            expected = prediction["graphs"][host][name]
            if graph != expected:
                for field in ("packages", "edges"):
                    print(
                        name,
                        field,
                        "only predicted",
                        sorted(set(expected[field]) - set(graph[field])),
                    )
                    print(
                        name, field, "only native", sorted(set(graph[field]) - set(expected[field]))
                    )
                raise SystemExit(f"{host} {name}: native installation differs from prediction")
        print("Exact package sets, directed links and lock hashes match for all five roots.")


if __name__ == "__main__":
    main()
