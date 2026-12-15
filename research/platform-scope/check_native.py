"""Cross-check one real host with pip's dry-run resolver and locked constraints."""

import argparse
import json
import platform
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

from study import depths, read

HERE = Path(__file__).resolve().parent
TARGETS = {
    ("darwin", "arm64"): "macos",
    ("linux", "x86_64"): "linux",
    ("win32", "amd64"): "windows",
}


def check(lock):
    packages = tomllib.loads(lock.read_text(encoding="utf-8"))["package"]
    # A constraint limits the version, but does not request installation.
    pins = {p["name"]: p["version"] for p in packages if "registry" in p["source"]}
    if len(pins) != len(packages) - 1:
        raise ValueError("Expected one version per package and one virtual wrapper")
    name = lock.parent.name
    with tempfile.TemporaryDirectory() as tmp:
        constraints = Path(tmp) / "constraints.txt"
        report = Path(tmp) / "report.json"
        constraints.write_text("".join(f"{n}=={v}\n" for n, v in pins.items()))
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "--isolated",
                "--disable-pip-version-check",
                "install",
                "--dry-run",
                "--ignore-installed",
                "--only-binary=:all:",
                "--index-url",
                "https://pypi.org/simple",
                "--quiet",
                "--report",
                str(report),
                "-c",
                str(constraints),
                f"{name}=={pins[name]}",
            ],
            check=True,
            timeout=180,
        )
        data = json.loads(report.read_text(encoding="utf-8"))
    selected = []
    for item in data["install"]:
        meta = item["metadata"]
        key = re.sub(r"[-_.]+", "-", meta["name"].lower())
        selected.append(f"{key}@{meta['version']}")
    return data["pip_version"], sorted(selected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--extension", action="store_true", help="Run the additional PyPI projects")
    args = parser.parse_args()
    base = HERE / "extension" if args.extension else HERE
    host = TARGETS.get((sys.platform, platform.machine().lower()))
    if (
        not host
        or platform.python_version() != "3.13.5"
        or platform.python_implementation() != "CPython"
    ):
        sys.exit("Use CPython 3.13.5 on a supported native target.")
    checks = {}
    for name, case in read("graphs.json", base)["cases"].items():
        version, checks[name] = check(base / "locks" / name / "uv.lock")
        expected = sorted(depths(case["root"], case["targets"][host]))
        if expected != checks[name]:
            raise ValueError(
                f"{host} {name}: pip differs from uv by {set(expected) ^ set(checks[name])}"
            )
        print(name, len(checks[name]), "packages including root", flush=True)
    output = {
        "target": host,
        "python": platform.python_version(),
        "pip": version,
        "packages": checks,
    }
    (base / "evidence" / f"pip-{host}.json").write_bytes(
        (json.dumps(output, indent=2, sort_keys=True) + "\n").encode()
    )


if __name__ == "__main__":
    main()
