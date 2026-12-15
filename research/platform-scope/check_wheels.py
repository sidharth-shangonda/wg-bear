"""Compare locked platform graphs to PyPI wheel metadata for CPython 3.13.5."""

import argparse
import hashlib
import tomllib
from email.parser import BytesHeaderParser
from functools import lru_cache
from urllib.request import urlopen

from packaging import tags
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name, parse_wheel_filename

from check_markers import environment
from study import HERE, TARGETS, read, table

CACHE = HERE / ".scratch" / "metadata"
REPORT = HERE / "wheel-metadata.csv"


@lru_cache
def priority(target):
    if target == "linux":
        platforms = []
        for n in range(39, 4, -1):
            platforms.append(f"manylinux_2_{n}_x86_64")
            if n in (17, 12, 5):
                platforms.append("manylinux" + {17: "2014", 12: "2010", 5: "1"}[n] + "_x86_64")
        platforms.append("linux_x86_64")
    elif target == "windows":
        platforms = ["win_amd64"]
    else:
        platforms = list(tags.mac_platforms((15, 0), "arm64"))
    options = [
        *tags.cpython_tags((3, 13), abis=["cp313"], platforms=platforms),
        *tags.compatible_tags((3, 13), "cp313", platforms=platforms),
    ]
    return {tag: i for i, tag in reversed(list(enumerate(options)))}


def select(pkg, target):
    order = priority(target)
    candidates = []
    for wheel in pkg.get("wheels", []):
        url = wheel["url"]
        if not url.startswith("https://files.pythonhosted.org/"):
            raise ValueError("Expected a PyPI wheel")
        for tag in parse_wheel_filename(url.rsplit("/", 1)[1])[3]:
            if tag in order:
                candidates.append((order[tag], url))
    if not candidates:
        raise ValueError(f"No compatible wheel for {pkg['name']} on {target}")
    return min(candidates)[1]


@lru_cache
def metadata(url):
    file = CACHE / (url.rsplit("/", 1)[1] + ".metadata")
    if not file.exists():
        with urlopen(url + ".metadata", timeout=30) as r:
            raw = r.read()
        if not raw.startswith(b"Metadata-Version:"):
            raise ValueError("Missing wheel metadata")
        file.write_bytes(raw)
    raw = file.read_bytes()
    message = BytesHeaderParser().parsebytes(raw)
    return message, hashlib.sha256(raw).hexdigest()


def project(packages, name, target, receipts):
    def key(n):
        return n + "@" + packages[n]["version"]

    env = environment(target)
    edges = set()
    todo = [(name, "")]
    seen = set()
    while todo:
        parent, extra = todo.pop()
        if (parent, extra) in seen:
            continue
        seen.add((parent, extra))
        url = select(packages[parent], target)
        msg, digest = metadata(url)
        if (
            canonicalize_name(msg["Name"]) != parent
            or msg["Version"] != packages[parent]["version"]
        ):
            raise ValueError(f"Metadata identity mismatch for {parent}")
        if "3.13.5" not in SpecifierSet(msg.get("Requires-Python", "")):
            raise ValueError(f"Incompatible Python requirement for {parent}")
        receipts.add((target, key(parent), url.rsplit("/", 1)[1], digest))
        for raw in msg.get_all("Requires-Dist", []):
            req = Requirement(raw)
            if req.marker and not req.marker.evaluate({**env, "extra": extra}):
                continue
            child = canonicalize_name(req.name)
            if child not in packages or packages[child]["version"] not in req.specifier:
                raise ValueError(
                    f"Missing or incompatible dependency for {parent} on {target}: {req}"
                )
            edges.add(key(parent) + " -> " + key(child))
            todo.append((child, ""))
            todo.extend((child, x) for x in req.extras)
    return sorted(edges)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--record", action="store_true", help="Save selected wheel names and metadata digests"
    )
    args = parser.parse_args()
    CACHE.mkdir(exist_ok=True, parents=True)
    receipts = set()
    count = 0
    for base in (HERE, HERE / "extension"):
        for name, case in read("graphs.json", base)["cases"].items():
            lock = base / "locks" / name / "uv.lock"
            pkgs = {
                p["name"]: p for p in tomllib.loads(lock.read_text(encoding="utf-8"))["package"]
            }
            for target in TARGETS:
                edges = project(pkgs, name, target, receipts)
                if edges != case["targets"][target]:
                    raise ValueError(
                        f"Wheel mismatch for {name} on {target}: {set(edges) ^ set(case['targets'][target])}"
                    )
                count += 1
    rows = [
        dict(zip(["target", "package", "wheel", "metadata_sha256"], r)) for r in sorted(receipts)
    ]
    content = table(rows).encode()
    if args.record:
        REPORT.write_bytes(content)
    elif REPORT.read_bytes() != content:
        raise ValueError("Wheel selection or metadata changed")
    print(f"Matched {count} graphs using {len({r[2] for r in receipts})} wheel metadata files")


if __name__ == "__main__":
    main()
