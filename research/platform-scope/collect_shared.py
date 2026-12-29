"""Collect public release metadata and Scorecards for the shared-dependency study."""

import argparse
import hashlib
import json
import re
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

import study

CACHE = study.HERE / ".scratch" / "responses"
PROJECT_LABELS = {
    "home",
    "homepage",
    "source",
    "source code",
    "repository",
    "code",
    "github",
    "github: repo",
}


def fetch(url, kind):
    source = CACHE / kind / (hashlib.sha256(url.encode()).hexdigest() + ".json")
    source.parent.mkdir(parents=True, exist_ok=True)
    if source.exists():
        return json.loads(source.read_bytes())
    req = Request(url, headers={"User-Agent": "sidharth-shangonda/wg-bear (platform research)"})
    for attempt in range(3):
        time.sleep(0.4 if kind == "pypi" else 1)
        try:
            with urlopen(req, timeout=20) as response:
                data = json.load(response)
            break
        except HTTPError as exc:
            if exc.code == 404:
                data = None
                break
            if exc.code not in (429, 500, 502, 503, 504) or attempt == 2:
                raise
            time.sleep(max(2**attempt, int(exc.headers.get("Retry-After", "0"))))
        except (URLError, TimeoutError):
            if attempt == 2:
                raise
            time.sleep(2**attempt)
    source.write_bytes(json.dumps(data).encode())
    return data


def candidates(urls):
    """Keep exact GitHub project URLs only. Never follow URLs supplied by packages."""
    repos = set()
    for label, url in urls.items():
        if label.lower().strip() not in PROJECT_LABELS:
            continue
        parsed = urlsplit(url)
        if parsed.scheme not in ("https", "http") or parsed.hostname != "github.com":
            continue
        path = parsed.path.strip("/").removesuffix(".git")
        if path.lower().startswith(("sponsors/", "orgs/")):
            continue
        if re.fullmatch(r"[\w.-]+/[\w.-]+", path, flags=re.ASCII):
            repos.add("github.com/" + path.lower())
    return sorted(repos)


def project(package):
    name, version = package.rsplit("@", 1)
    data = fetch(f"https://pypi.org/pypi/{quote(name)}/{quote(version)}/json", "pypi")
    if data is None:
        return None
    info = data["info"]
    if re.sub(r"[-_.]+", "-", info["name"].lower()) != name or info["version"] != version:
        raise ValueError("Release identity changed for " + package)
    return candidates(info["project_urls"] or {})


def card(repo):
    if not re.fullmatch(r"github\.com/[\w.-]+/[\w.-]+", repo, flags=re.ASCII):
        raise ValueError(repo)
    data = fetch("https://api.securityscorecards.dev/projects/" + repo, "cards")
    if data is None:
        return None
    if data["repo"]["name"].lower() != repo.lower():
        raise ValueError(f"Scorecard returned a different repository for {repo}")
    return {
        "score": data["score"],
        "date": data["date"],
        "commit": data["repo"]["commit"],
        "repository": data["repo"]["name"],
    }


def main():
    global CACHE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--cache", type=Path, help="Directory for resuming the same collection")
    args = parser.parse_args()
    CACHE = args.cache or study.HERE / ".scratch" / ("responses-" + args.destination.stem)

    if args.destination.exists():
        parser.error("Use a new file to preserve the frozen extract")
    users = defaultdict(set)
    for base in (study.HERE, study.HERE / "extension"):
        graphs, _ = study.render(base)
        for c in graphs["cases"].values():
            for pkg in study.depths(c["root"], c["universal"]).keys() - {c["root"]}:
                users[pkg].add(c["root"])
    release, repos = {}, defaultdict(set)
    for i, pkg in enumerate(sorted(users), 1):
        found = release[pkg] = project(pkg)
        if found and len(found) == 1:
            repos[found[0]].update(users[pkg])
        if i % 20 == 0:
            print(i, "of", len(users), "PyPI releases", flush=True)
    print(len(users), "releases;", len(repos), "mapped repositories", flush=True)
    cards, casing = {}, {}
    for repo in sorted(repos):
        if len(repos[repo]) > 1:
            project_data = fetch(
                "https://api.github.com/repos/" + repo.removeprefix("github.com/"), "repos"
            )
            if not project_data:
                cards[repo] = None
                continue
            canonical = "github.com/" + project_data["full_name"]
            if canonical.lower() != repo:
                raise ValueError(f"Review moved repository {repo} -> {canonical}")
            cards[repo] = card(canonical)
            if canonical != repo:
                casing[repo] = {"canonical": canonical, "lowercase_result": card(repo)}
            print(canonical, cards[repo] and cards[repo]["score"], flush=True)
    output = {
        "assembled_utc": str(datetime.now(timezone.utc).date()),
        "candidates": release,
        "scorecards": cards,
        "case_checks": casing,
    }
    args.destination.write_bytes((json.dumps(output, indent=2, sort_keys=True) + "\n").encode())


if __name__ == "__main__":
    main()
