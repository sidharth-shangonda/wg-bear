"""Replay the December 29 Scorecard recheck without modifying the original sample."""

import csv
import io
import json
from collections import defaultdict
from datetime import datetime

from shared import replay

CONTROL = "github.com/tartley/colorama"


def recover(data, rows):
    """Require two distinct, agreeing URL variants for a previously unknown score."""
    original = data["scorecards"]
    selected = {key for key, card in original.items() if card is None} | {CONTROL}
    dates = [datetime.fromisoformat(c["date"]).date() for c in original.values() if c]
    records = defaultdict(dict)
    seen = set()
    for row in rows:
        key = row["requested"].lower()
        repo = data["case_checks"].get(key, {}).get("canonical", key)
        url = "https://api.securityscorecards.dev/projects/" + repo
        if key not in selected or row["requested"] != repo:
            raise ValueError("Unexpected repository")
        if row["round"] == 0:
            if row["url"] != url:
                raise ValueError("Expected the original URL")
        elif (
            not row["url"].startswith(url + "?t=")
            or not row["url"].removeprefix(url + "?t=").isdigit()
            or row["age"] != "0"
        ):
            raise ValueError("Expected a timestamp URL and age zero")
        if row["url"] in seen or row["round"] in records[key]:
            raise ValueError("Duplicate observation")
        seen.add(row["url"])
        card = row["card"]
        if row["status"] == 200 and card:
            if card["repository"] != repo or not 0 <= card["score"] <= 10:
                raise ValueError("Scorecard identity or score mismatch")
            if not min(dates) <= datetime.fromisoformat(card["date"]).date() <= max(dates):
                raise ValueError("Result outside the original score date range")
        elif row["status"] != 404 or card is not None:
            raise ValueError("Unexpected HTTP status or response")
        records[key][row["round"]] = card

    cards = original.copy()
    for key in selected:
        tests = records[key]
        if not {0, 1, 2}.issubset(tests):
            raise ValueError("Incomplete recheck")
        hits = [v for i, v in tests.items() if i and v]
        if key == CONTROL:
            if len(hits) < 2 or any(card != original[key] for card in tests.values()):
                raise ValueError("Colorama control changed")
        elif len(hits) >= 2 and all(hit == hits[0] for hit in hits):
            cards[key] = hits[0]
    return {**data, "scorecards": cards}


def counts(data):
    reports = replay.render(data)
    paired = [r for r in csv.DictReader(io.StringIO(reports["paired.csv"])) if r["cohort"] == "all"]
    users = defaultdict(set)
    for row in csv.DictReader(io.StringIO(reports["reach.csv"])):
        if int(row["n_roots"]) >= 2 and row["score"] != "unknown" and float(row["score"]) < 5:
            users[row["view"]].update(row["roots"].split())
    for view in replay.VIEWS:
        if len(users[view]) != int(paired[0][view]):
            raise ValueError("Root union disagrees with the paired scenario")
    return users, paired


def main():
    data = json.loads((replay.HERE / "registry.json").read_bytes())
    path = replay.HERE / "recheck.jsonl"
    updated = recover(data, [json.loads(line) for line in path.read_bytes().splitlines()])
    for repo, card in updated["scorecards"].items():
        if card != data["scorecards"][repo]:
            print(repo, card["score"], card["date"])
    before, _ = counts(data)
    after, scenarios = counts(updated)
    for view in replay.VIEWS:
        added = ", ".join(sorted(after[view] - before[view]))
        print(view, len(before[view]), "->", len(after[view]), "added", added)
    for other in ("linux", "macos"):
        gaps = [int(r["windows_minus_" + other]) for r in scenarios]
        print(
            "Windows minus",
            other,
            min(gaps),
            "to",
            max(gaps),
            "over",
            len(gaps),
            "assignments",
        )


if __name__ == "__main__":
    main()
