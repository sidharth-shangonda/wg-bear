# How one missing Scorecard changed the counts

**29 December 2026 · 53 PyPI projects · CPython 3.13.5**

Two Scorecard lookups for the same [mccabe commit](https://github.com/PyCQA/mccabe/commit/7f9921b7c4eef88d3926b94d8b52f732255833db)
returned a November 30 score of 4.5. The original canonical URL had returned
HTTP 404. Including that score narrowed the Windows difference from seven to
six projects. The locks, target selections and mapping rules stayed fixed.

Each count is the number of projects that use at least one repository with
an observed Scorecard below 5 and at least two users in the same view.

| View | [Original](README.md) | With mccabe | Newly counted |
| --- | ---: | ---: | --- |
| Universal lock | 13 | 14 | Flake8 |
| Windows x64 | 13 | 14 | Flake8 |
| Linux x64 | 6 | 8 | Flake8 and Pylint |
| macOS arm64 | 6 | 8 | Flake8 and Pylint |

Flake8 and Pylint both select mccabe 0.7.0 on every platform. On Windows,
Pylint already counted through Colorama. On Linux and macOS it gained its
first qualifying repository. Each project counts once.

Four mapped shared repositories still have no confirmed score. Giving each
one the same status across all targets leaves 16 combinations. In every
combination, Windows has three to six more qualifying projects than each
other target. At a cutoff below 4 the observed counts are four on each
target. Unmapped versions remain outside these bounds. Scorecard measures
repository practices and does not establish that a package is vulnerable.

## What changed in the lookup

[Scorecard webapp issue 1087](https://github.com/ossf/scorecard-webapp/issues/1087)
prompted a check of the five unknown repositories and Colorama as a control.
The check used each canonical GitHub spelling at the usual URL and at two
distinct URLs with a timestamp query parameter. Four repositories still
returned 404, so the check tried four more timestamp URLs for each. The [34 recorded
responses](recheck.jsonl) include UTC request times, cache headers, HTTP
status, a digest of each response body and the score fields used here.

The plain mccabe URL returned 404 with an Age header of 408438 seconds.
Both variants returned HTTP 200 with age zero and identical body digests.
Colorama returned 4.1 on all three requests. This shows a response difference.
It cannot isolate the cause or establish that the other scores do not exist.

Only agreeing results for the same canonical repository, commit, date and
score from at least two distinct timestamp URLs qualify here. The score
date must fall within the original November 9 to December 28 window. The
2022 lowercase mccabe record remains excluded. The other scores and the
frozen GUAC analysis remain unchanged.

## Reproduce offline

From `research/platform-scope`, run the following with Python 3.11 or later.
The [replay](recheck.py) keeps the original records intact. The tests also
check that all 16 outcomes equal the corresponding rows in the original
[32 scenarios](paired.csv).

```sh
python3 -m shared.recheck
python3 -m unittest -v test_score_recheck
```

Codex assisted with data collection, analysis, implementation and writing.
