# Does a cross-platform lockfile change BEAR’s answer?

**PyPI pilot · 8 projects · CPython 3.13.5 · Collected 14 December 2026**

Three projects selected different packages across operating systems. Only **pytest
9.2.0** changed the answer to the question “Does this well-scored project have a
dependency with a known score below 5?” The Windows result was **yes**. The Linux
and macOS results were **indeterminate**.

This independent study builds on [BEAR issue #94](https://github.com/ossf/wg-bear/issues/94).
That pilot compared sources of security data on a fixed graph. Here, each comparison
keeps the evidence fixed and changes which dependencies the target selects.

## Why pytest changed

[pytest’s release manifest](https://github.com/pytest-dev/pytest/blob/9.2.0/pyproject.toml#L49-L57)
requires Colorama only when `sys_platform == 'win32'`. Colorama 0.4.6 maps to a
repository with a 4.1 score in both saved sources. The four other packages are
iniconfig, packaging, pluggy and Pygments. Iniconfig has no score in either source.

| pytest 9.2.0 | Dependencies | Known below 5 | Missing scores | Conclusion |
| --- | ---: | ---: | ---: | --- |
| Universal inventory | 5 | 1 | 1 | Observed |
| Windows x86-64 | 5 | 1 | 1 | Observed |
| Linux x86-64 | 4 | 0 | 1 | Indeterminate |
| macOS arm64 | 4 | 0 | 1 | Indeterminate |

A universal inventory correctly includes packages required on any supported
platform. Using it to describe one deployment can attribute a dependency to a
target that excludes it. The missing score prevents a conclusion that all four
remaining dependencies clear the cutoff.

## What changed across the eight projects?

Each number counts unique dependency versions reachable from a root, excluding
the root itself. The universal and Windows sets were identical across this sample.
Linux and macOS also agreed. This equality is specific to these releases.

| Project | Universal / Windows | Linux / macOS | Difference |
| --- | ---: | ---: | --- |
| pytest 9.2.0 | 5 | 4 | Colorama only on Windows |
| Django 6.1.4 | 3 | 2 | [tzdata only on Windows](https://github.com/django/django/blob/6.1.4/pyproject.toml) |
| Requests 2.34.2 | 4 | 4 | Same |
| Celery 5.7.0 | 15 | 14 | Both Kombu and tzlocal select tzdata on Windows |
| FastAPI 0.168.0 | 10 | 10 | Same |
| Flask 3.1.3 | 6 | 6 | Same |
| HTTPX 0.29.0 | 6 | 6 | Same |
| SQLAlchemy 2.1.10 | 1 | 1 | Same |

Celery illustrates why counting removed links can exaggerate the effect.
Two links disappear, but both lead to the same package version. Across all
roots, filtering for Linux removed four links and three root-dependency pairs,
involving only two distinct package versions. See the [edge changes](results/removed-edges.csv).

### How much does the scoring rule matter?

We used the comparison rules from [the published pilot](https://github.com/Anuragkumar-687/guac-inherited-risk/blob/ab92d22a4bc3d4681ee09670097ea631bde297cd/results/report.md).
A root qualifies at 7 or higher. A dependency counts as low strictly below
the selected cutoff. Each cell shows **roots with an observed low score /
eligible roots**. Roots with missing scores remain in the raw data. Missing
root scores exclude them from this ratio.

| Frozen Scorecard source | Cutoff | Universal / Windows | Linux / macOS |
| --- | ---: | ---: | ---: |
| GUAC export | < 4 | 0/3 | 0/3 |
| **GUAC export** | **< 5** | **1/3** | **0/3** |
| GUAC export | < 6 | 2/3 | 1/3 |
| Direct API export | < 4 | 1/4 | 1/4 |
| **Direct API export** | **< 5** | **2/4** | **1/4** |
| Direct API export | < 6 | 3/4 | 3/4 |

- **At 5**, pytest is the only change under both sources. Flask and Requests
  are indeterminate throughout. Celery qualifies only in the direct export
  (7.1 versus 6.9) and has other low-scoring dependencies on every platform.
- **At 4**, Colorama's 4.1 is above the cutoff. **At 6**, Pygments also counts
  as low in the direct export (5.2), so filtering Colorama cannot change that
  result. The GUAC export scores Pygments at 6.2.
- The first three projects were chosen to investigate the example and its
  controls. **None of the five follow-up projects changed classification**
  at the primary cutoff. Only one follow-up root qualified under GUAC and two
  qualified under the direct export. This small, deliberately chosen sample
  cannot establish the frequency of the effect on PyPI.

[Paired results](results/paired.csv) show the same eligible root across targets.
[Totals](results/totals.csv) separate the initial and follow-up groups.
[All observations](results/observations.csv) include ineligible roots, missing
data, low-scoring packages and exact-version OSV coverage.

## Method and evidence

1. **Freeze versions.** For each of the eight PyPI projects from #94, create a
   separate [lockfile](locks/) for CPython 3.13.5, with a PyPI cutoff of
   2026-12-14 00:00 UTC. Use the package's default requirements, no requested extras
   or development groups. Each project has one new lock shared across targets.
2. **Change only the target.** Use [uv tree](https://docs.astral.sh/uv/reference/cli/#uv-tree)
   in frozen mode for a universal view and three platform views. Start traversal
   at the real package. Exclude the synthetic workspace, visit shared children
   once and measure shortest-path depth. Linux and Windows share the CPU
   architecture. macOS also changes architecture. Every removed edge here
   has the Windows condition.
3. **Check graph fidelity.** Syft 1.57.2 matched all eight universal inventories
   and all 67 package edges summed across roots after removing wrapper and file
   nodes. Seven graphs matched the explicit package edges in #94. The extra
   FastAPI edge in #94 is consistent with [Starlette 1.10.0’s requirement](https://pypi.org/pypi/starlette/1.10.0/json)
   for typing-extensions below Python 3.13. Another path still selects that package.
   This baseline difference is excluded from the platform effect. See the
   [audit](results/audit.json).
4. **Hold evidence fixed.** Use the package-to-repository mapping from #94 and
   analyze its two time-stamped Scorecard sources separately. A known low score
   establishes an observed result. Otherwise any missing score makes the result
   indeterminate. A fully scored graph with no low score is labeled “none observed”.
   Scorecard measures repository practices. It cannot establish whether a package
   is exploitable. The saved direct OSV results covered all 41 unique dependency
   versions and contained no advisory matches. No fresh security scan was performed.
5. **Cross-check the targets.** Constrained, wheel-only pip dry runs on macOS
   arm64 matched all eight projected package sets. The [December 29 follow-up](README.md)
   checked the same package sets on native Windows and Linux. The 24 target-specific CycloneDX 1.6 documents passed schema
   checks and local package and edge comparisons. The
   [subsequent live GUAC test](README.md) verified these documents alongside
   the 135 follow-up exports.

### Recommendation for BEAR

Save the universal inventory, target triple, Python
version, lock hash, missing-score count and conditional edges alongside each
result. Report target-specific counts before combining them.

## Reproduce the study

From this directory, Python 3.11 or newer is enough to replay the saved data
without network access or third-party packages.

```sh
python3 study.py --check
python3 -m unittest -v
python3 study.py --check --sboms .scratch/sboms
```

The first command verifies the input lock hashes and compares recomputed results
byte for byte. The third checks the CSV and JSON results and writes the
24 derived SBOMs. The original Syft inventories remain separate.

### Optional data collection

Use CPython 3.13.5, uv 0.13.15 and Syft 1.57.2 on PATH. The uv JSON interface
is experimental, so the capture checks tool versions. Run in a separate copy
to preserve the saved research inputs.

```sh
python3 capture.py
python3 study.py --check
```

- `capture.py` rebuilds [graphs.json](evidence/graphs.json) from the frozen
  locks and Syft. Add `--reference` to rebuild [reference.json](evidence/reference.json)
  from three checksum-verified upstream files. The first download requires network access.
- `python3 check_native.py` runs pip on the current supported host and saves
  its selected versions. It can download wheels and metadata without installing
  the packages. The [macOS evidence](evidence/pip-macos.json) used pip 25.1.1.
- `python3 validate_sboms.py .scratch/sboms` checks the exported files.
  Optional dependencies used for this step were jsonschema 4.25.0 and referencing
  0.37.0. The first run downloads and verifies the [CycloneDX 1.6 schemas](https://github.com/CycloneDX/specification/tree/1.6/schema).
- The original locks were built in each manifest directory with
  `uv lock --no-config --python 3.13.5 --no-build --exclude-newer 2026-12-14T00:00:00Z --default-index https://pypi.org/simple`.
  Replay uses the saved lockfiles directly.

### Attribution

The comparison uses a reduced PyPI extract from Anuragkumar-687’s
[guac-inherited-risk snapshot at ab92d22](https://github.com/Anuragkumar-687/guac-inherited-risk/tree/ab92d22a4bc3d4681ee09670097ea631bde297cd/results)
([Apache-2.0](https://github.com/Anuragkumar-687/guac-inherited-risk/blob/ab92d22a4bc3d4681ee09670097ea631bde297cd/LICENSE)).
The extract keeps root versions, explicit package edges, repository associations,
dated aggregate scores and public OSV matches. The lockfiles, platform comparisons
and derived SBOMs were generated for this independent experiment.
