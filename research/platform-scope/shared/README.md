# Which low-scoring dependencies do projects share?

**BEAR question 3 · 53 PyPI projects · 29 December 2026**

**[Scorecard recheck](RECHECK.md)** · Two fresh requests recovered a score of
4.5 for mccabe. Including that result gives 14 projects on Windows and eight
each on Linux and macOS. The table below preserves the original snapshot.

Seven of the 53 projects select Colorama 0.4.6 on Windows. On Linux and macOS,
only tox selects it. This changes both the highest-ranked shared dependency
and the number of projects that depend on a shared, low-scoring repository.

| View | Repositories shared by ≥2 roots | Without a score | Scored below 5 | Roots using at least one of those below 5 |
| --- | ---: | ---: | ---: | ---: |
| Universal lock | 39 | 5 | 4 | 13/53 |
| Windows x64 | 37 | 5 | 4 | 13/53 |
| Linux x64 | 38 | 5 | 3 | 6/53 |
| macOS arm64 | 36 | 5 | 3 | 6/53 |

A root is one of the 53 projects under study. A dependency repository qualifies
as shared when at least two distinct roots can reach it **in the same view**.
Count each root once, even when two paths or versions lead to the same repository.
The primary cutoff is an OpenSSF Scorecard aggregate strictly below 5. This is
a measure of repository practices. It cannot establish vulnerability, runtime
use or exploitability. Question 3 includes all roots regardless of root score.

[All repository counts](reach.csv) · [Thresholds and cohorts](summary.csv) ·
[Missing-score scenarios](paired.csv) · [Dated sources](registry.json)

## Why seven roots change when six dependency paths disappear

[Colorama's repository](https://github.com/tartley/colorama) scored 4.1 in
the saved 30 November result. The following requirements explain its reach.

| Root on Windows | Where Colorama enters | Condition |
| --- | --- | --- |
| pytest | [pytest 9.2.0](https://pypi.org/pypi/pytest/9.2.0/json) | Windows |
| pytest-cov | through pytest 9.2.0 | Windows |
| build | [build 1.6.1](https://pypi.org/pypi/build/1.6.1/json) | Windows |
| Pylint | [Pylint 4.2.0](https://pypi.org/pypi/pylint/4.2.0/json) | Windows |
| sphinx-rtd-theme | through [Sphinx 9.2.0](https://pypi.org/pypi/sphinx/9.2.0/json) | Windows |
| tqdm | [tqdm 4.70.1](https://pypi.org/pypi/tqdm/4.70.1/json) | Windows |
| tox | [tox 4.68.3](https://pypi.org/pypi/tox/4.68.3/json) | unconditional |

On Linux and macOS, tox still has Colorama in its dependency tree. It is then
the only root using it, so the repository no longer qualifies as shared.
None of the seven roots uses another *observed* shared repository below 5.
The remaining leaders are six, mdurl and cycler, each reached by two roots.
The [wheel inventory](../wheel-metadata.csv) identifies the release metadata
used to check the environment markers.

## How robust is the difference?

- **Unknown scores.** The five unscored shared repositories are python-pathspec,
  mccabe, typing-inspection, distlib and iniconfig. Assign each one a single
  status, below 5 or otherwise, across all targets. Enumerating all 32 combinations
  gives **3–7 more roots on Windows** than on either other target. With every
  missing score below 5, the counts are 19 and 16. These bounds hold only for
  the mapped repositories. They do not account for unidentified repositories.
- **Cutoff.** At a cutoff below 4, Colorama no longer qualifies. Four roots
  remain on each target and the difference disappears. The direction of the
  primary result survives missing scores but depends on the threshold.
- **Sample choice.** Removing the eight original pilot roots leaves 45 projects.
  Ten Windows roots and four Linux or macOS roots meet the primary criterion.
  This check reduces dependence on the motivating pytest example. The sample
  is purposive, so these rates cannot estimate registry-wide prevalence.
- **Counting unit.** Counting exact package versions instead of repositories
  gives the same primary observed 13 and 6. There are 41 shared versions versus
  39 mapped shared repositories in the universal view. Two versions of
  python-dateutil, for example, point to one repository used by five roots.

## Evidence and reproduction

The analysis reuses the [frozen locks and target graphs](../README.md) for
CPython 3.13.5. For each platform it checks the explicit edges against the
corresponding GUAC document and the selected packages against native pip
dry runs. Neither step executes the measured projects. The original Q2 score
tables remain frozen. This Q3 analysis collected its own metadata and scores.

For each of 155 distinct reachable dependency versions, the collector reads
the exact PyPI release's project URLs. It accepts a single GitHub owner and
repository from project, source or homepage fields. It ignores sponsorship
and issue links. This mapped 132 versions to 130 repositories. The other
23 versions stay unresolved. A project URL suggests a mapping. It cannot
verify the source commit of a built wheel.

Only 39 mapped repositories had at least two roots anywhere in the universal
view. No target can add a dependency outside its lock. The collector queried
GitHub for the canonical capitalization of each name and used that spelling
with the [OpenSSF Scorecard API](https://api.securityscorecards.dev/).
There were 34 results dated 9 November through 28 December 2026. In the
[case comparison](registry.json), lowercase Pillow returned 404 while the
canonical spelling returned 6.9. For mccabe the canonical URL returned 404
and the lowercase URL returned a 2022 score. The latter stays out of this
analysis. A 404 remains unknown. Other HTTP failures stop collection.

From `research/platform-scope`, the following uses the standard library
and saved evidence.

```sh
python3 check_guac.py
python3 shared/replay.py --check
python3 -m unittest -v
```

To collect a **new** snapshot in a separate location, run
`python3 collect_shared.py .scratch/new-snapshot.json --cache .scratch/new-responses`.
Reusing the cache resumes that collection. Use a fresh cache for a new date.
The public GitHub API can rate-limit requests. A changed response should be
reviewed before replacing the frozen extract.

Codex assisted with data collection, implementation, testing and writing.
