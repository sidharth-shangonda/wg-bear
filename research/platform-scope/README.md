# Which dependencies belong to this deployment?

**Independent study for BEAR · 53 PyPI projects · CPython 3.13.5 · updated 29 December 2026**

**[New analysis of shared dependencies](shared/README.md)** ·
**[Scorecard recheck](shared/RECHECK.md)** ·
**[Native npm results](native/README.md)** ·
**[OpenSSF PR #127](https://github.com/ossf/wg-bear/pull/127)**

The [Scorecard recheck](shared/RECHECK.md) recovered one missing score.
With that result included, 14 of 53 projects on Windows and eight on each
other platform use a shared repository scoring below 5.
The original analysis below keeps the initial data for comparison.

The target changes which low-scoring repository appears most often.
Seven projects select Colorama on Windows. Only tox selects it on Linux and
macOS. Counting a repository as shared when at least two roots use it, 13
projects reach a shared repository scoring below 5 on Windows and six on each
other target. With the five missing scores varied consistently across platforms,
the difference ranges from three to seven projects. A cutoff below 4 removes
that difference. The [sensitivity analysis](shared/README.md) uses a separate
December 29 collection of release URLs and repository scores.

## Why document scope matters

Keep each platform’s software bill of materials (SBOM) separate when calculating
inherited risk. In a live GUAC and PostgreSQL test, all **159 documents** retained
their original package sets and explicit dependency links. When we deliberately
combined the three platforms for each project, **21 documents gained 66 package
entries** in total. Four more documents kept the same packages but gained a
shorter path to one dependency.

For example, pytest 9.2.0 requires Colorama on Windows. After pooling, the Linux
and macOS results both acquired Colorama and its 4.1 Scorecard rating. Neither
target selected it. Iniconfig lacked a rating, so the correct Linux and macOS
conclusion was **indeterminate**.

For pandas 3.1.2, pooling preserved the package count but changed the shortest
path to tzdata. On Linux, pandas reaches tzdata through python-dateutil. The
Windows graph adds a direct link. Pooling makes tzdata appear one step away
on Linux when it actually takes two.

## Check the results offline

From the repository root, use Python 3.11 or newer. These checks use only the
standard library and the saved inputs. The [reproduction guide](REPRODUCE.md)
also covers live ingestion and recollecting the data.

```sh
cd research/platform-scope
python3 study.py --check
python3 study.py --extension --check
python3 check_guac.py
python3 -m unittest -v
```

## What a BEAR analysis should keep

1. Store the root package and version, target, interpreter, lock hash and document
   digest. A package version alone can occur in several deployment contexts.
2. Query the relationships included in one GUAC `HasSBOM` record. Verify its
   digest and origin, including when it contains no dependencies. Use `DIRECT`
   links between **all** parent and child packages to calculate shortest paths.
3. Record which roots qualify under each score source and which dependencies
   lack scores. Report how many results survive when both sources must agree on
   root eligibility.

[Original eight-project pilot](PILOT.md) · [New observations](extension/results/observations.csv) ·
[Paired classifications](extension/results/paired.csv) · [GUAC results per document](guac/alphabetical.csv)

## Follow-up across 45 additional projects

We used the PyPI portion of [the larger sample published in BEAR #94](https://github.com/ossf/wg-bear/issues/94#issuecomment-7658389751).
Of 50 candidates, the source resolved 48. It omitted Odoo and Sphinx. We removed
HTTPX, pytest and Requests because they were already in our first eight, leaving
**45 new projects**. A project may still depend on another project in the study.
This is a targeted sample of widely depended-on projects, so the rates apply to
these releases only.

Each project uses one [frozen lockfile](extension/locks/) across all views.
The universal view includes every reachable dependency across supported
targets. Each platform view retains only the dependencies for that target.
We pinned Python 3.13.5 and used a PyPI cutoff of 14 December 2026 at 00:00 UTC,
with default requirements and no user-requested extras. A dependency can still
request extras of its own. The counts below exclude the root. All other 36 new
projects had identical links across these views.

| New projects with changed links | Universal | Linux x64 | Windows x64 | macOS arm64 |
| --- | ---: | ---: | ---: | ---: |
| build 1.6.1 | 3 | 2 | 3 | 2 |
| pandas 3.1.2 | 3 | 3 | 3 | 3 |
| Pylint 4.2.0 | 8 | 7 | 8 | 7 |
| pytest-cov 7.1.0 | 7 | 6 | 7 | 6 |
| seaborn 0.13.2 | 12 | 12 | 12 | 12 |
| sphinx-rtd-theme 3.1.0 | 24 | 23 | 24 | 23 |
| torch 2.15.0 | 28 | 28 | 9 | 9 |
| tqdm 4.70.1 | 1 | 0 | 1 | 0 |
| Twine 7.0.0 | 27 | 26 | 22 | 21 |

- **Seven** projects changed package sets. In two others, pandas and seaborn,
  a conditional pandas → tzdata link disappeared but python-dateutil still
  required tzdata. The [removed links](extension/results/removed-edges.csv)
  distinguish an absent package from a missing edge.
- Torch selected 19 additional packages on Linux. Even though several CUDA
  features request the same package, each version counts once. These are
  target comparisons. The macOS target also changes CPU architecture.
- Syft matched all 236 universal links across the new locks. Five graphs
  differed from #94’s saved reference, as shown in the [audit](extension/results/audit.json).
  The platform comparisons use each new lock as its own baseline.

## Scorecard results for the 45 additional projects

Following the pilot’s Scorecard cutoffs, the root must score at least 7 and
a known dependency must score strictly below 5. We measure repository practices.
A score cannot establish exploitability. Exact-version OSV coverage is reported
separately. Of 133 distinct dependency versions in the new universal graphs,
the frozen OSV extract covered 132 with no matches. Filelock 4.5.3 lacked a record.

| Frozen score source | Eligible roots | Universal | Windows | Linux | macOS |
| --- | ---: | ---: | ---: | ---: | ---: |
| GUAC export | 16 | 7 | 7 | 6 | 6 |
| Direct API export | 16 | 7 | 7 | 6 | 6 |
| GUAC export, shared eligibility | 13 | 6 | 6 | 6 | 6 |
| Direct API export, shared eligibility | 13 | 5 | 5 | 5 | 5 |

Each target column counts qualifying roots with at least one observed low score.
All qualifying roots stay in the denominator, including those with zero
dependencies or incomplete coverage. [Totals](extension/results/totals.csv)
give separate counts for missing scores and sensitivity to cutoffs of 4 and 6.

**The identical first two rows hide different projects.**

- [tqdm](https://pypi.org/pypi/tqdm/4.70.1/json) qualified only in the GUAC
  export (7.1 versus 5.9). Colorama was its sole Windows dependency. Its Linux
  and macOS dependency sets were empty.
- [build](https://pypi.org/pypi/build/1.6.1/json) qualified only in the direct
  export (7.3 versus 6.8). Without Colorama, its result became indeterminate
  because pyproject-hooks lacked a score.
- **None of the 13 roots qualifying in both sources changed classification**
  under either source across targets. There is evidence of platform-dependent
  graph differences. This sample offers limited evidence for a consistent
  change in the score-based classification.

## Live GUAC test across all 53 projects

We ingested each platform as a separate CycloneDX 1.6 document in a shared
database. We compared the SBOM digest, root, package versions and explicit edges
against the GraphQL export for that origin. We also queried all `DIRECT` links
and confirmed that grouping them by origin recovered the same links. Totals
below count occurrences across documents. The two runs used fresh databases.

| Test | Root first, then alphabetical | Root first, then by depth |
| --- | ---: | ---: |
| Documents matching all four checks | 159/159 | 159/159 |
| Package occurrences including roots | 834 | 834 |
| Explicit links preserved | 821/821 | 821/821 |
| Additional INDIRECT records | 295 | 318 |
| Additional UNKNOWN records | 154 | 0 |

Only the order of the dependency rows was allowed to change. It changed in 45
files. The 154 UNKNOWN records appeared in 36 documents. This reproduces
[hharshhsaini’s report in BEAR #56](https://github.com/ossf/wg-bear/issues/56)
on real package graphs. [GUAC PR #3361](https://github.com/guacsec/guac/pull/3361)
addresses that behavior. We tested the v1.1.0 parser, without that patch.

Two separate analysis errors can affect an otherwise successful ingestion.

- **Combining documents.** Pooling each root’s three sets of explicit links
  added 66 package occurrences to 21 documents across 10 projects. The extra
  entries included 19 packages each for the Windows and macOS torch graphs.
  In four other documents, the distance to tzdata decreased by one. GUAC
  retained enough information to avoid these errors.
- **Treating all relationship types as direct.** This shortened 236 package
  paths across 53 documents under either ordering. For example, boto3 →
  botocore → python-dateutil → six has three steps. Including the transitive
  shortcut makes six look one step away. Sorting alone cannot correct this.

[Reproduction instructions](REPRODUCE.md) · [Alphabetical run](guac/alphabetical.json) ·
[Depth-ordered run](guac/depth.json) · [Depth-ordered counts](guac/depth.csv)

## Validation and provenance

All 159 projections matched a separate evaluation of the locked markers and
an independent traversal of requirements from 253 PyPI wheel metadata files.
The [wheel inventory](wheel-metadata.csv) lists each selection and metadata digest.
All 159 projected package sets also matched native wheel-only pip dry runs.
The [Ubuntu 24.04](https://github.com/sidharth-shangonda/wg-bear/actions/runs/52459204530/job/162283735799)
and [Windows Server 2025](https://github.com/sidharth-shangonda/wg-bear/actions/runs/52459204530/job/162283736249)
checks ran on GitHub-hosted x64 runners. The macOS arm64 checks ran locally.
These native checks verify package selection. The independent wheel metadata
and GUAC checks above address edges. No measured Python project was installed
or executed by the dry runs.

The [extension extract](extension/evidence/reference.json) uses the pinned
[Top 50 snapshot](https://github.com/Anuragkumar-687/guac-inherited-risk/tree/ab92d22a4bc3d4681ee09670097ea631bde297cd/results-top50)
by Anuragkumar-687, distributed under [Apache-2.0](https://github.com/Anuragkumar-687/guac-inherited-risk/blob/ab92d22a4bc3d4681ee09670097ea631bde297cd/LICENSE).
The original package-to-repository associations and dated scores were held
fixed within each cohort. The live ingestion tested graph fidelity with
enrichment disabled. It did not refresh the scores, validate source mappings
or perform a new vulnerability scan.

Codex assisted with implementation, validation and preparation of this report.
