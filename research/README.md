# Platform-specific dependency analysis for BEAR

**Independent research by Sidharth Shangonda · 29 December 2026**

[Shared dependencies across 53 PyPI projects](platform-scope/shared/) ·
[Scorecard recheck](platform-scope/shared/RECHECK.md) ·
[Native npm comparisons](platform-scope/native/) ·
[GUAC validation](platform-scope/) ·
[OpenSSF PR #127](https://github.com/ossf/wg-bear/pull/127)

## Two examples reviewers can check

1. **Which projects share a low-scoring dependency?** Seven projects select
   Colorama on Windows. Only tox selects it on Linux and macOS. Keeping the
   same target for all roots changes which repositories qualify as shared.
   [See the paths, missing scores and cutoff sensitivity](platform-scope/shared/).
2. **Do equal link counts imply the same dependency graph?** On macOS,
   Gulp's Syft scan and npm installation each have 190 links between installed
   package versions. Only 188 match. Two missing optional links hide two extra
   version links. [Reproduce the example](npm-sbom-check/).

## Replay offline

From the repository root, use Python 3.11+ and the standard library.

```sh
(cd research/npm-sbom-check && python3 -m unittest -v)
cd research/platform-scope
python3 study.py --check
python3 study.py --extension --check
python3 check_guac.py
python3 shared/replay.py --check
python3 native/scan.py --check
python3 -m unittest -v
```

These commands read saved evidence. The [reproduction guide](platform-scope/REPRODUCE.md)
separates native package selection, scanner output and database ingestion.
These results describe the pinned samples. Scorecard measures repository
practices and cannot by itself establish a vulnerability.

Codex assisted with implementation, data collection, analysis and writing.
