# Reproduce the platform study

Run the commands from `research/platform-scope`. The offline checks require
Python 3.11 or newer and the standard library. They leave saved results untouched.

```sh
python3 study.py --check
python3 study.py --extension --check
python3 check_guac.py
python3 shared/replay.py --check
python3 native/scan.py --check
python3 -m unittest -v
```

The first two commands hash the lockfiles, check native pip records and recreate
each cohort’s five result files in memory. The third reconstructs 159 CycloneDX
documents twice and compares their SHA-256 digests, package versions and
relationships to normalized GraphQL responses for both orderings. This replay
does not start a database. The next two commands verify the shared-repository
counts and the 15 npm comparisons against the saved inputs. See the
[Q3 data collection procedure](shared/README.md) and the
[native npm procedure](native/README.md) for live checks.

## Rebuild the measurements

Use a separate copy for data collection. These commands replace the relevant
evidence files. Run without `--extension` for the original eight projects and
with it for the 45 new projects. The collection uses CPython 3.13.5, uv 0.13.15
and Syft 1.57.2. The [original method](PILOT.md) documents the lock command.
The saved manifests and locks are the reproducible input. Index contents can
change even with a date cutoff.

```sh
python3 capture.py --reference
python3 capture.py --reference --extension
python3 study.py --check --sboms .scratch/sboms
python3 study.py --check --extension --sboms .scratch/sboms
```

The capture downloads the checksummed score and graph snapshots when missing.
Omit `--reference` to use the included extracts. Each uv graph is reconstructed
offline. Syft scans the lock directory. The target-specific CycloneDX exports
come from uv, with the actual package as the subject. Syft checks the universal
view separately.

The following optional checks use packaging 25.0, jsonschema 4.25.0 and
referencing 0.37.0. A first run of the wheel and schema checks needs network
access. The schema files are pinned by SHA-256.

```sh
python3 check_markers.py
python3 check_wheels.py
python3 validate_sboms.py .scratch/sboms
python3 validate_sboms.py --extension .scratch/sboms
```

The marker check traverses each TOML lock independently, including activated
extras. The wheel check selects compatible files from the locks, reads the PyPI
metadata sidecars and traverses `Requires-Dist` from the root. It checks active
version constraints, Python requirements, names and metadata digests. It models
Linux x86-64 with glibc 2.39, Windows AMD64 and macOS 15 arm64. This checks
declared dependencies. It cannot establish installability or runtime behavior.
The wheel binaries themselves are outside this metadata comparison.

## Cross-check on a real host

Use CPython 3.13.5 with pip 25.1.1. The script runs on the actual host, accepts
only wheels, ignores installed packages, constrains versions to the shared lock
and checks the entire selected set before writing a result. It may download
large files. No project dependency is installed.

```sh
python3 check_native.py
python3 check_native.py --extension
python3 study.py --check
python3 study.py --extension --check
```

The [native workflow](../../.github/workflows/native-platforms.yml) on the
research fork uses CPython 3.13.5 and pip 25.1.1. The saved results include
[Linux](evidence/pip-linux.json), [Windows](evidence/pip-windows.json) and
[macOS](evidence/pip-macos.json), plus the same three files under
[extension/evidence](extension/evidence/). The Linux and Windows artifacts
came from [run 52459204530](https://github.com/sidharth-shangonda/wg-bear/actions/runs/52459204530).
The local macOS repeat produced byte-identical results for both cohorts.
Use a separate copy for fresh collections. The matching graph fingerprints
require LF line endings, including on Windows.

## Repeat the live GUAC experiment

The experiment used the [GUAC v1.1.0 release](https://github.com/guacsec/guac/releases/tag/v1.1.0),
an unmodified `guacone` collector and the ent backend with PostgreSQL 16.2.
External enrichment was disabled. The GraphQL server was built from commit
`a399a54801bfbffc36bc8748dd97d2d2b3bea378` with Go 1.26.12. The local build
listens only on 127.0.0.1 and omits unused backend registrations. The
[CycloneDX parser](https://github.com/guacsec/guac/blob/v1.1.0/pkg/ingestor/parser/cyclonedx/parser_cyclonedx.go#L471-L538),
GraphQL queries and ent implementation were unchanged.

### With an existing isolated test service

Use a fresh, disposable GUAC instance on loopback for **each** command. In the
example, ports 8080 and 8081 represent different empty databases. Ingestion
writes data to these services and replaces the corresponding JSON and CSV
snapshots under `guac/` only after the comparison passes.

```sh
python3 check_guac.py --port 8080 --order alphabetical
python3 check_guac.py --port 8081 --order depth
python3 check_guac.py
```

The query uses `HasSBOM.includedDependencies` and checks all `DIRECT` rows
against a second `IsDependency` query grouped by origin. JSON stores normalized
records by filename. CSV records the effects of pooling three documents by
root and of using every relationship as a one-step link, independently.

### With the local Unix harness

[run_local.py](guac/run_local.py) runs both orders sequentially. It creates
temporary PostgreSQL clusters under /tmp with private Unix sockets, starts the
loopback GraphQL service, and shuts down both processes after each run.

```sh
python3 guac/run_local.py --tools .scratch/guac
```

The tools directory is ignored by Git. It must contain `guacone`,
`local-guacgql` and a PostgreSQL distribution with `initdb`, `postgres` and
`pg_isready` in `pgserver/pginstall/bin`. The macOS run used PostgreSQL binaries
bundled in the [pgserver 0.1.4 distribution](https://pypi.org/project/pgserver/0.1.4/).
For a fresh local server build, use a separate copy of the GUAC commit above.
In `cmd/guacgql/cmd/server.go`, change the server address from
`fmt.Sprintf(":%d", flags.port)` to `fmt.Sprintf("127.0.0.1:%d", flags.port)`.
Among the backend registration imports, retain only the ent backend. Build
from the GUAC source root and place the output in the tools directory.

```sh
go build -mod=readonly -ldflags="-X github.com/guacsec/guac/pkg/version.Version=v1.1.0-local" -o local-guacgql ./cmd/guacgql
```
