# M9 reproducible artifact workflow

Status: **M9 COMPLETE — AUTHOR ARTIFACT; STATISTICAL RUN INVALID**
Updated: 2026-08-13

## Completed M8 artifact

The authoritative completed experiment is retained at:

```text
benchmarks/confidential-segments/artifacts/m8_full_ba70399_20260810_clean1
```

It contains 292,320 raw system observations, both payload CSVs, generated TsFiles, the randomized
schedule, environment records and the complete runner log. The corrected strict analyzer produces
138,070 detailed dashboard rows. The experiment is complete but statistically invalid because only
2 of 4,176 B0/B0_REPEAT keys satisfy the frozen 1% noise envelope. This artifact therefore supports
an honest invalid-run result, not a G1/G2/G3 PASS claim.

## Default focused experiment entry point

From the repository root:

```bash
benchmarks/confidential-segments/run_m8_system.sh
```

The default `core` profile compares B0 and SECURE in three paired repetitions. It covers PLAIN,
TS_2DIFF, RLE and DICTIONARY; aligned/non-aligned pages; UNCOMPRESSED/SNAPPY; pagination, filters
and engine aggregations. It uses warm cache, one worker, ten measured queries and three warm-ups per
case. Before measurement it runs focused correctness tests and a short B0/B0_REPEAT noise
preflight. The resulting `compression.csv`, `query-throughput.csv` and `dashboard.md` report the
requested correctness, storage and query-throughput comparison without running the publication
matrix.

Storage generation is deterministic and completes before the timing gate. If the noise preflight
fails, the runner retains `compression.csv` and `storage.md`, exits nonzero and deliberately omits
query-throughput conclusions.

The runner refuses to append to an existing `system.csv`. Output defaults to a timestamped directory under
`benchmarks/confidential-segments/artifacts/` and contains:

- raw system and payload CSV;
- B0/final commit identities plus a SHA-256 identity of the dirty final tree;
- environment/JDK/JCE/CPU/NUMA/memory/filesystem manifest;
- randomized run schedule and every generated dataset SHA-256;
- machine-readable dashboard CSV and summary Markdown.

`M8_OUTPUT_DIR` selects a new output directory. `M8_VALUE_COUNT`, `M8_REPETITIONS`,
`M8_QUERIES_PER_WORKER`, `M8_WARMUP_QUERIES_PER_WORKER`, `M8_RANDOM_SEED` and
`M8_BOOTSTRAP_SAMPLES` are recorded overrides. A full run refuses fewer than ten repetitions; the
analyzer independently enforces the same floor and at least 1,000 bootstrap samples.

The historical publication matrix is now explicit opt-in:

```bash
M8_PROFILE=full \
M8_REAL_SENSOR_CSV=/home/tangyuxin/iotdb-homo/datasets/NAB-ea702d75cc2258d9d7dd35ca8e5e2539d71f3140/data/realKnownCause/machine_temperature_system_failure.csv \
  benchmarks/confidential-segments/run_m8_system.sh
```

The full profile requires a pre-provisioned local copy of the pinned real machine-temperature
series described in `REAL_SENSOR_DATASET.md`. The runner does not fetch or download the dataset: it
refuses to start without `M8_REAL_SENSOR_CSV`, then verifies that file's SHA-256, header and row
count before use. The smoke profile neither requires nor downloads it.

For a harness-only check, set `M8_PROFILE=smoke M8_REPETITIONS=1`. The runner retains raw evidence
and writes `Overall: NOT EVALUATED`; it deliberately does not invoke the acceptance analyzer below
the frozen ten-repeat minimum.

Before creating data or a B0 worktree, the runner executes the analyzer contract tests. The
acceptance analyzer requires the complete 4,176-key current full-profile cross product and emits
hard G1/G3 failures for frozen P0 dataset, direction, null/deletion, engine-aggregation or raw
observation requirements that are absent. A statistically clean subset therefore cannot be
mistaken for a complete artifact.

The runner creates a detached worktree at B0, copies only the reflection-safe benchmark source into
it, builds that tree, and removes the worktree on exit. B0 data and queries therefore execute B0
classes rather than the final artifact with a flag changed.

The final-tree SHA-256 enumerates tracked changes and all untracked files with an explicit root
pathspec. This is deliberate: local Git status settings must not be able to omit new source or
evidence files from the recorded artifact identity.

## Cold cache and privilege boundary

`drop_file_cache.c` compiles to a run-local helper. It accepts explicit dataset paths only and uses
`fsync` plus `POSIX_FADV_DONTNEED`; it never writes global kernel cache controls. A cold-cache run
fails if eviction fails. Warm-cache readers perform independent untimed warm-ups.

## Revised evaluation scope

```text
COVERAGE-GUIDED FUZZ: OUT OF SCOPE — NOT EVALUATED
INDEPENDENT HUMAN SECURITY REVIEW: OUT OF SCOPE — NOT EVALUATED
THIRD-PARTY REPRODUCTION: OUT OF SCOPE — NOT EVALUATED
G4 FINAL GATE: OUT OF SCOPE — NOT EVALUATED
```

The `CCDB-M8-G4-2` template and analyzer CLI option remain only for historical artifact
compatibility. They are not M8 inputs under the revised scope and cannot create G4 PASS. Existing
deterministic authentication, nonce, tamper, parser mutation and publication-barrier tests remain
mandatory preflight checks.

The command above is retained for author reproduction. The 2026-08-13 scope decision does not
require another full-profile rerun merely to close M8.

## Deterministic paper artifact

`build_m9_artifact.py` is a standard-library-only offline builder. It verifies the frozen SHA-256
of the raw system CSV, both payload CSVs and strict dashboard before it computes anything. It then
produces:

- twelve CSV tables and seven editable SVG figures;
- a claim-level `PAPER_QUANTITATIVE_TRACEABILITY.csv`;
- redacted environment and source binding;
- author reproduction instructions, complete checksums and a deterministic `.tar.gz` package.

From the repository root, the post-commit author build is one command:

```bash
python3 benchmarks/confidential-segments/build_m9_artifact.py build \
  --repository-root "$PWD" \
  --evidence-dir benchmarks/confidential-segments/artifacts/m8_full_ba70399_20260810_clean1 \
  --output benchmarks/confidential-segments/artifacts/m9_artifact_final_20260813 \
  --archive benchmarks/confidential-segments/artifacts/m9_artifact_final_20260813.tar.gz \
  --closure-commit "$(git rev-parse HEAD)" \
  --closure-source-identity "<source identity v2 from the final committed tree>"
```

Inside the package, the author can reproduce the paper conclusions without Maven or network access:

```bash
python3 scripts/build_m9_artifact.py verify --package-root .
python3 scripts/build_m9_artifact.py report --evidence-dir . --output reproduced-report
```

The report hard-fails on a changed frozen input, duplicate/missing raw run ID, wrong variant count,
correctness mismatch, payload identity mismatch or unexpected blank statistical point. The only
permitted nonnumeric points are the ten historical G4 rows fixed to
`OUT OF SCOPE — NOT EVALUATED`.

The quantitative traceability index binds twelve headline statements to exact source files,
selection rules and computations. It explicitly reports 2/4,176 noise keys within 1%, median noise
7.952%, 12/12 computed payload identity, median candidate SECURE/B0 QPS 0.776 and pagination QPS
0.021. These are honest frozen observations; no G1/G2/G3 final PASS is claimed.

Performance follow-up is documented in `M8_PERFORMANCE_OPTIMIZATION_RECOMMENDATIONS.md`. It is a
new optional research phase and does not alter the retained M8 data.

THIRD-PARTY REPRODUCTION: OUT OF SCOPE — NOT EVALUATED. Author reproduction and claim traceability
satisfy the revised M9 exit condition; third-party execution is neither required nor reported as
PASS.
