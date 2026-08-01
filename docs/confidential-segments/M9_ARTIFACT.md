# M9 reproducible artifact workflow

Status: IN PROGRESS — NOT AN EXIT DECLARATION  
Updated: 2026-08-01

## Entry point

From the repository root:

```bash
M8_G4_EVIDENCE=/home/tangyuxin/iotdb-homo/confidential-compressiotdb/benchmarks/confidential-segments/artifacts/reviewed-g4.json \
  benchmarks/confidential-segments/run_m8_system.sh
```

The default is the frozen full protocol: 131,072 values, ten randomized paired repetitions, three
concurrency levels, cold/warm cache and all seven variants. The runner refuses to append to an
existing `system.csv`. Output defaults to a timestamped directory under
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

## G4 evidence

Use the `CCDB-M8-G4-2` `g4-evidence.template.json` as a checklist, but do not change a row to `PASS`
until its evidence is current, reviewable, hashed and bound to the exact final-tree identity. The
analyzer requires structured campaign metadata for coverage-guided fuzz and structured reviewer,
affiliation, independence, time and report metadata for the human review. In particular, an author
self-review is not an independent human security review. `AuthenticatedFormatFuzzTarget` provides
the coverage-guided entry point and a deterministic mutation regression, but that regression is not
a completed coverage-guided fuzz campaign. Missing, unbound or structurally incomplete evidence is
G4 failure.

## Remaining M9 exit work

- generate the final ten-repeat raw artifact and plots/break-even figures;
- produce an anonymous package from a committed final tree;
- have a third party follow these instructions and record discrepancies;
- link every paper number to one dashboard/raw-CSV row.

Consequently the current scripts are a reproducible harness, not yet a completed research artifact.
