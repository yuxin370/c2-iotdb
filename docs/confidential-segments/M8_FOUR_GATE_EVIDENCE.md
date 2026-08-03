# M8 G1/G2/G3 optimization and evidence ledger

Status: IN PROGRESS — NOT AN EXIT DECLARATION  
Format: `CCDB-AS-1.0`  
Updated: 2026-08-03

No G1/G2/G3 result is considered PASS without a complete full-profile run, at least ten paired
repetitions and valid B0-repeat noise. Smoke and synthetic analyzer runs are mechanics checks only.
The historical G4 dashboard field is retained but must be `OUT OF SCOPE — NOT EVALUATED`; it cannot
be PASS and does not participate in overall completion.

## Implemented optimization controls

- `AuthenticatedSegmentCostModel` chooses a 4--64 KiB natural-unit target, estimates tag/directory
  storage and AEAD-invocation cost, and falls back to authenticated whole-page storage when a
  fragmented layout exceeds the frozen overhead/benefit bounds. Single data segments retain the
  compressed-column path without adding an AEAD call.
- `SegmentLayoutMode` provides `ADAPTIVE`, forced whole-page and forced-segmented writer modes. The
  forced modes are explicit experiment controls, not normal application defaults.
- `AuthenticatedQueryExecutionMode` provides automatic direct-column, force-all/materialized and
  selected/materialized reader modes for controlled ablation.
- Segment AEAD uses JCE `ByteBuffer` input and one exact output allocation instead of copying the
  entire ciphertext or plaintext input first. Failed output is zeroized. `EncodingAnalysis`
  validates exact concatenation as a bounded stream rather than allocating another whole page.
- The authenticated directory uses delta/canonical varints, derived nonces and a bounded 64-entry
  authenticated parse cache. A dependency-closed selection is opened as one query batch and every
  verified plaintext capability is closed/zeroized after adapter conversion.

`AuthenticatedSegmentCostModelTest` exercises target bounds, a useful selective plan, a fragmented
whole-page fallback and the single-data-segment direct path. Codec and real TsFile query regression
after these changes passed 33/33 tests. A historical complete TsFile reactor, including the fuzz
target, real-dataset integration and always-on G2 matrix contract, passed 986 tests with zero
failures/errors and seven pre-existing/opt-in skips;
the IoTDB `calc-commons` consumer boundary and its dependencies completed all 24 reactor modules
successfully. The subsequent complete G2 payload-matrix change passed its focused 4/4 current-tree
tests. The copied B0 source passed 2/2 in a detached frozen-commit worktree: one always-on matrix
round-trip/unique-key contract and one opt-in baseline measurement.

On 2026-07-30, after the M6/M8 admission changes, a bounded offline TsFile reactor excluding the
accepted M7/B0 long tests and all M8 benchmark/profile classes completed 949 tests with zero
failures, zero errors and six skips. This is local regression evidence, not host matrix or gate
evidence.

`AuthenticatedFormatFuzzTarget` is a dependency-free Jazzer/OSS-Fuzz-compatible entry point for
the crypto header, epoch reservation, compact directory, authenticated container and manifest
parsers. It starts from valid deep-parser seeds, accepts raw input, mutates/truncates/appends, and
exercises heap/direct guarded buffers. Its deterministic 10,000-input regression passes 2/2 tests.
This is deterministic bounded-rejection evidence. **COVERAGE-GUIDED FUZZ: OUT OF SCOPE — NOT
EVALUATED.**

## Controlled variants

| Variant | Persisted layout | Read execution |
| --- | --- | --- |
| B0 | frozen `7894a9a` v4 | legacy |
| B0_REPEAT | same B0 binary/data | legacy; noise pair |
| BOFF | final tree, feature disabled | legacy v4 |
| BPAGE | forced authenticated whole page | authenticate/decrypt all, materialized legacy path |
| BSEG_ALL | forced authenticated natural segments | authenticate all selected page segments, materialized legacy path |
| BSEG_SELECT_MATERIALIZE | forced authenticated natural segments | query-selected segments, then ordinary materialized columns |
| SECURE | adaptive layout | query-selected segments and existing compressed columns |

All four secure modes completed the 4,096-row smoke workload without an exception. The selected
materialize and direct modes each reported segment-open telemetry, while the two warm-cache
materialized modes reported the expected query fallback. This establishes route identity and
correctness only; it is not performance evidence.

## Measurement and rejection rules

`run_m8_system.sh` records the frozen and final tree identities, dirty-tree hash, JDK/JCE, CPU,
NUMA, memory, filesystem, build settings, randomized schedule and dataset hashes. It runs
correctness/security first, generates frozen-B0 and secure payload evidence, generates each
persisted layout, and measures cold/warm cache with 1/4/16 readers. Each worker performs independent
warm-up and repeated timed queries. Output includes QPS, median/p95/p99, allocation/query, RSS,
heap/old-gen, direct buffers, GC and authenticated-path telemetry.

The full profile additionally requires the pinned NAB machine-temperature real-sensor series. Its
22,695 values are benchmarked as an ordered DOUBLE/TS_2DIFF case in aligned/non-aligned and
UNCOMPRESSED/SNAPPY modes. Network access is not part of the runner: the input must be provisioned
locally through `M8_REAL_SENSOR_CSV`, after which the runner verifies its SHA-256, header and row
count before either B0 or final code sees the data. The same verified CSV is passed to both the
frozen B0 encoder and M2 authenticated adapter evidence. A focused frozen-B0/current-secure
check produced 30,279 encoded bytes and SHA-256
`684a46dd4fce934c550c98d148bb25845570e7f8b6bf57a2e52e6e9fd67c36b8` on both sides and decoded
22,695/22,695 values. See `REAL_SENSOR_DATASET.md`.

`analyze_m8.py` rejects missing columns, missing variants, duplicate run IDs, incorrect results,
unpaired repetitions, fewer than ten repetitions and B0-repeat noise above 1%. It explicitly
requires all 4,176 keys in the current 12-dataset full-profile cross product. Its raw-schema
contract includes source and B0 identities, dataset seed/hash, input/scan order, null/deletion
shape, aggregation execution layer, fallback reason, resource observations, ciphertext telemetry
and output/storage accounting. The standalone M6 P0 matrix is intentionally validated separately;
it cannot be substituted into this 4,176-key performance profile. Analyzer contract tests run
before the one-command harness does any expensive work. G1 and G3 are decided per workload for
both BOFF/B0 and SECURE/B0.
G2 keys every row by
encoding/data-type/distribution and requires exact value count, logical bytes, encoded-byte length,
SHA-256 identity and non-decreasing `C_payload`. Storage amplification is always reported.
Ablations are report-only and cannot offset a failed G1/G2/G3 gate. Missing columns, rows,
repetitions or identity bindings remain hard failures.

`CCDB-M8-G4-2` and `--g4-json` are retained only so historical artifacts and command lines remain
readable. The current analyzer does not require or admit G4 evidence and always emits:

```text
COVERAGE-GUIDED FUZZ: OUT OF SCOPE — NOT EVALUATED
INDEPENDENT HUMAN SECURITY REVIEW: OUT OF SCOPE — NOT EVALUATED
G4 FINAL GATE: OUT OF SCOPE — NOT EVALUATED
```

Existing deterministic authentication, nonce, tamper, parser mutation and publication-barrier
tests remain mandatory and are not converted into a G4 PASS.

The focused frozen-B0/current-secure G2 run covers all twelve full-profile payload combinations:
three INT32/TS_2DIFF distributions, three INT64/RLE distributions, FLOAT/RLE, DOUBLE/RLE, three
TEXT/Dictionary cardinalities and the real DOUBLE/TS_2DIFF series. `analyze_m8.py` reported 12 PASS
rows and zero failures. This is complete payload-matrix evidence, but it is not substituted for the
still-missing one-command full-profile artifact.

## Known admission and full-profile gaps

The frozen M6 P0 inventory has an accepted public-entrypoint result for all 8,352 stable keys.
Package `m6_p0_evidence_fixed_20260731_154608`, bound to source-content identity
`1e47288e2ea77c1cef6f9a2cdb514fda650a765c08fbfd394a2d8c35710e438a`, passed the strict analyzer
with 8,352/8,352 rows, including the B0/feature-off/v5, aligned/non-aligned, null/deletion,
direction, boundary/OFFSET/LIMIT and publication cases. All 2,592 aggregation rows reported
production `ENGINE` execution, and execution/fallback telemetry matched the frozen matrix. This is
accepted M6 P0 host evidence for its recorded source identity. It is not M8 performance evidence,
does not fill any of the 4,176 ten-repeat full-profile rows, and establishes no M8 gate result.

The current M8 system CSV has the complete admission schema. Final-tree aggregation rows call the
production `TsFileReader.aggregate` operator and must report `ENGINE`; frozen B0 aggregation is
retained only as `HARNESS_REFERENCE` oracle evidence and cannot satisfy an M6 engine-aggregation
row. The analyzer enforces these distinctions and the exact 4,176-key profile. A smoke profile can
only return `NOT EVALUATED`; no ten-repeat full-profile has been run. Therefore no G1/G2/G3 decision
is available.

The dirty-tree identity explicitly inventories the full worktree pathspec, including untracked
implementation/evidence files. This avoids repository configurations that otherwise hide
untracked files from `git status` or `git ls-files --others` and would make two different final
trees appear to have the same artifact identity.

## Current gate status

| Gate | Current status | Reason |
| --- | --- | --- |
| G1 | FAIL (missing final evidence) | no complete randomized ten-repeat full-profile dashboard |
| G2 | provisional full-payload evidence | all 12 encoding/data-type/distribution payload rows match frozen B0 exactly; the final one-command full-profile artifact is not complete |
| G3 | FAIL (missing final evidence) | no complete randomized ten-repeat full-profile dashboard |
| G4 | OUT OF SCOPE — NOT EVALUATED | historical field retained; coverage-guided campaign, independent review and the final G4 gate are outside the revised prototype scope |
| G2b | FAIL when required | prior smoke observed physical secure-file amplification; no evidence shows `C_file_secure >= C_file_B0` |

The observed storage increase is not hidden or relabeled as payload compression. Until every
G1/G2/G3 row of the generated dashboard passes, M8 remains in progress.
