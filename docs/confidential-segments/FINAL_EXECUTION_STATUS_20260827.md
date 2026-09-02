# Confidential CompressIoTDB final execution status (2026-08-27)

## Publication status

The implementation and correctness/security evidence are substantially complete. Repeated timing
runs on the shared host have stopped. Existing raw results are now published only within the scope
their gates support:

- the frozen Whole-Page cache-aligned latency baseline remains publishable;
- RLE selectivity is `FORMAL_MECHANISM_ONLY`: correctness, byte reduction, authenticated selection,
  DIRECT execution, and storage invariance passed, while its latency is diagnostic only;
- production policy is `FORMAL_BOUNDED_SUBSET_POLICY_ONLY`: Q1--Q3 policy/path gates passed, while
  latency is diagnostic only and Q8/QT2/QT3 are explicitly omitted by the 90-minute budget;
- the scoped paper-ready bundle is complete, but the full evaluation is deliberately marked
  incomplete rather than hiding the remaining latency gaps.

The current scoped bundle is:
`/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/final-paper-ready-scoped-20260828-v2`.

## Frozen baseline

- Whole-Page cache-aligned Secure/Plain geometric mean server-latency ratio: `1.0259279x`.
- Evidence:
  `/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/cache-aligned-six-query-chunk-state-fix-20260826-v1`.
- Source snapshot:
  `/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/source-snapshot-whole-page-final-20260827`.
- Archive SHA-256:
  `fb3d0d7b8965b49002310c1f9c27e3a2cbdb3ebbdace9c4769b833559c480137`.

This number is a cache-aligned mechanism cost. It is not a pure AES-GCM cost and is not a
production-cache-policy result.

## Completed evidence

### Same-layout segmented modes

`SEGMENT_AEAD_ALL` and `SEGMENT_AEAD_SELECTIVE` use the same segmented file, authenticated
directory, segment boundaries, tags, nonces, dependencies, and recovery states. Only the reader
selection policy differs. Supported paths preserve compressed columns and report no scalar
fallback or intermediate materialization.

### RLE granularity tuning

- Selected default: 1,024 logical positions.
- Result class: `TUNING`.
- Evidence:
  `/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/rle-granularity-tuning-summary-20260827`.
- The selected candidate balances storage, byte reduction, and diagnostic speedup. Tuning results
  are not formal query-performance results.

### Dictionary and TS_2Diff formal correctness

- Evidence:
  `/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/segmented-codec-coverage-20260827-v4`.
- Dictionary equality filter and aggregation: `DIRECT`.
- TS_2Diff range sum: `DIRECT`.
- TS_2Diff constant expression followed by sum: expression and aggregation both `DIRECT`.
- All three queries have exact expected results, zero fallback, and zero intermediate materialized
  bytes.
- The corpus was generated from existing TsFiles with structure-preserving authenticated segment
  reframing. Logical values were not decoded and re-encoded; the outer compressor may be reapplied.

### Tamper and crash/recovery evidence

- Evidence:
  `/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/security-lifecycle-20260827-v3`.
- 16 tamper/fail-closed cases passed.
- 12 stable lifecycle failpoints passed in forced-halt subprocesses.
- One isolated DataNode post-tamper health case passed, bringing the unified table to 29 rows.
- Duplicate nonce count: zero.
- Authentication failures publish zero rows and do not use a normal-reader fallback in the covered
  query-abort cases.
- A representative later-page authentication failure is followed by a successful 150-row query
  after restoring the valid authenticated file in the same JVM.
- In the service-level case, authenticated-index corruption produced `Tag mismatch`,
  `query_status=FAILED`, one AEAD/index authentication failure, zero result rows, zero fallback,
  and zero materialization. The same DataNode PID then served `SHOW CLUSTER` and an independent
  query; byte-exact restoration made the original query equal its baseline. Evidence:
  `/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/datanode-post-tamper-health-20260827-v2`.
- Complete historical-file rollback remains outside the threat model without an external trusted
  version anchor.

### Production-policy evidence

- Formal scoped evidence:
  `/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/production-policy-bounded-subset-20260828-v1/validated-policy-only`.
- Result class: `FORMAL_BOUNDED_SUBSET_POLICY_ONLY`.
- Q1--Q3 correctness and all hard gates passed across Plain, Whole-Page, and Segment-Selective.
- Plain exercised the normal ChunkCache path with 4,010 measured lookups.
- Whole-Page and Segment-Selective had zero ChunkCache lookups and positive authenticated payload
  operations.
- Four front/back drift checks failed. All paper-ready latency cells are therefore empty. The
  diagnostic Whole/Plain geometric-mean ratio `1.0328071x` and Selective/Plain ratio `3.2115614x`
  remain only in the source summary and must not be cited as formal performance results.
- A full six-query attempt was stopped before completion after preflight executions showed roughly
  89 seconds for Selective Q8 and 223 seconds for Selective QT2. The complete 5+5 doubled-block
  protocol could not fit the 90-minute wall-clock limit. Q8, QT2, and QT3 are recorded as omitted,
  not silently discarded.

## Invalid formal performance attempts

The latest 150-sample RLE subset run at
`/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/rle-selectivity-subset20-formal-20260827-v5`
has:

- hard gate: `PASS`;
- correctness: `PASS` for all five selection fractions and all three modes;
- storage invariance: `PASS`;
- fallback and intermediate materialization: zero;
- noise gate: `FAIL` with 15 failures.

Every published row under `validated` is marked `DIAGNOSTIC_NOISE_FAILED`, so it cannot be copied
into a formal paper bundle. The previous v4 attempt remains preserved as historical diagnostic
evidence and also failed the frozen noise gate.

All scan/selection/byte/operator counters were constant across v5 repetitions. The failure was
host-level scheduling interference, not an execution-path change. The old host preflight averaged
utilization across 20 assigned CPUs; consequently, several fully occupied CPUs could still produce
a `PASS`. During diagnosis, long-running foreign processes were observed at about 100% on CPUs 25,
26, 31, 32, 37, 38, and 40 inside the benchmark CPU set.

`check_m8_host_load.py` now emits `CCDB-M8-HOST-LOAD-2` and requires both average utilization and
the maximum observed per-core utilization to remain at or below the existing 0.75 threshold. The
threshold was not loosened. On the currently busy host the corrected preflight reports `FAIL`
before any DataNode is started.

On 2026-08-28, a manual sample passed with 13.91% average and 62% maximum per-core utilization, but
the immediately following v6 block preflight observed CPU 39 at 97.49%. The runner stopped before
starting a DataNode or executing any query. The incomplete v6 directory contains only the protocol,
preflight, and before-run storage manifests and is not experimental evidence.

The v7 attempt added automatic selection of 20 quiet logical CPUs on distinct physical cores. Its
initial selection passed, but an external process later saturated CPU 64. The next block preflight
failed after block A and stopped the run. This demonstrates that selecting and pinning initially
quiet individual CPUs is not robust on this shared host.

The runner therefore gained a `NUMA` binding mode. It selects one NUMA node with at least 20 quiet
physical-core candidates, then lets Linux schedule both server and client over the node's complete
CPU set. The node and allowed CPU set remain identical across all modes and blocks. Each block
rechecks quiet-core capacity; no process is allowed to migrate across NUMA nodes.

The complete v8 diagnostic is preserved at
`/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/rle-selectivity-subset20-formal-20260828-v8`.
All 150 samples completed on NUMA node 1 with allowed CPUs `24-47,72-95`. Correctness, security,
DIRECT execution, zero fallback, zero intermediate materialization, and storage invariance passed.
The frozen noise gate still failed, so every result is classified `DIAGNOSTIC_NOISE_FAILED`.
Failures decreased from 15 in v5 to 7 in v8: three combined CV/MAD failures and four front/back
drift failures. The largest drifts were Whole-Page 10% (36.14%) and Segment-All 1% (38.33%). The
50% and 100% cases passed all per-variant drift checks. No further retry is justified on the same
shared-host conditions.

The final v9 run used the same flexible-NUMA protocol and is preserved at
`/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/rle-selectivity-subset20-formal-20260828-v9`.
It again passed every hard gate but failed nine frozen noise checks. The original `validated`
directory remains `DIAGNOSTIC_NOISE_FAILED`; the non-overwriting
`validated-mechanism-only` directory classifies the same raw run as `FORMAL_MECHANISM_ONLY` and
removes every timing value from its paper-ready CSV. The failure is confined to short selections:
50% and 100% passed every
front/back drift check, and Segment-All passed drift at all five fractions. For the 0.1% Selective
query, identical 18-segment/6,060-byte executions alternated between roughly 13 ms and 32 ms while
AEAD and index component times expanded in the same direction. This rules out changing selection,
repeated reads, fallback, or materialization as the cause and is consistent with shared-host CPU
scheduling/frequency variation. No v10 retry should be run under the same resource conditions.

The byte-path observations remain valid diagnostic mechanism evidence:

| Selection fraction | Decryption/read/authentication reduction |
| ---: | ---: |
| 0.1% | 34.4794% |
| 1% | 0.7593% |
| 10% | 0.4439% |
| 50% | 0.0595% |
| 100% | 0% |

The small reduction above 0.1% is explained by page pruning already removing most unrelated data;
segment selection can then remove only boundary segments. The timing ratios from this run are not
publishable. Diagnostic Segment-All/Whole-Page medians also show a high full-scan fixed cost from
many independent AEAD operations; this tradeoff must be reported rather than hidden.

## Remaining work

1. Do not rerun RLE selectivity or production policy on the current shared host. Do not loosen the
   gate or increase repetitions to convert diagnostic latency into a formal number.
2. Use the scoped v2 bundle for paper drafting: Whole-Page latency is available; RLE selectivity
   supplies mechanism/byte evidence only; production policy supplies bounded policy/path evidence
   only.
3. Finish the final focused tests, `git diff --check`, and create one source snapshot for the
   scoped bundle.
4. A future isolated-host run is an optional evaluation extension. If performed, it must reuse the
   frozen protocol and create a new result class; it is not required to preserve the current scoped
   evidence.

## Final bundle outputs

The v2 scoped bundle contains exactly these files:

- `paper-ready-summary.json`
- `paper-ready-query-results.csv`
- `paper-ready-selectivity.csv`
- `paper-ready-granularity.csv`
- `paper-ready-codec-coverage.csv`
- `paper-ready-security-tests.csv`
- `paper-ready-production-policy.csv`

`paper-ready-summary.json` records `scoped_bundle_complete=true` and `complete=false`. The latter is
intentional: selective-decryption and production-policy latency claims remain open, even though the
mechanism, correctness, codec, security, and frozen Whole-Page evidence are ready for writing.
