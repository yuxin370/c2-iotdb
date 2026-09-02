# IoTDB 2.0.11 same-version P0 experiment

## Claim isolated by this checkpoint

This checkpoint establishes the control needed to measure whole-page authenticated-encryption
cost without the IoTDB 1.3.3 versus 2.0.11 or per-query CLI/JVM confounders:

- `PLAIN_COMPRESSED` reads the frozen ordinary compressed TsFiles with authentication disabled.
- `WHOLE_PAGE_AEAD` reads the paired page-preserving authenticated TsFiles with the master key.
- Both runtimes are copies of one IoTDB 2.0.11 distribution and use the same JDBC driver.
- Both DataNodes use `MEMORY_SIZE=24G`; both ConfigNodes use `MEMORY_SIZE=2G`.
- One benchmark JVM opens one persistent JDBC connection to each runtime before measurement.
- The timed interval starts immediately before `Statement.execute` and ends after complete result
  consumption. JVM and connection startup are excluded.

This checkpoint does not yet implement `SEGMENT_AEAD_ALL` or `SEGMENT_AEAD_SELECTIVE`, and it does
not claim server execution time, DIRECT execution, decrypted byte counts, or materialization counts.
Those values are written as `UNAVAILABLE_NOT_EXPOSED_BY_JDBC`, not estimated from client latency.

## Frozen locations

```text
Source distribution:
/home/tangyuxin/iotdb-homo/confidential-compressiotdb/iotdb/distribution/target/apache-iotdb-2.0.11-SNAPSHOT-all-bin/apache-iotdb-2.0.11-SNAPSHOT-all-bin

PLAIN_COMPRESSED runtime:
/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/current/ccdb-paper-plain-compressed-2.0-runtime-20260826

WHOLE_PAGE_AEAD runtime:
/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/current/ccdb-paper-secure-paired-runtime-20260825

PLAIN_COMPRESSED corpus:
/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/datasets/baseline-compressed-paired-v2

WHOLE_PAGE_AEAD corpus:
/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/datasets/secure-page-preserving-paired-v2

Permanent P0 results:
/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/same-version-p0-20260826
```

The ordinary compressed corpus was imported as existing TsFiles. It was not logically decoded,
recompressed, or rewritten. Its before/after source snapshot is
`eeba1d12be4da77a95645639bb5aa09c65b3f70a7d6ba0b0996f170e65d3281d`.

## Rebuild and run

Prepare the plain runtime once:

```bash
cd /home/tangyuxin/iotdb-homo/confidential-compressiotdb
CCDB_KEEP_RUNNING=0 \
  benchmarks/confidential-segments/prepare_plain_compressed_runtime.sh
```

The preparation script refuses to overwrite an existing runtime. Start both runtimes and confirm
their status:

```bash
cd /home/tangyuxin/iotdb-homo/confidential-compressiotdb
benchmarks/confidential-segments/control_same_version_runtimes.sh start
benchmarks/confidential-segments/control_same_version_runtimes.sh status
```

Freeze experiment identity before measurement:

```bash
python3 benchmarks/confidential-segments/freeze_same_version_experiment.py \
  --config benchmarks/confidential-segments/same_version_variants.json \
  --output /mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/same-version-p0-20260826/experiment-identity-next.json
```

Run the six-query short preflight with persistent JDBC connections:

```bash
benchmarks/confidential-segments/run_persistent_jdbc_benchmark.sh \
  /mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/same-version-p0-20260826/preflight-six-queries \
  --queries Q1,Q2,Q3,Q8,QT2,QT3 \
  --warmups 5 \
  --measurements 10
```

Stop both runtimes when the run finishes:

```bash
benchmarks/confidential-segments/control_same_version_runtimes.sh stop
```

Each output directory contains `correctness.csv`, raw paired `measurements.csv`, and `summary.json`.
The summary reports median, p95, mean, CV, and a deterministic bootstrap 95% confidence interval
for the paired latency ratio.

## 2026-08-26 smoke evidence

The initial six-query smoke used one warmup and two paired measurements. All 12
query/variant correctness comparisons passed with identical row counts and SHA-256 result
digests. The binary identity gate also passed:

```text
IoTDB build: 2.0.11-SNAPSHOT / 60f3cde-dev
Git HEAD: 60f3cdebf0e43f470fd71f32d0637ea1ed7e923d
Java: OpenJDK 21.0.11
Binary aggregate SHA-256: 392d1798d0dfcad107c6cc4e73efa22f918086ea734ae356c9cde46e2104ace8
Dataset manifest SHA-256: 491d7f832554311696c277c1f3324d193b2fb004dbcdbaab5dbdce3c85b4eb40
Query catalog SHA-256: 60dbdbbbdf148d02c339b6f6c24aff929803f78cc2a710acce63f5ba22160f23
Security configuration SHA-256: c5e82117c9b0711ed2ef3c3684e916d306ac727ab58d9c52a309a96f465978d2
```

The worktree was dirty, so the identity file correctly records
`DIRTY_WORKTREE_REQUIRES_SOURCE_SNAPSHOT`. The current smoke is engineering evidence, not a
reproducible paper artifact until the source snapshot or final commit is frozen.

The two-repetition latency ratios are not paper results. Q1's plain-path CV was 17.1%, which alone
fails the intended noise gate. A 5-warmup/10-measurement preflight must pass before interpreting
any net AEAD overhead.
