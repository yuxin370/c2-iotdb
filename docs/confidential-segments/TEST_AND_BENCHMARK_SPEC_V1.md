# CCDB-AS-1.0 test and benchmark specification

Status: **FROZEN with CCDB-AS-1.0**  
Date: 2026-07-28

No performance result is admissible until the relevant correctness and security rows pass. Missing
evidence is FAIL, not N/A, unless the frozen capability matrix explicitly marks a combination
illegal in TsFile.

## 1. Baselines and variants

| ID | Definition |
| --- | --- |
| B0 | commit `7894a9a`, security absent |
| Boff | final code, security flag off, legacy byte format/path |
| Bpage | CCDB-AS whole-page authenticated fallback |
| Bseg-all | segment format, all segments opened |
| Bseg-select-materialize | selective open followed by ordinary materialized columns |
| Bseg-select-direct | selective open and existing compressed-column execution |

B0 and every final variant use identical inputs, encoding parameters, page size, compressor,
query semantics, result validation, heap/GC, CPU/NUMA binding, storage/cache state and concurrency.

## 2. Environment and run manifest

Every raw run records commit, dirty diff hash, dataset hash, config hash, command, wall-clock time,
host, kernel, CPU/microcode, online CPUs, NUMA binding, governor/frequency policy, memory, storage,
filesystem/mount options, JDK build, JCE provider, Maven/build flags, JVM flags, GC, heap/direct
limits, page/segment/compressor settings, leakage mode and cache preparation.

Repeated B0/B0 pairs estimate environmental noise `epsilon`. The run is invalid when epsilon is
greater than 1%. B0/Boff/secure variants are randomized and interleaved, have independent warm-up,
and retain at least ten valid measured repetitions.

## 3. Dataset matrix

At least one versioned real sensor dataset and deterministic synthetic datasets cover:

- stable period and bounded random walk;
- long and short RLE runs plus bit-packed tails;
- Dictionary cardinalities 1, 2, 64, 4096 and near-row-count;
- TS_2DIFF smooth, abrupt, overflow-boundary and raw floating fallback patterns;
- ordered and allowed out-of-order inputs;
- null densities 0%, 1%, 50% and 100%;
- aligned and non-aligned pages;
- INT32, INT64, FLOAT, DOUBLE, TEXT and legal DATE/TIMESTAMP/STRING variants.

Generators record seed and write the exact logical data hash. Secure and B0 writers consume the
same logical stream.

## 4. Correctness matrix

For every legal encoding/type/page shape compare B0 and secure results value by value and bitwise
where TsFile semantics require it:

- empty, single value, exact full pack/run, tail pack/run, maximum repeat, high cardinality, all
  null;
- selection at every segment edge, cross-segment ranges, disjoint positions and descending scan;
- deletion, aligned bitmap, offset/limit, time/value/combined filters;
- projection and multi-column aligned selection;
- COUNT, SUM, AVG, MIN and MAX including integer overflow behavior, floating rounding, NaN and
  infinity;
- direct-column and forced-materialization operators;
- old file/new reader, feature off, secure file/new reader and secure file/old reader rejection;
- flush, close, force append, crash recovery, compaction, rewrite and metadata-only rewrap.

Property tests generate input, segment target, compressor and query ranges, then prove the selector
cover contains every semantically relevant logical position and that adapter output equals scalar
B0 decoding.

The G2 byte invariant is tested per encoded page:

```text
concat(adapter plaintext slices in original order) == B0 encoded_plaintext
```

## 5. Golden and parser vectors

Golden vectors are checked into `src/test/resources/confidential-segments/v1` and include:

- canonical 216-byte descriptors and exact AAD bytes;
- HKDF inputs/outputs for each key domain;
- derived nonce for boundary counters;
- AES-GCM seal/open from an independent implementation;
- strict and performance directories;
- header, epoch reservation and manifest containers;
- one RLE prefix/run, Dictionary map/ID and TS_2DIFF pack.

Negative parser vectors cover every truncation point, non-minimal varint, integer overflow, negative
narrowing, excessive count/length, overlap, gap where forbidden, duplicate ordinal/dependency,
cycle, trailing byte, unknown version/flag and out-of-bounds ID. Under a controlled heap they must
fail within bounded allocation and time.

## 6. Deterministic attack and robustness matrix

**G4 FINAL GATE: OUT OF SCOPE — NOT EVALUATED.** This matrix remains a mandatory deterministic
correctness/security preflight, but it does not produce a G4 decision. Coverage-guided fuzz and
independent human security review are outside the revised paper-prototype scope.

All of these must fail closed:

1. known-answer mismatch, wrong key, ciphertext bit flip and tag flip;
2. nonce, counter, key epoch, plaintext/ciphertext length and version changes;
3. swaps across file, file epoch, generation, chunk group, chunk, page, column, measurement,
   encoding, type, compressor, kind and segment ordinal;
4. segment/page/directory delete, duplicate, reorder, overlap, truncate and appended garbage;
5. page header, position index, logical/time range and statistics modification;
6. RLE bit width/prefix/run-boundary modification;
7. Dictionary directory/content/version/root replacement, entry reorder, missing entry and ID
   overflow;
8. TS_2DIFF count/width/minDelta/firstValue/restart and aligned bitmap modification;
9. manifest page list/count/logical-end/generation/completion/previous-root modification;
10. crash between reservation write/force, object write, directory write, footer write and manifest
    force; no `(key, nonce)` reuse across recovery;
11. append/compaction/rewrite under concurrent fault injection; every output epoch passes a nonce
    audit;
12. authentication failure followed by attempted legacy/unencrypted fallback, cache lookup or
    partial result publication.

Deterministic mutation targets are header, epoch record, directory, descriptor reconstruction,
container, manifest, RLE varints, Dictionary entry lengths and TS_2DIFF pack headers. Existing
target/regression tests remain enabled; no coverage-guided campaign evidence is required or claimed.

## 7. P0 query workloads

Each encoding includes its most favorable, neutral and least favorable distribution. Each runs
cold/warm cache and concurrency 1/4/16:

- point, narrow, 1%, 10%, 50% and 100% time ranges;
- projection only;
- time filter, value filter and combined filter;
- OFFSET/LIMIT with early and late satisfaction;
- COUNT/SUM/AVG/MIN/MAX;
- direct encoded-column and mandatory fallback operator;
- aligned/non-aligned, ascending/descending and deletion/null cases.

The raw row records logical rows, result hash, query count, wall time, CPU time, bytes read, bytes
opened, segment/dependency counts, fallback reason, p50/p95/p99 latency, RSS, live heap/old gen,
allocated bytes/query, direct-buffer peak, GC count/time and output size.

## 8. G1 throughput gate

For every P0 workload `w`:

```text
T_ratio(w) = median(QPS_secure(w)) / median(QPS_B0(w))
```

PASS requires `T_ratio >= 1.00`, paired-bootstrap 95% lower bound `>= 1-epsilon`, and p95/p99
latency no worse than B0 by more than epsilon. Boff/B0 passes the same rule. No geomean or favorable
workload can hide one failure.

## 9. G2 compression gate

For every dataset/encoding:

```text
C_payload = logical_raw_bytes / encoded_plaintext_bytes
C_file = logical_raw_bytes / total_tsfile_bytes
storage_amplification = secure_tsfile_bytes / B0_tsfile_bytes
```

PASS requires byte-identical encoded plaintext and `C_payload_secure >= C_payload_B0`. Reports
always include `C_file` and storage amplification. If project review promotes physical compression
to G2b, every `C_file_secure >= C_file_B0`; otherwise G2b is explicitly NOT REQUESTED, never
silently claimed.

## 10. G3 memory gate

For each P0 workload and each of peak RSS, peak live heap, allocated bytes/query and direct-buffer
peak:

```text
M_ratio(metric,w) = median(metric_secure(w)) / median(metric_B0(w))
```

PASS requires point estimate `<= 1.00` and paired-bootstrap 95% upper bound `<= 1+epsilon`.
Boff/B0 follows the same rule. Concurrency, result size, spill behavior and cache capacity remain
identical. GC pause and time are reported and may not hide retained-memory growth.

## 11. Reproducible artifacts

The final repository provides one command for build/data generation/correctness/security and one
command for randomized experiments plus analysis. Analysis reads raw CSV only and emits a machine
readable dashboard with PASS/FAIL rows for every G1/G2/G3 workload. The historical G4 status field
is retained as `OUT OF SCOPE — NOT EVALUATED` and cannot affect overall completion. It refuses missing rows,
duplicate run IDs, invalid result hashes, fewer than ten repetitions or epsilon above 1%.

The M0 `B0EncodingBaselineTest` and `b0_micro_20260728.csv` are orientation artifacts. They do not
satisfy any final P0 or statistical gate.
