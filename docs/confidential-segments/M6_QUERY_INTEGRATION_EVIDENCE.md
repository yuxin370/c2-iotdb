<!--

    Licensed to the Apache Software Foundation (ASF) under one
    or more contributor license agreements.  See the NOTICE file
    distributed with this work for additional information
    regarding copyright ownership.  The ASF licenses this file
    to you under the Apache License, Version 2.0 (the
    "License"); you may not use this file except in compliance
    with the License.  You may obtain a copy of the License at

        http://www.apache.org/licenses/LICENSE-2.0

    Unless required by applicable law or agreed to in writing,
    software distributed under the License is distributed on an
    "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
    KIND, either express or implied.  See the License for the
    specific language governing permissions and limitations
    under the License.

-->

# M6 query integration evidence and open items

Status: **M6 P0 HOST VALIDATION PASS**  
Format: `CCDB-AS-1.0`  
Updated: 2026-07-31

This ledger distinguishes production selective execution from authenticated whole-page fallback
and records acceptance of the frozen M6 P0 matrix. It is not a G1/G2/G3/G4 declaration.

## Implemented production path

- `TsFileSequenceReader.queryAuthenticatedAlignedPages` resolves chunk/page/column identities
  from authenticated on-disk metadata. The query caller supplies ranges and operators, never a
  segment ordinal.
- The reader parses persisted `ASC1` containers and dispatches the frozen TS_2DIFF, RLE and
  Dictionary adapters from the trusted chunk header.
- Time selection executes before the aligned value selection. Exact authenticated time positions
  restrict the value-page logical ranges.
- `TsFileReader.query` recognizes same-device aligned projection with no predicate or an optimizable
  global-time predicate. It supports one or multiple projected columns and returns
  `AuthenticatedQueryDataSet` only after every selected page and column has committed.
- Multi-column projection authenticates and selects each persisted time page once, then reuses the
  exact committed logical positions to restrict every projected value page.
- Binary combinations containing only global-time expressions are normalized with the same
  `ExpressionOptimizer` used by the legacy executor before ranges are extracted.
- Selected and available ciphertext byte counts are exposed by paired query results. Whole-page
  containers are detected from their authenticated directory and return
  `CROSS_SEGMENT_OUTER_COMPRESSION` fallback automatically.
- Authentication, identity and manifest errors propagate; only unsupported capabilities or an
  authenticated whole-page plan may return to the legacy execution engine.

## Capability matrix

| Query/file shape | Current path | Execution classification |
| --- | --- | --- |
| aligned TS_2DIFF/RLE/Dictionary, UNCOMPRESSED, projection | authenticated segment path | `AUTHENTICATED_SELECTIVE_DIRECT` |
| aligned global time range, UNCOMPRESSED, supported encoding | time then value segment path | `AUTHENTICATED_SELECTIVE_DIRECT` |
| same-device multi-column aligned projection | query-level committed segment path | `AUTHENTICATED_SELECTIVE_DIRECT`; one authenticated time selection is shared by all projected value columns |
| descending or public OFFSET/LIMIT | authenticate and commit, then reader materialization | `AUTHENTICATED_SELECTIVE_MATERIALIZED` |
| value predicate or mixed time/value expression | authenticated whole-page fallback | `AUTHENTICATED_WHOLE_PAGE_FALLBACK`; stable reason `OPERATOR_REQUIRES_MATERIALIZATION` |
| non-aligned page | authenticated whole-page fallback | `AUTHENTICATED_WHOLE_PAGE_FALLBACK`; stable reason `NON_ALIGNED_LAYOUT` |
| old B0 v4 | unchanged B0 reader in frozen harness | `LEGACY_V4` only |
| final feature-off v4 | final public reader | `FEATURE_OFF_V4` only |

## Evidence

`AuthenticatedTsFileReadWriteTest.testAlignedTs2DiffRleAndDictionaryRoundTrip` writes a real v5
file through `TsFileWriter`, queries all three encodings through the public `TsFileReader` API,
asserts that the result is `AuthenticatedQueryDataSet`, and compares all 300 rows. It then queries
the persisted page API for timestamps 50--69, checks the 20 exact values and verifies selected
ciphertext bytes do not exceed available ciphertext bytes. A second public query uses two global
time expressions joined by `AND` and asserts the same 20 rows.

The 2026-07-30 focused public-reader runs execute four query/aggregation methods and two
publication-barrier methods: **6 tests, 0 failures, 0 errors, 0 skips**. A separate selected
authenticated security/correctness set executes **62 tests, 0 failures, 0 errors, 0 skips**.
After those focused checks passed, the bounded offline TsFile reactor (with the accepted M7/B0
long tests and M8 benchmark/profile classes excluded) completed **949 tests, 0 failures, 0 errors,
6 skips**.

The same real-file test issues a single-series value predicate (`delta > 600`) through the public
API, asserts that it is not labeled as `AuthenticatedQueryDataSet`, and verifies the exact 99 rows
returned by the authenticated legacy/materialized fallback. This is correctness and fallback
classification evidence, not a selective value-filter claim.

A three-page aligned file is then corrupted inside its second persisted authenticated time page.
The public `TsFileReader.query` call throws before it can return an `AuthenticatedQueryDataSet`;
the valid first page is held in the query-local commit buffer and no partial result object becomes
externally visible. A separate two-chunk fault injection corrupts the second chunk and likewise
proves that `TsFileReader.query` throws before publishing a dataset.

Aligned RLE FLOAT and DOUBLE pages with persisted null bitmaps are queried through the public API
over a global time range and compared row-by-row, including Java `null` field elements. Public
`QueryDataSet` offset/limit behavior is also asserted. Value-filter fallback increments the
`QUERY_FALLBACK` telemetry counter. The fast path refuses chunks with deletion intervals so it
cannot bypass legacy deletion semantics.

The same public reader now calls production `TsFileReader.aggregate` for COUNT, SUM, AVG, MIN and
MAX. `TsFileAggregationResult.getExecutionLayer()` returns only `ENGINE`; TS_2DIFF, RLE and
Dictionary focused assertions all pass. B0 benchmark compatibility code may calculate a
`HARNESS_REFERENCE` oracle, but the admission analyzer forbids that label from satisfying any
final-tree engine aggregation row.

## Frozen M6 P0 definition

`M6_P0_MATRIX.csv` and `M6_P0_MATRIX_SUMMARY.md` freeze **8,352 unique keys**. The definition
covers B0 v4, final feature-off v4 and secure v5; aligned/non-aligned; single-page, multi-page and
multi-chunk; ascending/descending; every required legal type; all query and aggregation forms;
and deterministic null/deletion/boundary/result-shape coverage. Null/deletion semantics form a
covering array, not an unclaimed full Cartesian product.

The generator and strict analyzer have **24 Python contract tests, 0 failures, 0 errors, 0
skips** across the benchmark scripts. Java `M6P0MatrixEnumerationTest` independently checks all
8,352 keys and required dimensions. `analyze_m6_p0_host_validation.py` hard-fails missing/duplicate
keys, row/digest disagreement, harness aggregation, unsupported mode/reason telemetry, source
identity mismatch, incomplete Maven/Surefire evidence and checksum mismatch.

## Shardable public-entry executor

`M6P0PublicExecutorTest` now consumes the frozen CSV directly. It rejects any matrix other than the
exact 8,352-row unique key set and assigns rows by stable matrix ordinal modulo shard count. For
each selected key it generates a deterministic dataset, writes a real TsFile with the requested
encoding, alignment, page/chunk shape and null bitmap, persists and re-reads an IoTDB `.mods2`
deletion file, and invokes public `TsFileReader.query` or `TsFileReader.aggregate`. A separately
computed `HARNESS_REFERENCE` oracle is used only for comparison; an aggregation result is admitted
only when the public result reports `ExecutionLayer.ENGINE`.

B0 rows are not emulated with a final-tree feature flag. The runner creates a detached worktree at
`7894a9a484148a7678db86776efa661add3fbdc1`, compiles the portable executor there, and uses those
frozen public writer/reader classes to create and verify v4 fixtures. The final-tree public reader
then executes the matrix query. Each result binds the B0/final identities, fixture and deletion
SHA-256 values, row count, ordered logical digest, actual mode/reason, ciphertext telemetry,
publication state and per-key log.

`run_m6_p0_host_validation.sh` implements `--shard-count`, `--shard-index` and `--resume`. It freezes
one complete source identity for the whole output directory, refuses a changed tree or shard
configuration, retains PASS rows during resume, captures real Maven exit codes and full logs, and
only creates the merged `m6-p0-results.csv` after every shard is present. The analyzer verifies
shard ownership, the detached B0 classpath and reader/writer class hashes, worktree cleanup,
Surefire XML/TXT, all row artifacts, manifests and the complete checksum inventory.

## Accepted target-host M6 P0 evidence

The evidence package
`benchmarks/confidential-segments/artifacts/m6_p0_evidence_fixed_20260731_154608` was revalidated
on 2026-07-31 by running `analyze_m6_p0_host_validation.py` directly. The strict analyzer returned
`keys=8352`, `missing=0`, `extra=0` and source identity
`1e47288e2ea77c1cef6f9a2cdb514fda650a765c08fbfd394a2d8c35710e438a`.

Direct CSV inspection found exactly 8,352 frozen unique keys and exactly 8,352 unique execution
rows across 16 disjoint shards, with zero duplicate or conflicting keys. Every result is `PASS`,
every expected/actual row count and ordered digest matches, and every execution mode and fallback
reason matches the frozen definition. All 2,592 aggregation rows use the public
`TsFileReader.aggregate` entry point and report `aggregation_execution_layer=ENGINE`.

The accepted rows cover aligned/non-aligned and ascending/descending equally; all five null
densities; no, single, multiple, page-boundary and chunk-boundary deletions; and all required
OFFSET/LIMIT cases. The package contains 6,680 nonempty official IoTDB `.mods2` files for deletion
rows and 1,672 empty `.mods2` files for no-deletion rows. Every row reports
`PUBLISHED_COMPLETE`, and no secure row retries a legacy path.

All 64 real Maven exit statuses are zero and all 64 complete logs end in `BUILD SUCCESS`. The 32
Surefire XML/TXT pairs record 32 tests, zero failures, zero errors and zero skips. All 64 manifest
runs and all 32 before/after identity files bind the same source identity. Sixteen detached B0
runtimes bind commit `7894a9a484148a7678db86776efa661add3fbdc1` and frozen reader/writer class
hashes; all sixteen temporary worktrees are absent after recorded cleanup. The source manifest,
run manifest and all 36,521 checksum entries validate.

Therefore **M6 P0 correctness: HOST VALIDATION PASS** and **null/deletion matrix: HOST VALIDATION
PASS**. M8 full-profile later completed with a reported invalid statistical run. No G1/G2/G3/G4
decision follows from the M6 acceptance itself.
