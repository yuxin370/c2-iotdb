# Paper Query Capability Contract

This document is the correctness and execution-mode contract for the paper-aligned benchmark. It
is derived from `6_evaluation.tex` in `/home/tangyuxin/latex_work_space`; historical M8 queries are
engineering regressions and do not redefine this contract.

## Execution modes

- `DIRECT`: the operator consumes and/or produces encoded columns without logical-row
  materialization.
- `PARTIAL`: every supported encoded region is processed directly, while an explicitly reported
  subset uses the generic path.
- `SCALAR_FALLBACK`: the generic operator reads logical values one at a time without first
  materializing a complete page.
- `MATERIALIZED`: an encoded region is converted to a plain logical-row column before the operator.

Page authentication, segment authentication, and outer LZ4 decompression are read-path properties;
they do not by themselves change the operator mode.

## Encoding/operator matrix

The matrix applies to the data types and operator forms exercised by Q1--Q10 and QT1--QT3. It is
not a promise to support every SQL expression or relation operator.

| Encoding | Filter | Aggregation | Expression | Window | Timestamp join | Slice |
| --- | --- | --- | --- | --- | --- | --- |
| RLE | DIRECT | DIRECT | DIRECT | DIRECT | DIRECT | DIRECT |
| Dictionary | DIRECT | DIRECT | DIRECT | DIRECT | DIRECT | DIRECT |
| TS2Diff | SCALAR_FALLBACK | DIRECT | PARTIAL | DIRECT when the window remains a region | SCALAR_FALLBACK | DIRECT |
| Plain/other | existing generic path | existing generic path | existing generic path | existing generic path | existing generic path | existing generic path |

TS2Diff `PARTIAL` expression support is limited to transformations that preserve its encoded
semantics. Unsupported transformations must not be labelled `DIRECT`.

## Query ownership

The machine-readable catalogue is
`benchmarks/confidential-segments/paper_queries.json`. Q1--Q10 are the real-data queries. QT1--QT3
are the five-sensor synthetic query templates. A benchmark run must reject unknown query IDs rather
than silently adding historical queries to the paper result.

## Gate

Before performance measurement:

1. Results must match the ordinary/uncompressed oracle, including timestamps, nulls and row count.
2. RLE and Dictionary paths covered by the matrix must be `DIRECT`.
3. TS2Diff must not claim more support than the matrix.
4. Any fallback must report its operator, reason and affected row/page/segment scope.
5. `MATERIALIZED` and row-sized filter arrays are forbidden on supported direct paths.

The authenticated page bridge carries row identity as `LogicalPositionRanges`: contiguous matches
occupy one run regardless of logical row count. Per-row `long[]` expansion is retained only by the
legacy `getLogicalPositions()` compatibility boundary, and descending physical reordering may use
the existing `Column.getPositions()` boundary because `Column` has no reverse-region view.
