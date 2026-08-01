# M4 RLE adapter implementation evidence

Status: **ADAPTER COMPLETE; SYSTEM INTEGRATION REMAINS M6/M7**  
Design: `CCDB-AS-1.0`  
Date: 2026-07-28

`RleSegmentAdapter` implements the repository's actual hybrid grammar:

- canonical unsigned-varint package length plus shared bit-width are one exact
  `ENCODING_PREFIX` dependency;
- `RLE_RUNS` contains only whole repeated or bit-packed runs;
- a repeated run validates its count and complete padded value;
- a bit-packed run validates group count, tail count and complete payload and is indivisible;
- authenticated logical ranges and, for time pages, min/max select runs without opening preceding
  runs;
- selected repeated runs remain `RunLengthEncodedColumn`; mixed results use `SegmentedColumn`;
- BOOLEAN, INT32, DATE, INT64, TIMESTAMP, FLOAT and DOUBLE share the same adapter/container path;
- aligned bitmap and floating-point overflow metadata are authenticated transitive dependencies.

`SegmentPolicy.targetBytes` accepts only the frozen 4--64 KiB range. Grouping stops only between
natural runs and an atom larger than the target remains intact.

`RleSegmentAdapterTest` passed twice with 6/6 and covers maximum 32,767 repeats, a bit-packed tail,
logical-boundary and time selection, aligned row mapping, every legal primitive type, raw floating
point fallback, coalescing, non-canonical/truncated runs, invalid tail/width and authenticated
bit-width descriptor tampering. The combined M3/M4/security command in the M3 evidence passed twice
with 31/31.

The opt-in report is reproducible with:

```bash
mvn -Pwith-java -pl :tsfile -am \
  -Dspotless.check.skip=true -Dcheckstyle.skip=true \
  -Dtest=M4RleSegmentBenchmarkTest -Dsurefire.failIfNoSpecifiedTests=false \
  -Dconfidential.m4.benchmark.enabled=true \
  -Dconfidential.m4.benchmark.output=/home/tangyuxin/iotdb-homo/confidential-compressiotdb/benchmarks/confidential-segments/raw/m4_rle_tag_amplification_20260728.csv test
```

Raw data is in
`benchmarks/confidential-segments/raw/m4_rle_tag_amplification_20260728.csv`. For the exact M0
131,072-value/512-run workload, per-run segmentation used 257 total segments and 4,112 tag bytes
(5.333333x of the 771-byte encoded payload); every 4--64 KiB target safely coalesced it to two total
segments and 32 tag bytes (0.041505x). For the 16,910-byte alternating bit-packed workload, the
4/8/16/32/64 KiB targets produced 5/3/2/1/1 data segments and tag amplification
0.005677/0.003785/0.002839/0.001892/0.001892 respectively.

These are M4 storage/overhead facts, not final G1/G2/G3 performance results. A production default
must also account for query selectivity in M8; M4 therefore exposes the bounded policy instead of
hard-coding one workload's winner.
