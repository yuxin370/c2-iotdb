# M0 facts and baseline record

Status: **complete for design entry**  
Recorded: 2026-07-28 Asia/Shanghai  
B0: `7894a9a484148a7678db86776efa661add3fbdc1`  
Upstream import baseline: `62a8a75e5635689959e40aa9d3ffd827fb170acf`

This record distinguishes immutable repository facts, the uncommitted AGCM/PGCM prototype, and
measurements. The micro numbers below are M0 orientation data only. They are not evidence for any
G1/G2/G3 pass.

## 1. Environment manifest

| Item | Frozen value |
| --- | --- |
| Host | `ruc-NF5468M6` |
| OS | Ubuntu kernel `6.14.0-37-generic`, x86-64 |
| CPU | 2 sockets, Intel Xeon Gold 5318Y, 24 cores/socket, SMT on, 96 logical CPUs |
| NUMA | 2 nodes: `0-23,48-71` and `24-47,72-95` |
| Cache | L1d 2.3 MiB total, L2 60 MiB total, L3 72 MiB total |
| JDK | Ubuntu OpenJDK `21.0.11+10`, 64-bit Server VM |
| Maven | 3.8.7 |
| Compile release | Java 17 as declared by `tsfile/pom.xml` |
| JCE | SunJCE; `AES/GCM/NoPadding`; unlimited crypto policy |
| Locale/encoding | `en`, UTF-8 |
| Baseline cache state | warm JVM / warm filesystem cache for the M0 micro run |

Final experiments must additionally freeze CPU governor, CPU affinity, NUMA binding, heap size,
GC, storage device, cache preparation and concurrency. M0 did not control those variables, so its
throughput is deliberately not compared to secure code.

## 2. Reproduction

The B0 snapshot was made without touching the dirty worktree:

```bash
git archive --format=tar 7894a9a | tar -xf - -C /tmp/confidential-b0
cd /tmp/confidential-b0/tsfile
```

The focused correctness command was:

```bash
mvn -Pwith-java -pl :tsfile -am \
  -Dspotless.check.skip=true -Dcheckstyle.skip=true \
  -Dtest=IntRleDecoderTest,LongRleDecoderTest,DictionaryDecoderTest,DeltaBinaryEncoderIntegerTest,DeltaBinaryEncoderLongTest,DeltaEncodedColumnTest,SegmentedColumnTest,EncodedColumnFilterUtilsTest,PageReaderPushDownTest,AlignedPageReaderPushDownTest,PageWriterTest,TimePageWriterTest,ValuePageWriterTest \
  -Dsurefire.failIfNoSpecifiedTests=false test
```

The formatting gates are skipped only because the immutable B0 source has three pre-existing
Spotless differences under the locally resolved formatter. This does not skip compilation or
tests. Both configured Surefire executions reported `86 tests, 0 failures, 0 errors, 0 skipped`.

The opt-in M0 micro command was:

```bash
mvn -Pwith-java -pl :tsfile \
  -Dspotless.check.skip=true -Dcheckstyle.skip=true \
  -Dtest=B0EncodingBaselineTest \
  -Dconfidential.baseline.enabled=true test
```

The source is `B0EncodingBaselineTest`; the raw rows are in
`benchmarks/confidential-segments/raw/b0_micro_20260728.csv`. Maven executes the test in two
Surefire executions, which provides the two recorded runs.

## 3. First B0 data

| Encoding | Distribution | Encoded bytes | `C_payload` | Decode MiB/s, run 1 / run 2 | Allocated bytes/decode |
| --- | --- | ---: | ---: | ---: | ---: |
| RLE | 131072 values, 512-value runs | 771 | 680.010376 | 3053.25 / 2579.17 | 23,584 |
| Dictionary | 64 fixed text values | 99,856 | 19.689152 | 936.20 / 930.51 | 2,083,656 |
| TS_2DIFF | bounded integer random walk | 81,299 | 6.448886 | 1664.11 / 1608.16 | 179,056 |

`C_payload = logical_raw_bytes / encoded_plaintext_bytes`. Dictionary logical bytes are the sum of
the UTF-8 value lengths; integer logical bytes are value count times four. Decode throughput uses
logical raw bytes. Allocation is the current thread's allocated-byte counter around one complete
direct-column decode.

This is intentionally small and warm. It does not measure TsFile I/O, query QPS, p95/p99, RSS,
live heap, direct buffers, GC, cold cache or concurrency. Those remain mandatory in the frozen
benchmark specification.

## 4. Three physical encoding paths

### 4.1 RLE

Writer chain:

```text
MeasurementSchema/TSEncodingBuilder
  -> IntRleEncoder or LongRleEncoder
  -> RleEncoder.flush
  -> unsigned-varint package length
  -> shared bitWidth byte
  -> complete rle-run or bit-packed-run sequence
  -> PageWriter/ValuePageWriter
  -> outer compressor
  -> page body
```

The grammar in `RleEncoder` is authoritative. A package is
`<varint byteLength><bitWidth><run>*`. An RLE run is
`<varint repeatCount<<1><padded repeated value>`. A bit-packed run is
`<header=(groupCount<<1)|1><lastBitPackedNum><group payload>`. `IntRleDecoder.readColumn` and
`LongRleDecoder.readColumn` return one complete internal run as a
`RunLengthEncodedColumn` or an array column. Therefore the minimum authenticated natural unit is
one complete internal run; the package length and bit width are authenticated dependencies.

Reader/query chain:

```text
ChunkReader/AbstractAlignedChunkReader
  -> LazyLoadPageData
  -> PageReader or ValuePageReader
  -> Decoder.readColumn
  -> RunLengthEncodedColumn / packed array Column
  -> SegmentedColumnBuilder
  -> EncodedColumnFilterUtils / scan / join / aggregation
```

### 4.2 Dictionary

Writer chain:

```text
TSEncodingBuilder.DictionaryBuilder
  -> DictionaryEncoder
  -> insertion-ordered map: varint entryCount + (varint byteLength + bytes)*
  -> IntRleEncoder for dictionary IDs
  -> PageWriter/ValuePageWriter
  -> outer compressor
  -> page body
```

Reader/query chain:

```text
PageReader or ValuePageReader
  -> DictionaryDecoder.initMap
  -> IntRleDecoder.readColumn for IDs
  -> RunLengthEncodedColumn when one ID repeats
     or DictionaryColumn.create(dictionary, ids)
  -> SegmentedColumnBuilder
  -> encoded-column filter / projection / aggregation
```

The map and ID stream have a real dependency: every selected ID segment must bind the dictionary
identity/version/root, and ID bounds must be checked before constructing a `DictionaryColumn`.

### 4.3 TS_2DIFF

Writer chain:

```text
TSEncodingBuilder.DeltaBuilder
  -> DeltaBinaryEncoder.IntDeltaEncoder or LongDeltaEncoder
  -> packs of at most 128 logical values
  -> count, width, minDelta, firstValue, bit-packed residuals
  -> PageWriter/TimePageWriter/ValuePageWriter
  -> outer compressor
  -> page body
```

Reader/query chain:

```text
ChunkReader/AbstractAlignedChunkReader
  -> TimePageReader plus PageReader/ValuePageReader
  -> DeltaBinaryDecoder.readColumn
  -> DeltaEncodedColumn
  -> SegmentedColumnBuilder
  -> compressed filter / SUM / AVG / expression paths
```

Each pack contains its own restart state, so a complete pack is the minimum natural unit. The
aligned value-page row count and bitmap are a separate dependency object. The current prototype's
selective path exists only in `LazyLoadPageData -> ValuePageReader` for uncompressed aligned
TS_2DIFF values; it is not a complete time-predicate path.

## 5. Query execution facts

- `PageReader.writeDirectColumnSegments` couples scalar time decoding with one value segment at a
  time and appends selected regions to `SegmentedColumnBuilder`.
- `ValuePageReader.writeDirectColumnPackages` preserves full encoded segments when bitmap,
  deletion and selection permit it; otherwise it appends regions/nulls without forcing a page-wide
  value array.
- `SeriesScanOperator`, `AlignedSeriesScanOperator`, table scan and time join enable segmented
  builders. `EncodedColumnFilterUtils` consumes RLE, Dictionary and Segmented columns.
- `CompressedColumnAggregationUtils` and the IoTDB accumulators consume compressed summaries or
  selected encoded values. Crypto state must not enter any of these `Column` classes.

## 6. Prototype snapshot

The tracked diff against B0 had SHA-256
`b7e69ab77518e95d9a0a48ad8e2b25a501c3c6e6fa6d3a5090f330f49f40da95` when this audit was
recorded. It comprised 20 tracked files, 350 insertions and 158 deletions. The important untracked
hashes were:

| Artifact | SHA-256 |
| --- | --- |
| `AES_GCM_FORMAT.md` | `5802f09a7351280633cd169faa04f39e67a87f5be806c7da4d8361a727000994` |
| `CONFIDENTIAL_COMPRESSIOTDB_FEATURE_REPORT.md` | `bf07ba67a7b9537fe1407bff8650413f39b18eea3a28b40b4e9149a8ffd80bcc` |
| `AES_GCM.java` | `989b30fac357187e618ed0abf4556e5df591db63f398c0696ce3ce70ac5dd8cc` |
| `AesGcmEnvelope.java` | `fb33bd14f30c0187d08ff24b136ad517357c45309a34147a2252749e6d2360f4` |
| `PageDataCrypto.java` | `db6e5cd0a0b2aa7c8e05d4b34acfb04ddc258bd5e68705b0f9559ca7c266a447` |
| `Ts2DiffPackAead.java` | `1f7c1b4b3023c0ffb910ea9e73b38ab22522215e588f5418f7f53e445b259b76` |
| `AesGcmTest.java` | `7310e5d403cbe0aca08a08b4c80ddcc0f162c874f79d95861b81ca0fa9e43dcd` |
| `EncryptedTsFileReadWriteTest.java` | `daeab0b8934e654ca20b338033344ef57413c52249bc41f17e4dac3cd7fb9126` |

`AGCM v1` and `PGCM v1` are **prototype-only**. They are not an on-disk compatibility promise.

Reusable evidence:

- SunJCE AES-GCM round-trip, wrong-key and tamper detection are viable.
- Whole-page compress-then-encrypt can preserve old page skipping by storing the envelope size in
  `PageHeader.compressedSize`.
- A TS_2DIFF pack can be opened independently and handed to `DeltaBinaryDecoder.readColumn`.
- Per-file random DEK creation and complete-file force-append propagation have a working vertical
  prototype.

Known gaps that the frozen design must resolve:

- no external identity in AAD;
- no authenticated directory or file manifest;
- random stored nonce per frame rather than a lifecycle allocator;
- wrapped DEK only in the footer;
- no RLE or Dictionary authenticated segments;
- incomplete time/non-aligned/query extraction paths;
- whole-page fallback for all outer-compressed pages;
- no crash-safe append/recovery/compaction nonce state.

## 7. Existing prototype test failure record

Surefire reports dated 2026-07-27 contain exactly three failures:

- `AesGcmTest`: 7 tests, 2 failures;
- `EncryptedTsFileReadWriteTest`: 5 tests, 1 failure.

All three expected `EncryptException` but observed `MissingResourceException`. The missing bundle
keys were `error.encrypt.ts2diff_frame_reordered` and
`error.encrypt.aes_gcm_authentication_failed`. The source resource files now contain those keys,
but the reports are authoritative for the last recorded run and are not rewritten as green M0
evidence. M2 must rebuild resources and rerun the tests after the error taxonomy is unified.

## 8. Measurement contract entering M1

The final harness must run B0, Boff, whole-page, segment-all, selective-materialize and
selective-direct with identical data, encoding, page size, compressor, heap, CPU/NUMA affinity,
cache state and result semantics. It must retain per-run CSV; use at least ten valid randomized,
interleaved repetitions; compute median, p95/p99 and paired-bootstrap 95% confidence intervals;
and invalidate a run when repeated-B0 noise exceeds 1%.

The complete frozen matrix and PASS/FAIL formulas are in `TEST_AND_BENCHMARK_SPEC_V1.md`.
