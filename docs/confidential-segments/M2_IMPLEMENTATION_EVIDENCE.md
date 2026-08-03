# M2 common authenticated-segment implementation evidence

Status: **COMPLETE FOR M3 ENTRY**  
Design: `CCDB-AS-1.0` plus `DA-001`  
Date: 2026-07-28

This milestone proves the encoding-agnostic security substrate and its synthetic three-encoding
contract. It does not claim production adapters, query integration, lifecycle integration, or any
final G1/G2/G3/G4 result.

## 1. Deliverable audit

| M2 requirement | Implementation/evidence | Result |
| --- | --- | --- |
| Prototype disposition at M2 close | AGCM/PGCM were deprecated and default-disabled. M3 subsequently deleted the PGCM implementation and made it reject-only; AGCM alone remains behind explicit migration/test mode. | PASS |
| External AAD | `AadEncoder` serializes the exact descriptor identity; the detached `AES_GCM.seal/open` API accepts caller nonce and external AAD for heap/direct buffers. | PASS |
| Key separation | `FileCryptoContext` + RFC 5869 HKDF derive independent HEADER, SEGMENT, DIRECTORY, MANIFEST and EPOCH keys. | PASS |
| Nonce lifecycle | Forced `EpochReservationV1`, registered nonce domains and bounded `NonceAllocator`; exhaustion includes the `Long.MAX_VALUE` edge and cannot wrap. | PASS |
| Authenticated directory | Canonical `SegmentDirectoryCodec` plus strict encrypted and performance authenticated forms in `AuthenticatedSegmentContainerCodec`. | PASS |
| Authenticated manifest | `FileManifestCodec` authenticates header binding, standard metadata, ordered page records, directory roots, counts, completion and generation chaining. | PASS |
| Early crypto header | Bounded CSH1 v1.1 parser/verifier with DA-001 `headerKeyEpoch` rewrap separation. | PASS |
| Parser/error/telemetry | Checked lengths, canonical varints, stable `SecureFormatError`, paired English/Chinese resources and secret-free counters. | PASS |
| byte[]/heap/direct paths | Segment byte-array and heap/direct `ByteBuffer` inputs, direct detached primitive buffers, direct header/container parsing. | PASS |
| Unified benchmark harness | `M2AuthenticatedSegmentBenchmarkTest` emits raw correctness, throughput, payload compression, storage amplification and thread-allocation fields. | PASS |
| Three synthetic adapters | Real RLE, Dictionary and TS_2DIFF encoded payloads traverse the same direct-buffer container/AEAD path and can enter a decoder only through `VerifiedCompressedSegment`. | PASS |

The common package is `org.apache.tsfile.encrypt.segment`. A static search finds no encoding parser
or encoding-specific descriptor field there. The stable `SegmentKind` registry and generic data
segment ordering classification are the only RLE/Dictionary/TS_2DIFF names. Encoding parsing and
column construction remain outside the common package.

## 2. Generic attack matrix

| Attack/invariant | Direct test evidence | Result |
| --- | --- | --- |
| Ciphertext/tag/AAD descriptor modification | `AuthenticatedSegmentCodecTest.testTamperAndDescriptorSwapFailClosed` | PASS |
| Wrong root key and cross-file identity | `testWrongKeyAndCrossFileIdentityFailClosed` | PASS |
| Nonce exhaustion/wrap | `testNonceAllocatorNeverReusesOrWraps` | PASS |
| Reserved field, truncation, non-minimal/overflow varint | segment/container parser tests | PASS |
| Directory plaintext/tag/ciphertext modification | `testDirectoryTagAndCiphertextTamperFailClosedInBothModes` | PASS |
| Physical segment delete/duplicate/reorder | `testPhysicalDeleteDuplicateAndReorderFailClosed` | PASS |
| Cross-page replay | `testWrongKeyAndCrossPageDirectoryReplayFailClosed` | PASS |
| Missing dependency, gap/non-contiguous offset | `testMissingDependencyAndNonContiguousOffsetsAreRejected` | PASS |
| Header tamper/wrong key/oversize/truncation | `CryptoHeaderCodecTest` | PASS |
| Metadata-only rewrap nonce/key context | `testRewrapUsesNewHeaderKeyEpochAndContext` | PASS |
| Reservation force failure/crash/recovery | `EpochReservationCodecTest` | PASS |
| Manifest object tamper/delete/reorder/truncation | `FileManifestCodecTest` | PASS |
| Internal/external rollback | manifest generation-chain and external-generation tests | PASS |
| Prototype downgrade/fallback | default production guard test plus migration-mode regression isolation | PASS |
| Storage/verified/execution type boundary | neither `EncryptedSegment` nor `VerifiedCompressedSegment` is assignable to `Column`; the verified constructor is package-private | PASS |

These are the common M2 rows. Natural-boundary attacks for RLE, Dictionary and TS_2DIFF and all
deterministic authentication/nonce/publication-barrier regressions remain mandatory in M3--M7.
The later project-owner scope decision records:

```text
COVERAGE-GUIDED FUZZ: OUT OF SCOPE — NOT EVALUATED
INDEPENDENT HUMAN SECURITY REVIEW: OUT OF SCOPE — NOT EVALUATED
G4 FINAL GATE: OUT OF SCOPE — NOT EVALUATED
```

None is a PASS or a final-admission requirement.

## 3. Reproducible commands and results

Run from `confidential-compressiotdb/tsfile`:

```bash
mvn -Pwith-java -pl :tsfile -am \
  -Dspotless.check.skip=true -Dcheckstyle.skip=true \
  -Dtest=AesGcmTest,EncryptedTsFileReadWriteTest,AuthenticatedSegmentCodecTest,AuthenticatedSegmentContainerCodecTest,CryptoHeaderCodecTest,EpochReservationCodecTest,FileManifestCodecTest,M2AuthenticatedSegmentBenchmarkTest \
  -Dsurefire.failIfNoSpecifiedTests=false test
```

The component regression before the final combined run passed twice with 40/40 tests. The
prototype quarantine regression passed twice with 22/22 tests. The added synthetic/direct-buffer
and physical delete/duplicate/reorder slice passed twice with seven effective tests; its benchmark
method was skipped by default as intended.

After the byte-array/direct-container paths were added, the final combined command passed both
Surefire executions with 43 tests, zero failures/errors and one intentional opt-in benchmark skip
per execution: 84 effective tests passed in total.

The opt-in smoke command used 131,072 values, three warm-ups and ten measured repetitions per
encoding. It passed both Maven test executions and produced 30 raw rows at:

```text
benchmarks/confidential-segments/raw/m2_authenticated_segment_20260728.csv
```

The payload sizes and ratios exactly match the M0 encoded inputs: RLE 771 bytes / 680.010376,
Dictionary 99,856 bytes / 19.689152, and TS_2DIFF 81,299 bytes / 6.448886. The single-segment
strict containers were 993, 100,081 and 81,524 bytes respectively. These values report security
overhead and primitive-pipeline orientation only; they are not admissible as final G1/G2/G3
evidence.

## 4. M2 exit decision

- Generic attack rows above pass closed.
- The common package contains no encoding-specific descriptor/parser field.
- `EncryptedSegment` does not implement `Column`.
- `VerifiedCompressedSegment` is the only authenticated adapter input in the synthetic contract.
- Replacement, deletion, duplication, reordering and truncation are exercised before production
  adapters exist.
- The three former missing-resource regressions and all related focused tests are green.

Therefore M2 is complete and M3 may begin. M3 must migrate/delete the independent PGCM security
protocol; the explicit prototype migration switch is not a production compatibility promise.
