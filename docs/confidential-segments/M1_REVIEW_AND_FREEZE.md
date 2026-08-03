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

# CCDB-AS-1.0 M1 review and freeze record

Decision: **APPROVED AND FROZEN FOR M2 IMPLEMENTATION**

Review date: 2026-07-28

Inputs: `goal.md`, M0 repository audit, B0 focused tests and M0 micro baseline
Normative documents: `AUTHENTICATED_SEGMENT_FORMAT_V1.md`,
`TEST_AND_BENCHMARK_SPEC_V1.md` and `M1_REVIEW_CHECKLIST.md`

Approved amendments: `DA-001_HEADER_REWRAP_NONCE.md` (required header rewrap key epoch; no segment
or adapter layout change) and `DA-002_TS2DIFF_LOGICAL_PACK_COUNT.md` (B0 pack count correction; no
serialized layout change), plus `DA-003_IN_PLACE_REWRAP_EPOCH.md` (equal-length, fixed-offset,
crash-atomic metadata-only rewrap; no segment or adapter layout change).

This is the required design gate before additional encoding-specific encryption code. The review
checks architecture, format, security identity/dependencies, lifecycle, query coverage,
compatibility and evidence rules together. At the time of this M1 review, a separate independent
review was planned for G4 and was not replaced by the design freeze. The project-owner decision of
2026-08-03 later superseded that final-admission requirement without changing this frozen design:
`INDEPENDENT HUMAN SECURITY REVIEW: OUT OF SCOPE — NOT EVALUATED` and
`G4 FINAL GATE: OUT OF SCOPE — NOT EVALUATED`. Neither status is PASS.

This record reviews M1 design only. Existing M2--M9 code/evidence in the dirty workspace is outside
this gate and neither strengthens nor weakens an M1 result. No Java feature, production writer,
reader, codec, adapter or fuzz target is authorized by this record.

## 1. Review result by exit condition

| M1 exit condition | Evidence | Result |
| --- | --- | --- |
| RLE, Dictionary and TS_2DIFF map to one contract | Format sections 1, 8 and 10; mappings below | PASS |
| No missing identity/dependency/lifecycle field found | 216-byte descriptor; authenticated header/directory/manifest; epoch records | PASS |
| Writer/reader/query/append/recovery/compaction close the loop | Format sections 6--12 | PASS |
| Every prototype file has disposition | Section 4 of this record | PASS |
| Immutable version and amendment rule | `CCDB-AS-1.0`, TsFile v5, explicit amendment rule | PASS |
| Test/benchmark/attack specification frozen | `TEST_AND_BENCHMARK_SPEC_V1.md` | PASS |

No blocking design question remains unanswered. M2 may implement common infrastructure. M2 must
not add an encoding-specific field to the common descriptor or weaken a PASS condition.

### 1.1 Required-deliverable audit

| ID | Required M1 deliverable | Normative evidence | Result |
| --- | --- | --- | --- |
| D01 | Unified SegmentDescriptor field table and canonical binary layout | Format sections 3--5, especially exact 216-byte offset table and defaults | PASS |
| D02 | AAD order, domain separation, versions and defaults | Format sections 2.1 and 5.1--5.2 | PASS |
| D03 | Key hierarchy, nonce lifecycle, append/recovery state machine | Format sections 6--7 and 12; DA-001 and DA-003 | PASS |
| D04 | Authenticated directory/manifest structure and boundary | Format sections 8--9, including boundary table | PASS |
| D05 | RLE/Dictionary/TS_2DIFF per-field adapter mapping | Format sections 10 and 10.5; DA-002 | PASS |
| D06 | QueryRequirement to SegmentSelection input/output contract | Format section 11 | PASS |
| D07 | Outer compression/whole-page fallback decision table | Format section 11.1 | PASS |
| D08 | Format/version/feature compatibility matrix | Format sections 2 and 2.1 | PASS |
| D09 | Current AGCM/PGCM/TS_2DIFF file disposition | Section 4 of this record | PASS |
| D10 | Blocking decisions, resolved conclusions and human decisions | Sections 3 and 7 of this record | PASS |

The actionable review checklist is `M1_REVIEW_CHECKLIST.md`. Its M1 rows are complete; rows that
explicitly belong to implementation, measured gates or deployment policy remain evidence gaps and
must not be read as G1/G2/G3/G4 PASS.

## 2. Threat/security review

The reviewed attacker may read, modify, delete, copy, replace, reorder or truncate file bytes and
may move valid ciphertext within the same key domain. The attacker may present the wrong master
key and trigger crashes, append and recovery. JVM, running code and in-process keys remain trusted.

Coverage reasoning:

- Cross-file and cross-generation moves fail because fileId/fileEpoch/generation are canonical AAD.
- Cross-schema/page/column/encoding/type/ordinal moves fail because those identities are canonical
  descriptor fields.
- Segment content changes fail GCM; descriptor changes fail GCM; directory changes fail its GCM;
  page list/order/delete/duplicate and footer metadata changes fail the manifest.
- Dictionary IDs bind their RLE prefix and whole-map root through the authenticated transitive
  predecessor chain; RLE binds exact prefix/bit width; TS_2DIFF restart fields stay inside
  authenticated ciphertext and aligned bitmap is a named dependency.
- A forced epoch reservation precedes nonce issue, recovery never resumes an old epoch, and
  rewrite creates a new root key. This covers crash/append nonce reuse.
- Selected ciphertext digests are preflighted for the full selection before result publication,
  preventing a later-page mutation from yielding a successful partial result.
- Length/count/varint caps and checked arithmetic bound parser allocation.

Residual boundaries are explicit: in-process memory, controlled JVM/OS, access pattern, timing,
result size, and whole-file rollback without external generation are not protected.

## 3. Blocking questions and frozen answers

| Question | Frozen answer |
| --- | --- |
| Is one physical boundary forced on all encodings? | No. One common descriptor/codec/dependency contract; natural RLE runs, Dictionary values/IDs and TS_2DIFF packs remain different. |
| Does encrypted data become a `Column`? | No. Only verified compressed plaintext enters adapters; existing columns stay crypto-free. |
| How is external identity bound? | Exact canonical 216-byte descriptor plus file and measurement commitments in AAD. |
| How are delete/reorder/truncate attacks detected? | Authenticated per-page directory plus encrypted completed file manifest with ordered page records and roots. |
| How is nonce uniqueness made deterministic? | Forced epoch reservation, 32-bit domain plus monotonic 64-bit counter, never resume an epoch after recovery. |
| How is an incomplete file's DEK recovered? | Version-5 crypto header with wrapped root DEK is forced before pages. |
| What happens on whole-file rollback? | External generation hook detects it; otherwise report internal-only rollback protection. |
| What is the default leakage mode? | STRICT. PERFORMANCE is explicit and reports its authenticated metadata leakage separately. |
| How are query segments chosen? | Physical query extraction produces `QueryRequirement`; selector computes a conservative cover and dependencies. No ordinal API is exposed to users. |
| Can COUNT omit dictionary values? | Yes, when authenticated count/null/deletion facts suffice. Value output/comparison loads the v1 whole-map segment. |
| How is partial streaming failure handled? | Verify manifest/directories and preflight all selected ciphertext/dependency digests before publishing the first result. |
| What happens with outer compression? | Independent per-segment compression in segment-capable mode; otherwise one authenticated whole-page segment with a reason code. |
| Is encoded compression preserved? | Yes: original ordered plaintext slices concatenate byte-for-byte to B0 encoded plaintext. |
| Does “compression does not decrease” mean total file size? | The frozen default G2 is encoded payload as stated in `goal.md`; total file ratio/amplification is always reported. G2b activates only by explicit project decision. |
| Are AGCM/PGCM v1 supported formats? | No. Prototype-only; production reader rejects them, optional offline migration is explicit. |
| What does an old reader do? | It rejects TsFile version 5 at version dispatch. Feature-off files retain the old version/layout. |
| What is the v1 Dictionary layout? | Exactly one whole-map `DICT_VALUES` segment plus one ID prefix and complete RLE ID-run segments. |
| Can one dependency field express all three encodings? | Yes for frozen v1: one direct predecessor plus a directory-authenticated acyclic transitive closure. RLE, whole-map Dictionary and TS_2DIFF each map to a linear predecessor chain. |
| Are multiple Dictionary value blocks a v1 option? | No. They need fan-in/dependency-set semantics and therefore a numbered format amendment; v1 deliberately pays whole-map read cost. |
| Can implementation discovery change v1? | Only through a numbered amendment followed by a new three-encoding/security/benchmark review. |

## 4. Prototype disposition table

`RETAIN` means preserve a compatible capability, not freeze current code unchanged. `REFACTOR`
means migrate it to CCDB-AS-1.0. `REPLACE` means the current protocol/path must not survive.
`RESTORE` means remove incidental whitespace/behavior unrelated to the feature.

| Current workspace artifact | Decision | M2+ action |
| --- | --- | --- |
| `messages.properties`, `messages_zh.properties` | RETAIN/REFACTOR | Keep paired localized entries; replace ad-hoc messages with stable error categories and test packaged bundles. |
| root/java/tsfile POM whitespace diffs | RESTORE | Drop formatting-only changes; add only dependencies/plugins justified by implementation. |
| `TSFileConfig.java` | REFACTOR | Add an explicit v5/secure writer policy only after freeze; feature-off version, defaults and bytes remain unchanged. |
| `EncryptUtils.java` | REFACTOR | Move root-DEK generation, key ID/provider, HKDF and zeroization into `FileCryptoContext`; avoid long-lived global key cache. |
| `IEncryptor.java`, `IDecryptor.java` buffer defaults | RETAIN | Preserve third-party compatibility; formal AEAD with external AAD/caller nonce lives in the segment codec rather than weakening legacy APIs. |
| `MetaMarker.java` | REFACTOR | Reserve one non-colliding `CRYPTO_EPOCH` marker with bounded v5-only dispatch; old versions never consume it. |
| `EncryptionType.java` AES_GCM ID | RETAIN | Keep stable registered ID; version-5 feature dispatch is separate from legacy encryption level. |
| `AES_GCM.java` | REFACTOR | Keep JCE primitive and strict key validation; add caller nonce/AAD ByteBuffer API; no random nonce allocation inside primitive. |
| `AesGcmEnvelope.java` | REPLACE | AGCM v1 serializer/parser becomes prototype migration code or is deleted; formal ASC/header/manifest containers use v1 spec. |
| `PageDataCrypto.java` | REPLACE | Become common authenticated-segment dispatch; no TS_2DIFF conditionals in common package. |
| `Ts2DiffPackAead.java` | SPLIT/DELETE | Move pack-boundary/direct-column parsing to `Ts2DiffSegmentAdapter`; delete PGCM security protocol and independent AAD/index logic. |
| `TsFileIOWriter.java` | REFACTOR | Own file context, early header, epoch reservation, ordinals, directory roots, manifest and completion. |
| `TsFileWriter.java` | REFACTOR | Propagate context/config without generating independent keys or replacing legacy constructor semantics. |
| `AbstractTableModelTsFileWriter.java` | REFACTOR | Same context propagation as tree writer. |
| `AlignedChunkGroupWriterImpl.java` | REFACTOR | Propagate one file context and stable aligned column ordinals; do not allocate per-column keys/nonces. |
| `NonAlignedChunkGroupWriterImpl.java` | REFACTOR | Propagate the same file context and stable measurement identity to non-aligned chunks. |
| `ChunkWriterImpl.java` | REFACTOR | Supply chunk/page identity to common writer dispatch; remove any anonymous page encryption call. |
| `TimeChunkWriter.java` | REFACTOR | Share TS_2DIFF adapter and authenticated time-directory rules with value chunks. |
| `ValueChunkWriter.java` | REFACTOR | Propagate aligned column/bitmap dependencies without owning crypto state. |
| `ForceAppendTsFileWriter.java` | REPLACE | Verify manifest/external generation, retain root context, create new generation/epoch; never merely reuse random-nonce DEK state. |
| `PageWriter.java` | REFACTOR | Call adapter analyzer and common codec; preserve whole-page fallback and byte-identical feature-off path. |
| `TimePageWriter.java` | REFACTOR | Remove direct PGCM call; use common TS_2DIFF adapter with page/column identity. |
| `ValuePageWriter.java` | REFACTOR | Same; aligned bitmap becomes named dependency. |
| `TsFileSequenceReader.java` | REFACTOR | Dispatch v5, unwrap/authenticate early header, verify manifest before metadata/statistics use. |
| `TsFileReader.java` | REFACTOR | Establish query-level publication/abort boundary and never retry v5 as legacy after secure failure. |
| `ChunkReader.java` | REFACTOR | Supply authenticated page identity/directory and query requirement; no anonymous page decryptor. |
| `LazyLoadPageData.java` | REPLACE | General range/segment source with bounded buffer reuse; remove encrypted-TS_2DIFF-specific methods. |
| `ValuePageReader.java` | REFACTOR | Consume selector output and verified adapter columns; keep existing segmented-column construction. |
| future `TimePageReader`/`PageReader` changes | REFACTOR | Apply the same selector/adapter contract to non-aligned and time paths. |
| `TsBlockUtil.java` | RETAIN/REVIEW | Keep crypto-free column utilities; accept verified existing columns only and preserve feature-off behavior. |
| `DeltaEncodedColumn.java` | RETAIN/REVIEW | Preserve direct TS_2DIFF representation and summaries; remove any key/ciphertext/authentication responsibility. |
| `DictionaryColumn.java` | RETAIN/REVIEW | Preserve dictionary execution semantics; bounds/remap checks belong in the verified adapter boundary. |
| `AesGcmTest.java` | REWRITE/EXPAND | Keep primitive known-answer/tamper cases; add descriptor/AAD/directory/manifest vectors and attack matrix. |
| `EncryptedTsFileReadWriteTest.java` | REWRITE/EXPAND | Migrate from AGCM/PGCM assertions to v5 compatibility, query selection and lifecycle cases. |
| `AesGcmPageCryptoBenchmarkTest.java` | RETAIN AS ORIENTATION | Do not use as G1 evidence; fold primitive cost into final benchmark variants. |
| `B0EncodingBaselineTest.java` | RETAIN AS M0 TOOL | Explicit opt-in only; not a final acceptance benchmark. |
| `AES_GCM_FORMAT.md` | MARK PROTOTYPE | Retain historical description with a prominent prototype-only notice; normative format is CCDB-AS-1.0. |
| `CONFIDENTIAL_COMPRESSIOTDB_FEATURE_REPORT.md` | REWRITE LATER | Preserve prototype evidence, remove claims superseded by v1, and link final raw evidence/dashboard. |
| `goal.md` | RETAIN | Authoritative task/acceptance source, not generated output. |

The table is the M1 disposition of the prototype/freeze-input inventory recorded in
`M0_BASELINE.md`. Any common-security, adapter, lifecycle, query, CLI or benchmark file that is
already present from later workspace activity is **OUTSIDE M1 EVIDENCE**: it must be reviewed in
its own milestone against this disposition and cannot retroactively select or redefine v1.

## 5. Three-encoding field mapping

| Common concept | RLE | Dictionary | TS_2DIFF |
| --- | --- | --- | --- |
| Natural data segment | one or more complete internal runs | complete RLE ID runs | one or more complete packs |
| Prefix/dependency | package length + bit width; aligned bitmap predecessor when applicable | ID runs -> ID prefix -> one whole map -> aligned bitmap when applicable | floating metadata prefix and/or aligned bitmap predecessor when applicable |
| Descriptor kind | `RLE_RUNS` | `DICT_VALUES`, `DICT_IDS` | `TS2DIFF_PACKS`, `ALIGNED_BITMAP` |
| Logical count | repeat count or useful packed values | decoded ID count | first value plus residual count |
| Adapter parameters | prefix `(bitWidth,packageLength)`; runs `(bitWidth,0)` | map `(entryCount,mapBytes)`; ID prefix `(bitWidth,packageLength)`; runs `(bitWidth,0)` | prefix `(maxPointNumber,declaredCount)`; packs `(packCount,0)` |
| Direct existing column | RLE or primitive packed column | RLE or DictionaryColumn | DeltaEncodedColumn |
| Invalid dependency | wrong prefix/bit width/boundary | root/version/missing entry/ID overflow | bitmap/root/count/restart mismatch |

The common package does not know these meanings; it authenticates stable descriptor bytes and
dependency roots. Encoding adapters interpret them after verification. Section 10.5 of the format
is normative if this summary omits a field.

## 6. Required M2 implementation order

1. Restore incidental POM changes and establish stable failure/i18n behavior.
2. Implement immutable descriptor/AAD/key/nonce types and golden-vector contract tests.
3. Implement encrypted/verified type boundary and generic codec using synthetic fixtures for all
   three segment kinds.
4. Implement bounded strict/performance directory and manifest parsers with negative tests.
5. Implement early header and epoch reservation lifecycle in isolated writer/reader tests.
6. Only after the generic attack matrix passes, migrate the TS_2DIFF prototype in M3; then RLE and
   Dictionary adapters in M4/M5.

If a step exposes a v1 defect, work pauses for a numbered amendment. It does not patch a special
case into `Ts2DiffPackAead` or create a second envelope.

Post-freeze factual amendments are tracked explicitly. DA-002 corrects the TS_2DIFF default
logical pack count (`residualCount + 1`, up to 129 for the current encoder) without changing any
CCDB-AS-1.0 serialized format or the RLE/Dictionary mappings. DA-003 fixes metadata-only rewrap to
preserve header/metadata offsets through an equal-length staged replacement; unequal-length wraps
require full rewrite.

## 7. Review limitations and follow-up

The M1 design is frozen, but the project is not complete. At the M1 boundary there is no accepted
implementation evidence for a v1 codec, directory, manifest or selector; code that may already
exist in the dirty workspace is evaluated only by its later milestone. G1/G2/G3/G4 have no M1 PASS
evidence, and the M0 prototype record contains three old MissingResource failures. These are
M2--M9 work, not waived items.

All M1-blocking format questions are resolved in section 3. The following decisions still require
project/deployment owners, but do not change the frozen v1 bytes and therefore do not block this
design gate:

| Human decision | Frozen default until decided | Trigger / cost |
| --- | --- | --- |
| Promote final physical-file compression to hard G2b | Not requested; always report `C_file` and amplification | Promotion can make tag/directory overhead a hard project blocker and may require larger segments or metadata reduction |
| Configure an external trusted generation source | Absent and explicitly reported as `FILE_INTERNAL_ONLY` | Without it, whole-file rollback remains outside the protection boundary |
| Approve PERFORMANCE leakage mode for a deployment | STRICT | PERFORMANCE exposes authenticated logical/time/offset metadata for speed |
| Choose target segment size and cost thresholds | No universal constant; candidate RLE target 4--64 KiB and one natural unit elsewhere | Requires later controlled G1/G2/G3 evidence; bad thresholds increase tags, I/O or full-scan cost |
| Add Dictionary entry-block selection | Not in v1; whole-map only | Requires a numbered dependency-set/fan-in amendment and renewed three-encoding/security review |

Missing golden vectors, parser executions, crash trials, attack results and benchmark measurements
are later evidence gaps. M1 fixes their required categories and expected fail-closed outcome; it
does not manufacture data or claim a gate passed.
