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

# CCDB-AS-1.0 M1 review checklist

Status: **M1 TECHNICAL CHECKLIST COMPLETE**

Review date: 2026-07-28

Decision record: `M1_REVIEW_AND_FREEZE.md`

An unchecked item labelled **BLOCKING** reopens the M1 freeze. Items labelled **LATER EVIDENCE**
belong to M2--M9 and must remain unclaimed here. This checklist evaluates design artifacts only;
it neither accepts existing implementation files nor reports G1/G2/G3/G4 as passed.

## A. Scope and evidence intake

- [x] **BLOCKING** Read the phase-one scope and security boundary before review.
- [x] **BLOCKING** Read `goal.md` only as final-goal context; retain the narrower M1 scope.
- [x] **BLOCKING** Inspect `M0_BASELINE.md` and the repository sources for RLE, Dictionary,
  TS_2DIFF, type/encoding/compressor IDs and v3/v4 version behavior.
- [x] **BLOCKING** Distinguish B0 facts, AGCM/PGCM prototype facts and later dirty-worktree
  implementation; none is silently treated as the frozen format.
- [x] **BLOCKING** M1 task actions change only `docs/confidential-segments/**`; no Java feature,
  production writer/reader/codec/adapter, fuzz target or destructive test is changed or run.
- [x] **BLOCKING** Missing experimental data is recorded as later evidence rather than generated
  or inferred during M1.

## B. Ten required design deliverables

| Check | Deliverable | Evidence to inspect | Result |
| --- | --- | --- | --- |
| [x] | D01 descriptor fields/layout | Format section 5: offsets are contiguous and sum to exactly 216 bytes; section 5.1 supplies defaults | PASS |
| [x] | D02 AAD/domain/version/defaults | Format sections 2.1 and 5.2 give exact byte order for header, reservation, directory, segment, manifest and wrap context | PASS |
| [x] | D03 keys/nonces/lifecycle | Format sections 6--7 and 12 plus DA-001/DA-003 define hierarchy, forced reservation and crash/append/rewrap/rewrite transitions | PASS |
| [x] | D04 directory/manifest boundary | Format sections 8--9 bind directories, ciphertext digests, ordered page records, metadata and completion | PASS |
| [x] | D05 three adapter mappings | Format section 10.5 maps every segment kind, logical range, dependency and codec parameter; DA-002 fixes pack count | PASS |
| [x] | D06 query selection contract | Format section 11 fixes normalized inputs, outputs, conservative cover, dependency closure and publication barrier | PASS |
| [x] | D07 compression/fallback table | Format section 11.1 distinguishes stored layout, reader materialization and reason codes | PASS |
| [x] | D08 compatibility matrix | Format section 2.1 covers v3/v4, v5 strict/performance/whole-page, prototypes, old readers and unknown features | PASS |
| [x] | D09 prototype disposition | Freeze record section 4 gives retain/refactor/replace/delete/restore action for AGCM/PGCM/TS_2DIFF inputs | PASS |
| [x] | D10 decisions and arbitration | Freeze record sections 3 and 7 separate resolved blockers from non-blocking human/deployment choices | PASS |

## C. Internal consistency and three-encoding fit

- [x] **BLOCKING** `EncryptedSegment -> VerifiedCompressedSegment -> existing Column` is the only
  permitted data-state transition; no encrypted object implements `Column`.
- [x] **BLOCKING** Descriptor offset/size arithmetic is contiguous: final adapter field ends at
  byte 216 with no implicit padding or locale/runtime serialization.
- [x] **BLOCKING** Absent time/dependency/feature values have one canonical all-zero spelling.
- [x] **BLOCKING** Every stored offset/count/length addition is checked before allocation or
  narrowing; non-minimal directory varints are malformed.
- [x] **BLOCKING** A descriptor has at most one direct predecessor and selection includes the full
  authenticated acyclic transitive closure.
- [x] **BLOCKING** RLE maps complete internal runs and never cuts a header, repeated value or
  bit-packed payload.
- [x] **BLOCKING** Dictionary v1 maps one whole map and complete ID RLE runs through
  `DICT_IDS -> ENCODING_PREFIX -> DICT_VALUES`; missing/out-of-range IDs fail closed.
- [x] **BLOCKING** TS_2DIFF maps complete restart packs and uses
  `logicalCount = residualCount + 1`; floating metadata and aligned bitmap are named predecessors.
- [x] **BLOCKING** The single-predecessor contract can express all three frozen mappings. Multiple
  Dictionary entry blocks are explicitly deferred because they require fan-in/dependency-set
  semantics.
- [x] **BLOCKING** Concatenating verified/decompressed plaintext slices in original ordinal order
  reproduces the exact B0 encoded plaintext.

## D. Security boundary and fixed negative-test design

These rows specify categories and expected behavior only. M1 does not implement a mutator,
coverage-guided fuzzer, exploit chain or external-target tool.

| Check | Fixed negative category | Expected stable result | Publication rule |
| --- | --- | --- | --- |
| [x] | wrong key, ciphertext/tag bit flip | `KEY_UNAVAILABLE` or `AUTHENTICATION_FAILED` | no plaintext/result |
| [x] | cross-file/generation/chunk/page/column/encoding/type/ordinal substitution | `IDENTITY_MISMATCH` or authentication failure | abort whole query |
| [x] | page/segment/directory delete, duplicate, reorder, overlap, truncation or appended garbage | manifest/directory authentication or malformed failure | abort before first result |
| [x] | unknown version, required flag, reserved bit or non-canonical length/varint | `UNSUPPORTED_SECURE_VERSION` or `MALFORMED_SECURE_FORMAT` | no legacy retry |
| [x] | RLE prefix/bit-width/run-boundary change | authentication, dependency or malformed failure | no partial column |
| [x] | Dictionary map/root/version/entry order/ID bounds change | `DEPENDENCY_FAILED`, authentication or malformed failure | missing entry is never null |
| [x] | TS_2DIFF count/width/minDelta/firstValue/floating metadata/bitmap change | authentication, dependency or malformed failure | no fallback to full unauthenticated decode |
| [x] | crash around header/reservation/container/footer/manifest force | incomplete generation is not query-visible; new epoch on recovery | no nonce-range resume |
| [x] | whole-file rollback | `ROLLBACK_DETECTED` with external generation; otherwise explicit `FILE_INTERNAL_ONLY` report | limitation is never hidden |
| [x] | failure after selection begins | selection-wide ciphertext/dependency digest preflight or query abort | never “successful but incomplete” |

## E. Lifecycle, query and compatibility closure

- [x] **BLOCKING** New file: header force precedes reservation force; reservation force precedes
  nonzero nonce issue.
- [x] **BLOCKING** Append/recovery never resumes an authenticated old epoch, including one without
  a completed manifest.
- [x] **BLOCKING** Rewrite/compaction/data-key rotation creates a new fileId/root DEK and reseals
  verified plaintext.
- [x] **BLOCKING** Metadata-only rewrap changes the header authentication epoch and commits through
  an equal-length, fixed-offset, crash-atomic staged replacement and completed manifest without
  changing segment ciphertext or standard-metadata offsets; incompatible lengths require rewrite.
- [x] **BLOCKING** Query input exposes semantics, never segment ordinals/offsets/nonces; output is
  an authenticated conservative cover with transitive dependencies.
- [x] **BLOCKING** Whole-page fallback remains v5 authenticated and carries a stable reason; it is
  not reported as selective.
- [x] **BLOCKING** Old readers reject v5 at version dispatch; new readers never reinterpret an
  AGCM/PGCM prototype as CCDB-AS-1.0.
- [x] **BLOCKING** STRICT is the default leakage mode; PERFORMANCE is an explicit deployment
  decision and both authenticate public fields.

## F. Evidence gaps and sign-off ledger

- [ ] **LATER EVIDENCE** Independent golden vectors and parser negative-vector executions.
- [ ] **LATER EVIDENCE** Implemented attack matrix and nonce audit.
- [ ] **LATER EVIDENCE** Crash/process recovery, append, compaction, rewrite and rewrap executions.
- [ ] **LATER EVIDENCE** Final P0 correctness/query coverage.
- [ ] **LATER EVIDENCE** Ten-repeat controlled G1/G2/G3 measurements. The later project-owner scope
  decision records `INDEPENDENT HUMAN SECURITY REVIEW: OUT OF SCOPE — NOT EVALUATED` and
  `G4 FINAL GATE: OUT OF SCOPE — NOT EVALUATED`; neither is a pending M1 claim or PASS.

| Review role | M1 decision | Name/date |
| --- | --- | --- |
| Repository-fact/design completeness audit | PASS | 2026-07-28 |
| Format/security owner organizational sign-off | record when required by project policy | pending |
| Query/encoding owner organizational sign-off | record when required by project policy | pending |

The pending organizational signature cells do not conceal a format choice: every M1-blocking
technical question has the frozen answer recorded in `M1_REVIEW_AND_FREEZE.md`. If an owner rejects
one, the freeze reopens through a numbered design amendment.
