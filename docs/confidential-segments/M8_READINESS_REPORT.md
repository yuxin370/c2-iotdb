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

# M8 readiness and final result report

Status: **M8 COMPLETE WITH REPORTED INVALID STATISTICAL RUN**

Updated: 2026-08-13

M8 is complete under the project owner's 2026-08-13 closure decision: the pinned input was
validated, the frozen ten-repeat full profile ran to completion, all raw correctness checks passed,
and the strict analyzer result is reported without hiding adverse data. Completion describes the
experiment lifecycle; it does not mean that G1, G2 or G3 passed.

## Final disposition

| Item | Status | Evidence | Remaining blocker |
| --- | --- | --- | --- |
| M6 P0 correctness | HOST VALIDATION PASS | accepted `m6_p0_evidence_fixed_20260731_154608`; 8,352/8,352 public-entry results | None |
| M7 target-host subprocess lifecycle | HOST VALIDATION PASS | accepted `m7_host_final_217c44b_20260802`; twelve failpoints | None |
| M7 long lifecycle/nonce audit | HOST VALIDATION PASS | accepted `m7_host_final_217c44b_20260802`; 1,000 cycles | None |
| Frozen B0 compatibility | HOST VALIDATION PASS | accepted `b0_compat_final_217c44b_20260802`; eleven cases | None |
| Real-sensor offline validation | LOCAL VALIDATION PASS | SHA-256 `92bf5b87...018d82a4`; 22,695 rows; manifest status PASS | None |
| M8 raw schema/admission | LOCAL TEST PASS | `CCDB-M8-SYSTEM-2`; exact 4,176-key analyzer contract | None |
| M8 ten-repeat full-profile | COMPLETE — STATISTICAL RUN INVALID | `m8_full_ba70399_20260810_clean1`; 140/140 groups and 292,320 rows | No rerun is required by the revised paper scope |
| G1 | NOT ACCEPTED — INVALID BASELINE NOISE | candidate dashboard G1 FAIL; run-level noise prerequisite failed | Optional future optimization only |
| G2 | COMPUTED PASS — NOT PROMOTED | 12/12 payload rows pass, but the containing statistical run is invalid | Not promoted to final Gate PASS |
| G3 | NOT ACCEPTED — INVALID BASELINE NOISE | candidate dashboard G3 FAIL; candidate memory ratios also show regressions | Optional future optimization only |
| Coverage-guided fuzz | OUT OF SCOPE — NOT EVALUATED | project-owner revised-scope decision | None |
| Independent human security review | OUT OF SCOPE — NOT EVALUATED | project-owner revised-scope decision | None |
| Third-party reproduction | OUT OF SCOPE — NOT EVALUATED | project-owner revised-scope decision | None |
| G4 final gate | OUT OF SCOPE — NOT EVALUATED | historical dashboard field retained | None; G4 can never be PASS |
| M8 project phase | COMPLETE WITH REPORTED RESULT | this report and `M8_FOUR_GATE_EVIDENCE.md` | None within revised M8 scope |
| M9 author artifact | COMPLETE — STATISTICAL RUN INVALID | offline package builder, paper tables/SVGs and claim-level traceability | None within revised scope |
| Final-tree freeze | COMPLETED BY M9 POST-COMMIT RECORD | final M9 commit/source identity and anonymous artifact checksums | None |

## Evidence binding

The full-profile evidence directory is:

```text
benchmarks/confidential-segments/artifacts/m8_full_ba70399_20260810_clean1
```

The measurements bind to final-tree commit
`ba70399e757f5e836aaaa9349485c08565ad29fe`, runner identity
`ba70399e757f5e836aaaa9349485c08565ad29fe-tree-e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`,
and source identity v2
`90a2b745b67b1277239b0ca71a4629decc594bf179d74983d3f6d7f54b75989b`.
Frozen B0 is commit `7894a9a484148a7678db86776efa661add3fbdc1`.

The pinned real-sensor manifest is:

```text
benchmarks/confidential-segments/artifacts/real_sensor_validation_6038a08_20260803/real-sensor-manifest.json
```

It verifies the local NAB CSV as 732,223 bytes, header `timestamp,value`, 22,695 data rows and
22,695 parseable values, with no network access.

## Raw execution completeness

| Check | Result |
| --- | ---: |
| Measurement groups | 140/140 complete |
| Partial groups | 0 |
| Raw observations | 292,320 |
| Unique run IDs | 292,320 |
| Variants | 7 |
| Rows per variant | 41,760 |
| Repetitions | 10 |
| Maven BUILD SUCCESS records | 148 |
| Maven BUILD FAILURE records | 0 |
| `correct=false` rows | 0 |
| Row-count mismatches | 0 |
| Result-digest mismatches | 0 |
| Final-tree ENGINE aggregation rows | 64,800 |

The raw table is `raw/system.csv`, containing 292,320 data rows plus its header. Its SHA-256 is
`8e80e6a6e2e576ee7b056b4a5066009264eeae96df95a36e35749e623686cdba`.

## Analyzer chronology

The original runner completed every measurement and then exited 3 because the analyzer still
expected pagination selectivity `0.000000`. The public query-options path correctly records
`1.000000`: OFFSET/LIMIT changes the returned rows but does not reduce the underlying ciphertext
scan. The mismatch was exactly 288 missing and 288 extra keys, all for
`offset_10_limit_100`. Changing that one expected field makes the key sets exactly equal; no raw
row was edited, synthesized or removed.

The focused contract test freezes the corrected pagination key. Strict reanalysis uses the original
immutable raw and payload CSVs, ten repetitions, 2,000 bootstrap samples, seed 84396816 and no
`--allow-fail`. It exits 2 because the frozen statistical criteria fail, and writes:

```text
postrun-analysis-candidate/dashboard.csv
postrun-analysis-candidate/dashboard.md
```

The closure commit converts that candidate analyzer correction into the repository's final
contract. The historical runner exit 3 remains preserved; it is not rewritten as zero.

## Statistical result

| Gate | Analyzer output | Rows | Failures | Final interpretation |
| --- | --- | ---: | ---: | --- |
| NOISE | FAIL | 4,176 | 4,174 | The entire statistical run is invalid |
| G1 | FAIL | 25,056 | 25,056 | Not accepted as a final G1 result |
| G2 | PASS (computed) | 12 | 0 | Useful payload sub-result; not promoted to final Gate PASS |
| G3 | FAIL | 41,760 | 41,760 | Not accepted as a final G3 result |
| G4 | OUT OF SCOPE — NOT EVALUATED | 10 | 0 | Does not participate in completion |

The frozen B0/B0_REPEAT acceptance envelope is at most 1%. Only 2 of 4,176 workload keys satisfy
it. The observed envelope has minimum 0.659%, median 7.952%, 95th percentile 42.727% and maximum
731.202%. This is broad measurement instability, not a single removable outlier.

Accordingly, this repository makes none of the following claims: `G1 PASS`, `G2 final Gate PASS`,
`G3 PASS` or `M8 statistical acceptance PASS`. M8 is closed because the complete adverse result is
preserved and reported, not because the gate was relaxed after observing the data.

## Revised-scope exclusions

- OS/POWER-LOSS: OUT OF SCOPE — NOT EVALUATED
- COVERAGE-GUIDED FUZZ: OUT OF SCOPE — NOT EVALUATED
- INDEPENDENT HUMAN SECURITY REVIEW: OUT OF SCOPE — NOT EVALUATED
- THIRD-PARTY REPRODUCTION: OUT OF SCOPE — NOT EVALUATED
- G4 FINAL GATE: OUT OF SCOPE — NOT EVALUATED

These exclusions are not PASS results. Existing deterministic authentication, nonce, parser,
tamper and publication-barrier regressions remain retained.
