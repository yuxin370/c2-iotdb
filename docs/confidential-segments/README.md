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

# Confidential authenticated segments

The normative design set is:

- `M0_BASELINE.md` — repository facts, physical call chains and first B0 evidence;
- `AUTHENTICATED_SEGMENT_FORMAT_V1.md` — frozen `CCDB-AS-1.0` format/security/query contract;
- `TEST_AND_BENCHMARK_SPEC_V1.md` — frozen correctness, deterministic attack and G1/G2/G3 protocol;
- `M1_REVIEW_AND_FREEZE.md` — review decisions, blocking-question answers and prototype disposition.
- `M1_REVIEW_CHECKLIST.md` — requirement-by-requirement M1 completeness and fail-closed review list.
- `DA-001_HEADER_REWRAP_NONCE.md` — nonce-safe metadata-only header rewrap correction.
- `DA-002_TS2DIFF_LOGICAL_PACK_COUNT.md` — corrected TS_2DIFF natural-pack logical count.
- `DA-003_IN_PLACE_REWRAP_EPOCH.md` — fixed-offset, nonce-safe metadata-only rewrap lifecycle.
- `M2_IMPLEMENTATION_EVIDENCE.md` — common infrastructure, attack matrix and M3 entry evidence.
- `M3_TS2DIFF_IMPLEMENTATION_EVIDENCE.md` — production TS_2DIFF adapter and prototype retirement.
- `M4_RLE_IMPLEMENTATION_EVIDENCE.md` — production RLE adapter and tag-amplification report.
- `M5_DICTIONARY_IMPLEMENTATION_EVIDENCE.md` — whole-map Dictionary adapter and dependency attacks.
- `M6_QUERY_INTEGRATION_EVIDENCE.md` — production selective-query coverage and explicit open items.
- `M7_LIFECYCLE_IMPLEMENTATION_EVIDENCE.md` — lifecycle, repair, rewrite and nonce-audit evidence.
- `KEY_LIFECYCLE_OPERATIONS.md` — master-key rewrap and full-rewrite data-key rotation runbook.
- `M8_FOUR_GATE_EVIDENCE.md` — cost model, controlled ablations, G1/G2/G3 status and the historical out-of-scope G4 field.
- `M9_ARTIFACT.md` — one-command artifact workflow, raw evidence contract and reproduction limits.
- `REAL_SENSOR_DATASET.md` — licensed, commit-pinned NAB machine-temperature input manifest.

Phase ledger:

| Phase | State |
| --- | --- |
| M0 facts/baseline input | complete for design entry |
| M1 unified design/review/freeze | complete (`CCDB-AS-1.0`) |
| M2 common authenticated-segment infrastructure | complete for M3 entry |
| M3 TS_2DIFF migration | adapter and v5 writer integration complete; M6 host evidence and M8 raw experiment retained |
| M4 RLE adapter | adapter and v5 writer integration complete; M6 host evidence and M8 raw experiment retained |
| M5 Dictionary adapter | whole-map v1 adapter and v5 writer integration complete; M6 host evidence and M8 raw experiment retained |
| M6 query integration | complete within frozen P0 scope; 8,352-key public-entry matrix is HOST VALIDATION PASS |
| M7 lifecycle/compatibility | complete within revised prototype scope; target-host 12-point subprocess, 1000-cycle lifecycle/nonce audit and Frozen B0 compatibility are HOST VALIDATION PASS; excluded OS/power-loss/review work is not evaluated |
| M8 G1/G2/G3 experiment | complete with reported invalid statistical run; 140/140 groups and 292,320 raw rows retained; no G1/G2/G3 PASS is claimed; G4 is out of scope |
| M9 reproducible artifact/report | complete author artifact; frozen inputs, tables, editable SVG figures, anonymous package and claim-level traceability are generated offline; statistical run remains invalid; third-party reproduction is out of scope |

The 2026-08-13 project-owner decision closes M8 on complete execution and faithful reporting rather
than requiring G1/G2/G3 PASS. Repository closure is bound by the final M9 commit, source-content
identity and non-overwriting freeze record; paper traceability is complete. The historical G4 field
cannot be PASS.
