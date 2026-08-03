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

# M8 readiness report

Status: **NOT READY — M6/M7/B0 EVIDENCE ACCEPTED; REAL-SENSOR/FULL-PROFILE OPEN**

Updated: 2026-08-03

This report separates local mechanics from admission evidence. `READY` would mean that the M8
ten-repeat profile may start; it would not mean that G1, G2 or G3 passed. No gate is declared PASS
here. The historical G4 status field remains present only for artifact compatibility.

| Item | Status | Evidence | Blocker |
| --- | --- | --- | --- |
| M6 P0 matrix enumeration | HOST VALIDATION PASS | accepted `m6_p0_evidence_fixed_20260731_154608`; 8,352 unique frozen keys and 8,352 unique results | None for M6 P0 enumeration |
| M6 P0 correctness | HOST VALIDATION PASS | strict analyzer PASS; missing/extra/duplicate/conflict all zero; source identity `1e4728...e438a` | None for M6 P0 correctness |
| M6 publication barrier | HOST VALIDATION PASS | all 8,352 rows report `PUBLISHED_COMPLETE`; secure legacy retry is false | None for M6 P0 publication |
| Engine aggregation | HOST VALIDATION PASS | 2,592 rows use public `TsFileReader.aggregate` with layer `ENGINE` | None for M6 P0 aggregation |
| Descending | HOST VALIDATION PASS | 4,176 descending public-entry rows with matching ordered result digests | None for M6 P0 descending execution |
| Non-aligned | HOST VALIDATION PASS | 4,176 non-aligned rows; secure fallback mode/reason matches the frozen definition | None for M6 P0 non-aligned execution |
| Null/deletion matrix | HOST VALIDATION PASS | all five null densities and five deletion shapes; 6,680 nonempty official `.mods2` files plus 1,672 no-deletion files | None for M6 P0 null/deletion correctness |
| M7 target-host subprocess lifecycle | HOST VALIDATION PASS | final-tree package `m7_host_final_217c44b_20260802`; full Maven log/exit; Surefire XML/TXT; 12-row failpoint matrix; source identity `2a44b6...652f2` | M7 COMPLETE WITHIN REVISED PROTOTYPE SCOPE; it does not admit M8 |
| M7 long lifecycle/nonce audit | HOST VALIDATION PASS | final-tree package `m7_host_final_217c44b_20260802`; 1000 cycles, seed 20260729, strict analyzer and checksums | M7 COMPLETE WITHIN REVISED PROTOTYPE SCOPE; it does not admit M8 |
| Frozen B0 compatibility | HOST VALIDATION PASS | final-tree package `b0_compat_final_217c44b_20260802`; strict analyzer; 11 Maven/Surefire cases; detached B0 proof | Accepted compatibility evidence; it does not admit M8 |
| M7 OS/power-loss | OUT OF SCOPE — NOT EVALUATED | Project-owner scope decision dated 2026-08-03; retained harness contracts do not constitute evaluation | Not a readiness blocker; no host interruption will be performed for this paper prototype |
| Coverage-guided fuzz | OUT OF SCOPE — NOT EVALUATED | Project-owner revised-scope decision dated 2026-08-03; deterministic mutation regressions remain required | Not a readiness blocker; no campaign PASS may be recorded |
| Independent human security review | OUT OF SCOPE — NOT EVALUATED | Project-owner revised-scope decision dated 2026-08-03 | Not a readiness blocker; no review PASS may be recorded |
| Third-party reproduction | OUT OF SCOPE — NOT EVALUATED | Project-owner revised-scope decision dated 2026-08-03 | Removed from this paper prototype; M9 remains in progress for quantitative closure |
| G4 final gate | OUT OF SCOPE — NOT EVALUATED | Dashboard retains a historical G4 status field | G4 is excluded from overall completion and can never be PASS |
| Real-sensor offline verifier | LOCAL TEST PASS / HOST VALIDATION REQUIRED | pinned SHA-256/header/22,695-row/value-count validator; no download path; Python contract tests pass | Pinned CSV and generated `real-sensor-manifest.json` are absent |
| Final-tree freeze | SCOPE FREEZE PASS | HEAD `d7f41f1`, source identity `22da20...78c88`, `final_tree_scope_freeze_d7f41f1_20260803`; prior M7/B0 evidence retained by impact audit | Current admission-contract changes require a new commit/v2 identity/freeze before M8 full-profile |
| M8 raw schema | LOCAL TEST PASS | `CCDB-M8-SYSTEM-2`; Java schema contract and 27-row smoke CSV | Smoke is `NOT EVALUATED`, never a gate decision |
| M8 analyzer admission | LOCAL TEST PASS | revised 12-test Python contract plus Java raw-schema contract; exact 4,176-key and strict G1/G2/G3 admission | This admits schema/analyzer only, not the full profile or a gate result |
| M8 full-run readiness | NOT READY | this report and `M8_FOUR_GATE_EVIDENCE.md` | Pinned local real-sensor input/manifest, admission-contract commit/rebind and ten-run full-profile remain absent |

## Local result used by this report

The current round froze and independently enumerated 8,352 M6 correctness keys. Focused public
reader tests returned **6 tests, 0 failures, 0 errors, 0 skips**; M8 Java schema and smoke checks
returned **2 tests, 0 failures, 0 errors, 0 skips**. The smoke output contained 27 rows and all 96
CSV columns; the analyzer correctly rejected it as `smoke profile is NOT EVALUATED`. The selected
authenticated security/correctness set returned **62 tests, 0 failures, 0 errors, 0 skips**. The
benchmark Python contract suite returned **24 tests, 0 failures, 0 errors, 0 skips**.
The subsequent bounded offline TsFile reactor, excluding accepted M7/B0 long tests and all M8
benchmark/profile classes, returned **949 tests, 0 failures, 0 errors, 6 skips**.

The retained preparation tooling includes a safe local workload/recovery contract, which returned
**1 test, 0 failures, 0 errors, 0 skips**, and the strict power-loss analyzer plus offline
real-sensor verifier returned **6 tests, 0 failures, 0 errors, 0 skips**. No operating-system
interruption or device action was executed. These results cover harness mechanics only and are not
an OS/power-loss evaluation. The scope tree was later frozen at HEAD `d7f41f1` and source identity
`22da20...78c88`; the pinned real-sensor manifest has not been produced. The current admission
contract changes require a new binding after approval and commit.

**OS/POWER-LOSS: OUT OF SCOPE — NOT EVALUATED.** The paper evaluates the twelve-point independent
JVM failpoint matrix and the 1000-cycle lifecycle/nonce audit, but it does not evaluate real power
loss, device-cache loss or filesystem crash consistency.

The complete M6 P0 package
`benchmarks/confidential-segments/artifacts/m6_p0_evidence_fixed_20260731_154608` passed the strict
analyzer and direct inspection. It binds 8,352 unique frozen keys to 8,352 unique public-entry
results with no missing, extra, duplicate or conflicting key. All expected/actual row counts and
digests match; all 2,592 aggregations use `ENGINE`; all modes, fallbacks and publication results
match the frozen contract. Real null bitmaps and official `.mods2` deletion files cover the matrix.
The package also validates 64 zero Maven exits, 32 passing Surefire reports, one source identity,
sixteen frozen-B0 detached runtimes and cleanup, both manifests and 36,521 checksums. Therefore
M6 P0 correctness and the null/deletion matrix are **HOST VALIDATION PASS**.

`analyze_m8.py` requires every canonical raw field, exact source/B0 identity aliases, the exact
4,176-key full-profile set with no extra or missing key, ten paired repetitions, stable fallback
reason codes and consistent ciphertext telemetry. Final-tree aggregate rows must say `ENGINE`;
only frozen B0 oracle rows may say `HARNESS_REFERENCE`. Under the revised admission contract, G4
evidence is not required; the historical G4 field must be `OUT OF SCOPE — NOT EVALUATED` and cannot
become PASS. Overall completion is computed only from G1/G2/G3.
`run_m8_system.sh` no longer fetches external data: a full run hard-fails unless the frozen real
dataset is pre-provisioned locally. No M8 full-profile was run in this round.

The prior 2026-07-31 admission contract returned **9 tests, 0 failures, 0 errors, 0 skips** for the
former four-gate policy. The revised focused Python contract now returns **12 tests, 0 failures, 0
errors, 0 skips** and the Java raw-schema contract returns **1 test, 0 failures, 0 errors, 0 skips**.
They prove exact 4,176-key enumeration and hard rejection of missing columns or keys, duplicate
runs, result mismatch, harness aggregation substituted for `ENGINE`, inconsistent
selective/fallback telemetry, source-identity mismatch, fewer than ten repetitions and smoke-profile
decisions. They also prove that missing or historical G4 evidence cannot create G4 PASS or affect
G1/G2/G3 overall completion. This is analyzer admission only.

The prior focused offline command selected the only two lifecycle test classes present in the repository.
It compiled the current test tree and returned **22 tests, 0 failures, 0 errors, 0 skips**. The one
failpoint test internally exercised twelve stable points in independent local JVMs. That local run
did not include long stress, M8 full profile, a coverage-guided campaign, an external target or
privileged fault injection.
The subsequent selected M6/M7 authenticated security/correctness set returned **84 tests, 0
failures, 0 errors, 0 skips**.

The complete target-host evidence at
`benchmarks/confidential-segments/artifacts/m7_host_complete_20260730_151847` was validated with
`analyze_m7_host_validation.py` and by direct inspection. Its source/run manifests bind both Maven
runs to source identity
`3a2a848d309f6dbe9fc7f6d9183c1f74c04bac8659cfe5b70f54f8c3555ac6b9`; all 30 listed artifact
digests verify. Both real Maven exits are zero, and both Surefire reports record **1 test, 0
failures, 0 errors, 0 skips**. The exact twelve-point subprocess matrix and the exact 1000-cycle
lifecycle/nonce audit are therefore each **HOST VALIDATION PASS**.

This target-host package is limited to those two process-level M7 results. Real OS/power-loss and
independent human security review are outside the paper prototype scope. Frozen B0 is evaluated
from its separate package below.

The complete Frozen B0 evidence at
`benchmarks/confidential-segments/artifacts/b0_compat_20260730_154738` was accepted by the strict
analyzer and direct inspection. All eleven unique cases pass with eleven successful Maven/Surefire
runs. The three B0-reader/writer cases record the detached B0 worktree in their Surefire classpath,
and that temporary worktree is now absent and unregistered. Fixture SHA-256 values and the common
logical result digest verify. Stable rejection classifications cover missing key, wrong key,
unknown secure version and explicit B0 rejection of v5; AGCM/PGCM are rejected as unsupported
prototypes. Therefore **FROZEN B0 COMPATIBILITY: HOST VALIDATION PASS**.

This acceptance does not extend the evaluation to real power loss, device-cache loss, filesystem
crash consistency, coverage-guided fuzz or independent human security review.

## Admission decision

M8 remains **NOT READY**. The M6 P0 blocker is closed, the final-tree process-level M7 and Frozen B0
packages are accepted, and M7 is **COMPLETE WITHIN REVISED PROTOTYPE SCOPE**. OS/power-loss,
coverage-guided fuzz, independent human security review, third-party reproduction and the G4 final
gate are all `OUT OF SCOPE — NOT EVALUATED` and are not admission blockers. A full run still
requires the pinned real-sensor CSV and PASS manifest plus a committed/rebound G1/G2/G3 admission
contract. No M8 full-profile was run here, and no G1/G2/G3 gate is PASS.
