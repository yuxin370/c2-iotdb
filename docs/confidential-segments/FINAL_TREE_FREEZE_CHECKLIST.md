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

# Final-tree freeze checklist

Status: **M8 EXPERIMENT CLOSED — FINAL CLOSURE COMMIT/FREEZE IN PROGRESS**
Updated: 2026-08-13

Checking an item requires direct evidence; a planned command or local simulation is not enough.

The source identity `0f09bcabb4acee144b3a1c2c02c9a8f310bfb9a7520ecd705ce202669c0a4de2`
recorded for clean HEAD `0658451a8eb482b4ce8048c03e246b9024d56515` is rejected as an
authoritative final-tree binding because schema v1 hashed the concrete evidence-output path. The
package is preserved, but M7/B0 did not bind to that value. Schema v2 subsequently reproduced one
identity across two repository-internal output locations and one external output location. The
accepted final tree is HEAD `217c44bb50acedc0f478e357bbca2013d06ae34b`, source identity
`2a44b66a6a3a53c6c47fb6c8d0a04b47aec20c6017d95985ecada4f9ffd652f2`, with freeze record
`final_tree_freeze_217c44b_20260802`. This correction was harness-only and did not change lifecycle,
crypto, query, reader or writer semantics.

The later OS/power-loss scope commit is HEAD `d7f41f1af37ddd19bfaabbbdbd05e69f369883df`,
source identity `22da204cb932b09decf1aeb5b158e92948dd84006a47e669d3f887b672878c88`,
with `final_tree_scope_freeze_d7f41f1_20260803`. Admission was subsequently frozen at commit
`6038a08c38ce51ecf2999aec4d99a8143fb4f395`, and the public pagination/telemetry fixes culminated in
measurement commit `ba70399e757f5e836aaaa9349485c08565ad29fe`. The M8 full-profile is complete;
the present documentation/analyzer closure commit must receive the final non-overwriting source
identity v2 and freeze record.

- [x] All 33 tracked changes, 160 non-ignored untracked build inputs and excluded generated
  artifact locations have been inventoried as the 193-path v3 candidate. The rejected v2 inventory
  also documented and preserved two ignored Develocity workspace IDs and one ignored zero-byte
  Maven wrapper JAR; none is a commit input.
- [x] The candidate compiles in the offline four-module reactor.
- [x] The final-tree six-module offline package reports 6/6 reactor modules `SUCCESS`; tests were
  skipped only for that package command and are covered by the focused/reactor items below.
- [x] The thirteen Spotless violations were corrected one file at a time and the repository
  Spotless check passes.
- [x] Shell/Python/JSON/C contracts pass; the Python analyzer suite reports 44 tests with zero
  failures, errors or skips, including the Git-ignore-aware collector regressions.
- [x] The focused authenticated/query/lifecycle/schema suite reports 95 tests with zero failures,
  errors or skips.
- [x] The resource-safe TsFile reactor reports 993 tests with zero failures, zero errors and nine
  skips after excluding the configuration-driven OS/host-action class. Its safe local
  external-wait method passed separately; the prohibited guest action did not run.
- [x] After the schema-v2 harness commit, `git status --porcelain=v2 --untracked-files=all -- .`
  is empty for the exact repository being frozen.
- [x] A candidate source manifest has been generated from HEAD, porcelain-v2 status, staged and
  unstaged tracked diffs, and every untracked build input with relative path, length and SHA-256.
  The v3 collector uses Git standard ignore/exclude semantics. The manifest is a review identity,
  not the post-commit freeze identity.
- [x] Accepted M6/M7/B0 identities and impact rules are recorded in
  `FINAL_EVIDENCE_IMPACT_AUDIT.md`.
- [x] Every observed candidate delta since the accepted M6/M7/B0 identities has a recorded
  retain-or-rerun disposition in `FINAL_EVIDENCE_IMPACT_AUDIT.md`.
- [x] The exact 193-path v3 candidate source set was committed in six authorized, path-exact
  commits; a later authorized `.gitignore`-only housekeeping commit preserved generated evidence
  while making repository porcelain clean.
- [x] A post-fix schema-v2 manifest binds the final harness commit, empty porcelain, empty tracked
  diffs and empty non-ignored build-input inventory, and collect/verify return the same identity for
  three distinct output locations. Historical schema-v1 manifests still pass strict self-validation.
- [x] The M7 12-point/1,000-cycle and Frozen B0 11-case packages have been rerun after that commit
  and accepted against its source-content identity. The M6 package may instead be retained with
  the non-semantic rationale recorded in the audit.
- [x] `verify_real_sensor_dataset.py` produced a PASS `real-sensor-manifest.json` for the pinned
  offline NAB CSV: 732,223 bytes, 22,695 rows/values and SHA-256
  `92bf5b87fc7f9bba8ca0b7ec63ccaac8cb4a1371a258e8c29a10ae9c018d82a4`.
- [x] **OS/POWER-LOSS: OUT OF SCOPE — NOT EVALUATED.** The project-owner scope decision removes
  real host interruption from completion conditions; this checked item records scope, not a test
  result. The paper must disclose that device-cache loss and filesystem crash consistency were not
  evaluated.
- [x] **COVERAGE-GUIDED FUZZ: OUT OF SCOPE — NOT EVALUATED.** Deterministic parser mutation and
  authentication regressions remain required; this checked item is not a campaign PASS.
- [x] **INDEPENDENT HUMAN SECURITY REVIEW: OUT OF SCOPE — NOT EVALUATED.** This checked item records
  the revised scope and is not a review PASS.
- [x] **THIRD-PARTY REPRODUCTION: OUT OF SCOPE — NOT EVALUATED.** M9 remains in progress for final
  raw-artifact and paper quantitative closure.
- [x] **G4 FINAL GATE: OUT OF SCOPE — NOT EVALUATED.** Historical dashboard compatibility is
  retained, but G4 cannot be PASS and does not affect overall completion.
- [x] A post-commit complete correctness/security reactor has passed with its Maven console log and
  raw Surefire evidence retained in `final_tree_local_217c44b`.
- [x] The revised G1/G2/G3 M8 admission contract and documentation suite passes its focused Python
  tests; the Java raw-schema contract passes. This is schema/admission evidence, not a Gate PASS.
- [x] The final post-fix commit and authoritative schema-v2 source-content identity are recorded
  together in the freeze record. The rejected path-dependent `0f09bc...` value is not reused.
- [x] The approved OS/power-loss documentation/scope-only commit has authoritative identity
  `22da20...78c88` and a non-overwriting scope freeze record.
- [x] The ten-repeat M8 full-profile bound to measurement commit `ba70399e`, source identity v2
  `90a2b745...75989b` and frozen B0 completed 140/140 groups and 292,320 raw rows. Its strict result
  is `STATISTICAL RUN INVALID`, not a Gate PASS.
- [x] The pagination analyzer correction is minimal, preserves the immutable raw CSV and has an
  explicit contract test. The original runner exit 3 remains preserved; corrected strict analysis
  exits 2 because the frozen noise/gate checks fail.
- [ ] After the closure commit, generate a new authoritative schema-v2 identity and freeze record
  without overwriting any historical freeze or the M8 raw artifact.

## Freeze stop conditions

The 2026-08-13 closure changes the pagination expectation in the benchmark analyzer, its contract
test, goal/status documents and evidence bookkeeping. It does not change production Java, crypto,
lifecycle, query, reader/writer or persisted-format semantics. Therefore focused analyzer/document
contracts must run, while accepted M6 P0, M7 and Frozen B0 packages remain valid. The completed M8
raw artifact is not rewritten or rerun.

Stop and return to impact review if any production, test, schema, matrix, analyzer, runner or
normative acceptance file changes after the source manifest is generated. Documentation-only
clarifications must be logged; command/schema/status changes are evidence-affecting. Never reuse a
prior checksum manifest for a changed tree.

After the closure commit, record its timestamp, source-content identity and checksum root in a new
freeze directory. M8 is already complete as an executed and reported invalid statistical run; the
post-commit record is repository closure and never converts G1/G2/G3 into PASS.
