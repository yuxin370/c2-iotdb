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

Status: **FINAL-TREE EVIDENCE ACCEPTED — DOCUMENTATION/SCOPE-ONLY REBIND PENDING**
Updated: 2026-08-03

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
- [ ] `verify_real_sensor_dataset.py` has produced a PASS `real-sensor-manifest.json` for the pinned
  offline NAB CSV.
- [x] **OS/POWER-LOSS: OUT OF SCOPE — NOT EVALUATED.** The project-owner scope decision removes
  real host interruption from completion conditions; this checked item records scope, not a test
  result. The paper must disclose that device-cache loss and filesystem crash consistency were not
  evaluated.
- [x] A post-commit complete correctness/security reactor has passed with its Maven console log and
  raw Surefire evidence retained in `final_tree_local_217c44b`.
- [x] The M8 schema/admission contract is implemented and locally passing: nine Python analyzer
  tests and one Java schema test. This is not M8 full-run readiness or a gate result.
- [x] The final post-fix commit and authoritative schema-v2 source-content identity are recorded
  together in the freeze record. The rejected path-dependent `0f09bc...` value is not reused.
- [ ] After the approved documentation/scope-only commit, generate a new authoritative schema-v2
  identity and a new freeze record without overwriting `final_tree_freeze_217c44b_20260802`.
- [ ] G4 campaign evidence, independent review and the M8 full-profile are configured to bind the
  same final commit and source-content identity; commands refuse a changed tree.

## Freeze stop conditions

The 2026-08-03 changes are documentation/scope-only. They do not alter production code, tests,
runner/analyzer contracts, persisted bytes or runtime acceptance semantics. Therefore the accepted
M6 P0, final-tree M7 and Frozen B0 packages do not require rerun. After user approval and a precise
documentation commit, generate a new source identity v2 and a new freeze record; do not overwrite
the historical `217c44b` record.

Stop and return to impact review if any production, test, schema, matrix, analyzer, runner or
normative acceptance file changes after the source manifest is generated. Documentation-only
clarifications must be logged; command/schema/status changes are evidence-affecting. Never reuse a
prior checksum manifest for a changed tree.

When every box is checked, record the timestamp, final commit, source-content identity, evidence
package paths and approver. `READY` then means only that later G4/review/M8 campaigns may start; it
does not mean that any gate passed.
