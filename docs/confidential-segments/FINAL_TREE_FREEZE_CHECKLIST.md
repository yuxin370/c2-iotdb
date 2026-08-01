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

Status: **FINAL-TREE FREEZE CANDIDATE READY FOR USER REVIEW — NOT YET FROZEN**  
Updated: 2026-08-01

Checking an item requires direct evidence; a planned command or local simulation is not enough.

- [x] All 33 tracked changes, 160 non-ignored untracked build inputs and excluded generated
  artifact locations have been inventoried as the 193-path v3 candidate. The rejected v2 inventory
  also documented and preserved two ignored Develocity workspace IDs and one ignored zero-byte
  Maven wrapper JAR; none is a commit input.
- [x] The candidate compiles in the offline four-module reactor.
- [x] The thirteen Spotless violations were corrected one file at a time and the repository
  Spotless check passes.
- [x] Shell/Python/JSON/C contracts pass; the Python analyzer suite reports 39 tests with zero
  failures, errors or skips, including the Git-ignore-aware collector regressions.
- [x] The focused authenticated/query/lifecycle/schema suite reports 95 tests with zero failures,
  errors or skips.
- [x] The resource-safe TsFile reactor reports 993 tests with zero failures, zero errors and nine
  skips after excluding the configuration-driven OS/host-action class. Its safe local
  external-wait method passed separately; the prohibited guest action did not run.
- [ ] `git status --porcelain=v2 --untracked-files=all -- .` is empty for the exact repository
  being frozen.
- [x] A candidate source manifest has been generated from HEAD, porcelain-v2 status, staged and
  unstaged tracked diffs, and every untracked build input with relative path, length and SHA-256.
  The v3 collector uses Git standard ignore/exclude semantics. The manifest is a review identity,
  not the post-commit freeze identity.
- [x] Accepted M6/M7/B0 identities and impact rules are recorded in
  `FINAL_EVIDENCE_IMPACT_AUDIT.md`.
- [x] Every observed candidate delta since the accepted M6/M7/B0 identities has a recorded
  retain-or-rerun disposition in `FINAL_EVIDENCE_IMPACT_AUDIT.md`.
- [ ] The exact candidate source set has been reviewed and committed by the user; no automatic
  staging or commit was performed.
- [ ] The M7 12-point/1,000-cycle and Frozen B0 11-case packages have been rerun after that commit
  and accepted against its source-content identity. The M6 package may instead be retained with
  the non-semantic rationale recorded in the audit.
- [ ] `verify_real_sensor_dataset.py` has produced a PASS `real-sensor-manifest.json` for the pinned
  offline NAB CSV.
- [ ] Twelve independently interrupted OS/power-loss cases have passed the strict analyzer and the
  evidence package has been reviewed and accepted. Local continue-marker tests do not satisfy this.
- [ ] A post-commit complete correctness/security reactor has passed with its Maven console log and
  raw Surefire evidence retained. The current local candidate reactor is direct pre-commit
  evidence only.
- [x] The M8 schema/admission contract is implemented and locally passing: nine Python analyzer
  tests and one Java schema test. This is not M8 full-run readiness or a gate result.
- [ ] The final commit and full source-content identity are recorded together in the freeze record.
- [ ] G4 campaign evidence, independent review and the M8 full-profile are configured to bind the
  same final commit and source-content identity; commands refuse a changed tree.

## Freeze stop conditions

Stop and return to impact review if any production, test, schema, matrix, analyzer, runner or
normative acceptance file changes after the source manifest is generated. Documentation-only
clarifications must be logged; command/schema/status changes are evidence-affecting. Never reuse a
prior checksum manifest for a changed tree.

When every box is checked, record the timestamp, final commit, source-content identity, evidence
package paths and approver. `READY` then means only that later G4/review/M8 campaigns may start; it
does not mean that any gate passed.
