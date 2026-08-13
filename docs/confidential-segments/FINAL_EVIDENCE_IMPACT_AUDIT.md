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

# Final evidence impact audit

Status: **M6/M7/B0 RETAINED — M8 RAW EVIDENCE CLOSED — FINAL FREEZE PENDING**
Updated: 2026-08-13

This audit preserves previously accepted evidence as historical, source-bound results. It does not
claim that a later worktree has the same identity, and it does not replace a required rerun. A Git
commit alone is not the source identity: every comparison must include HEAD, porcelain-v2 status,
staged and unstaged tracked diffs, and the path/length/SHA-256 inventory of every untracked build
input, while excluding only declared build/evidence outputs.

## Source identity v2 correction

The clean housekeeping tree at `0658451a8eb482b4ce8048c03e246b9024d56515` produced source
identity `0f09bcabb4acee144b3a1c2c02c9a8f310bfb9a7520ecd705ce202669c0a4de2` only when the
collector recorded `benchmarks/confidential-segments/artifacts/final_tree_freeze_0658451` as its
concrete evidence-output exclusion. Repeating collection for the same HEAD, empty porcelain,
empty tracked diffs and identical empty build-input inventory with another output location produced
a different identity. The `0f09bc...` value is therefore rejected as the authoritative final-tree
identity; its evidence remains preserved as a path-dependent harness result.

This is an evidence-harness identity bug, not a production lifecycle, crypto, query, reader or
writer semantic change. Source identity schema v2 hashes HEAD, tracked status/diffs, participating
non-ignored untracked inputs and a fixed exclusion policy. The caller's concrete evidence path may
be used to exclude generated output while collecting or verifying, but it is collection metadata
and is not part of the identity digest. The strict validator continues to reproduce and analyze
historical schema-v1 manifests with their original digest algorithm.

After the v2 harness-only commit, a new clean-tree v2 identity must be generated and verified across
distinct internal and external output locations. The final-tree M7 12-point/1,000-cycle package and
Frozen B0 11-case package may bind only that post-fix commit and v2 identity; neither may use
`0f09bc...`.

That correction is complete. HEAD `217c44bb50acedc0f478e357bbca2013d06ae34b` produced schema-v2
source identity `2a44b66a6a3a53c6c47fb6c8d0a04b47aec20c6017d95985ecada4f9ffd652f2`
at two repository-internal output locations and one external location. The final-tree local package,
M7 12-point/1,000-cycle package and Frozen B0 package were accepted against that binding and are
sealed by `final_tree_freeze_217c44b_20260802`.

## 2026-08-03 scope disposition

**OS/POWER-LOSS: OUT OF SCOPE — NOT EVALUATED**

The project owner removed real OS/power-loss and device-failure validation from the paper prototype
scope. Existing evidence covers the independent-JVM twelve-point failpoint matrix and the
1000-cycle lifecycle/nonce audit; it does not evaluate real power loss, device-cache loss or
filesystem crash consistency. This is a documentation/scope-only decision. It changes no
production, test, runner, analyzer, crypto, query, reader, writer or lifecycle semantics.

Consequently, accepted M6 P0, final-tree M7 and Frozen B0 runtime evidence does not require rerun.
After the documentation commit, a new source identity v2 and a new freeze record are required
because normative documents participate in source identity. The historical `217c44b` record must
remain intact.

## 2026-08-03 G1/G2/G3-only admission disposition

The project owner further narrowed final paper-prototype admission to the pinned real-sensor
validation, M8 ten-repeat full profile, G1/G2/G3 statistical decisions and final
commit/source-identity/freeze documentation. The uniform excluded states are:

```text
COVERAGE-GUIDED FUZZ: OUT OF SCOPE — NOT EVALUATED
INDEPENDENT HUMAN SECURITY REVIEW: OUT OF SCOPE — NOT EVALUATED
THIRD-PARTY REPRODUCTION: OUT OF SCOPE — NOT EVALUATED
G4 FINAL GATE: OUT OF SCOPE — NOT EVALUATED
```

This revision changes `analyze_m8.py`, its contract tests, `run_m8_system.sh` admission behavior and
normative status documents. It changes no production Java, authenticated format, crypto,
lifecycle, query, reader/writer, aggregation, deletion or persisted-byte semantics. Therefore M8
focused admission contracts had to rerun, while accepted M6, M7 and Frozen B0 runtime packages did
not. M7 is `COMPLETE WITHIN REVISED PROTOTYPE SCOPE`. That admission commit and non-overwriting
freeze were completed before the later M8 full-profile described below.

## 2026-08-13 M8 result-closure disposition

The pinned sensor passed offline validation and the ten-repeat full profile completed at
`m8_full_ba70399_20260810_clean1`. It contains 292,320 unique raw observations across all 140
scheduled groups, with no incorrect row, row-count mismatch or result-digest mismatch. The
measurement binds to commit `ba70399e757f5e836aaaa9349485c08565ad29fe` and source identity v2
`90a2b745b67b1277239b0ca71a4629decc594bf179d74983d3f6d7f54b75989b`.

The original post-measurement analyzer expected the wrong pagination selectivity, producing exactly
288 missing and 288 extra keys. The closure change modifies only that expected field from
`0.000000` to `1.000000` and adds a contract assertion. Public pagination changes output rows but
does not reduce the ciphertext scan. The key sets then match exactly; no raw result is edited.

Corrected strict analysis rejects the run because only 2/4,176 B0/B0_REPEAT keys meet the frozen 1%
noise envelope. Its exit 2, NOISE/G1/G3 failures and computed 12/12 G2 payload sub-result are
retained. The project owner closed M8 as `COMPLETE WITH REPORTED INVALID STATISTICAL RUN`; this is
not a G1, G2 or G3 PASS decision.

Impact classification:

- the analyzer expectation and contract require focused Python rerun and a new closure identity;
- status/goal/M9/freeze documents require consistency checks;
- production Java, crypto, format, lifecycle, query and persisted bytes do not change;
- accepted M6, M7 and Frozen B0 runtime evidence remains valid and is not rerun;
- the M8 raw artifact remains immutable and is reanalyzed, not regenerated;
- a new source identity v2 and non-overwriting freeze record are required after the closure commit.

## Accepted evidence identities

| Evidence | Accepted status | Bound source identity | Evidence directory |
| --- | --- | --- | --- |
| M6 P0 8,352-key public-entry matrix | HOST VALIDATION PASS | `1e47288e2ea77c1cef6f9a2cdb514fda650a765c08fbfd394a2d8c35710e438a` | `m6_p0_evidence_fixed_20260731_154608` |
| M7 12-point subprocess plus 1000-cycle audit | HOST VALIDATION PASS | `2a44b66a6a3a53c6c47fb6c8d0a04b47aec20c6017d95985ecada4f9ffd652f2` | `m7_host_final_217c44b_20260802` |
| Frozen B0 compatibility | HOST VALIDATION PASS | frozen B0 `7894a9a484148a7678db86776efa661add3fbdc1`; final HEAD `217c44bb50acedc0f478e357bbca2013d06ae34b`, cross-bound to schema-v2 identity `2a44b6...652f2` | `b0_compat_final_217c44b_20260802` |
| M8 schema/admission | LOCAL TEST PASS | revised 12-test Python contract and 1-test Java raw-schema contract; no host performance identity | analyzer/schema/document focused contracts only |
| M8 ten-repeat raw execution | COMPLETE — STATISTICAL RUN INVALID | measurement commit `ba70399e`; source identity v2 `90a2b745...75989b`; 292,320 rows | `m8_full_ba70399_20260810_clean1` |

## Evidence-impact path inventory

### M6 query correctness

- Production: `TsFileReader`, `TsFileSequenceReader`, query datasets/executors, authenticated
  segment adapters and telemetry; reader/writer page/chunk code used to persist the fixtures;
  aggregation executors/results; deletion parsing and IoTDB `.mods2` integration.
- Tests: `M6P0PublicExecutorTest`, `M6P0MatrixEnumerationTest`, public-reader focused tests and
  publication-barrier methods in `AuthenticatedTsFileReadWriteTest`.
- Benchmark/analyzer: `generate_m6_p0_matrix.py`, `run_m6_p0_host_validation.sh`,
  `analyze_m6_p0_host_validation.py`, their Python contract tests, and the frozen
  `M6_P0_MATRIX.csv`.
- Supporting documents/scripts: M6 query evidence, M8 readiness/schema documents and user runner
  instructions.

Any query, reader, writer, aggregation, deletion, null, ordering, OFFSET/LIMIT, publication,
execution-mode or telemetry change requires an M6 impact review. If the changed code can reach a
frozen row, rerun the affected focused tests and normally the complete 8,352-key host matrix.

### M7 lifecycle and retained OS/power-loss harness

- Production: authenticated crypto/header/epoch/manifest codecs, nonce derivation/audit,
  `TsFileIOWriter`, `ForceAppendTsFileWriter`, rewrap/rewrite/repair, inspector and recovery paths.
- Tests: `AuthenticatedLifecycleFailpointTest`, lifecycle methods in
  `AuthenticatedTsFileReadWriteTest`, `AuthenticatedLifecycleTestFailpoint`, and
  `M7PowerLossGuestHarnessTest`.
- Benchmark/analyzer: M7 host runner/analyzer, power-loss guest/recovery scripts and strict
  power-loss analyzer, including their contract tests.
- Supporting documents: lifecycle evidence, key operations, OS/power-loss procedure and the
  final-tree checklist.

Any crypto, key schedule, header, reservation, manifest, nonce, append, rewrap, rewrite, recovery,
atomic replacement, inspector or failpoint-boundary change requires an M7 impact review. A change
that can affect persisted bytes or recovery decisions requires the corresponding M7 host evidence
to be rerun. Test-only hook changes do not erase accepted historical results, but they change the
source-content identity and must be exercised and rebound before final-tree freeze.

The 2026-08-03 scope decision does not change any path above. The harness remains in the tree for
historical/local-contract reproducibility, but no real host interruption is a completion condition.

### Frozen B0 compatibility

- Production: file-version dispatch, v4/v5 reader/writer routing, key error classification and
  prototype-format rejection.
- Tests/harness: `B0CompatibilityHarnessTest`, detached B0 runner and strict compatibility
  analyzer.
- Fixtures/evidence: frozen B0 commit, v4/v5 fixtures, compatibility matrix, logical digests and
  reader/writer class hashes.

Any version dispatch, v4 writer/read path, v5 rejection, key classification, AGCM/PGCM handling or
detached-worktree mechanism change requires Frozen B0 impact review and normally rerunning the
11-case compatibility harness against the final source-content identity.

### M8 admission

- Production/tests: M8 benchmark row production and engine-aggregation classification.
- Benchmark/analyzer: `M8SystemBenchmarkTest`, `run_m8_system.sh`, `analyze_m8.py`,
  `test_analyze_m8.py`, raw schema and the 4,176-key full-profile definition.
- Documents: benchmark specification, M8 readiness/four-gate evidence and artifact workflow.

Any M8 schema, key matrix, variant, repetition rule, gate input, telemetry column or analyzer
change requires rerunning the M8 admission contract. Analyzer changes never retroactively alter a
stored decision without reanalysis of the original raw evidence.

## Final-tree candidate inventory

The 2026-08-01 audit started at B0 HEAD
`7894a9a484148a7678db86776efa661add3fbdc1`. The complete porcelain-v2 inventory, staged and
unstaged diffs and untracked-file inventory were inspected. The candidate contains 33 modified
tracked files, no staged diff and 163 non-artifact untracked build inputs. The exact 196-path
commit-ready inventory was rejected during the v2 pre-commit audit: it incorrectly included two
Git-ignored Develocity workspace IDs and a Git-ignored zero-byte Maven wrapper JAR. The collector
now asks Git for untracked files with standard ignore/exclude rules enabled, and its contract tests
cover ordinary untracked build inputs, modified tracked files, ignored nested `.mvn` state,
participating-file changes, unexpected additions and identity stability under ignored-file changes.

The corrected v3 candidate contains 33 modified tracked files, no staged diff and 160 non-ignored
untracked build inputs. The exact 193-path commit-ready inventory is the `files.csv` paired with the
v3 candidate source manifest; it is not derived from HEAD alone. The three rejected local files
remain in place and are neither modified nor committed.

The following generated or captured data is preserved in place and excluded from the commit-ready
source set:

- `benchmarks/confidential-segments/artifacts/` (nine existing evidence-package directories,
  including the accepted M6, M7 and B0 packages);
- `benchmarks/confidential-segments/raw/` (three generated raw CSV files);
- `lifecycle-host/` (the existing lifecycle CSV);
- Maven `target/`, logs, class files and Python cache files.

No existing tracked or untracked change was reset, cleaned, moved or deleted. Commit-ready source
is grouped as follows; the source manifest is authoritative for every individual path:

1. build/configuration and authenticated format production: `.gitignore`, the three TsFile POMs,
   i18n messages, and changed/new `tsfile/java/tsfile/src/main/java/**` files;
2. query/aggregation and IoTDB public-entry integration: the corresponding TsFile production/test
   files and the M6 DataNode integration executor/test inputs;
3. lifecycle, repair, rewrite, rewrap and inspection tooling: production code plus the matching
   `src/test/java/**` classes;
4. reproducible local harnesses: non-generated files directly under
   `benchmarks/confidential-segments/`, including matrices, schemas, analyzers and runners;
5. specifications and evidence ledgers: `goal.md`, `docs/confidential-segments/**` and the
   confidential feature report.

The manual `fetch_real_sensor_data.sh` provisioning helper is in group 4 but is not called by
`run_m8_system.sh`; the frozen full-profile runner itself requires `M8_REAL_SENSOR_CSV` and performs
no network fetch.

## Source-content comparison and evidence disposition

The candidate was compared by full source-content identity with the accepted M6 and M7 source
manifests, not merely by comparing their common B0 HEAD. The review also compared the current
version-dispatch/read paths with the source-bound Frozen B0 package.

| Evidence | Candidate delta and impact | Final-commit disposition |
| --- | --- | --- |
| M6 P0 8,352-key | The final-tree freeze record accepted the historical package under the recorded non-semantic rationale: runtime query/reader/writer/aggregation/deletion behavior was unchanged and the final correctness/security reactor passed. The 2026-08-03 delta changes only documentation/scope. | Retain the accepted package and rationale. A repeat 8,352-key host run is not required unless later review finds a semantic M6-path delta. |
| M7 12-point plus 1,000-cycle | The final-tree package at `m7_host_final_217c44b_20260802` passed the strict analyzer with 12 failpoints and cycles 0–999 at source identity `2a44b6...652f2`. The current delta does not change lifecycle semantics. | Retain the accepted final-tree package. No rerun is required. **M7 COMPLETE WITHIN REVISED PROTOTYPE SCOPE**, with all excluded lifecycle/security limits disclosed. |
| Frozen B0 compatibility | The final-tree package at `b0_compat_final_217c44b_20260802` accepted 11 cases against unchanged frozen B0 and HEAD `217c44b`; the 2026-08-03 delta does not affect version dispatch or the harness. | Retain the accepted final-tree package. No rerun is required for this documentation/scope-only change. |
| M7 OS/power-loss | The tree retains a guarded local external-wait/recovery harness and analyzer contracts; no independently interrupted host package exists. | **OS/POWER-LOSS: OUT OF SCOPE — NOT EVALUATED.** No host execution is required or planned, and this row is not a readiness blocker. |
| M8 closure | The raw schema and 4,176-key definition are unchanged. The single pagination expectation now agrees with public query-options telemetry. The completed raw artifact fails the frozen noise prerequisite. | Retain the raw artifact, run focused analyzer contracts and strict reanalysis only, and report M8 complete with an invalid statistical run. Do not rerun the full profile for project closure. |
| Coverage-guided fuzz | Deterministic parser/security regressions remain present and unchanged; no coverage-guided campaign exists. | **COVERAGE-GUIDED FUZZ: OUT OF SCOPE — NOT EVALUATED.** Never convert deterministic regression PASS into campaign PASS. |
| Independent human security review | No independent report exists. | **INDEPENDENT HUMAN SECURITY REVIEW: OUT OF SCOPE — NOT EVALUATED.** Not a blocker and not PASS. |
| Third-party reproduction | The one-command artifact workflow remains, but no third-party execution is required. | **THIRD-PARTY REPRODUCTION: OUT OF SCOPE — NOT EVALUATED.** M9 remains open for quantitative closure. |
| G4 final gate | Historical dashboard/CLI compatibility remains. | **G4 FINAL GATE: OUT OF SCOPE — NOT EVALUATED.** Overall completion uses only G1/G2/G3. |

## Historical candidate-local validation

All results below are local candidate checks. None is host validation or a gate decision.

- offline four-module package/compile reactor: `BUILD SUCCESS`;
- per-file Spotless remediation: thirteen explicitly named Java files; no bulk apply;
- shell syntax, Python AST/JSON and C helper syntax contracts: pass;
- Python analyzer/runner contracts: 39 tests, 0 failures, 0 errors, 0 skips, including three
  source-collector regression tests;
- focused authenticated/query/lifecycle/schema suite: 95 tests, 0 failures, 0 errors, 0 skips;
- TsFile reactor with the configured OS/host-action harness class excluded: 993 tests, 0
  failures, 0 errors, 9 skips. The safe local method from that class passed separately in the
  focused suite; its configured guest-action method was deliberately not run;
- M8 admission subset: nine analyzer contract tests and one Java schema contract test pass. This
  does not execute the ten-repeat full profile.

The first Python attempt produced 26 environment errors because the read-only sandbox had no usable
temporary directory. The identical suite passed outside that restriction; the environmental
attempt is retained in the command record and is not reported as a source failure.

## Remaining binding rules

Documentation-only clarification does not automatically invalidate runtime evidence, but it
changes the source-content identity when documents are build inputs. A command, schema, expected
runtime result or code acceptance-rule change is evidence-affecting. This closure changes only the
M8 pagination analyzer expectation, its contract and result/scope documents; it does not reinterpret
stored M6/M7/B0 runtime results or alter the immutable M8 raw CSV. After focused contracts and
strict reanalysis complete, commit the reviewed files, generate a new schema-v2 source identity and
create a new freeze record.
Do not overwrite `final_tree_freeze_217c44b_20260802` or
`final_tree_scope_freeze_d7f41f1_20260803`. The accepted M6, M7 and Frozen B0 packages require no
rerun.
