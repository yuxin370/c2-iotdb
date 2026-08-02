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

Status: **SOURCE IDENTITY V2 CORRECTION — POST-COMMIT REBIND REQUIRED**
Updated: 2026-08-02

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

## Accepted evidence identities

| Evidence | Accepted status | Bound source identity | Evidence directory |
| --- | --- | --- | --- |
| M6 P0 8,352-key public-entry matrix | HOST VALIDATION PASS | `1e47288e2ea77c1cef6f9a2cdb514fda650a765c08fbfd394a2d8c35710e438a` | `m6_p0_evidence_fixed_20260731_154608` |
| M7 12-point subprocess plus 1000-cycle audit | HOST VALIDATION PASS | `3a2a848d309f6dbe9fc7f6d9183c1f74c04bac8659cfe5b70f54f8c3555ac6b9` | `m7_host_complete_20260730_151847` |
| Frozen B0 compatibility | HOST VALIDATION PASS | frozen B0 `7894a9a484148a7678db86776efa661add3fbdc1`; final tree `7894a9a484148a7678db86776efa661add3fbdc1-tree-45a7afe732df613343d71026f6585a1cca9693df7dbe1b577868f291feecf458` | `b0_compat_20260730_154738` |
| M8 schema/admission | LOCAL TEST PASS | local contract result; no host performance identity | analyzer/schema contract only |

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

### M7 lifecycle and OS/power-loss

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
| M6 P0 8,352-key | Full-manifest comparison reports 10 added and 22 content-changed paths. Additions are the guarded power-loss harness/analyzer/scripts, M8 real-sensor verifier/contracts and freeze documents. The lifecycle failpoint change is test-only and default-off; M6-reachable Java hash changes are the recorded one-file-at-a-time Spotless transformations. Runtime query/reader/writer/aggregation/deletion behavior is unchanged, and the focused/current reactor tests pass. | The accepted package remains valid for its recorded identity. After the final commit, M6 may be retained for the committed tree by recording this non-semantic rationale and the final source manifest; a repeat 8,352-key host run is not required unless user review finds a semantic M6-path delta. |
| M7 12-point plus 1,000-cycle | Full-manifest comparison reports 22 added and 28 content-changed paths. Query/read result verification, M6/M8 integration inputs, the lifecycle test hook and harness sources changed. Even where changes are test-only or formatting-only, they alter the code and test bundle that produces the evidence. | Keep the accepted package as historical evidence for its identity. Rerun the 12-point subprocess and 1,000-cycle host package after the final commit and bind it to the committed source manifest. Do not describe M7 as complete. |
| Frozen B0 compatibility | The frozen baseline commit is unchanged, but final-tree public reader/query and v4/v5-reachable source content differs from the final tree used by the accepted 11-case package. | Keep the accepted package for its recorded final-tree identity. Rerun the 11-case compatibility harness after the final commit against the unchanged frozen B0. |
| M7 OS/power-loss | Only a guarded local external-wait/recovery contract and strict analyzer contracts exist. No independently interrupted host package exists. | This needs its first approved host execution after commit; it is not a rerun and is not supplied by the local harness result. |
| M8 admission | Schema, 4,176-key definition and analyzer contracts are present. The current candidate reran the local admission contracts. | Retain only `LOCAL TEST PASS`. Rerun admission if schema/matrix/analyzer/runner changes during user review. No M8 full-profile or gate result exists. |

## Candidate-local validation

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
status or acceptance-rule change is evidence-affecting. The candidate source manifest must be
regenerated if user review changes any production, test, schema, matrix, analyzer, runner or
normative document. The actual freeze record can be written only after the user commits the exact
reviewed source set and reruns the M7 and Frozen B0 packages named above.
