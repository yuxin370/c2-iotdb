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

# M7 host validation summary

Decision: **HISTORICAL INSUFFICIENT PACKAGE — SUPERSEDED**  
Updated: 2026-08-03

This document preserves the audit of the incomplete historical package
`m7_host_20260729_170939`; its rows and failures remain unchanged. It was superseded by the
accepted package `m7_host_complete_20260730_151847`, bound to source-content identity
`3a2a848d309f6dbe9fc7f6d9183c1f74c04bac8659cfe5b70f54f8c3555ac6b9`. The replacement package
passed the strict 12-point subprocess and 1,000-cycle analyzers and is recorded as
`HOST VALIDATION PASS` in `M7_LIFECYCLE_IMPLEMENTATION_EVIDENCE.md` and
`FINAL_EVIDENCE_IMPACT_AUDIT.md`. That acceptance is source-bound and does not establish an
M8/G1/G2/G3 result. Together with Frozen B0 it satisfies the revised M7 exit conditions, so
**M7 COMPLETE WITHIN REVISED PROTOTYPE SCOPE**. OS/power-loss, coverage-guided fuzz, independent
human security review and the G4 final gate are all `OUT OF SCOPE — NOT EVALUATED`, never PASS.

## Historical package inspection

The requested directory `/home/tangyuxin/iotdb-homo/confidential-compressiotdb/benchmarks/confidential-segments/artifacts/m7_host_evidence` was not present. The newest matching
local evidence candidate, `benchmarks/confidential-segments/artifacts/m7_host_20260729_170939`, was
therefore inspected. Its `checksums.sha256` verifies, and its Java, Maven, kernel, CPU and
filesystem captures are present. It does not contain the mandatory full Maven log.

## WP1 target-host subprocess result

`TARGET-HOST SUBPROCESS VALIDATION: INSUFFICIENT EVIDENCE`

The Surefire XML and TXT prove that
`AuthenticatedLifecycleFailpointTest#testEveryStableLifecycleFailpointExitsInSubprocessAndKeepsCommittedTarget`
ran as one test with **0 failures, 0 errors and 0 skips**. They do not record the twelve stable
failpoint names, child exit codes, reopened generation, file version or nonce-audit result for each
point. No full Maven console log or separate twelve-row result file is present. The aggregate JUnit
success cannot substitute for the specifically required per-subprocess runtime evidence.

## WP2 1000-cycle lifecycle result

`1000-CYCLE LIFECYCLE DATA: PASS; EXPERIMENT PROVENANCE: INSUFFICIENT EVIDENCE`

The CSV is parseable and contains exactly 1000 rows. Cycles are exactly 0–999; generation and key
epoch rise strictly from 3 to 2001; reservation count rises from 2 to 1001; and all 1000 rows have
`nonce_unique=true`, `page_ciphertext_preserved=true` and `result_verified=true`. Row count rises
from 310 to 10300 as expected. The matching Surefire XML selects the exact stress method, records
cycles=1000 and seed=20260729, points to the original CSV path, and reports one test with **0
failures, 0 errors and 0 skips**. The copied CSV is byte-identical to that original path.

The package nevertheless does not establish the required complete code-tree provenance. Its
`git-head.txt` is the frozen B0 commit, while `git-status.txt` shows the authenticated implementation
and tests as untracked. `worktree.patch` contains tracked changes only, and there is no source-file
manifest binding those untracked files to both test invocations. The full Maven log is also absent.

## Required replacement evidence

- Full Maven console logs for both target-host invocations, including the exact commands and exit
  status.
- A twelve-row subprocess result artifact containing failpoint, expected/actual child exit,
  reopened generation, v5 result, row digest and nonce-audit result for every stable point.
- A final-tree identity/source manifest hashing tracked diff and every untracked production and test
  source used by both invocations, plus a run manifest tying those identities to the XML/TXT and
  lifecycle CSV.

Those items were absent from this historical package. The superseding package named above supplied
and passed them for its recorded source identity, and the later final-tree package
`m7_host_final_217c44b_20260802` passed against source identity `2a44b6...652f2`. M7 is
**COMPLETE WITHIN REVISED PROTOTYPE SCOPE**; the excluded activities are not blockers and were not
evaluated. Neither package establishes an M8 or G1/G2/G3 gate status. Detailed historical criteria
and source locations are in `M7_HOST_VALIDATION_CHECKS.csv`.
