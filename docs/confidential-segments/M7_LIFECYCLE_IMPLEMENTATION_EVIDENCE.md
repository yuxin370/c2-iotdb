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

# M7 lifecycle and compatibility implementation evidence

Status: TARGET-HOST SUBPROCESS VALIDATION — **HOST VALIDATION PASS**; LONG LIFECYCLE/NONCE AUDIT — **HOST VALIDATION PASS**; FROZEN B0 COMPATIBILITY — **HOST VALIDATION PASS**; **M7 COMPLETE WITHIN REVISED PROTOTYPE SCOPE**

OS/POWER-LOSS: **OUT OF SCOPE — NOT EVALUATED**

COVERAGE-GUIDED FUZZ: **OUT OF SCOPE — NOT EVALUATED**

INDEPENDENT HUMAN SECURITY REVIEW: **OUT OF SCOPE — NOT EVALUATED**

G4 FINAL GATE: **OUT OF SCOPE — NOT EVALUATED**

Format: `CCDB-AS-1.0` plus approved DA-001/DA-003  
Updated: 2026-08-03

## Implemented lifecycle behavior

- Feature-off writes v4 and uses the unchanged reader path. A v5 file requires explicit secure
  configuration; opening it without a key or with a wrong key fails closed.
- Close writes and forces the authenticated manifest/completion tail. Page bodies, exact page
  headers and standard metadata are bound by the completed manifest.
- Force append first retains the last complete file, then writes a fresh manifest generation and
  fresh key epoch/nonce domain. Closing an append writer before commit restores the prior bytes.
- Metadata-only root-DEK rewrap follows DA-003: it uses same-directory staging, increments header,
  data-key and manifest epochs, replaces the fixed-offset latest reservation, preserves all page
  ciphertext and metadata offsets, then atomically replaces the target.
- Atomic rewrite/compaction verifies every source before invoking the logical rewrite callback,
  creates a fresh file identity/root key/manifest, and installs the target only after strict
  inspection succeeds.
- Data-key rotation is the authenticated full-rewrite workflow documented in
  `KEY_LIFECYCLE_OPERATIONS.md`; metadata-only rewrap changes only the wrapping master key.
- Repair never invents tags or truncates corruption. It reports a stable failure and requires an
  explicit decision plus fully verified trusted logical sources for atomic rewrite.
- Configuration close zeroizes its owned master-key copy; temporary key copies are cleared by the
  crypto session and codecs.
- The CLI/inspector authenticates every committed page and reports format identity, generation,
  epochs, rollback mode, counts and secret-free nonce-audit results.

## Executable nonce audit

`TsFileSequenceReader.auditAuthenticatedNonces` enumerates authenticated nonce uses for these
purpose-separated HKDF keys:

- fixed header authentication;
- every physically persisted epoch reservation encountered in order;
- the completed manifest;
- every verified page directory;
- every segment descriptor in every committed page.

The audit keys each use by `(purpose, keyEpoch, nonceCounter)`, reports use/epoch/duplicate counts,
and is included in `AuthenticatedTsFileInspector.Report`. `isCompleteAndVerified()` now also
requires `nonceUnique=true`.

Focused tests assert zero duplicates for a new file, normal append, metadata-only rewrap, append
followed by rewrap, and three consecutive append/rewrap cycles reaching generation/key epoch seven.
They also verify generation/root links, fresh append nonce domains, fixed metadata offsets,
byte-identical page ciphertext on rewrap, fresh rewrite identities, multi-source compaction,
interrupted append/rewrite atomicity and corruption-preserving repair. Truncation inside the crypto
header, epoch reservation, page container, standard metadata tail and manifest all fails closed;
restoring the last complete bytes restores the exact 300-row result.

`AuthenticatedLifecycleTestFailpoint` is default-off and can be armed only with an explicit test
guard plus one exact stable point name. `AuthenticatedLifecycleFailpointTest` launches an
independent JVM and verifies all twelve before/after points around crypto-header force, epoch
reservation force, page-container force, standard-metadata force, manifest force and atomic
replacement. The child halts with a dedicated exit code; reopening the target accepts only the
last complete authenticated generation, preserves the exact committed row count, remains v5 and
passes the nonce audit. This is local subprocess crash-path evidence. It does not evaluate real
power loss, device-cache loss or filesystem crash consistency.

The 2026-07-29 offline focused run compiled the current tree and executed 21 authenticated
read/write/query/lifecycle methods plus the one twelve-point subprocess matrix: **22 tests, 0
failures, 0 errors, 0 skips**. The repeated append/rewrap method used its default three local
cycles. The subsequent selected authenticated security/correctness set executed **84 tests, 0
failures, 0 errors, 0 skips**. No long-duration stress configuration was run in this round.

## Target-host evidence intake

The complete evidence directory
`benchmarks/confidential-segments/artifacts/m7_host_complete_20260730_151847` was accepted on
2026-07-30 by executing `analyze_m7_host_validation.py analyze` against the directory and then
independently reading its manifests, Maven logs, exit files, Surefire reports and CSV files. The
strict analyzer returned `M7 host evidence accepted: 12 failpoints, 1000 cycles`.

The source manifest records HEAD `7894a9a484148a7678db86776efa661add3fbdc1`, 32 tracked changed
files, 142 untracked build inputs, staged and unstaged patches, and source identity
`3a2a848d309f6dbe9fc7f6d9183c1f74c04bac8659cfe5b70f54f8c3555ac6b9`. The run manifest binds
both Maven invocations and every log/XML/TXT/CSV/exit artifact to that identity. The identity files
before the failpoint run, before the lifecycle run and after the lifecycle run are identical. All
30 non-checksum evidence files are listed exactly once in `checksums.sha256`, and every digest
verifies.

The full failpoint Maven log, exit-status file and Surefire XML/TXT agree: the real Maven exit is
zero and `AuthenticatedLifecycleFailpointTest` reports **1 test, 0 failures, 0 errors, 0 skips**.
`failpoints.csv` has exactly twelve unique rows covering all stable failpoints. Every expected child
exit equals the actual exit; every reopened result is v5, has a complete row digest and nonce
record, reports zero duplicate nonces, and has `nonce_unique=true` and `result_verified=true`.
Therefore **TARGET-HOST SUBPROCESS VALIDATION: HOST VALIDATION PASS**.

The full lifecycle Maven log, exit-status file and Surefire XML/TXT likewise agree: the real Maven
exit is zero and the selected 1000-cycle method reports **1 test, 0 failures, 0 errors, 0 skips**.
`lifecycle.csv` has exactly 1000 data rows with cycles 0–999 and seed 20260729. Manifest generation
and key epoch increase from 3 to 2001, reservation count increases from 2 to 1001, and every row
has `nonce_unique=true`, `page_ciphertext_preserved=true` and `result_verified=true`. Therefore
**LONG LIFECYCLE/NONCE AUDIT: HOST VALIDATION PASS**.

These two target-host results establish only the recorded process-level lifecycle behavior. Real
operating-system/power-loss behavior is outside the prototype evaluation scope; M8 readiness and
every G1/G2/G3 gate decision remain separate. Coverage-guided fuzz, independent human security
review and the G4 final gate are also outside scope. Frozen B0 is evaluated below.

The final-tree rerun at
`benchmarks/confidential-segments/artifacts/m7_host_final_217c44b_20260802` is bound to HEAD
`217c44bb50acedc0f478e357bbca2013d06ae34b` and source identity
`2a44b66a6a3a53c6c47fb6c8d0a04b47aec20c6017d95985ecada4f9ffd652f2`. Its strict analyzer
accepted the same twelve subprocess points and cycles 0–999, both Maven exits are zero, and its
checksum manifest verifies. This is the authoritative final-tree M7 lifecycle package.

## Frozen B0 compatibility harness

`run_b0_compatibility.sh` and `B0CompatibilityHarnessTest` implement an offline, detached-worktree
matrix for frozen commit `7894a9a484148a7678db86776efa661add3fbdc1`. The runner binds evidence
to the final-tree content identity, refuses a dirty tree by default, copies only the test harness
into the temporary B0 worktree, forces Maven offline mode, and removes that worktree on exit. It
checks B0/new feature-off v4 interoperability, successful final v5, explicit B0 rejection of v5,
stable missing/wrong/unknown-version failures, and production rejection of AGCM/PGCM prototypes.

The complete evidence directory
`benchmarks/confidential-segments/artifacts/b0_compat_20260730_154738` was accepted on 2026-07-30
by executing the strict `analyze_b0_compatibility.py` against its original inputs and independently
checking the raw runner/Maven log, Surefire reports, identities, matrix and checksums. The analyzer
returned `B0 compatibility evidence accepted: 11 cases`.

The frozen identity is commit `7894a9a484148a7678db86776efa661add3fbdc1`; the final dirty-tree
source identity is
`7894a9a484148a7678db86776efa661add3fbdc1-tree-45a7afe732df613343d71026f6585a1cca9693df7dbe1b577868f291feecf458`.
Both identities agree across the identity files, environment record and all matrix rows. The runner
uses `set -euo pipefail`, so the Maven side of every `mvn | tee` pipeline controls success. The
complete log contains exactly eleven offline Maven commands, eleven `BUILD SUCCESS` results,
eleven **1 test, 0 failures, 0 errors, 0 skips** summaries and the final strict-analyzer acceptance.
Reaching that final analyzer under `set -euo pipefail` establishes real Maven exit status zero for
all eleven cases and successful runner completion through evidence generation.

The Surefire `basedir` and test classpath for `b0_write_read_v4`, `b0_reads_final_v4` and
`b0_rejects_v5` point to the recorded detached worktree at frozen B0 rather than final-tree
classes. That temporary path is absent and no longer registered by `git worktree list`. All eleven
case IDs are unique and PASS. The five successful cross-version cases publish 128 rows and the
same logical digest
`054ededfeded6812e4340134b6646daa4ef884b63a07b1a8ae8050239814e531`. B0 explicitly rejects v5
as `UNSUPPORTED_FILE_VERSION`; final-tree reads classify missing key as `KEY_UNAVAILABLE`, wrong
key as `AUTHENTICATION_FAILED` and unknown secure version as `UNSUPPORTED_SECURE_VERSION`. AGCM
and PGCM fixtures are each rejected as `PROTOTYPE_FORMAT_UNSUPPORTED` with migration disabled, so
neither is recognized as formal CCDB-AS-1.0. All six fixture digests and all 36 non-checksum
evidence-file digests verify with complete, duplicate-free checksum coverage.

Therefore **FROZEN B0 COMPATIBILITY: HOST VALIDATION PASS**. This result does not establish
real operating-system/power-loss behavior, coverage-guided fuzz or independent review, all of which
are outside scope; it also does not establish M8 readiness or a G1/G2/G3 gate result. The final-tree rerun at
`benchmarks/confidential-segments/artifacts/b0_compat_final_217c44b_20260802` accepted the same
eleven-case matrix against frozen B0 and the authoritative final-tree identity.

## OS/power-loss scope and retained harness

**OS/POWER-LOSS: OUT OF SCOPE — NOT EVALUATED**

On 2026-08-03 the project owner removed real OS/power-loss and device-failure validation from the
paper prototype scope. No host interruption will be run, and the absence of a twelve-case host
package is not an M7 completion or M8 admission blocker. The paper limitations must state that real
power loss, device-cache loss and filesystem crash consistency were not evaluated.

The non-destructive guest-side harness is implemented by
`run_m7_powerloss_guest_workload.sh`, `inspect_m7_powerloss_recovery.sh`,
`M7PowerLossGuestHarnessTest` and `analyze_m7_powerloss_evidence.py`. It covers the frozen twelve
force boundaries already named by `AuthenticatedLifecycleTestFailpoint`. The default-off test hook
now has an explicit external-wait mode: after reaching the configured boundary it forces a marker
and state log, flushes process output and waits. It never shuts down or reboots the guest and never
issues a device operation. A future separately scoped study would need an external host-side action
to exercise that mode; this paper's scope decision prohibits such an execution.

After recovery, the checker uses the inspector and public `TsFileReader` path, verifies the exact
expected committed generation and deterministic result digest, requires v5, rejects visibility of
uncommitted rows and legacy downgrade, and requires a complete nonce audit with zero duplicates.
If reused in future work outside this paper, the strict analyzer requires every one of the twelve
unique cases, the pre-interruption reached
marker, external host attestation and console evidence, an incomplete workload process, a real
zero recovery-Maven exit, passing Surefire XML/TXT, identical source-content identities, complete
environment/storage records, per-case manifests and full checksums. A workload that exits normally
is rejected rather than being treated as power-loss evidence.

Historical local contract validation returned **1 test, 0 failures, 0 errors, 0 skips** for the Java
workload/recovery path and **6 tests, 0 failures, 0 errors, 0 skips** for the strict analyzer and
offline real-sensor verifier contracts. Those results cover harness mechanics only and are not an
OS/power-loss evaluation. `M7_OS_POWERLOSS_USER_PROCEDURE.md` is retained as a retired scope record
and explicitly prohibits executing the former experiment for this paper.

The project-owner scope decision changes documentation and full source-content identity only. It
does not change the test-only failpoint hook, lifecycle implementation or accepted runtime evidence.

## M7 revised-scope completion

The required process-level lifecycle, 1000-cycle nonce audit and Frozen B0 compatibility evidence
are accepted. Real OS/power-loss, coverage-guided fuzz and independent human security review are
explicitly not evaluated and are not M7 exit conditions. Therefore:

**M7 COMPLETE WITHIN REVISED PROTOTYPE SCOPE**

The accepted M6, M7 and Frozen B0 runtime packages do not require rerun for this scope/admission
change, and they do not establish any G1/G2/G3 result. M8 later completed with a reported invalid
statistical run. The final closure commit requires its own non-overwriting source identity/freeze
record, but no M7 or M8 experiment rerun.
