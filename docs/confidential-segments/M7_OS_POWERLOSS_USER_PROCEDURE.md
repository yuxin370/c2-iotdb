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

# M7 OS/power-loss dedicated-host procedure

Status: **USER-APPROVED DEDICATED-HOST EXECUTION REQUIRED**  
Updated: 2026-07-31

## Safety and approval boundary

Run this procedure only in a dedicated, disposable VM or experiment host whose virtual disk and
all data may be discarded. Obtain explicit project-owner approval and record its identifier before
the first case. Never run it on this development host, a shared host, production storage, a real
account/data directory or an important disk. The guest tools never shut down, reboot, detach or
issue destructive/administrative device operations. No administrator command is part of the guest
harness.

Host-side interruption is deliberately not automated or specified as a runnable command. At the
marked step below, an authorized operator must substitute the separately reviewed hypervisor/lab
procedure:

```text
<USER-CONFIRMED APPROVED HOST-SIDE INTERRUPTION FOR THIS DISPOSABLE VM/DEVICE>
```

Do not replace that placeholder on a shared machine. A normal guest process kill, Java halt,
graceful guest shutdown or local continue marker is not OS/power-loss evidence.

## Resources and frozen case matrix

- Time: approximately 4–12 hours for twelve clean-snapshot cases, plus evidence export.
- Guest: Java 17+, offline Maven cache, ordinary user account, 4 CPU, 8 GiB RAM.
- Storage: one disposable virtual disk/filesystem under test plus at least 10 GiB for snapshots,
  failed-disk clones and logs.
- Host records: hypervisor/host identity, guest OS/kernel, filesystem/mount options, virtual disk
  controller, cache/writeback mode, snapshot ID and host console log.

Run each boundary once from an independently restored clean snapshot:

```text
BEFORE_CRYPTO_HEADER_FORCE       AFTER_CRYPTO_HEADER_FORCE
BEFORE_EPOCH_RESERVATION_FORCE  AFTER_EPOCH_RESERVATION_FORCE
BEFORE_PAGE_CONTAINER_FORCE     AFTER_PAGE_CONTAINER_FORCE
BEFORE_STANDARD_METADATA_FORCE  AFTER_STANDARD_METADATA_FORCE
BEFORE_MANIFEST_FORCE           AFTER_MANIFEST_FORCE
BEFORE_ATOMIC_REPLACEMENT       AFTER_ATOMIC_REPLACEMENT
```

The stable case ID is `pl-` followed by the lowercase, hyphenated boundary name.

## One case: guest workload

1. Restore the approved clean snapshot. Confirm that the source tree, offline Maven cache and
   ordinary-user environment match every other case.
2. Create or attach a new disposable experiment parent directory outside the source repository.
   The case leaf itself must not exist yet.
3. Start host-side serial/console capture to storage outside the interrupted guest.
4. In the guest, run:

```bash
cd /path/to/confidential-compressiotdb
benchmarks/confidential-segments/run_m7_powerloss_guest_workload.sh \
  --case-dir /absolute/disposable-experiment/cases/pl-before-manifest-force \
  --boundary BEFORE_MANIFEST_FORCE \
  --acknowledge-disposable
```

5. Wait for both of these independent observations:

```text
/absolute/disposable-experiment/cases/<case-id>/boundary-reached.json exists
host console contains CCDB_POWERLOSS_BOUNDARY_REACHED=<BOUNDARY>
```

The marker and `guest-workload-state.log` are forced before the workload waits. Do not create the
`DO_NOT_CREATE-continue.marker` file; it exists only as a safe local contract-test release path.

## Host-side interruption

After the two reached observations, the approved host operator performs exactly:

```text
<USER-CONFIRMED APPROVED HOST-SIDE INTERRUPTION FOR THIS DISPOSABLE VM/DEVICE>
```

Record the action outside the guest. Preserve the complete host console and, especially on any
failure, clone the interrupted virtual disk before booting or repairing anything. Do not reuse the
disk for a different case.

Create a case-specific JSON attestation outside the guest using this exact schema; replace every
placeholder with a nonempty factual value:

```json
{
  "schema": "ccdb-m7-powerloss-host-attestation-v1",
  "case_id": "pl-before-manifest-force",
  "force_boundary": "BEFORE_MANIFEST_FORCE",
  "project_approval_id": "<APPROVAL-ID>",
  "dedicated_disposable_host_or_vm": true,
  "clean_snapshot_id": "<SNAPSHOT-ID>",
  "host_or_hypervisor": "<HOST-AND-HYPERVISOR-IDENTITY>",
  "virtual_disk_and_cache_mode": "<CONTROLLER-DISK-CACHE-MODE>",
  "interruption_method_description": "<APPROVED-METHOD-DESCRIPTION-NOT-A-COMMAND>",
  "interruption_utc": "2026-01-01T00:00:00Z",
  "executed_by": "<AUTHORIZED-OPERATOR>",
  "evidence_collector": "<COLLECTOR>"
}
```

## One case: recovery guest

Boot the same interrupted disk normally. Do not run repair, truncate files or recreate the target.
Make the host attestation and external console log available as ordinary read-only guest files,
then run:

```bash
cd /path/to/confidential-compressiotdb
benchmarks/confidential-segments/inspect_m7_powerloss_recovery.sh \
  --case-dir /absolute/disposable-experiment/cases/pl-before-manifest-force \
  --host-attestation /absolute/input/host-interruption-attestation.json \
  --host-console /absolute/input/host-console.log
```

The recovery script first verifies that the complete source-content identity is unchanged. It then
runs the strict v5 inspector, public query and nonce audit, captures the real Maven exit and
Surefire XML/TXT, and creates a case manifest. It never mutates the target TsFile. Export the whole
case directory to evidence storage before restoring the next clean snapshot.

Expected recovery is generation 2 with 96 rows only for `AFTER_ATOMIC_REPLACEMENT`; every other
case accepts generation 1 with 64 rows. Every case must remain v5, publish only the expected digest,
show no uncommitted rows, make no legacy downgrade attempt and report zero duplicate nonces.

## Assemble and strictly analyze all cases

Place the twelve exported case directories under a new evidence root as `cases/<case-id>`. Do not
edit raw files. Seal and analyze once:

```bash
cd /path/to/confidential-compressiotdb
python3 benchmarks/confidential-segments/analyze_m7_powerloss_evidence.py seal \
  --evidence-dir /absolute/evidence/m7_powerloss_complete
python3 benchmarks/confidential-segments/analyze_m7_powerloss_evidence.py analyze \
  --evidence-dir /absolute/evidence/m7_powerloss_complete \
  --output-md /absolute/evidence/m7_powerloss_complete/M7_POWERLOSS_VALIDATION_SUMMARY.md
```

Only a strict analyzer exit 0 for all twelve unique cases may be reviewed for
`OS/POWER-LOSS: HOST VALIDATION PASS`. A plan, one case, local continue-marker test, subprocess
halt or user summary is insufficient.

## Evidence directory and return package

```text
m7_powerloss_complete/
  cases/<case-id>/
    source-identity/ and source-identity*.txt
    case-plan.properties
    boundary-reached.json
    guest-workload-state.log
    host-console.log
    host-interruption-attestation.json
    environment-before.txt / environment-after.txt
    target.tsfile and any residual staging files
    workload-maven.log / recovery-maven.log
    maven-exit-status/recovery.txt
    surefire-reports/*.xml and *.txt
    inspector.json / recovery.csv / case-manifest.json
    commands.log
  run-manifest.json
  checksums.sha256
  M7_POWERLOSS_VALIDATION_SUMMARY.md
```

On failure, preserve the failed disk clone, all partial guest files, external console, attestation,
recovery failure logs and exact snapshot/storage configuration. Return the complete sealed evidence
root, not a summary or selected PASS rows.
