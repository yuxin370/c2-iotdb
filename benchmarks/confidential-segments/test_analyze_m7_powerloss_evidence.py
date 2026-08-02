#!/usr/bin/env python3
#
# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("analyze_m7_powerloss_evidence.py")
SPEC = importlib.util.spec_from_file_location("analyze_m7_powerloss_evidence", MODULE_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load {MODULE_PATH}")
ANALYZER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ANALYZER)


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def write_source_identity(case_directory: Path) -> str:
    root = case_directory / "source-identity"
    root.mkdir()
    head = "1" * 40
    values = {
        "head-commit.txt": (head + "\n").encode(),
        "status-porcelain-v2.txt": b"",
        "staged.patch": b"",
        "unstaged.patch": b"",
        "files.csv": b"category,path,state,length,sha256\n",
    }
    for name, value in values.items():
        (root / name).write_bytes(value)
    components = {
        "head_commit": "head-commit.txt",
        "status_porcelain_v2": "status-porcelain-v2.txt",
        "staged_diff": "staged.patch",
        "unstaged_diff": "unstaged.patch",
        "files": "files.csv",
    }
    descriptor = {
        "schema": ANALYZER.M7.SOURCE_SCHEMA_V1,
        "head_commit": head,
        "components": {
            key: {"path": name, "length": len(values[name]), "sha256": digest(values[name])}
            for key, name in components.items()
        },
        "files": [],
    }
    descriptor["identity_sha256"] = ANALYZER.M7.sha256_bytes(
        ANALYZER.M7.canonical_json(descriptor)
    )
    (root / "source-manifest.json").write_text(
        json.dumps(descriptor, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    identity = descriptor["identity_sha256"]
    (case_directory / "source-identity.txt").write_text(identity + "\n", encoding="utf-8")
    (case_directory / "source-identity-after-recovery.txt").write_text(
        identity + "\n", encoding="utf-8"
    )
    return identity


def write_case(cases: Path, boundary: str) -> Path:
    name = ANALYZER.case_id(boundary)
    case_directory = cases / name
    case_directory.mkdir()
    identity = write_source_identity(case_directory)
    environment_body = (
        "kernel_begin\nkernel\nfilesystem_begin\nfs\nmount_begin\nmount\n"
        "storage_begin\nstorage\nmemory_begin\nmemory\njava_begin\njava\nmaven_begin\nmaven\n"
    )
    before = (
        f"schema=ccdb-m7-powerloss-environment-v1\nphase=before-interruption\n"
        f"case_id={name}\nforce_boundary={boundary}\nsource_identity={identity}\n"
        f"{environment_body}"
    ).encode()
    after = (
        f"schema=ccdb-m7-powerloss-environment-v1\nphase=after-recovery\n"
        f"case_id={name}\nforce_boundary={boundary}\nsource_identity={identity}\n"
        f"{environment_body}"
    ).encode()
    (case_directory / "environment-before.txt").write_bytes(before)
    (case_directory / "environment-after.txt").write_bytes(after)
    generation = 2 if boundary == "AFTER_ATOMIC_REPLACEMENT" else 1
    rows = 96 if boundary == "AFTER_ATOMIC_REPLACEMENT" else 64
    operation = "rewrap" if "CRYPTO_HEADER" in boundary else "append"
    result_digest = ANALYZER.deterministic_result_digest(rows)
    plan = {
        "schema": ANALYZER.PLAN_SCHEMA,
        "case_id": name,
        "force_boundary": boundary,
        "source_identity": identity,
        "operation": operation,
        "target_file": "target.tsfile",
        "environment_before_sha256": digest(before),
        "last_expected_committed_generation": str(generation),
        "expected_row_count": str(rows),
        "expected_result_digest": result_digest,
        "uncommitted_row_start": "64",
        "uncommitted_row_end": "96",
    }
    (case_directory / "case-plan.properties").write_text(
        "".join(f"{key}={value}\n" for key, value in plan.items()), encoding="utf-8"
    )
    marker = {
        "schema": ANALYZER.REACHED_SCHEMA,
        "case_id": name,
        "force_boundary": boundary,
        "source_identity": identity,
        "pid": 1234,
        "reached_utc": "2026-07-31T00:00:00Z",
    }
    (case_directory / "boundary-reached.json").write_text(
        json.dumps(marker) + "\n", encoding="utf-8"
    )
    (case_directory / "guest-workload-state.log").write_text(
        f"CCDB_POWERLOSS_BOUNDARY_REACHED={boundary}\ncase_id={name}\n"
        f"source_identity={identity}\nlogs_flushed=true\n",
        encoding="utf-8",
    )
    target = f"synthetic-v5-{boundary}".encode()
    (case_directory / "target.tsfile").write_bytes(target)
    inspector = {
        "format": "CCDB-AS-1.0",
        "fileVersion": 5,
        "manifestGeneration": generation,
        "dataKeyEpoch": generation,
        "nonceUseCount": 7,
        "nonceDuplicateCount": 0,
        "nonceUnique": True,
        "completeAndVerified": True,
    }
    (case_directory / "inspector.json").write_text(json.dumps(inspector) + "\n")
    attestation = {
        "schema": ANALYZER.ATTESTATION_SCHEMA,
        "case_id": name,
        "force_boundary": boundary,
        "project_approval_id": "APPROVED-TEST-CONTRACT",
        "dedicated_disposable_host_or_vm": True,
        "clean_snapshot_id": "snapshot-1",
        "host_or_hypervisor": "synthetic contract only",
        "virtual_disk_and_cache_mode": "synthetic contract only",
        "interruption_method_description": "synthetic contract; not host evidence",
        "interruption_utc": "2026-07-31T00:00:01Z",
        "executed_by": "contract test",
        "evidence_collector": "contract test",
    }
    (case_directory / "host-interruption-attestation.json").write_text(
        json.dumps(attestation) + "\n"
    )
    row = {
        "schema_version": ANALYZER.RESULT_SCHEMA,
        "case_id": name,
        "force_boundary": boundary,
        "source_identity": identity,
        "file_sha256": digest(target),
        "environment_before_sha256": digest(before),
        "environment_after_sha256": digest(after),
        "last_expected_committed_generation": str(generation),
        "reopened_generation": str(generation),
        "key_epoch": str(generation),
        "file_version": "5",
        "expected_row_count": str(rows),
        "actual_row_count": str(rows),
        "expected_result_digest": result_digest,
        "actual_result_digest": result_digest,
        "nonce_use_count": "7",
        "nonce_duplicate_count": "0",
        "nonce_unique": "true",
        "uncommitted_rows_visible": "false",
        "legacy_downgrade_attempted": "false",
        "inspector_status": "COMPLETE_AND_VERIFIED",
        "final_result": "PASS",
        "error_category": "NONE",
    }
    with (case_directory / "recovery.csv").open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=ANALYZER.RECOVERY_COLUMNS)
        writer.writeheader()
        writer.writerow(row)
    (case_directory / "commands.log").write_text("workload\nrecovery\n")
    (case_directory / "workload-maven.log").write_text(
        f"CCDB_POWERLOSS_BOUNDARY_REACHED={boundary}\n"
    )
    (case_directory / "host-console.log").write_text(
        f"CCDB_POWERLOSS_BOUNDARY_REACHED={boundary}\nCCDB_POWERLOSS_CASE_ID={name}\n"
    )
    (case_directory / "recovery-maven.log").write_text("BUILD SUCCESS\n")
    (case_directory / "maven-exit-status").mkdir()
    (case_directory / "maven-exit-status/recovery.txt").write_text("0\n")
    (case_directory / "surefire-reports").mkdir()
    (case_directory / "surefire-reports/TEST-M7PowerLossGuestHarnessTest.xml").write_text(
        '<testsuite tests="1" failures="0" errors="0" skipped="0"></testsuite>\n'
    )
    (case_directory / "surefire-reports/M7PowerLossGuestHarnessTest.txt").write_text(
        "Tests run: 1, Failures: 0, Errors: 0, Skipped: 0\n"
    )
    return case_directory


class M7PowerLossAnalyzerContractTest(unittest.TestCase):
    def test_full_twelve_case_contract_seals_and_analyzes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            cases = evidence / "cases"
            cases.mkdir()
            for boundary in ANALYZER.BOUNDARIES:
                case_directory = write_case(cases, boundary)
                ANALYZER.build_case_manifest(case_directory)
            ANALYZER.seal_evidence(evidence)
            result = ANALYZER.analyze(evidence, None)
            self.assertEqual(12, result["cases"])
            self.assertEqual(0, result["failures"])
            self.assertGreater(result["checksums"], 12)

    def test_missing_host_attestation_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cases = Path(directory) / "cases"
            cases.mkdir()
            case_directory = write_case(cases, ANALYZER.BOUNDARIES[0])
            (case_directory / "host-interruption-attestation.json").unlink()
            with self.assertRaisesRegex(ANALYZER.EvidenceError, "missing required files"):
                ANALYZER.build_case_manifest(case_directory)

    def test_workload_normal_exit_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cases = Path(directory) / "cases"
            cases.mkdir()
            case_directory = write_case(cases, ANALYZER.BOUNDARIES[0])
            (case_directory / "workload-exit-status.txt").write_text("0\n")
            with self.assertRaisesRegex(ANALYZER.EvidenceError, "completed instead"):
                ANALYZER.build_case_manifest(case_directory)


if __name__ == "__main__":
    unittest.main()
