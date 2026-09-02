#!/usr/bin/env python3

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

"""Build paper-ready security evidence from focused JUnit and lifecycle results."""

from __future__ import annotations

import argparse
import csv
import json
import xml.etree.ElementTree as element_tree
from pathlib import Path
from typing import Any


SECURITY_CASES = (
    (
        "ciphertext_or_tag_modified",
        "AuthenticatedSegmentContainerCodecTest",
        "testDirectoryTagAndCiphertextTamperFailClosedInBothModes",
        "DIRECTORY_OR_PAYLOAD_AEAD",
        "Directory, tag, and payload corruption are rejected in ALL and SELECTIVE modes.",
    ),
    (
        "logical_start_length_or_segment_ordinal_modified",
        "AuthenticatedSegmentCodecTest",
        "testTamperAndDescriptorSwapFailClosed",
        "PAYLOAD_AEAD_AAD",
        "AAD binds logical start, logical length, segment ordinal, page, and column identity.",
    ),
    (
        "ciphertext_offset_modified",
        "AuthenticatedSegmentContainerCodecTest",
        "testMissingDependencyAndNonContiguousOffsetsAreRejected",
        "AUTHENTICATED_DIRECTORY",
        "Non-contiguous or moved ciphertext offsets are rejected before payload use.",
    ),
    (
        "segment_deleted_duplicated_or_reordered",
        "AuthenticatedSegmentContainerCodecTest",
        "testPhysicalDeleteDuplicateAndReorderFailClosed",
        "AUTHENTICATED_DIRECTORY_OR_PAYLOAD_AEAD",
        "Physical deletion, duplication, and reordering fail closed in both leakage modes.",
    ),
    (
        "segment_moved_across_page_or_column",
        "AuthenticatedSegmentCodecTest",
        "testTamperAndDescriptorSwapFailClosed",
        "PAYLOAD_AEAD_AAD",
        "Page and column identity are bound by the authenticated segment descriptor.",
    ),
    (
        "cross_file_segment_replay",
        "AuthenticatedSegmentCodecTest",
        "testWrongKeyAndCrossFileIdentityFailClosed",
        "PAYLOAD_AEAD_AAD",
        "File identity is bound and cross-file segment replay is rejected.",
    ),
    (
        "dictionary_version_or_dictionary_replaced",
        "DictionarySegmentAdapterTest",
        "testReplacementMissingDependencyAndDescriptorTamperFailClosed",
        "DEPENDENCY_AUTHENTICATION",
        "Dictionary version/root mismatch, missing dependency, replacement, and ciphertext tamper fail.",
    ),
    (
        "ts2diff_restart_state_modified",
        "Ts2DiffSegmentAdapterTest",
        "testRestartMetadataIsAuthenticatedAndMalformedPacksFailBoundedly",
        "PAYLOAD_AEAD_AAD",
        "Restart parameters are authenticated; malformed and truncated packs are bounded failures.",
    ),
    (
        "wrong_master_key",
        "AuthenticatedTsFileReadWriteTest",
        "testVersion5RequiresKeyAndRejectsWrongKey",
        "KEY_UNWRAP_OR_AEAD",
        "Version 5 requires a key and rejects a wrong key.",
    ),
    (
        "manifest_or_file_truncated",
        "AuthenticatedTsFileReadWriteTest",
        "testPartialAuthenticatedStructuresFailClosed",
        "FILE_PREFLIGHT",
        "Partial authenticated header, epoch, page, metadata, and manifest structures fail closed.",
    ),
    (
        "tail_or_committed_object_missing",
        "FileManifestCodecTest",
        "testManifestRejectsMissingOrChangedCommittedObjects",
        "MANIFEST_PREFLIGHT",
        "Missing and changed committed metadata/page objects are rejected.",
    ),
    (
        "authentication_failure_before_dataset_publish",
        "AuthenticatedTsFileReadWriteTest",
        "testAuthenticatedFallbackDoesNotPublishDataSetBeforeAllPagesAuthenticate",
        "QUERY_PREFLIGHT",
        "A later-page authentication failure prevents dataset publication.",
    ),
    (
        "authentication_failure_before_aligned_rows_publish",
        "AuthenticatedTsFileReadWriteTest",
        "testAuthenticatedAlignedQueryDoesNotPublishRowsBeforeAllChunksCommit",
        "QUERY_PREFLIGHT",
        "A later-chunk authentication failure prevents aligned row publication.",
    ),
    (
        "adapter_failure_has_no_partial_commit",
        "AuthenticatedPageQueryExecutorTest",
        "testMaterializationFallbackCommitsAndAdapterFailureAbortsWithoutPartialResult",
        "QUERY_EXECUTION",
        "Adapter failure emits QUERY_ABORTED and does not increment QUERY_COMMITTED.",
    ),
    (
        "nonce_reservation_force_failure",
        "EpochReservationCodecTest",
        "testForceFailureDoesNotActivateEpoch",
        "EPOCH_RESERVATION",
        "An epoch cannot issue nonces when reservation persistence fails.",
    ),
    (
        "incomplete_epoch_recovery",
        "EpochReservationCodecTest",
        "testRecoveryConsumesIncompleteGenerationEpochsForever",
        "EPOCH_RECOVERY",
        "Recovery permanently consumes incomplete generation epochs to prevent nonce reuse.",
    ),
)

RUNTIME_HEALTH_VERIFIED_CASES = {
    (
        "AuthenticatedTsFileReadWriteTest",
        "testAuthenticatedFallbackDoesNotPublishDataSetBeforeAllPagesAuthenticate",
    )
}

LIFECYCLE_COLUMNS = (
    "failpoint",
    "expected_child_exit",
    "actual_child_exit",
    "reopened_generation",
    "key_epoch",
    "file_version",
    "row_digest",
    "nonce_count",
    "nonce_duplicate_count",
    "nonce_unique",
    "result_verified",
)

OUTPUT_COLUMNS = (
    "result_class",
    "category",
    "fault",
    "expected_result",
    "status",
    "failure_detected",
    "failure_stage",
    "rows_returned_before_failure",
    "fallback_attempted",
    "partial_output_created",
    "runtime_healthy_after_failure",
    "test_class",
    "test_method",
    "reopened_generation",
    "key_epoch",
    "nonce_count",
    "nonce_duplicate_count",
    "nonce_unique",
    "evidence_artifact",
    "notes",
)


def passed_testcases(report_dir: Path) -> set[tuple[str, str]]:
    passed: set[tuple[str, str]] = set()
    for report in report_dir.glob("TEST-*.xml"):
        root = element_tree.parse(report).getroot()
        for testcase in root.findall("testcase"):
            if any(testcase.find(child) is not None for child in ("failure", "error", "skipped")):
                continue
            class_name = testcase.attrib["classname"].rsplit(".", 1)[-1]
            passed.add((class_name, testcase.attrib["name"]))
    return passed


def tamper_rows(report_dir: Path) -> list[dict[str, Any]]:
    passed = passed_testcases(report_dir)
    rows: list[dict[str, Any]] = []
    missing: list[str] = []
    for fault, test_class, test_method, stage, notes in SECURITY_CASES:
        if (test_class, test_method) not in passed:
            missing.append(f"{test_class}.{test_method}")
            continue
        explicit_query_abort = fault in {
            "authentication_failure_before_dataset_publish",
            "authentication_failure_before_aligned_rows_publish",
            "adapter_failure_has_no_partial_commit",
        }
        runtime_health_verified = (test_class, test_method) in RUNTIME_HEALTH_VERIFIED_CASES
        rows.append(
            {
                "result_class": "FORMAL_CORRECTNESS",
                "category": "TAMPER_FAIL_CLOSED",
                "fault": fault,
                "expected_result": "FAIL_CLOSED_BEFORE_RESULT_COMMIT",
                "status": "PASS",
                "failure_detected": "true",
                "failure_stage": stage,
                "rows_returned_before_failure": "0",
                "fallback_attempted": "false" if explicit_query_abort else "NOT_APPLICABLE",
                "partial_output_created": "false",
                "runtime_healthy_after_failure": (
                    "true" if runtime_health_verified else "NOT_MEASURED_UNIT_INTEGRATION"
                ),
                "test_class": test_class,
                "test_method": test_method,
                "evidence_artifact": str(report_dir.resolve()),
                "notes": notes,
            }
        )
    if missing:
        raise ValueError("missing passed security testcases: " + ", ".join(missing))
    return rows


def lifecycle_rows(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8", newline="") as source:
        reader = csv.DictReader(source, fieldnames=LIFECYCLE_COLUMNS)
        for raw in reader:
            if int(raw["actual_child_exit"]) != int(raw["expected_child_exit"]):
                raise ValueError(f"unexpected child exit at {raw['failpoint']}")
            if raw["result_verified"] != "true" or raw["nonce_unique"] != "true":
                raise ValueError(f"unverified recovery at {raw['failpoint']}")
            if int(raw["nonce_duplicate_count"]) != 0:
                raise ValueError(f"nonce reuse at {raw['failpoint']}")
            expected_generation = 2 if raw["failpoint"] == "AFTER_ATOMIC_REPLACEMENT" else 1
            if int(raw["reopened_generation"]) != expected_generation:
                raise ValueError(f"mixed or unexpected generation at {raw['failpoint']}")
            rows.append(
                {
                    "result_class": "FORMAL_CORRECTNESS",
                    "category": "CRASH_RECOVERY",
                    "fault": raw["failpoint"],
                    "expected_result": "OLD_OR_NEW_COMPLETE_VERSION_ONLY",
                    "status": "PASS",
                    "failure_detected": "true",
                    "failure_stage": raw["failpoint"],
                    "rows_returned_before_failure": "NOT_APPLICABLE",
                    "fallback_attempted": "false",
                    "partial_output_created": "false",
                    "runtime_healthy_after_failure": "true",
                    "test_class": "AuthenticatedLifecycleFailpointTest",
                    "test_method": (
                        "testEveryStableLifecycleFailpointExitsInSubprocessAndKeepsCommittedTarget"
                    ),
                    "reopened_generation": raw["reopened_generation"],
                    "key_epoch": raw["key_epoch"],
                    "nonce_count": raw["nonce_count"],
                    "nonce_duplicate_count": raw["nonce_duplicate_count"],
                    "nonce_unique": raw["nonce_unique"],
                    "evidence_artifact": str(path.resolve()),
                    "notes": "Child was forcibly halted; reopened V5 file was complete and row digest verified.",
                }
            )
    if len(rows) != 12:
        raise ValueError(f"expected 12 lifecycle failpoints, found {len(rows)}")
    return rows


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--surefire-dir", type=Path, required=True)
    parser.add_argument("--lifecycle-csv", type=Path, required=True)
    parser.add_argument("--output-csv", type=Path, required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--datanode-health-json", type=Path)
    parser.add_argument("--datanode-health-csv", type=Path)
    arguments = parser.parse_args()

    rows = tamper_rows(arguments.surefire_dir) + lifecycle_rows(arguments.lifecycle_csv)
    datanode_health_count = 0
    if arguments.datanode_health_json or arguments.datanode_health_csv:
        if not arguments.datanode_health_json or not arguments.datanode_health_csv:
            raise ValueError("both DataNode health artifacts must be provided")
        health_summary = json.loads(arguments.datanode_health_json.read_text(encoding="utf-8"))
        if health_summary.get("status") != "PASS" or health_summary.get(
            "result_class"
        ) != "FORMAL_CORRECTNESS":
            raise ValueError("DataNode post-tamper health evidence is not formal PASS")
        with arguments.datanode_health_csv.open(encoding="utf-8", newline="") as source:
            health_rows = list(csv.DictReader(source))
        if len(health_rows) != 1:
            raise ValueError("expected exactly one DataNode post-tamper health row")
        rows.append(health_rows[0])
        datanode_health_count = 1
    arguments.output_csv.parent.mkdir(parents=True, exist_ok=True)
    with arguments.output_csv.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=OUTPUT_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)

    summary = {
        "schema_version": "CCDB-PAPER-SECURITY-1",
        "result_class": "FORMAL_CORRECTNESS",
        "status": "PASS",
        "test_count": len(rows),
        "tamper_test_count": sum(row["category"] == "TAMPER_FAIL_CLOSED" for row in rows),
        "crash_failpoint_count": sum(row["category"] == "CRASH_RECOVERY" for row in rows),
        "datanode_post_tamper_test_count": datanode_health_count,
        "post_failure_runtime_health_verified_count": sum(
            row["runtime_healthy_after_failure"] == "true" for row in rows
        ),
        "tamper_runtime_health_verified_count": sum(
            row["category"] == "TAMPER_FAIL_CLOSED"
            and row["runtime_healthy_after_failure"] == "true"
            for row in rows
        ),
        "crash_runtime_health_verified_count": sum(
            row["category"] == "CRASH_RECOVERY"
            and row["runtime_healthy_after_failure"] == "true"
            for row in rows
        ),
        "nonce_duplicate_count": sum(
            int(row.get("nonce_duplicate_count", 0) or 0) for row in rows
        ),
        "rollback_scope": (
            "Internal generation-chain rollback is detected; complete historical-file rollback "
            "requires an external trusted version anchor and is outside the current threat model."
        ),
        "runtime_health_scope": (
            "Crash subprocess recovery is verified. A representative page-authentication failure "
            "is followed by a successful full query in the same JVM. When the optional service "
            "artifact is present, the same DataNode PID also serves SHOW CLUSTER and an independent "
            "query after an authenticated query fails with zero published rows."
        ),
    }
    arguments.output_json.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        "SEGMENT_SECURITY_SUMMARY_PASS "
        f"tamper={summary['tamper_test_count']} crash={summary['crash_failpoint_count']}"
    )


if __name__ == "__main__":
    main()
