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

"""Validate a DataNode fail-closed query and post-failure health evidence."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any


def load_json_lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def validate(run_dir: Path) -> dict[str, Any]:
    failed = [
        row
        for row in load_json_lines(run_dir / "tampered-telemetry.jsonl")
        if row.get("query_status") == "FAILED" and int(row.get("aead_failure_count", 0)) > 0
    ]
    if len(failed) != 1:
        raise ValueError(f"expected one failed authenticated query telemetry row, found {len(failed)}")
    telemetry = failed[0]
    if int(telemetry["result_row_count"]) != 0:
        raise ValueError("failed authenticated query published result rows")
    for field in ("scalar_fallback_count", "materialized_operator_count", "materialized_bytes"):
        if int(telemetry[field]) != 0:
            raise ValueError(f"failed authenticated query has non-zero {field}")

    failed_output = (run_dir / "tampered-query.txt").read_text(encoding="utf-8")
    if "Total line number" in failed_output or not any(
        marker in failed_output
        for marker in ("Tag mismatch", "SecureFormatException", "authentication", "failed", "Error")
    ):
        raise ValueError("tampered CLI output is not a zero-row authentication failure")
    if (run_dir / "post-failure-cluster.txt").read_text(encoding="utf-8").count("Running") < 2:
        raise ValueError("cluster was not healthy after the failed query")
    if "Total line number" not in (run_dir / "post-failure-health-query.txt").read_text(
        encoding="utf-8"
    ):
        raise ValueError("independent query did not complete after authentication failure")
    pid_before = (run_dir / "pid-before-failure.txt").read_text(encoding="utf-8").strip()
    pid_after = (run_dir / "pid-after-health-query.txt").read_text(encoding="utf-8").strip()
    if not pid_before or pid_before != pid_after:
        raise ValueError("DataNode PID changed between failure and health query")
    if (run_dir / "baseline-query.normalized").read_bytes() != (
        run_dir / "restored-query.normalized"
    ).read_bytes():
        raise ValueError("restored query output differs from the baseline")
    manifest = json.loads((run_dir / "tamper-manifest.json").read_text(encoding="utf-8"))
    if not manifest.get("restored") or manifest.get("restored_sha256") != manifest.get(
        "original_sha256"
    ):
        raise ValueError("tampered file was not restored byte-exactly")

    if int(telemetry.get("payload_aead_failure_count", 0)) > 0:
        failure_stage = "PAYLOAD_AEAD"
    elif int(telemetry.get("index_authentication_failure_count", 0)) > 0:
        failure_stage = "AUTHENTICATED_INDEX"
    elif int(telemetry.get("directory_aead_failure_count", 0)) > 0:
        failure_stage = "AUTHENTICATED_DIRECTORY"
    else:
        failure_stage = "AEAD"
    return {
        "schema_version": "CCDB-DATANODE-POST-TAMPER-HEALTH-1",
        "result_class": "FORMAL_CORRECTNESS",
        "category": "DATANODE_POST_TAMPER_HEALTH",
        "fault": "authenticated_container_ciphertext_modified",
        "expected_result": "FAIL_CLOSED_AND_RUNTIME_REMAINS_HEALTHY",
        "status": "PASS",
        "failure_detected": True,
        "failure_stage": failure_stage,
        "rows_returned_before_failure": 0,
        "fallback_attempted": False,
        "partial_output_created": False,
        "runtime_healthy_after_failure": True,
        "same_datanode_pid": True,
        "valid_query_after_restore": True,
        "aead_failure_count": int(telemetry["aead_failure_count"]),
        "directory_aead_failure_count": int(telemetry["directory_aead_failure_count"]),
        "payload_aead_failure_count": int(telemetry["payload_aead_failure_count"]),
        "index_authentication_failure_count": int(
            telemetry["index_authentication_failure_count"]
        ),
        "evidence_artifact": str(run_dir.resolve()),
        "notes": (
            "The failed query returned no rows; the same DataNode PID served SHOW CLUSTER and an "
            "independent query, and the original query matched after byte-exact restoration."
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", type=Path, required=True)
    arguments = parser.parse_args()
    result = validate(arguments.run_dir)
    (arguments.run_dir / "summary.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    with (arguments.run_dir / "paper-ready-datanode-health.csv").open(
        "w", encoding="utf-8", newline=""
    ) as output:
        writer = csv.DictWriter(output, fieldnames=list(result))
        writer.writeheader()
        writer.writerow(
            {
                key: str(value).lower() if isinstance(value, bool) else value
                for key, value in result.items()
            }
        )
    print(f"DATANODE_POST_TAMPER_HEALTH_VALIDATION_PASS output={arguments.run_dir}")


if __name__ == "__main__":
    main()
