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

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from validate_datanode_post_tamper_health import validate


class ValidateDataNodePostTamperHealthTest(unittest.TestCase):
    def test_accepts_failed_query_and_same_process_health_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            telemetry = {
                "query_status": "FAILED",
                "aead_failure_count": 1,
                "directory_aead_failure_count": 1,
                "payload_aead_failure_count": 0,
                "index_authentication_failure_count": 1,
                "result_row_count": 0,
                "scalar_fallback_count": 0,
                "materialized_operator_count": 0,
                "materialized_bytes": 0,
            }
            (root / "tampered-telemetry.jsonl").write_text(
                json.dumps(telemetry) + "\n", encoding="utf-8"
            )
            (root / "tampered-query.txt").write_text("Msg: Tag mismatch\n", encoding="utf-8")
            (root / "post-failure-cluster.txt").write_text(
                "ConfigNode Running\nDataNode Running\n", encoding="utf-8"
            )
            (root / "post-failure-health-query.txt").write_text(
                "Total line number = 1\n", encoding="utf-8"
            )
            (root / "pid-before-failure.txt").write_text("42\n", encoding="utf-8")
            (root / "pid-after-health-query.txt").write_text("42\n", encoding="utf-8")
            (root / "baseline-query.normalized").write_text("answer\n", encoding="utf-8")
            (root / "restored-query.normalized").write_text("answer\n", encoding="utf-8")
            (root / "tamper-manifest.json").write_text(
                json.dumps(
                    {
                        "restored": True,
                        "original_sha256": "a" * 64,
                        "restored_sha256": "a" * 64,
                    }
                ),
                encoding="utf-8",
            )

            result = validate(root)

            self.assertEqual("PASS", result["status"])
            self.assertEqual("AUTHENTICATED_INDEX", result["failure_stage"])
            self.assertTrue(result["runtime_healthy_after_failure"])


if __name__ == "__main__":
    unittest.main()
