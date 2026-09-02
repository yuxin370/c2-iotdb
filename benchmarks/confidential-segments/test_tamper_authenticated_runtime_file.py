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

import tempfile
import unittest
from pathlib import Path

from tamper_authenticated_runtime_file import corrupt, restore, sha256


class TamperAuthenticatedRuntimeFileTest(unittest.TestCase):
    def test_corrupts_only_isolated_runtime_and_restores_exact_bytes(self) -> None:
        with tempfile.TemporaryDirectory(suffix="-security-health-runtime") as temporary:
            runtime = Path(temporary)
            target = (
                runtime
                / "data"
                / "datanode"
                / "data"
                / "unsequence"
                / "root.air"
                / "1"
                / "1"
                / "1-1-0-0.tsfile"
            )
            target.parent.mkdir(parents=True)
            target.write_bytes(b"prefix" + b"ASC1" + bytes(range(128)))
            original = target.read_bytes()
            backup = runtime / "evidence" / "target.backup"
            manifest = runtime / "evidence" / "tamper.json"

            document = corrupt(runtime, backup, manifest)
            self.assertNotEqual(document["original_sha256"], document["tampered_sha256"])
            self.assertNotEqual(original, target.read_bytes())
            restored = restore(runtime, manifest)

            self.assertTrue(restored["restored"])
            self.assertEqual(original, target.read_bytes())
            self.assertEqual(sha256(target), restored["original_sha256"])


if __name__ == "__main__":
    unittest.main()
