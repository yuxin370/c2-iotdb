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

import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock


MODULE_PATH = Path(__file__).with_name("verify_real_sensor_dataset.py")
SPEC = importlib.util.spec_from_file_location("verify_real_sensor_dataset", MODULE_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load {MODULE_PATH}")
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class RealSensorDatasetVerifierTest(unittest.TestCase):
    def test_valid_frozen_contract_and_manifest(self) -> None:
        content = b"timestamp,value\n2013-12-02 21:15:00,1.25\n2013-12-02 21:20:00,-3.5\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sensor.csv"
            input_path.write_bytes(content)
            with (
                mock.patch.object(VERIFY, "EXPECTED_SHA256", hashlib.sha256(content).hexdigest()),
                mock.patch.object(VERIFY, "EXPECTED_DATA_ROWS", 2),
                mock.patch.object(VERIFY, "EXPECTED_VALUE_COUNT", 2),
                mock.patch.object(VERIFY, "EXPECTED_BYTES", len(content)),
            ):
                result, status = VERIFY.validate(input_path)
                self.assertEqual(0, status)
                self.assertEqual("PASS", result["validation_status"])
                destination = VERIFY.write_manifest(root / "output", result)
                stored = json.loads(destination.read_text(encoding="utf-8"))
                self.assertEqual(2, stored["actual"]["data_rows"])
                self.assertEqual(2, stored["actual"]["value_count"])
                self.assertFalse(stored["network_access"])

    def test_missing_input_records_requirements_without_download(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, status = VERIFY.validate(root / "missing.csv")
            self.assertEqual(2, status)
            self.assertEqual("MISSING", result["validation_status"])
            self.assertFalse(result["network_access"])
            self.assertIn(VERIFY.EXPECTED_SHA256, result["errors"][0])

    def test_extra_or_unparseable_rows_fail(self) -> None:
        content = b"timestamp,value,extra\nnot-a-time,NaN,extra\n"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.csv"
            path.write_bytes(content)
            result, status = VERIFY.validate(path)
            self.assertEqual(1, status)
            self.assertEqual("FAIL", result["validation_status"])
            self.assertTrue(result["errors"])


if __name__ == "__main__":
    unittest.main()
