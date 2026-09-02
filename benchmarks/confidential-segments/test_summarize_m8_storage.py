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
"""Unit tests for deterministic M8 storage pairing."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path


SUMMARY_PATH = Path(__file__).with_name("summarize_m8_storage.py")
SPEC = importlib.util.spec_from_file_location("summarize_m8_storage", SUMMARY_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load {SUMMARY_PATH}")
summary = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(summary)


class StorageSummaryTest(unittest.TestCase):

    def test_pairs_exact_dataset_suffixes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "b0-rle-int64.tsfile").write_bytes(b"0" * 100)
            (directory / "secure-rle-int64.tsfile").write_bytes(b"1" * 125)
            rows = summary.summarize(directory)
            self.assertEqual(1, len(rows))
            self.assertEqual(1.25, rows[0]["secure_to_b0_size_ratio"])

    def test_rejects_unpaired_dataset(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "b0-rle-int64.tsfile").write_bytes(b"0")
            with self.assertRaisesRegex(summary.StorageSummaryError, "unpaired"):
                summary.summarize(directory)


if __name__ == "__main__":
    unittest.main()
