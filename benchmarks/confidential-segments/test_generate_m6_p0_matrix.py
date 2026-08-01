#!/usr/bin/env python3
"""Contract tests for the frozen M6 P0 matrix enumerator."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path


PATH = Path(__file__).with_name("generate_m6_p0_matrix.py")
SPEC = importlib.util.spec_from_file_location("generate_m6_p0_matrix", PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load {PATH}")
MATRIX = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MATRIX)


class M6P0MatrixContractTest(unittest.TestCase):
    def test_frozen_key_space_is_stable_unique_and_complete(self) -> None:
        rows = MATRIX.matrix_rows()
        self.assertEqual(8_352, len(rows))
        self.assertEqual(len(rows), len({row["matrix_key"] for row in rows}))
        self.assertTrue(all(row["matrix_key"].startswith("m6p0-") for row in rows))
        self.assertEqual(set(MATRIX.FILE_FORMATS), {row["file_format"] for row in rows})
        self.assertEqual(set(MATRIX.ALIGNED), {row["aligned"] for row in rows})
        self.assertEqual(set(MATRIX.SCAN_ORDERS), {row["scan_order"] for row in rows})
        self.assertEqual(set(MATRIX.NULL_DENSITIES), {row["null_density"] for row in rows})
        self.assertEqual(set(MATRIX.DELETION_SHAPES), {row["deletion_shape"] for row in rows})
        self.assertEqual(set(MATRIX.RESULT_SHAPES), {row["result_shape"] for row in rows})

    def test_legal_types_distributions_queries_and_modes_are_frozen(self) -> None:
        rows = MATRIX.matrix_rows()
        self.assertEqual(
            {"BOOLEAN", "INT32", "INT64", "FLOAT", "DOUBLE", "DATE", "TIMESTAMP", "TEXT", "STRING"},
            {row["data_type"] for row in rows},
        )
        for encoding in ("TS_2DIFF", "RLE", "DICTIONARY"):
            self.assertEqual(
                {"favorable", "neutral", "adverse"},
                {row["distribution_class"] for row in rows if row["encoding"] == encoding},
            )
        self.assertEqual({item[0] for item in MATRIX.WORKLOADS}, {row["query_type"] for row in rows})
        self.assertTrue(
            all(
                row["expected_execution_mode"] == "LEGACY_V4"
                for row in rows
                if row["file_format"] == "B0_V4"
            )
        )
        self.assertTrue(
            all(
                row["expected_execution_mode"] == "FEATURE_OFF_V4"
                for row in rows
                if row["file_format"] == "FINAL_FEATURE_OFF_V4"
            )
        )

    def test_secure_expected_modes_match_public_reader_precedence(self) -> None:
        rows = [row for row in MATRIX.matrix_rows() if row["file_format"] == "SECURE_V5"]
        for row in rows:
            if row["deletion_shape"] != "none":
                expected = (
                    "AUTHENTICATED_WHOLE_PAGE_FALLBACK",
                    "DELETION_REQUIRES_MATERIALIZATION",
                )
            elif row["query_type"] in {"value_predicate", "time_value_predicate"}:
                expected = (
                    "AUTHENTICATED_WHOLE_PAGE_FALLBACK",
                    "OPERATOR_REQUIRES_MATERIALIZATION",
                )
            elif row["aligned"] == "false":
                expected = ("AUTHENTICATED_WHOLE_PAGE_FALLBACK", "NON_ALIGNED_LAYOUT")
            elif row["query_type"] == "offset_limit" or row["scan_order"] == "descending":
                expected = ("AUTHENTICATED_SELECTIVE_MATERIALIZED", "NONE")
            else:
                expected = ("AUTHENTICATED_SELECTIVE_DIRECT", "NONE")
            self.assertEqual(expected, (row["expected_execution_mode"], row["expected_fallback_reason"]))


if __name__ == "__main__":
    unittest.main()
