#!/usr/bin/env python3
"""Unit tests for the bounded paper experiment protocol."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("run_paper_experiment.py")
SPEC = importlib.util.spec_from_file_location("run_paper_experiment", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class PaperExperimentTest(unittest.TestCase):

    def test_variant_contract_requires_four_core_variants_and_accepts_optional_ablations(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            variants = []
            for index, variant_id in enumerate(sorted(MODULE.REQUIRED_VARIANTS)):
                storage = root / variant_id
                storage.mkdir()
                variants.append(
                    {
                        "id": variant_id,
                        "cli": ["true"],
                        "port": 6600 + index,
                        "storage_roots": [str(storage)],
                    }
                )
            config = root / "variants.json"
            config.write_text(
                json.dumps(
                    {
                        "reference_variant": "CompressIoTDB",
                        "uncompressed_variant": "Uncompressed",
                        "variants": variants,
                    }
                ),
                encoding="utf-8",
            )

            loaded, reference, oracle = MODULE.load_variants(config)

            self.assertEqual(MODULE.REQUIRED_VARIANTS, {variant.variant_id for variant in loaded})
            self.assertEqual("CompressIoTDB", reference)
            self.assertEqual("Uncompressed", oracle)

            config.write_text(
                json.dumps(
                    {
                        "reference_variant": "CompressIoTDB",
                        "uncompressed_variant": "Uncompressed",
                        "variants": variants[:-1],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                MODULE.load_variants(config)

            no_late = root / "NoLate"
            no_late.mkdir()
            variants.append(
                {
                    "id": "NoLate",
                    "cli": ["true"],
                    "port": 6699,
                    "storage_roots": [str(no_late)],
                }
            )
            config.write_text(
                json.dumps(
                    {
                        "reference_variant": "CompressIoTDB",
                        "uncompressed_variant": "Uncompressed",
                        "variants": variants,
                    }
                ),
                encoding="utf-8",
            )
            loaded, _, _ = MODULE.load_variants(config)
            self.assertIn("NoLate", {variant.variant_id for variant in loaded})

            secure_selective = root / "Secure-Selective"
            secure_selective.mkdir()
            variants.append(
                {
                    "id": "Secure-Selective",
                    "cli": ["true"],
                    "port": 6700,
                    "storage_roots": [str(secure_selective)],
                }
            )
            config.write_text(
                json.dumps(
                    {
                        "reference_variant": "CompressIoTDB",
                        "uncompressed_variant": "Uncompressed",
                        "variants": variants,
                    }
                ),
                encoding="utf-8",
            )
            loaded, _, _ = MODULE.load_variants(config)
            self.assertIn("Secure-Selective", {variant.variant_id for variant in loaded})

            variants[-1]["id"] = "Unknown"
            config.write_text(
                json.dumps(
                    {
                        "reference_variant": "CompressIoTDB",
                        "uncompressed_variant": "Uncompressed",
                        "variants": variants,
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                MODULE.load_variants(config)

    def test_storage_snapshot_detects_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tsfile = Path(directory) / "data.tsfile"
            tsfile.write_bytes(b"encoded")
            before = MODULE.storage_snapshot([Path(directory)])
            tsfile.write_bytes(b"encoded-changed")
            after = MODULE.storage_snapshot([Path(directory)])

            self.assertEqual(7, before.tsfile_bytes)
            self.assertNotEqual(before, after)

    def test_variant_path_rewrites_support_existing_uncompressed_databases(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            variants = []
            for index, variant_id in enumerate(sorted(MODULE.REQUIRED_VARIANTS)):
                storage = root / variant_id
                storage.mkdir()
                variant = {
                    "id": variant_id,
                    "cli": ["true"],
                    "port": 6700 + index,
                    "storage_roots": [str(storage)],
                }
                if variant_id == "Uncompressed":
                    variant["path_rewrites"] = {
                        "root.test_5": "root.test_p_5",
                        "root.air": "root.air_plain",
                    }
                variants.append(variant)
            config = root / "variants.json"
            config.write_text(
                json.dumps(
                    {
                        "reference_variant": "CompressIoTDB",
                        "uncompressed_variant": "Uncompressed",
                        "variants": variants,
                    }
                ),
                encoding="utf-8",
            )

            loaded, _, _ = MODULE.load_variants(config)
            uncompressed = next(v for v in loaded if v.variant_id == "Uncompressed")
            self.assertEqual(
                "SELECT * FROM root.air_plain.wf, root.test_p_5.g_0.d_0",
                uncompressed.rewrite_sql(
                    "SELECT * FROM root.air.wf, root.test_5.g_0.d_0"
                ),
            )

    def test_query_contract_is_concrete_and_ordered(self) -> None:
        queries = MODULE.load_queries(Path(__file__).with_name("paper_queries.json"))
        self.assertEqual(
            [*(f"Q{index}" for index in range(1, 11)), "QT1", "QT2", "QT3"],
            [query.query_id for query in queries],
        )
        self.assertTrue(all(query.sql for query in queries))
        self.assertIn("SELECT AVG(s_0 + 1)", queries[-1].sql)
        self.assertNotIn(" LIMIT ", queries[-1].sql.upper())
        self.assertTrue(all(query.oracle_absolute_tolerance == 0.0 for query in queries[:10]))
        self.assertTrue(all(query.oracle_absolute_tolerance == 0.005 for query in queries[10:]))
        self.assertTrue(all(query.peer_relative_tolerance == 1e-7 for query in queries[10:]))

    def test_cli_table_ignores_header_and_timing(self) -> None:
        rows = MODULE.parse_cli_table(
            "+----+-------+\n"
            "|Time|value  |\n"
            "+----+-------+\n"
            "|1   |3.5000 |\n"
            "+----+-------+\n"
            "It costs 0.01s\n"
        )
        self.assertEqual((("1", "3.5000"),), rows)

    def test_correctness_uses_tolerance_only_for_numeric_cells(self) -> None:
        MODULE.assert_equivalent((("1", "3.5"),), (("1", "3.500000001"),), 1e-8, 1e-8)
        with self.assertRaises(AssertionError):
            MODULE.assert_equivalent((("t1",),), (("t2",),), 1e-8, 1e-8)
        with self.assertRaisesRegex(AssertionError, "IoTDB/Q1"):
            MODULE.assert_query_equivalent(
                (("expected",),), (("actual",),), 1e-8, 1e-8, "IoTDB", "Q1"
            )

    def test_quantized_oracle_tolerance_does_not_weaken_encoded_peer_check(self) -> None:
        query = MODULE.Query(
            "QT1",
            "synthetic",
            "SELECT AVG(s_0) FROM root.test_5.g_0.d_0",
            oracle_absolute_tolerance=0.005,
            peer_relative_tolerance=1e-7,
        )
        oracle = MODULE.QueryResult(0.1, (("10.004",),), "oracle", "")
        reference = MODULE.QueryResult(0.1, (("10.000",),), "reference", "")
        valid_peer = MODULE.QueryResult(0.1, (("10.0000005",),), "valid", "")

        MODULE.verify_query_result(
            query,
            "Secure-Paper",
            valid_peer,
            "Uncompressed",
            oracle,
            "CompressIoTDB",
            reference,
            1e-8,
            1e-8,
        )
        with self.assertRaisesRegex(AssertionError, "Secure-Paper versus CompressIoTDB/QT1"):
            MODULE.verify_query_result(
                query,
                "Secure-Paper",
                MODULE.QueryResult(0.1, (("10.0045",),), "bad", ""),
                "Uncompressed",
                oracle,
                "CompressIoTDB",
                reference,
                1e-8,
                1e-8,
            )

    def test_protocol_never_labels_short_run_as_exact(self) -> None:
        medians = {("reference", "Q1"): 1.0, ("secure", "Q1"): 1.0}
        protocol = MODULE.choose_protocol(medians, 60.0, False, 1, 5)
        self.assertEqual("paper-aligned-short", protocol[0])
        self.assertLessEqual(protocol[2], 5)
        exact = MODULE.choose_protocol(medians, 1_000.0, False, 1, 5)
        self.assertEqual("paper-exact", exact[0])
        self.assertEqual((50, 150), exact[1:3])

    def test_exact_protocol_fails_instead_of_silently_shrinking(self) -> None:
        with self.assertRaises(TimeoutError):
            MODULE.choose_protocol({("secure", "Q1"): 10.0}, 100.0, True, 1, 1)


if __name__ == "__main__":
    unittest.main()
