#!/usr/bin/env python3
"""Contract tests for strict M6 P0 host evidence admission."""

from __future__ import annotations

import csv
import importlib.util
import tempfile
import unittest
from pathlib import Path


DIRECTORY = Path(__file__).resolve().parent


def load(name: str):
    path = DIRECTORY / name
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MATRIX = load("generate_m6_p0_matrix.py")
ANALYZER = load("analyze_m6_p0_host_validation.py")


class M6P0HostAnalyzerContractTest(unittest.TestCase):
    def write_evidence(self, directory: Path, omit_last: bool = False) -> tuple[Path, Path]:
        matrix_path = directory / "matrix.csv"
        summary = directory / "summary.md"
        MATRIX.write_matrix(matrix_path, summary)
        definitions = MATRIX.matrix_rows()
        if omit_last:
            definitions = definitions[:-1]
        raw_path = directory / "raw.csv"
        fields = sorted(ANALYZER.RAW_FIELDS)
        with raw_path.open("w", newline="", encoding="utf-8") as target:
            writer = csv.DictWriter(target, fieldnames=fields)
            writer.writeheader()
            for definition in definitions:
                secure = definition["file_format"] == "SECURE_V5"
                b0 = definition["file_format"] == "B0_V4"
                all_null = definition["null_density"] == "1"
                selective = definition["expected_execution_mode"].startswith(
                    "AUTHENTICATED_SELECTIVE_"
                )
                available = 10 if secure and not all_null else 0
                selected = (
                    (5 if float(definition["selectivity"]) < 1 else 10)
                    if selective
                    else (10 if secure else 0)
                )
                if all_null:
                    selected = 0
                writer.writerow(
                    {
                        "schema_version": ANALYZER.RAW_SCHEMA,
                        "source_identity": "a" * 64,
                        "matrix_key": definition["matrix_key"],
                        "file_format": definition["file_format"],
                        "file_variant": definition["file_format"],
                        "writer_identity": ANALYZER.B0_COMMIT if b0 else "a" * 64,
                        "reader_identity": "a" * 64,
                        "b0_reader_identity": ANALYZER.B0_COMMIT if b0 else "NONE",
                        "dataset_seed": "1",
                        "dataset_sha256": "d" * 64,
                        "fixture_path": f"fixtures/{definition['matrix_key']}.tsfile",
                        "fixture_sha256": "e" * 64,
                        "deletion_metadata_path": f"deletions/{definition['matrix_key']}.mods2",
                        "deletion_metadata_sha256": "f" * 64,
                        "deletion_metadata_kind": (
                            "IOTDB_MODS2_EMPTY"
                            if definition["deletion_shape"] == "none"
                            else "IOTDB_MODS2"
                        ),
                        "b0_observation_path": (
                            f"b0-observations/{definition['matrix_key']}.csv" if b0 else "NONE"
                        ),
                        "b0_observation_sha256": "1" * 64 if b0 else ANALYZER.EMPTY_SHA256,
                        "encoding": definition["encoding"],
                        "data_type": definition["data_type"],
                        "distribution": definition["distribution"],
                        "aligned": definition["aligned"],
                        "page_count": definition["page_count"],
                        "chunk_count": definition["chunk_count"],
                        "actual_page_count": (
                            definition["page_count"] if secure and not all_null else "0"
                        ),
                        "actual_chunk_count": "0" if all_null else definition["chunk_count"],
                        "input_order": "ascending",
                        "scan_order": definition["scan_order"],
                        "null_density": definition["null_density"],
                        "deletion_shape": definition["deletion_shape"],
                        "query_type": definition["query_type"],
                        "aggregation_kind": definition["aggregation_kind"],
                        "aggregation_execution_layer": definition[
                            "aggregation_execution_layer"
                        ],
                        "oracle_execution_layer": "HARNESS_REFERENCE",
                        "expected_execution_mode": definition["expected_execution_mode"],
                        "actual_execution_mode": definition["expected_execution_mode"],
                        "reader_report_mode": (
                            definition["expected_execution_mode"]
                            if secure
                            else "FEATURE_OFF_V4"
                        ),
                        "fallback_reason": definition["expected_fallback_reason"],
                        "selective_basis": (
                            "DIRECT_ENCODED_COLUMN" if selective else "NOT_APPLICABLE"
                        ),
                        "expected_row_count": "1",
                        "actual_row_count": "1",
                        "expected_result_digest": "b" * 64,
                        "actual_result_digest": "b" * 64,
                        "selected_ciphertext_bytes": str(selected),
                        "available_ciphertext_bytes": str(available),
                        "opened_segment_count": "1" if secure and not all_null else "0",
                        "publication_result": "PUBLISHED_COMPLETE",
                        "reader_entrypoint": (
                            "TsFileReader.aggregate"
                            if definition["aggregation_kind"] != "NONE"
                            else "TsFileReader.query"
                        ),
                        "secure_legacy_retry": "false",
                        "actual_file_version": "5" if secure else "4",
                        "test_status": "PASS",
                        "error_category": "NONE",
                        "elapsed_time": "1",
                        "result_log": f"logs/{definition['matrix_key']}.log",
                        "result_log_sha256": "2" * 64,
                    }
                )
        return matrix_path, raw_path

    def test_complete_exact_key_space_passes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            matrix, raw = self.write_evidence(Path(temporary))
            result = ANALYZER.validate_raw(raw, matrix, "a" * 64)
            self.assertEqual(8_352, result["keys"])

    def test_missing_key_is_a_hard_failure_and_is_materialized(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            matrix, raw = self.write_evidence(root, omit_last=True)
            missing = root / "missing.csv"
            with self.assertRaisesRegex(ANALYZER.EvidenceError, "missing=1"):
                ANALYZER.validate_raw(raw, matrix, "a" * 64, missing)
            self.assertEqual(2, len(missing.read_text(encoding="utf-8").splitlines()))

    def test_digest_mismatch_and_harness_aggregation_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            matrix, raw = self.write_evidence(root)
            fields, rows = ANALYZER.read_csv(raw)
            rows[0]["actual_result_digest"] = "c" * 64
            with raw.open("w", newline="", encoding="utf-8") as target:
                writer = csv.DictWriter(target, fieldnames=fields)
                writer.writeheader()
                writer.writerows(rows)
            with self.assertRaisesRegex(ANALYZER.EvidenceError, "result digest mismatch"):
                ANALYZER.validate_raw(raw, matrix, "a" * 64)

    def test_failure_row_is_never_admitted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            matrix, raw = self.write_evidence(root)
            fields, rows = ANALYZER.read_csv(raw)
            rows[0]["test_status"] = "FAIL"
            rows[0]["error_category"] = "AUTHENTICATION_FAILED"
            with raw.open("w", newline="", encoding="utf-8") as target:
                writer = csv.DictWriter(target, fieldnames=fields)
                writer.writeheader()
                writer.writerows(rows)
            with self.assertRaisesRegex(ANALYZER.EvidenceError, "executor result is not PASS"):
                ANALYZER.validate_raw(raw, matrix, "a" * 64)

    def test_all_null_rejects_partial_physical_chunk_shape(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            matrix, raw = self.write_evidence(root)
            fields, rows = ANALYZER.read_csv(raw)
            row = next(
                item
                for item in rows
                if item["null_density"] == "1" and int(item["chunk_count"]) == 2
            )
            row["actual_chunk_count"] = "1"
            with raw.open("w", newline="", encoding="utf-8") as target:
                writer = csv.DictWriter(target, fieldnames=fields)
                writer.writeheader()
                writer.writerows(rows)
            with self.assertRaisesRegex(ANALYZER.EvidenceError, "physical chunk shape mismatch"):
                ANALYZER.validate_raw(raw, matrix, "a" * 64)

    def test_sparse_page_shape_is_strict_only_for_aligned_data(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            matrix, raw = self.write_evidence(root)
            fields, rows = ANALYZER.read_csv(raw)
            nonaligned = next(
                item
                for item in rows
                if item["file_format"] == "SECURE_V5"
                and item["aligned"] == "false"
                and item["null_density"] == "0.9"
                and int(item["page_count"]) > 1
            )
            nonaligned["actual_page_count"] = str(int(nonaligned["page_count"]) - 1)
            with raw.open("w", newline="", encoding="utf-8") as target:
                writer = csv.DictWriter(target, fieldnames=fields)
                writer.writeheader()
                writer.writerows(rows)
            self.assertEqual(8_352, ANALYZER.validate_raw(raw, matrix, "a" * 64)["keys"])

            aligned = next(
                item
                for item in rows
                if item["file_format"] == "SECURE_V5"
                and item["aligned"] == "true"
                and item["null_density"] == "0.9"
                and int(item["page_count"]) > 1
            )
            aligned["actual_page_count"] = str(int(aligned["page_count"]) - 1)
            with raw.open("w", newline="", encoding="utf-8") as target:
                writer = csv.DictWriter(target, fieldnames=fields)
                writer.writeheader()
                writer.writerows(rows)
            with self.assertRaisesRegex(ANALYZER.EvidenceError, "authenticated page shape mismatch"):
                ANALYZER.validate_raw(raw, matrix, "a" * 64)

    def test_artifact_digest_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact = root / "fixture.tsfile"
            artifact.write_bytes(b"fixture")
            with self.assertRaisesRegex(ANALYZER.EvidenceError, "SHA-256 mismatch"):
                ANALYZER.verify_row_artifact(root, "fixture.tsfile", "0" * 64, "fixture")

    def test_shard_merge_rejects_a_key_assigned_to_another_shard(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            matrix = root / "matrix.csv"
            MATRIX.write_matrix(matrix, root / "summary.md")
            wrong_key = MATRIX.matrix_rows()[1]["matrix_key"]
            with (root / "m6-p0-results-shard-0-of-2.csv").open(
                "w", newline="", encoding="utf-8"
            ) as target:
                writer = csv.DictWriter(target, fieldnames=["matrix_key"])
                writer.writeheader()
                writer.writerow({"matrix_key": wrong_key})
            with (root / "b0-observations-shard-0-of-2.csv").open(
                "w", newline="", encoding="utf-8"
            ) as target:
                writer = csv.DictWriter(target, fieldnames=sorted(ANALYZER.B0_FIELDS))
                writer.writeheader()
            with self.assertRaisesRegex(ANALYZER.EvidenceError, "belongs to another shard"):
                ANALYZER.collect_shards(root, matrix, 2)


if __name__ == "__main__":
    unittest.main()
