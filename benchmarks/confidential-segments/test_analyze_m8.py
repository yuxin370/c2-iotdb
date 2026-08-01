#!/usr/bin/env python3
"""Contract tests for the M8 acceptance analyzer."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


ANALYZER_PATH = Path(__file__).with_name("analyze_m8.py")
SPEC = importlib.util.spec_from_file_location("analyze_m8", ANALYZER_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load {ANALYZER_PATH}")
ANALYZER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ANALYZER)


def full_profile_keys() -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for encoding, data_type, distribution in ANALYZER.FULL_PROFILE_DATASETS:
        for shape in ("aligned", "non_aligned"):
            for compression in ("UNCOMPRESSED", "SNAPPY"):
                for cache_mode in ("cold_cache", "warm_cache"):
                    for concurrency in ("1", "4", "16"):
                        for workload, selectivity, numeric_only in ANALYZER.FULL_PROFILE_WORKLOADS:
                            if numeric_only and data_type == "TEXT":
                                continue
                            projection = "all" if workload == "projection_full" else "single"
                            rows.append(
                                {
                                    "encoding": encoding,
                                    "data_type": data_type,
                                    "distribution": distribution,
                                    "shape": shape,
                                    "compression": compression,
                                    "input_order": "ordered",
                                    "scan_order": "ascending",
                                    "null_density": "0",
                                    "deletion_shape": "none",
                                    "cache_mode": cache_mode,
                                    "concurrency": concurrency,
                                    "workload": workload,
                                    "projection": projection,
                                    "selectivity": selectivity,
                                    "offset_rows": (
                                        "10" if workload == "offset_10_limit_100" else "0"
                                    ),
                                    "limit_rows": (
                                        "100"
                                        if workload == "offset_10_limit_100"
                                        else str(2**63 - 1)
                                    ),
                                }
                            )
    return rows


def complete_g4(artifact_identity: str) -> dict[str, object]:
    checks: list[dict[str, object]] = []
    for identifier in ANALYZER.G4_REQUIRED:
        item: dict[str, object] = {
            "id": identifier,
            "status": "PASS",
            "evidence": f"evidence/{identifier}.txt",
            "evidence_sha256": "a" * 64,
        }
        if identifier == "bounded_parser_and_coverage_guided_fuzz":
            item["coverage_guided_fuzz"] = {
                "engine": "Jazzer",
                "target": "AuthenticatedFormatFuzzTarget",
                "sanitizers": ["address", "undefined"],
                "duration_seconds": 3600,
                "executions": 1_000_000,
                "unresolved_crashes": 0,
                "corpus_sha256": "b" * 64,
                "coverage_report_sha256": "c" * 64,
                "crash_reproducer_sha256": [],
            }
        if identifier == "independent_human_security_review":
            item["independent_review"] = {
                "reviewer_name": "Independent Reviewer",
                "reviewer_affiliation": "External Lab",
                "independence_statement": "No authorship or implementation role.",
                "review_completed_utc": "2026-07-28T00:00:00Z",
                "report_sha256": "d" * 64,
            }
        checks.append(item)
    return {
        "format": "CCDB-M8-G4-2",
        "artifact_identity": artifact_identity,
        "completed_utc": "2026-07-28T00:00:00Z",
        "checks": checks,
    }


def valid_system_row() -> dict[str, str]:
    row = {field: "value" for field in ANALYZER.SYSTEM_REQUIRED}
    for field in ANALYZER.SYSTEM_NUMERIC_FIELDS:
        row[field] = "1"
    row.update(full_profile_keys()[0])
    row.update(
        {
            "schema_version": "CCDB-M8-SYSTEM-2",
            "profile": "full",
            "variant": "B0",
            "run_id": "B0-0",
            "commit": "tree-identity",
            "source_identity": "tree-identity",
            "B0_identity": "tree-identity",
            "repetition": "0",
            "dataset_name": "synthetic-stable",
            "dataset": "synthetic-stable",
            "dataset_seed": "1",
            "dataset_sha256": "a" * 64,
            "execution_mode": "LEGACY_V4",
            "rows": "1",
            "checksum": "1",
            "expected_rows": "1",
            "actual_rows": "1",
            "expected_row_count": "1",
            "actual_row_count": "1",
            "expected_digest": "a" * 64,
            "actual_digest": "a" * 64,
            "result_digest": "a" * 64,
            "output_rows": "1",
            "selected_ciphertext_bytes": "0",
            "authenticated_bytes_opened": "0",
            "available_ciphertext_bytes": "0",
            "opened_segments": "0",
            "segments_opened": "0",
            "fallback_reason": "NONE",
            "aggregation_kind": "NONE",
            "aggregation_execution_layer": "NOT_APPLICABLE",
            "aligned_state": "aligned",
            "aligned": "true",
            "shape": "aligned",
            "compressor": "UNCOMPRESSED",
            "compression": "UNCOMPRESSED",
            "query_type": "point",
            "workload": "point",
            "cache_state": "cold_cache",
            "cache_mode": "cold_cache",
            "file_size_bytes": "100",
            "file_bytes": "100",
            "live_heap_bytes": "1",
            "peak_heap_bytes": "1",
            "old_gen_bytes": "1",
            "peak_old_gen_bytes": "1",
            "direct_memory_bytes": "1",
            "direct_buffer_bytes": "1",
            "storage_amplification": "1",
            "final_tree_identity": "tree-identity",
            "offset": "0",
            "limit": str(2**63 - 1),
            "elapsed_time": "1",
            "QPS": "1",
            "median": "1",
            "p95": "1",
            "p99": "1",
            "process_CPU_time": "1",
            "RSS": "1",
            "live_heap": "1",
            "old_gen": "1",
            "direct_buffer_peak": "1",
            "GC_count": "1",
            "GC_time": "1",
            "opened_segment_count": "0",
            "total_file_bytes": "100",
            "correct": "true",
        }
    )
    return row


class M8AnalyzerContractTest(unittest.TestCase):
    def test_raw_schema_rejects_missing_columns(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "incomplete.csv"
            path.write_text("variant\nB0\n", encoding="utf-8")
            with self.assertRaisesRegex(ANALYZER.EvidenceError, "missing columns"):
                ANALYZER.read_csv(path, ANALYZER.SYSTEM_REQUIRED)

    def test_full_profile_requires_every_workload_key(self) -> None:
        rows = full_profile_keys()
        self.assertEqual(4_176, len(rows))
        ANALYZER.validate_full_profile_coverage(rows)

        with self.assertRaisesRegex(ANALYZER.EvidenceError, "missing 1"):
            ANALYZER.validate_full_profile_coverage(rows[:-1])

    def test_frozen_p0_gaps_are_hard_gate_failures(self) -> None:
        coverage = ANALYZER.frozen_p0_coverage_rows(full_profile_keys())
        self.assertEqual(18, len(coverage))
        self.assertTrue(all(row["status"] == "FAIL" for row in coverage))

    def test_frozen_p0_rows_pass_only_with_required_observations(self) -> None:
        rows = full_profile_keys()
        existing_datasets = {
            (row["encoding"], row["data_type"], row["distribution"]) for row in rows
        }
        for dataset in ANALYZER.FROZEN_REQUIRED_DATASETS:
            if dataset not in existing_datasets:
                row = rows[0].copy()
                row["encoding"], row["data_type"], row["distribution"] = dataset
                rows.append(row)
        for data_type in ("DATE", "TIMESTAMP", "STRING"):
            row = rows[0].copy()
            row["data_type"] = data_type
            row["distribution"] = f"legal_{data_type.lower()}"
            rows.append(row)
        null_densities = ("0", "0.01", "0.5", "1")
        deletion_shapes = (
            "none",
            "single_point",
            "contiguous_range",
            "cross_page",
            "cross_chunk",
        )
        for index, row in enumerate(rows):
            row["scan_order"] = "ascending" if index % 2 == 0 else "descending"
            row["null_density"] = null_densities[index % len(null_densities)]
            row["deletion_shape"] = deletion_shapes[index % len(deletion_shapes)]
            row["input_order"] = "ordered" if index % 2 == 0 else "out_of_order"
            row["dataset_seed"] = "1"
            row["dataset_sha256"] = "a" * 64
            row["aggregation_execution_layer"] = "ENGINE"
            row["process_cpu_nanos"] = "1"
            row["physical_bytes_read"] = "1"
            row["fallback_reason"] = "NONE"
            row["output_bytes"] = "1"
            row["selected_ciphertext_bytes"] = "1"
            row["available_ciphertext_bytes"] = "1"
            row["opened_segments"] = "1"

        coverage = ANALYZER.frozen_p0_coverage_rows(rows)
        self.assertEqual(18, len(coverage))
        self.assertTrue(all(row["status"] == "PASS" for row in coverage))

    def test_system_contract_rejects_mismatch_harness_and_bad_telemetry(self) -> None:
        mismatch = valid_system_row()
        mismatch["actual_digest"] = "b" * 64
        with self.assertRaisesRegex(ANALYZER.EvidenceError, "expected/actual result mismatch"):
            ANALYZER.validate_system([mismatch], 1)

        harness = valid_system_row()
        harness["variant"] = "BOFF"
        harness["source_identity"] = "final-tree"
        harness["commit"] = "final-tree"
        harness["final_tree_identity"] = "final-tree"
        harness["workload"] = "count"
        harness["query_type"] = "count"
        harness["aggregation_kind"] = "COUNT"
        harness["execution_mode"] = "FEATURE_OFF_V4"
        harness["aggregation_execution_layer"] = "harness_post_scan"
        with self.assertRaisesRegex(ANALYZER.EvidenceError, "harness aggregation is forbidden"):
            ANALYZER.validate_system([harness], 1)

        selective = valid_system_row()
        selective["variant"] = "SECURE"
        selective["source_identity"] = "final-tree"
        selective["commit"] = "final-tree"
        selective["final_tree_identity"] = "final-tree"
        selective["execution_mode"] = "AUTHENTICATED_SELECTIVE_DIRECT"
        selective["selectivity"] = "0.5"
        selective["selected_ciphertext_bytes"] = "10"
        selective["authenticated_bytes_opened"] = "10"
        selective["available_ciphertext_bytes"] = "10"
        selective["opened_segments"] = "1"
        selective["segments_opened"] = "1"
        selective["opened_segment_count"] = "1"
        with self.assertRaisesRegex(ANALYZER.EvidenceError, "opened all ciphertext"):
            ANALYZER.validate_system([selective], 1)

        empty_fallback = valid_system_row()
        empty_fallback["variant"] = "SECURE"
        empty_fallback["source_identity"] = "final-tree"
        empty_fallback["commit"] = "final-tree"
        empty_fallback["final_tree_identity"] = "final-tree"
        empty_fallback["execution_mode"] = "AUTHENTICATED_WHOLE_PAGE_FALLBACK"
        empty_fallback["fallback_reason"] = ""
        with self.assertRaisesRegex(ANALYZER.EvidenceError, "empty fallback_reason"):
            ANALYZER.validate_system([empty_fallback], 1)

    def test_system_contract_rejects_fewer_than_ten_repetitions(self) -> None:
        rows: list[dict[str, str]] = []
        for variant in ANALYZER.VARIANTS:
            row = valid_system_row()
            row["variant"] = variant
            row["run_id"] = f"{variant}-0"
            if variant not in {"B0", "B0_REPEAT"}:
                row["source_identity"] = "final-tree"
                row["commit"] = "final-tree"
                row["final_tree_identity"] = "final-tree"
                row["execution_mode"] = (
                    "FEATURE_OFF_V4"
                    if variant == "BOFF"
                    else "AUTHENTICATED_SELECTIVE_DIRECT"
                )
                if variant != "BOFF":
                    row["available_ciphertext_bytes"] = "10"
                    row["selected_ciphertext_bytes"] = "1"
                    row["authenticated_bytes_opened"] = "1"
                    row["opened_segments"] = "1"
                    row["segments_opened"] = "1"
                    row["opened_segment_count"] = "1"
            rows.append(row)
        with self.assertRaisesRegex(ANALYZER.EvidenceError, "only 1 repetitions"):
            ANALYZER.validate_system(rows, 10)

    def test_duplicate_keys_source_binding_and_smoke_are_rejected(self) -> None:
        duplicate = valid_system_row()
        with self.assertRaisesRegex(ANALYZER.EvidenceError, "duplicate run id"):
            ANALYZER.validate_system([duplicate, duplicate.copy()], 1)

        wrong_source = valid_system_row()
        wrong_source["source_identity"] = "not-the-b0-tree"
        wrong_source["commit"] = "not-the-b0-tree"
        wrong_source["final_tree_identity"] = "not-the-b0-tree"
        with self.assertRaisesRegex(ANALYZER.EvidenceError, "B0 source identity mismatch"):
            ANALYZER.validate_system([wrong_source], 1)

        smoke = valid_system_row()
        smoke["profile"] = "smoke"
        with self.assertRaisesRegex(ANALYZER.EvidenceError, "NOT EVALUATED"):
            ANALYZER.validate_system([smoke], 1)

    def test_missing_g4_evidence_cannot_pass(self) -> None:
        rows = ANALYZER.g4_rows(None, "final-tree")
        self.assertEqual(len(ANALYZER.G4_REQUIRED), len(rows))
        self.assertTrue(all(row["status"] == "FAIL" for row in rows))

    def test_g4_manifest_is_bound_and_structured(self) -> None:
        artifact_identity = "final-tree-identity"
        manifest = complete_g4(artifact_identity)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "g4.json"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            rows = ANALYZER.g4_rows(path, artifact_identity)
            self.assertEqual(10, len(rows))
            self.assertTrue(all(row["status"] == "PASS" for row in rows))

            mismatched = ANALYZER.g4_rows(path, "different-tree")
            self.assertTrue(all(row["status"] == "FAIL" for row in mismatched))

            review = next(
                item
                for item in manifest["checks"]
                if item["id"] == "independent_human_security_review"
            )
            del review["independent_review"]["reviewer_affiliation"]
            path.write_text(json.dumps(manifest), encoding="utf-8")
            rows = ANALYZER.g4_rows(path, artifact_identity)
            review_row = next(
                row for row in rows if row["scope"] == "independent_human_security_review"
            )
            self.assertEqual("FAIL", review_row["status"])


if __name__ == "__main__":
    unittest.main()
