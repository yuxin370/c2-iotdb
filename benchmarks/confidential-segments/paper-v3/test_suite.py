"""Offline regression checks for the paper matrix and export. Never starts IoTDB."""
import csv
from collections import Counter, defaultdict
import json
from pathlib import Path
import tempfile
import unittest

from workloads import Job, jobs
from paper_suite import estimate
from suite_report import equivalent, fingerprint, regular, timing, check_timeout_budget, validate_phases


class PaperSuiteTest(unittest.TestCase):
    def test_figures_and_protocol(self):
        matrix = jobs()
        figures = {figure for job in matrix for groups in job.layouts.values() for figure, _ in groups}
        self.assertTrue({"fig7a", "fig7b", "fig8", "fig9", "fig10", "fig11", "fig12a",
                         "fig12b", "fig15", "table4", "table5", "sec6.4"} <= figures)
        self.assertEqual(len(matrix), len({j.name for j in matrix}))
        scale = next(j for j in matrix if j.name == "synthetic-1000000000-50")
        self.assertIn(("fig9", "QT3"), scale.layouts["Plain"])
        self.assertIn(("table4", "QT3"), scale.layouts["Plain"])
        self.assertNotIn("AVG(", scale.queries["QT3"])
        counts = estimate()
        self.assertEqual(counts["timed_query_samples"], 3 * counts["warmups"])

    def test_failed_or_timed_out_samples(self):
        clean = {"status": "ok", "ns": 2_000_000}
        self.assertEqual(timing([clean])["mean_ms"], 2)
        self.assertNotIn("mean_ms", timing([clean, {"status": "timeout", "ns": 60_000_000_000}]))
        self.assertFalse(equivalent({"rows": 1, "sha256": "a", "values": [[None]]},
                                    {"rows": 1, "sha256": "b", "values": [["0"]]}))

    def test_timeout_skip_requires_three_actual_failures(self):
        counts = Counter()
        skip = {"query": "q", "status": "skipped_timeout", "timeout_count": 3}
        with self.assertRaisesRegex(ValueError, "Invalid timeout skip"):
            check_timeout_budget([skip], counts)
        for i in range(1, 4):
            check_timeout_budget([{"query": "q", "status": "timeout", "timeout_count": i,
                                   "timeout_limit_reached": i == 3}], counts)
        check_timeout_budget([skip], counts)
        with self.assertRaisesRegex(ValueError, "after three timeouts"):
            check_timeout_budget([{"query": "q", "status": "ok", "timeout_count": 3}], counts)
        with self.assertRaisesRegex(ValueError, "Invalid timeout skip"):
            check_timeout_budget([dict(skip, ns=1)], counts)
        with self.assertRaisesRegex(ValueError, "phase counts"):
            validate_phases([{"phase": "measured", "status": "timeout", "timeout_limit_reached": True}],
                            ["warmup"] * 5 + ["measured"] * 15)

    def test_export_requires_all_samples_and_valid_settings(self):
        job = Job("example", "synthetic", 1000)
        job.add("fig9", ["Plain"], {"q": "SELECT AVG(v1) FROM root.paper.d"})
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            d = root / job.name / "Plain"
            diag = d / "diagnostic-0"
            diag.mkdir(parents=True)
            (d / "storage.json").write_text('{".tsfile":42}')
            row = {"query": "q", "status": "ok", "ns": 1000000, "rows": 1, "points": 1, "sha256": "a"}
            phases = ["correctness"] + ["warmup"] * 5 + ["measured"] * 15
            samples = d / "samples.jsonl"

            def emit(sequence):
                samples.write_text("".join(json.dumps(dict(row, phase=p)) + "\n" for p in sequence))
            emit(phases)
            for phase in ("first", "subsequent"):
                (diag / (phase + ".jsonl")).write_text(json.dumps(row) + "\n")
            event = {"query_fingerprint": fingerprint(job.queries["q"]), "query_status": "SUCCESS", "paper_probe_version": 1,
                     **dict.fromkeys(("compressed_domain_execution_enabled", "late_decompression_enabled", "hint_index_enabled"), True),
                     **dict.fromkeys(("outer_decompressed_bytes", "payload_ciphertext_bytes_authenticated", "payload_aad_bytes_authenticated",
                                      "payload_aead_success_count", "directory_ciphertext_bytes_authenticated", "directory_aad_bytes_authenticated",
                                      "directory_aead_success_count", "aead_failure_count", "index_authentication_failure_count"), 0)}
            (diag / "telemetry.jsonl").write_text((json.dumps(event) + "\n") * 2)
            result = defaultdict(list)
            regular(root, job, result)
            self.assertEqual(result["fig9"][0]["mean_ms"], 1)
            emit(["correctness"] + ["warmup"] * 2 + ["measured"] * 5)
            shorter = defaultdict(list)
            regular(root, job, shorter, warmups=2, measurements=5)
            self.assertEqual(shorter["fig9"][0]["attempts"], 5)
            self.assertEqual(shorter["fig9"][0]["total_attempts"], 8)
            self.assertEqual(shorter["fig9"][0]["rows_in_corpus"], job.rows)
            with self.assertRaisesRegex(ValueError, "phase counts"):
                regular(root, job, defaultdict(list))
            emit(phases[:-1])
            with self.assertRaisesRegex(ValueError, "phase counts"):
                regular(root, job, defaultdict(list))
            stopped = [dict(row, status="timeout", phase=p, timeout_count=i + 1,
                            timeout_limit_reached=i == 2) for i, p in enumerate(phases[:3])]
            samples.write_text("".join(json.dumps(s) + "\n" for s in stopped))
            job.add("fig8", ["Plain"], job.queries.copy())
            skip = {"query": "q", "status": "skipped_timeout", "timeout_count": 3}
            (d / "mixed.jsonl").write_text(json.dumps(dict(skip, phase="mixed")) + "\n")
            for phase in ("first", "subsequent"):
                (diag / (phase + ".jsonl")).write_text(json.dumps(dict(skip, phase=phase)) + "\n")
            (diag / "telemetry.jsonl").unlink()
            result = defaultdict(list)
            regular(root, job, result)
            stats = result["fig9"][0]
            self.assertEqual(stats["status"], "timeout")
            self.assertEqual(stats["total_attempts"], 3)
            self.assertEqual(stats["total_timeouts"], 3)
            self.assertEqual(stats["attempts"], 0)
            self.assertNotIn("mean_ms", stats)
            self.assertIsNone(result["fig8"][0]["throughput_points_s"])
            self.assertEqual(result["fig8"][0]["mixed_attempts"], 0)
            samples.write_text("".join(json.dumps(s) + "\n" for s in stopped[:2]))
            with self.assertRaisesRegex(ValueError, "Invalid timeout skip"):
                regular(root, job, defaultdict(list))
            (d / "prior-samples.jsonl").write_text("".join(json.dumps(s) + "\n" for s in stopped))
            samples.write_text(json.dumps(dict(skip, phase="timing")) + "\n")
            resumed = defaultdict(list)
            regular(root, job, resumed, warmups=2, measurements=5)
            self.assertEqual(resumed["fig9"][0]["prior_timeouts"], 3)
            self.assertEqual(resumed["fig9"][0]["total_attempts"], 0)
            self.assertEqual(resumed["fig9"][0]["status"], "timeout")
            self.assertNotIn("mean_ms", resumed["fig9"][0])


if __name__ == "__main__":
    unittest.main()
