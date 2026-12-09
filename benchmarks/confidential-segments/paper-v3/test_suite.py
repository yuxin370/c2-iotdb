"""Offline regression checks for the paper matrix and export. Never starts IoTDB."""
import csv
from collections import Counter, defaultdict
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from workloads import HC_PROFILES, Job, hc_jobs, jobs
from paper_suite import estimate, profile_options
from suite_report import equivalent, fingerprint, regular, timing, check_timeout_budget, validate_phases


class PaperSuiteTest(unittest.TestCase):
    def test_hc_matrix_selects_only_requested_queries(self):
        selected = hc_jobs(["Q8", "variance90"])
        self.assertEqual([j.name for j in selected], ["hc-Q8", "hc-variance90"])
        self.assertEqual(selected[1].rows, 100_000_000)
        self.assertEqual(selected[1].repeat, 90)
        for job, query in zip(selected, ["Q8", "variance"]):
            self.assertEqual(list(job.queries), [query])
            self.assertEqual(set(job.layouts), set(HC_PROFILES))
            for entries in job.layouts.values():
                self.assertEqual(entries, [("hc", query)])
        options = profile_options("IoTDB-NoLate")
        self.assertIn("-Dtsfile.compressed_domain.enabled=false", options)
        self.assertIn("-Dtsfile.late_decompression.enabled=false", options)
        self.assertIn("-Dtsfile.hint_index.enabled=true", options)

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
            hc = Job("hc-example", "synthetic", 1000)
            hc.add("hc", HC_PROFILES, job.queries)
            hc_dir = root / hc.name
            hc_dir.mkdir()
            order = list(HC_PROFILES) + list(reversed(HC_PROFILES))
            (hc_dir / "run-order.json").write_text(json.dumps(order))
            for index, profile in enumerate(order):
                target = hc_dir / "blocks" / str(index) / profile
                shutil.copytree(d, target)
                (target / "files.json").write_text(json.dumps({"source": {"one.tsfile": "same-file"}}))
                trace = dict(event, compressed_domain_execution_enabled=profile in ("Plain", "NoLate"),
                             late_decompression_enabled=profile in ("Plain", "IoTDB"))
                (target / "diagnostic-0/telemetry.jsonl").write_text((json.dumps(trace) + "\n") * 2)
            blocks = defaultdict(list)
            regular(root, hc, blocks)
            self.assertEqual(len(blocks["hc-blocks"]), 8)
            self.assertEqual(len(blocks["hc"]), 4)
            self.assertTrue(all(r["attempts"] == 30 and r["mean_ms"] == 1 for r in blocks["hc"]))
            # A completed first block cannot hide an early stop in its repeated block.
            failed = [dict(row, status="timeout", phase=p, timeout_count=i + 1,
                           timeout_limit_reached=i == 2) for i, p in enumerate(phases[:3])]
            original_samples = (target / "samples.jsonl").read_text()
            (target / "samples.jsonl").write_text("".join(json.dumps(s) + "\n" for s in failed))
            for phase in ("first", "subsequent"):
                (target / "diagnostic-0" / (phase + ".jsonl")).write_text(json.dumps(
                    dict(query="q", status="skipped_timeout", timeout_count=3, phase=phase)) + "\n")
            partial = defaultdict(list)
            regular(root, hc, partial)
            incomplete = next(r for r in partial["hc"] if r["layout"] == profile)
            self.assertEqual(incomplete["status"], "timeout")
            self.assertNotIn("mean_ms", incomplete)
            (target / "samples.jsonl").write_text(original_samples)
            for phase in ("first", "subsequent"):
                (target / "diagnostic-0" / (phase + ".jsonl")).write_text(json.dumps(row) + "\n")
            (target / "files.json").write_text(json.dumps({"source": {"one.tsfile": "changed-file"}}))
            with self.assertRaisesRegex(ValueError, "different plaintext"):
                regular(root, hc, defaultdict(list))
            # The new off/off mode must be validated, not treated as HC-on by name.
            no_late = d.parent / "IoTDB-NoLate"
            d.rename(no_late)
            no_late_job = Job("example", "synthetic", 1000)
            no_late_job.add("fig9", ["IoTDB-NoLate"], job.queries)
            off = dict(event, compressed_domain_execution_enabled=False, late_decompression_enabled=False)
            (no_late / "diagnostic-0/telemetry.jsonl").write_text((json.dumps(off) + "\n") * 2)
            regular(root, no_late_job, defaultdict(list))
            (no_late / "diagnostic-0/telemetry.jsonl").write_text((json.dumps(event) + "\n") * 2)
            with self.assertRaisesRegex(ValueError, "settings/status mismatch"):
                regular(root, no_late_job, defaultdict(list))
            no_late.rename(d)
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
