#!/usr/bin/env python3

import importlib.util
import csv
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("build_m9_artifact.py")
SPEC = importlib.util.spec_from_file_location("build_m9_artifact", SCRIPT)
M9 = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(M9)


class M9ArtifactContractTest(unittest.TestCase):
    def test_percentile_uses_stable_nearest_rank(self) -> None:
        self.assertEqual(1.0, M9.percentile_nearest([1.0, 2.0, 3.0], 0.0))
        self.assertEqual(2.0, M9.percentile_nearest([1.0, 2.0, 3.0], 0.5))
        self.assertEqual(3.0, M9.percentile_nearest([1.0, 2.0, 3.0], 1.0))

    def test_redacted_environment_removes_host_and_home(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "environment.txt"
            source.write_text(
                "kernel=Linux ruc-NF5468M6 6.14 x86_64\n"
                "real_sensor_csv=/home/tangyuxin/secret.csv\n"
                "real_sensor_sha256=abc\n"
                "filesystem=/dev/nvme3n1[/home] ext4 rw,relatime,data=ordered\n",
                encoding="utf-8",
            )
            result = M9.redacted_environment(source)
            self.assertNotIn("tangyuxin", result)
            self.assertNotIn("ruc-NF", result)
            self.assertNotIn("/home/", result)
            self.assertIn("<REDACTED_HOST>", result)
            self.assertIn("real_sensor_sha256=abc", result)

    def test_svg_is_editable_and_has_reference(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "figure.svg"
            M9.svg_range_chart(
                path,
                "Title",
                [("case", 0.8, 0.9, 1.1)],
                "ratio",
                1.0,
            )
            contents = path.read_text(encoding="utf-8")
            self.assertIn("<svg", contents)
            self.assertIn("reference=1", contents)
            self.assertIn("case", contents)

    def test_checksum_contract_detects_change(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = root / "value.txt"
            data.write_text("one\n", encoding="utf-8")
            M9.write_checksums(root)
            self.assertEqual(1, M9.verify_checksums(root))
            data.write_text("two\n", encoding="utf-8")
            with self.assertRaises(M9.ArtifactError):
                M9.verify_checksums(root)

    def test_document_and_dataset_paths_are_anonymized(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            document = root / "source.md"
            document.write_text(
                "input=/home/local-user/private/input.csv\n", encoding="utf-8"
            )
            redacted = root / "redacted.md"
            M9.copy_redacted_text(document, redacted)
            self.assertEqual(
                "input=<REDACTED_LOCAL_PATH>\n", redacted.read_text(encoding="utf-8")
            )

            checksums = root / "source.sha256"
            checksums.write_text(
                f"{'a' * 64}  /home/local-user/private/input.csv\n", encoding="utf-8"
            )
            sanitized = root / "sanitized.sha256"
            M9.write_redacted_dataset_checksums(checksums, sanitized)
            self.assertEqual(
                f"{'a' * 64}  inputs/input.csv\n", sanitized.read_text(encoding="utf-8")
            )

    def test_archive_is_deterministic_and_anonymous(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "anonymous-artifact"
            root.mkdir()
            (root / "README.md").write_text("artifact\n", encoding="utf-8")
            first = base / "first.tar.gz"
            second = base / "second.tar.gz"
            M9.deterministic_archive(root, first)
            M9.deterministic_archive(root, second)
            self.assertEqual(M9.sha256_file(first), M9.sha256_file(second))

    def test_frozen_contract_constants(self) -> None:
        self.assertEqual(292_320, M9.EXPECTED_RAW_ROWS)
        self.assertEqual(4_176, M9.EXPECTED_WORKLOAD_KEYS)
        self.assertEqual(7, len(M9.EXPECTED_VARIANTS))
        self.assertEqual(64, len(M9.EXPECTED_SYSTEM_SHA256))

    def test_dashboard_accepts_only_the_historical_blank_g4_point(self) -> None:
        fieldnames = ("gate", "scope", "variant", "metric", "point", "status", "reason")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "dashboard.csv"
            rows = [
                {
                    "gate": "NOISE",
                    "scope": f"key-{index}",
                    "variant": "B0_REPEAT/B0",
                    "metric": "qps_ratio",
                    "point": "1.0",
                    "status": "PASS",
                    "reason": "",
                }
                for index in range(M9.EXPECTED_WORKLOAD_KEYS)
            ]
            rows.append(
                {
                    "gate": "G4",
                    "scope": "historical",
                    "variant": "SECURE",
                    "metric": "historical_g4_compatibility_status",
                    "point": "",
                    "status": "OUT OF SCOPE — NOT EVALUATED",
                    "reason": "scope decision",
                }
            )
            with path.open("w", newline="", encoding="utf-8") as target:
                writer = csv.DictWriter(target, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(rows)
            result = M9.scan_dashboard(path)
            self.assertEqual(1, result["gates"]["G4"])

            rows[-1]["gate"] = "G1"
            with path.open("w", newline="", encoding="utf-8") as target:
                writer = csv.DictWriter(target, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(rows)
            with self.assertRaises(M9.ArtifactError):
                M9.scan_dashboard(path)


if __name__ == "__main__":
    unittest.main()
