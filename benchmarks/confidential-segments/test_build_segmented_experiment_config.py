#!/usr/bin/env python3

import json
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("build_segmented_experiment_config.py")


class BuildSegmentedExperimentConfigTest(unittest.TestCase):
    def test_binds_both_modes_to_one_exact_corpus(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime = root / "runtime"
            dataset = root / "dataset"
            runtime.mkdir()
            dataset.mkdir()
            queries = root / "queries.json"
            queries.write_text("{}\n", encoding="utf-8")
            manifest = root / "pairing.json"
            manifest.write_text(
                json.dumps(
                    {
                        "single_corpus_for_modes": [
                            "SEGMENT_AEAD_ALL",
                            "SEGMENT_AEAD_SELECTIVE",
                        ],
                        "segment_logical_positions": 1024,
                    }
                ),
                encoding="utf-8",
            )
            output = root / "config.json"
            subprocess.run(
                [
                    "python3",
                    str(SCRIPT),
                    "--runtime-root",
                    str(runtime),
                    "--dataset-root",
                    str(dataset),
                    "--dataset-manifest",
                    str(manifest),
                    "--query-catalog",
                    str(queries),
                    "--output",
                    str(output),
                    "--granularity-label",
                    "medium-1024",
                    "--segment-logical-positions",
                    "1024",
                    "--classification",
                    "GRANULARITY_TUNING",
                ],
                check=True,
                capture_output=True,
                text=True,
            )

            document = json.loads(output.read_text(encoding="utf-8"))
            self.assertTrue(document["same_file_modes"])
            self.assertEqual(1024, document["granularity"]["segment_logical_positions"])
            self.assertEqual(
                {"SEGMENT_AEAD_ALL", "SEGMENT_AEAD_SELECTIVE"},
                {variant["id"] for variant in document["variants"]},
            )
            self.assertEqual(1, len({variant["dataset_root"] for variant in document["variants"]}))

    def test_rejects_manifest_granularity_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "runtime").mkdir()
            (root / "dataset").mkdir()
            (root / "queries.json").write_text("{}\n", encoding="utf-8")
            (root / "pairing.json").write_text(
                json.dumps(
                    {
                        "single_corpus_for_modes": [
                            "SEGMENT_AEAD_ALL",
                            "SEGMENT_AEAD_SELECTIVE",
                        ],
                        "segment_logical_positions": 256,
                    }
                ),
                encoding="utf-8",
            )
            completed = subprocess.run(
                [
                    "python3",
                    str(SCRIPT),
                    "--runtime-root",
                    str(root / "runtime"),
                    "--dataset-root",
                    str(root / "dataset"),
                    "--dataset-manifest",
                    str(root / "pairing.json"),
                    "--query-catalog",
                    str(root / "queries.json"),
                    "--output",
                    str(root / "config.json"),
                    "--granularity-label",
                    "wrong",
                    "--segment-logical-positions",
                    "1024",
                    "--classification",
                    "GRANULARITY_TUNING",
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(0, completed.returncode)
            self.assertIn("does not match", completed.stderr)


if __name__ == "__main__":
    unittest.main()
