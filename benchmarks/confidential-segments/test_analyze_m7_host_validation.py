#!/usr/bin/env python3
"""Contract tests for the strict M7 host-evidence analyzer."""

from __future__ import annotations

import csv
import json
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

import analyze_m7_host_validation as analyzer


class AnalyzeM7HostValidationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.evidence = Path(self.temporary.name)
        self.identity = self.write_source_identity()
        self.write_common_artifacts()
        self.write_failpoints()
        self.write_lifecycle()
        self.write_reports()
        analyzer.build_run_manifest(self.evidence, 1000, 20260729)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_source_identity(self, schema: str = analyzer.SOURCE_SCHEMA) -> str:
        root = self.evidence / "source-identity"
        root.mkdir(exist_ok=True)
        component_values = {
            "head-commit.txt": ("a" * 40 + "\n").encode(),
            "status-porcelain-v2.txt": b"",
            "staged.patch": b"",
            "unstaged.patch": b"",
            "files.csv": b"category,path,state,length,sha256\n",
        }
        for name, value in component_values.items():
            (root / name).write_bytes(value)
        components = {
            "head_commit": analyzer.artifact_ref_from_bytes(
                "head-commit.txt", component_values["head-commit.txt"]
            ),
            "status_porcelain_v2": analyzer.artifact_ref_from_bytes(
                "status-porcelain-v2.txt", component_values["status-porcelain-v2.txt"]
            ),
            "staged_diff": analyzer.artifact_ref_from_bytes(
                "staged.patch", component_values["staged.patch"]
            ),
            "unstaged_diff": analyzer.artifact_ref_from_bytes(
                "unstaged.patch", component_values["unstaged.patch"]
            ),
            "files": analyzer.artifact_ref_from_bytes(
                "files.csv", component_values["files.csv"]
            ),
        }
        manifest = {
            "schema": schema,
            "head_commit": "a" * 40,
            "components": components,
            "files": [],
        }
        if schema == analyzer.SOURCE_SCHEMA_V1:
            manifest["exclusions"] = {
                "directory_names": sorted(analyzer.EXCLUDED_DIRECTORY_NAMES),
                "benchmark_raw_directories": True,
                "suffixes": [".class", ".log", ".tsfile"],
                "evidence_output": None,
            }
        else:
            manifest["exclusions"] = analyzer.source_exclusions(schema, None)
            manifest["collection_metadata"] = {"evidence_output": None}
        identity = analyzer.source_identity_sha256(manifest)
        manifest["identity_sha256"] = identity
        (root / "source-manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return identity

    def write_common_artifacts(self) -> None:
        (self.evidence / "maven-exit-status").mkdir()
        (self.evidence / "surefire-reports/failpoint").mkdir(parents=True)
        (self.evidence / "surefire-reports/lifecycle").mkdir(parents=True)
        (self.evidence / "source-identity.txt").write_text(self.identity + "\n")
        (self.evidence / "maven-exit-status/failpoint.txt").write_text("0\n")
        (self.evidence / "maven-exit-status/lifecycle.txt").write_text("0\n")
        for phase in ("before-failpoint", "before-lifecycle", "after-lifecycle"):
            (self.evidence / f"source-identity-{phase}.txt").write_text(self.identity + "\n")
        (self.evidence / "commands.log").write_text("mvn -o focused-test\n")
        for name in (
            "java-version.txt",
            "maven-version.txt",
            "uname.txt",
            "lscpu.txt",
            "memory.txt",
            "filesystem.txt",
            "mounts.txt",
        ):
            (self.evidence / name).write_text(f"synthetic {name}\n")

    def failpoint_lines(self) -> list[str]:
        rows = []
        for name in analyzer.EXPECTED_FAILPOINTS:
            replacement = name == "AFTER_ATOMIC_REPLACEMENT"
            rows.append(
                ",".join(
                    (
                        name,
                        "93",
                        "93",
                        "2" if replacement else "1",
                        "2" if replacement else "1",
                        "5",
                        analyzer.expected_row_digest(30 if replacement else 20),
                        "10",
                        "0",
                        "true",
                        "true",
                    )
                )
            )
        return rows

    def write_failpoints(self, lines: list[str] | None = None) -> None:
        selected = self.failpoint_lines() if lines is None else lines
        (self.evidence / "failpoints.csv").write_text("\n".join(selected) + "\n")

    def write_lifecycle(self) -> None:
        with (self.evidence / "lifecycle.csv").open("w", newline="", encoding="utf-8") as output:
            writer = csv.writer(output, lineterminator="\n")
            writer.writerow(analyzer.LIFECYCLE_COLUMNS)
            for cycle in range(1000):
                writer.writerow(
                    (
                        cycle,
                        20260729,
                        310 + cycle * 10,
                        3 + cycle * 2,
                        3 + cycle * 2,
                        2 + cycle,
                        "true",
                        "true",
                        "true",
                    )
                )

    def write_xml(self, path: Path, properties: dict[str, str], output: str = "") -> None:
        suite = ET.Element(
            "testsuite", tests="1", failures="0", errors="0", skipped="0", time="1.0"
        )
        property_root = ET.SubElement(suite, "properties")
        for name, value in properties.items():
            ET.SubElement(property_root, "property", name=name, value=value)
        testcase = ET.SubElement(suite, "testcase", name="synthetic", classname="synthetic")
        if output:
            ET.SubElement(testcase, "system-out").text = output
        ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)

    def write_reports(self) -> None:
        summary = "Tests run: 1, Failures: 0, Errors: 0, Skipped: 0"
        failpoint_class = "org.apache.tsfile.write.writer.AuthenticatedLifecycleFailpointTest"
        lifecycle_class = "org.apache.tsfile.write.AuthenticatedTsFileReadWriteTest"
        (self.evidence / "failpoint-maven.log").write_text(
            f"{failpoint_class}\n{summary}\nBUILD SUCCESS\n"
        )
        (self.evidence / "lifecycle-maven.log").write_text(
            f"{lifecycle_class}\n{summary}\nBUILD SUCCESS\n"
        )
        failpoint_root = self.evidence / "surefire-reports/failpoint"
        lifecycle_root = self.evidence / "surefire-reports/lifecycle"
        (failpoint_root / f"{failpoint_class}.txt").write_text(
            f"{failpoint_class}\n{summary}\n"
        )
        (lifecycle_root / f"{lifecycle_class}.txt").write_text(
            f"{lifecycle_class}\n{summary}\n"
        )
        self.write_xml(
            failpoint_root / f"TEST-{failpoint_class}.xml",
            {
                "test": "AuthenticatedLifecycleFailpointTest",
                "confidential.lifecycle.failpoints.output": str(
                    (self.evidence / "failpoints.csv").resolve()
                ),
            },
            "\n".join(self.failpoint_lines()) + "\n",
        )
        self.write_xml(
            lifecycle_root / f"TEST-{lifecycle_class}.xml",
            {
                "test": (
                    "AuthenticatedTsFileReadWriteTest#"
                    "testRepeatedAppendAndRewrapPreservesNonceUniqueness"
                ),
                "confidential.lifecycle.stress.cycles": "1000",
                "confidential.lifecycle.stress.seed": "20260729",
                "confidential.lifecycle.stress.output": str(
                    (self.evidence / "lifecycle.csv").resolve()
                ),
            },
        )

    def rebuild_manifest(self) -> None:
        analyzer.build_run_manifest(self.evidence, 1000, 20260729)

    def test_accepts_complete_evidence(self) -> None:
        result = analyzer.validate_run(self.evidence, self.evidence / "summary.md")
        self.assertEqual(12, result["failpoints"])
        self.assertEqual(1000, result["lifecycle_cycles"])

    def test_accepts_complete_legacy_v1_evidence(self) -> None:
        self.identity = self.write_source_identity(analyzer.SOURCE_SCHEMA_V1)
        (self.evidence / "source-identity.txt").write_text(self.identity + "\n")
        for phase in ("before-failpoint", "before-lifecycle", "after-lifecycle"):
            (self.evidence / f"source-identity-{phase}.txt").write_text(self.identity + "\n")
        self.rebuild_manifest()

        result = analyzer.validate_run(self.evidence, None)

        self.assertEqual(12, result["failpoints"])
        self.assertEqual(1000, result["lifecycle_cycles"])

    def test_rejects_missing_failpoint(self) -> None:
        self.write_failpoints(self.failpoint_lines()[:-1])
        self.rebuild_manifest()
        with self.assertRaises(analyzer.EvidenceError):
            analyzer.validate_run(self.evidence, None)

    def test_rejects_nonzero_maven_exit(self) -> None:
        (self.evidence / "maven-exit-status/lifecycle.txt").write_text("1\n")
        self.rebuild_manifest()
        with self.assertRaises(analyzer.EvidenceError):
            analyzer.validate_run(self.evidence, None)

    def test_rejects_source_identity_mismatch(self) -> None:
        (self.evidence / "source-identity-before-lifecycle.txt").write_text("0" * 64 + "\n")
        self.rebuild_manifest()
        with self.assertRaises(analyzer.EvidenceError):
            analyzer.validate_run(self.evidence, None)

    def test_rejects_digest_mismatch(self) -> None:
        self.rebuild_manifest()
        with (self.evidence / "lifecycle-maven.log").open("a", encoding="utf-8") as output:
            output.write("tampered\n")
        with self.assertRaises(analyzer.EvidenceError):
            analyzer.validate_run(self.evidence, None)

    def test_rejects_extra_lifecycle_field(self) -> None:
        lifecycle = self.evidence / "lifecycle.csv"
        lines = lifecycle.read_text(encoding="utf-8").splitlines()
        lines[1] += ",unexpected"
        lifecycle.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.rebuild_manifest()
        with self.assertRaises(analyzer.EvidenceError):
            analyzer.validate_run(self.evidence, None)


class SourceCollectorContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.repository = self.root / "repository"
        self.repository.mkdir()
        self.run_git("init", "--quiet")
        self.run_git("config", "user.name", "Source Collector Contract")
        self.run_git("config", "user.email", "source-collector@example.invalid")
        (self.repository / ".gitignore").write_text(
            "ignored.txt\n"
            "**/.mvn/.develocity/\n"
            "**/.mvn/wrapper/maven-wrapper.jar\n"
            "target/\n",
            encoding="utf-8",
        )
        (self.repository / "tracked.txt").write_text("tracked baseline\n", encoding="utf-8")
        self.run_git("add", ".gitignore", "tracked.txt")
        self.run_git("commit", "--quiet", "-m", "baseline")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_git(self, *arguments: str) -> str:
        completed = subprocess.run(
            ["git", *arguments],
            cwd=self.repository,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        return completed.stdout

    def write(self, relative: str, content: str) -> Path:
        path = self.repository / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def snapshot_files(self) -> dict[str, dict[str, object]]:
        descriptor, _ = analyzer.capture_source_snapshot(self.repository, None)
        return {str(item["path"]): item for item in descriptor["files"]}

    def test_collects_tracked_and_untracked_inputs_but_not_ignored_outputs(self) -> None:
        self.write("tracked.txt", "tracked modified\n")
        self.write("src/NewInput.java", "final class NewInput {}\n")
        self.write("ignored.txt", "ignored root state\n")
        self.write("iotdb/.mvn/.develocity/develocity-workspace-id", "local-workspace-id\n")
        self.write("tsfile/.mvn/.develocity/develocity-workspace-id", "other-local-id\n")
        self.write("tsfile/.mvn/wrapper/maven-wrapper.jar", "")
        self.write("target/generated.txt", "generated output\n")

        files = self.snapshot_files()

        self.assertEqual("tracked_changed", files["tracked.txt"]["category"])
        self.assertEqual("untracked_build_input", files["src/NewInput.java"]["category"])
        self.assertNotIn("ignored.txt", files)
        self.assertNotIn("iotdb/.mvn/.develocity/develocity-workspace-id", files)
        self.assertNotIn("tsfile/.mvn/.develocity/develocity-workspace-id", files)
        self.assertNotIn("tsfile/.mvn/wrapper/maven-wrapper.jar", files)
        self.assertNotIn("target/generated.txt", files)

    def test_ignored_file_changes_do_not_change_source_identity(self) -> None:
        self.write("src/NewInput.java", "final class NewInput {}\n")
        self.write("ignored.txt", "first ignored value\n")
        first, _ = analyzer.capture_source_snapshot(self.repository, None)

        self.write("ignored.txt", "second ignored value\n")
        self.write("tsfile/.mvn/wrapper/maven-wrapper.jar", "")
        self.write("iotdb/.mvn/.develocity/develocity-workspace-id", "local-state\n")
        second, _ = analyzer.capture_source_snapshot(self.repository, None)

        self.assertEqual(first["identity_sha256"], second["identity_sha256"])
        self.assertTrue(second["exclusions"]["git_standard_excludes"])

    def test_v2_identity_is_invariant_across_internal_and_external_outputs(self) -> None:
        internal_a = self.repository / "evidence-a"
        internal_b = self.repository / "nested/evidence-b"
        external = self.root / "external-evidence"

        first, _ = analyzer.capture_source_snapshot(self.repository, internal_a)
        second, _ = analyzer.capture_source_snapshot(self.repository, internal_b)
        third, _ = analyzer.capture_source_snapshot(self.repository, external)

        identities = {
            first["identity_sha256"],
            second["identity_sha256"],
            third["identity_sha256"],
        }
        self.assertEqual(1, len(identities))
        self.assertEqual(analyzer.SOURCE_SCHEMA_V2, first["schema"])
        self.assertEqual(
            analyzer.EVIDENCE_OUTPUT_POLICY,
            first["exclusions"]["evidence_output_policy"],
        )
        self.assertNotIn("evidence_output", first["exclusions"])
        self.assertNotEqual(first["collection_metadata"], second["collection_metadata"])

    def test_v2_manifest_from_output_a_verifies_while_excluding_output_b(self) -> None:
        internal_a = self.repository / "evidence-a"
        internal_b = self.repository / "evidence-b"
        identity_root = self.root / "source-identity-a"
        identity = analyzer.collect_source_identity(self.repository, identity_root, internal_a)
        manifest = identity_root / "source-manifest.json"

        self.write("evidence-a/result.json", "{}\n")
        self.write("evidence-a/run.log", "generated log\n")
        self.write("evidence-b/result.json", "{}\n")
        self.write("evidence-b/run.log", "generated log\n")

        self.assertEqual(
            identity,
            analyzer.verify_current_source(self.repository, manifest, internal_b),
        )

    def test_verify_detects_tracked_source_change(self) -> None:
        evidence = self.root / "tracked-source-identity"
        analyzer.collect_source_identity(self.repository, evidence, None)
        manifest = evidence / "source-manifest.json"

        self.write("tracked.txt", "tracked source changed\n")

        with self.assertRaisesRegex(analyzer.EvidenceError, "source identity changed"):
            analyzer.verify_current_source(self.repository, manifest, None)

    def test_verify_detects_head_change(self) -> None:
        evidence = self.root / "head-source-identity"
        analyzer.collect_source_identity(self.repository, evidence, None)
        manifest = evidence / "source-manifest.json"

        self.write("tracked.txt", "new committed HEAD\n")
        self.run_git("add", "tracked.txt")
        self.run_git("commit", "--quiet", "-m", "next head")

        with self.assertRaisesRegex(analyzer.EvidenceError, "source identity changed"):
            analyzer.verify_current_source(self.repository, manifest, None)

    def test_verify_detects_participating_change_and_unexpected_input(self) -> None:
        source = self.write("src/NewInput.java", "final class NewInput {}\n")
        evidence = self.root / "source-identity"
        identity = analyzer.collect_source_identity(self.repository, evidence, None)
        manifest = evidence / "source-manifest.json"
        self.assertEqual(identity, analyzer.verify_current_source(self.repository, manifest, None))

        source.write_text("final class NewInput { int changed; }\n", encoding="utf-8")
        with self.assertRaisesRegex(analyzer.EvidenceError, "source identity changed"):
            analyzer.verify_current_source(self.repository, manifest, None)

        source.write_text("final class NewInput {}\n", encoding="utf-8")
        self.write("src/UnexpectedInput.java", "final class UnexpectedInput {}\n")
        with self.assertRaisesRegex(analyzer.EvidenceError, "source identity changed"):
            analyzer.verify_current_source(self.repository, manifest, None)


if __name__ == "__main__":
    unittest.main()
