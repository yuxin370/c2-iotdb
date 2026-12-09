"""Build and link-check a private benchmark distribution without starting any experiment."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

from run_qt4 import digest
from workloads import HERE

ROOT = HERE.parents[2]
CHECKS = [
    ROOT / "tsfile/java/tsfile/src/test/java/org/apache/tsfile/write/AuthenticatedTsFileReadWriteTest.java",
    ROOT / "tsfile/java/tsfile/src/test/java/org/apache/tsfile/write/writer/AuthenticatedLifecycleFailpointTest.java",
    ROOT / "iotdb/iotdb-core/datanode/src/test/java/org/apache/iotdb/db/storageengine/dataregion/security/AuthenticatedTsFileAccessTest.java",
]
DEPS = ["org/javassist/javassist/3.28.0-GA/javassist-3.28.0-GA.jar",
        "junit/junit/4.13.2/junit-4.13.2.jar", "org/hamcrest/hamcrest-core/1.3/hamcrest-core-1.3.jar"]


def build(dist, target, m2):
    if target.exists():
        raise FileExistsError(f"Choose a new build path: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".paper-build-") as tmp:
        stage = Path(tmp) / "tools"
        stage.mkdir()
        build_into(dist, stage, m2)
        stage.rename(target)


def build_into(dist, target, m2):
    classes, patch = target / "classes", target / "patch"
    classes.mkdir()
    deps = [m2 / f for f in DEPS]
    jars = sorted((dist / "lib").glob("*.jar"))
    if not jars or not all(p.is_file() for p in deps):
        raise ValueError(f"Missing distribution or Maven dependencies under {m2}")
    cp = os.pathsep.join(map(str, [classes, dist / "lib/*", *deps]))
    source = sorted(HERE.glob("*.java")) + CHECKS + [HERE.parent / "persistent-jdbc/src/org/apache/iotdb/benchmark/confidential/PersistentJdbcBenchmark.java"]
    subprocess.run(["javac", "-cp", cp, "-d", classes, *source], check=True)
    subprocess.run(["java", "-cp", cp, "paper.bench.Instrument", patch], check=True)
    agent = target / "probe.jar"
    manifest = target / "MANIFEST.MF"
    manifest.write_text("Manifest-Version: 1.0\nPremain-Class: paper.bench.PaperProbe\n\n")
    with zipfile.ZipFile(agent, "x", zipfile.ZIP_DEFLATED) as z:
        z.write(manifest, "META-INF/MANIFEST.MF")
        for p in sorted((classes / "paper/bench").glob("PaperProbe*.class")):
            z.write(p, p.relative_to(classes))
    patched = target / "dist"
    patched.mkdir()
    for p in dist.iterdir():
        if p.name != "lib":
            (patched / p.name).symlink_to(p)
    lib = patched / "lib"
    lib.mkdir()
    (lib / agent.name).symlink_to(Path("../..") / agent.name)
    changes = {p.relative_to(patch).as_posix(): p for p in patch.rglob("*.class")}
    owners = {}
    for jar in jars:
        dest = lib / jar.name
        # The two source jars own the instrumented classes; fail if their membership changes.
        if not jar.name.startswith(("iotdb-server-", "tsfile-")):
            dest.symlink_to(jar)
            continue
        with zipfile.ZipFile(jar) as src, zipfile.ZipFile(dest, "x") as out:
            for info in src.infolist():
                name = info.filename
                if name in changes:
                    if name in owners:
                        raise ValueError(f"Duplicate owner of {name}")
                    owners[name] = jar.name
                    out.writestr(info, changes[name].read_bytes())
                else:
                    out.writestr(info, src.read(info))
    if owners.keys() != changes.keys():
        raise ValueError(f"Missing classes in runtime JARs: {changes.keys()-owners.keys()}")
    names = target / "instrumented-classes.txt"
    names.write_text("".join(p[:-6].replace("/", ".") + "\n" for p in sorted(changes)))
    # Verifier resolves method bodies against the actual distribution; no JUnit or SQL execution.
    subprocess.run(["java", "-Xverify:all", "-cp", os.pathsep.join(map(str, [classes, lib / "*", *deps])),
                    "paper.bench.SuiteChecks", "link", names], check=True)
    identity = {"sources": {str(p.relative_to(ROOT)): digest(p) for p in source + sorted(HERE.glob("*.py"))
                           + [HERE.parent / "formal_variants.json", HERE.parent / "paper_queries.json"]},
                "jars": {j.name: digest(j) for j in jars}, "stdlib_dependencies": {p.name: digest(p) for p in deps},
                "compiled_classes": {str(p.relative_to(classes)): digest(p) for p in classes.rglob("*.class")},
                "instrumented_jars": {p.name: digest(p) for p in lib.iterdir() if not p.is_symlink()},
                "dependencies": list(map(str, deps)), "distribution": str(dist), "probe_sha256": digest(agent)}
    (target / "build.json").write_text(json.dumps(identity, indent=2) + "\n")
