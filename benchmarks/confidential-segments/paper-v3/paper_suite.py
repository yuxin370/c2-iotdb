#!/usr/bin/env python3
"""Offline plan/build/check and explicit, resumable execution of the VLDBJ v3 evaluation."""
import argparse
import collections
import csv
import dataclasses
import fcntl
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

from run_qt4 import cluster, configure, digest, invoke, save
from suite_build import build, ROOT, DEPS
from workloads import HERE, REAL, HC_CASES, HC_PROFILES, hc_jobs, jobs
from suite_report import summarize, regular, selective

PROFILES = json.loads((HERE.parent / "formal_variants.json").read_text())["profiles"]
PRIVATE_FILES = "org.apache.tsfile.write.writer.PaperFiles"
JAVA_OPEN = "--add-opens=java.base/java.util=ALL-UNNAMED --add-opens=java.base/java.nio=ALL-UNNAMED --add-opens=java.base/java.lang=ALL-UNNAMED"
DIST = ROOT / "results/qt4-predicate/dist-measured"
DATA = Path.home() / "c2-repro-inputs/datasets"
FORMAL = ROOT / "results/qt4-predicate/formal-100m"


def selected_jobs(args):
    return hc_jobs(args.hc_cases) if getattr(args, "hc_cases", None) else jobs()


def plan(matrix=None):
    special = {
        "qt1": {"outputs": ["fig13", "fig14"], "layouts": ["Page", "SegmentAll", "Fixed"],
                        "sql_cases": "4 window sizes x 3 starts plus payload-forcing full AVG(v+1)"},
        "qt4": {"outputs": ["fig13"], "layouts": ["Page", "SegmentAll", "Fixed"],
                        "sql_cases": "5 hit fractions x 2 placements plus a 512-row time control"},
        "lifecycle": {"outputs": ["table7"], "layouts": ["Plain", "Page", "SmallPage", "Adaptive"],
                        "operations": ["write", "convert", "compact", "reopen/verify", "rewrap (protected only)"]},
        "correctness": {"outputs": ["table8"], "cases": ["QT5 rows/nulls/deletions", "scoped reads",
                                                                        "integrity", "nonce history", "crash/recovery"]},
    }
    return [dict(dataclasses.asdict(j), special=special.get(j.name))
            for j in (jobs() if matrix is None else matrix)]


def estimate():
    all_jobs = jobs()
    ordinary = sum(len({q for _, q in cells}) for j in all_jobs for cells in j.layouts.values())
    mixed = sum(1 for j in all_jobs for cells in j.layouts.values() for f, _ in cells if f == "fig8")
    serial = ordinary + 3 * (13 + 11)
    batches = mixed // 3
    return {"jobs": len(all_jobs), "serial_query_cells": serial, "mixed_query_cells": mixed,
            "serial_calls": 20 * serial, "two_client_mixed_calls": 20 * mixed, "mixed_batches": 20 * batches,
            "warmups": 5 * (serial + mixed), "timed_query_samples": 15 * (serial + mixed),
            "maintenance_layout_rounds": 4 * 20, "maintenance_operation_samples_including_warmup": 19 * 20,
            "serial_query_hours_by_mean_seconds": {str(t): round(t * 20 * serial / 3600, 1) for t in (2, 10, 30, 60)},
            "maintenance_hours_by_minutes_per_layout_round": {str(t): round(t * 80 / 60, 1) for t in (10, 30, 60)},
            "additional_work": "input writing and verification, LOAD, storage conversion and inventory, mixed batches, cold starts, untimed diagnostics and fault tests"}


def read_jsonl(path):
    return [json.loads(s) for s in path.read_text().splitlines() if s]


def profile_options(name):
    config = {"Plain": "CompressIoTDB", "NoLate": "CompressIoTDB-NoLate", "NoHint": "HintIndex-disabled",
              "IoTDB-Page": "IoTDB", "Uncompressed": "Uncompressed", "IoTDB": "IoTDB",
              "IoTDB-NoLate": "IoTDB-NoLate"}.get(name, "IoTDB" if name.startswith("IoTDB-SmallPage") else "CompressIoTDB")
    return " ".join("-D" + k + "=" + str(v).lower() for k, v in PROFILES[config]["system_properties"].items())


def table(path, rows):
    if not rows:
        raise ValueError(f"Empty result for {path}")
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(dict.fromkeys(k for row in rows for k in row)))
        writer.writeheader()
        writer.writerows(rows)


def real_files(data, name):
    base = data / "baseline-compressed-paired-v2"
    manifest = json.loads((HERE.parent / "paper_dataset_manifest.json").read_text())
    return [(base / r["path"], r["sha256"]) for r in manifest["datasets"][name]["files"] if r["path"].endswith(".tsfile")]


def preflight(args, tools_only=False):
    errors = []
    required = [args.dist / "sbin/start-datanode.sh", args.dist / "sbin/start-confignode.sh",
                args.dist / "sbin/start-cli.sh", *[args.m2 / f for f in DEPS]]
    if not tools_only:
        datasets = {j.dataset for j in selected_jobs(args)}
        if "formal" in datasets:
            required.append(args.formal / "manifest.tsv")
        if "faults" in datasets:
            required.extend(args.data / "generated-paper-v3/qt5" / name for name in ("setup.sql", "query.sql", "expected.csv"))
        for name in datasets & REAL.keys():
            required.extend(p for p, _ in real_files(args.data, name))
    for p in required:
        if not p.is_file():
            errors.append(str(p))
    for cmd in ("java", "javac"):
        if not shutil.which(cmd):
            errors.append(cmd)
    if errors:
        raise ValueError("Missing inputs: " + ", ".join(errors))
    print("Prerequisites found. DataNode, queries and benchmark cases were not started.")


class Runner:
    def __init__(self, args, output, tmp):
        self.args, self.out, self.tmp = args, output, tmp
        self.build = args.tools
        self.meta = json.loads((self.build / "build.json").read_text())
        self.dist = self.build / "dist"
        self.java = ["java", "-XX:ActiveProcessorCount=4", "-Xmx3g", "-cp", os.pathsep.join(map(str, [
            self.build / "classes", self.dist / "lib/*", *self.meta["dependencies"]]))]
        key = secrets.token_hex(32)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("IOTDB_", "CONFIGNODE_", "TSFILE_", "PAPER_"))}
        self.env.update(PAPER_KEY=key, PAPER_NEXT_KEY=secrets.token_hex(32), IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX=key)

    def call(self, classname, *args, log=None, java=None, props=()):
        cmd = java or self.java
        invoke([cmd[0], *props, *cmd[1:], classname, *map(str, args)], log or self.out / "prepare.log", env=self.env, cwd=self.tmp)

    def setup(self, url, sql, folder):
        path = folder / "setup.sql"
        path.write_text("\n".join(sql) + "\n")
        self.call("paper.bench.PaperJdbc", "setup", url, path, log=folder / "setup.log")

    def runtime(self, work):
        rt = work / "runtime"
        port = configure(self.args.dist, rt, self.args.port)
        return rt, port, f"jdbc:iotdb://127.0.0.1:{port}/"

    def change_lib(self, rt, dist):
        link = rt / "lib"
        if not link.is_symlink():
            raise ValueError("Expected a private runtime library symlink")
        link.unlink()
        link.symlink_to(dist / "lib")

    def batch(self, pairs, folder):
        path = folder / "operations.jsonl"
        with path.open("w") as stream:
            for args in pairs:
                stream.write(json.dumps(list(map(str, args))) + "\n")
        self.call(PRIVATE_FILES, "batch", path, log=folder / "files.log")

    def profile(self, j, name, group, previous=None):
        folder = self.out / name
        folder.mkdir()
        protected = name in {"Page", "IoTDB-Page", "Adaptive", "SmallPage"} or name.startswith(("Fixed", "IoTDB-SmallPage"))
        mode = "Page" if name == "IoTDB-Page" else name
        ids = list(dict.fromkeys(k for _, k in group))
        with tempfile.TemporaryDirectory(dir=self.tmp) as t:
            work = Path(t)
            rt, port, url = self.runtime(work)
            inputs = work / "inputs"
            inputs.mkdir()
            if j.dataset in REAL:
                encoding = mode if mode in ("Uncompressed", "Light", "SmallPage") else "Plain"
                corpus = self.tmp / ("real-input-" + encoding)
                if not corpus.exists():
                    corpus.mkdir()
                    pairs = []
                    for i, (p, sha) in enumerate(real_files(self.args.data, j.dataset)):
                        if digest(p) != sha:
                            raise ValueError(f"Frozen source changed: {p}")
                        pairs.append(("rewrite", encoding, p, corpus / f"{i:06d}.tsfile"))
                    self.batch(pairs, folder)
                for p in corpus.glob("*.tsfile"):
                    # Private names on the same volume. LOAD and subsequent conversion replace
                    # directory entries; they never overwrite the shared plaintext inode.
                    os.link(p, inputs / p.name)
            else:
                encoding = mode if mode == "Uncompressed" or mode.startswith("IoTDB-SmallPage") else "Plain"
                corpus = self.tmp / ("input-" + encoding)
                if not corpus.exists():
                    arguments = (encoding, corpus, j.rows, j.repeat, j.dataset, j.codec, j.parameter)
                    self.call(PRIVATE_FILES, "generate", *arguments)
                    self.call(PRIVATE_FILES, "verify-generated", *arguments, log=self.out / (encoding + "-input-check.log"))
                for p in corpus.glob("*.tsfile"):
                    os.link(p, inputs / p.name)
            data = rt / "data/datanode/data"
            prepare = folder / "prepare"
            prepare.mkdir()
            with cluster(rt, port, prepare, "Plain", self.env):
                # Auto register schema. Explicit database names preserve the original tree paths.
                database = REAL.get(j.dataset, "root.paper")
                self.setup(url, [f"CREATE DATABASE {database}", f"LOAD '{str(inputs).replace(chr(39), chr(39)*2)}'", "FLUSH"], prepare)
            shutil.rmtree(inputs)  # exclusively the fresh per-profile copy
            files = sorted(data.rglob("*.tsfile"))
            if not files:
                raise ValueError(f"No resident files for {j.name}/{name}")
            source_hashes = {str(p.relative_to(data)): digest(p) for p in files}
            if protected:
                pairs = []
                cached = set()
                for p in files:
                    if j.dataset in REAL and mode == "Page":
                        # Both page baselines must open byte-identical ciphertext.
                        cache = self.tmp / "page-cache"
                        cache.mkdir(exist_ok=True)
                        prior = cache / source_hashes[str(p.relative_to(data))]
                        if prior.exists() or prior in cached:
                            pairs.append(("install-copy", mode, prior, p))
                        else:
                            pairs.extend([("install", mode, p), ("cache", mode, p, prior)])
                        cached.add(prior)
                    else:
                        pairs.append(("install", mode, p))
                    pairs.append(("inspect", mode, p))
                self.batch(pairs, folder)
            installed = {str(p.relative_to(data)): digest(p) for p in files}
            save(folder / "files.json", {"source": source_hashes, "installed": installed})
            sizes = collections.Counter()
            for p in data.rglob("*"):
                if p.is_file():
                    sizes[p.suffix] += p.stat().st_size
            save(folder / "storage.json", dict(sizes))
            if not ids:
                return
            catalog = folder / "queries.tsv"
            catalog.write_text("".join(k + "\t" + j.queries[k] + "\n" for k in ids))
            # Reuse actual earlier responses as the timeout budget across all passes.
            history = []
            prior = previous or getattr(self.args, "timeout_history", {}).get(j.name)
            if prior and (prior / name / "samples.jsonl").is_file():
                if (prior / name / "queries.tsv").read_text() != catalog.read_text():
                    raise ValueError("Timeout history SQL differs from current workload")
                source = folder / "prior-samples.jsonl"
                logs = [prior / name / "samples.jsonl"]
                if (prior / name / "prior-samples.jsonl").is_file():
                    logs.insert(0, prior / name / "prior-samples.jsonl")
                if previous is not None:
                    for diag in sorted((prior / name).glob("diagnostic-*")):
                        logs.extend(diag / (phase + ".jsonl") for phase in ("first", "subsequent"))
                source.write_text("".join(path.read_text() for path in logs))
                history.append(source)
            def jdbc(phase, path, output, timeout):
                self.call("paper.bench.PaperJdbc", phase, url, path, output, timeout, *history,
                          props=(f"-Dpaper.warmups={getattr(self.args, 'warmups', 5)}",
                                 f"-Dpaper.measurements={getattr(self.args, 'measurements', 15)}"))
                history.append(output)

            opts = profile_options(name)
            with cluster(rt, port, folder, name, self.env, opts):
                jdbc("timing", catalog, folder / "samples.jsonl", self.args.timeout)
                mixed = [k for figure, k in group if figure == "fig8"]
                if mixed:
                    path = folder / "mixed.tsv"
                    path.write_text("".join(k + "\t" + j.queries[k] + "\n" for k in mixed))
                    jdbc("mixed", path, folder / "mixed.jsonl", self.args.timeout)
            self.change_lib(rt, self.dist)
            # Each scale query gets a new DataNode. Its first access precedes any workload warm-up.
            cold = [k for figure, k in group if figure == "fig10"]
            bundles = [[k] for k in cold]
            other = [k for k in ids if k not in cold]
            if other:
                bundles.append(other)
            for i, bundle in enumerate(bundles):
                diag = folder / f"diagnostic-{i}"
                diag.mkdir()
                path = diag / "queries.tsv"
                path.write_text("".join(k + "\t" + j.queries[k] + "\n" for k in bundle))
                env = dict(self.env)
                if j.dataset == "encoding":
                    env["PAPER_DEPENDENCIES"] = "1"
                agent = f" -javaagent:{self.build/'probe.jar'} {JAVA_OPEN}"
                with cluster(rt, port, diag, name, env, opts + agent):
                    for phase in ("first", "subsequent"):
                        jdbc(phase, path, diag / (phase + ".jsonl"), self.args.diag_timeout)
            if ("table5", "variance") in group:
                mem = folder / "memory-profile"
                mem.mkdir()
                path = mem / "queries.tsv"
                path.write_text("variance\t" + j.queries["variance"] + "\n")
                with cluster(rt, port, mem, name, dict(self.env, PAPER_MEMORY_SQL=j.queries["variance"]),
                             opts + f" -javaagent:{self.build/'probe.jar'} {JAVA_OPEN}"):
                    jdbc("memory", path, mem / "samples.jsonl", self.args.diag_timeout)
            if j.dataset == "encoding" and protected:
                extra = folder / "all-policy"
                extra.mkdir()
                env = dict(self.env, PAPER_DEPENDENCIES="1")
                with cluster(rt, port, extra, "SegmentAll", env, opts + f" -javaagent:{self.build/'probe.jar'}"):
                    for phase in ("first", "subsequent"):
                        jdbc(phase, catalog, extra / (phase + ".jsonl"), self.args.diag_timeout)
            if installed != {str(p.relative_to(data)): digest(p) for p in data.rglob("*.tsfile")}:
                raise ValueError("Installed data changed during reads")

    def formal(self, j, root):
        raw = self.out / "raw"
        base = [sys.executable, HERE / "run_qt4.py", "--distribution", self.args.dist, "--diagnostic-distribution", self.dist, "--timeout", str(self.args.timeout), "--formal-data", self.args.formal,
                "--suite-counts", "--base-port", str(self.args.port), "--probe", self.build / "probe.jar", "--output", raw]
        if j.name == "qt1":
            base += ["--qt1", "all", "--force-payload", "--reuse-layouts", root / "qt4/raw"]
        invoke(list(map(str, base)), self.out / "run.log")
        # Only the sealed qt4 layouts, manifest and key are consumed by the following QT1 job.
        for n in ("inputs", "runtime", *(("page", "segmented") if j.name == "qt1" else ())):
            shutil.rmtree(raw / n)

    def measure(self, j, root):
        if getattr(self.args, "hc_cases", None):
            order = list(HC_PROFILES) + list(reversed(HC_PROFILES))
            save(self.out / "run-order.json", order)
            previous = {}
            for index, name in enumerate(order):
                block = self.out / "blocks" / str(index)
                block.mkdir(parents=True)
                print(f"{j.name}: block {index + 1}/{len(order)} {name}", flush=True)
                Runner(self.args, block, self.tmp).profile(j, name, j.layouts[name], previous.get(name))
                previous[name] = block
        elif j.dataset == "formal":
            self.formal(j, root)
        elif j.dataset == "maintenance":
            self.maintenance(j)
        elif j.dataset == "faults":
            self.faults()
        else:
            import random
            profiles = list(j.layouts)
            random.Random("20261204/" + j.name).shuffle(profiles)
            save(self.out / "run-order.json", profiles)
            for name in profiles:
                self.profile(j, name, j.layouts[name])

    def interrupted_recovery(self, mode, work, folder, plain, rows):
        recovery = work / "recovery"
        recovery.mkdir()
        rt, port, url = self.runtime(recovery)
        config = rt / "conf/iotdb-system.properties"
        config.write_text("\n".join(line for line in config.read_text().splitlines()
                                             if line.partition("=")[0].strip() != "wal_mode") + "\nwal_mode=SYNC\n")
        setup = folder / "recovery-load"
        setup.mkdir()
        with cluster(rt, port, setup, "Plain", self.env):
            self.setup(url, ["CREATE DATABASE root.paper", f"LOAD '{str(plain).replace(chr(39),chr(39)*2)}'", "FLUSH"], setup)
        installed = list((rt / "data/datanode/data").rglob("*.tsfile"))
        if not installed:
            raise ValueError("No recovery inputs")
        if mode != "Plain":
            self.batch([("install", mode, p) for p in installed], setup)
        crash = folder / "crash"
        crash.mkdir()
        env = dict(self.env, IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES=str(mode != "Plain").lower(),
                   IOTDB_AUTHENTICATED_TSFILE_SEGMENT_LAYOUT="ADAPTIVE" if mode == "Adaptive" else "FORCE_WHOLE_PAGE")
        with cluster(rt, port, crash, mode, env, halt_datanode=True):
            self.setup(url, ["CREATE TIMESERIES root.paper.marker.n WITH DATATYPE=INT32, ENCODING=RLE",
                             "INSERT INTO root.paper.marker(time,n) VALUES(13,17)"], crash)
        reopen = folder / "reopened"
        reopen.mkdir()
        sql = reopen / "checks.tsv"
        sql.write_text("wal\tSELECT n FROM root.paper.marker\ncorpus\tSELECT " +
                       ", ".join(f"COUNT(v{i})" for i in range(1, 6)) + " FROM root.paper.d\n")
        start = time.perf_counter()
        with cluster(rt, port, reopen, mode, env):
            self.call("paper.bench.PaperJdbc", "recovery", url, sql, reopen / "results.jsonl", self.args.diag_timeout)
            values = {s["query"]: s["values"] for s in read_jsonl(reopen / "results.jsonl") if s["status"] == "ok"}
            if values != {"wal": [["13", "17"]], "corpus": [[str(rows)] * 5]}:
                raise ValueError(f"Incorrect recovery result: {values}")
            return time.perf_counter() - start

    def maintenance(self, j):
        results = []
        for round_id in range(20):
            for mode in ("Plain", "Page", "SmallPage", "Adaptive"):
                folder = self.out / f"{round_id:02d}-{mode}"
                checkroot = self.out.parent / "maintenance-checkpoints"
                checkroot.mkdir(exist_ok=True)
                checkpoint = checkroot / folder.name
                if checkpoint.exists():
                    source = checkpoint / "samples.json"
                    if digest(source) != (checkpoint / "samples.sha256").read_text().strip():
                        raise ValueError("Invalid maintenance checkpoint")
                    shutil.copytree(checkpoint, folder)
                    results.extend(json.loads(source.read_text()))
                    table(self.out / "maintenance.csv", results)
                    continue
                folder.mkdir()
                first = len(results)
                with tempfile.TemporaryDirectory(dir=self.tmp) as t:
                    w = Path(t)
                    written = w / "written"

                    def timed(op, fn):
                        start = time.perf_counter()
                        fn()
                        results.append({"layout": mode, "operation": op, "round": round_id, "phase": "warmup" if round_id < 5 else "measured",
                                        "seconds": time.perf_counter() - start,
                                        "rows": j.rows, "points": j.rows * 5})

                    def write_verified():
                        self.call(PRIVATE_FILES, "write", mode, written, j.rows, 50, "synthetic", "rle", 1)
                        self.call(PRIVATE_FILES, "verify-installed", mode, written, j.rows, 50, "synthetic", "rle", 1)
                    timed("durable_write", write_verified)
                    files = sorted(written.glob("*.tsfile"))
                    sizes = {p.name: p.stat().st_size for p in files}
                    save(folder / "written-bytes.json", sizes)
                    # Re-encode the exact same deterministic stream to ordinary files before conversion.
                    plain = w / "plain"
                    if mode == "Plain":
                        plain = written
                    else:
                        self.call(PRIVATE_FILES, "generate", mode, plain, j.rows, 50, "synthetic", "rle", 1)
                    converted = w / "converted"
                    converted.mkdir()
                    timed("conversion", lambda: self.batch([("convert", mode, p, converted / p.name) for p in sorted(plain.glob("*.tsfile"))], folder))
                    timed("compaction", lambda: self.call(PRIVATE_FILES, "compact", mode, written, w / "compacted.tsfile"))
                    self.call(PRIVATE_FILES, "verify-installed", mode, w / "compacted.tsfile", j.rows, 50, "synthetic", "rle", 1)
                    seconds = self.interrupted_recovery(mode, w, folder, plain, j.rows)
                    results.append({"layout": mode, "operation": "recovery", "round": round_id, "phase": "warmup" if round_id < 5 else "measured",
                                    "seconds": seconds, "rows": j.rows, "points": j.rows * 5})
                    if mode != "Plain":
                        timed("rewrap", lambda: self.batch([("rewrap", mode, p) for p in files], folder))
                    table(self.out / "maintenance.csv", results)
                    save(folder / "samples.json", results[first:])
                    (folder / "samples.sha256").write_text(digest(folder / "samples.json") + "\n")
                    with tempfile.TemporaryDirectory(dir=checkroot) as cp:
                        staged = Path(cp) / "evidence"
                        shutil.copytree(folder, staged)
                        staged.rename(checkpoint)

    def faults(self):
        qt5 = self.args.data / "generated-paper-v3/qt5"
        outcomes = []
        audit = self.tmp / "audit"
        audit.mkdir()
        self.env.update(PAPER_NONCE_AUDIT=str(audit), PAPER_AUDIT_SALT=secrets.token_hex(32))
        for mode in ("Plain", "Page", "Adaptive"):
            folder = self.out / mode
            folder.mkdir()
            with tempfile.TemporaryDirectory(dir=self.tmp) as t:
                rt, port, url = self.runtime(Path(t))
                self.change_lib(rt, self.dist)
                env = dict(self.env, IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES=str(mode != "Plain").lower(),
                           IOTDB_AUTHENTICATED_TSFILE_SEGMENT_LAYOUT="ADAPTIVE" if mode == "Adaptive" else "FORCE_WHOLE_PAGE")
                with cluster(rt, port, folder, mode, env):
                    self.call("paper.bench.PaperJdbc", "setup", url, qt5 / "setup.sql", log=folder / "setup.log")
                    self.call("paper.bench.PaperJdbc", "qt5", url, qt5 / "query.sql", qt5 / "expected.csv", log=folder / "check.log")
                    outcomes.append({"group": "query", "case": mode + "/QT5", "failures": 0, "total": 1})
                    if mode != "Plain":
                        self.setup(url, ["CREATE DATABASE root.fault",
                                         "CREATE TIMESERIES root.fault.good.x WITH DATATYPE=INT32, ENCODING=RLE",
                                         "CREATE TIMESERIES root.fault.bad.x WITH DATATYPE=INT32, ENCODING=RLE",
                                         "INSERT INTO root.fault.good(time,x) VALUES(1001,17)", "FLUSH",
                                         "INSERT INTO root.fault.bad(time,x) VALUES(1002,19)", "FLUSH"], folder)
                if mode != "Plain":
                    resident = list((rt / "data/datanode/data").rglob("*.tsfile"))
                    self.batch([("damage-private-fixture", mode, p) for p in resident], folder)
                    if (folder / "files.log").read_text().count("DAMAGED_PRIVATE_FIXTURE") != 1:
                        raise AssertionError("Expected one private corrupted file")
                    check = folder / "scope.tsv"
                    check.write_text("scope\tSELECT x FROM root.fault.good\n")
                    with cluster(rt, port, folder, mode, env):
                        self.call("paper.bench.PaperJdbc", "scope", url, check, folder / "scope.jsonl", self.args.timeout)
                        sample = read_jsonl(folder / "scope.jsonl")[0]
                        if sample["status"] != "ok" or sample["values"] != [["1001", "17"]]:
                            raise AssertionError("Incorrect result for an unaffected device")
                        self.call("paper.bench.PaperJdbc", "reject-corrupt", url, log=folder / "required.log")
                    outcomes.extend({"group": g, "case": mode + "/" + c, "failures": 0, "total": 1}
                                    for g, c in [("scoped", "unopened file"), ("integrity", "required file")])
        self.call("paper.bench.SuiteChecks", "run", self.out / "scenarios.csv", log=self.out / "faults.log",
                  props=[f"-Dconfidential.lifecycle.failpoints.output={self.out/'failpoints.csv'}",
                         f"-Dconfidential.lifecycle.stress.output={self.out/'nonce-history.csv'}",
                         "-Dconfidential.lifecycle.stress.cycles=1000"])
        observed = set()
        total = 0
        for path in audit.glob("*.tokens"):
            for token in path.read_text().splitlines():
                if len(token) != 64:
                    raise ValueError("Invalid nonce audit record")
                total += 1
                observed.add(token)
        if not total:
            raise ValueError("Missing encryption history")
        outcomes.append({"group": "repeated_key_nonce", "case": "private nodes and JUnit histories", "failures": total - len(observed), "total": total})
        rows = list(csv.reader((self.out / "failpoints.csv").read_text().splitlines()))
        if len(rows) != 12:
            raise AssertionError("missing failpoint results")
        for r in rows:
            outcomes.append({"group": "recovery", "case": r[0], "failures": int(r[1] != r[2] or r[10] != "true"), "total": 1})
            outcomes.append({"group": "nonce_in_recovered_file", "case": r[0], "failures": int(r[8]), "total": int(r[7])})
        with (self.out / "scenarios.csv").open() as f:
            for r in csv.DictReader(f):
                if r["scenario"].startswith(("testEveryStable", "testRepeatedAppend")):
                    continue
                outcomes.append({"group": "integrity", "case": r["scenario"], "failures": int(r["passed"] != "true"), "total": 1})
        table(self.out / "outcomes.csv", outcomes)


def run(args):
    preflight(args)
    matrix = selected_jobs(args)
    datasets = {j.dataset for j in matrix}
    metadata = json.loads((args.tools / "build.json").read_text())
    for name, value in metadata["sources"].items():
        if digest(ROOT / name) != value:
            raise ValueError(f"Rebuild tools after source change: {name}")
    for prefix, key in (("classes", "compiled_classes"), ("dist/lib", "instrumented_jars")):
        if any(digest(args.tools / prefix / p) != v for p, v in metadata[key].items()):
            raise ValueError(f"Local build changed under {prefix}")
    if digest(args.tools / "probe.jar") != metadata["probe_sha256"]:
        raise ValueError("Instrumentation agent changed since build")
    current = {p.name: digest(p) for p in sorted((args.dist / "lib").glob("*.jar"))}
    if metadata["distribution"] != str(args.dist) or current != metadata["jars"]:
        raise ValueError("Selected distribution differs from compiled suite")
    args.output.mkdir(parents=True, exist_ok=True)
    args.scratch.mkdir(parents=True, exist_ok=True)
    with (args.output / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        identity = {"tools": digest(args.tools / "build.json"), "timeout_seconds": args.timeout, "diagnostic_timeout_seconds": args.diag_timeout, "matrix": plan(matrix),
                    "formal_manifest": digest(args.formal / "manifest.tsv") if "formal" in datasets else None, "data_root": str(args.data),
                    "real_manifest": digest(HERE.parent / "paper_dataset_manifest.json"),
                    "qt5": {p.name: digest(p) for p in (args.data / "generated-paper-v3/qt5").iterdir() if p.is_file()} if "faults" in datasets else {},
                    "warmups": getattr(args, "warmups", 5), "measurements": getattr(args, "measurements", 15),
                    "java": subprocess.run(["java", "-version"], capture_output=True, text=True).stderr,
                    "host": os.uname().nodename, "kernel": os.uname().release,
                    "cpu": next((s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines() if s.startswith("model name")), "unknown"),
                    "datanode_memory": "2G", "confignode_memory": "1G", "jvm_active_processors": 4,
                    "layout_order_seed": 20261204, "query_timeout_limit": 3}
        manifest = args.output / "execution.json"
        if manifest.exists():
            if json.loads(manifest.read_text()) != json.loads(json.dumps(identity)):
                raise ValueError("Run identity changed. Choose a new output directory.")
        elif any(p.name != ".lock" for p in args.output.iterdir()):
            raise ValueError("Expected an empty output directory")
        else:
            save(manifest, identity)
        failures = {}
        for j in matrix:
            if j.name == "qt1" and "qt4" in failures:
                failures[j.name] = "QT4 file preparation did not complete"
                continue
            dest = args.output / j.name
            if (dest / "complete.json").is_file():
                receipt = json.loads((dest / "complete.json").read_text())
                if not receipt["evidence"] or any(digest(dest / k) != v for k, v in receipt["evidence"].items()):
                    raise ValueError(f"Evidence changed in {dest}")
                continue
            if dest.exists():
                raise ValueError(f"Unexpected pre-existing job directory {dest}")
            staging = Path(tempfile.mkdtemp(prefix=j.name + ".", dir=args.output))
            try:
                with tempfile.TemporaryDirectory(prefix=j.name + ".", dir=args.scratch) as work:
                    print(f"Starting {j.name}, evidence {staging}", flush=True)
                    start = time.monotonic()
                    Runner(args, staging, Path(work)).measure(j, args.output)
                    scratch_tables = collections.defaultdict(list)
                    if j.dataset == "formal":
                        selective(args.output, j, scratch_tables, staging)
                    elif j.layouts:
                        regular(args.output, j, scratch_tables, staging,
                                warmups=identity["warmups"], measurements=identity["measurements"])
                    evidence = {str(p.relative_to(staging)): digest(p) for p in staging.rglob("*")
                                if p.is_file() and p.suffix in {".csv", ".tsv", ".json", ".jsonl"}}
                    save(staging / "complete.json", {"seconds": time.monotonic() - start, "evidence": evidence})
                    staging.rename(dest)
            except Exception as exc:
                failures[j.name] = f"{type(exc).__name__}: {exc}"
                save(staging / "failure.json", {"error": failures[j.name]})
                print(f"{j.name} failed: {exc}, evidence {staging}", file=sys.stderr, flush=True)
                if isinstance(exc, OSError) and exc.errno == 28:
                    break
        save(args.output / "failures.json", failures)
        if failures:
            raise RuntimeError("Incomplete run. See failures.json and per-job logs")
        summarize(args.output, matrix)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["plan", "estimate", "check", "build", "prepare-inputs", "run", "summarize"])
    for name, default in [("dist", DIST), ("data", DATA), ("formal", FORMAL), ("m2", Path.home() / ".m2/repository"),
                          ("tools", ROOT / "results/paper-suite-tools"), ("scratch", None), ("output", None)]:
        parser.add_argument("--" + name, type=Path, default=default)
    parser.add_argument("--port", type=int, default=18730)
    parser.add_argument("--diag-timeout", type=int, default=600, help="Timeout for untimed instrumentation passes")
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument("--hc-cases", nargs="+", choices=list(HC_CASES),
                        help="Run only these HC cases, with four modes in forward/reverse blocks")
    args = parser.parse_args()
    for k, v in vars(args).items():
        if isinstance(v, Path):
            setattr(args, k, v.expanduser().resolve())
    if min(args.timeout, args.diag_timeout) < 1:
        parser.error("--timeout must be positive")
    if args.command == "estimate":
        if args.hc_cases:
            count = len(selected_jobs(args)) * len(HC_PROFILES) * 2
            print(json.dumps({"jobs": len(selected_jobs(args)), "timing_blocks": count,
                              "warmups": 5 * count, "timed_query_samples": 15 * count}, indent=2))
        else:
            print(json.dumps(estimate(), indent=2))
        return
    if args.command == "plan":
        print(json.dumps(plan(selected_jobs(args)), indent=2))
        return
    if args.command == "check":
        preflight(args)
        return
    if args.command == "build":
        preflight(args, tools_only=True)
        build(args.dist, args.tools, args.m2)
        return
    if args.command == "prepare-inputs":
        # Explicit preparation for a new workspace; no stored experiment results are imported.
        for target, cmd, expected in (
            (args.formal, ["java", "-Xmx2g", "-cp", os.pathsep.join(map(str, [args.tools / "classes", args.dist / "lib/*"])),
                           "FormalQt4Data"], ["manifest.tsv", "queries.tsv", "repetition.tsv"]),
                (args.data / "generated-paper-v3/qt5", [sys.executable, HERE / "generate_qt5.py"], ["setup.sql", "query.sql", "expected.csv"])):
            if target.exists():
                if not all((target / f).is_file() for f in expected):
                    raise ValueError(f"Incomplete input: {target}")
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=target.parent) as temp:
                staging = Path(temp) / "data"
                subprocess.run([*cmd, staging], check=True)
                staging.rename(target)
        return
    if args.output is None:
        parser.error("--output required")
    if args.command == "summarize":
        summarize(args.output, selected_jobs(args))
        return
    if args.scratch is None:
        parser.error("--scratch required for temporary runtime storage")
    run(args)


if __name__ == "__main__":
    main()
