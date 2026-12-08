#!/usr/bin/env python3
"""Run the frozen paper suite shortest-first, retaining its full measurement identity."""
import argparse
import json
import os
from pathlib import Path
import signal
import sys
import time

SUITE_DIR = Path(__file__).resolve().parent / "paper-v3"
sys.path.insert(0, str(SUITE_DIR))
import paper_suite as suite


def duration(job, histories):
    for root in reversed(histories):
        receipt = root / job.name / "complete.json"
        if receipt.is_file():
            seconds = json.loads(receipt.read_text())["seconds"]
            if seconds <= 0:
                raise ValueError(f"Invalid elapsed time: {receipt}")
            return seconds, str(receipt)
    minutes = {
        "real-WF": 8, "real-AMPds": 20, "real-SG": 20,
        "real-LR": 120, "real-CM": 35,
        "qt4": 8, "qt1": 30, "correctness": 5,
        "delta-expression": 30, "lifecycle": 2400,
    }
    if job.name in minutes:
        value = minutes[job.name]
    elif job.dataset == "encoding":
        value = 12 if job.codec != "dictionary" else 14
    elif job.dataset == "scale-auth":
        value = 4 + job.rows / 20_000_000
    elif job.dataset == "synthetic":
        # Result-consuming QT3 reaches the 60-second limit at the larger scales.
        # Mixed-throughput groups repeat that work in another 20 batches.
        value = 4 + job.rows / 10_000_000 + min(60, job.rows / 1_000_000) * 21 * 3 / 60
        if any(figure == "fig8" for cells in job.layouts.values() for figure, _ in cells):
            value += 90
        if job.name == "synthetic-100000000-50":
            value += 40
    else:
        raise ValueError(f"No duration estimate for {job.name}")
    return value * 60, "estimate (not a measured result)"


def ordered_jobs(jobs, histories):
    estimates = {j.name: duration(j, histories) for j in jobs}
    pending = {j.name: j for j in jobs}
    result = []
    while pending:
        ready = [j for j in pending.values() if j.name != "qt1" or "qt4" not in pending]
        job = min(ready, key=lambda j: (estimates[j.name][0], j.name))
        result.append(job)
        del pending[job.name]
    return result, estimates


def original_worker(pid, output):
    try:
        command = Path(f"/proc/{pid}/cmdline").read_bytes().decode().split("\0")
        return (any(Path(part).name == "paper_suite.py" for part in command if part)
                and "--output" in command
                and command[command.index("--output") + 1] == str(output)
                and os.getpgid(pid) == pid)
    except (FileNotFoundError, ProcessLookupError):
        return False


def handoff(pid, output, job):
    """Keep the active group, then interrupt the old driver before it does more work."""
    if not original_worker(pid, output):
        print("Previous driver is no longer active; resuming completed-group checkpoints.", flush=True)
        return
    print(f"Waiting for current group {job}; existing driver PID {pid} continues running.", flush=True)
    while original_worker(pid, output):
        if ((output / job / "complete.json").is_file()
                or any(output.glob(job + ".*/failure.json"))):
            print(f"Group {job} finished; handing off from PID {pid}.", flush=True)
            os.killpg(pid, signal.SIGINT)
            deadline = time.monotonic() + 120
            while original_worker(pid, output):
                if time.monotonic() >= deadline:
                    raise TimeoutError("Previous driver did not exit; refusing overlapping measurements")
                time.sleep(1)
            return
        time.sleep(1)


def run(args):
    canonical_matrix = suite.plan()
    queue, estimates = ordered_jobs(suite.jobs(), [*args.history, args.output])
    schedule = [{"job": j.name, "estimated_minutes": round(estimates[j.name][0] / 60, 2),
                 "estimate_source": estimates[j.name][1],
                 "depends_on": ["qt4"] if j.name == "qt1" else []} for j in queue]
    if args.dry_run:
        print(json.dumps(schedule, indent=2))
        return
    (args.output.parent / "schedule.json").write_text(json.dumps(schedule, indent=2) + "\n")
    if args.takeover_pid is not None:
        handoff(args.takeover_pid, args.output, args.finish_job)
    pending = [row for row in schedule if not (args.output / row["job"] / "complete.json").is_file()]
    print("Shortest-first pending queue: " + ", ".join(
        f"{row['job']} (~{row['estimated_minutes']} min)" for row in pending), flush=True)
    # Only execution order changes. Keep the original full matrix for identity checks,
    # all original source/JAR hashes, validators, sample counts and final exports.
    original_jobs, original_plan = suite.jobs, suite.plan
    suite.jobs = lambda: queue
    suite.plan = lambda: canonical_matrix
    try:
        suite.run(args)
    finally:
        suite.jobs, suite.plan = original_jobs, original_plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("dist", "tools", "data", "formal", "m2", "output", "scratch"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--history", type=Path, action="append", default=[])
    parser.add_argument("--port", type=int, default=24730)
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument("--diag-timeout", type=int, default=600)
    parser.add_argument("--takeover-pid", type=int)
    parser.add_argument("--finish-job")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if (args.takeover_pid is None) != (args.finish_job is None):
        parser.error("--takeover-pid and --finish-job must be supplied together")
    if args.finish_job is not None and args.finish_job not in {j.name for j in suite.jobs()}:
        parser.error("Unknown --finish-job")
    for key, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, key, value.expanduser().resolve())
    args.history = [p.expanduser().resolve() for p in args.history]
    run(args)


if __name__ == "__main__":
    main()
