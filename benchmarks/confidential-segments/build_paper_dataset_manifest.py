#!/usr/bin/env python3
"""Build or verify the frozen CompressIoTDB paper-dataset identity manifest."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Iterable


DATASETS = {
    "WF": ("sequence/root.air.wf", "unsequence/root.air.wf"),
    "AMPds": ("sequence/root.amp", "unsequence/root.amp"),
    "SG": ("sequence/root.sg",),
    "LR": ("sequence/root.lr", "unsequence/root.lr"),
    "CM": ("sequence/root.cm",),
    "IoT-benchmark-five-sensor": (
        "sequence/root.test_5",
        "unsequence/root.test_5",
    ),
}
INCLUDED_SUFFIXES = (".tsfile", ".tsfile.resource", ".mods")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def selected_files(root: Path) -> Iterable[Path]:
    return sorted(
        path
        for path in root.rglob("*")
        if path.is_file() and path.name.endswith(INCLUDED_SUFFIXES)
    )


def dataset_record(data_root: Path, relative_roots: tuple[str, ...]) -> dict[str, object]:
    roots = tuple(data_root / relative_root for relative_root in relative_roots)
    for root in roots:
        if not root.is_dir():
            raise ValueError(f"missing dataset directory: {root}")
    files = []
    excluded_assets = []
    identity = hashlib.sha256()
    total_bytes = 0
    paths = sorted(path for root in roots for path in selected_files(root))
    for path in paths:
        relative = path.relative_to(data_root).as_posix()
        size = path.stat().st_size
        if path.name.endswith(".tsfile") and size == 0:
            excluded_assets.append(
                {
                    "path": relative,
                    "bytes": 0,
                    "reason": "zero-byte-tsfile-placeholder",
                    "sha256": sha256_file(path),
                }
            )
            continue
        digest = sha256_file(path)
        files.append({"path": relative, "bytes": size, "sha256": digest})
        total_bytes += size
        identity.update(relative.encode("utf-8"))
        identity.update(b"\0")
        identity.update(str(size).encode("ascii"))
        identity.update(b"\0")
        identity.update(bytes.fromhex(digest))
    if not any(str(file["path"]).endswith(".tsfile") for file in files):
        raise ValueError(f"dataset contains no TsFile assets: {relative_roots}")
    return {
        "relative_roots": list(relative_roots),
        "file_count": len(files),
        "bytes": total_bytes,
        "identity_sha256": identity.hexdigest(),
        "files": files,
        "excluded_assets": excluded_assets,
    }


def build_manifest(data_root: Path) -> dict[str, object]:
    records = {
        name: dataset_record(data_root, relative_roots)
        for name, relative_roots in DATASETS.items()
    }
    aggregate = hashlib.sha256()
    for name, record in records.items():
        aggregate.update(name.encode("utf-8"))
        aggregate.update(b"\0")
        aggregate.update(bytes.fromhex(str(record["identity_sha256"])))
    return {
        "schema": "compressiotdb-paper-datasets-v3",
        "source": "paired official-baseline compressed evaluation assets",
        "included_suffixes": list(INCLUDED_SUFFIXES),
        "excluded_transient_suffixes": [".inner", ".inner-compaction.log"],
        "aggregate_identity_sha256": aggregate.hexdigest(),
        "datasets": records,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()

    actual = build_manifest(args.data_root.resolve())
    if args.verify:
        expected = json.loads(args.output.read_text(encoding="utf-8"))
        if actual != expected:
            raise SystemExit("paper dataset manifest mismatch")
        print(
            "paper dataset manifest: PASS; "
            f"identity={actual['aggregate_identity_sha256']}"
        )
        return
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(actual, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        "paper dataset manifest: WRITTEN; "
        f"identity={actual['aggregate_identity_sha256']}"
    )


if __name__ == "__main__":
    main()
