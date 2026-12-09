"""Generate aligned merge inputs and independent row/window expectations for PaperJdbc qt5."""
import argparse
import csv
from pathlib import Path


def generate(directory, rows, overlap, null_every, run_length):
    directory.mkdir(parents=True, exist_ok=False)
    device = "root.merge.d"
    points = {}
    with (directory / "setup.sql").open("w") as sql:
        print("CREATE DATABASE root.merge;", file=sql)
        print(f"CREATE ALIGNED TIMESERIES {device}(v1 INT32 ENCODING=RLE, v2 INT32 ENCODING=RLE);", file=sql)

        def insert(t, values):
            names = [f"v{i + 1}" for i, v in enumerate(values) if v is not None]
            if not names:
                return
            present = [str(v) for v in values if v is not None]
            print(f'INSERT INTO {device}(time,{",".join(names)}) ALIGNED VALUES({t},{",".join(present)});', file=sql)
            old = points.setdefault(t, [None, None])
            for i, value in enumerate(values):
                if value is not None:
                    old[i] = value

        for source in range(2):
            for i in range(rows):
                t = 2 * i
                if source:
                    t += {"disjoint": 2 * rows, "range": 1, "conflict": 0}[overlap]
                value = source * 1000 + i // run_length
                missing = source and null_every and i % null_every == 0
                insert(t, [None if missing else value, -value if i % 5 else None])
            print("FLUSH;", file=sql)

        # Persisted deletion applies to both file versions; later MemChunk writes can replace it.
        lo, hi = rows // 2, rows // 2 + 127
        print(f"DELETE FROM {device}.v1 WHERE time >= {lo} AND time <= {hi};", file=sql)
        for t, values in points.items():
            if lo <= t <= hi:
                values[0] = None
        insert(lo + 2, [9000, None])
        insert(hi + 2, [None, -9000])

    expected = [(t, *v) for t, v in sorted(points.items()) if any(x is not None for x in v)]

    def emit(name, query, values):
        (directory / f"{name}.sql").write_text(query + ";\n")
        with (directory / f"{name}.csv").open("w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["Time", "v1", "v2"])
            writer.writerows(values)

    emit("asc", f"SELECT v1,v2 FROM {device} ORDER BY TIME ASC", expected)
    emit("desc", f"SELECT v1,v2 FROM {device} ORDER BY TIME DESC", reversed(expected))
    emit("page", f"SELECT v1,v2 FROM {device} ORDER BY TIME ASC LIMIT 257 OFFSET 31", expected[31:288])
    emit("filter", f"SELECT v1,v2 FROM {device} WHERE v1 >= 1000 AND v2 < -1000 ORDER BY TIME DESC",
         [r for r in reversed(expected) if r[1] is not None and r[1] >= 1000 and r[2] is not None and r[2] < -1000])
    width = 1024
    end = ((expected[-1][0] // width) + 1) * width
    windows = []
    for start in range(0, end, width):
        selected = [r for r in expected if start <= r[0] < start + width]
        averages = []
        for column in (1, 2):
            values = [r[column] + 1 for r in selected if r[column] is not None]
            averages.append(sum(values) / len(values) if values else None)
        windows.append((start, *averages))
    emit("window", f"SELECT AVG(v1+1),AVG(v2+1) FROM {device} GROUP BY ([0,{end}),{width}ms)", windows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--rows", type=int, default=16384)
    parser.add_argument("--overlap", choices=("disjoint", "range", "conflict"), default="range")
    parser.add_argument("--null-every", type=int, default=3, help="0 disables the second source's v1 NULLs")
    parser.add_argument("--run-length", type=int, default=64)
    args = parser.parse_args()
    if args.rows < 512 or args.null_every < 0 or args.run_length < 1:
        parser.error("rows must be >=512, null-every >=0 and run-length >=1")
    generate(args.directory, args.rows, args.overlap, args.null_every, args.run_length)
