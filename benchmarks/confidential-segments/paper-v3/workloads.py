"""Third-draft workloads. A job owns one corpus and one private single-node runtime."""
from dataclasses import dataclass, field
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
CATALOG = json.loads((HERE.parent / "paper_queries.json").read_text())
REAL = {"WF": "root.air.wf", "AMPds": "root.amp", "SG": "root.sg", "LR": "root.lr", "CM": "root.cm"}
START = 1000000000003
MAIN = "root.paper.d"
NORMAL = ("Uncompressed", "IoTDB", "Plain")
AUTH = ("Plain", "Page", "Adaptive")
HC_PROFILES = ("IoTDB-NoLate", "IoTDB", "NoLate", "Plain")
HC_CASES = {"Q2": ("real-WF", "Q2"), "Q8": ("real-LR", "Q8"),
            "Q9": ("real-CM", "Q9"), "variance50": ("synthetic-100000000-50", "variance"),
            "variance90": ("synthetic-100000000-90", "variance")}


@dataclass
class Job:
    name: str
    dataset: str
    rows: int = 0
    repeat: int = 50
    queries: dict = field(default_factory=dict)
    layouts: dict = field(default_factory=dict)
    codec: str = "rle"
    parameter: int = 1

    def add(self, figure, profiles, queries):
        for profile in profiles:
            self.layouts.setdefault(profile, [])
            for key, sql in queries.items():
                if key in self.queries and self.queries[key] != sql:
                    raise ValueError(f"{self.name}: inconsistent SQL for {key}")
                self.queries[key] = sql
                entry = (figure, key)
                if entry not in self.layouts[profile]:
                    self.layouts[profile].append(entry)


def window(start, length):
    return f"time >= {START + 1000 * start} AND time < {START + 1000 * (start + length)}"


def avg(expression="v{}"):
    return ", ".join("AVG(" + expression.format(i) + ")" for i in range(1, 6))


def synthetic(rows):
    where = " AND ".join(f"v{i} < 10000" for i in range(1, 6))
    return {"QT1": f"SELECT {avg()} FROM {MAIN} WHERE {window(rows // 3 + 17, rows // 10)}",
            "QT2": f"SELECT {avg()} FROM {MAIN} WHERE {where}",
            "QT3": f"SELECT {', '.join('v'+str(i)+' + 1' for i in range(1,6))} FROM {MAIN} WHERE {where}"}


def jobs():
    result = []
    for dataset in REAL:
        j = Job("real-" + dataset, dataset)
        sql = {q["id"]: q["sql"] for q in CATALOG["real_queries"] if q["dataset"] == dataset}
        j.add("fig7a", ("Uncompressed", *HC_PROFILES), sql)
        j.add("fig7b", (*AUTH, "IoTDB-Page"), sql)
        j.add("fig16a", ("Uncompressed", "Light", "Plain"), {})
        j.add("fig16b", ("Plain", "Page", "SmallPage", "Adaptive"), {})
        result.append(j)
    for n in (10**5, 10**6, 10**7, 10**8, 2 * 10**8, 5 * 10**8, 7 * 10**8, 10**9):
        for rate in ((10, 30, 50, 70, 90) if n == 10**8 else (50,)):
            j = Job(f"synthetic-{n}-{rate}", "synthetic", n, rate)
            sql = synthetic(n)
            if rate == 50:
                j.add("fig9" if n in (10**5, 10**6, 10**7, 10**8, 10**9) else "table4", NORMAL, sql)
                if n == 10**9:
                    j.add("table4", NORMAL, sql)
                if n in (10**6, 10**7, 10**8, 10**9):
                    a = Job(f"auth-scale-{n}", "scale-auth", n)
                    length = n // 1000
                    # A separate 1%-positive column, exactly ten hits per thousand rows.
                    a.add("fig10", AUTH, {
                        "scale_QT1": f"SELECT {avg('v{} + 1')} FROM {MAIN} WHERE {window(3127, 8192)}",
                        "scale_QT4": f"SELECT v2,v3,v4 FROM {MAIN} WHERE {window(n//2,length)} AND hit > 0"})
                    result.append(a)
            if n == 10**8:
                j.add("fig8", (*NORMAL, "NoLate"), sql)
                j.add("fig12b", NORMAL, {"variance": f"SELECT VARIANCE(v1), VARIANCE(v2), VARIANCE(v3), VARIANCE(v4), VARIANCE(v5) FROM {MAIN}"})
                j.add("table5", ("IoTDB", "Plain"), {"variance": j.queries["variance"]})
                if rate == 50:
                    j.add("fig12a", ("Plain", "NoHint"), sql)
                    j.add("fig11", NORMAL, {f"selectivity_{p}": f"SELECT {avg()} FROM {MAIN} WHERE {window(3127,n*p//1000)}"
                                                 for p in (1, 100, 200, 300, 400, 500, 600, 700, 800, 900)})
            result.append(j)
    j = Job("delta-expression", "synthetic", 10**8, codec="delta")
    j.add("sec6.4", NORMAL, {"expression": f"SELECT {avg('v{} + 7')} FROM {MAIN}"})
    result.append(j)
    for codec, parameters in (("rle", (4, 32, 256)), ("dictionary", (4, 64, 1024)), ("delta", (0, 1, 127))):
        for parameter in parameters:
            j = Job(f"granularity-{codec}-{parameter}", "encoding", 1_000_000, codec=codec, parameter=parameter)
            # Held-out offsets; no query samples are used to train the writer's existing cost model.
            start = 32768 + (parameter if codec == "delta" else 19)
            pred = "label = 'w0'" if codec == "dictionary" else "v1 >= 0"
            measure = "COUNT(label)" if codec == "dictionary" else "SUM(v1 + 1)"
            cases = {key: f"SELECT {measure} FROM {MAIN} WHERE {window(first,length)} AND {pred}"
                     for key, first, length in (("range", start, 512), ("full", 0, j.rows))}
            j.add("fig15", ("Plain", "Page", "IoTDB-SmallPage256", "IoTDB-SmallPage1024", "IoTDB-SmallPage16384", "Fixed256", "Fixed1024", "Fixed16384", "Adaptive"), cases)
            result.append(j)
    result.extend([Job("qt4", "formal"), Job("qt1", "formal"), Job("lifecycle", "maintenance", 10**8),
                   Job("correctness", "faults")])
    return result


def hc_jobs(cases):
    catalog = {j.name: j for j in jobs()}
    result = []
    for case in dict.fromkeys(cases):
        name, query = HC_CASES[case]
        source = catalog[name]
        job = Job("hc-" + case, source.dataset, source.rows, source.repeat)
        job.add("hc", HC_PROFILES, {query: source.queries[query]})
        result.append(job)
    return result
