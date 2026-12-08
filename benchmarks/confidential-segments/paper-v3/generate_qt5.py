"""Generate a non-aligned IoTDB input, deletions, and expected QT5 rows."""
import csv
import sqlite3
import sys
from pathlib import Path

directory = Path(sys.argv[1])
directory.mkdir(exist_ok=False)
device = 'root.qt5.d'
start = 1000000000003
db = sqlite3.connect(':memory:')
db.execute('create table points(t integer primary key, v1 real, v2 real)')
with (directory / 'setup.sql').open('x') as out:
    print('CREATE DATABASE root.qt5;', file=out)
    for name in ('v1', 'v2'):
        print(f'CREATE TIMESERIES {device}.{name} WITH DATATYPE=FLOAT, ENCODING=RLE;', file=out)
    for i in range(1536):
        t = start + i * 1000
        values = [i // 13 if i % 3 != 1 else None, -(i // 17) if i % 4 != 2 else None]
        names = [name for name, value in zip(('v1', 'v2'), values) if value is not None]
        if names:
            vals = [str(x) for x in values if x is not None]
            print(f'INSERT INTO {device}(time,{",".join(names)}) VALUES({t},{",".join(vals)});', file=out)
            db.execute('insert into points values(?,?,?)', (t, *values))
    print('FLUSH;', file=out)
    for name, first, last in [('v1', 213, 419), ('v2', 377, 541)]:
        lo, hi = start + 1000 * first, start + 1000 * last
        print(f'DELETE FROM {device}.{name} WHERE time >= {lo} AND time <= {hi};', file=out)
        db.execute(f'update points set {name}=null where t between ? and ?', (lo, hi))
rows = list(db.execute('select * from points where v1 is not null or v2 is not null order by t'))
expected = []
for i in range(1536):
    a = None if i % 3 == 1 or 213 <= i <= 419 else i // 13
    b = None if i % 4 == 2 or 377 <= i <= 541 else -(i // 17)
    if a is not None or b is not None:
        expected.append((start + i * 1000, a, b))
if rows != expected:
    raise ValueError('reference mismatch')
with (directory / 'expected.csv').open('x', newline='') as out:
    writer = csv.writer(out)
    writer.writerow(['Time', 'v1', 'v2'])
    writer.writerows(expected)
(directory / 'query.sql').write_text(f'SELECT v1,v2 FROM {device} ORDER BY TIME ASC;\n')
print(f'PASS QT5 rows={len(rows)} with_one_missing={sum(a is None or b is None for _,a,b in rows)}')
