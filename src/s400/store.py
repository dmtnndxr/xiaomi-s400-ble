import csv
from pathlib import Path


def append_csv(path, columns, rows, key):
    """Append rows not already present (by key columns). Returns the new rows."""
    path = Path(path)
    seen = set()
    if path.exists():
        with path.open() as f:
            seen = {tuple(r[k] for k in key) for r in csv.DictReader(f)}
    new = [r for r in rows if tuple(str(r[k]) for k in key) not in seen]
    if new:
        path.parent.mkdir(parents=True, exist_ok=True)
        first = not path.exists()
        with path.open("a", newline="") as f:
            w = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
            if first:
                w.writeheader()
            w.writerows(new)
    return new


def max_value(path, column):
    path = Path(path)
    if not path.exists():
        return 0
    with path.open() as f:
        return max((int(r[column]) for r in csv.DictReader(f) if r.get(column)), default=0)
