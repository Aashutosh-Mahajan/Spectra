"""Print counts for the monthly source inventory."""

from collections import Counter
from pathlib import Path


def inventory(directory):
    counts = Counter()
    for item in directory.glob("*.py"):
        section = "package" if item.stem == "__init__" else "module"
        counts[section] += 1
    return counts


def report(counts):
    print("Tidewatch field console")
    for kind, total in sorted(counts.items()):
        print(f"{kind:12} {total:4d}")


if __name__ == "__main__":
    report(inventory(Path(__file__).parent.parent / "tidewatch"))
