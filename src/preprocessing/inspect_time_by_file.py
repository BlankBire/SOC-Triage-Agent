from pathlib import Path
from collections import Counter
import csv

ROOT_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT_DIR / "data" / "processed"

for path in sorted(DATA_DIR.glob("Thursday*_clean.csv")):
    print("\n" + "=" * 60)
    print(path.name)

    hours = Counter()

    with path.open(
        encoding="utf-8-sig", newline=""
    ) as file:
        reader = csv.DictReader(file)

        for row in reader:
            timestamp = row["Timestamp"].strip()
            clock = timestamp.split()[1]
            hour = int(clock.split(":")[0])

            hours[hour] += 1

    print("\nHour distribution:")

    for hour, count in sorted(hours.items()):
        print(f"  Hour {hour:02d}: {count:,}")
