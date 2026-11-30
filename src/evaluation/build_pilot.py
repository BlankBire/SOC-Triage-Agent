import csv
import random
from pathlib import Path
from collections import Counter

ROOT_DIR = Path(__file__).resolve().parents[2]

DATA_DIR = ROOT_DIR / "data/ground_truth"

INPUT_PATH = DATA_DIR / "annotation_dataset.csv"
OUTPUT_PATH = DATA_DIR / "pilot_annotation.csv"

RANDOM_SEED = 42

QUOTAS = {
    ("BENIGN", 1): 3,
    ("BENIGN", 2): 3,
    ("BENIGN", 3): 4,
    ("Web Attack – XSS", None): 4,
    ("Web Attack – Sql Injection", None): 3,
    ("Infiltration", None): 2,
    ("Web Attack – Brute Force", None): 1
}


def main():
    rng = random.Random(RANDOM_SEED)

    if OUTPUT_PATH.exists():
        raise FileExistsError(OUTPUT_PATH)

    with INPUT_PATH.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:

        reader = csv.DictReader(file)
        rows = list(reader)
        fields = reader.fieldnames

    selected = []

    for (label, severity), quota in QUOTAS.items():

        pool = [
            row for row in rows
            if row["reference_label"] == label
            and (
                severity is None
                or int(row["severity"]) == severity
            )
        ]

        if len(pool) < quota:
            raise ValueError(
                f"Insufficient samples: "
                f"{label}, severity={severity}"
            )

        chosen = rng.sample(pool, quota)
        selected.extend(chosen)

        print(
            f"{label} | Severity: {severity} "
            f"| Selected: {len(chosen)}"
        )

    rng.shuffle(selected)

    # Hide reference information during initial review
    hidden_fields = {
        "reference_label",
        "match_status",
        "candidate_count",
        "severity"
    }

    output_fields = [
        field for field in fields
        if field not in hidden_fields
    ]

    with OUTPUT_PATH.open(
        "w",
        encoding="utf-8-sig",
        newline=""
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=output_fields,
            extrasaction="ignore"
        )

        writer.writeheader()
        writer.writerows(selected)

    print("\n" + "=" * 60)
    print("PILOT ANNOTATION SUMMARY")
    print("=" * 60)

    print(f"Selected records: {len(selected)}")

    print(
        f"Unique flow IDs: "
        f"{len({r['flow_id'] for r in selected})}"
    )

    print("\nReference label distribution:")

    counts = Counter(
        row["reference_label"]
        for row in selected
    )

    for label, count in counts.items():
        print(f"  {label}: {count}")

    print(f"\nOutput: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
