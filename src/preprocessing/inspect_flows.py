from pathlib import Path
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT_DIR / "data" / "processed"

REQUIRED_COLUMNS = [
    "Flow ID",
    "Source IP",
    "Source Port",
    "Destination IP",
    "Destination Port",
    "Protocol",
    "Timestamp",
    "Flow Duration",
    "Label"
]


def inspect_file(file_path):
    print("\n" + "=" * 70)
    print("FILE:", file_path.name)

    df = pd.read_csv(
        file_path,
        usecols=REQUIRED_COLUMNS,
        low_memory=False
    )

    print("\n1. Dataset shape:")
    print(df.shape)

    print("\n2. Data types:")
    print(df.dtypes)

    print("\n3. Missing values:")
    print(df.isna().sum())

    print("\n4. Timestamp samples:")
    print(df["Timestamp"].head(10).to_string(index=False))

    print("\n5. Protocol distribution:")
    print(df["Protocol"].value_counts(dropna=False))

    print("\n6. Flow duration statistics:")
    print(df["Flow Duration"].describe())

    print("\n7. Duplicate Flow IDs:")
    print(df["Flow ID"].duplicated().sum())

    print("\n8. Label distribution:")
    print(df["Label"].value_counts(dropna=False))


def main():
    files = sorted(DATA_DIR.glob("*_clean.csv"))

    if not files:
        raise FileNotFoundError("No cleaned CSV files found.")

    for file_path in files:
        inspect_file(file_path)


if __name__ == "__main__":
    main()
