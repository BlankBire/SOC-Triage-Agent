from pathlib import Path
import pandas as pd


ROOT_DIR = Path(__file__).resolve().parents[2]

RAW_DIR = ROOT_DIR / "data" / "raw" / "flows"
OUTPUT_DIR = ROOT_DIR / "data" / "processed"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def clean_file(file_path):
    print(f"\nProcessing: {file_path.name}")

    df = pd.read_csv(
        file_path,
        encoding="cp1252",
        low_memory=False
    )

    df.columns = df.columns.str.strip()

    original_count = len(df)

    # Loại bỏ những dòng trống hoàn toàn
    df = df.dropna(how="all").copy()

    # Chuẩn hóa khoảng trắng trong nhãn
    df["Label"] = df["Label"].astype("string").str.strip()

    cleaned_count = len(df)

    print(f"Original records : {original_count:,}")
    print(f"Removed records  : {original_count - cleaned_count:,}")
    print(f"Cleaned records  : {cleaned_count:,}")

    print("\nLabel distribution:")
    print(df["Label"].value_counts(dropna=False))

    output_path = OUTPUT_DIR / (
        file_path.stem + "_clean.csv"
    )

    df.to_csv(
        output_path,
        index=False,
        encoding="utf-8"
    )

    print(f"\nSaved to: {output_path}")

    return original_count, cleaned_count


def main():
    files = sorted(RAW_DIR.glob("Thursday*.csv"))

    if not files:
        raise FileNotFoundError("No input CSV files found.")

    total_original = 0
    total_cleaned = 0

    for file_path in files:
        original, cleaned = clean_file(file_path)
        total_original += original
        total_cleaned += cleaned

    print("\n" + "=" * 60)
    print("PREPROCESSING SUMMARY")
    print("=" * 60)

    print(f"Total original : {total_original:,}")
    print(f"Total removed  : {total_original - total_cleaned:,}")
    print(f"Total cleaned  : {total_cleaned:,}")


if __name__ == "__main__":
    main()
