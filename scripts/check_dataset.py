"""Check that the UNSW-NB15 files are in place and readable.

Usage:  python -m scripts.check_dataset
"""
import sys

from app.ml.dataset import DatasetError, describe, load_split

DATA_DIR = "data/raw/unsw_nb15"


def main() -> None:
    try:
        train, test = load_split(DATA_DIR)
    except DatasetError as exc:
        print(f"PROBLEM: {exc}")
        sys.exit(1)
    for name, df in (("training", train), ("testing", test)):
        info = describe(df)
        print(f"\n{name}: {info['rows']} rows, {info['columns']} columns, "
              f"attack share {info['attack_share']}, missing cells {info['missing_cells']}")
        for cat, count in info.get("categories", {}).items():
            print(f"    {cat:<16}{count}")
    print("\nColumns:", ", ".join(train.columns))
    print("\nDataset OK")


if __name__ == "__main__":
    main()
