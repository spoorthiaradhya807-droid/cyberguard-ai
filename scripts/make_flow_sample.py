"""Make a small flow CSV (under the 5 MB upload limit) from the UNSW-NB15 testing file.

Examples (PowerShell, project folder, venv active):
    python -m scripts.make_flow_sample --attack-share 0.0 --out data/samples/flows_benign.csv
    python -m scripts.make_flow_sample --attack-share 0.9 --out data/samples/flows_attack_heavy.csv

These files are for DEMOS. They are cut from the same test file the model was evaluated on, so
they say nothing new about accuracy. The 'label' columns stay in the file; the analysis ignores them.
"""
import argparse
from pathlib import Path

import numpy as np

from app.ml.dataset import TEST_FILE, DatasetError, load_split


def main() -> int:
    parser = argparse.ArgumentParser(description="Cut a small flow CSV from the UNSW-NB15 testing file.")
    parser.add_argument("--data-dir", default="data/raw/unsw_nb15")
    parser.add_argument("--rows", type=int, default=2000)
    parser.add_argument("--attack-share", type=float, default=0.5, help="0.0 = only normal flows, 1.0 = only attacks")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    if not 0.0 <= args.attack_share <= 1.0 or args.rows < 10:
        parser.error("--attack-share must be between 0 and 1 and --rows at least 10")
    try:
        _, test = load_split(args.data_dir)
    except DatasetError as exc:
        print("FAILED:", exc)
        return 1
    rng = np.random.default_rng(args.seed)
    attacks = test[test["label"] == 1]
    normals = test[test["label"] == 0]
    n_attack = min(round(args.rows * args.attack_share), len(attacks))
    n_normal = min(args.rows - n_attack, len(normals))
    sample = test.loc[np.concatenate([
        rng.choice(attacks.index.to_numpy(), n_attack, replace=False),
        rng.choice(normals.index.to_numpy(), n_normal, replace=False)])]
    sample = sample.sample(frac=1.0, random_state=args.seed)  # shuffle so attacks are not grouped
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    sample.to_csv(out, index=False)
    print(f"Wrote {len(sample)} flows ({n_attack} attack, {n_normal} normal) from {TEST_FILE} to {out} "
          f"({out.stat().st_size / 1e6:.2f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
