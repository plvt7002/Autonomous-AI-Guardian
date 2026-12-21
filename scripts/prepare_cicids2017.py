#!/usr/bin/env bash
"""Preprocessing script for CIC-IDS2017 & synthetic network telemetry datasets."""

import argparse
import sys
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from aegis.config.logging import setup_logging
from aegis.config.settings import get_settings
from aegis.detection.preprocessing import CICIDSPreprocessor, generate_synthetic_cicids_dataframe


def main():
    parser = argparse.ArgumentParser(description="Prepare and preprocess CIC-IDS2017 dataset for AEGIS.")
    parser.add_argument("--raw-dir", type=str, default=None, help="Directory containing raw CSV files")
    parser.add_argument("--processed-dir", type=str, default=None, help="Output directory for processed Parquet files")
    parser.add_argument("--sample-fraction", type=float, default=None, help="Optional downsampling fraction (e.g. 0.2)")
    parser.add_argument("--synthetic-samples", type=int, default=5000, help="Number of synthetic samples if raw CSVs not found")
    args = parser.parse_args()

    setup_logging()
    settings = get_settings()

    raw_dir = args.raw_dir or settings.DATA_RAW_DIR
    processed_dir = args.processed_dir or settings.DATA_PROCESSED_DIR

    print(f"🛡️ AEGIS Dataset Preprocessor — Input: {raw_dir} | Output: {processed_dir}")

    preprocessor = CICIDSPreprocessor(raw_dir=raw_dir, processed_dir=processed_dir)
    csv_files = preprocessor.discover_raw_files()

    if csv_files:
        print(f"📂 Found {len(csv_files)} raw CSV files. Loading and combining...")
        df_raw = preprocessor.load_and_combine_csvs(sample_fraction=args.sample_fraction)
    else:
        print(f"⚠️ No CSV files found in '{raw_dir}'. Generating {args.synthetic_samples} synthetic network flow records...")
        df_raw = generate_synthetic_cicids_dataframe(n_samples=args.synthetic_samples)

    print("🧹 Cleaning data, normalizing labels, and removing infinities/NaNs...")
    df_clean = preprocessor.clean_dataframe(df_raw)

    print("✂️ Extracting features, labels, and metadata...")
    X, y, metadata = preprocessor.extract_features_and_labels(df_clean, drop_constants=True)
    print(f"   Features shape: {X.shape} ({len(X.columns)} features)")
    print(f"   Label distribution:\n{y.value_counts()}")

    print("📦 Creating stratified train, validation, and test splits (with benign-only subsets)...")
    splits = preprocessor.prepare_splits(X, y, test_size=0.20, val_size=0.10)

    print("💾 Saving processed Parquet dataset splits...")
    preprocessor.save_processed(splits, output_prefix="cicids2017")
    print(f"✅ Dataset preparation complete! Processed files stored in '{processed_dir}'.")


if __name__ == "__main__":
    main()
