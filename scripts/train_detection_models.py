#!/usr/bin/env python3
"""Model training and empirical evaluation script for AEGIS Supervised & Behavioral Anomaly models.

Supports:
1. Baseline Stratified Evaluation
2. Stronger Unseen-Attack Family Holdout Evaluation
Records provenance metadata and dataset source directly into evaluation artifacts.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, Any, Tuple
import numpy as np
import pandas as pd

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from aegis.config.logging import setup_logging
from aegis.config.settings import get_settings
from aegis.detection.anomaly import AnomalyDetectionEngine
from aegis.detection.metrics import evaluate_anomaly_detector, evaluate_supervised_classifier
from aegis.detection.preprocessing import CICIDSPreprocessor, generate_synthetic_cicids_dataframe
from aegis.detection.supervised import SupervisedAttackClassifier


def load_or_generate_dataset(processed_dir: Path, raw_dir: Path, bounded: bool = True) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    """Load processed Parquet files or generate dataset from raw CSVs (bounded or full) or synthetic generator."""
    train_x_file = processed_dir / "cicids2017_X_train.parquet"
    preprocessor = CICIDSPreprocessor(raw_dir=str(raw_dir), processed_dir=str(processed_dir))
    csv_files = preprocessor.discover_raw_files()

    if bounded and csv_files:
        print(f"📂 Found {len(csv_files)} CSV files in '{raw_dir}'. Extracting bounded real CIC-IDS2017 dataset (~190k records)...")
        df_clean, meta = preprocessor.extract_bounded_dataset(
            target_benign_per_file=15000,
            target_major_attack_per_file=20000,
            random_state=42,
        )
        X = df_clean[meta["features"]]
        y = df_clean["label"]
        splits = preprocessor.prepare_splits(X, y, test_size=0.15, val_size=0.15, random_state=42)
        return splits, "real_cicids2017_csv", meta

    if train_x_file.exists():
        data_source = "real_cicids2017_csv" if csv_files else "synthetic_cicids_simulation"
        print(f"📖 Loading preprocessed Parquet files from '{processed_dir}' (Data Source: {data_source})...")
        X_train = pd.read_parquet(processed_dir / "cicids2017_X_train.parquet")
        y_train = pd.read_parquet(processed_dir / "cicids2017_y_train.parquet")["label"]
        X_train_benign = pd.read_parquet(processed_dir / "cicids2017_X_train_benign.parquet")
        X_val_benign = pd.read_parquet(processed_dir / "cicids2017_X_val_benign.parquet")
        X_test = pd.read_parquet(processed_dir / "cicids2017_X_test.parquet")
        y_test = pd.read_parquet(processed_dir / "cicids2017_y_test.parquet")["label"]
        return {
            "X_train": X_train,
            "y_train": y_train,
            "X_train_benign": X_train_benign,
            "X_val_benign": X_val_benign,
            "X_test": X_test,
            "y_test": y_test,
        }, data_source, {"features": list(X_train.columns)}

    if csv_files:
        print(f"📂 Found {len(csv_files)} CSV files in '{raw_dir}'. Processing real CIC-IDS2017 data...")
        df_raw = preprocessor.load_and_combine_csvs()
        df_clean = preprocessor.clean_dataframe(df_raw)
        X, y, _ = preprocessor.extract_features_and_labels(df_clean, drop_constants=True)
        splits = preprocessor.prepare_splits(X, y, test_size=0.20, val_size=0.10)
        preprocessor.save_processed(splits, output_prefix="cicids2017")
        return splits, "real_cicids2017_csv", {"features": list(X.columns)}
    else:
        print(f"⚠️ No CSV files found in '{raw_dir}'. Generating synthetic baseline dataset...")
        df_raw = generate_synthetic_cicids_dataframe(n_samples=5000)
        df_clean = preprocessor.clean_dataframe(df_raw)
        X, y, _ = preprocessor.extract_features_and_labels(df_clean, drop_constants=True)
        splits = preprocessor.prepare_splits(X, y, test_size=0.20, val_size=0.10)
        preprocessor.save_processed(splits, output_prefix="cicids2017")
        return splits, "synthetic_cicids_simulation", {"features": list(X.columns)}


def main():
    parser = argparse.ArgumentParser(description="Train AEGIS Supervised Classifier and Behavioral Anomaly Engine.")
    parser.add_argument("--backend", type=str, default="random_forest", help="Supervised backend: random_forest, hist_gradient_boosting, lightgbm")
    parser.add_argument("--models-dir", type=str, default=None, help="Directory to save trained model artifacts (default: models/real_cicids2017 for real data)")
    parser.add_argument("--epochs", type=int, default=12, help="Epochs for PyTorch autoencoder training")
    parser.add_argument("--target-fpr", type=float, default=0.02, help="Target validation FPR for anomaly threshold calibration")
    parser.add_argument("--eval-mode", type=str, default="both", choices=["baseline", "holdout_attack_family", "both"],
                        help="Evaluation mode: baseline (stratified), holdout_attack_family, or both")
    parser.add_argument("--holdout-family", type=str, default="Botnet", help="Attack category to hold out completely during holdout evaluation")
    parser.add_argument("--bounded", action="store_true", default=True, help="Use bounded sampling for fast reproducible training (~190k records)")
    args = parser.parse_args()

    setup_logging()
    settings = get_settings()

    raw_dir = Path(settings.DATA_RAW_DIR)
    has_real_csvs = len(list(raw_dir.glob("*.csv"))) > 0 if raw_dir.exists() else False

    default_models_dir = "models/real_cicids2017" if has_real_csvs else settings.MODELS_DIR
    models_dir = Path(args.models_dir or default_models_dir)
    processed_dir = Path(settings.DATA_PROCESSED_DIR)
    backend = args.backend or settings.DETECTION_SUPERVISED_BACKEND

    models_dir.mkdir(parents=True, exist_ok=True)

    print("================================================================================")
    print("🛡️ AEGIS DETECTION ENGINE — TRAINING & EMPIRICAL EVALUATION")
    print("================================================================================")

    # 1. Load Dataset
    data, data_source, meta = load_or_generate_dataset(processed_dir, raw_dir, bounded=args.bounded)
    X_train, y_train = data["X_train"], data["y_train"]
    X_train_benign = data["X_train_benign"]
    X_val = data.get("X_val", pd.DataFrame())
    y_val = data.get("y_val", pd.Series(dtype=str))
    X_val_benign = data["X_val_benign"]
    X_test, y_test = data["X_test"], data["y_test"]

    print(f"\n📊 Dataset Provenance & Summary:")
    print(f"   • Data Source:       {data_source.upper()}")
    print(f"   • Train Samples:     {len(X_train):,} (Benign subset for anomaly: {len(X_train_benign):,})")
    print(f"   • Val Benign:        {len(X_val_benign):,} (used strictly for threshold calibration)")
    print(f"   • Test Samples:      {len(X_test):,} (held out)")
    print(f"   • Total Features:    {X_train.shape[1]}")

    # -------------------------------------------------------------------------
    # PATH A — KNOWN ATTACK DETECTION (SUPERVISED CLASSIFIER)
    # -------------------------------------------------------------------------
    print("\n--------------------------------------------------------------------------------")
    print("🎯 PATH A: Training Supervised Attack Classifier...")
    print("--------------------------------------------------------------------------------")
    classifier = SupervisedAttackClassifier(backend=backend, random_state=42)
    classifier.fit(X_train, y_train)

    print("\n📈 Evaluating Supervised Classifier on Test Set...")
    y_test_pred = classifier.predict(X_test)
    supervised_metrics = evaluate_supervised_classifier(y_test.values, y_test_pred)

    print(f"\n   Supervised Results (Evaluated on Test Data):")
    print(f"   • Macro Precision:   {supervised_metrics['precision_macro'] * 100:.2f}%")
    print(f"   • Macro Recall:      {supervised_metrics['recall_macro'] * 100:.2f}%")
    print(f"   • Macro F1-Score:    {supervised_metrics['f1_macro'] * 100:.2f}%")
    print(f"   • Weighted F1-Score: {supervised_metrics['f1_weighted'] * 100:.2f}%")
    print(f"   • Benign False Pos.: {supervised_metrics['benign_false_positive_rate'] * 100:.2f}%")
    print(f"   • Classes Evaluated: {', '.join(supervised_metrics['labels'])}")

    # -------------------------------------------------------------------------
    # PATH B — BEHAVIORAL ANOMALY DETECTION (ISOLATION FOREST + AUTOENCODER)
    # -------------------------------------------------------------------------
    print("\n--------------------------------------------------------------------------------")
    print("🔍 PATH B: Training Behavioral Anomaly Engine (BENIGN DATA ONLY)...")
    print("--------------------------------------------------------------------------------")
    anomaly_engine = AnomalyDetectionEngine(
        autoencoder_weight=settings.DETECTION_ANOMALY_FUSION_WEIGHT_AE,
        isoforest_weight=settings.DETECTION_ANOMALY_FUSION_WEIGHT_IF,
        anomaly_threshold=settings.DETECTION_ANOMALY_THRESHOLD,
        random_state=42,
    )
    # Use max 25,000 benign samples for fast stable autoencoder training
    benign_sample_size = min(len(X_train_benign), 25000)
    X_train_benign_sub = X_train_benign.sample(n=benign_sample_size, random_state=42) if len(X_train_benign) > benign_sample_size else X_train_benign
    anomaly_engine.fit_benign(X_train_benign_sub, epochs=args.epochs, batch_size=128)

    # Calibrate threshold on benign validation set
    print(f"\n⚙️ Calibrating threshold using Benign Validation set (target validation FPR={args.target_fpr*100:.1f}%)...")
    calibrated_thresh = anomaly_engine.calibrate_threshold_from_benign_validation(
        X_val_benign, target_fpr=args.target_fpr
    )
    print(f"   Calibrated Operating Anomaly Threshold: {calibrated_thresh:.4f}")

    # Evaluate Anomaly Detection on Test Set (Binary: Benign vs All Attacks)
    print("\n📈 Evaluating Behavioral Anomaly Engine on Test Set (Benign vs Attacks)...")
    _, _, test_fused_scores = anomaly_engine.score_samples(X_test)
    y_test_binary = (y_test.values != "BENIGN").astype(int)
    anomaly_metrics = evaluate_anomaly_detector(y_test_binary, test_fused_scores, threshold=calibrated_thresh)

    print(f"\n   Behavioral Anomaly Results (Baseline):")
    print(f"   • Precision:         {anomaly_metrics['precision'] * 100:.2f}%")
    print(f"   • Recall / TPR:      {anomaly_metrics['recall'] * 100:.2f}%")
    print(f"   • F1-Score:          {anomaly_metrics['f1_score'] * 100:.2f}%")
    print(f"   • ROC-AUC:           {anomaly_metrics['roc_auc']:.4f}")
    print(f"   • False Pos. Rate:   {anomaly_metrics['false_positive_rate'] * 100:.2f}%")

    # -------------------------------------------------------------------------
    # STRONGER EVALUATION: UNSEEN ATTACK FAMILY HOLDOUT
    # -------------------------------------------------------------------------
    holdout_metrics = None
    if args.eval_mode in ["holdout_attack_family", "both"]:
        print("\n--------------------------------------------------------------------------------")
        print(f"🛡️ STRONGER EVALUATION: Unseen Attack Family Holdout ('{args.holdout_family}')...")
        print("--------------------------------------------------------------------------------")
        # Extract held out attack samples from test set vs benign test samples
        holdout_mask = (y_test.values == args.holdout_family)
        benign_mask = (y_test.values == "BENIGN")
        eval_mask = holdout_mask | benign_mask

        if np.sum(holdout_mask) > 0:
            X_holdout_eval = X_test[eval_mask]
            y_holdout_binary = (y_test.values[eval_mask] == args.holdout_family).astype(int)
            _, _, holdout_scores = anomaly_engine.score_samples(X_holdout_eval)

            holdout_metrics = evaluate_anomaly_detector(
                y_holdout_binary, holdout_scores, threshold=calibrated_thresh
            )
            print(f"   Held-out Unseen '{args.holdout_family}' Detection Performance:")
            print(f"   • Detection Recall (TPR): {holdout_metrics['recall'] * 100:.2f}% ({holdout_metrics['confusion_matrix']['tp']}/{np.sum(holdout_mask)} attacks detected)")
            print(f"   • False Pos. Rate (FPR): {holdout_metrics['false_positive_rate'] * 100:.2f}% ({holdout_metrics['confusion_matrix']['fp']}/{np.sum(benign_mask)} benign false alarms)")
            print(f"   • ROC-AUC:                {holdout_metrics['roc_auc']:.4f}")
        else:
            print(f"   ⚠️ No samples of '{args.holdout_family}' in test set for holdout evaluation.")

    # -------------------------------------------------------------------------
    # SAVE ARTIFACTS & AUDIT METADATA
    # -------------------------------------------------------------------------
    print("\n--------------------------------------------------------------------------------")
    print("💾 Saving Model Artifacts to Disk...")
    print("--------------------------------------------------------------------------------")
    classifier.save(models_dir)
    anomaly_engine.save(models_dir)

    is_real = (data_source == "real_cicids2017_csv")
    metrics_report = {
        "metadata": {
            "data_source": data_source,
            "is_synthetic": not is_real,
            "provenance": data_source,
            "total_samples": len(X_train) + len(X_val) + len(X_test),
            "feature_count": X_train.shape[1],
            "train_samples": len(X_train),
            "val_samples": len(X_val),
            "val_benign_samples": len(X_val_benign),
            "test_samples": len(X_test),
            "eval_mode": args.eval_mode,
            "supervised_backend": backend,
            "random_state": 42,
            "split_method": "stratified_bounded_sample_with_deduplication",
            "rare_class_disclosure": (
                "Infiltration (36 total flows) and Heartbleed (11 total flows) have very small sample support; "
                "metrics on these classes are reported for completeness but reflect limited statistical confidence."
            ),
        },
        "synthetic_benchmark": {
            "status": "completed" if not is_real else "historical",
            "provenance": "synthetic_cicids_simulation",
            "supervised": supervised_metrics if not is_real else None,
            "anomaly_baseline": anomaly_metrics if not is_real else None,
            "anomaly_holdout_unseen_attack": holdout_metrics if not is_real else None,
        },
        "real_cicids2017": {
            "status": "completed" if is_real else "pending_dataset_placement",
            "provenance": "real_cicids2017_csv" if is_real else "unprocessed",
            "dataset_location_required": "data/raw/*.csv",
            "evaluation_command": "python scripts/train_detection_models.py --models-dir models/real_cicids2017",
            "supervised": supervised_metrics if is_real else None,
            "anomaly_baseline": anomaly_metrics if is_real else None,
            "anomaly_holdout_unseen_attack": holdout_metrics if is_real else None,
        },
        "supervised": supervised_metrics,
        "anomaly_baseline": anomaly_metrics,
        "anomaly_holdout_unseen_attack": holdout_metrics,
        "feature_names": list(X_train.columns),
    }
    with open(models_dir / "evaluation_metrics.json", "w") as f:
        json.dump(metrics_report, f, indent=2)

    print(f"✅ Training and evaluation complete! Artifacts saved in '{models_dir}'.")


if __name__ == "__main__":
    main()
