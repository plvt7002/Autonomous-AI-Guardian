"""Data preprocessing, cleaning, and normalization pipeline for CIC-IDS2017 & Network Flows."""

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import numpy as np
import pandas as pd

from aegis.config.logging import get_logger

logger = get_logger("detection.preprocessing")

# Metadata / Identifier columns to exclude from training features
IDENTIFIER_COLUMNS: Set[str] = {
    "source_ip",
    "src_ip",
    "destination_ip",
    "dst_ip",
    "src_port",
    "timestamp",
    "flow_id",
    "external_id",
    "simulated_id",
    "id",
    "label",
    "attack_category",
    "is_anomaly",
}

# Standard Attack Label Normalization Mapping
LABEL_MAPPING: Dict[str, str] = {
    "benign": "BENIGN",
    "dos hulk": "DoS",
    "dos goldeneye": "DoS",
    "dos slowloris": "DoS",
    "dos slowhttptest": "DoS",
    "ddos": "DDoS",
    "portscan": "PortScan",
    "ftp-patator": "BruteForce",
    "ssh-patator": "BruteForce",
    "bot": "Botnet",
    "web attack – brute force": "WebAttack",
    "web attack - brute force": "WebAttack",
    "web attack – xss": "WebAttack",
    "web attack - xss": "WebAttack",
    "web attack – sql injection": "WebAttack",
    "web attack - sql injection": "WebAttack",
    "infiltration": "Infiltration",
    "heartbleed": "Heartbleed",
}


def normalize_column_name(col: str) -> str:
    """Normalize column name to clean snake_case."""
    col = col.strip()
    col = re.sub(r"[^\w\s/.-]", "", col)
    col = col.replace("/", "_per_").replace("-", "_").replace(" ", "_").replace(".", "_")
    col = re.sub(r"_+", "_", col).strip("_").lower()
    return col


def normalize_label(label: Any) -> str:
    """Normalize raw attack label to standardized category."""
    if not isinstance(label, str):
        return "BENIGN"
    cleaned = label.strip().lower()
    # Normalize unicode en-dashes and encoding replacement characters
    cleaned = cleaned.replace("ï¿½", "-").replace("–", "-").replace("—", "-")
    # Check direct mapping
    if cleaned in LABEL_MAPPING:
        return LABEL_MAPPING[cleaned]
    # Check substring matches (ordered with specific multi-word patterns first)
    if "benign" in cleaned:
        return "BENIGN"
    if "web attack" in cleaned or "sql" in cleaned or "xss" in cleaned:
        return "WebAttack"
    if "dos" in cleaned or "slowloris" in cleaned or "goldeneye" in cleaned or "hulk" in cleaned:
        return "DoS"
    if "ddos" in cleaned:
        return "DDoS"
    if "portscan" in cleaned or "scan" in cleaned:
        return "PortScan"
    if "patator" in cleaned or "brute" in cleaned:
        return "BruteForce"
    if "bot" in cleaned:
        return "Botnet"
    if "infiltrat" in cleaned:
        return "Infiltration"
    if "heartbleed" in cleaned:
        return "Heartbleed"
    return label.strip().upper()


CORE_CICIDS_FEATURES: List[str] = [
    "destination_port",
    "flow_duration",
    "total_fwd_packets",
    "total_backward_packets",
    "total_length_of_fwd_packets",
    "total_length_of_bwd_packets",
    "fwd_packet_length_max",
    "fwd_packet_length_min",
    "fwd_packet_length_mean",
    "bwd_packet_length_max",
    "bwd_packet_length_min",
    "bwd_packet_length_mean",
    "flow_bytes_per_s",
    "flow_packets_per_s",
    "flow_iat_mean",
    "flow_iat_std",
    "flow_iat_max",
    "flow_iat_min",
    "syn_flag_count",
    "fin_flag_count",
    "rst_flag_count",
    "packet_length_mean",
    "average_packet_size",
]


class CICIDSPreprocessor:
    """Pipeline for discovering, cleaning, and preprocessing CIC-IDS2017 network flow data."""

    def __init__(self, raw_dir: str = "data/raw", processed_dir: str = "data/processed"):
        self.raw_dir = Path(raw_dir)
        self.processed_dir = Path(processed_dir)
        self.feature_columns: List[str] = []
        self.dropped_constant_columns: List[str] = []

    def discover_raw_files(self) -> List[Path]:
        """Find all CSV files in raw data directory."""
        if not self.raw_dir.exists():
            return []
        csv_files = sorted(list(self.raw_dir.glob("*.csv")))
        logger.info(f"Discovered {len(csv_files)} CSV files in {self.raw_dir}")
        return csv_files

    def extract_bounded_dataset(
        self,
        target_benign_per_file: int = 15000,
        target_major_attack_per_file: int = 20000,
        random_state: int = 42,
    ) -> Tuple[pd.DataFrame, Dict[str, Any]]:
        """Extract a representative, bounded sample of real CIC-IDS2017 records.

        Preserves 100% of rare attack classes and samples major classes and benign traffic.
        """
        csv_files = self.discover_raw_files()
        if not csv_files:
            logger.warning(f"No CSV files found in '{self.raw_dir}'. Generating synthetic dataset.")
            df_synth = generate_synthetic_cicids_dataframe(n_samples=5000)
            return df_synth, {"data_source": "synthetic_cicids_simulation", "features": CORE_CICIDS_FEATURES}

        extracted_chunks = []
        file_contributions = {}

        for filepath in csv_files:
            file_name = filepath.name
            logger.info(f"Reading chunked data from {file_name}...")
            chunk_iter = pd.read_csv(filepath, chunksize=50000, encoding="latin1", low_memory=False)

            file_dfs = []
            for chunk in chunk_iter:
                chunk.columns = [normalize_column_name(c) for c in chunk.columns]
                chunk["label"] = chunk["label"].apply(normalize_label)

                # Filter to core features + label
                available_cols = [c for c in CORE_CICIDS_FEATURES if c in chunk.columns]
                cols_to_keep = available_cols + ["label"]
                chunk_filtered = chunk[cols_to_keep].copy()

                # Clean numeric columns
                for c in available_cols:
                    chunk_filtered[c] = pd.to_numeric(chunk_filtered[c], errors="coerce")
                    chunk_filtered[c] = chunk_filtered[c].replace([np.inf, -np.inf], np.nan)

                chunk_filtered = chunk_filtered.dropna(subset=["label"])
                file_dfs.append(chunk_filtered)

            if not file_dfs:
                continue

            file_df = pd.concat(file_dfs, ignore_index=True)
            initial_file_rows = len(file_df)
            file_df = file_df.drop_duplicates()

            # Stratified sampling per file: keep all rare attacks, sample benign and large attacks
            sampled_subsets = []
            label_counts = file_df["label"].value_counts()
            for lbl, count in label_counts.items():
                lbl_df = file_df[file_df["label"] == lbl]
                if lbl == "BENIGN":
                    n_sample = min(count, target_benign_per_file)
                    sampled_subsets.append(lbl_df.sample(n=n_sample, random_state=random_state))
                elif count > target_major_attack_per_file:
                    sampled_subsets.append(lbl_df.sample(n=target_major_attack_per_file, random_state=random_state))
                else:
                    # Keep 100% of rare / smaller classes
                    sampled_subsets.append(lbl_df)

            file_sample = pd.concat(sampled_subsets, ignore_index=True)
            extracted_chunks.append(file_sample)
            file_contributions[file_name] = {
                "initial_rows": initial_file_rows,
                "deduped_rows": len(file_df),
                "sampled_rows": len(file_sample),
                "labels": dict(file_sample["label"].value_counts()),
            }

        combined_df = pd.concat(extracted_chunks, ignore_index=True)

        # Global deduplication across all sampled files to prevent train/test leakage
        initial_combined_len = len(combined_df)
        combined_df = combined_df.drop_duplicates()
        global_dups_dropped = initial_combined_len - len(combined_df)

        # Clean NaNs in features with column median and clip negative anomalies
        for c in CORE_CICIDS_FEATURES:
            if c in combined_df.columns:
                median_val = combined_df[c].median()
                combined_df[c] = combined_df[c].fillna(median_val if not np.isnan(median_val) else 0.0)
                if any(k in c for k in ["duration", "packet", "bytes", "iat", "flag", "size"]):
                    combined_df[c] = combined_df[c].clip(lower=0.0)

        meta_info = {
            "data_source": "real_cicids2017_csv",
            "total_extracted_rows": len(combined_df),
            "global_duplicates_dropped": global_dups_dropped,
            "class_distribution": dict(combined_df["label"].value_counts()),
            "file_contributions": file_contributions,
            "features": [c for c in CORE_CICIDS_FEATURES if c in combined_df.columns],
        }
        logger.info(f"Bounded dataset extraction complete: {len(combined_df):,} total rows across {len(csv_files)} files.")
        return combined_df, meta_info

    def load_and_combine_csvs(self, sample_fraction: Optional[float] = None) -> pd.DataFrame:
        """Discover and combine compatible CSV files."""
        csv_files = self.discover_raw_files()
        if not csv_files:
            logger.warning(f"No CSV files found in {self.raw_dir}. Generating synthetic dataset.")
            return generate_synthetic_cicids_dataframe(n_samples=5000)

        dfs = []
        for file_path in csv_files:
            logger.info(f"Reading {file_path.name}...")
            try:
                df_chunk = pd.read_csv(file_path, low_memory=False, encoding="utf-8", errors="replace")
                if sample_fraction and 0.0 < sample_fraction < 1.0:
                    df_chunk = df_chunk.sample(frac=sample_fraction, random_state=42)
                dfs.append(df_chunk)
            except Exception as e:
                logger.error(f"Error reading {file_path}: {e}")

        if not dfs:
            raise ValueError(f"Failed to load any valid data from {self.raw_dir}")

        combined_df = pd.concat(dfs, ignore_index=True)
        logger.info(f"Combined {len(dfs)} files into DataFrame with shape {combined_df.shape}")
        return combined_df

    def clean_dataframe(self, df: pd.DataFrame) -> pd.DataFrame:
        """Clean column names, normalize labels, clean NaNs and infinite values, drop duplicates."""
        # 1. Normalize Column Names
        df = df.copy()
        df.columns = [normalize_column_name(c) for c in df.columns]

        # Deduplicate column names if any (e.g., fwd_header_length_1)
        _, unique_indices = np.unique(df.columns, return_index=True)
        df = df.iloc[:, sorted(unique_indices)]

        # 2. Normalize Label Column
        label_col = None
        for candidate in ["label", "attack", "class", "target"]:
            if candidate in df.columns:
                label_col = candidate
                break

        if label_col:
            df["label"] = df[label_col].apply(normalize_label)
            if label_col != "label":
                df = df.drop(columns=[label_col])
        else:
            df["label"] = "BENIGN"

        # 3. Handle Infinite and NaN Values
        numeric_cols = df.select_dtypes(include=[np.number]).columns
        df[numeric_cols] = df[numeric_cols].replace([np.inf, -np.inf], np.nan)

        # Drop rows where all features are NaN or label is missing
        df = df.dropna(subset=["label"])
        df[numeric_cols] = df[numeric_cols].fillna(df[numeric_cols].median())

        # 4. Drop duplicates
        initial_len = len(df)
        df = df.drop_duplicates()
        logger.info(f"Removed {initial_len - len(df)} duplicate rows. Current rows: {len(df)}")

        return df

    def extract_features_and_labels(
        self, df: pd.DataFrame, drop_constants: bool = True
    ) -> Tuple[pd.DataFrame, pd.Series, pd.DataFrame]:
        """Separate numeric features from labels and metadata.

        Returns:
            X: Numeric feature DataFrame
            y: Attack label Series
            metadata: Metadata DataFrame (IPs, IDs, Timestamps)
        """
        # Extract metadata
        meta_cols = [c for c in df.columns if c in IDENTIFIER_COLUMNS and c != "label"]
        metadata = df[meta_cols].copy() if meta_cols else pd.DataFrame(index=df.index)

        # Extract labels
        y = df["label"].copy()

        # Extract features
        feature_cols = [
            c for c in df.columns
            if c not in IDENTIFIER_COLUMNS and pd.api.types.is_numeric_dtype(df[c])
        ]
        X = df[feature_cols].astype(np.float32).copy()

        # Remove constant features
        if drop_constants:
            constant_cols = [c for c in X.columns if X[c].std() == 0 or np.isnan(X[c].std())]
            if constant_cols:
                X = X.drop(columns=constant_cols)
                self.dropped_constant_columns = constant_cols
                logger.info(f"Dropped {len(constant_cols)} constant/zero-variance columns.")

        self.feature_columns = list(X.columns)
        return X, y, metadata

    def prepare_splits(
        self,
        X: pd.DataFrame,
        y: pd.Series,
        test_size: float = 0.20,
        val_size: float = 0.10,
        random_state: int = 42,
    ) -> Dict[str, Any]:
        """Create leakage-free train, validation, and test splits."""
        from sklearn.model_selection import train_test_split

        # 1. Stratified train/test split
        X_train_val, X_test, y_train_val, y_test = train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=y
        )

        # 2. Stratified train/validation split
        val_adjusted_size = val_size / (1.0 - test_size)
        X_train, X_val, y_train, y_val = train_test_split(
            X_train_val, y_train_val, test_size=val_adjusted_size, random_state=random_state, stratify=y_train_val
        )

        # 3. Extract Benign-Only subset for unsupervised anomaly training
        benign_mask_train = y_train == "BENIGN"
        X_train_benign = X_train[benign_mask_train].copy()

        benign_mask_val = y_val == "BENIGN"
        X_val_benign = X_val[benign_mask_val].copy()

        logger.info(
            f"Dataset Splits: Train={len(X_train)} (Benign={len(X_train_benign)}), "
            f"Val={len(X_val)} (Benign={len(X_val_benign)}), Test={len(X_test)}"
        )

        return {
            "X_train": X_train,
            "y_train": y_train,
            "X_train_benign": X_train_benign,
            "X_val": X_val,
            "y_val": y_val,
            "X_val_benign": X_val_benign,
            "X_test": X_test,
            "y_test": y_test,
            "feature_names": list(X.columns),
        }

    def save_processed(self, splits: Dict[str, Any], output_prefix: str = "cicids2017") -> None:
        """Save processed splits as Parquet files."""
        self.processed_dir.mkdir(parents=True, exist_ok=True)
        for name, data in splits.items():
            if isinstance(data, pd.DataFrame):
                data.to_parquet(self.processed_dir / f"{output_prefix}_{name}.parquet", index=False)
            elif isinstance(data, pd.Series):
                data.to_frame().to_parquet(self.processed_dir / f"{output_prefix}_{name}.parquet", index=False)
        logger.info(f"Saved processed dataset splits to {self.processed_dir}")


def generate_synthetic_cicids_dataframe(n_samples: int = 3000, random_state: int = 42) -> pd.DataFrame:
    """Generate a realistic synthetic network flow dataset matching CIC-IDS2017 schemas.

    Includes BENIGN traffic, and attack classes: DoS, PortScan, BruteForce, Botnet, WebAttack, DDoS.
    """
    rng = np.random.RandomState(random_state)

    # Class distribution
    classes = ["BENIGN", "DoS", "PortScan", "BruteForce", "Botnet", "WebAttack", "DDoS"]
    probs = [0.60, 0.10, 0.08, 0.06, 0.06, 0.05, 0.05]
    labels = rng.choice(classes, size=n_samples, p=probs)

    data = []
    for label in labels:
        if label == "BENIGN":
            flow_duration = rng.exponential(scale=20000)
            fwd_pkts = rng.poisson(lam=6) + 1
            bwd_pkts = rng.poisson(lam=8) + 1
            fwd_bytes = fwd_pkts * rng.uniform(40, 500)
            bwd_bytes = bwd_pkts * rng.uniform(100, 1400)
            dst_port = rng.choice([80, 443, 8080, 53, 22])
            syn_flags = 1 if rng.rand() < 0.1 else 0
            fin_flags = 1 if rng.rand() < 0.05 else 0
            rst_flags = 0
            packet_len_mean = rng.uniform(60, 400)
            iat_mean = rng.exponential(scale=1500)
        elif label in ["DoS", "DDoS"]:
            flow_duration = rng.uniform(500, 5000)
            fwd_pkts = rng.randint(50, 500)
            bwd_pkts = rng.randint(0, 5)
            fwd_bytes = fwd_pkts * rng.uniform(30, 80)
            bwd_bytes = bwd_pkts * 40
            dst_port = rng.choice([80, 443])
            syn_flags = rng.choice([0, 1], p=[0.2, 0.8])
            fin_flags = 0
            rst_flags = rng.choice([0, 1], p=[0.7, 0.3])
            packet_len_mean = rng.uniform(40, 90)
            iat_mean = rng.uniform(5, 50)
        elif label == "PortScan":
            flow_duration = rng.uniform(10, 500)
            fwd_pkts = rng.randint(1, 3)
            bwd_pkts = rng.randint(0, 2)
            fwd_bytes = fwd_pkts * 40
            bwd_bytes = bwd_pkts * 40
            dst_port = rng.randint(1, 65535)
            syn_flags = 1
            fin_flags = 0
            rst_flags = rng.choice([0, 1], p=[0.5, 0.5])
            packet_len_mean = 44.0
            iat_mean = rng.uniform(1, 100)
        elif label == "BruteForce":
            flow_duration = rng.uniform(1000, 8000)
            fwd_pkts = rng.randint(15, 60)
            bwd_pkts = rng.randint(15, 60)
            fwd_bytes = fwd_pkts * rng.uniform(60, 120)
            bwd_bytes = bwd_pkts * rng.uniform(80, 150)
            dst_port = rng.choice([21, 22, 3389])
            syn_flags = 0
            fin_flags = 1 if rng.rand() < 0.2 else 0
            rst_flags = 0
            packet_len_mean = rng.uniform(70, 130)
            iat_mean = rng.uniform(50, 300)
        elif label == "Botnet":
            flow_duration = rng.uniform(60000, 180000)
            fwd_pkts = rng.randint(10, 30)
            bwd_pkts = rng.randint(10, 30)
            fwd_bytes = fwd_pkts * rng.uniform(100, 300)
            bwd_bytes = bwd_pkts * rng.uniform(100, 400)
            dst_port = rng.choice([443, 8443, 6667])
            syn_flags = 0
            fin_flags = 0
            rst_flags = 0
            packet_len_mean = rng.uniform(150, 350)
            iat_mean = rng.uniform(5000, 15000)
        else:  # WebAttack
            flow_duration = rng.uniform(2000, 15000)
            fwd_pkts = rng.randint(8, 25)
            bwd_pkts = rng.randint(6, 20)
            fwd_bytes = fwd_pkts * rng.uniform(200, 800)
            bwd_bytes = bwd_pkts * rng.uniform(300, 1200)
            dst_port = rng.choice([80, 443, 8080])
            syn_flags = 0
            fin_flags = 0
            rst_flags = 0
            packet_len_mean = rng.uniform(250, 600)
            iat_mean = rng.uniform(200, 1000)

        data.append({
            "destination_port": dst_port,
            "flow_duration": flow_duration,
            "total_fwd_packets": fwd_pkts,
            "total_backward_packets": bwd_pkts,
            "total_length_of_fwd_packets": fwd_bytes,
            "total_length_of_bwd_packets": bwd_bytes,
            "fwd_packet_length_max": fwd_bytes / max(fwd_pkts, 1) * 1.5,
            "fwd_packet_length_min": min(fwd_bytes / max(fwd_pkts, 1), rng.uniform(20.0, 54.0)),
            "fwd_packet_length_mean": fwd_bytes / max(fwd_pkts, 1),
            "bwd_packet_length_max": bwd_bytes / max(bwd_pkts, 1) * 1.5,
            "bwd_packet_length_min": min(bwd_bytes / max(bwd_pkts, 1), rng.uniform(20.0, 54.0)),
            "bwd_packet_length_mean": bwd_bytes / max(bwd_pkts, 1),
            "flow_bytes_per_s": (fwd_bytes + bwd_bytes) / (max(flow_duration, 1) / 1e6),
            "flow_packets_per_s": (fwd_pkts + bwd_pkts) / (max(flow_duration, 1) / 1e6),
            "flow_iat_mean": iat_mean,
            "flow_iat_std": iat_mean * 0.8,
            "flow_iat_max": iat_mean * 3.0,
            "flow_iat_min": max(1.0, iat_mean * 0.1),
            "syn_flag_count": syn_flags,
            "fin_flag_count": fin_flags,
            "rst_flag_count": rst_flags,
            "packet_length_mean": packet_len_mean,
            "average_packet_size": packet_len_mean * 1.05,
            "label": label,
        })

    df = pd.DataFrame(data)
    return df
