"""Behavioral anomaly detection engine using Isolation Forest and PyTorch Autoencoder.

Trained strictly on BENIGN network traffic to detect previously unseen attack behavior.
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

from aegis.config.logging import get_logger
from aegis.detection.schemas import AnomalyInferenceResult, FeatureExplanation

logger = get_logger("detection.anomaly")


class PyTorchAutoencoderNet(nn.Module):
    """Compact PyTorch Autoencoder architecture for behavioral anomaly detection."""

    def __init__(self, input_dim: int, latent_dim: int = 16):
        super().__init__()
        hidden_dim = max(32, latent_dim * 2)

        self.encoder = nn.Sequential(
            nn.Linear(input_dim, hidden_dim),
            nn.BatchNorm1d(hidden_dim),
            nn.LeakyReLU(0.1),
            nn.Linear(hidden_dim, latent_dim),
            nn.LeakyReLU(0.1),
        )

        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, hidden_dim),
            nn.BatchNorm1d(hidden_dim),
            nn.LeakyReLU(0.1),
            nn.Linear(hidden_dim, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        latent = self.encoder(x)
        reconstruction = self.decoder(latent)
        return reconstruction


class AnomalyDetectionEngine:
    """Unified behavioral anomaly detection engine combining Isolation Forest & PyTorch Autoencoder."""

    def __init__(
        self,
        autoencoder_weight: float = 0.50,
        isoforest_weight: float = 0.50,
        anomaly_threshold: float = 0.65,
        random_state: int = 42,
    ):
        self.ae_weight = autoencoder_weight
        self.if_weight = isoforest_weight
        self.anomaly_threshold = anomaly_threshold
        self.random_state = random_state

        self.scaler = StandardScaler()
        self.iso_forest = IsolationForest(
            n_estimators=100,
            contamination=0.01,
            random_state=self.random_state,
            n_jobs=2,
        )
        self.autoencoder: Optional[PyTorchAutoencoderNet] = None
        self.feature_names: List[str] = []
        self._ae_scale_factor: float = 1.0
        self._is_fitted = False

    def fit_benign(
        self,
        X_benign: Union[pd.DataFrame, np.ndarray],
        epochs: int = 25,
        batch_size: int = 64,
        learning_rate: float = 0.003,
    ) -> "AnomalyDetectionEngine":
        """Train Isolation Forest and Autoencoder strictly on BENIGN network traffic."""
        if isinstance(X_benign, pd.DataFrame):
            self.feature_names = list(X_benign.columns)
            X_mat = X_benign.values.astype(np.float32)
        else:
            X_mat = np.asarray(X_benign, dtype=np.float32)
            self.feature_names = [f"feature_{i}" for i in range(X_mat.shape[1])]

        input_dim = X_mat.shape[1]
        logger.info(f"Fitting anomaly models on {X_mat.shape[0]} BENIGN samples ({input_dim} features)...")

        # 1. Fit StandardScaler on benign traffic
        X_scaled = self.scaler.fit_transform(X_mat)

        # 2. Fit Isolation Forest on benign traffic
        self.iso_forest.fit(X_scaled)
        logger.info("Isolation Forest fitted successfully on benign baseline.")

        # 3. Train PyTorch Autoencoder on benign traffic
        self._train_autoencoder(X_scaled, input_dim, epochs, batch_size, learning_rate)

        # 4. Calibrate Autoencoder MSE scaling factor on benign baseline
        with torch.no_grad():
            tensor_x = torch.tensor(X_scaled, dtype=torch.float32)
            self.autoencoder.eval()
            recon = self.autoencoder(tensor_x).numpy()
            benign_mse = np.mean((X_scaled - recon) ** 2, axis=1)
            p99_mse = float(np.percentile(benign_mse, 99))
            self._ae_scale_factor = max(p99_mse, 1e-4)

        self._is_fitted = True
        logger.info(f"Anomaly models fitted. Baseline 99th percentile MSE: {self._ae_scale_factor:.4f}")
        return self

    def _train_autoencoder(
        self,
        X_scaled: np.ndarray,
        input_dim: int,
        epochs: int,
        batch_size: int,
        lr: float,
    ) -> None:
        """Internal PyTorch autoencoder training loop."""
        torch.manual_seed(self.random_state)
        latent_dim = min(16, max(4, input_dim // 2))
        self.autoencoder = PyTorchAutoencoderNet(input_dim=input_dim, latent_dim=latent_dim)

        dataset = TensorDataset(torch.tensor(X_scaled, dtype=torch.float32))
        loader = DataLoader(dataset, batch_size=batch_size, shuffle=True, drop_last=(len(X_scaled) > batch_size))

        optimizer = torch.optim.Adam(self.autoencoder.parameters(), lr=lr, weight_decay=1e-5)
        criterion = nn.MSELoss()

        self.autoencoder.train()
        for epoch in range(epochs):
            total_loss = 0.0
            for batch in loader:
                x_b = batch[0]
                optimizer.zero_grad()
                recon = self.autoencoder(x_b)
                loss = criterion(recon, x_b)
                loss.backward()
                optimizer.step()
                total_loss += loss.item() * len(x_b)

            if (epoch + 1) % 10 == 0 or epoch == epochs - 1:
                avg_loss = total_loss / len(X_scaled)
                logger.info(f"Autoencoder Epoch [{epoch+1}/{epochs}] - Loss (MSE): {avg_loss:.5f}")

    def score_samples(self, X: Union[pd.DataFrame, np.ndarray]) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Compute Isolation Forest, Autoencoder, and Fused anomaly scores for a batch.

        Returns:
            (if_scores, ae_scores, fused_scores) each in range [0.0, 1.0]
        """
        if not self._is_fitted:
            raise RuntimeError("Anomaly models not fitted. Call fit_benign() or load().")

        X_mat = self._to_matrix(X)
        X_scaled = self.scaler.transform(X_mat)

        # 1. Isolation Forest score: normalized so that 0 = highly normal, 1 = highly anomalous
        # decision_function returns negative values for anomalies, positive for normal
        raw_if_scores = self.iso_forest.decision_function(X_scaled)
        # Sigmoid transform inverted: larger negative raw score -> closer to 1.0
        if_scores = 1.0 / (1.0 + np.exp(raw_if_scores * 4.0))

        # 2. Autoencoder reconstruction MSE score
        self.autoencoder.eval()
        with torch.no_grad():
            tensor_x = torch.tensor(X_scaled, dtype=torch.float32)
            recon = self.autoencoder(tensor_x).numpy()
            per_sample_mse = np.mean((X_scaled - recon) ** 2, axis=1)

        # Normalized AE score in [0, 1] using saturation function
        ae_scores = 1.0 - np.exp(-1.5 * (per_sample_mse / self._ae_scale_factor))

        # 3. Weighted Score Fusion
        total_weight = self.ae_weight + self.if_weight
        w_ae = self.ae_weight / total_weight if total_weight > 0 else 0.5
        w_if = self.if_weight / total_weight if total_weight > 0 else 0.5
        fused_scores = (w_ae * ae_scores) + (w_if * if_scores)

        return np.clip(if_scores, 0.0, 1.0), np.clip(ae_scores, 0.0, 1.0), np.clip(fused_scores, 0.0, 1.0)

    def predict_single(
        self,
        features: Union[Dict[str, float], pd.DataFrame, np.ndarray],
        top_k_features: int = 3,
    ) -> AnomalyInferenceResult:
        """Perform anomaly inference on a single event and return top reconstruction errors."""
        X_mat = self._to_matrix(features)
        if X_mat.shape[0] > 1:
            X_mat = X_mat[0:1]

        X_scaled = self.scaler.transform(X_mat)
        if_scores, ae_scores, fused_scores = self.score_samples(X_mat)

        if_score = float(if_scores[0])
        ae_score = float(ae_scores[0])
        fused_score = float(fused_scores[0])
        is_anomaly = fused_score >= self.anomaly_threshold

        # Compute per-feature reconstruction error for explainability
        top_errors = self._explain_single(X_scaled[0], top_k=top_k_features)

        return AnomalyInferenceResult(
            isolation_forest_score=round(if_score, 4),
            autoencoder_score=round(ae_score, 4),
            fused_score=round(fused_score, 4),
            is_anomaly=is_anomaly,
            threshold=float(self.anomaly_threshold),
            top_reconstruction_errors=top_errors,
        )

    def _explain_single(self, x_scaled_single: np.ndarray, top_k: int = 3) -> List[FeatureExplanation]:
        """Find the features with the largest reconstruction deviation in the autoencoder."""
        explanations: List[FeatureExplanation] = []
        try:
            self.autoencoder.eval()
            with torch.no_grad():
                tensor_x = torch.tensor(x_scaled_single[None, :], dtype=torch.float32)
                recon = self.autoencoder(tensor_x).numpy()[0]
                diff_sq = (x_scaled_single - recon) ** 2

            top_indices = np.argsort(diff_sq)[::-1][:top_k]
            for idx in top_indices:
                feat_name = self.feature_names[idx] if idx < len(self.feature_names) else f"feature_{idx}"
                err = float(diff_sq[idx])
                explanations.append(
                    FeatureExplanation(
                        feature_name=feat_name,
                        score=round(err, 4),
                        description=f"Autoencoder Reconstruction Residual: {err:.4f}",
                    )
                )
        except Exception as e:
            logger.debug(f"Autoencoder feature explanation failed: {e}")

        return explanations

    def calibrate_threshold_from_benign_validation(
        self,
        X_val_benign: Union[pd.DataFrame, np.ndarray],
        target_fpr: float = 0.02,
    ) -> float:
        """Select an anomaly threshold based on empirical percentile of benign validation set scores.

        Note: This is an empirical calibration and does not mathematically guarantee future FPR.
        """
        _, _, fused_scores = self.score_samples(X_val_benign)
        # To achieve target_fpr on validation set, threshold is set at the (100 - target_fpr*100)th percentile
        percentile = (1.0 - target_fpr) * 100.0
        calibrated_threshold = float(np.percentile(fused_scores, percentile))
        self.anomaly_threshold = calibrated_threshold
        logger.info(
            f"Empirically calibrated anomaly threshold to {calibrated_threshold:.4f} "
            f"based on target validation FPR of {target_fpr*100:.1f}% on {len(fused_scores)} benign samples."
        )
        return calibrated_threshold

    def _to_matrix(self, X: Union[Dict[str, float], pd.DataFrame, np.ndarray]) -> np.ndarray:
        """Convert input data to feature matrix aligned with trained features."""
        if isinstance(X, dict):
            row = [float(X.get(col, 0.0)) for col in self.feature_names]
            return np.array([row], dtype=np.float32)
        elif isinstance(X, pd.DataFrame):
            if self.feature_names and all(c in X.columns for c in self.feature_names):
                return X[self.feature_names].values.astype(np.float32)
            return X.values.astype(np.float32)
        return np.asarray(X, dtype=np.float32)

    def save(self, model_dir: Union[str, Path]) -> None:
        """Save anomaly models, scaler, and metadata to disk."""
        path = Path(model_dir)
        path.mkdir(parents=True, exist_ok=True)

        joblib.dump(self.scaler, path / "feature_scaler.joblib")
        joblib.dump(self.iso_forest, path / "isolation_forest.joblib")

        if self.autoencoder is not None:
            torch.save(self.autoencoder.state_dict(), path / "autoencoder.pt")

        meta = {
            "feature_names": self.feature_names,
            "ae_scale_factor": float(self._ae_scale_factor),
            "anomaly_threshold": float(self.anomaly_threshold),
            "ae_weight": float(self.ae_weight),
            "if_weight": float(self.if_weight),
            "input_dim": len(self.feature_names),
        }
        with open(path / "anomaly_meta.json", "w") as f:
            json.dump(meta, f, indent=2)

        logger.info(f"Saved anomaly model artifacts to {path}")

    @classmethod
    def load(cls, model_dir: Union[str, Path]) -> "AnomalyDetectionEngine":
        """Load trained anomaly models and scalers from disk."""
        path = Path(model_dir)
        meta_file = path / "anomaly_meta.json"
        if not meta_file.exists():
            raise FileNotFoundError(f"Metadata file {meta_file} not found.")

        with open(meta_file, "r") as f:
            meta = json.load(f)

        instance = cls(
            autoencoder_weight=meta.get("ae_weight", 0.5),
            isoforest_weight=meta.get("if_weight", 0.5),
            anomaly_threshold=meta.get("anomaly_threshold", 0.65),
        )
        instance.feature_names = meta.get("feature_names", [])
        instance._ae_scale_factor = meta.get("ae_scale_factor", 1.0)
        instance.scaler = joblib.load(path / "feature_scaler.joblib")
        instance.iso_forest = joblib.load(path / "isolation_forest.joblib")

        input_dim = len(instance.feature_names)
        latent_dim = min(16, max(4, input_dim // 2))
        instance.autoencoder = PyTorchAutoencoderNet(input_dim=input_dim, latent_dim=latent_dim)
        instance.autoencoder.load_state_dict(torch.load(path / "autoencoder.pt", weights_only=True))
        instance.autoencoder.eval()

        instance._is_fitted = True
        logger.info(f"Loaded anomaly models (IsolationForest + PyTorch Autoencoder) from {path}")
        return instance
