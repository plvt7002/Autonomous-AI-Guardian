"""Unified AEGIS Detection Engine combining Supervised and Behavioral Anomaly pipelines."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
import numpy as np
import pandas as pd

from aegis.config.logging import get_logger
from aegis.config.settings import get_settings
from aegis.interfaces.detector import BaseDetector
from aegis.schemas.alert import Alert
from aegis.detection.anomaly import AnomalyDetectionEngine
from aegis.detection.preprocessing import normalize_column_name
from aegis.detection.schemas import DetectionResult, DetectionVerdict, FeatureExplanation
from aegis.detection.supervised import SupervisedAttackClassifier

logger = get_logger("detection.inference")


class AegisDetectionEngine(BaseDetector):
    """Unified detection engine implementing BaseDetector interface.

    Combines supervised known-attack classification (LightGBM/Trees) with
    unsupervised behavioral anomaly detection (Isolation Forest + PyTorch Autoencoder).
    """

    def __init__(
        self,
        supervised_classifier: Optional[SupervisedAttackClassifier] = None,
        anomaly_engine: Optional[AnomalyDetectionEngine] = None,
        known_attack_threshold: Optional[float] = None,
        anomaly_threshold: Optional[float] = None,
        name: str = "aegis_hybrid_engine",
        model_dir: Optional[Union[str, Path]] = None,
        provenance: Optional[str] = None,
    ):
        super().__init__(name=name)
        settings = get_settings()
        self.known_attack_threshold = (
            known_attack_threshold
            if known_attack_threshold is not None
            else settings.DETECTION_KNOWN_ATTACK_THRESHOLD
        )
        self.anomaly_threshold = (
            anomaly_threshold
            if anomaly_threshold is not None
            else settings.DETECTION_ANOMALY_THRESHOLD
        )

        self.supervised = supervised_classifier
        self.anomaly = anomaly_engine
        self.model_dir = Path(model_dir) if model_dir else Path(settings.MODELS_DIR)
        self.provenance = provenance or ("real_cicids2017_csv" if "real" in str(self.model_dir).lower() else "synthetic_cicids_simulation")
        self.is_real_data_model = (self.provenance == "real_cicids2017_csv")
        self.feature_names: List[str] = []
        if self.supervised and self.supervised.feature_names:
            self.feature_names = self.supervised.feature_names
        elif self.anomaly and self.anomaly.feature_names:
            self.feature_names = self.anomaly.feature_names

    @property
    def is_ready(self) -> bool:
        """Check if at least one model is initialized and ready for inference."""
        return (self.supervised is not None and self.supervised._is_fitted) or (
            self.anomaly is not None and self.anomaly._is_fitted
        )

    def detect_event(
        self,
        features: Union[Dict[str, Any], pd.DataFrame, np.ndarray],
        event_id: Optional[str] = None,
    ) -> DetectionResult:
        """Execute unified multi-stage detection on a single event telemetry record.

        Args:
            features: Dictionary of raw features/metrics, single-row DataFrame, or array.
            event_id: Optional unique identifier for tracking.

        Returns:
            DetectionResult containing structured verdict, confidence, top features, and scores.
        """
        import uuid

        eid = event_id or f"evt-{uuid.uuid4().hex[:8]}"

        # 1. Graceful error handling & sanitization
        try:
            cleaned_dict, feature_vector = self._sanitize_and_align_input(features)
        except Exception as e:
            logger.error(f"Failed to sanitize input features for event {eid}: {e}")
            return DetectionResult(
                event_id=eid,
                verdict=DetectionVerdict.ERROR.value,
                attack_type="Malformed Input",
                confidence=0.0,
                anomaly_score=0.0,
                top_features=[],
                model_used=self.name,
                raw_event=features if isinstance(features, dict) else {},
                details={"error": str(e)},
            )

        # 2. Evaluate Supervised Known-Attack Classifier (Path A)
        sup_result = None
        if self.supervised and self.supervised._is_fitted:
            try:
                sup_result = self.supervised.predict_single(feature_vector, top_k_features=3)
            except Exception as e:
                logger.warning(f"Supervised inference failed for event {eid}: {e}")

        # 3. Evaluate Behavioral Anomaly Detection (Path B)
        anom_result = None
        if self.anomaly and self.anomaly._is_fitted:
            try:
                anom_result = self.anomaly.predict_single(feature_vector, top_k_features=3)
            except Exception as e:
                logger.warning(f"Anomaly inference failed for event {eid}: {e}")

        # 4. Unified Decision Logic
        verdict = DetectionVerdict.BENIGN.value
        attack_type = None
        confidence = 0.0
        anomaly_score = anom_result.fused_score if anom_result else 0.0
        is_known_attack = False
        is_anomaly = anom_result.is_anomaly if anom_result else False
        top_features: List[Dict[str, Any]] = []
        model_used = self.name

        # Condition 1: Known Attack Detected with high confidence
        if (
            sup_result is not None
            and sup_result.predicted_class != "BENIGN"
            and sup_result.confidence >= self.known_attack_threshold
        ):
            verdict = DetectionVerdict.KNOWN_ATTACK.value
            attack_type = sup_result.predicted_class
            confidence = sup_result.confidence
            is_known_attack = True
            model_used = sup_result.model_name
            top_features = [f.model_dump() for f in sup_result.top_features]
            if not top_features and anom_result and anom_result.top_reconstruction_errors:
                top_features = [f.model_dump() for f in anom_result.top_reconstruction_errors]

        # Condition 2: Behavioral Anomaly Detected (Previously Unseen Attack Behavior)
        elif anom_result is not None and anom_result.fused_score >= self.anomaly_threshold:
            verdict = DetectionVerdict.UNKNOWN_ANOMALY.value
            attack_type = "Previously Unseen Attack Behavior"
            confidence = anom_result.fused_score
            is_anomaly = True
            model_used = "isolation_forest_autoencoder_ensemble"
            top_features = [f.model_dump() for f in anom_result.top_reconstruction_errors]

        # Condition 3: Normal / Benign Traffic
        else:
            verdict = DetectionVerdict.BENIGN.value
            attack_type = None
            confidence = sup_result.confidence if sup_result else (1.0 - anomaly_score)
            if sup_result and sup_result.top_features:
                top_features = [f.model_dump() for f in sup_result.top_features]

        return DetectionResult(
            event_id=eid,
            verdict=verdict,
            attack_type=attack_type,
            confidence=round(float(confidence), 4),
            anomaly_score=round(float(anomaly_score), 4),
            is_known_attack=is_known_attack,
            is_anomaly=is_anomaly,
            top_features=top_features,
            model_used=model_used,
            timestamp=datetime.now(timezone.utc),
            raw_event=cleaned_dict,
            details={
                "supervised": sup_result.model_dump() if sup_result else None,
                "anomaly": anom_result.model_dump() if anom_result else None,
                "thresholds": {
                    "known_attack": self.known_attack_threshold,
                    "anomaly": self.anomaly_threshold,
                },
                "provenance": self.provenance,
            },
        )

    def detect(self, event: Dict[str, Any]) -> Optional[Alert]:
        """Implement BaseDetector interface: returns an Alert if threat/anomaly detected, else None."""
        result = self.detect_event(event)
        return result.to_alert()

    def detect_batch(self, events: List[Dict[str, Any]]) -> List[Alert]:
        """Process a batch of events and return generated alerts."""
        alerts: List[Alert] = []
        for event in events:
            alert = self.detect(event)
            if alert is not None:
                alerts.append(alert)
        return alerts

    def _sanitize_and_align_input(
        self, features: Union[Dict[str, Any], pd.DataFrame, np.ndarray]
    ) -> Tuple[Dict[str, Any], np.ndarray]:
        """Sanitize raw input, handle missing features, NaNs, infinities, and align column order."""
        if isinstance(features, dict):
            # Normalize dictionary keys
            normalized_dict = {normalize_column_name(k): v for k, v in features.items()}

            if self.feature_names:
                row = []
                for col in self.feature_names:
                    val = normalized_dict.get(col, 0.0)
                    try:
                        fval = float(val)
                        if np.isnan(fval) or np.isinf(fval):
                            fval = 0.0
                    except (ValueError, TypeError):
                        fval = 0.0
                    row.append(fval)
                mat = np.array([row], dtype=np.float32)
            else:
                # Extract numeric items
                numeric_vals = []
                for k, v in normalized_dict.items():
                    try:
                        fval = float(v)
                        if not np.isnan(fval) and not np.isinf(fval):
                            numeric_vals.append(fval)
                    except (ValueError, TypeError):
                        pass
                mat = np.array([numeric_vals if numeric_vals else [0.0]], dtype=np.float32)

            return normalized_dict, mat

        elif isinstance(features, pd.DataFrame):
            df_norm = features.copy()
            df_norm.columns = [normalize_column_name(c) for c in df_norm.columns]
            if self.feature_names:
                for col in self.feature_names:
                    if col not in df_norm.columns:
                        df_norm[col] = 0.0
                df_aligned = df_norm[self.feature_names]
            else:
                df_aligned = df_norm.select_dtypes(include=[np.number])

            mat = df_aligned.replace([np.inf, -np.inf], np.nan).fillna(0.0).values.astype(np.float32)
            return df_norm.iloc[0].to_dict() if len(df_norm) > 0 else {}, mat

        elif isinstance(features, np.ndarray):
            mat = np.nan_to_num(features.astype(np.float32), nan=0.0, posinf=0.0, neginf=0.0)
            if mat.ndim == 1:
                mat = mat[None, :]
            return {"array_input": True}, mat

        else:
            raise ValueError(f"Unsupported features input type: {type(features)}")

    def save_artifacts(self, model_dir: Union[str, Path]) -> None:
        """Save both supervised and anomaly sub-models into the specified directory."""
        path = Path(model_dir)
        path.mkdir(parents=True, exist_ok=True)
        if self.supervised:
            self.supervised.save(path)
        if self.anomaly:
            self.anomaly.save(path)
        logger.info(f"Saved all AEGIS detection artifacts to {path}")

    @classmethod
    def load_from_models_dir(cls, model_dir: Optional[Union[str, Path]] = None) -> "AegisDetectionEngine":
        """Load trained models from disk if available, prioritizing real-data models when present."""
        settings = get_settings()

        if model_dir is not None:
            dir_path = Path(model_dir)
        else:
            # Check if real CIC-IDS2017 model exists
            real_models_dir = Path("models/real_cicids2017")
            if (real_models_dir / "supervised_meta.json").exists():
                dir_path = real_models_dir
            else:
                dir_path = Path(settings.MODELS_DIR)

        supervised = None
        anomaly = None

        if (dir_path / "supervised_meta.json").exists():
            try:
                supervised = SupervisedAttackClassifier.load(dir_path)
            except Exception as e:
                logger.error(f"Failed to load supervised model from {dir_path}: {e}")

        if (dir_path / "anomaly_meta.json").exists():
            try:
                anomaly = AnomalyDetectionEngine.load(dir_path)
            except Exception as e:
                logger.error(f"Failed to load anomaly engine from {dir_path}: {e}")

        engine = cls(
            supervised_classifier=supervised,
            anomaly_engine=anomaly,
            known_attack_threshold=settings.DETECTION_KNOWN_ATTACK_THRESHOLD,
            anomaly_threshold=settings.DETECTION_ANOMALY_THRESHOLD,
            model_dir=dir_path,
        )
        logger.info(f"Initialized AegisDetectionEngine from '{dir_path}' (Provenance: {engine.provenance}, Ready={engine.is_ready})")
        return engine
