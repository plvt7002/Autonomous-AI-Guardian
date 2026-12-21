"""Detection engine package for AEGIS."""

from aegis.detection.anomaly import AnomalyDetectionEngine, PyTorchAutoencoderNet
from aegis.detection.inference import AegisDetectionEngine
from aegis.detection.metrics import evaluate_anomaly_detector, evaluate_supervised_classifier
from aegis.detection.preprocessing import (
    CICIDSPreprocessor,
    generate_synthetic_cicids_dataframe,
    normalize_column_name,
    normalize_label,
)
from aegis.detection.schemas import (
    AnomalyInferenceResult,
    DetectionResult,
    DetectionVerdict,
    FeatureExplanation,
    SupervisedInferenceResult,
)
from aegis.detection.supervised import SupervisedAttackClassifier

__all__ = [
    "AegisDetectionEngine",
    "AnomalyDetectionEngine",
    "AnomalyInferenceResult",
    "CICIDSPreprocessor",
    "DetectionResult",
    "DetectionVerdict",
    "FeatureExplanation",
    "PyTorchAutoencoderNet",
    "SupervisedAttackClassifier",
    "SupervisedInferenceResult",
    "evaluate_anomaly_detector",
    "evaluate_supervised_classifier",
    "generate_synthetic_cicids_dataframe",
    "normalize_column_name",
    "normalize_label",
]
