"""Supervised attack classifier with SHAP explainability for known cyber attacks."""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.preprocessing import LabelEncoder

from aegis.config.logging import get_logger
from aegis.detection.schemas import FeatureExplanation, SupervisedInferenceResult

logger = get_logger("detection.supervised")


class SupervisedAttackClassifier:
    """Supervised classifier for known attack types with SHAP feature explainability."""

    def __init__(
        self,
        backend: str = "hist_gradient_boosting",
        random_state: int = 42,
    ):
        self.backend = backend.lower()
        self.random_state = random_state
        self.model = None
        self.label_encoder = LabelEncoder()
        self.feature_names: List[str] = []
        self.explainer = None
        self._is_fitted = False
        self._init_model()

    def _init_model(self) -> None:
        """Initialize the underlying classification model."""
        if self.backend == "lightgbm":
            try:
                import lightgbm as lgb
                self.model = lgb.LGBMClassifier(
                    n_estimators=60,
                    learning_rate=0.08,
                    max_depth=6,
                    num_leaves=31,
                    class_weight="balanced",
                    random_state=self.random_state,
                    verbosity=-1,
                    n_jobs=1,
                )
                logger.info("Initialized LightGBM Classifier backend (n_jobs=1 for macOS stability).")
            except Exception as e:
                logger.warning(
                    f"LightGBM initialization failed ({e}). "
                    "Executing documented fallback to Scikit-Learn HistGradientBoostingClassifier."
                )
                self.backend = "hist_gradient_boosting"
                self.model = HistGradientBoostingClassifier(
                    max_iter=80,
                    learning_rate=0.08,
                    class_weight="balanced",
                    random_state=self.random_state,
                )
        elif self.backend == "random_forest":
            self.model = RandomForestClassifier(
                n_estimators=80,
                max_depth=12,
                class_weight="balanced",
                random_state=self.random_state,
                n_jobs=1,
            )
            logger.info("Initialized RandomForest Classifier backend.")
        else:
            self.backend = "hist_gradient_boosting"
            self.model = HistGradientBoostingClassifier(
                max_iter=80,
                learning_rate=0.08,
                class_weight="balanced",
                random_state=self.random_state,
            )
            logger.info("Initialized HistGradientBoosting Classifier backend (Scikit-Learn fallback).")

    def fit(self, X: Union[pd.DataFrame, np.ndarray], y: Union[pd.Series, np.ndarray]) -> "SupervisedAttackClassifier":
        """Fit label encoder, classifier, and SHAP explainer on training data."""
        if isinstance(X, pd.DataFrame):
            self.feature_names = list(X.columns)
            X_mat = X.values.astype(np.float32)
        else:
            X_mat = np.asarray(X, dtype=np.float32)
            self.feature_names = [f"feature_{i}" for i in range(X_mat.shape[1])]

        y_encoded = self.label_encoder.fit_transform(y)
        logger.info(
            f"Training {self.backend} classifier on {X_mat.shape[0]} samples "
            f"across {len(self.label_encoder.classes_)} classes: {list(self.label_encoder.classes_)}"
        )

        try:
            self.model.fit(X_mat, y_encoded)
        except Exception as e:
            logger.warning(
                f"Model fit failed with backend '{self.backend}' ({e}). "
                "Executing documented fallback to Scikit-Learn RandomForestClassifier."
            )
            self.backend = "random_forest"
            self.model = RandomForestClassifier(
                n_estimators=80,
                max_depth=12,
                class_weight="balanced",
                random_state=self.random_state,
                n_jobs=1,
            )
            self.model.fit(X_mat, y_encoded)

        self._is_fitted = True

        # Initialize SHAP explainer
        self._init_explainer(X_mat)
        return self

    def _init_explainer(self, X_sample: np.ndarray) -> None:
        """Initialize SHAP explainer on background sample."""
        try:
            import shap
            if self.backend in ["random_forest", "lightgbm"]:
                self.explainer = shap.TreeExplainer(self.model)
                logger.info("SHAP TreeExplainer successfully initialized.")
            else:
                sample_subset = X_sample[:min(50, len(X_sample))]
                self.explainer = shap.Explainer(self.model.predict_proba, sample_subset)
                logger.info("SHAP Model-agnostic Explainer successfully initialized.")
        except Exception as e:
            logger.warning(f"Could not initialize SHAP explainer ({e}). Using feature importances fallback.")
            self.explainer = None

    def predict(self, X: Union[pd.DataFrame, np.ndarray]) -> np.ndarray:
        """Predict class labels."""
        if not self._is_fitted:
            raise RuntimeError("Model is not fitted. Call fit() or load() before predict().")
        X_mat = self._to_matrix(X)
        y_pred_encoded = self.model.predict(X_mat)
        return self.label_encoder.inverse_transform(y_pred_encoded)

    def predict_proba(self, X: Union[pd.DataFrame, np.ndarray]) -> np.ndarray:
        """Predict class probability distributions."""
        if not self._is_fitted:
            raise RuntimeError("Model is not fitted. Call fit() or load() before predict_proba().")
        X_mat = self._to_matrix(X)
        return self.model.predict_proba(X_mat)

    def predict_single(
        self,
        features: Union[Dict[str, float], pd.DataFrame, np.ndarray],
        top_k_features: int = 3,
    ) -> SupervisedInferenceResult:
        """Perform inference on a single event and compute top contributing SHAP features."""
        if not self._is_fitted:
            raise RuntimeError("Model is not fitted.")

        X_mat = self._to_matrix(features)
        if X_mat.shape[0] > 1:
            X_mat = X_mat[0:1]

        probs = self.model.predict_proba(X_mat)[0]
        pred_idx = int(np.argmax(probs))
        pred_class = str(self.label_encoder.classes_[pred_idx])
        confidence = float(probs[pred_idx])

        # Map all class probabilities
        prob_dict = {
            str(cls_name): float(p)
            for cls_name, p in zip(self.label_encoder.classes_, probs)
        }

        # Compute SHAP top contributing features
        top_features = self._explain_single(X_mat, pred_idx, top_k=top_k_features)

        return SupervisedInferenceResult(
            predicted_class=pred_class,
            confidence=confidence,
            probabilities=prob_dict,
            top_features=top_features,
            model_name=f"supervised_{self.backend}",
        )

    def _explain_single(self, X_mat: np.ndarray, pred_class_idx: int, top_k: int = 3) -> List[FeatureExplanation]:
        """Extract top contributing features via SHAP or model feature importances."""
        explanations: List[FeatureExplanation] = []
        try:
            if self.explainer is not None:
                shap_values = self.explainer(X_mat)
                values = shap_values.values
                if values.ndim == 3:
                    class_shap = values[0, :, pred_class_idx]
                elif values.ndim == 2:
                    class_shap = values[0, :]
                else:
                    class_shap = np.squeeze(values)

                top_indices = np.argsort(np.abs(class_shap))[::-1][:top_k]
                for idx in top_indices:
                    feat_name = self.feature_names[idx] if idx < len(self.feature_names) else f"feature_{idx}"
                    score = float(class_shap[idx])
                    explanations.append(
                        FeatureExplanation(
                            feature_name=feat_name,
                            score=round(score, 4),
                            description=f"SHAP attribution: {'+' if score >= 0 else ''}{score:.4f}",
                        )
                    )
                return explanations
        except Exception as e:
            logger.debug(f"SHAP explanation failed for sample ({e}), falling back to global feature importances.")

        # Fallback to model feature_importances_ if available
        if hasattr(self.model, "feature_importances_"):
            importances = self.model.feature_importances_
            top_indices = np.argsort(importances)[::-1][:top_k]
            for idx in top_indices:
                feat_name = self.feature_names[idx] if idx < len(self.feature_names) else f"feature_{idx}"
                score = float(importances[idx])
                explanations.append(
                    FeatureExplanation(
                        feature_name=feat_name,
                        score=round(score, 4),
                        description="Global tree feature importance",
                    )
                )

        return explanations

    def _to_matrix(self, X: Union[Dict[str, float], pd.DataFrame, np.ndarray]) -> np.ndarray:
        """Convert dictionary, DataFrame, or numpy array to aligned matrix."""
        if isinstance(X, dict):
            row = [float(X.get(col, 0.0)) for col in self.feature_names]
            return np.array([row], dtype=np.float32)
        elif isinstance(X, pd.DataFrame):
            if self.feature_names and all(c in X.columns for c in self.feature_names):
                return X[self.feature_names].values.astype(np.float32)
            return X.values.astype(np.float32)
        return np.asarray(X, dtype=np.float32)

    def save(self, model_dir: Union[str, Path]) -> None:
        """Save classifier artifact and metadata to disk."""
        path = Path(model_dir)
        path.mkdir(parents=True, exist_ok=True)

        joblib.dump(self.model, path / "supervised_classifier.joblib")
        joblib.dump(self.label_encoder, path / "label_encoder.joblib")

        meta = {
            "backend": self.backend,
            "feature_names": self.feature_names,
            "classes": list(self.label_encoder.classes_),
            "random_state": self.random_state,
        }
        with open(path / "supervised_meta.json", "w") as f:
            json.dump(meta, f, indent=2)

        logger.info(f"Saved supervised model artifacts to {path}")

    @classmethod
    def load(cls, model_dir: Union[str, Path]) -> "SupervisedAttackClassifier":
        """Load trained classifier artifact from disk."""
        path = Path(model_dir)
        meta_file = path / "supervised_meta.json"
        if not meta_file.exists():
            raise FileNotFoundError(f"Metadata file {meta_file} not found.")

        with open(meta_file, "r") as f:
            meta = json.load(f)

        instance = cls(backend=meta.get("backend", "hist_gradient_boosting"), random_state=meta.get("random_state", 42))
        instance.feature_names = meta.get("feature_names", [])
        instance.model = joblib.load(path / "supervised_classifier.joblib")
        instance.label_encoder = joblib.load(path / "label_encoder.joblib")
        instance._is_fitted = True

        # Initialize SHAP explainer
        try:
            import shap
            if instance.backend in ["random_forest", "lightgbm"]:
                instance.explainer = shap.TreeExplainer(instance.model)
                logger.info(f"Initialized SHAP TreeExplainer on loaded {instance.backend} model.")
        except Exception as e:
            logger.debug(f"TreeExplainer initialization on load: {e}")
            instance.explainer = None

        logger.info(f"Loaded supervised model ({instance.backend}) from {path}")
        return instance
