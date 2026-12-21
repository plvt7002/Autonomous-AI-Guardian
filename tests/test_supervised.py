"""Unit tests for the Supervised Known-Attack Classifier and SHAP explainability."""

import tempfile
from pathlib import Path
import numpy as np
import pandas as pd
import pytest

from aegis.detection.preprocessing import generate_synthetic_cicids_dataframe
from aegis.detection.supervised import SupervisedAttackClassifier


@pytest.fixture
def synthetic_train_test_data():
    """Deterministic synthetic dataset fixture for supervised unit tests."""
    df = generate_synthetic_cicids_dataframe(n_samples=250, random_state=42)
    feature_cols = [c for c in df.columns if c != "label"]
    X = df[feature_cols].copy()
    y = df["label"].copy()
    return X, y


def test_supervised_classifier_training(synthetic_train_test_data):
    """Verify supervised classifier trains, predicts classes, and returns probabilities."""
    X, y = synthetic_train_test_data
    clf = SupervisedAttackClassifier(backend="hist_gradient_boosting", random_state=42)
    clf.fit(X, y)
    assert clf._is_fitted is True

    # Predictions
    preds = clf.predict(X[:10])
    assert len(preds) == 10
    assert all(isinstance(p, str) for p in preds)

    # Probabilities
    probs = clf.predict_proba(X[:10])
    assert probs.shape == (10, len(clf.label_encoder.classes_))
    assert np.allclose(probs.sum(axis=1), 1.0)


def test_supervised_single_event_shap(synthetic_train_test_data):
    """Verify single event prediction produces structured result with top 3 SHAP explanations."""
    X, y = synthetic_train_test_data
    clf = SupervisedAttackClassifier(backend="random_forest", random_state=42)
    clf.fit(X, y)

    single_row = X.iloc[0].to_dict()
    result = clf.predict_single(single_row, top_k_features=3)

    assert result.predicted_class in clf.label_encoder.classes_
    assert 0.0 <= result.confidence <= 1.0
    assert len(result.probabilities) == len(clf.label_encoder.classes_)
    assert len(result.top_features) <= 3
    if result.top_features:
        assert isinstance(result.top_features[0].feature_name, str)
        assert isinstance(result.top_features[0].score, float)


def test_supervised_save_and_load(synthetic_train_test_data):
    """Verify classifier can be saved to disk and loaded back for consistent inference."""
    X, y = synthetic_train_test_data
    clf = SupervisedAttackClassifier(backend="hist_gradient_boosting", random_state=42)
    clf.fit(X, y)

    with tempfile.TemporaryDirectory() as tmp_dir:
        clf.save(tmp_dir)
        loaded_clf = SupervisedAttackClassifier.load(tmp_dir)

        assert loaded_clf._is_fitted is True
        assert loaded_clf.feature_names == clf.feature_names
        orig_preds = clf.predict(X[:5])
        loaded_preds = loaded_clf.predict(X[:5])
        assert np.array_equal(orig_preds, loaded_preds)


def test_supervised_fallback_to_hist_gradient_boosting(synthetic_train_test_data):
    """Verify fallback backend initializes and fits correctly."""
    X, y = synthetic_train_test_data
    clf = SupervisedAttackClassifier(backend="hist_gradient_boosting", random_state=42)
    clf.fit(X, y)
    assert clf.backend == "hist_gradient_boosting"
    preds = clf.predict(X[:5])
    assert len(preds) == 5
