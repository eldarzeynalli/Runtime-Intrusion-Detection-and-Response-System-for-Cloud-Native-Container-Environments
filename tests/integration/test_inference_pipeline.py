"""
tests/integration/test_inference_pipeline.py
--------------------------------------------
Integration test: end-to-end inference pipeline.

Requires the trained model at ml/models/fine_tuned/ft_transformer.pt.
Skip automatically if model is not present.

Run with:  pytest tests/integration/ -v
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
import torch

PROJECT_ROOT = Path(__file__).parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "ml" / "training"))
sys.path.insert(0, str(PROJECT_ROOT / "ml" / "inference"))

MODEL_PATH = PROJECT_ROOT / "ml" / "models" / "fine_tuned" / "ft_transformer.pt"
PREPROCESSOR_PATH = PROJECT_ROOT / "ml" / "models" / "fine_tuned" / "preprocessor"

pytestmark = pytest.mark.skipif(
    not MODEL_PATH.exists(),
    reason=f"Trained model not found at {MODEL_PATH}. Run training first."
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def classifier():
    from classifier import NslKddClassifier
    return NslKddClassifier.from_pretrained(str(MODEL_PATH.parent))


@pytest.fixture
def sample_connection_df():
    """A synthetic NSL-KDD-formatted row (normal connection)."""
    from dataset import NUMERICAL_COLS, CATEGORICAL_COLS
    row = {col: 0.0 for col in NUMERICAL_COLS}
    row.update({
        "duration": 0,
        "src_bytes": 181,
        "dst_bytes": 5450,
        "count": 8,
        "srv_count": 8,
        "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0,
        "serror_rate": 0.0,
        "rerror_rate": 0.0,
    })
    row["protocol_type"] = "tcp"
    row["service"] = "http"
    row["flag"] = "SF"
    return pd.DataFrame([row])


@pytest.fixture
def sample_dos_df():
    """A synthetic NSL-KDD-formatted row (DoS-like connection)."""
    from dataset import NUMERICAL_COLS, CATEGORICAL_COLS
    row = {col: 0.0 for col in NUMERICAL_COLS}
    row.update({
        "duration": 0,
        "src_bytes": 0,
        "dst_bytes": 0,
        "count": 511,
        "srv_count": 511,
        "serror_rate": 1.0,
        "srv_serror_rate": 1.0,
        "same_srv_rate": 1.0,
        "dst_host_count": 255,
        "dst_host_serror_rate": 1.0,
    })
    row["protocol_type"] = "tcp"
    row["service"] = "http"
    row["flag"] = "S0"
    return pd.DataFrame([row])


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestClassifierLoading:
    def test_model_loads(self, classifier):
        assert classifier is not None

    def test_preprocessor_loaded(self, classifier):
        assert classifier.preprocessor is not None
        assert classifier.preprocessor._fitted


class TestSingleClassification:
    def test_classify_returns_result(self, classifier, sample_connection_df):
        result = classifier.classify_df(sample_connection_df)
        assert result is not None

    def test_result_has_required_fields(self, classifier, sample_connection_df):
        result = classifier.classify_df(sample_connection_df)
        assert hasattr(result, "label")
        assert hasattr(result, "label_id")
        assert hasattr(result, "confidence")
        assert hasattr(result, "probabilities")
        assert hasattr(result, "is_anomaly")

    def test_confidence_in_valid_range(self, classifier, sample_connection_df):
        result = classifier.classify_df(sample_connection_df)
        assert 0.0 <= result.confidence <= 1.0

    def test_probabilities_sum_to_1(self, classifier, sample_connection_df):
        result = classifier.classify_df(sample_connection_df)
        prob_sum = sum(result.probabilities.values())
        assert abs(prob_sum - 1.0) < 1e-4

    def test_label_is_valid_class(self, classifier, sample_connection_df):
        from dataset import LABEL2ID
        result = classifier.classify_df(sample_connection_df)
        assert result.label in LABEL2ID

    def test_label_id_matches_label(self, classifier, sample_connection_df):
        from dataset import LABEL2ID
        result = classifier.classify_df(sample_connection_df)
        assert result.label_id == LABEL2ID[result.label]

    def test_is_anomaly_flag_consistent(self, classifier, sample_connection_df):
        result = classifier.classify_df(sample_connection_df)
        # is_anomaly must always be consistent with the label
        if result.label == "normal":
            assert not result.is_anomaly, "normal label should have is_anomaly=False"
        else:
            assert result.is_anomaly, f"attack label '{result.label}' should have is_anomaly=True"


class TestBatchClassification:
    def test_batch_classify(self, classifier, sample_connection_df, sample_dos_df):
        batch_df = pd.concat([sample_connection_df, sample_dos_df], ignore_index=True)
        results = classifier.classify_batch_df(batch_df)
        assert len(results) == 2

    def test_batch_all_results_valid(self, classifier, sample_connection_df):
        from dataset import LABEL2ID
        batch_df = pd.concat([sample_connection_df] * 5, ignore_index=True)
        results = classifier.classify_batch_df(batch_df)
        for r in results:
            assert r.label in LABEL2ID
            assert 0.0 <= r.confidence <= 1.0

    def test_batch_consistent_with_single(self, classifier, sample_connection_df):
        single = classifier.classify_df(sample_connection_df)
        batch = classifier.classify_batch_df(sample_connection_df)
        assert len(batch) == 1
        assert batch[0].label == single.label
        assert abs(batch[0].confidence - single.confidence) < 1e-4
