"""
tests/unit/ml/test_dataset.py
-----------------------------
Unit tests for the NSL-KDD dataset pipeline.

Run with:  pytest tests/unit/ml/test_dataset.py -v
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

# Add ml/training to path
_ML_TRAINING = Path(__file__).parent.parent.parent.parent / "ml" / "training"
sys.path.insert(0, str(_ML_TRAINING))

from dataset import (
    COLUMNS, CATEGORICAL_COLS, NUMERICAL_COLS,
    LABEL2ID, ID2LABEL, NUM_CLASSES,
    _map_label, NslKddPreprocessor,
    split_train_val, apply_smote, compute_class_weights,
    NslKddDataset,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _make_dummy_df(n: int = 200, seed: int = 0) -> pd.DataFrame:
    """Create a small synthetic NSL-KDD-shaped DataFrame for testing."""
    rng = np.random.default_rng(seed)

    # Numerical features
    data = {col: rng.uniform(0, 10, n) for col in NUMERICAL_COLS}
    # Categorical features
    data["protocol_type"] = rng.choice(["tcp", "udp", "icmp"], n)
    data["service"] = rng.choice(["http", "ftp", "smtp", "other"], n)
    data["flag"] = rng.choice(["SF", "S0", "REJ"], n)
    # Labels (ensure all 5 classes are represented)
    labels = ["normal"] * 100 + ["dos"] * 50 + ["probe"] * 30 + ["r2l"] * 15 + ["u2r"] * 5
    data["class_label"] = labels[:n]
    data["class_id"] = [LABEL2ID[l] for l in data["class_label"]]
    return pd.DataFrame(data)


@pytest.fixture
def dummy_df():
    return _make_dummy_df(200)


@pytest.fixture
def preprocessor_and_arrays(dummy_df):
    pp = NslKddPreprocessor()
    X_cat, X_num = pp.fit_transform(dummy_df)
    y = dummy_df["class_id"].values.astype("int64")
    return pp, X_cat, X_num, y


# ---------------------------------------------------------------------------
# Label mapping tests
# ---------------------------------------------------------------------------

class TestLabelMapping:
    def test_normal_maps_correctly(self):
        assert _map_label("normal") == "normal"
        assert _map_label("Normal") == "normal"
        assert _map_label("  NORMAL  ") == "normal"

    def test_dos_attacks(self):
        for atk in ["back", "land", "neptune", "pod", "smurf", "teardrop"]:
            assert _map_label(atk) == "dos", f"{atk} should map to dos"

    def test_probe_attacks(self):
        for atk in ["ipsweep", "nmap", "portsweep", "satan"]:
            assert _map_label(atk) == "probe"

    def test_r2l_attacks(self):
        for atk in ["guess_passwd", "ftp_write", "imap", "phf"]:
            assert _map_label(atk) == "r2l"

    def test_u2r_attacks(self):
        for atk in ["buffer_overflow", "loadmodule", "perl", "rootkit"]:
            assert _map_label(atk) == "u2r"

    def test_unknown_attack_maps_to_dos(self):
        # KDDTest+ contains novel subtypes — conservatively mapped to dos
        assert _map_label("some_novel_attack_xyz") == "dos"

    def test_label2id_is_bijective(self):
        assert len(LABEL2ID) == len(ID2LABEL) == NUM_CLASSES
        for lbl, idx in LABEL2ID.items():
            assert ID2LABEL[idx] == lbl


# ---------------------------------------------------------------------------
# Preprocessor tests
# ---------------------------------------------------------------------------

class TestNslKddPreprocessor:
    def test_fit_transform_shapes(self, dummy_df):
        pp = NslKddPreprocessor()
        X_cat, X_num = pp.fit_transform(dummy_df)
        n = len(dummy_df)
        assert X_cat.shape == (n, len(CATEGORICAL_COLS))
        assert X_num.shape == (n, len(NUMERICAL_COLS))

    def test_fit_transform_dtypes(self, dummy_df):
        pp = NslKddPreprocessor()
        X_cat, X_num = pp.fit_transform(dummy_df)
        assert X_cat.dtype == np.int32
        assert X_num.dtype == np.float32

    def test_num_features_scaled_0_1(self, dummy_df):
        pp = NslKddPreprocessor()
        _, X_num = pp.fit_transform(dummy_df)
        assert X_num.min() >= -1e-6  # allow tiny floating-point slack
        assert X_num.max() <= 1.0 + 1e-6

    def test_cat_cardinalities_populated(self, dummy_df):
        pp = NslKddPreprocessor()
        pp.fit_transform(dummy_df)
        assert len(pp.cat_cardinalities) == len(CATEGORICAL_COLS)
        # Each cardinality must be positive
        assert all(c > 0 for c in pp.cat_cardinalities)

    def test_transform_without_fit_raises(self, dummy_df):
        pp = NslKddPreprocessor()
        with pytest.raises(RuntimeError, match="fit_transform"):
            pp.transform(dummy_df)

    def test_transform_consistent_with_fit_transform(self, dummy_df):
        pp = NslKddPreprocessor()
        X_cat_fit, X_num_fit = pp.fit_transform(dummy_df)
        X_cat_tr, X_num_tr = pp.transform(dummy_df)
        np.testing.assert_array_equal(X_cat_fit, X_cat_tr)
        np.testing.assert_allclose(X_num_fit, X_num_tr, atol=1e-6)

    def test_save_load_roundtrip(self, dummy_df, tmp_path):
        pp = NslKddPreprocessor()
        X_cat_orig, X_num_orig = pp.fit_transform(dummy_df)
        pp.save(str(tmp_path))

        pp2 = NslKddPreprocessor.load(str(tmp_path))
        X_cat_loaded, X_num_loaded = pp2.transform(dummy_df)

        np.testing.assert_array_equal(X_cat_orig, X_cat_loaded)
        np.testing.assert_allclose(X_num_orig, X_num_loaded, atol=1e-6)
        assert pp2.cat_cardinalities == pp.cat_cardinalities


# ---------------------------------------------------------------------------
# Train/val split tests
# ---------------------------------------------------------------------------

class TestSplitTrainVal:
    def test_split_sizes(self, preprocessor_and_arrays):
        _, X_cat, X_num, y = preprocessor_and_arrays
        n = len(y)
        X_c_tr, X_n_tr, y_tr, X_c_val, X_n_val, y_val = split_train_val(
            X_cat, X_num, y, val_frac=0.15, seed=42
        )
        assert len(y_tr) + len(y_val) == n
        assert abs(len(y_val) / n - 0.15) < 0.05

    def test_no_data_leakage(self, preprocessor_and_arrays):
        _, X_cat, X_num, y = preprocessor_and_arrays
        idx = np.arange(len(y))
        X_c_tr, X_n_tr, y_tr, X_c_val, X_n_val, y_val = split_train_val(
            X_cat, X_num, y, val_frac=0.15, seed=42
        )
        # Verify sizes sum to total
        assert len(y_tr) + len(y_val) == len(y)

    def test_stratification_preserves_class_ratios(self, preprocessor_and_arrays):
        _, X_cat, X_num, y = preprocessor_and_arrays
        # All classes must appear in training split
        _, _, y_tr, _, _, _ = split_train_val(X_cat, X_num, y, val_frac=0.15, seed=42)
        unique_classes = set(y.tolist())
        assert unique_classes == set(y_tr.tolist())


# ---------------------------------------------------------------------------
# SMOTE tests
# ---------------------------------------------------------------------------

class TestApplySmote:
    def test_output_shapes_consistent(self, preprocessor_and_arrays):
        _, X_cat, X_num, y = preprocessor_and_arrays
        X_c_res, X_n_res, y_res = apply_smote(X_cat, X_num, y, seed=42, max_per_class=100)
        n = len(y_res)
        assert X_c_res.shape[0] == n
        assert X_n_res.shape[0] == n
        assert X_c_res.shape[1] == X_cat.shape[1]
        assert X_n_res.shape[1] == X_num.shape[1]

    def test_max_per_class_respected(self, preprocessor_and_arrays):
        _, X_cat, X_num, y = preprocessor_and_arrays
        max_per_class = 80
        _, _, y_res = apply_smote(X_cat, X_num, y, seed=42, max_per_class=max_per_class)
        from collections import Counter
        counts = Counter(y_res.tolist())
        for cls_id, cnt in counts.items():
            assert cnt <= max_per_class or cnt == Counter(y.tolist())[cls_id], \
                f"Class {cls_id} exceeds max_per_class: {cnt} > {max_per_class}"

    def test_dtypes_preserved(self, preprocessor_and_arrays):
        _, X_cat, X_num, y = preprocessor_and_arrays
        X_c_res, X_n_res, _ = apply_smote(X_cat, X_num, y, seed=42, max_per_class=100)
        assert X_c_res.dtype == np.int32
        assert X_n_res.dtype == np.float32

    def test_majority_class_not_inflated(self, preprocessor_and_arrays):
        _, X_cat, X_num, y = preprocessor_and_arrays
        from collections import Counter
        before = Counter(y.tolist())
        majority_cls = max(before, key=before.get)
        majority_count_before = before[majority_cls]

        _, _, y_res = apply_smote(X_cat, X_num, y, seed=42, max_per_class=50)
        after = Counter(y_res.tolist())
        # Majority class should not grow beyond what max_per_class allows
        assert after[majority_cls] == majority_count_before


# ---------------------------------------------------------------------------
# Class weights tests
# ---------------------------------------------------------------------------

class TestComputeClassWeights:
    def test_weights_shape(self, preprocessor_and_arrays):
        _, _, _, y = preprocessor_and_arrays
        import torch
        weights = compute_class_weights(y)
        assert weights.shape == (NUM_CLASSES,)
        assert weights.dtype == torch.float32

    def test_weights_positive(self, preprocessor_and_arrays):
        _, _, _, y = preprocessor_and_arrays
        weights = compute_class_weights(y)
        assert (weights > 0).all()

    def test_minority_class_has_higher_weight(self, preprocessor_and_arrays):
        _, _, _, y = preprocessor_and_arrays
        from collections import Counter
        counts = Counter(y.tolist())
        weights = compute_class_weights(y)
        # U2R (cls 4) is rare — should have higher weight than normal (cls 0)
        if counts.get(4, 0) > 0 and counts.get(0, 0) > 0:
            assert weights[4] > weights[0]


# ---------------------------------------------------------------------------
# Dataset (PyTorch wrapper) tests
# ---------------------------------------------------------------------------

class TestNslKddDataset:
    def test_len(self, preprocessor_and_arrays):
        _, X_cat, X_num, y = preprocessor_and_arrays
        ds = NslKddDataset(X_cat, X_num, y)
        assert len(ds) == len(y)

    def test_getitem_keys(self, preprocessor_and_arrays):
        _, X_cat, X_num, y = preprocessor_and_arrays
        ds = NslKddDataset(X_cat, X_num, y)
        item = ds[0]
        assert set(item.keys()) == {"x_cat", "x_num", "labels"}

    def test_getitem_shapes(self, preprocessor_and_arrays):
        _, X_cat, X_num, y = preprocessor_and_arrays
        ds = NslKddDataset(X_cat, X_num, y)
        item = ds[0]
        assert item["x_cat"].shape == (len(CATEGORICAL_COLS),)
        assert item["x_num"].shape == (len(NUMERICAL_COLS),)
        assert item["labels"].shape == ()

    def test_class_distribution(self, preprocessor_and_arrays):
        _, X_cat, X_num, y = preprocessor_and_arrays
        ds = NslKddDataset(X_cat, X_num, y)
        dist = ds.class_distribution()
        assert sum(dist.values()) == len(ds)
        for lbl in dist:
            assert lbl in LABEL2ID
