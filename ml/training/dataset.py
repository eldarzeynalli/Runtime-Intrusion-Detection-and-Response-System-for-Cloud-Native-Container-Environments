"""
ml/training/dataset.py
-----------------------
NSL-KDD dataset loader, preprocessor, and splitter.

NSL-KDD is a refined version of KDD Cup 1999 that removes duplicate records
and rebalances subset sizes.  It ships as two files:
  KDDTrain+.txt  — training set (~125,973 records)
  KDDTest+.txt   — test set  (~22,544 records)

Each record has 41 network-connection features + label + difficulty score.
We use a 5-class scheme: normal | dos | probe | r2l | u2r

Key challenges handled here:
  1. Mixed feature types  — 3 categorical, 38 numerical
  2. Severe class imbalance — U2R has only ~67 training samples
  3. Test-set label shift  — KDDTest+ contains novel attack subtypes
                            not seen in training (handled transparently)

Pipeline:
  load_nslkdd()
    -> _map_labels()           5-class mapping
    -> NslKddPreprocessor      OrdinalEncoder (cat) + MinMaxScaler (num)
    -> split_train_val()       stratified 85/15 split
    -> apply_smote()           SMOTE on training split only
    -> NslKddDataset           PyTorch Dataset wrapper
"""

from __future__ import annotations

import json
import os
from collections import Counter
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd
import torch
from imblearn.over_sampling import SMOTE
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.preprocessing import MinMaxScaler, OrdinalEncoder
from torch.utils.data import Dataset

# ---------------------------------------------------------------------------
# Column definitions
# ---------------------------------------------------------------------------

COLUMNS = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent", "hot",
    "num_failed_logins", "logged_in", "num_compromised", "root_shell",
    "su_attempted", "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds", "is_host_login", "is_guest_login",
    "count", "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate",
    "srv_rerror_rate", "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
    "label", "difficulty",
]

CATEGORICAL_COLS = ["protocol_type", "service", "flag"]
NUMERICAL_COLS = [
    c for c in COLUMNS if c not in CATEGORICAL_COLS + ["label", "difficulty"]
]  # 38 numerical features

# ---------------------------------------------------------------------------
# Label mapping: fine-grained attack type -> 5 macro-classes
# ---------------------------------------------------------------------------

_DOS_ATTACKS = {
    "back", "land", "neptune", "pod", "smurf", "teardrop",
    "apache2", "udpstorm", "processtable", "worm", "mailbomb",
}
_PROBE_ATTACKS = {"ipsweep", "nmap", "portsweep", "satan", "mscan", "saint"}
_R2L_ATTACKS = {
    "ftp_write", "guess_passwd", "httptunnel", "imap", "multihop",
    "named", "phf", "sendmail", "snmpgetattack", "snmpguess",
    "spy", "warezmaster", "warezclient", "xlock", "xsnoop",
}
_U2R_ATTACKS = {
    "buffer_overflow", "loadmodule", "perl", "ps",
    "rootkit", "sqlattack", "xterm",
}

LABEL2ID: Dict[str, int] = {
    "normal": 0,
    "dos":    1,
    "probe":  2,
    "r2l":    3,
    "u2r":    4,
}
ID2LABEL: Dict[int, str] = {v: k for k, v in LABEL2ID.items()}
NUM_CLASSES = len(LABEL2ID)


def _map_label(raw: str) -> str:
    """Map a fine-grained NSL-KDD attack name to one of 5 macro-classes."""
    raw = raw.strip().lower()
    if raw == "normal":
        return "normal"
    if raw in _DOS_ATTACKS:
        return "dos"
    if raw in _PROBE_ATTACKS:
        return "probe"
    if raw in _R2L_ATTACKS:
        return "r2l"
    if raw in _U2R_ATTACKS:
        return "u2r"
    # KDDTest+ contains novel subtypes not in KDDTrain+ — assign conservatively
    return "dos"


# ---------------------------------------------------------------------------
# Raw loader
# ---------------------------------------------------------------------------

def load_nslkdd(data_dir: str) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """
    Load KDDTrain+.txt and KDDTest+.txt from data_dir.

    Returns:
        (train_df, test_df) — each has all COLUMNS plus 'class_label'
        (str) and 'class_id' (int 0-4).
    """
    train_path = os.path.join(data_dir, "KDDTrain+.txt")
    test_path  = os.path.join(data_dir, "KDDTest+.txt")

    for p in (train_path, test_path):
        if not os.path.exists(p):
            raise FileNotFoundError(
                f"NSL-KDD file not found: {p}\n"
                "Download from: https://www.unb.ca/cic/datasets/nsl.html\n"
                "Place KDDTrain+.txt and KDDTest+.txt in ml/data/raw/"
            )

    def _read(path: str) -> pd.DataFrame:
        df = pd.read_csv(path, header=None, names=COLUMNS)
        df["label"]       = df["label"].str.strip().str.lower()
        df["class_label"] = df["label"].map(_map_label)
        df["class_id"]    = df["class_label"].map(LABEL2ID)
        return df

    train_df = _read(train_path)
    test_df  = _read(test_path)

    print(f"Loaded NSL-KDD: {len(train_df):,} train | {len(test_df):,} test")
    print("Train class distribution:")
    for cls, cnt in Counter(train_df["class_label"]).most_common():
        pct = 100 * cnt / len(train_df)
        print(f"  {cls:8s}: {cnt:6,}  ({pct:5.2f}%)")

    return train_df, test_df


# ---------------------------------------------------------------------------
# Preprocessor
# ---------------------------------------------------------------------------

class NslKddPreprocessor:
    """
    Fits encoders on training data, transforms train + test consistently.

    Categorical features -> OrdinalEncoder (integer codes 0..C-1)
    Numerical features   -> MinMaxScaler   [0.0, 1.0]

    Outputs:
      X_cat : np.int32   (N, 3)  — ordinal-encoded protocol_type, service, flag
      X_num : np.float32 (N, 38) — scaled numerical features
    """

    def __init__(self):
        self.cat_encoder = OrdinalEncoder(
            handle_unknown="use_encoded_value",
            unknown_value=-1,
        )
        self.num_scaler = MinMaxScaler()
        self.cat_cardinalities: List[int] = []
        self._fitted = False

    def fit_transform(
        self, df: pd.DataFrame
    ) -> Tuple[np.ndarray, np.ndarray]:
        X_cat = self.cat_encoder.fit_transform(
            df[CATEGORICAL_COLS]
        ).astype(np.int32)
        X_num = self.num_scaler.fit_transform(
            df[NUMERICAL_COLS]
        ).astype(np.float32)
        self.cat_cardinalities = [
            int(len(cats)) for cats in self.cat_encoder.categories_
        ]
        self._fitted = True
        return X_cat, X_num

    def transform(
        self, df: pd.DataFrame
    ) -> Tuple[np.ndarray, np.ndarray]:
        if not self._fitted:
            raise RuntimeError("Call fit_transform() on training data first.")
        X_cat = self.cat_encoder.transform(
            df[CATEGORICAL_COLS]
        ).astype(np.int32)
        X_num = self.num_scaler.transform(
            df[NUMERICAL_COLS]
        ).astype(np.float32)
        return X_cat, X_num

    def save(self, directory: str) -> None:
        import joblib
        os.makedirs(directory, exist_ok=True)
        joblib.dump(self.cat_encoder, os.path.join(directory, "cat_encoder.pkl"))
        joblib.dump(self.num_scaler,  os.path.join(directory, "num_scaler.pkl"))
        with open(os.path.join(directory, "cardinalities.json"), "w") as f:
            json.dump(self.cat_cardinalities, f)
        print(f"Preprocessor saved to {directory}/")

    @classmethod
    def load(cls, directory: str) -> "NslKddPreprocessor":
        import joblib
        obj = cls()
        obj.cat_encoder = joblib.load(
            os.path.join(directory, "cat_encoder.pkl")
        )
        obj.num_scaler = joblib.load(
            os.path.join(directory, "num_scaler.pkl")
        )
        with open(os.path.join(directory, "cardinalities.json")) as f:
            obj.cat_cardinalities = json.load(f)
        obj._fitted = True
        return obj


# ---------------------------------------------------------------------------
# Train / validation split
# ---------------------------------------------------------------------------

def split_train_val(
    X_cat:    np.ndarray,
    X_num:    np.ndarray,
    y:        np.ndarray,
    val_frac: float = 0.15,
    seed:     int   = 42,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray,
           np.ndarray, np.ndarray, np.ndarray]:
    """
    Stratified split of the pre-processed training data into train and val.

    KDDTest+ is always the held-out test set — never touch it during training.
    """
    idx = np.arange(len(y))
    idx_tr, idx_val = train_test_split(
        idx, test_size=val_frac, stratify=y, random_state=seed
    )
    return (
        X_cat[idx_tr], X_num[idx_tr], y[idx_tr],
        X_cat[idx_val], X_num[idx_val], y[idx_val],
    )


def get_stratified_kfold(n_splits: int = 5, seed: int = 42) -> StratifiedKFold:
    """Return a configured StratifiedKFold splitter."""
    return StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=seed)


# ---------------------------------------------------------------------------
# SMOTE oversampling
# ---------------------------------------------------------------------------

def apply_smote(
    X_cat:         np.ndarray,
    X_num:         np.ndarray,
    y:             np.ndarray,
    seed:          int = 42,
    k_neighbors:   int = 5,
    max_per_class: int = 10000,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """
    Apply SMOTE to oversample minority classes (R2L, U2R) in the
    combined feature space.

    Args:
        max_per_class: Cap the target count for each minority class.
                       Majority classes (above this threshold) are left
                       untouched.  This avoids ballooning the training set
                       when the majority class is very large (e.g. normal
                       has 57k samples — without a cap SMOTE would generate
                       57k synthetic samples for *every* class, creating
                       a 286k-sample dataset that is slow to train).
                       Default 10 000 keeps training fast while still
                       giving rare classes meaningful representation.

    Categorical features are rounded back to the nearest integer after
    resampling to maintain valid ordinal codes.

    IMPORTANT: Only call on training data.  Never apply to val/test.
    """
    before = Counter(y.tolist())

    # Build a sampling_strategy dict: target counts for minority classes only.
    # Majority classes that already exceed max_per_class are left as-is.
    majority_count = max(before.values())
    target_count   = min(max_per_class, majority_count)

    sampling_strategy = {
        cls_id: max(cnt, target_count) if cnt < target_count else cnt
        for cls_id, cnt in before.items()
    }

    X_combined = np.hstack([X_cat.astype(np.float32), X_num])

    # k_neighbors must be < the smallest class count
    min_count = min(before.values())
    k = min(k_neighbors, min_count - 1)
    if k < 1:
        print("WARNING: SMOTE skipped — a class has < 2 samples.")
        return X_cat, X_num, y

    smote = SMOTE(
        sampling_strategy=sampling_strategy,
        k_neighbors=k,
        random_state=seed,
    )
    X_res, y_res = smote.fit_resample(X_combined, y)

    n_cat = X_cat.shape[1]
    X_cat_res = np.round(X_res[:, :n_cat]).astype(np.int32)
    X_num_res = X_res[:, n_cat:].astype(np.float32)

    after = Counter(y_res.tolist())
    print(f"SMOTE resampling (max_per_class={max_per_class:,}):")
    for cls_id in range(NUM_CLASSES):
        label = ID2LABEL[cls_id]
        b = before.get(cls_id, 0)
        a = after.get(cls_id, 0)
        print(f"  {label:8s}: {b:6,} -> {a:6,}  (+{a - b:,} synthetic)")

    return X_cat_res, X_num_res, y_res


# ---------------------------------------------------------------------------
# Class weights
# ---------------------------------------------------------------------------

def compute_class_weights(y: np.ndarray) -> torch.Tensor:
    """
    Inverse-frequency weights for nn.CrossEntropyLoss(weight=...).
    weight_i = N / (C * n_i)
    """
    counts = Counter(y.tolist())
    N = len(y)
    weights = torch.zeros(NUM_CLASSES, dtype=torch.float32)
    for cls_id in range(NUM_CLASSES):
        n_i = counts.get(cls_id, 1)
        weights[cls_id] = N / (NUM_CLASSES * n_i)
    print("Class weights (for loss):")
    for cls_id, w in enumerate(weights.tolist()):
        print(f"  {ID2LABEL[cls_id]:8s}: {w:.4f}")
    return weights


# ---------------------------------------------------------------------------
# PyTorch Dataset
# ---------------------------------------------------------------------------

class NslKddDataset(Dataset):
    """
    PyTorch Dataset wrapping pre-processed NSL-KDD arrays.

    Each item is a dict:
      'x_cat'  : LongTensor  (3,)  — ordinal-encoded categorical features
      'x_num'  : FloatTensor (38,) — scaled numerical features
      'labels' : LongTensor  ()    — class id [0..4]
    """

    def __init__(
        self,
        X_cat: np.ndarray,
        X_num: np.ndarray,
        y:     np.ndarray,
    ):
        self.X_cat = torch.from_numpy(X_cat).long()
        self.X_num = torch.from_numpy(X_num).float()
        self.y     = torch.from_numpy(y.astype(np.int64)).long()

    def __len__(self) -> int:
        return len(self.y)

    def __getitem__(self, idx: int) -> dict:
        return {
            "x_cat":  self.X_cat[idx],
            "x_num":  self.X_num[idx],
            "labels": self.y[idx],
        }

    def class_distribution(self) -> Dict[str, int]:
        counts = Counter(self.y.tolist())
        return {ID2LABEL[k]: v for k, v in sorted(counts.items())}
