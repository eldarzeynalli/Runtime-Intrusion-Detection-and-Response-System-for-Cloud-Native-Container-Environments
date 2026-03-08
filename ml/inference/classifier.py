"""
ml/inference/classifier.py
---------------------------
Thread-safe inference wrapper for the fine-tuned FT-Transformer
NSL-KDD intrusion classifier.

Loads the saved model + preprocessor from disk.
Accepts either:
  (a) a pre-processed (X_cat, X_num) pair            — low-level API
  (b) a raw NSL-KDD feature dict (from feature_mapper) — high-level API

Returns a ClassificationResult with label + per-class probabilities.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Path bootstrap — ml/training/ must be on sys.path for dataset / ft_transformer
# ---------------------------------------------------------------------------
_INFERENCE_DIR = Path(__file__).resolve().parent
_TRAINING_DIR  = _INFERENCE_DIR.parent / "training"
for _p in [str(_INFERENCE_DIR), str(_TRAINING_DIR)]:
    if _p not in sys.path:
        sys.path.insert(0, _p)
# ---------------------------------------------------------------------------

import numpy as np
import pandas as pd
import torch

from dataset import (                     # type: ignore
    ID2LABEL,
    LABEL2ID,
    NUM_CLASSES,
    NslKddPreprocessor,
)
from ft_transformer import FTTransformer  # type: ignore


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------

@dataclass
class ClassificationResult:
    label:         str            # "normal" | "dos" | "probe" | "r2l" | "u2r"
    label_id:      int
    confidence:    float          # probability of predicted class
    probabilities: Dict[str, float]
    is_anomaly:    bool           # True when label != "normal"
    # Metadata
    container_id:  Optional[str] = None
    src_ip:        Optional[str] = None
    dst_ip:        Optional[str] = None
    dst_port:      Optional[int] = None


# ---------------------------------------------------------------------------
# Classifier
# ---------------------------------------------------------------------------

class NslKddClassifier:
    """
    Loads and runs the fine-tuned FT-Transformer on NSL-KDD features.

    Example:
        clf = NslKddClassifier.from_pretrained("ml/models/fine_tuned")
        feat = mapper.on_close(...)
        df   = mapper.feature_dict_to_df(feat)
        result = clf.classify_df(df)
        print(result.label, result.confidence)
    """

    def __init__(
        self,
        model:        FTTransformer,
        preprocessor: NslKddPreprocessor,
        thresholds:   Optional[np.ndarray] = None,
        device:       str = "cpu",
    ):
        self.model        = model.to(device).eval()
        self.preprocessor = preprocessor
        self.thresholds   = thresholds if thresholds is not None else np.full(NUM_CLASSES, 0.5)
        self.device       = torch.device(device)

    @classmethod
    def from_pretrained(
        cls,
        model_dir: str,
        device:    str = "cpu",
    ) -> "NslKddClassifier":
        """
        Load model + preprocessor from a directory produced by finetune.py.

        Expected files:
          {model_dir}/ft_transformer.pt      — model state dict
          {model_dir}/preprocessor/          — joblib encoders + cardinalities
          {model_dir}/thresholds.npy         — (optional) tuned thresholds
        """
        if not os.path.isdir(model_dir):
            raise FileNotFoundError(
                f"Model directory not found: {model_dir}\n"
                "Run ml/training/finetune.py first."
            )

        prep_dir = os.path.join(model_dir, "preprocessor")
        prep     = NslKddPreprocessor.load(prep_dir)

        # Load hyperparameters saved alongside the model.
        # Falls back to safe defaults if hparams.json is absent (older checkpoints).
        import json
        hparams_path = os.path.join(model_dir, "hparams.json")
        if os.path.exists(hparams_path):
            with open(hparams_path) as _f:
                _hp = json.load(_f)
        else:
            # Legacy fallback — matches config.yaml default (ffn_factor=1.333 → d_ffn=255)
            _hp = {"n_blocks": 3, "n_heads": 8, "ffn_factor": 1.333, "dropout": 0.1}

        model = FTTransformer(
            n_num_features    = 38,
            cat_cardinalities = prep.cat_cardinalities,
            n_classes         = NUM_CLASSES,
            n_blocks          = _hp.get("n_blocks",   3),
            n_heads           = _hp.get("n_heads",    8),
            ffn_factor        = _hp.get("ffn_factor", 1.333),
            dropout           = _hp.get("dropout",    0.1),
        )
        state_path = os.path.join(model_dir, "ft_transformer.pt")
        model.load_state_dict(
            torch.load(state_path, map_location="cpu"),
            strict=True,
        )

        thresholds = None
        thresh_path = os.path.join(model_dir, "thresholds.npy")
        if os.path.exists(thresh_path):
            thresholds = np.load(thresh_path)

        return cls(model, prep, thresholds=thresholds, device=device)

    @torch.inference_mode()
    def classify_df(
        self,
        df:           pd.DataFrame,
        container_id: Optional[str] = None,
        src_ip:       Optional[str] = None,
        dst_ip:       Optional[str] = None,
        dst_port:     Optional[int] = None,
    ) -> ClassificationResult:
        """
        Classify a single-row NSL-KDD feature DataFrame.

        The DataFrame must have the same columns as the training data
        (NUMERICAL_COLS + CATEGORICAL_COLS).  Use EbpfToNslKddMapper
        .feature_dict_to_df() to produce the correct format.
        """
        X_cat, X_num = self.preprocessor.transform(df)
        return self._run(
            X_cat, X_num,
            container_id=container_id,
            src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
        )

    @torch.inference_mode()
    def classify_batch_df(
        self,
        df:           pd.DataFrame,
        container_id: Optional[str] = None,
        src_ip:       Optional[str] = None,
        dst_ip:       Optional[str] = None,
        dst_port:     Optional[int] = None,
    ) -> List[ClassificationResult]:
        """Classify a multi-row DataFrame — one result per row."""
        X_cat, X_num = self.preprocessor.transform(df)
        results = []
        for i in range(len(df)):
            r = self._run(
                X_cat[i:i+1], X_num[i:i+1],
                container_id=container_id,
                src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
            )
            results.append(r)
        return results

    def _run(
        self,
        X_cat:        np.ndarray,
        X_num:        np.ndarray,
        container_id: Optional[str] = None,
        src_ip:       Optional[str] = None,
        dst_ip:       Optional[str] = None,
        dst_port:     Optional[int] = None,
    ) -> ClassificationResult:
        x_cat = torch.from_numpy(X_cat).long().to(self.device)
        x_num = torch.from_numpy(X_num).float().to(self.device)

        logits = self.model(x_num, x_cat)
        proba  = torch.softmax(logits, dim=-1).cpu().numpy()[0]

        # Apply per-class thresholds
        exceeds = proba > self.thresholds
        if exceeds.sum() == 1:
            pred_id = int(np.where(exceeds)[0][0])
        elif exceeds.sum() > 1:
            # Multiple classes exceed threshold: pick highest probability
            masked = np.where(exceeds, proba, 0.0)
            pred_id = int(np.argmax(masked))
        else:
            pred_id = int(np.argmax(proba))

        label      = ID2LABEL[pred_id]
        confidence = float(proba[pred_id])
        prob_dict  = {ID2LABEL[i]: float(proba[i]) for i in range(NUM_CLASSES)}

        return ClassificationResult(
            label         = label,
            label_id      = pred_id,
            confidence    = confidence,
            probabilities = prob_dict,
            is_anomaly    = label != "normal",
            container_id  = container_id,
            src_ip        = src_ip,
            dst_ip        = dst_ip,
            dst_port      = dst_port,
        )
