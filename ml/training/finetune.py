"""
ml/training/finetune.py
------------------------
Main training script for the NSL-KDD intrusion classifier.

Trains two models and runs a full ablation study:

  1. FT-Transformer  (main model)
       - Feature Tokenizer + Transformer encoder (3 blocks, d=192)
       - Class-weighted CrossEntropy loss
       - SMOTE oversampling on training data
       - Per-class threshold tuning post-training
       - Fine-tuning: optionally freeze early layers + load a checkpoint

  2. XGBoost baseline
       - Per-sample weighting for class imbalance
       - Same SMOTE-resampled training data
       - Evaluated on same test split for fair comparison

  3. Ablation study
       Disables one technique at a time to isolate each contribution:
         - No SMOTE
         - No class weights
         - No threshold tuning

All experiments tracked with MLflow. Random seeds fixed for reproducibility.

Usage:
    # From project root:
    python ml/training/finetune.py --config ml/training/config.yaml
    # From ml/training/:
    python finetune.py --config config.yaml --dry-run
    python finetune.py --skip-xgb --skip-ablation   # fast dev iteration
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import random
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

# Make sibling modules (dataset, ft_transformer, evaluate) importable
# regardless of which directory the script is invoked from.
_TRAINING_DIR = Path(__file__).parent.resolve()
_PROJECT_ROOT = _TRAINING_DIR.parent.parent
if str(_TRAINING_DIR) not in sys.path:
    sys.path.insert(0, str(_TRAINING_DIR))

import mlflow
import numpy as np
import torch
import torch.nn as nn
import yaml
from torch.optim import AdamW
from torch.optim.lr_scheduler import OneCycleLR
from torch.utils.data import DataLoader

from dataset import (
    ID2LABEL,
    NUM_CLASSES,
    NslKddDataset,
    NslKddPreprocessor,
    apply_smote,
    compute_class_weights,
    load_nslkdd,
    split_train_val,
)
from evaluate import (
    _apply_thresholds,
    evaluate_predictions,
    plot_confusion_matrix,
    run_ablation,
    tune_thresholds,
)
from ft_transformer import FTTransformer

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
log = logging.getLogger("ids.finetune")

# ---------------------------------------------------------------------------
# Default configuration (overridden by config.yaml)
# ---------------------------------------------------------------------------

DEFAULT_CFG: Dict[str, Any] = {
    "raw_data_dir":          "ml/data/raw",
    "output_dir":            "ml/models/fine_tuned",
    "val_frac":              0.15,
    "seed":                  42,
    # FT-Transformer
    "d_token":               192,
    "n_blocks":              3,
    "n_heads":               8,
    "ffn_factor":            1.333,
    "dropout":               0.1,
    # Optional pretrained checkpoint for fine-tuning (leave None to train from scratch)
    "pretrained_checkpoint": None,
    "freeze_blocks":         0,
    # Training loop
    "epochs":                30,
    "batch_size":            512,
    "lr":                    1e-3,
    "weight_decay":          1e-5,
    "patience":              5,
    # Imbalance techniques
    "use_smote":             True,
    "use_class_weights":     True,
    "use_threshold_tune":    True,
    "smote_max_per_class":   10000,   # cap minority class size after SMOTE
    # MLflow
    "mlflow_uri":            "mlruns",
    "experiment":            "ids-nslkdd-classifier",
}


def load_cfg(path: Optional[str]) -> Dict[str, Any]:
    cfg = DEFAULT_CFG.copy()
    if path and os.path.exists(path):
        with open(path) as f:
            cfg.update(yaml.safe_load(f) or {})
    # Resolve relative paths against the project root so the script can be
    # run from any working directory (project root, ml/, or ml/training/).
    for key in ("raw_data_dir", "output_dir"):
        p = Path(cfg[key])
        if not p.is_absolute():
            candidate = _PROJECT_ROOT / p
            cfg[key] = str(candidate)
    return cfg


def fix_seeds(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    os.environ["PYTHONHASHSEED"] = str(seed)


# ---------------------------------------------------------------------------
# FT-Transformer training loop
# ---------------------------------------------------------------------------

def train_ft_transformer(
    train_ds:     NslKddDataset,
    val_ds:       NslKddDataset,
    test_ds:      NslKddDataset,
    preprocessor: NslKddPreprocessor,
    cfg:          Dict[str, Any],
    run_label:    str = "ft-transformer",
) -> Tuple[FTTransformer, Dict[str, float]]:
    """Train one FT-Transformer run. Returns (best_model, test_metrics)."""
    model, _ = fit_ft_transformer(train_ds, val_ds, preprocessor, cfg, run_label)
    return _evaluate_ft_on_test(model, val_ds, test_ds, cfg, run_label)


def fit_ft_transformer(
    train_ds:     NslKddDataset,
    val_ds:       NslKddDataset,
    preprocessor: NslKddPreprocessor,
    cfg:          Dict[str, Any],
    run_label:    str = "ft-transformer",
) -> Tuple[FTTransformer, list]:
    """
    Train with early stopping on validation macro-F1. Never sees the test set.

    Returns (best_model_on_cpu, history) where history is a list of
    {"epoch", "train_loss", "val_f1_macro"} dicts.
    """
    log_to_mlflow = cfg.get("log_mlflow", True)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    log.info("Training FT-Transformer [%s] on %s", run_label, device)

    model = FTTransformer(
        n_num_features    = 38,
        cat_cardinalities = preprocessor.cat_cardinalities,
        d_token           = cfg["d_token"],
        n_blocks          = cfg["n_blocks"],
        n_heads           = cfg["n_heads"],
        ffn_factor        = cfg["ffn_factor"],
        dropout           = cfg["dropout"],
        n_classes         = NUM_CLASSES,
    ).to(device)

    # Optional: load pretrained checkpoint and freeze early layers
    if cfg.get("pretrained_checkpoint") and os.path.exists(cfg["pretrained_checkpoint"]):
        state = torch.load(cfg["pretrained_checkpoint"], map_location=device)
        model.load_state_dict(state, strict=False)
        log.info("Loaded checkpoint: %s", cfg["pretrained_checkpoint"])
        if cfg["freeze_blocks"] > 0:
            model.freeze_all_but_head(n_unfreeze_blocks=cfg["freeze_blocks"])

    # Loss: class-weighted or plain CrossEntropy
    if cfg["use_class_weights"]:
        weights   = compute_class_weights(train_ds.y.numpy()).to(device)
        criterion = nn.CrossEntropyLoss(weight=weights)
    else:
        criterion = nn.CrossEntropyLoss()

    optimizer = AdamW(
        filter(lambda p: p.requires_grad, model.parameters()),
        lr=cfg["lr"],
        weight_decay=cfg["weight_decay"],
    )
    train_loader = DataLoader(
        train_ds, batch_size=cfg["batch_size"],
        shuffle=True, num_workers=cfg.get("num_workers", 2),
        pin_memory=device.type == "cuda",
    )
    scheduler = OneCycleLR(
        optimizer,
        max_lr=cfg["lr"],
        steps_per_epoch=len(train_loader),
        epochs=cfg["epochs"],
        pct_start=0.1,
    )

    ckpt_dir = os.path.join(cfg["output_dir"], "checkpoints", run_label)
    os.makedirs(ckpt_dir, exist_ok=True)

    best_val_f1  = 0.0
    best_state   = None
    patience_ctr = 0
    history: list = []

    for epoch in range(1, cfg["epochs"] + 1):
        # -- train --
        model.train()
        epoch_loss = 0.0
        for batch in train_loader:
            x_num  = batch["x_num"].to(device)
            x_cat  = batch["x_cat"].to(device)
            labels = batch["labels"].to(device)
            optimizer.zero_grad()
            loss = criterion(model(x_num, x_cat), labels)
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.0)
            optimizer.step()
            scheduler.step()
            epoch_loss += loss.item()

        avg_loss = epoch_loss / len(train_loader)

        # -- validate --
        val_f1, _ = _quick_eval(model, val_ds, device, cfg["batch_size"])
        log.info("Epoch %3d | loss=%.4f | val_macro_f1=%.4f", epoch, avg_loss, val_f1)
        history.append({"epoch": epoch, "train_loss": avg_loss, "val_f1_macro": val_f1})
        if log_to_mlflow:
            mlflow.log_metrics({
                f"{run_label}/train_loss":   avg_loss,
                f"{run_label}/val_f1_macro": val_f1,
            }, step=epoch)

        # -- early stopping --
        if val_f1 > best_val_f1:
            best_val_f1  = val_f1
            best_state   = {k: v.cpu().clone() for k, v in model.state_dict().items()}
            patience_ctr = 0
            torch.save(best_state, os.path.join(ckpt_dir, "best.pt"))
        else:
            patience_ctr += 1
            if patience_ctr >= cfg["patience"]:
                log.info("Early stopping at epoch %d (patience=%d)", epoch, cfg["patience"])
                break

    # Restore best weights
    if best_state:
        model.load_state_dict(best_state)
    model.to("cpu")
    return model, history


def _evaluate_ft_on_test(
    model:     FTTransformer,
    val_ds:    NslKddDataset,
    test_ds:   NslKddDataset,
    cfg:       Dict[str, Any],
    run_label: str,
) -> Tuple[FTTransformer, Dict[str, float]]:
    # -- threshold tuning on the VALIDATION split only --
    # Thresholds are chosen on validation predictions and then frozen; the
    # test set is only ever used for the final, one-shot evaluation.
    thresholds = np.full(NUM_CLASSES, 0.5)
    if cfg["use_threshold_tune"]:
        _, val_proba = _predict(model, val_ds, torch.device("cpu"), cfg["batch_size"])
        thresholds = tune_thresholds(val_ds.y.numpy(), val_proba)
    model.thresholds_ = thresholds  # picked up by main() for deployment

    # -- test evaluation (one shot, frozen thresholds) --
    y_pred, y_proba = _predict(model, test_ds, torch.device("cpu"), cfg["batch_size"])
    y_true = test_ds.y.numpy()

    if cfg["use_threshold_tune"]:
        y_pred = _apply_thresholds(y_proba, thresholds)

    test_metrics = evaluate_predictions(y_true, y_pred, y_proba, label=run_label)
    plot_confusion_matrix(
        y_true, y_pred,
        output_dir=os.path.join(cfg["output_dir"], "plots"),
        filename=f"cm_{run_label}.png",
        title=run_label,
    )
    return model, test_metrics


# ---------------------------------------------------------------------------
# XGBoost baseline
# ---------------------------------------------------------------------------

def train_xgboost(
    X_cat_tr: np.ndarray, X_num_tr: np.ndarray, y_tr: np.ndarray,
    X_cat_te: np.ndarray, X_num_te: np.ndarray, y_te: np.ndarray,
    cfg: Dict[str, Any],
) -> Dict[str, float]:
    try:
        from xgboost import XGBClassifier  # type: ignore
    except ImportError:
        log.warning("xgboost not installed — skipping. pip install xgboost")
        return {}

    log.info("Training XGBoost baseline...")
    X_tr = np.hstack([X_cat_tr.astype(np.float32), X_num_tr])
    X_te = np.hstack([X_cat_te.astype(np.float32), X_num_te])

    counts  = np.bincount(y_tr, minlength=NUM_CLASSES)
    sw = np.array([
        len(y_tr) / (NUM_CLASSES * max(counts[lbl], 1)) for lbl in y_tr
    ], dtype=np.float32)

    clf = XGBClassifier(
        n_estimators=500, max_depth=6, learning_rate=0.05,
        subsample=0.8, colsample_bytree=0.8,
        eval_metric="mlogloss", random_state=cfg["seed"], n_jobs=-1,
        tree_method="hist",
    )
    # No eval_set: the test set must not be observed during fitting.
    clf.fit(X_tr, y_tr, sample_weight=sw)

    y_pred  = clf.predict(X_te)
    y_proba = clf.predict_proba(X_te)
    metrics = evaluate_predictions(y_te, y_pred, y_proba, label="xgboost")
    plot_confusion_matrix(
        y_te, y_pred,
        output_dir=os.path.join(cfg["output_dir"], "plots"),
        filename="cm_xgboost.png",
        title="XGBoost baseline",
    )
    return metrics


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

@torch.inference_mode()
def _predict(
    model: FTTransformer,
    ds:    NslKddDataset,
    device: torch.device,
    batch_size: int,
) -> Tuple[np.ndarray, np.ndarray]:
    model.eval()
    loader = DataLoader(ds, batch_size=batch_size, shuffle=False)
    all_logits = []
    for batch in loader:
        logits = model(batch["x_num"].to(device), batch["x_cat"].to(device))
        all_logits.append(logits.cpu())
    proba  = torch.softmax(torch.cat(all_logits, 0), dim=-1).numpy()
    y_pred = np.argmax(proba, axis=-1)
    return y_pred, proba


@torch.inference_mode()
def _quick_eval(
    model: FTTransformer,
    ds:    NslKddDataset,
    device: torch.device,
    batch_size: int,
) -> Tuple[float, np.ndarray]:
    from sklearn.metrics import f1_score
    y_pred, _ = _predict(model, ds, device, batch_size)
    f1 = f1_score(ds.y.numpy(), y_pred, average="macro", zero_division=0)
    return float(f1), y_pred


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--config",        default=None)
    p.add_argument("--dry-run",       action="store_true")
    p.add_argument("--skip-xgb",      action="store_true")
    p.add_argument("--skip-ablation", action="store_true")
    args = p.parse_args()

    cfg = load_cfg(args.config)
    fix_seeds(cfg["seed"])
    log.info("Config: %s", cfg)

    mlflow.set_tracking_uri(cfg["mlflow_uri"])
    mlflow.set_experiment(cfg["experiment"])

    # ---- Load + preprocess ----
    train_df, test_df = load_nslkdd(cfg["raw_data_dir"])
    prep = NslKddPreprocessor()
    X_cat_full, X_num_full = prep.fit_transform(train_df)
    y_full  = train_df["class_id"].values.astype(np.int64)
    X_cat_te, X_num_te = prep.transform(test_df)
    y_te    = test_df["class_id"].values.astype(np.int64)
    prep.save(os.path.join(cfg["output_dir"], "preprocessor"))

    # ---- Train/val split ----
    (X_cat_tr, X_num_tr, y_tr,
     X_cat_val, X_num_val, y_val) = split_train_val(
        X_cat_full, X_num_full, y_full,
        val_frac=cfg["val_frac"], seed=cfg["seed"],
    )
    log.info("train=%d  val=%d  test=%d", len(y_tr), len(y_val), len(y_te))

    if args.dry_run:
        log.info("Dry run complete."); return

    # ---- SMOTE (training split only) ----
    if cfg["use_smote"]:
        X_cat_tr, X_num_tr, y_tr = apply_smote(
            X_cat_tr, X_num_tr, y_tr,
            seed=cfg["seed"],
            max_per_class=cfg["smote_max_per_class"],
        )

    train_ds = NslKddDataset(X_cat_tr,  X_num_tr,  y_tr)
    val_ds   = NslKddDataset(X_cat_val, X_num_val, y_val)
    test_ds  = NslKddDataset(X_cat_te,  X_num_te,  y_te)

    ablation: Dict[str, Dict[str, float]] = {}

    with mlflow.start_run(run_name="ids-nslkdd-full"):
        mlflow.log_params(cfg)

        # 1. Main FT-Transformer
        model, full_m = train_ft_transformer(
            train_ds, val_ds, test_ds, prep, cfg,
            run_label="ft-transformer-full",
        )
        ablation["FT-Transformer (full)"] = full_m
        os.makedirs(cfg["output_dir"], exist_ok=True)
        torch.save(model.state_dict(), os.path.join(cfg["output_dir"], "ft_transformer.pt"))
        # Validation-tuned thresholds, loaded by ml/inference/classifier.py
        np.save(os.path.join(cfg["output_dir"], "thresholds.npy"), model.thresholds_)

        # Save hyperparameters so classifier.py can rebuild the exact architecture
        import json as _json
        _hparams = {
            "n_num_features": 38,
            "d_token":        cfg["d_token"],
            "n_blocks":       cfg["n_blocks"],
            "n_heads":        cfg["n_heads"],
            "ffn_factor":     cfg["ffn_factor"],
            "dropout":        cfg["dropout"],
            "n_classes":      NUM_CLASSES,
        }
        with open(os.path.join(cfg["output_dir"], "hparams.json"), "w") as _f:
            _json.dump(_hparams, _f, indent=2)
        log.info("Model + hparams saved to %s", cfg["output_dir"])

        # 2. XGBoost baseline
        if not args.skip_xgb:
            xgb_m = train_xgboost(
                X_cat_tr, X_num_tr, y_tr,
                X_cat_te, X_num_te, y_te, cfg,
            )
            ablation["XGBoost baseline"] = xgb_m

        # 3. Ablation study
        if not args.skip_ablation:
            # No SMOTE run: use original (non-SMOTE) training split
            (Xc_ns, Xn_ns, y_ns, _, _, _) = split_train_val(
                X_cat_full, X_num_full, y_full,
                val_frac=cfg["val_frac"], seed=cfg["seed"],
            )
            _, m = train_ft_transformer(
                NslKddDataset(Xc_ns, Xn_ns, y_ns), val_ds, test_ds, prep,
                {**cfg, "use_smote": False}, "ablation-no-smote",
            )
            ablation["No SMOTE"] = m

            _, m = train_ft_transformer(
                train_ds, val_ds, test_ds, prep,
                {**cfg, "use_class_weights": False}, "ablation-no-weights",
            )
            ablation["No class weights"] = m

            _, m = train_ft_transformer(
                train_ds, val_ds, test_ds, prep,
                {**cfg, "use_threshold_tune": False}, "ablation-no-threshold",
            )
            ablation["No threshold tuning"] = m

        run_ablation(ablation)

    log.info("All done.")


if __name__ == "__main__":
    main()
