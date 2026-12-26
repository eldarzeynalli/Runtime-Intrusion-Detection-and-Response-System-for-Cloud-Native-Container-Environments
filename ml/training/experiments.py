"""
ml/training/experiments.py
--------------------------
Multi-seed evaluation protocol for the thesis (Chapter 6 / 9).

What this fixes compared with the original single-run study:
  * Thresholds are tuned on the validation split only and then frozen.
    The test set is used exactly once per model, for final scoring.
  * Every configuration is repeated over several seeds. A seed controls the
    train/val split, SMOTE and model initialisation, so mean +- std covers
    all three sources of run-to-run variance.
  * Baselines get the same treatment as the FT-Transformer (SMOTE +
    class weights + validation-tuned thresholds), so the comparison is fair.
  * "No threshold tuning" is evaluated on the *same* trained model as the
    full configuration (thresholds are post-hoc), so it isolates exactly
    one factor instead of adding retraining noise.
  * Raw probabilities are saved per (seed, model). Tables and statistical
    tests are produced from these files by make_tables.py, so no number in
    the thesis is typed by hand.

Models per seed:
  ft_full        FT-Transformer, SMOTE + class weights
  ft_no_smote    FT-Transformer, class weights only
  ft_no_weights  FT-Transformer, SMOTE only
  ft_neither     FT-Transformer, no SMOTE and no class weights
                 (completes the 2x2 design: main effects + interaction)
  xgb            XGBoost, SMOTE + sample weights
  rf             Random Forest, SMOTE + balanced class weights

Each is scored with argmax ("raw") and with validation-tuned thresholds
("tuned") by make_tables.py.

Usage (from project root):
    python ml/training/experiments.py --seeds 42 43 44 45 46
    python ml/training/experiments.py --seeds 0 --quick      # smoke test
The run is resumable: finished (seed, model) pairs are skipped.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict

_TRAINING_DIR = Path(__file__).parent.resolve()
_PROJECT_ROOT = _TRAINING_DIR.parent.parent
if str(_TRAINING_DIR) not in sys.path:
    sys.path.insert(0, str(_TRAINING_DIR))

import numpy as np
import torch

from dataset import (
    NUM_CLASSES,
    NslKddDataset,
    NslKddPreprocessor,
    apply_smote,
    load_nslkdd,
    split_train_val,
)
from evaluate import tune_thresholds
from finetune import _predict, fit_ft_transformer, fix_seeds, load_cfg

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
log = logging.getLogger("ids.experiments")

FT_VARIANTS = {
    "ft_full":       {"use_smote": True,  "use_class_weights": True},
    "ft_no_smote":   {"use_smote": False, "use_class_weights": True},
    "ft_no_weights": {"use_smote": True,  "use_class_weights": False},
    "ft_neither":    {"use_smote": False, "use_class_weights": False},
}
ALL_MODELS = list(FT_VARIANTS) + ["xgb", "rf"]


def _balanced_sample_weights(y: np.ndarray) -> np.ndarray:
    counts = np.bincount(y, minlength=NUM_CLASSES)
    return np.array(
        [len(y) / (NUM_CLASSES * max(counts[c], 1)) for c in y], dtype=np.float32
    )


def _save(out_dir: Path, seed: int, name: str, payload: Dict[str, Any]) -> None:
    d = out_dir / f"seed_{seed}"
    d.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        d / f"{name}.npz",
        val_proba=payload["val_proba"].astype(np.float32),
        test_proba=payload["test_proba"].astype(np.float32),
        thresholds=payload["thresholds"],
    )
    meta = {k: v for k, v in payload.items()
            if k not in ("val_proba", "test_proba", "thresholds")}
    meta["thresholds"] = payload["thresholds"].tolist()
    with open(d / f"{name}.json", "w") as f:
        json.dump(meta, f, indent=2)


def run_seed(seed: int, cfg: Dict[str, Any], data, out_dir: Path,
             models: list) -> None:
    X_cat_full, X_num_full, y_full, X_cat_te, X_num_te, y_te = data

    todo = [m for m in models
            if not (out_dir / f"seed_{seed}" / f"{m}.npz").exists()]
    if not todo:
        log.info("seed %d: all models done, skipping", seed)
        return

    (Xc_tr, Xn_tr, y_tr, Xc_val, Xn_val, y_val) = split_train_val(
        X_cat_full, X_num_full, y_full, val_frac=cfg["val_frac"], seed=seed,
    )
    Xc_sm, Xn_sm, y_sm = apply_smote(
        Xc_tr, Xn_tr, y_tr, seed=seed, max_per_class=cfg["smote_max_per_class"],
    )
    val_ds  = NslKddDataset(Xc_val, Xn_val, y_val)
    test_ds = NslKddDataset(X_cat_te, X_num_te, y_te)
    cpu = torch.device("cpu")

    (out_dir / f"seed_{seed}").mkdir(parents=True, exist_ok=True)
    np.save(out_dir / f"seed_{seed}" / "y_val.npy", y_val)

    for name in todo:
        t0 = time.time()
        log.info("=== seed %d | %s ===", seed, name)
        fix_seeds(seed)

        if name in FT_VARIANTS:
            v = FT_VARIANTS[name]
            if v["use_smote"]:
                train_ds = NslKddDataset(Xc_sm, Xn_sm, y_sm)
            else:
                train_ds = NslKddDataset(Xc_tr, Xn_tr, y_tr)
            run_cfg = {**cfg, **v, "seed": seed, "log_mlflow": False}
            model, history = fit_ft_transformer(
                train_ds, val_ds, _PREP, run_cfg,
                run_label=f"{name}-s{seed}",
            )
            _, val_proba  = _predict(model, val_ds,  cpu, cfg["batch_size"])
            _, test_proba = _predict(model, test_ds, cpu, cfg["batch_size"])
            extra = {"history": history,
                     "best_epoch": int(max(history, key=lambda h: h["val_f1_macro"])["epoch"]),
                     "n_params": int(sum(p.numel() for p in model.parameters()))}
        else:
            X_tr = np.hstack([Xc_sm.astype(np.float32), Xn_sm])
            X_va = np.hstack([Xc_val.astype(np.float32), Xn_val])
            X_te = np.hstack([X_cat_te.astype(np.float32), X_num_te])
            if name == "xgb":
                from xgboost import XGBClassifier
                clf = XGBClassifier(
                    n_estimators=500, max_depth=6, learning_rate=0.05,
                    subsample=0.8, colsample_bytree=0.8,
                    eval_metric="mlogloss", random_state=seed, n_jobs=-1,
                    tree_method="hist",
                )
                clf.fit(X_tr, y_sm, sample_weight=_balanced_sample_weights(y_sm))
            else:
                from sklearn.ensemble import RandomForestClassifier
                clf = RandomForestClassifier(
                    n_estimators=300, class_weight="balanced",
                    n_jobs=-1, random_state=seed,
                )
                clf.fit(X_tr, y_sm)
            val_proba  = clf.predict_proba(X_va)
            test_proba = clf.predict_proba(X_te)
            extra = {}

        thresholds = tune_thresholds(y_val, val_proba)  # validation only
        _save(out_dir, seed, name, {
            "model": name, "seed": seed,
            "val_proba": val_proba, "test_proba": test_proba,
            "thresholds": thresholds,
            "train_seconds": round(time.time() - t0, 1),
            "n_train": int(len(y_sm) if FT_VARIANTS.get(name, {}).get("use_smote", True)
                           else len(y_tr)),
            **extra,
        })
        log.info("seed %d | %s done in %.0fs", seed, name, time.time() - t0)


_PREP: NslKddPreprocessor = None  # set in main()


def main() -> None:
    global _PREP
    p = argparse.ArgumentParser()
    p.add_argument("--config", default=str(_TRAINING_DIR / "config.yaml"))
    p.add_argument("--seeds", type=int, nargs="+", default=[42, 43, 44, 45, 46])
    p.add_argument("--models", nargs="+", default=ALL_MODELS, choices=ALL_MODELS)
    p.add_argument("--out", default=str(_PROJECT_ROOT / "ml" / "results"))
    p.add_argument("--quick", action="store_true",
                   help="smoke test: 2 epochs, 10%% of training data")
    args = p.parse_args()

    cfg = load_cfg(args.config)
    cfg["num_workers"] = 0  # data is in memory; worker processes only add overhead on Windows
    out_dir = Path(args.out)
    if args.quick:
        cfg["epochs"] = 2
        out_dir = out_dir / "_quick"
    out_dir.mkdir(parents=True, exist_ok=True)

    train_df, test_df = load_nslkdd(cfg["raw_data_dir"])
    if args.quick:
        train_df = train_df.groupby("class_id", group_keys=False).apply(
            lambda g: g.sample(frac=0.1, random_state=0) if len(g) > 200 else g)

    _PREP = NslKddPreprocessor()
    X_cat_full, X_num_full = _PREP.fit_transform(train_df)
    y_full = train_df["class_id"].values.astype(np.int64)
    X_cat_te, X_num_te = _PREP.transform(test_df)
    y_te = test_df["class_id"].values.astype(np.int64)

    # Test labels + difficulty (for KDDTest-21) are fixed across seeds.
    np.savez_compressed(
        out_dir / "test_meta.npz",
        y_test=y_te,
        difficulty=test_df["difficulty"].values.astype(np.int64),
        raw_label=test_df["label"].values.astype(str),
    )
    with open(out_dir / "config.json", "w") as f:
        json.dump({**cfg, "seeds": args.seeds, "models": args.models,
                   "torch": torch.__version__, "python": sys.version}, f,
                  indent=2, default=str)

    data = (X_cat_full, X_num_full, y_full, X_cat_te, X_num_te, y_te)
    for seed in args.seeds:
        run_seed(seed, cfg, data, out_dir, args.models)
    log.info("All seeds done. Results in %s", out_dir)


if __name__ == "__main__":
    main()
