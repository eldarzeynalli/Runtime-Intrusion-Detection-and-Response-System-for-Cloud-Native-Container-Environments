"""
ml/training/make_tables.py
--------------------------
Build every ML table of the thesis from the saved predictions written by
experiments.py. Nothing here is typed by hand: re-run this script after
any experiment and paste (or include) ml/results/RESULTS.md.

Outputs:
  ml/results/RESULTS.md     Markdown tables (mean +- std over seeds)
  ml/results/summary.json   Same numbers, machine-readable

Statistics:
  * mean +- sample std over seeds (training variance: split, SMOTE, init)
  * paired bootstrap 95% CI of the per-seed difference between two models
    on the same test samples (test-sampling variance)
  * exact McNemar test on per-sample correctness (two-sided)
  * t-intervals for the 2x2 effects, plain and Bonferroni-corrected

Usage:
    python ml/training/make_tables.py [--results ml/results]
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import sys
from pathlib import Path
from typing import Dict, List, Tuple

_TRAINING_DIR = Path(__file__).parent.resolve()
_PROJECT_ROOT = _TRAINING_DIR.parent.parent
if str(_TRAINING_DIR) not in sys.path:
    sys.path.insert(0, str(_TRAINING_DIR))

import numpy as np
from scipy.stats import binomtest
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_recall_fscore_support,
    roc_auc_score,
)

from dataset import ID2LABEL, NUM_CLASSES
from evaluate import _apply_thresholds, tune_thresholds

CLASSES = [ID2LABEL[i] for i in range(NUM_CLASSES)]
NICE = {
    "ft_full": "FT-Transformer (full)",
    "ft_no_smote": "FT-Transformer, no SMOTE",
    "ft_no_weights": "FT-Transformer, no class weights",
    "ft_neither": "FT-Transformer, no SMOTE or class weights",
    "xgb": "XGBoost",
    "rf": "Random Forest",
}
N_BOOT = 2000


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def load_runs(results: Path) -> Tuple[Dict, Dict]:
    meta = np.load(results / "test_meta.npz", allow_pickle=False)
    runs: Dict[Tuple[int, str], Dict] = {}
    for seed_dir in sorted(results.glob("seed_*")):
        seed = int(seed_dir.name.split("_")[1])
        y_val = np.load(seed_dir / "y_val.npy")
        for npz in seed_dir.glob("*.npz"):
            d = np.load(npz)
            with open(npz.with_suffix(".json")) as f:
                info = json.load(f)
            # Thresholds are re-derived here from the saved *validation*
            # probabilities, so the tuning rule lives in one place
            # (evaluate.tune_thresholds) and can change without retraining.
            with contextlib.redirect_stdout(io.StringIO()):
                thresholds = tune_thresholds(y_val, d["val_proba"])
            runs[(seed, npz.stem)] = {
                "val_proba": d["val_proba"], "test_proba": d["test_proba"],
                "thresholds": thresholds, "y_val": y_val, "info": info,
            }
    return runs, {k: meta[k] for k in meta.files}


def predict(run: Dict, scoring: str, split: str = "test") -> np.ndarray:
    proba = run[f"{split}_proba"]
    if scoring == "tuned":
        return _apply_thresholds(proba, run["thresholds"])
    return np.argmax(proba, axis=1)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def metrics(y: np.ndarray, pred: np.ndarray, proba: np.ndarray) -> Dict[str, float]:
    labels = list(range(NUM_CLASSES))
    p, r, f, s = precision_recall_fscore_support(
        y, pred, labels=labels, zero_division=0)
    present = [c for c in labels if (y == c).any()]
    m = {
        "accuracy": accuracy_score(y, pred),
        "f1_macro": f1_score(y, pred, labels=labels, average="macro", zero_division=0),
        "f1_weighted": f1_score(y, pred, labels=labels, average="weighted", zero_division=0),
        "auc_macro": roc_auc_score(
            (y[:, None] == np.array(present)[None, :]).astype(int),
            proba[:, present], average="macro"),
    }
    for c in labels:
        n = CLASSES[c]
        m[f"precision_{n}"], m[f"recall_{n}"], m[f"f1_{n}"] = p[c], r[c], f[c]
        m[f"support_{n}"] = int(s[c])
    return m


def aggregate(vals: List[float]) -> Tuple[float, float]:
    a = np.asarray(vals, dtype=float)
    return float(a.mean()), float(a.std(ddof=1)) if len(a) > 1 else 0.0


def fmt(mu: float, sd: float, pct: bool = False, n_seeds: int = 1) -> str:
    if pct:
        mu, sd = 100 * mu, 100 * sd
        return f"{mu:.1f} ± {sd:.1f}" if n_seeds > 1 else f"{mu:.1f}"
    return f"{mu:.3f} ± {sd:.3f}" if n_seeds > 1 else f"{mu:.3f}"


# ---------------------------------------------------------------------------
# Statistical tests
# ---------------------------------------------------------------------------

def paired_bootstrap(y, pred_a, pred_b, metric_fn, rng) -> Tuple[float, float, float]:
    n = len(y)
    obs = metric_fn(y, pred_a) - metric_fn(y, pred_b)
    diffs = np.empty(N_BOOT)
    for i in range(N_BOOT):
        idx = rng.integers(0, n, n)
        diffs[i] = metric_fn(y[idx], pred_a[idx]) - metric_fn(y[idx], pred_b[idx])
    lo, hi = np.percentile(diffs, [2.5, 97.5])
    return obs, lo, hi


def mcnemar_p(y, pred_a, pred_b) -> float:
    a_ok, b_ok = pred_a == y, pred_b == y
    n01 = int(np.sum(a_ok & ~b_ok))
    n10 = int(np.sum(~a_ok & b_ok))
    if n01 + n10 == 0:
        return 1.0
    return binomtest(n01, n01 + n10, 0.5).pvalue


def _macro_f1(y, p):
    # Confusion-matrix implementation (fast enough for bootstrap); identical
    # to sklearn's macro F1 with zero_division=0.
    cm = np.bincount(y * NUM_CLASSES + p, minlength=NUM_CLASSES ** 2).reshape(NUM_CLASSES, NUM_CLASSES)
    tp = np.diag(cm).astype(float)
    denom = cm.sum(0) + cm.sum(1)
    f1 = np.divide(2 * tp, denom, out=np.zeros_like(tp), where=denom > 0)
    return float(f1.mean())


def _recall_u2r(y, p):
    m = y == 4
    return float((p[m] == 4).mean()) if m.any() else np.nan


# ---------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------

def md_table(header: List[str], rows: List[List[str]]) -> str:
    out = ["| " + " | ".join(header) + " |",
           "|" + "|".join(["---"] * len(header)) + "|"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=str(_PROJECT_ROOT / "ml" / "results"))
    args = ap.parse_args()
    results = Path(args.results)

    runs, meta = load_runs(results)
    if not runs:
        sys.exit(f"No runs found in {results}")
    y_test = meta["y_test"]
    hard = meta["difficulty"] < 21  # KDDTest-21 (Tavallaee et al., 2009)
    seeds = sorted({s for s, _ in runs})
    models = [m for m in NICE if any((s, m) in runs for s in seeds)]
    ns = len(seeds)

    # per (model, scoring, subset) -> list of per-seed metric dicts
    per: Dict[Tuple[str, str, str], List[Dict]] = {}
    for m in models:
        for sc in ("tuned", "raw"):
            for subset, mask in (("test+", np.ones_like(hard)), ("test-21", hard)):
                lst = []
                for s in seeds:
                    if (s, m) not in runs:
                        continue
                    r = runs[(s, m)]
                    pred = predict(r, sc)
                    lst.append(metrics(y_test[mask], pred[mask], r["test_proba"][mask]))
                per[(m, sc, subset)] = lst

    def agg(m, sc, subset, key):
        return aggregate([d[key] for d in per[(m, sc, subset)]])

    md: List[str] = []
    md.append("# ML evaluation results (auto-generated)\n")
    md.append(
        f"Generated by `ml/training/make_tables.py` from `{results.relative_to(_PROJECT_ROOT) if results.is_relative_to(_PROJECT_ROOT) else results}`. "
        f"Seeds: {', '.join(map(str, seeds))} (n = {ns}). Values are mean ± sample std over seeds. "
        "\"Tuned\" = per-class thresholds chosen on the validation split and frozen before testing; "
        "\"argmax\" = no threshold tuning. The test set was never used for training, early stopping or tuning.\n")

    # --- Test set composition
    train_labels = set()
    train_counts: Dict[str, int] = {}
    try:
        from dataset import load_nslkdd
        tr, _ = load_nslkdd(str(_PROJECT_ROOT / "ml" / "data" / "raw"))
        train_counts = tr["label"].value_counts().to_dict()
        train_labels = set(train_counts)
    except Exception:
        pass
    raw = meta["raw_label"]
    rows = []
    for c in range(NUM_CLASSES):
        mask = y_test == c
        novel = int(np.sum([l not in train_labels for l in raw[mask]])) if train_labels else -1
        rows.append([CLASSES[c], f"{mask.sum():,}", f"{(mask & hard).sum():,}",
                     f"{novel:,} ({100*novel/max(mask.sum(),1):.0f}%)" if novel >= 0 else "n/a"])
    md.append("## Table A — Test set composition\n")
    md.append(md_table(["Class", "KDDTest+", "KDDTest-21", "Novel subtypes (absent from training) in KDDTest+"], rows))
    md.append("")

    # --- Main comparison
    def comparison(subset: str, title: str):
        rows = []
        for m in ("ft_full", "xgb", "rf"):
            if m not in models:
                continue
            for sc in ("tuned", "raw"):
                rows.append([f"{NICE[m]} ({'tuned' if sc == 'tuned' else 'argmax'})"] + [
                    fmt(*agg(m, sc, subset, k), pct=k.startswith("recall") or k == "accuracy", n_seeds=ns)
                    for k in ("accuracy", "f1_macro", "f1_weighted", "auc_macro",
                              "recall_dos", "recall_probe", "recall_r2l", "recall_u2r")])
        md.append(f"## {title}\n")
        md.append(md_table(["Model", "Accuracy %", "Macro-F1", "Weighted-F1", "ROC-AUC",
                            "DoS rec. %", "Probe rec. %", "R2L rec. %", "U2R rec. %"], rows))
        md.append("")

    comparison("test+", "Table B — Model comparison on KDDTest+")
    comparison("test-21", "Table C — Model comparison on KDDTest-21 (hard subset)")

    # --- Ablation
    if "ft_full" in models:
        variants = [("ft_full", "tuned", "Full (SMOTE + weights + thresholds)"),
                    ("ft_no_smote", "tuned", "− SMOTE"),
                    ("ft_no_weights", "tuned", "− class weights"),
                    ("ft_neither", "tuned", "− SMOTE and class weights"),
                    ("ft_full", "raw", "− threshold tuning (same models, argmax)")]
        variants = [v for v in variants if v[0] in models]
        # Ablations may have fewer seeds than the main model: compare on shared seeds only.
        abl_seeds = [s for s in seeds if all((s, m) in runs for m, _, _ in variants)]
        keys = ("f1_macro", "recall_r2l", "recall_u2r", "recall_dos", "auc_macro")

        def seed_vals(m, sc, k):
            have = [s for s in seeds if (s, m) in runs]
            return np.array([per[(m, sc, "test+")][have.index(s)][k] for s in abl_seeds])

        rows, diff_rows = [], []
        for m, sc, label in variants:
            cells = [label]
            for k in keys:
                vals = seed_vals(m, sc, k)
                pct = k.startswith("recall")
                cell = fmt(*aggregate(vals), pct=pct, n_seeds=len(abl_seeds))
                if (m, sc) != ("ft_full", "tuned"):
                    diff = (vals - seed_vals("ft_full", "tuned", k)) * (100 if pct else 1)
                    cell += f" ({diff.mean():+.1f})" if pct else f" ({diff.mean():+.3f})"
                    if k in ("f1_macro", "recall_r2l", "recall_u2r"):
                        diff_rows.append([label, {"f1_macro": "Macro-F1", "recall_r2l": "R2L recall (pp)",
                                                  "recall_u2r": "U2R recall (pp)"}[k]]
                                         + [f"{d:+.1f}" if pct else f"{d:+.3f}" for d in diff])
                cells.append(cell)
            rows.append(cells)
        md.append("## Table D — Ablation of imbalance techniques (FT-Transformer, KDDTest+)\n")
        md.append(f"All rows use the same seeds: {', '.join(map(str, abl_seeds))} (n = {len(abl_seeds)})"
                  + (", so the full-model row differs from Table B" if len(abl_seeds) < ns else "") +
                  ". Mean paired differences to the full configuration in "
                  "parentheses (recall in percentage points). These differences are descriptive, "
                  "not significance tests.\n")
        md.append(md_table(["Configuration", "Macro-F1", "R2L rec. %", "U2R rec. %", "DoS rec. %", "ROC-AUC"], rows))
        md.append("")
        if diff_rows:
            md.append("Per-seed differences to the full configuration:\n")
            md.append(md_table(["Configuration", "Metric"] + [f"Seed {s}" for s in abl_seeds], diff_rows))
            md.append("")

        # --- Per-class
        rows = []
        for c in CLASSES:
            rows.append([c] + [fmt(*agg("ft_full", "tuned", "test+", f"{k}_{c}"), n_seeds=ns)
                               for k in ("precision", "recall", "f1")]
                        + [f"{per[('ft_full','tuned','test+')][0][f'support_{c}']:,}"])
        md.append("## Table E — Per-class results, FT-Transformer (full, tuned), KDDTest+\n")
        md.append(md_table(["Class", "Precision", "Recall", "F1", "Support"], rows))
        md.append("")

    # --- Significance
    rng = np.random.default_rng(0)
    sig_rows, sig_json = [], []
    for other in ("xgb", "rf"):
        if "ft_full" not in models or other not in models:
            continue
        for s in seeds:
            if (s, "ft_full") not in runs or (s, other) not in runs:
                continue
            pa = predict(runs[(s, "ft_full")], "tuned")
            pb = predict(runs[(s, other)], "tuned")
            d_f1, lo_f1, hi_f1 = paired_bootstrap(y_test, pa, pb, _macro_f1, rng)
            d_u, lo_u, hi_u = paired_bootstrap(y_test, pa, pb, _recall_u2r, rng)
            p = mcnemar_p(y_test, pa, pb)
            sig_rows.append([f"FT vs {NICE[other]}", str(s),
                             f"{d_f1:+.3f} [{lo_f1:+.3f}, {hi_f1:+.3f}]",
                             f"{100*d_u:+.1f} [{100*lo_u:+.1f}, {100*hi_u:+.1f}]",
                             f"{p:.2g}"])
            sig_json.append({"pair": f"ft_full-vs-{other}", "seed": s,
                             "d_macro_f1": d_f1, "ci_macro_f1": [lo_f1, hi_f1],
                             "d_recall_u2r": d_u, "ci_recall_u2r": [lo_u, hi_u],
                             "mcnemar_p": p})
    if sig_rows:
        md.append("## Table F — Paired significance tests (tuned thresholds, KDDTest+)\n")
        md.append(f"Δ = FT-Transformer minus baseline, same seed. 95% CI from {N_BOOT} paired bootstrap "
                  "resamples of the test set. McNemar: exact two-sided test on per-sample correctness. "
                  "A CI that contains 0 means no significant difference.\n")
        md.append(md_table(["Comparison", "Seed", "Δ Macro-F1 [95% CI]", "Δ U2R recall pp [95% CI]", "McNemar p"], sig_rows))
        md.append("")

    # --- Thresholds, training cost, val/test gap
    rows = []
    for m in models:
        th = np.array([runs[(s, m)]["thresholds"] for s in seeds if (s, m) in runs])
        info = [runs[(s, m)]["info"] for s in seeds if (s, m) in runs]
        val_f1 = [_macro_f1(runs[(s, m)]["y_val"], predict(runs[(s, m)], "tuned", "val"))
                  for s in seeds if (s, m) in runs]
        test_f1 = [d["f1_macro"] for d in per[(m, "tuned", "test+")]]
        be = [i.get("best_epoch") for i in info if i.get("best_epoch")]
        rows.append([NICE[m],
                     fmt(*aggregate(th[:, 3]), n_seeds=ns), fmt(*aggregate(th[:, 4]), n_seeds=ns),
                     fmt(*aggregate(val_f1), n_seeds=ns), fmt(*aggregate(test_f1), n_seeds=ns),
                     f"{np.mean(be):.1f} ± {np.std(be, ddof=1) if len(be) > 1 else 0:.1f}" if be else "—",
                     f"{np.mean([i['train_seconds'] for i in info])/60:.1f}",
                     f"{info[0].get('n_params', '—'):,}" if isinstance(info[0].get('n_params'), int) else "—"])
    md.append("## Table G — Thresholds, validation→test gap, and training cost\n")
    md.append("Threshold columns are the validation-tuned thresholds (other classes stay at 0.50). "
              "The gap between validation and test macro-F1 reflects the known distribution shift "
              "between KDDTrain+ and KDDTest+.\n")
    md.append(md_table(["Model", "R2L thr.", "U2R thr.", "Val macro-F1", "Test macro-F1",
                        "Best epoch", "Train min (avg)", "Params"], rows))
    md.append("")

    # --- 2x2 factorial: SMOTE x class weights (paired by seed)
    cells_2x2 = ("ft_full", "ft_no_smote", "ft_no_weights", "ft_neither")
    f_seeds = [s for s in seeds if all((s, m) in runs for m in cells_2x2)]
    factorial_json = []
    if len(f_seeds) >= 2:
        from scipy import stats
        rows = []
        f_metrics = (("f1_macro", "Macro-F1"), ("recall_r2l", "R2L recall (pp)"),
                     ("recall_u2r", "U2R recall (pp)"))
        n_cmp = 3 * len(f_metrics)  # three effects per metric
        for key, nice in f_metrics:
            scale = 100 if key.startswith("recall") else 1
            v = {m: scale * np.array([per[(m, "tuned", "test+")][[s for s in seeds if (s, m) in runs].index(s)][key]
                                      for s in f_seeds]) for m in cells_2x2}
            both, w_only, s_only, none = (v[m] for m in cells_2x2)
            effects = {"SMOTE (main effect)": ((both - w_only) + (s_only - none)) / 2,
                       "Class weights (main effect)": ((both - s_only) + (w_only - none)) / 2,
                       "Interaction": (both - w_only) - (s_only - none)}
            for eff, d in effects.items():
                se = d.std(ddof=1) / np.sqrt(len(d))
                half = float(stats.t.ppf(0.975, len(d) - 1) * se)
                half_b = float(stats.t.ppf(1 - 0.05 / (2 * n_cmp), len(d) - 1) * se)
                mu = float(d.mean())
                f = (lambda x: f"{x:+.1f}") if scale == 100 else (lambda x: f"{x:+.3f}")
                rows.append([nice, eff, f"{f(mu)} [{f(mu - half)}, {f(mu + half)}]",
                             f"[{f(mu - half_b)}, {f(mu + half_b)}]",
                             "yes" if abs(mu) > half_b else "no"] + [f(x) for x in d])
                factorial_json.append({"metric": key, "effect": eff, "scale": scale, "seeds": f_seeds,
                                       "per_seed": d.tolist(), "mean": mu, "ci95": [mu - half, mu + half],
                                       "ci95_bonferroni": [mu - half_b, mu + half_b],
                                       "n_comparisons": n_cmp})
        md.append("## Table I — Separate effects of SMOTE and class weights (2×2 design, KDDTest+)\n")
        md.append(f"FT-Transformer, validation-tuned thresholds, seeds {', '.join(map(str, f_seeds))} (n = {len(f_seeds)}). "
                  "Main effect = mean change from adding the technique, averaged over runs with and without the other one. "
                  "Interaction = how much the effect of SMOTE changes when class weights are also used "
                  "(0 = the two act independently). 95% CIs are t-intervals over the paired per-seed values, "
                  "not corrected for multiple comparisons. The Bonferroni interval corrects for the "
                  f"{n_cmp} comparisons in this table (each at {100 * (1 - 0.05 / n_cmp):.2f}%); "
                  "the next column says whether it excludes 0.\n")
        md.append(md_table(["Metric", "Effect", "Mean [95% CI]", "Bonferroni CI", "Excludes 0"]
                           + [f"Seed {s}" for s in f_seeds], rows))
        md.append("")

    # --- Recall on attack sub-types that do / do not occur in training
    subtype_json = {}
    sub_models = [m for m in ("ft_full", "xgb") if m in models]
    if train_labels and sub_models:
        known = np.isin(raw, list(train_labels))
        preds = {m: [predict(runs[(s, m)], "tuned") for s in seeds if (s, m) in runs] for m in sub_models}

        def rec(m, c, mask):  # recall in % per seed on the masked records of class c
            return [100 * float((p[mask] == c).mean()) for p in preds[m]]

        def pair(m, c, a, b):
            return " / ".join(f"{np.mean(rec(m, c, k)):.1f}" if k.any() else "n/a" for k in (a, b))

        rows = []
        for c in range(1, NUM_CLASSES):
            a, b = (y_test == c) & known, (y_test == c) & ~known
            row = [CLASSES[c], f"{a.sum():,} / {b.sum():,}"] + [pair(m, c, a, b) for m in sub_models]
            for m in sub_models:  # which part of the missed records is of an unseen sub-type
                miss_b = np.mean([(p[b] != c).sum() for p in preds[m]])
                miss = miss_b + np.mean([(p[a] != c).sum() for p in preds[m]])
                row.append(f"{100 * miss_b / miss:.0f}" if miss else "n/a")
            rows.append(row)
            subtype_json[CLASSES[c]] = {
                "n_known": int(a.sum()), "n_unseen": int(b.sum()),
                **{f"{m}_{n}": rec(m, c, k) for m in sub_models
                   for n, k in (("known", a), ("unseen", b)) if k.any()}}
        md.append("## Table J — Recall on known and unseen attack sub-types (tuned thresholds, KDDTest+)\n")
        md.append(f"Unseen = the sub-type does not occur in KDDTrain+. Mean over {ns} seeds. "
                  "Share of misses = part of the missed records of the class that belong to unseen sub-types.\n")
        md.append(md_table(["Class", "Records, known / unseen"]
                           + [f"{NICE[m]} recall %, known / unseen" for m in sub_models]
                           + [f"{NICE[m]} share of misses unseen %" for m in sub_models], rows))
        md.append("")
        r2l = CLASSES.index("r2l")
        names, counts = np.unique(raw[(y_test == r2l) & known], return_counts=True)
        rows = []
        for i in np.argsort(-counts):
            mask = (y_test == r2l) & (raw == names[i])
            rows.append([str(names[i]), f"{counts[i]:,}", f"{train_counts[str(names[i])]:,}"]
                        + [f"{np.mean(rec(m, r2l, mask)):.1f}" for m in sub_models])
        md.append("Known R2L sub-types, by number of test records:\n")
        md.append(md_table(["Sub-type", "Test records", "KDDTrain+ records"]
                           + [f"{NICE[m]} recall %" for m in sub_models], rows))
        md.append("")

    # --- Learning curves (FT full), per seed
    if "ft_full" in models:
        md.append("## Table H — FT-Transformer (full) training history per seed\n")
        for s in seeds:
            if (s, "ft_full") not in runs:
                continue
            h = runs[(s, "ft_full")]["info"]["history"]
            md.append(f"Seed {s}: " + ", ".join(
                f"e{e['epoch']} loss={e['train_loss']:.3f} valF1={e['val_f1_macro']:.3f}" for e in h))
            md.append("")

    (results / "RESULTS.md").write_text("\n".join(md), encoding="utf-8")
    summary = {
        "seeds": seeds,
        "metrics": {f"{m}|{sc}|{sub}": per[(m, sc, sub)] for (m, sc, sub) in per},
        "significance": sig_json, "factorial": factorial_json,
        "subtypes": subtype_json,
    }
    with open(results / "summary.json", "w") as f:
        json.dump(summary, f, indent=1, default=float)
    print(f"Wrote {results / 'RESULTS.md'}")


if __name__ == "__main__":
    main()
