"""Check the deployed ML service against the saved evaluation, then time it.

1. Sends KDDTest+ records to /classify/batch and compares the returned
   probabilities with the saved predictions of the same model (seed 42).
2. Measures round-trip latency of /classify and /classify/batch, and the
   service's own inference time from /metrics.

Usage (service port-forwarded to 8098):
  python tests/e2e/verify_deployed_model.py [--url http://localhost:8098] [--all]
"""
import argparse
import json
import platform
import sys
import time
import urllib.request
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.training.dataset import COLUMNS, load_nslkdd  # noqa: E402

LABELS = ["normal", "dos", "probe", "r2l", "u2r"]
BATCH = 64


def post(url, body):
    req = urllib.request.Request(
        url, json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def service_time(url, endpoint):
    """(sum in seconds, count) of the service's own latency histogram."""
    out = {}
    with urllib.request.urlopen(url + "/metrics", timeout=10) as r:
        for line in r.read().decode().splitlines():
            for k in ("sum", "count"):
                if line.startswith(
                        f'ids_ml_request_latency_seconds_{k}{{endpoint="{endpoint}"}}'):
                    out[k] = float(line.split()[-1])
    return out.get("sum", 0.0), out.get("count", 0.0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8098")
    ap.add_argument("--all", action="store_true", help="all 22,544 records")
    ap.add_argument("--seconds", type=float, default=15, help="per latency test")
    a = ap.parse_args()

    _, test = load_nslkdd(str(ROOT / "ml" / "data" / "raw"))
    saved = np.load(ROOT / "ml" / "results" / "seed_42" / "ft_full.npz")["test_proba"]
    y = np.load(ROOT / "ml" / "results" / "test_meta.npz", allow_pickle=True)["y_test"]
    assert len(test) == len(saved) == len(y)

    # Sample: every U2R record plus up to 800 of each other class, fixed seed.
    idx = np.arange(len(y))
    if not a.all:
        rng = np.random.default_rng(42)
        idx = np.sort(np.concatenate([
            rng.permutation(np.flatnonzero(y == c))[:800] for c in range(5)]))
    feats = [c for c in COLUMNS if c not in ("label", "difficulty")]
    rows = test.iloc[idx][feats].to_dict("records")

    print(f"client {platform.platform()}, {time.strftime('%Y-%m-%d %H:%M:%S')}")
    got, labels = [], []
    for i in range(0, len(rows), BATCH):
        for r in post(a.url + "/classify/batch",
                      {"items": [{"features": x} for x in rows[i:i + BATCH]]}):
            got.append([r["probabilities"][c] for c in LABELS])
            labels.append(LABELS.index(r["label"]))
    got, labels = np.array(got), np.array(labels)
    diff = np.abs(got - saved[idx]).max(axis=1)
    same = labels == saved[idx].argmax(axis=1)
    print(f"records {len(idx)}  per class {np.bincount(y[idx], minlength=5).tolist()}")
    print(f"largest probability difference {diff.max():.2e}")
    print(f"same label as argmax of saved probabilities: {same.sum()}/{len(idx)}")

    for endpoint, path, body in (
        ("classify", "/classify", lambda k: {"features": rows[k % len(rows)]}),
        ("batch", "/classify/batch",
         lambda k: {"items": [{"features": rows[(k * BATCH + j) % len(rows)]}
                              for j in range(BATCH)]}),
    ):
        for k in range(5):                      # warm-up, not measured
            post(a.url + path, body(k))
        s0, n0 = service_time(a.url, endpoint)
        t, end = [], time.perf_counter() + a.seconds
        while time.perf_counter() < end:
            b = body(len(t))
            t0 = time.perf_counter()
            post(a.url + path, b)
            t.append((time.perf_counter() - t0) * 1000)
        s1, n1 = service_time(a.url, endpoint)
        p50, p95, p99 = np.percentile(t, [50, 95, 99])
        print(f"{path}: n={len(t)} round trip p50={p50:.1f} p95={p95:.1f} "
              f"p99={p99:.1f} ms; service time mean={(s1 - s0) / (n1 - n0) * 1000:.1f} ms")

    ok = bool(same.all() and diff.max() < 1e-3)
    print("RESULT:", "MATCH" if ok else "MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
