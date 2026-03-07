"""
ml/inference/api.py
--------------------
FastAPI REST service exposing the NSL-KDD FT-Transformer classifier.

Endpoints:
  POST /classify        classify a single NSL-KDD feature dict
  POST /classify/batch  classify up to MAX_BATCH feature dicts at once
  GET  /health          liveness + model-loaded check
  GET  /metrics         Prometheus metrics

Configuration (environment variables):
  MODEL_PATH   path to saved fine-tuned model dir  (default: ml/models/fine_tuned)
  DEVICE       pytorch device: cpu | cuda           (default: cpu)
  PORT         listening port                       (default: 8000)
  MAX_BATCH    max items per /classify/batch        (default: 64)

Run:
    cd ml && uvicorn inference.api:app --host 0.0.0.0 --port 8000
"""

import logging
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

# ---------------------------------------------------------------------------
# Path bootstrap — makes bare imports work regardless of cwd
# ---------------------------------------------------------------------------
_INFERENCE_DIR = Path(__file__).resolve().parent   # ml/inference/
_TRAINING_DIR  = _INFERENCE_DIR.parent / "training"  # ml/training/
for _p in [str(_INFERENCE_DIR), str(_TRAINING_DIR)]:
    if _p not in sys.path:
        sys.path.insert(0, _p)
# ---------------------------------------------------------------------------

import pandas as pd
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from prometheus_client import (
    Counter,
    Histogram,
    generate_latest,
    CONTENT_TYPE_LATEST,
)
from starlette.responses import Response

from classifier import NslKddClassifier   # type: ignore
from feature_mapper import EbpfToNslKddMapper  # type: ignore

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

MODEL_PATH = os.getenv("MODEL_PATH", "ml/models/fine_tuned")
DEVICE     = os.getenv("DEVICE", "cpu")
MAX_BATCH  = int(os.getenv("MAX_BATCH", "64"))

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
log = logging.getLogger("ids.ml-api")

# ---------------------------------------------------------------------------
# Prometheus metrics
# ---------------------------------------------------------------------------

REQUEST_COUNT = Counter(
    "ids_ml_requests_total",
    "Total inference requests",
    ["endpoint", "label"],
)
REQUEST_LATENCY = Histogram(
    "ids_ml_request_latency_seconds",
    "Inference latency in seconds",
    ["endpoint"],
    buckets=[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.5, 1.0],
)
ANOMALY_COUNT = Counter(
    "ids_ml_anomalies_total",
    "Total anomalous network connections detected",
    ["label"],
)

# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------

app = FastAPI(
    title="IDS ML Classifier Service (NSL-KDD / FT-Transformer)",
    description=(
        "Fine-tuned Feature Tokenizer + Transformer for "
        "network intrusion detection. Classifies network "
        "connections into: normal | dos | probe | r2l | u2r."
    ),
    version="0.2.0",
)

_classifier: Optional[NslKddClassifier] = None


@app.on_event("startup")
async def load_model() -> None:
    global _classifier
    log.info("Loading NSL-KDD classifier from %s (device=%s)", MODEL_PATH, DEVICE)
    try:
        _classifier = NslKddClassifier.from_pretrained(MODEL_PATH, device=DEVICE)
        log.info("Classifier ready.")
    except FileNotFoundError as e:
        log.warning(
            "Model not found (%s). "
            "Run ml/training/finetune.py first. "
            "/health will report model_loaded=false.",
            e,
        )


# ---------------------------------------------------------------------------
# Request / Response schemas
# ---------------------------------------------------------------------------

class FeatureRequest(BaseModel):
    """
    NSL-KDD feature dict for a single network connection.
    Can be produced by EbpfToNslKddMapper.feature_dict_to_df()
    or constructed manually for testing.

    Only the 41 NSL-KDD features are needed (label/difficulty are ignored).
    """
    features: Dict[str, Any] = Field(
        ...,
        description=(
            "Dict of NSL-KDD feature name -> value. "
            "Categorical: protocol_type, service, flag. "
            "Numerical: all others (38 features)."
        ),
        example={
            "duration": 0, "protocol_type": "tcp", "service": "http",
            "flag": "SF", "src_bytes": 491, "dst_bytes": 0,
            "land": 0, "wrong_fragment": 0, "urgent": 0, "hot": 0,
            "num_failed_logins": 0, "logged_in": 1,
            "count": 2, "srv_count": 2, "serror_rate": 0.0,
        },
    )
    container_id: Optional[str] = Field(None, description="Pod/container identifier")
    src_ip:       Optional[str] = Field(None)
    dst_ip:       Optional[str] = Field(None)
    dst_port:     Optional[int] = Field(None)


class ClassifyBatchRequest(BaseModel):
    items: List[FeatureRequest] = Field(..., max_items=64)


class ClassifyResponse(BaseModel):
    label:         str
    confidence:    float
    probabilities: Dict[str, float]
    is_anomaly:    bool
    container_id:  Optional[str] = None
    src_ip:        Optional[str] = None
    dst_ip:        Optional[str] = None
    dst_port:      Optional[int] = None


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get("/health")
def health() -> Dict[str, Any]:
    return {
        "status":       "ok",
        "model_loaded": _classifier is not None,
        "model_path":   MODEL_PATH,
        "device":       DEVICE,
    }


@app.get("/metrics")
def metrics() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/classify", response_model=ClassifyResponse)
def classify_single(req: FeatureRequest) -> ClassifyResponse:
    if _classifier is None:
        raise HTTPException(503, "Model not loaded. Check /health.")

    df = pd.DataFrame([req.features])
    t0 = time.perf_counter()
    result = _classifier.classify_df(
        df,
        container_id=req.container_id,
        src_ip=req.src_ip,
        dst_ip=req.dst_ip,
        dst_port=req.dst_port,
    )
    latency = time.perf_counter() - t0

    REQUEST_COUNT.labels(endpoint="classify", label=result.label).inc()
    REQUEST_LATENCY.labels(endpoint="classify").observe(latency)

    if result.is_anomaly:
        ANOMALY_COUNT.labels(label=result.label).inc()
        log.warning(
            "ANOMALY | label=%s conf=%.3f src=%s->%s:%s cid=%s",
            result.label, result.confidence,
            req.src_ip, req.dst_ip, req.dst_port, req.container_id,
        )

    return ClassifyResponse(
        label         = result.label,
        confidence    = result.confidence,
        probabilities = result.probabilities,
        is_anomaly    = result.is_anomaly,
        container_id  = result.container_id,
        src_ip        = result.src_ip,
        dst_ip        = result.dst_ip,
        dst_port      = result.dst_port,
    )


@app.post("/classify/batch", response_model=List[ClassifyResponse])
def classify_batch(req: ClassifyBatchRequest) -> List[ClassifyResponse]:
    if _classifier is None:
        raise HTTPException(503, "Model not loaded. Check /health.")
    if len(req.items) > MAX_BATCH:
        raise HTTPException(400, f"Batch size {len(req.items)} > max {MAX_BATCH}")

    rows = [item.features for item in req.items]
    df   = pd.DataFrame(rows)

    t0      = time.perf_counter()
    results = _classifier.classify_batch_df(df)
    latency = time.perf_counter() - t0
    REQUEST_LATENCY.labels(endpoint="batch").observe(latency)

    responses = []
    for i, result in enumerate(results):
        item = req.items[i]
        REQUEST_COUNT.labels(endpoint="batch", label=result.label).inc()
        if result.is_anomaly:
            ANOMALY_COUNT.labels(label=result.label).inc()
        responses.append(ClassifyResponse(
            label         = result.label,
            confidence    = result.confidence,
            probabilities = result.probabilities,
            is_anomaly    = result.is_anomaly,
            container_id  = item.container_id,
            src_ip        = item.src_ip,
            dst_ip        = item.dst_ip,
            dst_port      = item.dst_port,
        ))
    return responses
