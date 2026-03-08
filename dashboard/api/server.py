"""
IDS Dashboard API — aggregates Prometheus metrics + Elasticsearch logs
into simple JSON endpoints for the React frontend.

Endpoints:
  GET  /api/metrics              — alert/action/error counters from response engine
  GET  /api/alerts               — recent alert events + timeline + distribution from ES
  GET  /api/health               — UP/DOWN + latency for each backing service
  GET  /api/services/replicas    — current replica counts for each K8s deployment
  POST /api/services/{name}/scale — scale a deployment to 0 or 1 replicas
"""

import os
import re
import json
import time
import asyncio
import logging
import subprocess
from datetime import datetime, timezone
from typing import Optional, Dict, Tuple

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

# ── Config (overridable via environment variables) ────────────────────────────
METRICS_URL = os.environ.get("IDS_METRICS_URL", "http://localhost:9099/metrics")
ES_URL      = os.environ.get("IDS_ES_URL",      "http://localhost:9200")
ML_URL      = os.environ.get("IDS_ML_URL",       "http://localhost:8098/health")
ES_INDEX    = os.environ.get("IDS_ES_INDEX",     "ids-logs-*")
TIMEOUT     = float(os.environ.get("IDS_TIMEOUT", "4.0"))

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
log = logging.getLogger(__name__)

app = FastAPI(title="IDS Dashboard API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Helpers ───────────────────────────────────────────────────────────────────

def parse_prometheus(text: str) -> dict:
    """Parse Prometheus text format into a simple dict."""
    result = {"falco": 0, "ml": 0, "total": 0, "actions": 0, "errors": 0}
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        m = re.match(r'ids_alerts_total\{source="(\w+)"\}\s+(\d+)', line)
        if m:
            key = "total" if m.group(1) == "all" else m.group(1)
            result[key] = int(m.group(2))
        m = re.match(r'ids_actions_total\s+(\d+)', line)
        if m:
            result["actions"] = int(m.group(1))
        m = re.match(r'ids_errors_total\s+(\d+)', line)
        if m:
            result["errors"] = int(m.group(1))
    return result


def parse_ml_normal_count(text: str) -> int:
    """Extract normal classification count from ML service Prometheus metrics."""
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        m = re.match(r'ids_ml_requests_total\{endpoint="classify",label="normal"\}\s+([\d.]+)', line)
        if m:
            return int(float(m.group(1)))
    return 0


def extract_fields(src: dict) -> dict:
    """
    Pull structured fields from an ES document.
    The response engine writes JSON-structured zap logs; Fluent Bit forwards
    them as-is. Depending on the Logstash pipeline, fields may live in:
      1. src["log_processed"]  — Logstash already parsed the JSON log line
      2. src (top-level)       — flat structure
      3. src["log"]            — raw JSON string that needs parsing
    """
    # 1. Prefer log_processed (Logstash-parsed structured fields)
    fields = {}
    if isinstance(src.get("log_processed"), dict):
        fields.update(src["log_processed"])

    # 2. Merge top-level fields (without overwriting parsed ones)
    for k, v in src.items():
        if k not in fields and k not in ("log_processed", "log", "message"):
            fields[k] = v

    # 3. If still missing key fields, try parsing raw 'log' string
    if "msg" not in fields or "action" not in fields:
        raw = src.get("log") or src.get("message") or ""
        if raw:
            try:
                parsed = json.loads(raw.strip())
                fields.update(parsed)
            except (json.JSONDecodeError, ValueError):
                pass

    return fields


def classify_alert(reason: str) -> Tuple[str, str]:
    """Return (source, attack_type) from the 'reason' field."""
    r = (reason or "").lower()
    if "falco" in r or "behavioral" in r:
        if "emergency" in r:
            return "falco", "behavioral"
        if "critical" in r:
            return "falco", "behavioral"
        return "falco", "behavioral"
    if "denial-of-service" in r or "dos" in r:
        return "ml", "dos"
    if "probe" in r or "scan" in r or "recon" in r:
        return "ml", "probe"
    if "remote-to-local" in r or "r2l" in r:
        return "ml", "r2l"
    if "privilege" in r or "user-to-root" in r or "u2r" in r:
        return "ml", "u2r"
    if "no matching" in r:
        return "falco", "behavioral"
    return "unknown", "unknown"


# ── Routes ────────────────────────────────────────────────────────────────────

@app.get("/api/metrics")
async def get_metrics():
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            engine_r, ml_r = await asyncio.gather(
                client.get(METRICS_URL),
                client.get(ML_URL.replace("/health", "/metrics")),
                return_exceptions=True,
            )
            result = parse_prometheus(engine_r.text if not isinstance(engine_r, Exception) else "")
            if not isinstance(ml_r, Exception):
                result["normal"] = parse_ml_normal_count(ml_r.text)
            else:
                result["normal"] = 0
            return result
    except Exception as e:
        log.warning("metrics fetch failed: %s", e)
        return {"falco": 0, "ml": 0, "total": 0, "actions": 0, "errors": 0, "normal": 0, "error": str(e)}


@app.get("/api/alerts")
async def get_alerts():  # noqa: C901
    # ── 1. Fetch recent "Executing response" log entries ──────────────────────
    alert_query = {
        "query": {
            "bool": {
                "should": [
                    {"match_phrase": {"log_processed.msg": "Executing response"}},
                    {"match_phrase": {"msg":               "Executing response"}},
                    {"match_phrase": {"log":               "Executing response"}},
                    {"match_phrase": {"message":           "Executing response"}},
                ],
                "minimum_should_match": 1,
                "filter": [
                    {"range": {"@timestamp": {"gte": "now-24h"}}}
                ],
            }
        },
        "sort": [{"@timestamp": {"order": "desc"}}],
        "size": 200,
    }

    # ── 2. Fetch timeline (5-minute buckets over last hour) ───────────────────
    now_ms      = int(time.time() * 1000)
    hour_ago_ms = now_ms - 3_600_000

    timeline_query = {
        "query": {
            "bool": {
                "should": [
                    {"match_phrase": {"log_processed.msg": "Executing response"}},
                    {"match_phrase": {"msg":               "Executing response"}},
                    {"match_phrase": {"log":               "Executing response"}},
                    {"match_phrase": {"message":           "Executing response"}},
                ],
                "minimum_should_match": 1,
                "filter": [
                    {"range": {"@timestamp": {"gte": "now-1h"}}}
                ],
            }
        },
        "aggs": {
            "over_time": {
                "date_histogram": {
                    "field":             "@timestamp",
                    "calendar_interval": "5m",
                    "min_doc_count":     0,
                    "extended_bounds":   {"min": hour_ago_ms, "max": now_ms},
                }
            }
        },
        "size": 0,
    }

    alerts       = []
    timeline     = []
    distribution = []
    distribution_counts: Dict[str, int] = {}

    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client2:
            alert_r    = await client2.post(f"{ES_URL}/{ES_INDEX}/_search", json=alert_query)
            timeline_r = await client2.post(f"{ES_URL}/{ES_INDEX}/_search", json=timeline_query)

        # Parse alerts
        for hit in alert_r.json().get("hits", {}).get("hits", []):
            src    = hit.get("_source", {})
            fields = extract_fields(src)

            action    = fields.get("action", "")
            pod       = fields.get("pod") or fields.get("pod_name", "")
            namespace = fields.get("namespace") or fields.get("ns", "")
            reason    = fields.get("reason", "")
            ts        = src.get("@timestamp", "")

            if not action:          # skip non-action log lines
                continue

            source, attack_type = classify_alert(reason)

            # Extra detail fields (shown in expandable row)
            dry_run = fields.get("dryRun", False)
            caller  = fields.get("caller", "")
            level   = fields.get("level", "")
            ml_confidence = fields.get("ml_confidence", None)

            # Kubernetes metadata injected by Fluent Bit
            k8s = src.get("kubernetes", {})
            container_image = k8s.get("container_image", "")
            pod_ip          = k8s.get("pod_ip", "")
            host            = k8s.get("host", "")

            alerts.append({
                "timestamp":       ts,
                "source":          source,
                "attack_type":     attack_type,
                "action":          action,
                "pod":             pod or "—",
                "namespace":       namespace or "—",
                "reason":          reason,
                "dry_run":         dry_run,
                "caller":          caller,
                "level":           level,
                "container_image": container_image,
                "pod_ip":          pod_ip,
                "host":            host,
                "ml_confidence":   ml_confidence,
            })

            # Tally distribution
            key = attack_type if source == "ml" else "falco"
            distribution_counts[key] = distribution_counts.get(key, 0) + 1

        # Parse timeline
        COLORS_MAP = {
            "falco": "#ff9830",
            "dos":   "#f2495c",
            "probe": "#fade2a",
            "r2l":   "#ff9830",
            "u2r":   "#b877d9",
        }
        for bucket in timeline_r.json().get("aggregations", {}).get("over_time", {}).get("buckets", []):
            key_str = bucket.get("key_as_string", "")
            count   = bucket.get("doc_count", 0)
            try:
                dt    = datetime.fromisoformat(key_str.replace("Z", "+00:00"))
                label = dt.strftime("%H:%M")
            except Exception:
                label = key_str[-5:] if len(key_str) >= 5 else key_str
            timeline.append({"time": label, "count": count})

        # Build distribution list
        LABEL_NAMES = {
            "falco": "Falco",
            "dos":   "DoS",
            "probe": "Probe",
            "r2l":   "R2L",
            "u2r":   "U2R",
        }
        distribution = [
            {
                "name":  LABEL_NAMES.get(k, k),
                "value": v,
                "color": COLORS_MAP.get(k, "#8e8e8e"),
            }
            for k, v in distribution_counts.items() if v > 0
        ]

    except Exception as e:
        log.warning("ES fetch failed: %s", e)
        # Return empty data — counters from /api/metrics still work

    return {
        "alerts":       alerts,
        "timeline":     timeline,
        "distribution": distribution,
    }


@app.get("/api/health")
async def get_health():
    async def probe(url: str) -> dict:
        t0 = time.monotonic()
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                r = await client.get(url)
            ms = int((time.monotonic() - t0) * 1000)
            return {"up": r.status_code < 400, "latency_ms": ms}
        except Exception:
            return {"up": False, "latency_ms": None}

    ml_svc, engine, es = await asyncio.gather(
        probe(ML_URL),
        probe(METRICS_URL),
        probe(f"{ES_URL}/_cluster/health"),
    )
    return {
        "ml_service":      ml_svc,
        "response_engine": engine,
        "elasticsearch":   es,
    }


# ── Service control ───────────────────────────────────────────────────────────

K8S_NAMESPACE = os.environ.get("IDS_K8S_NAMESPACE", "ids-system")

SERVICE_MAP = {
    "ml_service":      "ids-ml-service",
    "response_engine": "ids-response-engine",
    "elasticsearch":   "elasticsearch",
}


@app.get("/api/services/replicas")
async def get_replicas():
    """Return current replica counts for each managed deployment."""
    result = {}
    for key, deploy in SERVICE_MAP.items():
        try:
            proc = subprocess.run(
                ["kubectl", "get", "deployment", deploy,
                 "-n", K8S_NAMESPACE,
                 "-o", "jsonpath={.spec.replicas}"],
                capture_output=True, text=True, timeout=5,
            )
            result[key] = int(proc.stdout.strip()) if proc.returncode == 0 else None
        except Exception:
            result[key] = None
    return result


@app.post("/api/services/{name}/scale")
async def scale_service(name: str, body: dict):
    """Scale a K8s deployment to 0 (off) or 1 (on)."""
    deployment = SERVICE_MAP.get(name)
    if not deployment:
        raise HTTPException(404, f"Unknown service: {name}")

    replicas = body.get("replicas", 1)
    if replicas not in (0, 1):
        raise HTTPException(400, "replicas must be 0 or 1")

    try:
        proc = subprocess.run(
            ["kubectl", "scale", "deployment", deployment,
             f"--replicas={replicas}", "-n", K8S_NAMESPACE],
            capture_output=True, text=True, timeout=10,
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(504, "kubectl timed out")

    if proc.returncode != 0:
        raise HTTPException(500, proc.stderr.strip() or "kubectl scale failed")

    log.info("Scaled %s to %d replica(s)", deployment, replicas)
    return {"ok": True, "deployment": deployment, "replicas": replicas}
