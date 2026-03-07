"""
Quick manual test for the IDS ML inference API.
Run with: python test_api.py
(API must be running: python -m uvicorn ml.inference.api:app --port 8000)
"""

import json
import sys

try:
    import requests
except ImportError:
    print("Installing requests...")
    import subprocess
    subprocess.check_call([sys.executable, "-m", "pip", "install", "requests", "-q"])
    import requests

BASE = "http://127.0.0.1:8000"

# ── Shared feature template (normal HTTP connection) ──────────────────────────
NORMAL = {
    "duration": 0, "protocol_type": "tcp", "service": "http", "flag": "SF",
    "src_bytes": 491, "dst_bytes": 0, "land": 0, "wrong_fragment": 0,
    "urgent": 0, "hot": 0, "num_failed_logins": 0, "logged_in": 1,
    "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
    "num_file_creations": 0, "num_shells": 0, "num_access_files": 0,
    "num_outbound_cmds": 0, "is_host_login": 0, "is_guest_login": 0,
    "count": 2, "srv_count": 2, "serror_rate": 0.0, "srv_serror_rate": 0.0,
    "rerror_rate": 0.0, "srv_rerror_rate": 0.0, "same_srv_rate": 1.0,
    "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0, "dst_host_count": 150,
    "dst_host_srv_count": 25, "dst_host_same_srv_rate": 0.17,
    "dst_host_diff_srv_rate": 0.03, "dst_host_same_src_port_rate": 0.17,
    "dst_host_srv_diff_host_rate": 0.0, "dst_host_serror_rate": 0.0,
    "dst_host_srv_serror_rate": 0.0, "dst_host_rerror_rate": 0.05,
    "dst_host_srv_rerror_rate": 0.0,
}

# DoS-like connection (neptune-style: many SYN errors, no bytes back)
DOS = {
    **NORMAL,
    "protocol_type": "tcp", "service": "private", "flag": "S0",
    "src_bytes": 0, "dst_bytes": 0, "logged_in": 0,
    "count": 511, "srv_count": 511,
    "serror_rate": 1.0, "srv_serror_rate": 1.0,
    "dst_host_count": 255, "dst_host_srv_count": 255,
    "dst_host_same_srv_rate": 1.0, "dst_host_serror_rate": 1.0,
    "dst_host_srv_serror_rate": 1.0,
}

# Probe-like connection (portsweep: many different services, same src_port)
PROBE = {
    **NORMAL,
    "protocol_type": "tcp", "service": "private", "flag": "REJ",
    "src_bytes": 0, "dst_bytes": 0, "logged_in": 0,
    "count": 200, "srv_count": 10,
    "diff_srv_rate": 0.07, "rerror_rate": 1.0, "srv_rerror_rate": 1.0,
    "dst_host_count": 255, "dst_host_srv_count": 10,
    "dst_host_same_srv_rate": 0.04, "dst_host_diff_srv_rate": 0.06,
    "dst_host_same_src_port_rate": 0.0, "dst_host_rerror_rate": 1.0,
}


def pp(label, resp):
    d = resp.json()
    probs = d.get("probabilities", {})
    top = sorted(probs.items(), key=lambda x: -x[1])
    print(f"\n{'='*55}")
    print(f"  Test : {label}")
    print(f"  Label      : {d.get('label', '?')}")
    print(f"  Confidence : {d.get('confidence', 0):.4f}")
    print(f"  Is anomaly : {d.get('is_anomaly', '?')}")
    print(f"  Probabilities (ranked):")
    for cls, p in top:
        bar = "█" * int(p * 30)
        print(f"    {cls:<8} {p:.4f}  {bar}")
    print(f"{'='*55}")


def main():
    # 1. Health
    h = requests.get(f"{BASE}/health")
    print(f"\n[health] {h.json()}")
    if not h.json().get("model_loaded"):
        print("ERROR: model_loaded=false — is the API running?")
        sys.exit(1)

    # 2. Normal connection
    r = requests.post(f"{BASE}/classify", json={"features": NORMAL,
                                                 "src_ip": "10.0.0.1",
                                                 "dst_ip": "10.0.0.2",
                                                 "dst_port": 80})
    pp("NORMAL (expected: normal, is_anomaly=false)", r)

    # 3. DoS connection
    r = requests.post(f"{BASE}/classify", json={"features": DOS,
                                                 "src_ip": "192.168.1.99",
                                                 "dst_ip": "10.0.0.5",
                                                 "dst_port": 443})
    pp("DoS / neptune (expected: dos, is_anomaly=true)", r)

    # 4. Probe connection
    r = requests.post(f"{BASE}/classify", json={"features": PROBE,
                                                 "src_ip": "172.16.0.50",
                                                 "dst_ip": "10.0.0.1",
                                                 "dst_port": 22})
    pp("Probe / portsweep (expected: probe, is_anomaly=true)", r)

    # 5. Batch: all three in one call
    batch_payload = {
        "items": [
            {"features": NORMAL},
            {"features": DOS},
            {"features": PROBE},
        ]
    }
    rb = requests.post(f"{BASE}/classify/batch", json=batch_payload)
    print(f"\n[batch] 3 items → labels: "
          f"{[x['label'] for x in rb.json()]}")

    print("\n✅  All manual tests complete.\n")


if __name__ == "__main__":
    main()
