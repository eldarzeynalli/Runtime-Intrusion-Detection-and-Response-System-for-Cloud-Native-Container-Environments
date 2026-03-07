"""
ml/inference/feature_mapper.py
--------------------------------
Maps live eBPF network events into NSL-KDD-compatible feature vectors for
real-time inference.

Why this is non-trivial:
  NSL-KDD features come from a DARPA simulation environment.  Many require
  stateful tracking (e.g. "count of connections to same host in last 2 sec"),
  deep-packet inspection (e.g. "num_failed_logins"), or OS-level visibility
  (e.g. "root_shell", "su_attempted") — not all of which are directly
  observable from eBPF network probes.

Strategy:
  A. Directly extractable from eBPF: ~20 features
  B. Stateful window tracking (ring buffer of recent connections): ~12 features
  C. Imputed with dataset mean/zero: ~9 DPI-dependent features

The feature mapper maintains a sliding-window connection tracker keyed on
(src_ip, dst_ip, dst_port).  Window size = 2 seconds (matches DARPA labelling).

This is noted as a thesis contribution: "partial feature extraction with
mean imputation for non-observable features" — and the ablation study can
measure the accuracy gap vs. full NSL-KDD features.
"""

from __future__ import annotations

import ipaddress
import time
from collections import deque, defaultdict
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional, Tuple

import numpy as np

from dataset import CATEGORICAL_COLS, COLUMNS, NUMERICAL_COLS  # type: ignore

# ---------------------------------------------------------------------------
# Port -> NSL-KDD service name mapping (abbreviated)
# ---------------------------------------------------------------------------

_PORT_TO_SERVICE: Dict[int, str] = {
    20:  "ftp_data", 21:  "ftp",    22:  "ssh",     23:  "telnet",
    25:  "smtp",     53:  "domain", 67:  "other",    68:  "other",
    80:  "http",     110: "pop_3",  119: "nntp",     123: "ntp_u",
    143: "imap4",    161: "snmp",   194: "IRC",      443: "http_443",
    445: "private",  465: "smtp",   993: "imap4",    995: "pop_3",
    1080:"socks",    3306:"other",  5432:"other",    6667:"IRC",
    8080:"http_8001",8443:"http_443",
}

_PROTOCOL_MAP = {6: "tcp", 17: "udp", 1: "icmp"}

# NSL-KDD TCP flag encoding based on observed SYN/FIN/RST combinations
# We approximate from eBPF by tracking connection state
_FLAG_NORMAL       = "SF"   # SYN + FIN: normal full connection
_FLAG_SYN_ONLY     = "S0"   # SYN without response
_FLAG_RESET        = "RSTO" # Connection reset
_FLAG_REJECT       = "REJ"  # Rejected (RST from server)
_FLAG_HALF_OPEN    = "S1"   # SYN + SYN-ACK only
_FLAG_ICMP         = "SF"   # ICMP uses SF as placeholder

# ---------------------------------------------------------------------------
# Connection state record
# ---------------------------------------------------------------------------

@dataclass
class ConnectionRecord:
    """Tracks state for a single network connection."""
    src_ip:       str
    dst_ip:       str
    src_port:     int
    dst_port:     int
    protocol:     int           # IPPROTO constant
    start_time:   float         # time.monotonic()
    end_time:     float = 0.0
    src_bytes:    int   = 0
    dst_bytes:    int   = 0
    syn_seen:     bool  = False
    fin_seen:     bool  = False
    rst_seen:     bool  = False
    rej_seen:     bool  = False
    complete:     bool  = False

    @property
    def duration(self) -> float:
        if self.end_time > 0:
            return self.end_time - self.start_time
        return time.monotonic() - self.start_time

    @property
    def flag(self) -> str:
        if self.protocol == 1:       # ICMP
            return _FLAG_ICMP
        if self.rej_seen:
            return _FLAG_REJECT
        if self.rst_seen:
            return _FLAG_RESET
        if self.fin_seen and self.syn_seen:
            return _FLAG_NORMAL
        if self.syn_seen and not self.fin_seen:
            return _FLAG_SYN_ONLY
        return "OTH"

    @property
    def service(self) -> str:
        return _PORT_TO_SERVICE.get(self.dst_port, "other")

    @property
    def protocol_type(self) -> str:
        return _PROTOCOL_MAP.get(self.protocol, "tcp")


# ---------------------------------------------------------------------------
# Sliding-window statistics tracker
# ---------------------------------------------------------------------------

@dataclass
class WindowStats:
    """Maintains a 2-second rolling window of recent connections."""
    WINDOW_SECS: float = 2.0
    _records: Deque[ConnectionRecord] = field(default_factory=deque)

    def add(self, conn: ConnectionRecord) -> None:
        self._records.append(conn)
        self._evict()

    def _evict(self) -> None:
        now = time.monotonic()
        while self._records and (now - self._records[0].end_time) > self.WINDOW_SECS:
            self._records.popleft()

    def count_same_host(self, dst_ip: str) -> int:
        return sum(1 for r in self._records if r.dst_ip == dst_ip)

    def count_same_service(self, dst_ip: str, service: str) -> int:
        return sum(
            1 for r in self._records
            if r.dst_ip == dst_ip and r.service == service
        )

    def serror_rate(self, dst_ip: str) -> float:
        total = self.count_same_host(dst_ip)
        if total == 0:
            return 0.0
        serrors = sum(
            1 for r in self._records
            if r.dst_ip == dst_ip and r.flag in ("S0", "S1", "S2", "S3")
        )
        return serrors / total

    def rerror_rate(self, dst_ip: str) -> float:
        total = self.count_same_host(dst_ip)
        if total == 0:
            return 0.0
        rerrors = sum(
            1 for r in self._records
            if r.dst_ip == dst_ip and r.flag == "REJ"
        )
        return rerrors / total

    def same_srv_rate(self, dst_ip: str, service: str) -> float:
        total = self.count_same_host(dst_ip)
        if total == 0:
            return 0.0
        return self.count_same_service(dst_ip, service) / total

    def diff_srv_rate(self, dst_ip: str, service: str) -> float:
        return 1.0 - self.same_srv_rate(dst_ip, service)

    def dst_host_count(self, dst_ip: str) -> int:
        """Count of connections to the same dst_ip across the window."""
        return self.count_same_host(dst_ip)

    def dst_host_srv_count(self, dst_ip: str, service: str) -> int:
        return self.count_same_service(dst_ip, service)

    def dst_host_same_src_port_rate(self, dst_ip: str, src_port: int) -> float:
        total = self.count_same_host(dst_ip)
        if total == 0:
            return 0.0
        same = sum(
            1 for r in self._records
            if r.dst_ip == dst_ip and r.src_port == src_port
        )
        return same / total


# ---------------------------------------------------------------------------
# Feature means for imputation of non-observable features
# ---------------------------------------------------------------------------

# Computed from KDDTrain+ dataset statistics (approximate)
# Used for DPI-dependent features we cannot observe via eBPF
_IMPUTE_MEANS: Dict[str, float] = {
    "land":               0.0,
    "wrong_fragment":     0.0,
    "urgent":             0.0,
    "hot":                0.175,
    "num_failed_logins":  0.0,
    "logged_in":          0.385,
    "num_compromised":    0.024,
    "root_shell":         0.0,
    "su_attempted":       0.0,
    "num_root":           0.025,
    "num_file_creations": 0.004,
    "num_shells":         0.0,
    "num_access_files":   0.005,
    "num_outbound_cmds":  0.0,
    "is_host_login":      0.0,
    "is_guest_login":     0.01,
}


# ---------------------------------------------------------------------------
# Main feature mapper
# ---------------------------------------------------------------------------

class EbpfToNslKddMapper:
    """
    Maintains connection state and maps eBPF network events to
    NSL-KDD feature vectors ready for the FT-Transformer inference API.

    Thread safety: NOT thread-safe. The inference service should call this
    from a single event-processing thread, or add an external lock.

    Usage:
        mapper = EbpfToNslKddMapper()
        # On every eBPF net_event (tcp connect):
        mapper.on_connect(event)
        # On connection close:
        features = mapper.on_close(event)   # returns dict | None
        if features:
            result = classifier.classify(features)
    """

    def __init__(self, window_secs: float = 2.0):
        self._active:  Dict[Tuple, ConnectionRecord] = {}
        self._window   = WindowStats(WINDOW_SECS=window_secs)

    def _key(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> Tuple:
        return (src_ip, src_port, dst_ip, dst_port)

    def on_connect(
        self,
        src_ip:   str,
        dst_ip:   str,
        src_port: int,
        dst_port: int,
        protocol: int,  # IPPROTO constant
    ) -> None:
        """Called when eBPF kprobe fires on tcp_v4_connect / tcp_v6_connect."""
        key = self._key(src_ip, src_port, dst_ip, dst_port)
        if key not in self._active:
            self._active[key] = ConnectionRecord(
                src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port, dst_port=dst_port,
                protocol=protocol,
                start_time=time.monotonic(),
                syn_seen=True,
            )

    def on_data(
        self,
        src_ip: str, src_port: int, dst_ip: str, dst_port: int,
        direction: str,   # "src_to_dst" | "dst_to_src"
        bytes_len: int,
    ) -> None:
        """Update byte counts from eBPF data events."""
        key = self._key(src_ip, src_port, dst_ip, dst_port)
        conn = self._active.get(key)
        if conn is None:
            return
        if direction == "src_to_dst":
            conn.src_bytes += bytes_len
        else:
            conn.dst_bytes += bytes_len

    def on_close(
        self,
        src_ip:   str,
        dst_ip:   str,
        src_port: int,
        dst_port: int,
        rst:      bool = False,
        rej:      bool = False,
    ) -> Optional[Dict[str, object]]:
        """
        Called when a connection closes (FIN/RST observed or timeout).
        Returns the NSL-KDD feature dict for this connection, or None.
        """
        key  = self._key(src_ip, src_port, dst_ip, dst_port)
        conn = self._active.pop(key, None)
        if conn is None:
            return None

        conn.end_time  = time.monotonic()
        conn.fin_seen  = not rst and not rej
        conn.rst_seen  = rst
        conn.rej_seen  = rej
        conn.complete  = True

        features = self._build_features(conn)
        self._window.add(conn)
        return features

    def on_timeout(self, max_age_secs: float = 60.0) -> List[Dict[str, object]]:
        """
        Evict and return features for connections that have not closed
        after max_age_secs.  Call periodically (e.g. every 10 seconds).
        """
        now     = time.monotonic()
        evicted = []
        stale   = [
            k for k, c in self._active.items()
            if (now - c.start_time) > max_age_secs
        ]
        for k in stale:
            conn = self._active.pop(k)
            conn.end_time = now
            evicted.append(self._build_features(conn))
            self._window.add(conn)
        return evicted

    def _build_features(self, conn: ConnectionRecord) -> Dict[str, object]:
        """
        Construct the 41-feature NSL-KDD dict from a ConnectionRecord.

        Features marked [IMPUTED] are not observable from eBPF and are
        filled with training-set mean values.
        """
        dst  = conn.dst_ip
        svc  = conn.service
        w    = self._window

        feat: Dict[str, object] = {
            # -- Group 1: Basic connection features --
            "duration":       max(0, int(conn.duration)),       # seconds
            "protocol_type":  conn.protocol_type,
            "service":        svc,
            "flag":           conn.flag,
            "src_bytes":      conn.src_bytes,
            "dst_bytes":      conn.dst_bytes,
            "land":           _IMPUTE_MEANS["land"],            # [IMPUTED]
            "wrong_fragment": _IMPUTE_MEANS["wrong_fragment"],  # [IMPUTED]
            "urgent":         _IMPUTE_MEANS["urgent"],          # [IMPUTED]

            # -- Group 2: Content features (DPI-dependent, imputed) --
            "hot":               _IMPUTE_MEANS["hot"],
            "num_failed_logins": _IMPUTE_MEANS["num_failed_logins"],
            "logged_in":         _IMPUTE_MEANS["logged_in"],
            "num_compromised":   _IMPUTE_MEANS["num_compromised"],
            "root_shell":        _IMPUTE_MEANS["root_shell"],
            "su_attempted":      _IMPUTE_MEANS["su_attempted"],
            "num_root":          _IMPUTE_MEANS["num_root"],
            "num_file_creations":_IMPUTE_MEANS["num_file_creations"],
            "num_shells":        _IMPUTE_MEANS["num_shells"],
            "num_access_files":  _IMPUTE_MEANS["num_access_files"],
            "num_outbound_cmds": _IMPUTE_MEANS["num_outbound_cmds"],
            "is_host_login":     _IMPUTE_MEANS["is_host_login"],
            "is_guest_login":    _IMPUTE_MEANS["is_guest_login"],

            # -- Group 3: Time-based traffic features (2-sec window) --
            "count":             w.count_same_host(dst),
            "srv_count":         w.count_same_service(dst, svc),
            "serror_rate":       w.serror_rate(dst),
            "srv_serror_rate":   w.serror_rate(dst),   # approx same
            "rerror_rate":       w.rerror_rate(dst),
            "srv_rerror_rate":   w.rerror_rate(dst),
            "same_srv_rate":     w.same_srv_rate(dst, svc),
            "diff_srv_rate":     w.diff_srv_rate(dst, svc),
            "srv_diff_host_rate":0.0,                  # needs longer window

            # -- Group 4: Host-based traffic features (100-connection window) --
            "dst_host_count":               w.dst_host_count(dst),
            "dst_host_srv_count":           w.dst_host_srv_count(dst, svc),
            "dst_host_same_srv_rate":       w.same_srv_rate(dst, svc),
            "dst_host_diff_srv_rate":       w.diff_srv_rate(dst, svc),
            "dst_host_same_src_port_rate":  w.dst_host_same_src_port_rate(dst, conn.src_port),
            "dst_host_srv_diff_host_rate":  0.0,
            "dst_host_serror_rate":         w.serror_rate(dst),
            "dst_host_srv_serror_rate":     w.serror_rate(dst),
            "dst_host_rerror_rate":         w.rerror_rate(dst),
            "dst_host_srv_rerror_rate":     w.rerror_rate(dst),
        }

        # Tag which features were imputed (useful for uncertainty estimation)
        feat["_imputed_features"] = list(_IMPUTE_MEANS.keys())
        return feat

    def feature_dict_to_df(
        self, feat: Dict[str, object]
    ) -> "pd.DataFrame":
        """Convert a feature dict to a single-row DataFrame in NSL-KDD column order."""
        import pandas as pd
        row = {
            col: feat.get(col, 0.0)
            for col in NUMERICAL_COLS + CATEGORICAL_COLS
        }
        return pd.DataFrame([row])
