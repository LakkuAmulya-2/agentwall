"""Behavioral anomaly detector — statistical and heuristic checks."""
from __future__ import annotations

import logging
import statistics
from collections import deque
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger("agentwall.security.anomaly")


class AnomalyDetector:
    """
    Tracks per-run and per-agent behavioral signals.
    Detects: token spikes, latency anomalies, tool call bursts.
    """

    def __init__(self, window_size: int = 20) -> None:
        self._latencies: deque[float] = deque(maxlen=window_size)
        self._token_counts: deque[int] = deque(maxlen=window_size)
        self._step_start: datetime | None = None

    def step_started(self) -> None:
        self._step_start = datetime.now(timezone.utc)

    def step_ended(self) -> float:
        if self._step_start is None:
            return 0.0
        elapsed = (datetime.now(timezone.utc) - self._step_start).total_seconds()
        self._latencies.append(elapsed)
        self._step_start = None
        return elapsed

    def record_tokens(self, count: int) -> None:
        self._token_counts.append(count)

    def is_latency_anomaly(self, current: float, z_threshold: float = 3.0) -> bool:
        if len(self._latencies) < 5:
            return False
        mean = statistics.mean(self._latencies)
        stdev = statistics.stdev(self._latencies)
        if stdev == 0:
            return False
        z = abs(current - mean) / stdev
        return z > z_threshold

    def is_token_spike(self, current: int, multiplier: float = 5.0) -> bool:
        if len(self._token_counts) < 3:
            return False
        mean = statistics.mean(self._token_counts)
        return current > mean * multiplier and current > 1000
