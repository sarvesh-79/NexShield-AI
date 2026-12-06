"""Per-session sliding-window rate limiting for NexShield AI."""

from __future__ import annotations

import time
from typing import MutableSequence


class RateLimitExceeded(Exception):
    """Raised when a session exceeds the scan rate limit."""

    def __init__(self, retry_after_seconds: int, limit: int, window_seconds: int):
        self.retry_after_seconds = max(1, int(retry_after_seconds))
        self.limit = limit
        self.window_seconds = window_seconds
        super().__init__(
            f"Rate limit exceeded: max {limit} scans per {window_seconds}s. "
            f"Please wait {self.retry_after_seconds}s."
        )


def check_and_record_scan(
    timestamps: MutableSequence[float],
    max_scans: int = 20,
    window_seconds: int = 60,
    now: float | None = None,
) -> None:
    """Verify session scan rate and record the current timestamp if allowed."""
    current = time.monotonic() if now is None else float(now)
    cutoff = current - window_seconds

    # Prune expired timestamps in place
    while timestamps and timestamps[0] <= cutoff:
        timestamps.pop(0)

    if len(timestamps) >= max_scans:
        oldest = timestamps[0]
        retry_after = int((oldest + window_seconds) - current) + 1
        raise RateLimitExceeded(retry_after, max_scans, window_seconds)

    timestamps.append(current)
