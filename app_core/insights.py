"""Rule-based prioritized insights computed strictly from real DB records."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app_core.db import list_scans, stats


def _extract_host(url_text: str) -> str:
    u = url_text.strip()
    parsed = urlparse(u if "://" in u else f"http://{u}")
    return (parsed.hostname or "").lower()


def get_insights(
    session_id: str,
    time_range: str = "7d",
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Generate prioritized triage insights from real session scan data only."""
    recent = list_scans(
        session_id=session_id,
        page=1,
        page_size=100,
        sort="timestamp_desc",
        db_path=db_path,
    )["items"]

    if not recent:
        return []

    insights: list[dict[str, Any]] = []

    # 1. Unreviewed Critical scans
    unreviewed_critical = [
        s for s in recent if s["risk_category"] == "Critical" and s["status"] == "new"
    ]
    if unreviewed_critical:
        n = len(unreviewed_critical)
        latest = unreviewed_critical[0]
        insights.append(
            {
                "severity": "Critical",
                "title": f"{n} critical-risk scan{'s are' if n != 1 else ' is'} still unreviewed",
                "reason": (
                    f"Latest unreviewed critical item ({latest['short_id']}) scored "
                    f"{latest['model_score']:.2f} on {latest['type'].upper()} analysis."
                ),
                "scan_id": latest["id"],
            }
        )

    # 2. Unreviewed High scans
    unreviewed_high = [
        s for s in recent if s["risk_category"] == "High" and s["status"] == "new"
    ]
    if unreviewed_high:
        n = len(unreviewed_high)
        latest = unreviewed_high[0]
        insights.append(
            {
                "severity": "High",
                "title": f"{n} high-risk scan{'s await' if n != 1 else ' awaits'} review",
                "reason": (
                    f"Most recent ({latest['short_id']}) was flagged as {latest['prediction']} "
                    f"with model score {latest['model_score']:.2f}."
                ),
                "scan_id": latest["id"],
            }
        )

    # 3. Repeated phishing domain across URL scans
    phish_urls = [
        s for s in recent if s["type"] == "url" and s["prediction"] == "Phishing"
    ]
    host_counts: Counter[str] = Counter()
    host_latest_id: dict[str, int] = {}
    for s in phish_urls:
        host = _extract_host(s["input_text"])
        if host:
            host_counts[host] += 1
            if host not in host_latest_id:
                host_latest_id[host] = s["id"]

    for host, count in host_counts.most_common(2):
        if count >= 2:
            insights.append(
                {
                    "severity": "Medium",
                    "title": f"Repeated phishing domain seen in {count} scans",
                    "reason": f"Hostname '{host}' appeared in {count} phishing-flagged URL scans.",
                    "scan_id": host_latest_id[host],
                }
            )

    # 4. Phishing rate spike vs previous period (only when previous data exists)
    period_stats = stats(session_id=session_id, range=time_range, db_path=db_path)
    if period_stats["has_previous_data"] and period_stats["change"]:
        rate_delta = period_stats["change"]["phishing_rate_delta"]
        if rate_delta >= 5.0:
            latest_phish = next(
                (s for s in recent if s["prediction"] == "Phishing"), recent[0]
            )
            insights.append(
                {
                    "severity": "Medium",
                    "title": f"Phishing rate rose {rate_delta:.1f}% vs previous period",
                    "reason": (
                        f"Current {time_range.upper()} phishing rate is "
                        f"{period_stats['phishing_rate']:.1f}% across "
                        f"{period_stats['total_scans']} scans."
                    ),
                    "scan_id": latest_phish["id"],
                }
            )

    # 5. Informational fallback if all high/critical are reviewed
    if not unreviewed_critical and not unreviewed_high:
        insights.append(
            {
                "severity": "Info",
                "title": "No unreviewed high or critical threats",
                "reason": f"All recent high/critical items across {len(recent)} scans have been triaged.",
                "scan_id": recent[0]["id"],
            }
        )

    return insights
