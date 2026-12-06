"""SQLite persistence and analytics for NexShield AI (per-session scoped)."""

from __future__ import annotations

import builtins
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = ROOT_DIR / "storage" / "nexshield.db"

VALID_TYPES = ("url", "email", "message")
VALID_STATUSES = ("new", "reviewed")
VALID_RISKS = ("Low", "Medium", "High", "Critical")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _to_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _format_short_id(scan_id: int) -> str:
    return f"NS-{scan_id:06d}"


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path else DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path | None = None) -> None:
    """Create scans table and indexes if they do not exist."""
    with closing(_connect(db_path)) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                short_id TEXT NOT NULL DEFAULT '',
                scan_type TEXT NOT NULL,
                input_text TEXT NOT NULL,
                prediction TEXT NOT NULL,
                model_score REAL NOT NULL,
                score_note TEXT NOT NULL,
                risk_category TEXT NOT NULL,
                explanation TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'new',
                timestamp TEXT NOT NULL,
                is_demo INTEGER NOT NULL DEFAULT 0,
                session_id TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_session_ts ON scans(session_id, timestamp DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_session_status ON scans(session_id, status)"
        )
        conn.commit()


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    d = dict(row)
    d["type"] = d["scan_type"]
    d["is_demo"] = bool(d["is_demo"])
    return d


def create_scan(
    session_id: str,
    scan_type: str,
    input_text: str,
    prediction: str,
    model_score: float,
    score_note: str,
    risk_category: str,
    explanation: str,
    is_demo: bool = False,
    status: str = "new",
    timestamp: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Insert a new scan record and return it as a dictionary."""
    if scan_type not in VALID_TYPES:
        raise ValueError(f"Invalid scan_type: {scan_type}")
    if status not in VALID_STATUSES:
        raise ValueError(f"Invalid status: {status}")

    init_db(db_path)
    ts = timestamp or _to_iso(_utc_now())

    with closing(_connect(db_path)) as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (
                short_id, scan_type, input_text, prediction, model_score,
                score_note, risk_category, explanation, status, timestamp,
                is_demo, session_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "",
                scan_type,
                input_text,
                prediction,
                float(model_score),
                score_note,
                risk_category,
                explanation,
                status,
                ts,
                1 if is_demo else 0,
                session_id,
            ),
        )
        new_id = cur.lastrowid
        short_id = _format_short_id(new_id)
        conn.execute("UPDATE scans SET short_id = ? WHERE id = ?", (short_id, new_id))
        conn.commit()
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (new_id,)).fetchone()
    return _row_to_dict(row)  # type: ignore[return-value]


def get_scan(
    scan_id: int,
    session_id: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Fetch a single scan by numeric ID (optionally scoped by session_id)."""
    init_db(db_path)
    with closing(_connect(db_path)) as conn:
        if session_id is not None:
            row = conn.execute(
                "SELECT * FROM scans WHERE id = ? AND session_id = ?",
                (int(scan_id), session_id),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM scans WHERE id = ?",
                (int(scan_id),),
            ).fetchone()
    return _row_to_dict(row)


def set_status(
    scan_id: int,
    status: str,
    session_id: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Update scan status to 'new' or 'reviewed'."""
    if status not in VALID_STATUSES:
        raise ValueError(f"status must be one of {VALID_STATUSES}")
    init_db(db_path)
    with closing(_connect(db_path)) as conn:
        if session_id is not None:
            conn.execute(
                "UPDATE scans SET status = ? WHERE id = ? AND session_id = ?",
                (status, int(scan_id), session_id),
            )
        else:
            conn.execute(
                "UPDATE scans SET status = ? WHERE id = ?",
                (status, int(scan_id)),
            )
        conn.commit()
    return get_scan(scan_id, session_id=session_id, db_path=db_path)


def delete_scan(
    scan_id: int,
    session_id: str | None = None,
    db_path: Path | None = None,
) -> bool:
    """Delete a scan record. Returns True if a row was deleted."""
    init_db(db_path)
    with closing(_connect(db_path)) as conn:
        if session_id is not None:
            cur = conn.execute(
                "DELETE FROM scans WHERE id = ? AND session_id = ?",
                (int(scan_id), session_id),
            )
        else:
            cur = conn.execute("DELETE FROM scans WHERE id = ?", (int(scan_id),))
        conn.commit()
        return cur.rowcount > 0


def clear_all(session_id: str, db_path: Path | None = None) -> int:
    """Delete all scan records for the given session_id."""
    init_db(db_path)
    with closing(_connect(db_path)) as conn:
        cur = conn.execute("DELETE FROM scans WHERE session_id = ?", (session_id,))
        conn.commit()
        return cur.rowcount


def list_scans(
    session_id: str,
    type: str | None = None,
    risk: str | None = None,
    prediction: str | None = None,
    status: str | None = None,
    search: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    sort: str = "timestamp_desc",
    page: int = 1,
    page_size: int = 20,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Query scans with filters, sorting, and pagination."""
    init_db(db_path)
    clauses = ["session_id = ?"]
    params: list[Any] = [session_id]

    if type and type.lower() != "all":
        clauses.append("scan_type = ?")
        params.append(type.lower())
    if risk and risk.lower() != "all":
        clauses.append("risk_category = ?")
        params.append(risk)
    if prediction and prediction.lower() != "all":
        clauses.append("prediction = ?")
        params.append(prediction)
    if status and status.lower() != "all":
        clauses.append("status = ?")
        params.append(status.lower())
    if search and search.strip():
        like = f"%{search.strip()}%"
        clauses.append("(input_text LIKE ? OR short_id LIKE ? OR explanation LIKE ?)")
        params.extend([like, like, like])
    if date_from:
        clauses.append("timestamp >= ?")
        params.append(date_from)
    if date_to:
        clauses.append("timestamp <= ?")
        params.append(date_to)

    sort_map = {
        "timestamp_desc": "timestamp DESC, id DESC",
        "timestamp_asc": "timestamp ASC, id ASC",
        "score_desc": "model_score DESC, id DESC",
        "score_asc": "model_score ASC, id ASC",
        "risk_desc": (
            "CASE risk_category "
            "WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 "
            "WHEN 'Medium' THEN 2 ELSE 1 END DESC, id DESC"
        ),
        "risk_asc": (
            "CASE risk_category "
            "WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 "
            "WHEN 'Medium' THEN 2 ELSE 1 END ASC, id ASC"
        ),
    }
    order_by = sort_map.get(sort, "timestamp DESC, id DESC")
    where_sql = " AND ".join(clauses)

    page = max(1, int(page))
    page_size = max(1, min(100, int(page_size)))
    offset = (page - 1) * page_size

    with closing(_connect(db_path)) as conn:
        total = conn.execute(
            f"SELECT COUNT(*) FROM scans WHERE {where_sql}",
            params,
        ).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM scans WHERE {where_sql} ORDER BY {order_by} LIMIT ? OFFSET ?",
            [*params, page_size, offset],
        ).fetchall()

    total_pages = max(1, (total + page_size - 1) // page_size)
    return {
        "items": [_row_to_dict(r) for r in rows],
        "total": int(total),
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }


def _range_delta(time_range: str) -> timedelta:
    mapping = {
        "1h": timedelta(hours=1),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
        "30d": timedelta(days=30),
    }
    return mapping.get(time_range.lower(), timedelta(days=7))


def stats(
    session_id: str,
    range: str = "7d",
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Compute dashboard KPIs, risk breakdown, daily counts, and previous-period deltas."""
    init_db(db_path)
    now = _utc_now()
    delta = _range_delta(range)
    cur_start = now - delta
    prev_start = cur_start - delta

    with closing(_connect(db_path)) as conn:
        cur_rows = conn.execute(
            "SELECT * FROM scans WHERE session_id = ? AND timestamp >= ? ORDER BY timestamp ASC",
            (session_id, _to_iso(cur_start)),
        ).fetchall()
        prev_rows = conn.execute(
            "SELECT * FROM scans WHERE session_id = ? AND timestamp >= ? AND timestamp < ?",
            (session_id, _to_iso(prev_start), _to_iso(cur_start)),
        ).fetchall()

    cur_items = [_row_to_dict(r) for r in cur_rows]
    prev_items = [_row_to_dict(r) for r in prev_rows]

    def _summarize(items: list[dict[str, Any] | None]) -> dict[str, Any]:
        valid = [x for x in items if x is not None]
        total = len(valid)
        phishing = sum(1 for x in valid if x["prediction"] == "Phishing")
        legit = total - phishing
        high_crit = sum(1 for x in valid if x["risk_category"] in ("High", "Critical"))
        avg_score = round(sum(x["model_score"] for x in valid) / total, 4) if total else 0.0
        rate = round((phishing / total) * 100.0, 2) if total else 0.0
        return {
            "total": total,
            "phishing": phishing,
            "legitimate": legit,
            "high_critical": high_crit,
            "avg_model_score": avg_score,
            "phishing_rate": rate,
        }

    cur_sum = _summarize(cur_items)
    prev_sum = _summarize(prev_items)
    has_prev = prev_sum["total"] > 0

    risk_breakdown = {r: 0 for r in VALID_RISKS}
    daily: dict[str, dict[str, int]] = {}
    for item in cur_items:
        if item is None:
            continue
        risk = item["risk_category"]
        if risk in risk_breakdown:
            risk_breakdown[risk] += 1
        day_key = item["timestamp"][:10]
        if day_key not in daily:
            daily[day_key] = {"phishing": 0, "legitimate": 0, "total": 0}
        if item["prediction"] == "Phishing":
            daily[day_key]["phishing"] += 1
        else:
            daily[day_key]["legitimate"] += 1
        daily[day_key]["total"] += 1

    scans_per_day = [
        {"date": k, **v} for k, v in sorted(daily.items(), key=lambda kv: kv[0])
    ]

    change = None
    if has_prev:
        change = {
            "total_delta": cur_sum["total"] - prev_sum["total"],
            "phishing_delta": cur_sum["phishing"] - prev_sum["phishing"],
            "high_critical_delta": cur_sum["high_critical"] - prev_sum["high_critical"],
            "avg_score_delta": round(
                cur_sum["avg_model_score"] - prev_sum["avg_model_score"], 4
            ),
            "phishing_rate_delta": round(
                cur_sum["phishing_rate"] - prev_sum["phishing_rate"], 2
            ),
        }

    return {
        "range": range,
        "total_scans": cur_sum["total"],
        "phishing_detected": cur_sum["phishing"],
        "legitimate_count": cur_sum["legitimate"],
        "high_critical_count": cur_sum["high_critical"],
        "avg_model_score": cur_sum["avg_model_score"],
        "phishing_rate": cur_sum["phishing_rate"],
        "risk_breakdown": risk_breakdown,
        "scans_per_day": scans_per_day,
        "has_previous_data": has_prev,
        "previous": prev_sum if has_prev else None,
        "change": change,
    }


def activity(
    session_id: str,
    range: str = "24h",
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Return scan counts bucketed by time for 1h, 24h, 7d, or 30d."""
    init_db(db_path)
    now = _utc_now()
    r = range.lower()
    delta = _range_delta(r)
    start = now - delta

    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT prediction, timestamp FROM scans WHERE session_id = ? AND timestamp >= ? ORDER BY timestamp ASC",
            (session_id, _to_iso(start)),
        ).fetchall()

    if r == "1h":
        bucket_delta = timedelta(minutes=5)
        num_buckets = 12
        fmt = "%H:%M"
        anchor = now.replace(second=0, microsecond=0)
        anchor = anchor - timedelta(minutes=anchor.minute % 5)
    elif r == "24h":
        bucket_delta = timedelta(hours=1)
        num_buckets = 24
        fmt = "%H:00"
        anchor = now.replace(minute=0, second=0, microsecond=0)
    elif r == "7d":
        bucket_delta = timedelta(days=1)
        num_buckets = 7
        fmt = "%b %d"
        anchor = now.replace(hour=0, minute=0, second=0, microsecond=0)
    else:
        bucket_delta = timedelta(days=1)
        num_buckets = 30
        fmt = "%b %d"
        anchor = now.replace(hour=0, minute=0, second=0, microsecond=0)

    buckets: list[dict[str, Any]] = []
    bucket_starts: list[datetime] = []
    first_start = anchor - bucket_delta * (num_buckets - 1)
    for i in builtins.range(num_buckets):
        b_start = first_start + bucket_delta * i
        bucket_starts.append(b_start)
        buckets.append(
            {
                "bucket": b_start.strftime(fmt),
                "bucket_iso": _to_iso(b_start),
                "phishing": 0,
                "legitimate": 0,
                "total": 0,
            }
        )

    for row in rows:
        dt = _parse_iso(row["timestamp"])
        idx = int((dt - first_start).total_seconds() // bucket_delta.total_seconds())
        if 0 <= idx < num_buckets:
            if row["prediction"] == "Phishing":
                buckets[idx]["phishing"] += 1
            else:
                buckets[idx]["legitimate"] += 1
            buckets[idx]["total"] += 1

    return buckets
