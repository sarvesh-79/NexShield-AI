"""FastAPI application for NexShield AI."""

from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import math
import os
from typing import Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import asc, desc, or_
from sqlalchemy.orm import Session

from backend.database import ScanRecord, get_db, init_db
from backend.insights import generate_insights
from backend.pdf_report import generate_scan_pdf
from backend.rate_limit import SlidingWindowRateLimiter
from backend.schemas import (
    InsightItem,
    PaginatedHistoryResponse,
    ScanResponse,
    StatusUpdateRequest,
    TextScanRequest,
    UrlScanRequest,
)
from src.predict import (
    EMAIL_MODEL_PATH,
    URL_MODEL_PATH,
    _load_model,
    predict_email,
    predict_url,
)

model_status = {
    "url_model_loaded": False,
    "email_model_loaded": False,
    "url_model_error": None,
    "email_model_error": None,
}

rate_limiter = SlidingWindowRateLimiter(max_requests=60, window_seconds=60)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite and load ML models ONCE at startup."""
    init_db()
    try:
        _load_model(URL_MODEL_PATH)
        model_status["url_model_loaded"] = True
        model_status["url_model_error"] = None
    except Exception as exc:
        model_status["url_model_loaded"] = False
        model_status["url_model_error"] = str(exc)

    try:
        _load_model(EMAIL_MODEL_PATH)
        model_status["email_model_loaded"] = True
        model_status["email_model_error"] = None
    except Exception as exc:
        model_status["email_model_loaded"] = False
        model_status["email_model_error"] = str(exc)

    yield


app = FastAPI(
    title="NexShield AI API",
    description="Phishing detection API for URLs, emails, and short messages.",
    version="1.0.0",
    lifespan=lifespan,
)

_cors_env = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
_allowed_origins = [o.strip() for o in _cors_env.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


def _to_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _record_to_response(rec: ScanRecord) -> ScanResponse:
    ts = _to_utc(rec.created_at).isoformat()
    return ScanResponse(
        id=rec.id,
        scan_id=rec.scan_id or f"NS-{rec.id:06d}",
        type=rec.type,
        input_text=rec.input_text,
        prediction=rec.prediction,
        model_score=round(float(rec.model_score), 4),
        score_note=rec.score_note,
        risk_category=rec.risk_category,
        explanation=rec.explanation,
        status=rec.status,
        is_demo=bool(rec.is_demo),
        model_label=rec.model_label,
        timestamp=ts,
    )


def _save_scan(
    db: Session,
    scan_type: str,
    input_text: str,
    result: dict,
    is_demo: bool,
    model_label: str,
) -> ScanResponse:
    rec = ScanRecord(
        type=scan_type,
        input_text=input_text,
        prediction=result["prediction"],
        model_score=float(result["model_score"]),
        score_note=result["score_note"],
        risk_category=result["risk_category"],
        explanation=result["explanation"],
        status="new",
        is_demo=is_demo,
        model_label=model_label,
        created_at=datetime.now(timezone.utc),
    )
    db.add(rec)
    db.flush()
    rec.scan_id = f"NS-{rec.id:06d}"
    db.commit()
    db.refresh(rec)
    return _record_to_response(rec)


def _range_delta(range_str: str) -> timedelta:
    mapping = {
        "1h": timedelta(hours=1),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
        "30d": timedelta(days=30),
    }
    return mapping.get(range_str, timedelta(days=7))


@app.get("/api/health")
def health():
    both_loaded = model_status["url_model_loaded"] and model_status["email_model_loaded"]
    return {
        "status": "ok" if both_loaded else "degraded",
        "url_model_loaded": model_status["url_model_loaded"],
        "email_model_loaded": model_status["email_model_loaded"],
        "errors": {
            "url_model": model_status["url_model_error"],
            "email_model": model_status["email_model_error"],
        },
    }


@app.post("/api/scan/url", response_model=ScanResponse)
def scan_url(payload: UrlScanRequest, request: Request, db: Session = Depends(get_db)):
    rate_limiter.check(request)
    if not model_status["url_model_loaded"]:
        raise HTTPException(
            status_code=503,
            detail="URL phishing model is currently unavailable. Please verify models/url_model.joblib.",
        )
    try:
        result = predict_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=500, detail="Unexpected error while scoring URL.")

    return _save_scan(
        db=db,
        scan_type="url",
        input_text=payload.url,
        result=result,
        is_demo=payload.is_demo,
        model_label="URL Phishing Model",
    )


@app.post("/api/scan/email", response_model=ScanResponse)
def scan_email(payload: TextScanRequest, request: Request, db: Session = Depends(get_db)):
    rate_limiter.check(request)
    if not model_status["email_model_loaded"]:
        raise HTTPException(
            status_code=503,
            detail="Email phishing model is currently unavailable. Please verify models/email_model.joblib.",
        )
    try:
        result = predict_email(payload.text)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=500, detail="Unexpected error while scoring email.")

    return _save_scan(
        db=db,
        scan_type="email",
        input_text=payload.text,
        result=result,
        is_demo=payload.is_demo,
        model_label="Email Phishing Model",
    )


@app.post("/api/scan/message", response_model=ScanResponse)
def scan_message(payload: TextScanRequest, request: Request, db: Session = Depends(get_db)):
    rate_limiter.check(request)
    if not model_status["email_model_loaded"]:
        raise HTTPException(
            status_code=503,
            detail="Email model (applied to messages) is currently unavailable. Please verify models/email_model.joblib.",
        )
    try:
        result = predict_email(payload.text)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=500, detail="Unexpected error while scoring message.")

    return _save_scan(
        db=db,
        scan_type="message",
        input_text=payload.text,
        result=result,
        is_demo=payload.is_demo,
        model_label="email model applied to messages",
    )


@app.get("/api/history", response_model=PaginatedHistoryResponse)
def list_history(
    type: Optional[str] = Query(default=None),
    risk: Optional[str] = Query(default=None),
    prediction: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    sort_by: Literal["created_at", "model_score", "risk_category", "type"] = Query(default="created_at"),
    sort_dir: Literal["asc", "desc"] = Query(default="desc"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=1, le=100),
    db: Session = Depends(get_db),
):
    query = db.query(ScanRecord)

    if type and type != "all":
        query = query.filter(ScanRecord.type == type.lower())
    if risk and risk != "all":
        query = query.filter(ScanRecord.risk_category == risk)
    if prediction and prediction != "all":
        query = query.filter(ScanRecord.prediction == prediction)
    if status and status != "all":
        query = query.filter(ScanRecord.status == status.lower())
    if search and search.strip():
        term = f"%{search.strip()}%"
        query = query.filter(
            or_(
                ScanRecord.input_text.ilike(term),
                ScanRecord.scan_id.ilike(term),
                ScanRecord.explanation.ilike(term),
            )
        )
    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from.replace("Z", "+00:00"))
            if dt_from.tzinfo is None:
                dt_from = dt_from.replace(tzinfo=timezone.utc)
            query = query.filter(ScanRecord.created_at >= dt_from)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date_from format. Use ISO date/datetime.")
    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to.replace("Z", "+00:00"))
            if dt_to.tzinfo is None:
                dt_to = dt_to.replace(tzinfo=timezone.utc)
            if len(date_to) == 10:
                dt_to = dt_to + timedelta(days=1)
            query = query.filter(ScanRecord.created_at <= dt_to)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date_to format. Use ISO date/datetime.")

    sort_col_map = {
        "created_at": ScanRecord.created_at,
        "model_score": ScanRecord.model_score,
        "risk_category": ScanRecord.risk_category,
        "type": ScanRecord.type,
    }
    order_fn = asc if sort_dir == "asc" else desc
    query = query.order_by(order_fn(sort_col_map[sort_by]), desc(ScanRecord.id))

    total = query.count()
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
    rows = query.offset((page - 1) * page_size).limit(page_size).all()

    return PaginatedHistoryResponse(
        items=[_record_to_response(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@app.get("/api/history/{record_id}", response_model=ScanResponse)
def get_history_item(record_id: int, db: Session = Depends(get_db)):
    rec = db.query(ScanRecord).filter(ScanRecord.id == record_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return _record_to_response(rec)


@app.patch("/api/history/{record_id}", response_model=ScanResponse)
def update_history_status(record_id: int, payload: StatusUpdateRequest, db: Session = Depends(get_db)):
    rec = db.query(ScanRecord).filter(ScanRecord.id == record_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    rec.status = payload.status
    db.commit()
    db.refresh(rec)
    return _record_to_response(rec)


@app.delete("/api/history/{record_id}")
def delete_history_item(record_id: int, db: Session = Depends(get_db)):
    rec = db.query(ScanRecord).filter(ScanRecord.id == record_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    db.delete(rec)
    db.commit()
    return {"deleted": True, "id": record_id}


@app.delete("/api/history")
def clear_history(db: Session = Depends(get_db)):
    count = db.query(ScanRecord).delete()
    db.commit()
    return {"deleted": True, "count": count}


@app.get("/api/stats")
def get_stats(
    time_range: Literal["1h", "24h", "7d", "30d", "all"] = Query(default="7d", alias="range"),
    db: Session = Depends(get_db),
):
    all_records = db.query(ScanRecord).order_by(ScanRecord.created_at.asc()).all()
    now = datetime.now(timezone.utc)

    if time_range == "all":
        cur_records = all_records
        prev_records = []
    else:
        delta = _range_delta(time_range)
        cur_start = now - delta
        prev_start = cur_start - delta
        cur_records = [r for r in all_records if _to_utc(r.created_at) >= cur_start]
        prev_records = [r for r in all_records if prev_start <= _to_utc(r.created_at) < cur_start]

    def summarize(recs: list[ScanRecord]) -> dict:
        total = len(recs)
        phishing = sum(1 for r in recs if r.prediction == "Phishing")
        legit = total - phishing
        high_crit = sum(1 for r in recs if r.risk_category in ("High", "Critical"))
        avg_score = round(sum(float(r.model_score) for r in recs) / total, 4) if total > 0 else 0.0
        return {
            "total": total,
            "phishing": phishing,
            "legitimate": legit,
            "high_critical": high_crit,
            "avg_score": avg_score,
        }

    cur = summarize(cur_records)
    prev = summarize(prev_records)

    def pct_change(c: float, p: float) -> Optional[float]:
        if not prev_records or p == 0:
            return None
        return round(((c - p) / p) * 100.0, 1)

    risk_breakdown = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    scans_per_day_map: dict[str, dict[str, int]] = defaultdict(lambda: {"phishing": 0, "legitimate": 0, "total": 0})
    for r in cur_records:
        if r.risk_category in risk_breakdown:
            risk_breakdown[r.risk_category] += 1
        day_key = _to_utc(r.created_at).strftime("%Y-%m-%d")
        scans_per_day_map[day_key]["total"] += 1
        if r.prediction == "Phishing":
            scans_per_day_map[day_key]["phishing"] += 1
        else:
            scans_per_day_map[day_key]["legitimate"] += 1

    scans_per_day = [{"date": k, **v} for k, v in sorted(scans_per_day_map.items())]

    return {
        "range": time_range,
        "total_scans": cur["total"],
        "phishing_detected": cur["phishing"],
        "legitimate_count": cur["legitimate"],
        "high_critical_count": cur["high_critical"],
        "avg_model_score": cur["avg_score"],
        "risk_breakdown": risk_breakdown,
        "scans_per_day": scans_per_day,
        "changes": {
            "total_scans": pct_change(cur["total"], prev["total"]),
            "phishing_detected": pct_change(cur["phishing"], prev["phishing"]),
            "high_critical_count": pct_change(cur["high_critical"], prev["high_critical"]),
            "avg_model_score": (
                round((cur["avg_score"] - prev["avg_score"]) * 100.0, 1)
                if prev_records and cur_records
                else None
            ),
        },
    }


@app.get("/api/activity")
def get_activity(
    time_range: Literal["1h", "24h", "7d", "30d"] = Query(default="24h", alias="range"),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    delta = _range_delta(time_range)
    start = now - delta
    records = db.query(ScanRecord).filter(ScanRecord.created_at >= start).all()

    if time_range == "1h":
        step = timedelta(minutes=5)
        n_buckets = 12
        fmt = "%H:%M"
        anchor = now.replace(second=0, microsecond=0) - timedelta(minutes=now.minute % 5)
    elif time_range == "24h":
        step = timedelta(hours=1)
        n_buckets = 24
        fmt = "%H:00"
        anchor = now.replace(minute=0, second=0, microsecond=0)
    elif time_range == "7d":
        step = timedelta(days=1)
        n_buckets = 7
        fmt = "%b %d"
        anchor = now.replace(hour=0, minute=0, second=0, microsecond=0)
    else:
        step = timedelta(days=1)
        n_buckets = 30
        fmt = "%b %d"
        anchor = now.replace(hour=0, minute=0, second=0, microsecond=0)

    buckets: list[dict] = []
    bucket_starts: list[datetime] = []
    for i in range(n_buckets - 1, -1, -1):
        b_start = anchor - step * i
        bucket_starts.append(b_start)
        buckets.append(
            {
                "bucket": b_start.strftime(fmt),
                "iso": b_start.isoformat(),
                "phishing": 0,
                "legitimate": 0,
                "total": 0,
            }
        )

    for rec in records:
        ts = _to_utc(rec.created_at)
        for idx, b_start in enumerate(bucket_starts):
            b_end = b_start + step
            if b_start <= ts < b_end or (idx == n_buckets - 1 and ts >= b_start):
                buckets[idx]["total"] += 1
                if rec.prediction == "Phishing":
                    buckets[idx]["phishing"] += 1
                else:
                    buckets[idx]["legitimate"] += 1
                break

    return {"range": time_range, "buckets": buckets}


@app.get("/api/insights", response_model=list[InsightItem])
def get_insights(db: Session = Depends(get_db)):
    return generate_insights(db)


@app.get("/api/report/{record_id}")
def download_pdf_report(record_id: int, db: Session = Depends(get_db)):
    rec = db.query(ScanRecord).filter(ScanRecord.id == record_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    pdf_bytes = generate_scan_pdf(rec)
    filename = f"{rec.scan_id or f'NS-{rec.id:06d}'}_report.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
