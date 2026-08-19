"""
routers/anomalies.py
────────────────────
قائمة الحالات الشاذة عبر كل المستخدمين — قائمة عمل المحلل اليومية.
"""

from datetime import date
from typing import Literal, Optional

from fastapi import APIRouter, HTTPException, Query

from app.db import query_file_all
from app.models import AnomaliesPage

router = APIRouter()


@router.get("", response_model=AnomaliesPage)
def list_anomalies(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    tier: Optional[Literal["LOW", "MEDIUM", "HIGH"]] = None,
    from_date: Optional[date] = None,
    to_date: Optional[date] = None,
):
    if from_date and to_date and from_date > to_date:
        raise HTTPException(status_code=422, detail="from_date يجب أن يسبق to_date")

    rows = query_file_all("anomalies_list", {
        "risk_tier": tier,
        "from_date": from_date,
        "to_date": to_date,
        "limit": page_size,
        "offset": (page - 1) * page_size,
    })
    total = rows[0]["total"] if rows else 0
    return AnomaliesPage(items=rows, total=total, page=page, page_size=page_size)
