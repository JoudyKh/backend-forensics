"""
routers/stats.py
────────────────
إحصاءات لوحة التحكم: النظرة العامة + توزيع الدرجات.
"""

from fastapi import APIRouter, Query

from app.db import query_file_all, query_file_one
from app.models import Distribution, DistributionBin, StatsOverview
from app.scoring import NLP_FLAG_THRESHOLD

router = APIRouter()


@router.get("/overview", response_model=StatsOverview)
def overview():
    row = query_file_one("stats_overview", {"nlp_threshold": NLP_FLAG_THRESHOLD})
    top = query_file_all("stats_top_users")
    return StatsOverview(**row, top_users=top)


@router.get("/distribution", response_model=Distribution)
def distribution(bins: int = Query(20, ge=5, le=100)):
    rows = query_file_all("stats_distribution", {"bins": bins})
    counts = {r["bucket"]: r["n"] for r in rows}
    width = 1.0 / bins
    # نملأ الشرائح الفارغة بصفر حتى يرسم الفرونت histogram متصلاً
    result = [
        DistributionBin(
            bin_start=round(i * width, 4),
            bin_end=round((i + 1) * width, 4),
            count=counts.get(i + 1, 0),  # width_bucket يرقّم من 1
        )
        for i in range(bins)
    ]
    return Distribution(bins=result, total=sum(b.count for b in result))
