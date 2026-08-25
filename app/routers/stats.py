"""
routers/stats.py
────────────────
إحصاءات لوحة التحكم: النظرة العامة + توزيع الدرجات.
"""

from fastapi import APIRouter, Query

from app.db import query_file_all, query_file_one
# from app.models import Distribution, DistributionBin, StatsOverview
# from app.scoring import NLP_FLAG_THRESHOLD
from app.db import query_file_all, query_file_one
from app.models import (
    Distribution, DistributionBin, StatsOverview,
    TopUserWithTimeline, TopUsersTimelineResponse,
)
from app.scoring import NLP_FLAG_THRESHOLD, build_timeline_points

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

@router.get("/top-risk-timeline", response_model=TopUsersTimelineResponse)
def top_risk_timeline():
    top = query_file_all("stats_top_users")  # نفس الكويري الموجودة (LIMIT 5)

    items = []
    for u in top:
        rows = query_file_all(
            "timeline",
            {"user_id": u["user_id"], "from_date": None, "to_date": None},
        )
        items.append(
            TopUserWithTimeline(**u, timeline=build_timeline_points(rows))
        )

    return TopUsersTimelineResponse(items=items)