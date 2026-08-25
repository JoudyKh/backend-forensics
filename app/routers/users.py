"""
routers/users.py
────────────────
نقاط نهاية المستخدمين: القائمة، الملف الشخصي، الخط الزمني، تفاصيل اليوم.

قرارات:
- sort_by عبر Literal + قاموس ترجمة ثابت: FastAPI يرفض أي قيمة خارج
  القائمة بـ 422 تلقائياً، والقاموس يمنع وصول نص المستخدم إلى ORDER BY.
- التحقق من وجود المستخدم قبل أي استعلام تفصيلي: 404 برسالة مفهومة
  بدل قوائم فاضية غامضة.
- تفاصيل اليوم تُحسب z-scores في بايثون من ثلاث نتائج SQL (قيم اليوم،
  خط الأساس الشخصي، خط أساس الأقران) — الرياضيات البسيطة في بايثون
  أوضح للقراءة من صيغ SQL متداخلة.
"""

from datetime import date
from functools import lru_cache
from typing import Literal, Optional, Dict, List
from app.scoring import build_timeline_points
from fastapi import APIRouter, HTTPException, Query

from app.db import (
    load_query,
    query_all,
    query_file_all,
    query_file_one,
    query_one,
)

from app.models import (
    DayDetail,
    DeviatedFeature,
    DominantModel,
    Timeline,
    TimelinePoint,
    UserProfile,
    UsersPage,
)

from app.scoring import (
    FEATURE_COLUMNS,
    GROUND_TRUTH_COLUMNS,
    Z_THRESHOLD,
    confidence_from_agreement,
    models_agreeing,
)


router = APIRouter()


# القائمة البيضاء الوحيدة المسموح وصولها إلى ORDER BY
_SORT_CLAUSES = {
    "risk_score": "ur.risk_score DESC, ur.user_id",
    "anomalous_days": "anomalous_days_count DESC, ur.user_id",
    "last_anomaly": "last_anomaly_date DESC NULLS LAST, ur.user_id",
    "user_id": "ur.user_id",
}


def _reshape_stats(row: dict) -> Dict[str, Dict[str, float]]:
    """
    يحوّل الصف العريض mean__X/std__X إلى
    {X: {mean, std}} — مع تجاهل None.
    """
    out = {}

    for key, value in row.items():
        prefix, _, feature = key.partition("__")

        if value is not None and prefix in ("mean", "std"):
            if feature not in out:
                out[feature] = {}

            out[feature][prefix] = float(value)

    return {
        feature: stats
        for feature, stats in out.items()
        if "mean" in stats and "std" in stats
    }


@lru_cache(maxsize=64)
def _peer_stats_for_department(
    department: str,
) -> Dict[str, Dict[str, float]]:
    """
    إحصاءات القسم مُكاشة في الذاكرة: بيانات CERT تاريخية ثابتة، فالحساب
    الأول لكل قسم (~مئات ms للأقسام الكبيرة) يُدفع مرة واحدة فقط.
    """
    row = query_file_one(
        "peer_stats",
        {"department": department},
    )

    return _reshape_stats(row) if row else {}


def _ensure_user_exists(user_id: str) -> None:
    row = query_one(
        "SELECT 1 FROM investigation.users WHERE user_id = %(user_id)s",
        {"user_id": user_id},
    )

    if row is None:
        raise HTTPException(
            status_code=404,
            detail="المستخدم {} غير موجود".format(user_id),
        )


@router.get("", response_model=UsersPage)
def list_users(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    min_score: Optional[float] = Query(None, ge=0, le=1),
    risk_tier: Optional[Literal["LOW", "MEDIUM", "HIGH"]] = None,
    search: Optional[str] = Query(None, max_length=50),
    sort_by: Literal[
        "risk_score",
        "anomalous_days",
        "last_anomaly",
        "user_id",
    ] = "risk_score",
):
    sql = load_query(
        "users_list"
    ).format(
        order_by=_SORT_CLAUSES[sort_by]
    )

    rows = query_all(
        sql,
        {
            "min_score": min_score,
            "risk_tier": risk_tier,
            "search": search,
            "limit": page_size,
            "offset": (page - 1) * page_size,
        },
    )

    total = rows[0]["total"] if rows else 0

    return UsersPage(
        items=rows,
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/{user_id}", response_model=UserProfile)
def user_profile(user_id: str):
    basic = query_file_one(
        "user_basic",
        {"user_id": user_id},
    )

    if basic is None:
        raise HTTPException(
            status_code=404,
            detail="المستخدم {} غير موجود".format(user_id),
        )

    summary = query_file_one(
        "user_summary",
        {"user_id": user_id},
    )

    top_days = query_file_all(
        "user_top_days",
        {"user_id": user_id},
    )

    return UserProfile(
        basic=basic,
        summary=summary,
        top_risk_days=top_days,
    )


@router.get("/{user_id}/timeline", response_model=Timeline)
def user_timeline(
    user_id: str,
    from_date: Optional[date] = None,
    to_date: Optional[date] = None,
):
    _ensure_user_exists(user_id)

    if from_date and to_date and from_date > to_date:
        raise HTTPException(
            status_code=422,
            detail="from_date يجب أن يسبق to_date",
        )

    rows = query_file_all(
        "timeline",
        {
            "user_id": user_id,
            "from_date": from_date,
            "to_date": to_date,
        },
    )

    # points = []

    # for r in rows:
    #     agree = models_agreeing(
    #         r["is_flagged"],
    #         r["nlp_score"],
    #     )

    #     points.append(
    #         TimelinePoint(
    #             day=r["day"],
    #             behaviour_score=r["behaviour_score"],
    #             nlp_score=r["nlp_score"],
    #             risk_score=r["risk_score"],
    #             is_flagged=r["is_flagged"],
    #             models_agreeing=agree,
    #             confidence=confidence_from_agreement(agree),
    #         )
    #     )
    points = build_timeline_points(rows, include_deviations=True, user_id=user_id)
    # return Timeline(
    #     user_id=user_id,
    #     from_date=from_date,
    #     to_date=to_date,
    #     points=points,
    #     total=len(points),
    # )
    return Timeline(
        user_id=user_id, from_date=from_date, to_date=to_date,
        points=points, total=len(points),
    )


@router.get("/{user_id}/days/{day}", response_model=DayDetail)
def day_detail(
    user_id: str,
    day: date,
):
    _ensure_user_exists(user_id)

    scores = query_file_one(
        "day_scores",
        {
            "user_id": user_id,
            "day": day,
        },
    )

    features_row = query_file_one(
        "day_features",
        {
            "user_id": user_id,
            "day": day,
        },
    )

    if scores is None or features_row is None:
        raise HTTPException(
            status_code=404,
            detail="لا توجد بيانات لليوم {} للمستخدم {}".format(
                day,
                user_id,
            ),
        )

    features = features_row["features"]

    # خط الأساس: شخصي (كل أيام المستخدم)
    # وأقران (كل أيام قسمه — مُكاش)
    personal_row = query_file_one(
        "personal_stats",
        {"user_id": user_id},
    )

    personal = (
        _reshape_stats(personal_row)
        if personal_row
        else {}
    )

    dept_row = query_one(
        "SELECT department "
        "FROM investigation.users "
        "WHERE user_id = %(user_id)s",
        {"user_id": user_id},
    )

    if dept_row and dept_row["department"]:
        peers = _peer_stats_for_department(
            dept_row["department"]
        )
    else:
        peers = {}

    # حساب z-score لكل سمة وتصنيف مصدر الانحراف
    deviated = []

    for feat in FEATURE_COLUMNS:
        day_value = features.get(feat)

        p = personal.get(feat)
        q = peers.get(feat)

        if day_value is None or p is None or q is None:
            # سمة بلا قيمة هذا اليوم
            # مثل first_activity_sec يوم بلا نشاط
            continue

        p_mean = float(p["mean"])
        p_std = float(p["std"])

        q_mean = float(q["mean"])
        q_std = float(q["std"])

        pz = (
            (day_value - p_mean) / p_std
            if p_std > 0
            else None
        )

        qz = (
            (day_value - q_mean) / q_std
            if q_std > 0
            else None
        )

        personal_dev = (
            pz is not None
            and abs(pz) >= Z_THRESHOLD
        )

        peer_dev = (
            qz is not None
            and abs(qz) >= Z_THRESHOLD
        )

        if not (personal_dev or peer_dev):
            continue

        if personal_dev and peer_dev:
            deviation_from = "both"
        elif personal_dev:
            deviation_from = "personal"
        else:
            deviation_from = "peers"

        deviated.append(
            DeviatedFeature(
                feature=feat,
                day_value=float(day_value),
                personal_mean=round(p_mean, 4),
                personal_std=round(p_std, 4),
                personal_z=(
                    round(pz, 2)
                    if pz is not None
                    else None
                ),
                peer_mean=round(q_mean, 4),
                peer_std=round(q_std, 4),
                peer_z=(
                    round(qz, 2)
                    if qz is not None
                    else None
                ),
                deviation_from=deviation_from,
            )
        )

    # الأشد انحرافاً أولاً
    # حسب أكبر |z| من المصدرين
    deviated.sort(
        key=lambda d: max(
            abs(d.personal_z or 0),
            abs(d.peer_z or 0),
        ),
        reverse=True,
    )

    # النموذج المهيمن:
    # مقارنة الدرجتين المطبعتين (سلوك مقابل نص)
    behaviour_models = scores["behaviour_models"]

    flagged_any = any(
        model["flagged"]
        for model in behaviour_models
    )

    if scores["behaviour_score"] >= scores["nlp_score"]:
        top_behaviour = max(
            behaviour_models,
            key=lambda model: model["score"],
            default=None,
        )

        dominant = DominantModel(
            source="behaviour",
            model_name=(
                top_behaviour["model_name"]
                if top_behaviour
                else "unknown"
            ),
            score=scores["behaviour_score"],
        )

    else:
        nlp_row = query_file_one("nlp_model_name")

        dominant = DominantModel(
            source="nlp",
            model_name=(
                nlp_row["model_name"]
                if nlp_row
                else "nlp"
            ),
            score=scores["nlp_score"],
        )

    agree = models_agreeing(
        flagged_any,
        scores["nlp_score"],
    )

    raw = {
        key: value
        for key, value in features.items()
        if key not in GROUND_TRUTH_COLUMNS
    }

    return DayDetail(
        user_id=user_id,
        day=day,
        behaviour_score=scores["behaviour_score"],
        nlp_score=scores["nlp_score"],
        risk_score=scores["risk_score"],
        behaviour_models=behaviour_models,
        models_agreeing=agree,
        confidence=confidence_from_agreement(agree),
        dominant_model=dominant,
        deviated_features=deviated,
        raw_features=raw,
    )