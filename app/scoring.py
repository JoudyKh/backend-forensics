"""
scoring.py
──────────
الثوابت والمنطق التحليلي المشترك بين الـ routers — في ملف واحد حتى
يكون تغيير أي عتبة قراراً في سطر واحد لا بحثاً في ثلاثة ملفات.

القرارات (كل واحد بجملة):
- NLP_FLAG_THRESHOLD = 0.5: درجات NLP مطبَّعة 0..1 ولا يوجد عمود
  is_flagged نصي في القاعدة، فنعتبر اليوم "متفقاً عليه نصياً" إن
  تجاوزت درجته المنتصف — افتراض موثَّق هنا وقابل للتعديل.
- Z_THRESHOLD = 2.0: العرف الإحصائي القياسي — انحراف أكثر من
  انحرافين معياريين عن المتوسط يُعد شذوذاً حقيقياً لا ضوضاء.
- FEATURE_COLUMNS: قائمة بيضاء بأسماء أعمدة السلوك الرقمية كما هي
  في analytics.user_day_features حرفياً — تُمرَّر كباراميتر مصفوفة
  للاستعلامات، فلا يُركَّب اسم عمود من مدخلات المستخدم أبداً.
- confidence من عدد النماذج المتفقة: 2+ نماذج = HIGH، نموذج
  واحد = MEDIUM، لا شيء = LOW — تعريف بسيط يفهمه المحقق ويتوسع
  تلقائياً حين تضاف نماذج سلوكية جديدة (ae/svm) كتشغيلات model_runs.
"""

from typing import Optional, List, Dict

from app.db import query_file_one, query_one, query_file_all
import logging
from app.models import DeviatedFeature


# عتبة اعتبار درجة NLP "إنذاراً" (الدرجات مطبَّعة 0..1)
NLP_FLAG_THRESHOLD = 0.5

# عتبة z-score لاعتبار السمة منحرفة
Z_THRESHOLD = 2.0

# أعمدة السلوك الرقمية في analytics.user_day_features — بالأسماء الفعلية في القاعدة
FEATURE_COLUMNS = [
    "logon_count",
    "logoff_count",
    "n_distinct_pcs",
    "first_activity_sec",
    "last_activity_sec",
    "after_hours_logons",
    "logon_on_shared_pc",
    "device_connects",
    "device_disconnects",
    "after_hours_device",
    "http_count",
    "http_distinct_domains",
    "http_job_search",
    "http_cloud_storage",
    "http_leak_site",
    "http_after_hours",
    "email_sent",
    "email_external",
    "email_recipients",
    "email_attachments",
    "email_total_size",
    "file_count",
    "file_doc",
    "file_exe",
    "file_archive",
    "file_other",
]

# أعمدة الحقيقة الأرضية — تُحذف من أي استجابة API (تقييم داخلي فقط)
GROUND_TRUTH_COLUMNS = {
    "is_malicious_day",
    "is_malicious_user",
    "scenario",
}


def confidence_from_agreement(models_agreeing: int) -> str:
    """يحوّل عدد النماذج المتفقة إلى مستوى ثقة نصي يعرضه الفرونت."""
    if models_agreeing >= 2:
        return "HIGH"

    if models_agreeing == 1:
        return "MEDIUM"

    return "LOW"


def models_agreeing(
    behaviour_flagged: Optional[bool],
    nlp_score: Optional[float],
) -> int:
    """يَعُدّ الإشارات المتفقة: علم النموذج السلوكي + تجاوز NLP للعتبة."""
    count = 0

    if behaviour_flagged:
        count += 1

    if nlp_score is not None and nlp_score >= NLP_FLAG_THRESHOLD:
        count += 1

    return count


# في نهاية app/scoring.py

def _reshape_stats(row: dict) -> Dict[str, Dict[str, float]]:
    """
    نسخة خفيفة من _reshape_stats — تحويل mean__X/std__X إلى {X: {mean,std}}
    """
    out: Dict[str, Dict[str, float]] = {}

    if not row:
        return {}

    for key, value in row.items():
        prefix, _, feature = key.partition("__")

        if value is not None and prefix in ("mean", "std"):
            if feature not in out:
                out[feature] = {}

            out[feature][prefix] = float(value)

    return {feature: stats for feature, stats in out.items() if "mean" in stats and "std" in stats}


def _compute_deviations_for_days(user_id: str, days: List) -> dict:
    """Batch compute deviated features for multiple days.

    Returns a mapping {day: [DeviatedFeature,...]}.
    """
    out: dict = {}

    if not days:
        return out

    from_date = min(days)
    to_date = max(days)

    # fetch all features for the user in the date range in one DB call
    feats_rows = query_file_all(
        "day_features_range",
        {"user_id": user_id, "from_date": from_date, "to_date": to_date},
    )

    feats_by_day = {r["day"]: r["features"] for r in feats_rows}

    personal_row = query_file_one("personal_stats", {"user_id": user_id})
    personal = _reshape_stats(personal_row) if personal_row else {}

    dept_row = query_one(
        "SELECT department FROM investigation.users WHERE user_id = %(user_id)s",
        {"user_id": user_id},
    )

    if dept_row and dept_row.get("department"):
        peers_row = query_file_one("peer_stats", {"department": dept_row["department"]})
        peers = _reshape_stats(peers_row) if peers_row else {}
    else:
        peers = {}

    for day in days:
        features = feats_by_day.get(day)
        if not features:
            out[day] = []
            continue

        deviated: List[DeviatedFeature] = []

        for feat in FEATURE_COLUMNS:
            day_value = features.get(feat)

            p = personal.get(feat)
            q = peers.get(feat)

            if day_value is None or p is None or q is None:
                continue

            p_mean = float(p["mean"])
            p_std = float(p["std"])

            q_mean = float(q["mean"])
            q_std = float(q["std"])

            pz = (day_value - p_mean) / p_std if p_std > 0 else None
            qz = (day_value - q_mean) / q_std if q_std > 0 else None

            personal_dev = pz is not None and abs(pz) >= Z_THRESHOLD
            peer_dev = qz is not None and abs(qz) >= Z_THRESHOLD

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
                    personal_z=(round(pz, 2) if pz is not None else None),
                    peer_mean=round(q_mean, 4),
                    peer_std=round(q_std, 4),
                    peer_z=(round(qz, 2) if qz is not None else None),
                    deviation_from=deviation_from,
                )
            )

        deviated.sort(
            key=lambda d: max(abs(d.personal_z or 0), abs(d.peer_z or 0)),
            reverse=True,
        )

        out[day] = deviated

    return out


def build_timeline_points(rows, include_deviations: bool = False, user_id: Optional[str] = None):
    """يحوّل صفوف كويري timeline إلى قائمة TimelinePoint.
    If include_deviations=True and user_id provided, compute deviated features per day.
    """
    from app.models import TimelinePoint  # local import to avoid cycles

    points = []

    deviations_by_day = {}
    if include_deviations and user_id:
        days = [r["day"] for r in rows]
        try:
            deviations_by_day = _compute_deviations_for_days(user_id, days)
        except Exception as e:
            logging.exception("failed to compute deviations for timeline: %s", e)
            deviations_by_day = {}

    for r in rows:
        agree = models_agreeing(r["is_flagged"], r["nlp_score"])
        deviated = deviations_by_day.get(r["day"], [])

        points.append(
            TimelinePoint(
                day=r["day"],
                behaviour_score=r["behaviour_score"],
                nlp_score=r["nlp_score"],
                risk_score=r["risk_score"],
                is_flagged=r["is_flagged"],
                models_agreeing=agree,
                confidence=confidence_from_agreement(agree),
                deviated_features=deviated,
            )
        )

    return points