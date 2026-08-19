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

from typing import Optional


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

def build_timeline_points(rows):
    """يحوّل صفوف كويري timeline إلى قائمة TimelinePoint — مشتركة بين
    راوت تايم لاين المستخدم الواحد وراوت أخطر 5 موظفين."""
    from app.models import TimelinePoint  # استيراد محلي لتفادي أي دورة استيراد

    points = []
    for r in rows:
        agree = models_agreeing(r["is_flagged"], r["nlp_score"])
        points.append(
            TimelinePoint(
                day=r["day"],
                behaviour_score=r["behaviour_score"],
                nlp_score=r["nlp_score"],
                risk_score=r["risk_score"],
                is_flagged=r["is_flagged"],
                models_agreeing=agree,
                confidence=confidence_from_agreement(agree),
            )
        )
    return points