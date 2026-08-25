"""
models.py
─────────
نماذج Pydantic لكل استجابة — العقد الثابت مع الفرونت.

القرار العام: كل قائمة تُغلَّف بـ {items, total, page, page_size}
حتى يبني الفرونت الترقيم من أي نقطة نهاية بنفس الكود.
"""

from datetime import date, datetime
from typing import Optional, List, Dict, Any

from pydantic import BaseModel, Field


# ═══════════════════════════════════════════════
#  عناصر مشتركة
# ═══════════════════════════════════════════════

class BehaviourModelScore(BaseModel):
    """درجة نموذج سلوكي واحد ليوم واحد — تتوسع تلقائياً مع نماذج جديدة."""
    model_run_id: int
    model_name: str
    score: float
    flagged: bool


# ═══════════════════════════════════════════════
#  /api/users
# ═══════════════════════════════════════════════

class UserListItem(BaseModel):
    user_id: str
    employee_name: Optional[str] = None
    department: Optional[str] = None
    max_risk_score: float
    risk_tier: str
    anomalous_days_count: int
    last_anomaly_date: Optional[date] = None


class UsersPage(BaseModel):
    items: List[UserListItem]
    total: int
    page: int
    page_size: int


# ═══════════════════════════════════════════════
#  /api/users/{user_id}
# ═══════════════════════════════════════════════

class UserBasic(BaseModel):
    user_id: str
    employee_name: Optional[str] = None
    email: Optional[str] = None
    role: Optional[str] = None
    department: Optional[str] = None
    business_unit: Optional[str] = None
    functional_unit: Optional[str] = None
    supervisor: Optional[str] = None
    first_seen: Optional[date] = None
    last_seen: Optional[date] = None
    is_terminated: bool
    risk_score: Optional[float] = None
    risk_tier: Optional[str] = None


class UserSummary(BaseModel):
    days_observed: int
    avg_risk_score: Optional[float] = None
    max_risk_score: Optional[float] = None
    anomalous_days_count: int
    last_anomaly_date: Optional[date] = None


class RiskDay(BaseModel):
    day: date
    behaviour_score: float
    nlp_score: float
    risk_score: float
    is_flagged: bool


class UserProfile(BaseModel):
    basic: UserBasic
    summary: UserSummary
    top_risk_days: List[RiskDay]


# ═══════════════════════════════════════════════
#  /api/users/{user_id}/timeline
# ═══════════════════════════════════════════════

class TimelinePoint(BaseModel):
    day: date
    behaviour_score: float          # isolation_forest (مطبَّعة 0..1)
    nlp_score: float
    risk_score: float               # المدموجة
    is_flagged: bool                # علم النموذج السلوكي
    models_agreeing: int
    confidence: str                 # LOW / MEDIUM / HIGH
    deviated_features: List["DeviatedFeature"] = Field(default_factory=list)


class Timeline(BaseModel):
    user_id: str
    from_date: Optional[date] = None
    to_date: Optional[date] = None
    points: List[TimelinePoint]
    total: int


# ═══════════════════════════════════════════════
#  /api/users/{user_id}/days/{day}
# ═══════════════════════════════════════════════

class DeviatedFeature(BaseModel):
    feature: str                    # اسم العمود كما في القاعدة
    day_value: float
    personal_mean: float
    personal_std: float
    personal_z: Optional[float] = None   # None إن كان الانحراف المعياري صفراً
    peer_mean: float
    peer_std: float
    peer_z: Optional[float] = None
    deviation_from: str             # personal | peers | both


class DominantModel(BaseModel):
    source: str                     # behaviour | nlp
    model_name: str
    score: float


class DayDetail(BaseModel):
    user_id: str
    day: date
    behaviour_score: float
    nlp_score: float
    risk_score: float
    behaviour_models: List[BehaviourModelScore]
    models_agreeing: int
    confidence: str
    dominant_model: DominantModel
    deviated_features: List[DeviatedFeature]
    raw_features: Dict               # كل قيم اليوم الخام (بلا أعمدة الحقيقة الأرضية)


# ═══════════════════════════════════════════════
#  /api/anomalies
# ═══════════════════════════════════════════════

class AnomalyItem(BaseModel):
    user_id: str
    employee_name: Optional[str] = None
    department: Optional[str] = None
    role: Optional[str] = None
    day: date
    anomaly_score: float
    nlp_score: Optional[float] = None
    risk_score: Optional[float] = None
    risk_tier: Optional[str] = None


class AnomaliesPage(BaseModel):
    items: List[AnomalyItem]
    total: int
    page: int
    page_size: int


# ═══════════════════════════════════════════════
#  /api/stats/*
# ═══════════════════════════════════════════════

class TopUser(BaseModel):
    user_id: str
    employee_name: Optional[str] = None
    department: Optional[str] = None
    risk_score: float
    risk_tier: str

class TopUserWithTimeline(TopUser):
    timeline: List[TimelinePoint]


class TopUsersTimelineResponse(BaseModel):
    items: List[TopUserWithTimeline]
    
class StatsOverview(BaseModel):
    total_users: int
    total_user_days: int
    period_start: date
    period_end: date
    flagged_days: int
    tier_counts: Dict[str, int]         # {"HIGH": n, "MEDIUM": n, "LOW": n}
    confidence_counts: Dict[str, int]   # نفس المفاتيح، على مستوى (مستخدم، يوم)
    top_users: List[TopUser]


class DistributionBin(BaseModel):
    bin_start: float
    bin_end: float
    count: int


class Distribution(BaseModel):
    bins: List[DistributionBin]
    total: int