"""
main.py
───────
نقطة الدخول: إنشاء التطبيق + CORS + دورة حياة تجمّع الاتصالات + /api/health.

للتشغيل:
    uvicorn app.main:app --reload
ثم:
    http://127.0.0.1:8000/docs      (توثيق Swagger تفاعلي)
    http://127.0.0.1:8000/api/health
"""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.db import pool, query_one
from app.routers import anomalies, stats, users


@asynccontextmanager
async def lifespan(_: FastAPI):
    # القرار: فتح التجمّع هنا لا عند الاستيراد — فشل الاتصال يظهر
    # عند الإقلاع برسالة واضحة، والإغلاق يتم نظيفاً عند إيقاف السيرفر.
    pool.open(wait=True, timeout=10)
    yield
    pool.close()


app = FastAPI(
    title="مساعد التحليل الجنائي الرقمي الذكي — API",
    description="واجهة قراءة لبيانات كشف التهديد الداخلي (CERT r4.2) في forensics_db",
    version="1.0.0",
    lifespan=lifespan,
)

# القرار: regex بدل قائمة منافذ — الفرونت قد يعمل على 3000 (React)
# أو 5173 (Vite) أو غيرهما؛ نقبل localhost بأي منفذ، للتطوير فقط.
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"http://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_methods=["GET"],
    allow_headers=["*"],
)


app.include_router(users.router, prefix="/api/users", tags=["users"])
app.include_router(anomalies.router, prefix="/api/anomalies", tags=["anomalies"])
app.include_router(stats.router, prefix="/api/stats", tags=["stats"])


@app.get("/api/health")
def health():
    """
    فحص حيّ للاتصال بالقاعدة: استعلام فعلي (لا مجرد ping) يثبت أن
    التجمّع يعمل وأن القاعدة تستجيب، ويعيد هويتها وحالة التجمّع.
    """
    row = query_one(
        "SELECT current_database() AS database, version() AS version, now() AS server_time"
    )
    stats = pool.get_stats()
    return {
        "status": "ok",
        "database": row["database"],
        "postgres_version": row["version"].split(" on ")[0],
        "server_time": row["server_time"].isoformat(),
        "pool": {
            "size": stats.get("pool_size"),
            "available": stats.get("pool_available"),
        },
    }
