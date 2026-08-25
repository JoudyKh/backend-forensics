"""
config.py
─────────
مصدر وحيد للإعدادات: يقرأ .env من جذر المشروع عبر python-dotenv،
ولا يحتوي أي بيانات اتصال مكتوبة في الكود.

القرار: كلمة المرور بلا قيمة افتراضية عمداً — غيابها يوقف الإقلاع
برسالة واضحة بدل خطأ مصادقة غامض لاحقاً.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

# .env يعيش في جذر المشروع (المجلد الأب لمجلد app/)
_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(_ENV_PATH)


def _require(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(
            f"متغيّر البيئة {name} غير مضبوط. "
            f"انسخ .env.example إلى .env واملأ القيم (المسار المتوقع: {_ENV_PATH})"
        )
    return value


DB_HOST = os.environ.get("FORENSICS_DB_HOST", "localhost")
DB_PORT = int(os.environ.get("FORENSICS_DB_PORT", "5432"))
DB_NAME = os.environ.get("FORENSICS_DB_NAME", "forensics_db")
DB_USER = os.environ.get("FORENSICS_DB_USER", "postgres")
DB_PASSWORD = _require("FORENSICS_DB_PASSWORD")

# صيغة conninfo القياسية التي يفهمها psycopg3
DB_CONNINFO = (
    f"host={DB_HOST} port={DB_PORT} dbname={DB_NAME} "
    f"user={DB_USER} password={DB_PASSWORD}"
)

# حدود تجمّع الاتصالات — قابلة للضبط من .env دون لمس الكود
POOL_MIN = int(os.environ.get("FORENSICS_POOL_MIN", "2"))
POOL_MAX = int(os.environ.get("FORENSICS_POOL_MAX", "10"))
