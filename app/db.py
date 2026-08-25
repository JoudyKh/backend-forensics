# """
# db.py
# ─────
# تجمّع اتصالات psycopg3 + دوال تنفيذ الاستعلامات + مُحمّل ملفات SQL.

# القرارات:
# - ConnectionPool واحد مشترك: فتح اتصال TCP جديد لكل طلب مكلف؛
#   التجمّع يعيد استخدام اتصالات جاهزة.
# - open=False ثم فتحه في lifespan: استيراد الملف لا يلمس الشبكة،
#   فلا ينهار التطبيق عند الاستيراد إن كانت القاعدة مطفأة.
# - row_factory=dict_row: كل صف يعود قاموساً {عمود: قيمة} جاهزاً
#   لتعبئة نماذج Pydantic مباشرة دون ترقيم أعمدة هش.
# - الاستعلامات تُقرأ من ملفات queries/*.sql: فصل SQL عن بايثون
#   يجعل كل استعلام قابلاً للقراءة والتجربة في psql كما هو.
# - كل التنفيذ مُعامَل (params tuple) — لا يُركَّب نص SQL من مدخلات أبداً.
# """

# from functools import lru_cache
# from pathlib import Path
# from typing import Any

# from psycopg.rows import dict_row
# from psycopg_pool import ConnectionPool

# from app.config import DB_CONNINFO, POOL_MAX, POOL_MIN

# # مجلد ملفات الاستعلامات: app/queries/
# _QUERIES_DIR = Path(__file__).resolve().parent / "queries"

# pool = ConnectionPool(
#     conninfo=DB_CONNINFO,
#     min_size=POOL_MIN,
#     max_size=POOL_MAX,
#     kwargs={"row_factory": dict_row},
#     open=False,  # يُفتح صراحةً في lifespan داخل main.py
# )


# @lru_cache(maxsize=None)
# def load_query(name: str) -> str:
#     """
#     يقرأ app/queries/<name>.sql مرة واحدة ويحفظه في الذاكرة.
#     lru_cache: قراءة القرص تحدث أول مرة فقط، وبعدها من الكاش.
#     """
#     path = _QUERIES_DIR / f"{name}.sql"
#     if not path.exists():
#         raise FileNotFoundError(f"ملف الاستعلام غير موجود: {path}")
#     return path.read_text(encoding="utf-8")


# def query_all(sql: str, params: tuple | dict | None = None) -> list[dict[str, Any]]:
#     """ينفّذ استعلاماً ويعيد كل الصفوف كقائمة قواميس."""
#     with pool.connection() as conn:
#         return conn.execute(sql, params).fetchall()


# def query_one(sql: str, params: tuple | dict | None = None) -> dict[str, Any] | None:
#     """ينفّذ استعلاماً ويعيد أول صف أو None — مناسب لجلب كيان واحد."""
#     with pool.connection() as conn:
#         return conn.execute(sql, params).fetchone()


# def query_file_all(name: str, params: tuple | dict | None = None) -> list[dict[str, Any]]:
#     """اختصار: نفّذ ملف queries/<name>.sql وأعد كل الصفوف."""
#     return query_all(load_query(name), params)


# def query_file_one(name: str, params: tuple | dict | None = None) -> dict[str, Any] | None:
#     """اختصار: نفّذ ملف queries/<name>.sql وأعد صفاً واحداً."""
#     return query_one(load_query(name), params)


"""
db.py
─────
تجمّع اتصالات psycopg3 + دوال تنفيذ الاستعلامات + مُحمّل ملفات SQL.

القرارات:
- ConnectionPool واحد مشترك: فتح اتصال TCP جديد لكل طلب مكلف؛
  التجمّع يعيد استخدام اتصالات جاهزة.
- open=False ثم فتحه في lifespan: استيراد الملف لا يلمس الشبكة،
  فلا ينهار التطبيق عند الاستيراد إن كانت القاعدة مطفأة.
- row_factory=dict_row: كل صف يعود قاموساً {عمود: قيمة} جاهزاً
  لتعبئة نماذج Pydantic مباشرة دون ترقيم أعمدة هش.
- الاستعلامات تُقرأ من ملفات queries/*.sql: فصل SQL عن بايثون
  يجعل كل استعلام قابلاً للقراءة والتجربة في psql كما هو.
- كل التنفيذ مُعامَل (params tuple/dict) — لا يُركّب نص SQL من مدخلات أبداً.
"""

from functools import lru_cache
from pathlib import Path
from typing import Any, Optional, Union

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from app.config import DB_CONNINFO, POOL_MAX, POOL_MIN


# مجلد ملفات الاستعلامات: app/queries/
_QUERIES_DIR = Path(__file__).resolve().parent / "queries"


pool = ConnectionPool(
    conninfo=DB_CONNINFO,
    min_size=POOL_MIN,
    max_size=POOL_MAX,
    kwargs={"row_factory": dict_row},
    open=False,  # يُفتح صراحةً في lifespan داخل main.py
)


@lru_cache(maxsize=None)
def load_query(name: str) -> str:
    """
    يقرأ app/queries/<name>.sql مرة واحدة ويحفظه في الذاكرة.

    lru_cache:
    قراءة القرص تحدث أول مرة فقط، وبعدها من الكاش.
    """
    path = _QUERIES_DIR / "{}.sql".format(name)

    if not path.exists():
        raise FileNotFoundError(
            "ملف الاستعلام غير موجود: {}".format(path)
        )

    return path.read_text(encoding="utf-8")


def query_all(
    sql: str,
    params: Optional[Union[tuple, dict]] = None
) -> list:
    """
    ينفّذ استعلاماً ويعيد كل الصفوف كقائمة قواميس.
    """
    with pool.connection() as conn:
        return conn.execute(sql, params).fetchall()


def query_one(
    sql: str,
    params: Optional[Union[tuple, dict]] = None
) -> Optional[dict]:
    """
    ينفّذ استعلاماً ويعيد أول صف أو None
    — مناسب لجلب كيان واحد.
    """
    with pool.connection() as conn:
        return conn.execute(sql, params).fetchone()


def query_file_all(
    name: str,
    params: Optional[Union[tuple, dict]] = None
) -> list:
    """
    اختصار:
    نفّذ ملف queries/<name>.sql وأعد كل الصفوف.
    """
    return query_all(load_query(name), params)


def query_file_one(
    name: str,
    params: Optional[Union[tuple, dict]] = None
) -> Optional[dict]:
    """
    اختصار:
    نفّذ ملف queries/<name>.sql وأعد صفاً واحداً.
    """
    return query_one(load_query(name), params)