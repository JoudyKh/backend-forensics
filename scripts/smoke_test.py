"""
smoke_test.py
─────────────
فحص دخان شامل: يستدعي كل نقطة نهاية بمعطيات حقيقية ويطبع لكل واحدة
رمز الحالة وزمن الاستجابة وعينة من الردّ.

القرارات:
- بلا تبعيات جديدة: urllib من المكتبة القياسية تكفي لطلبات GET.
- المعطيات الحقيقية تُستمد من الـ API نفسه (bootstrap): نسأل عن أخطر
  مستخدم وأحدث يوم شذوذ له، ثم نختبر بهما بقية النقاط — فلا قيم مكتوبة
  يدوياً قد تبطل مع تغيّر البيانات.
- كل حالة لها رمز متوقع (بما فيها 404 و422) — أي اختلاف يفشل السكربت
  برمز خروج غير صفري، فيصلح للتشغيل في CI لاحقاً.

التشغيل:
    python scripts/smoke_test.py            # يفترض السيرفر على 8000
    python scripts/smoke_test.py http://127.0.0.1:9000
"""

import json
import sys
import time
import urllib.error
import urllib.request

# كونسول ويندوز قد يكون cp1252 — نفرض UTF-8 حتى لا تنكسر الطباعة العربية
sys.stdout.reconfigure(encoding="utf-8")

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000").rstrip("/")

PASS, FAIL = "PASS", "FAIL"
results: list[tuple[str, str]] = []


def call(path: str, expect: int, label: str, sample_keys: int = 3) -> dict | list | None:
    """يستدعي GET ويطبع الحالة والزمن وعينة، ويعيد الجسم إن نجح التحليل."""
    url = BASE + path
    start = time.perf_counter()
    status, body = None, None
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:
            status = resp.status
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        status = e.code
        try:
            body = json.loads(e.read().decode("utf-8"))
        except Exception:
            body = None
    except Exception as e:
        elapsed = (time.perf_counter() - start) * 1000
        print(f"[{FAIL}] {label:45s} EXC {type(e).__name__}: {e} ({elapsed:.0f}ms)")
        results.append((label, FAIL))
        return None

    elapsed = (time.perf_counter() - start) * 1000
    ok = status == expect
    results.append((label, PASS if ok else FAIL))

    # عينة قصيرة: أول مفاتيح القاموس أو أول عنصر من القائمة
    sample = ""
    if isinstance(body, dict):
        keys = list(body.keys())[:sample_keys]
        sample = json.dumps({k: body[k] for k in keys}, ensure_ascii=False, default=str)
    elif isinstance(body, list) and body:
        sample = json.dumps(body[0], ensure_ascii=False, default=str)
    if len(sample) > 160:
        sample = sample[:160] + "…"

    mark = PASS if ok else FAIL
    print(f"[{mark}] {label:45s} {status} (توقعنا {expect}) {elapsed:6.0f}ms  {sample}")
    return body


print(f"— فحص دخان على {BASE} —\n")

# ═══ 1) الصحة ═══
call("/api/health", 200, "GET /api/health")

# ═══ 2) bootstrap: معطيات حقيقية من القاعدة عبر الـ API ═══
users_page = call("/api/users?page_size=1", 200, "GET /api/users (أول صفحة)")
top_user = users_page["items"][0]["user_id"] if users_page and users_page.get("items") else None
if not top_user:
    print("لا يوجد مستخدمون — لا معنى لإكمال الفحص.")
    sys.exit(1)

anoms = call("/api/anomalies?page_size=1", 200, "GET /api/anomalies (أحدث حالة)")
anom = anoms["items"][0] if anoms and anoms.get("items") else None
anom_user = anom["user_id"] if anom else top_user
anom_day = anom["day"] if anom else None

overview = call("/api/stats/overview", 200, "GET /api/stats/overview")
period_start = overview["period_start"] if overview else "2010-01-01"
period_end = overview["period_end"] if overview else "2011-05-17"

# ═══ 3) بقية النقاط بمعطيات حقيقية ═══
call(f"/api/users?risk_tier=HIGH&search={top_user[:3]}&page_size=2", 200,
     "GET /api/users (فلترة + بحث)")
call(f"/api/users?sort_by=anomalous_days&page_size=2", 200,
     "GET /api/users (ترتيب بأيام الشذوذ)")
call(f"/api/users/{top_user}", 200, f"GET /api/users/{top_user}")
call(f"/api/users/{anom_user}/timeline?from_date={period_start}&to_date={period_end}",
     200, f"GET .../{anom_user}/timeline (الفترة كاملة)")
if anom_day:
    call(f"/api/users/{anom_user}/days/{anom_day}", 200,
         f"GET .../{anom_user}/days/{anom_day} (يوم شذوذ حقيقي)")
call(f"/api/anomalies?tier=HIGH&from_date={period_start}&to_date={period_end}&page_size=2",
     200, "GET /api/anomalies (فلاتر كاملة)")
call("/api/stats/distribution?bins=10", 200, "GET /api/stats/distribution")

# ═══ 4) مسارات الخطأ — يجب أن تفشل بالرمز الصحيح ═══
call("/api/users/USER_NOT_EXIST", 404, "404: مستخدم غير موجود")
call(f"/api/users/{top_user}/days/2029-01-01", 404, "404: يوم بلا بيانات")
call("/api/users?sort_by=evil_input", 422, "422: sort_by خارج القائمة")
call("/api/users?page_size=99999", 422, "422: page_size فوق الحد")
call(f"/api/users/{top_user}/timeline?from_date=2011-01-01&to_date=2010-01-01",
     422, "422: from_date بعد to_date")

# ═══ الخلاصة ═══
failed = [name for name, mark in results if mark == FAIL]
print(f"\n{'─' * 60}")
print(f"النتيجة: {len(results) - len(failed)}/{len(results)} نجح")
if failed:
    print("الفاشل:")
    for name in failed:
        print(f"  - {name}")
    sys.exit(1)
print("كل الفحوصات خضراء ✅")
