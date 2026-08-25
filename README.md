# مساعد التحليل الجنائي الرقمي الذكي — الباك إند

واجهة REST للقراءة من قاعدة `forensics_db` (كشف التهديد الداخلي، CERT r4.2).
FastAPI + psycopg3 باستعلامات SQL خام في `app/queries/*.sql` — بلا ORM.

## التشغيل

```bash
# 1) التبعيات
pip install -r requirements.txt

# 2) الإعدادات — انسخ القالب واملأ كلمة المرور
copy .env.example .env

# 3) شغّل السيرفر
uvicorn app.main:app --reload
```

ثم افتح:
- توثيق تفاعلي: http://127.0.0.1:8000/docs
- فحص الصحة: http://127.0.0.1:8000/api/health

## نقاط النهاية

| Endpoint | الوظيفة |
|---|---|
| `GET /api/health` | فحص الاتصال بالقاعدة |
| `GET /api/users` | قائمة المستخدمين بالخطورة (page, page_size, min_score, risk_tier, search, sort_by) |
| `GET /api/users/{id}` | ملف المستخدم + ملخص + أعلى 10 أيام |
| `GET /api/users/{id}/timeline` | السلسلة اليومية للرسم (from_date, to_date) |
| `GET /api/users/{id}/days/{day}` | تفسير يوم واحد: السمات المنحرفة (z-score شخصي/أقران) + القيم الخام |
| `GET /api/anomalies` | أحدث الشذوذات عبر الجميع (page, tier, from_date, to_date) |
| `GET /api/stats/overview` | أرقام لوحة التحكم |
| `GET /api/stats/distribution` | histogram للدرجات (bins) |

## قرارات مبنية على القاعدة الفعلية

- النماذج السلوكية تُقرأ ديناميكياً من `analytics.model_runs` — الموجود
  حالياً `isolation_forest` فقط + درجة NLP في `risk_scores.nlp_score`؛
  حين يضيف فريق الذكاء ae/svm كتشغيلات جديدة تظهر تلقائياً.
- `models_agreeing`: علم النموذج السلوكي + تجاوز NLP عتبة 0.5
  (`app/scoring.py`). ‏2+ = HIGH، ‏1 = MEDIUM، ‏0 = LOW.
- أعمدة الحقيقة الأرضية (`ever_insider`, `is_malicious_*`, `scenario`)
  لا تخرج من أي نقطة نهاية — للتقييم الداخلي فقط.
- كل الاستعلامات مُعامَلة؛ `sort_by` عبر قائمة بيضاء ثابتة.

## بنية المشروع

```
app/
  main.py      التطبيق + CORS + lifespan + /api/health
  config.py    قراءة .env (python-dotenv)
  db.py        تجمّع اتصالات psycopg3 + تنفيذ + محمّل queries/
  scoring.py   العتبات وقائمة السمات ومنطق الثقة
  models.py    نماذج Pydantic للاستجابات
  routers/     users / anomalies / stats
  queries/     كل استعلام SQL في ملف مستقل
sql/           بناء قاعدة البيانات نفسها (00_run_all.sql)
docs/schema.md المخطط الفعلي المستكشَف من القاعدة
```
