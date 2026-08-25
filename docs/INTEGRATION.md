# عقد التكامل — فريق النماذج ↔ الباك إند

هذه الوثيقة هي **العقد الرسمي** بين فريق النماذج (الذكاء الاصطناعي) وقاعدة
`forensics_db`. التزموا بها وستظهر نتائجكم في الـ API والواجهة **تلقائياً
دون تعديل أي سطر كود** في الباك إند.

> المبدأ: أنتم لا تلمسون أي كود ولا أي View ولا أي دالة —
> أنتم **تكتبون صفوفاً في 5 جداول بترتيب محدد** فقط.

---

## 1) لماذا يعمل هذا تلقائياً؟

كل الـ Views والدوال التي يقرأ منها الباك إند مربوطة بـ"الأحدث" ديناميكياً:

```sql
JOIN (SELECT max(id) FROM analytics.model_runs) latest ...
```

بمجرد إدخال تشغيلة جديدة برقم أكبر، تعرض الواجهة نتائجها فوراً،
وتبقى التشغيلات القديمة محفوظة جنبها للمقارنة (المفاتيح مركّبة
`(model_run_id, ...)`). **لا تفترضوا أرقام تشغيلات ثابتة أبداً** —
الأرقام الحالية غير متسلسلة أصلاً (build=3، models=4 و7).

---

## 2) سلسلة الكتابة — خمس خطوات بالترتيب

### الخطوة 1: أعلنوا تشغيلة ميزات (إن أعدتم بناء الميزات)

```sql
INSERT INTO analytics.feature_build_runs
       (granularity, is_sample, source_hashes, n_rows, n_users, n_days, params, notes)
VALUES ('user-day', false,
        '{"r4.2/logon.csv": "<sha256>", "r4.2/device.csv": "<sha256>"}'::jsonb,
        330452, 1000, 500,
        '{"after_hours": "before 08:00 or after 17:00"}'::jsonb,
        'وصف ما تغيّر في هذا البناء')
RETURNING id;   -- احفظوا هذا الرقم، وليكن B
```

`source_hashes` إلزامي منطقياً: بصمات ملفات الأدلة التي قرأتموها
(من `evidence.evidence_files.sha256`) — هذا ما يبقي سلسلة الحيازة متصلة.

### الخطوة 2: املؤوا مصفوفة الميزات

صف لكل (موظف، يوم) في `analytics.user_day_features` بـ `build_run_id = B`.
الأعمدة الـ43 موثقة في [schema.md](schema.md) §3.3 — استخدموا الأسماء حرفياً.

### الخطوة 3: أعلنوا تشغيلة نموذج

```sql
INSERT INTO analytics.model_runs
       (model_name, build_run_id, params, roc_auc, pr_auc,
        precision_val, recall_val, f1_val, threshold, notes)
VALUES ('autoencoder',            -- أو 'ocsvm'، 'isolation_forest'...
        3,                        -- تشغيلة الميزات التي تدربتم عليها
        '{"layers": [64,32,64], "epochs": 50}'::jsonb,
        0.91, 0.05, 0.06, 0.14, 0.08,
        0.62,                     -- عتبة is_flagged التي اخترتموها
        'unsupervised; labels used for evaluation only')
RETURNING id;   -- وليكن M
```

المقاييس (roc_auc...) تُحسب ضد `is_malicious_day` **بعد** التدريب — للتقييم فقط.

### الخطوة 4: درجات الشذوذ اليومية

```sql
INSERT INTO analytics.anomaly_scores
       (model_run_id, user_id, day, anomaly_score, is_flagged, is_malicious_day)
VALUES (M, 'ABC0174', DATE '2010-01-02', 0.4854, false, false);
-- صف لكل (موظف، يوم) قيّمه النموذج. anomaly_score: الأعلى = الأشذ.
```

### الخطوة 5: الدمج والتصنيف النهائي

```sql
-- (أ) الدرجة المدموجة لكل (موظف، يوم) — احذفوا القديم أولاً لأن
--     المفتاح (user_id, day) بلا model_run_id:
TRUNCATE analytics.risk_scores;
INSERT INTO analytics.risk_scores
       (user_id, day, behaviour_score, nlp_score, risk_score, is_malicious_day)
VALUES ('ABC0174', DATE '2010-01-02', 0.9645, 0.6497, 0.9645, false);
-- ⚠️ day يُشتق بتوقيت UTC — دالة التايم لاين تربط عليه بـ UTC حصراً.

-- (ب) الخلاصة لكل موظف:
INSERT INTO analytics.user_risk (model_run_id, user_id, risk_score, risk_tier, ever_insider)
VALUES (M, 'ABC0174', 0.31, 'LOW', false);
-- risk_score مطبَّعة 0..1، و risk_tier من {'LOW','MEDIUM','HIGH'} حصراً (CHECK).
```

---

## 3) الخطوط الحمراء (غير قابلة للتفاوض)

1. **سكيمة `evidence` قراءة فقط** — أي محاولة تعديل سيرفضها trigger
   على مستوى القاعدة نفسها.
2. **ممنوع التدريب على أعمدة الحقيقة الأرضية**: `ever_insider`,
   `insider_scenario`, `is_malicious_day`, `is_malicious_user`, `scenario`.
   وجودها في الجداول للتقييم بعد التدريب فقط. نموذج تدرّب عليها = غش
   يسقط المشروع علمياً.
3. **`investigation.users` و`events` و`extracted_text`**: تقرؤون منها،
   والكتابة فيها شأن الـ ETL وحده.
4. **لا DELETE على `model_runs`** إلا بتنسيق معنا — الحذف يمسح درجاتها
   تلقائياً (ON DELETE CASCADE).

---

## 4) كيف تتحققون أن التكامل نجح؟

```sql
-- 1) تشغيلتكم هي الأحدث؟
SELECT max(id) FROM analytics.model_runs;

-- 2) التغطية كاملة؟ (يجب أن تساوي 1000)
SELECT count(*) FROM analytics.user_risk WHERE model_run_id = M;

-- 3) التطبيع سليم؟ (يجب أن تكون داخل 0..1)
SELECT min(risk_score), max(risk_score) FROM analytics.user_risk WHERE model_run_id = M;

-- 4) الواجهة تراكم؟
SELECT * FROM analytics.fn_top_risk_users(5);
```

ثم من جهاز الباك إند: `python scripts/smoke_test.py` — يجب 16/16.

---

## 5) ملاحظات خاصة بالنماذج المتعددة (ae / svm ...)

- كل نموذج سلوكي = صف `model_runs` + صفوف `anomaly_scores` خاصة به.
- نقطة النهاية `/api/users/{id}/days/{day}` تعرض مصفوفة
  `behaviour_models` بكل نماذج ذلك اليوم تلقائياً، و`models_agreeing`
  يرتفع، ومستوى الثقة (LOW/MEDIUM/HIGH) يتحسن — كل ذلك دون أي تعديل كود.
- درجة NLP لا تذهب إلى `anomaly_scores` — مكانها `risk_scores.nlp_score`
  (و`extracted_text.nlp_score/nlp_label` على مستوى النص الواحد).
- قيد معماري معروف: `risk_scores` مفتاحها (user_id, day) بلا model_run_id،
  أي أنها تحمل دمجاً واحداً نشطاً في أي لحظة — لو احتجتم مقارنة عدة
  "استراتيجيات دمج" تاريخياً، كلمونا لتعديل الجدول قبل أن تكتبوا.
