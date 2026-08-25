# forensics_db — المخطط الفعلي كما هو في القاعدة

> وثيقة استكشاف مُستخرجة مباشرة من قاعدة التشغيل (لا من ملفات SQL).
> التاريخ: 2026-08-13 · الخادم: PostgreSQL 18.4 على 127.0.0.1:5432 · القاعدة: `forensics_db`
>
> **ملاحظة اتصال**: لا يوجد ملف `.env` في المستودع — الموجود `.env.example` فقط.
> الاتصال تم بالمستخدم `postgres`. يجب إنشاء `.env` فعلي قبل تشغيل أي باك إند.

## 1) الخلاصة التنفيذية

| الحقيقة | القيمة |
|---|---|
| مجموعة البيانات | **CERT r4.2** (مؤكدة من سجل الأدلة المختوم: `r4.2/logon.csv`...) ⚠️ بعض تعليقات ملفات sql/ تقول r6.2 خطأً |
| السكيمات | `evidence` · `raw` · `analytics` · `investigation` (+`public` فارغة) |
| **`raw` فارغة تمامًا** | لا تحتوي أي جدول — بقايا تصميم قديم؛ البيانات المنظّمة تعيش في `investigation` |
| الموظفون | 1000 (منهم 70 `ever_insider = true`) |
| الأحداث | 6,959,491 (يناير 2010 → مايو 2011) |
| تشغيلة الميزات النشطة | `build_run_id = 3` (الوحيدة الموجودة) |
| تشغيلات النماذج | اثنتان: **id=4** `nlp_tfidf_logreg` و **id=7** `isolation_forest` — الأرقام غير متسلسلة (تشغيلات قديمة حُذفت) |
| "الأحدث" الذي تعرضه الـ views | `model_run_id = 7` (كل view يختار `max(id)` تلقائيًا) |

## 2) عدد الصفوف — الممتلئ والفارغ صراحةً

### ممتلئ ✅

| الجدول | الصفوف | الحجم |
|---|--:|--:|
| `investigation.events` | 6,959,491 | 1.9 GB |
| `analytics.user_day_features` | 330,452 | 94 MB |
| `analytics.anomaly_scores` | 330,452 | 42 MB |
| `analytics.risk_scores` | 330,452 | 36 MB |
| `investigation.extracted_text` | 200,000 | 276 MB |
| `investigation.user_links` | 32,207 | 4.4 MB |
| `investigation.users` | 1,000 | 592 kB |
| `analytics.user_risk` | 1,000 | 136 kB |
| `evidence.integrity_checks` | 890 | 456 kB |
| `evidence.evidence_files` | 100 | 144 kB |
| `analytics.model_runs` | 2 | — |
| `analytics.feature_build_runs` | 1 | — |

### فارغ ❌
- **سكيمة `raw` بأكملها**: صفر جداول (وليست جداول فارغة — غير موجودة أصلًا).
- لا يوجد أي جدول ممتلئ-الهيكل فارغ-البيانات؛ كل الجداول الـ12 أعلاه فيها بيانات.

ملاحظة اتساق: 330,452 = نفس العدد في features / anomaly / risk ⇒ كل (موظف، يوم) مرّ بالسلسلة كاملة، و1000 = كل الموظفين مصنّفون في `user_risk`.

## 3) السكيمات والجداول — الأعمدة والأنواع والمفاتيح

### 3.1 `evidence` — سجل الأدلة (لا يُمس)

**`evidence.evidence_files`** — بصمة ثابتة لكل ملف دليل (100 صف)
| # | العمود | النوع | NULL? | افتراضي |
|--:|---|---|---|---|
| 1 | id | bigint | لا | serial |
| 2 | relative_path | text | لا | — (UNIQUE) |
| 3 | absolute_path | text | لا | |
| 4 | file_name | text | لا | |
| 5 | extension | text | نعم | |
| 6 | dataset | text | نعم | (`r4.2` أو `answers`) |
| 7 | category | text | نعم | |
| 8 | size_bytes | bigint | لا | CHECK ≥ 0 |
| 9 | sha256 | char(64) | لا | CHECK hex |
| 10 | md5 | char(32) | نعم | CHECK hex |
| 11–12 | fs_modified_at / fs_created_at | timestamptz | نعم | |
| 13–15 | registered_at / registered_by / registered_host | timestamptz/text | لا/لا/نعم | now() / CURRENT_USER |
| 16 | is_sealed | boolean | لا | true |
| 17–19 | last_verified_at / last_status / verify_count | timestamptz / `evidence.check_status` / int | نعم | كاش يحدّثه trigger |
| 20 | notes | text | نعم | |

PK: `id` · UNIQUE: `relative_path` · فهارس: sha256, (dataset,category), last_status
محمي بـ trigger `protect_sealed_evidence`: صف مختوم لا يُعدَّل ولا يُحذف.

**`evidence.integrity_checks`** — سجل فحوصات append-only (890 صف)
الأعمدة: id, file_id→evidence_files (RESTRICT), checked_at, status (`check_status`), expected/computed_sha256, expected/observed_size, check_mode (full|quick), duration_ms, purpose, case_ref, checked_by, checked_host, details.
محمي بـ trigger `forbid_log_mutation` (لا UPDATE ولا DELETE)، وtrigger `sync_last_check` يحدّث كاش evidence_files بعد كل إدخال.

النوع المخصص: `evidence.check_status` = ENUM(OK, TAMPERED, SIZE_MISMATCH, MISSING, ERROR).

### 3.2 `investigation` — طبقة التحقيق

**`investigation.users`** (1000 صف) — PK: `user_id`
| العمود | النوع | ملاحظة |
|---|---|---|
| user_id | text | مثل `MAS0025` |
| employee_name | text | كان فارغًا من الـ ETL؛ مُشتق الآن من الإيميل (12_data_fixes) |
| email | text | `First.Middle.Last@dtaa.com` |
| role / business_unit / functional_unit / department / supervisor | text | supervisor = اسم المدير الكامل نصًا (ليس user_id) |
| o/c/e/a/n_score | smallint | OCEAN |
| first_seen / last_seen | date | من الأحداث |
| ldap_first_month / ldap_last_month | date | |
| is_terminated | boolean NOT NULL false | |
| **ever_insider** | boolean NOT NULL false | ⚠️ حقيقة أرضية — تقييم فقط، ممنوعة كمدخل نموذج |
| insider_scenario | smallint | 1..5 أو NULL |

**`investigation.events`** (6,959,491 صف) — PK: `id` (bigserial)
| العمود | النوع | ملاحظة |
|---|---|---|
| ts | timestamptz NOT NULL | |
| user_id | text NOT NULL | ⚠️ بلا FK إلى users (قرار أداء في الـ ETL) |
| pc | text | |
| source_type | text | CHECK ∈ {logon, device, http, email, file} |
| activity / object / category | text | object: النطاق (http) أو الملف (file)؛ **للإيميل نص وصفي "N recipient(s)" فقط** |
| is_after_hours | boolean NOT NULL | |
| is_external | boolean | للإيميل |
| size_bytes | bigint | |
| detail | jsonb NOT NULL '{}' | للإيميل: {from, attachments, n_recipients} — **بلا عناوين مستقبلين** |
| evidence_file_id | bigint → evidence_files | سلسلة الحيازة |

فهارس: (user_id,ts), (ts), (source_type), (category) جزئي, (user_id,ts) جزئي WHERE is_after_hours.

**`investigation.extracted_text`** (200,000 صف؛ منها 40,000 weak_label='suspicious') — PK: id
الأعمدة: ts, user_id, source_type (email|file), object (**هنا عناوين مستقبلي الإيميل الفعلية**), content, n_chars, n_words, matched_keywords text[], weak_label (suspicious|benign), nlp_score real, nlp_label, evidence_file_id→evidence_files, search_tsv tsvector.
فهارس: (user_id,ts), (weak_label), GIN(search_tsv) + trigger `text_tsv_update` يملأ tsv تلقائيًا.

**`investigation.user_links`** (32,207 صف) — PK مركّب: (src_user, dst_user, link_type)
الأعمدة: src_user, dst_user, link_type CHECK ∈ {supervisor, subordinate, email, shared_pc, same_department}, weight int, first_ts, last_ts. فهرس: (src_user, link_type).
التوزيع الحالي: email 29,201 · supervisor 999 · subordinate 999 · shared_pc 1,008 · same_department 0 (غير مبنية عمدًا).

### 3.3 `analytics` — الميزات والنماذج والخطر

**`analytics.feature_build_runs`** (صف واحد: id=3) — provenance لكل تشغيلة ميزات: built_at/by, granularity ('user-day'), is_sample, **source_hashes jsonb** (بصمات r4.2 السبعة), n_rows/users/days/malicious, params, notes.

**`analytics.user_day_features`** (330,452 صف) — PK: (build_run_id, user_id, day) · FK: build_run_id→feature_build_runs CASCADE
43 عمودًا: تقويم (is_weekend)؛ دخول (logon_count, logoff_count, n_distinct_pcs, first/last_activity_sec, after_hours_logons, logon_on_shared_pc)؛ أجهزة (device_connects/disconnects, after_hours_device)؛ تصفح (http_count, http_distinct_domains, http_job_search, http_cloud_storage, http_leak_site, http_after_hours)؛ إيميل (email_sent, email_external, email_recipients, email_attachments, email_total_size)؛ ملفات (file_count, file_doc, file_exe, file_archive, file_other)؛ سياق ثابت (role, business_unit, functional_unit, department, is_employed, o/c/e/a/n_score)؛ **تسميات** (is_malicious_day, is_malicious_user, scenario) ⚠️ تقييم فقط.
فهارس: (build_run_id,user_id), (build_run_id,day), جزئي على is_malicious_day.

**`analytics.model_runs`** (صفّان) — PK: id · FK: build_run_id→feature_build_runs
| id | model_name | build_run_id | roc_auc | precision | recall | f1 | threshold |
|--:|---|--:|--:|--:|--:|--:|--:|
| 4 | nlp_tfidf_logreg | NULL | 0.9978 | 0.9845 | 0.9819 | 0.9832 | — |
| 7 | isolation_forest | 3 | 0.8713 | 0.0569 | 0.1378 | 0.0805 | 0.5402 |

**`analytics.anomaly_scores`** (330,452 صف، كلها model_run_id=7) — PK: (model_run_id, user_id, day) · FK CASCADE
الأعمدة: anomaly_score real, is_flagged bool, is_malicious_day bool (⚠️ تقييم فقط).
فهارس: (model_run_id, anomaly_score DESC), جزئي WHERE is_flagged.

**`analytics.risk_scores`** (330,452 صف) — PK: (user_id, day) — **بلا model_run_id** (طبقة الدمج الحالية أحادية التشغيلة)
الأعمدة: behaviour_score, nlp_score, risk_score (0..1), is_malicious_day. فهرس: risk_score DESC.

**`analytics.user_risk`** (1000 صف، model_run_id=7) — PK: (model_run_id, user_id) · FK CASCADE
الأعمدة: risk_score real, risk_tier CHECK ∈ {LOW, MEDIUM, HIGH}, ever_insider (⚠️ تقييم فقط).
التوزيع: HIGH 200 · MEDIUM 103 · LOW 697.

## 4) الـ Views (8)

| View | ماذا تعرض |
|---|---|
| `evidence.v_evidence_status` | كل ملف + حالته (NEVER VERIFIED / INTACT / COMPROMISED) |
| `evidence.v_incidents` | كل فحص فاشل، الأحدث أولًا |
| `investigation.v_timeline` | الأحداث + بيانات صاحبها + evidence_file_id |
| `investigation.v_people` | الموظف + risk_score/tier من v_user_risk |
| `analytics.v_latest_features` | ميزات أحدث build (id=3) |
| `analytics.v_latest_alerts` | الأيام المُعلَّمة is_flagged لأحدث نموذج (id=7) |
| `analytics.v_user_risk` | القائمة النهائية: موظف + درجة + فئة (أحدث تشغيلة) |
| `analytics.v_user_risk_daily` | تجميع يومي لكل موظف من risk_scores (ذروة الخطر) |

كل views "الأحدث" مربوطة بـ `max(id)` ديناميكيًا — تشغيلة جديدة تظهر تلقائيًا.

## 5) الدوال (13)

**API جاهزة للفرونت** (كلها STABLE، أخطاء بـ ERRCODE، قوائم بـ total_count):
- `investigation.fn_people_list(search, department, risk_tier, limit, offset)` → TABLE
- `investigation.fn_person_profile(user_id)` → JSONB (بطاقة كاملة)
- `investigation.fn_person_stats(user_id, from, to)` → TABLE يومي للرسوم
- `investigation.fn_timeline(user_id, from, to, source_types[], only_after_hours, limit, offset)` → TABLE مع risk_of_day
- `investigation.fn_user_network(user_id, depth, link_types[])` → JSONB {nodes, edges}
- `analytics.fn_anomaly_score(user_id, day, model_run_id=NULL→الأحدث)` → REAL
- `analytics.fn_anomaly_series(user_id, from, to, model_run_id)` → TABLE
- `analytics.fn_top_risk_users(limit)` → TABLE مع peak_day و top_reasons[]

**صيانة/داخلية**: `investigation.fn_rebuild_user_links(p_max_pc_users=4)`؛ triggers: `evidence.protect_sealed_evidence`, `evidence.forbid_log_mutation`, `evidence.sync_last_check`, `investigation.text_tsv_update`.

## 6) عيّنات (5 صفوف)

### analytics.user_day_features (أعمدة مختارة؛ العرض الكامل 43 عمودًا)
```
build_run_id | user_id | day        | logon | after_hrs | usb | http | leak | email | ext | file | malicious | scenario
3            | ABC0174 | 2010-01-02 | 2     | 3         | 2   | 162  | 0    | 15    | 12  | 2    | f         | 
3            | AHC0142 | 2010-01-02 | 2     | 3         | 0   | 95   | 0    | 9     | 8   | 0    | f         | 
3            | AJR0319 | 2010-01-02 | 1     | 2         | 0   | 162  | 0    | 15    | 4   | 0    | f         | 
3            | ALB0892 | 2010-01-02 | 1     | 2         | 0   | 29   | 0    | 3     | 1   | 0    | f         | 
3            | AMW0392 | 2010-01-02 | 2     | 3         | 0   | 90   | 0    | 8     | 5   | 0    | f         | 
```

### analytics.anomaly_scores
```
model_run_id | user_id | day        | anomaly_score | is_flagged | is_malicious_day
7            | ABC0174 | 2010-01-02 | 0.48538268    | f          | f
7            | AHC0142 | 2010-01-02 | 0.49473366    | f          | f
7            | AJR0319 | 2010-01-02 | 0.40491468    | f          | f
7            | ALB0892 | 2010-01-02 | 0.39427814    | f          | f
7            | AMW0392 | 2010-01-02 | 0.40375865    | f          | f
```

### analytics.risk_scores
```
user_id | day        | behaviour_score | nlp_score  | risk_score | is_malicious_day
ABC0174 | 2010-01-02 | 0.96454555      | 0.64973736 | 0.96454555 | f
AHC0142 | 2010-01-02 | 0.95408106      | 0.29504132 | 0.95408106 | f
AJR0319 | 2010-01-02 | 0.84515756      | 0.6158383  | 0.84515756 | f
ALB0892 | 2010-01-02 | 0.7953924       | 0.29504132 | 0.7953924  | f
AMW0392 | 2010-01-02 | 0.7684989       | 0.29504132 | 0.7684989  | f
```
(⚠️ ملاحظة raw: في هذه الصفوف risk_score = behaviour_score تمامًا — صيغة الدمج الحالية تبدو max(behaviour, ...) أو وزن NLP صفري؛ تحتاج تأكيدًا من فريق النماذج.)

### analytics.user_risk (الأعلى خطرًا)
```
model_run_id | user_id | risk_score | risk_tier | ever_insider
7            | MAS0025 | 1          | HIGH      | t
7            | CAH0936 | 0.9934179  | HIGH      | t
7            | MAR0955 | 0.98900485 | HIGH      | t
7            | AJR0932 | 0.9633109  | HIGH      | t
7            | FMG0527 | 0.9579277  | HIGH      | t
```

### analytics.model_runs — الجدول كاملًا (صفّان) في §3.3 أعلاه.

## 7) مفاجآت ونقاط انتباه (للرجوع عند التصميم)

1. **r4.2 لا r6.2**: سجل الأدلة (البصمات المختومة) يحسمها: `r4.2/*.csv`. تعليقات بعض ملفات sql/ تقول r6.2 — خطأ توثيقي يجب تصحيحه لاحقًا.
2. **سكيمة `raw` موجودة وفارغة** — من تصميم قديم؛ لا تُستخدم.
3. **أرقام التشغيلات غير متسلسلة** (build=3، models=4,7) — تشغيلات سابقة حُذفت؛ لا تفترضي أرقامًا ثابتة أبدًا، استخدمي max(id) أو مرّري الرقم صراحة.
4. **`events.user_id` بلا FK** إلى users — سرعة تحميل؛ التكامل مسؤولية الـ ETL.
5. **عناوين مستقبلي الإيميل ليست في `events`** (فقط العدد في detail) — العناوين الفعلية في `extracted_text.object`.
6. **`employee_name` مُشتق** من الإيميل وليس من LDAP الأصلي.
7. **risk_scores بلا model_run_id** — لو أراد الفريق مقارنة عدة نماذج مدموجة، سيلزم تعديل هذا الجدول.
8. **أعمدة الحقيقة الأرضية** (`ever_insider`, `is_malicious_day`, `is_malicious_user`, `scenario`, `insider_scenario`) موجودة في 5 جداول — أي API جديد للفرونت يجب أن يقرر بوعي هل يكشفها (عرض داخلي/تقييم) أم يحجبها (مدخلات نماذج).
