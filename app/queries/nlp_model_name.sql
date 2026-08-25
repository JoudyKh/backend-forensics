-- اسم أحدث نموذج NLP مسجَّل — للعرض في dominant_model لا للاختراع.
SELECT model_name
  FROM analytics.model_runs
 WHERE model_name ILIKE 'nlp%%'
 ORDER BY id DESC
 LIMIT 1;
