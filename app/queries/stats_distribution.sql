-- توزيع درجات خطورة المستخدمين على شرائح متساوية (histogram).
-- width_bucket يوزّع 0..1 على %(bins)s شريحة؛ 1.000001 حتى لا تسقط
-- الدرجة 1.0 بالضبط في شريحة إضافية خارج النطاق.
WITH latest AS (
    SELECT max(model_run_id) AS id FROM analytics.user_risk
)
SELECT width_bucket(ur.risk_score, 0, 1.000001, %(bins)s) AS bucket,
       count(*) AS n
  FROM analytics.user_risk ur
  JOIN latest l ON ur.model_run_id = l.id
 GROUP BY bucket
 ORDER BY bucket;
