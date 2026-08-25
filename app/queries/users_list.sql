-- قائمة المستخدمين مرتبة حسب الخطورة (أحدث تشغيلة نموذج تلقائياً).
-- {order_by} يُستبدل من قائمة بيضاء ثابتة في users.py — ليس مدخل مستخدم.
WITH latest AS (
    SELECT max(model_run_id) AS id FROM analytics.user_risk
),
anom AS (
    SELECT a.user_id,
           count(*)  FILTER (WHERE a.is_flagged) AS anomalous_days_count,
           max(a.day) FILTER (WHERE a.is_flagged) AS last_anomaly_date
      FROM analytics.anomaly_scores a
      JOIN latest l ON a.model_run_id = l.id
     GROUP BY a.user_id
)
SELECT ur.user_id,
       u.employee_name,
       u.department,
       ur.risk_score                        AS max_risk_score,
       ur.risk_tier,
       coalesce(an.anomalous_days_count, 0) AS anomalous_days_count,
       an.last_anomaly_date,
       count(*) OVER ()                     AS total
  FROM analytics.user_risk ur
  JOIN latest l  ON ur.model_run_id = l.id
  LEFT JOIN anom an ON an.user_id = ur.user_id
  LEFT JOIN investigation.users u ON u.user_id = ur.user_id
 WHERE (%(min_score)s::real IS NULL OR ur.risk_score >= %(min_score)s)
   AND (%(risk_tier)s::text IS NULL OR ur.risk_tier = %(risk_tier)s)
   AND (%(search)s::text    IS NULL OR ur.user_id ILIKE '%%' || %(search)s || '%%')
 ORDER BY {order_by}
 LIMIT %(limit)s OFFSET %(offset)s;
