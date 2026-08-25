-- الأيام المُعلَّمة شذوذاً عبر كل المستخدمين، الأخطر أولاً.
WITH latest AS (
    SELECT max(model_run_id) AS id FROM analytics.anomaly_scores
)
SELECT a.user_id, u.employee_name, u.department, u.role,
       a.day, a.anomaly_score,
       r.nlp_score, r.risk_score, ur.risk_tier,
       count(*) OVER () AS total
  FROM analytics.anomaly_scores a
  JOIN latest l ON a.model_run_id = l.id
  LEFT JOIN analytics.risk_scores r  ON r.user_id = a.user_id AND r.day = a.day
  LEFT JOIN analytics.user_risk  ur  ON ur.user_id = a.user_id AND ur.model_run_id = l.id
  LEFT JOIN investigation.users  u   ON u.user_id = a.user_id
 WHERE a.is_flagged
   AND (%(risk_tier)s::text IS NULL OR ur.risk_tier = %(risk_tier)s)
   AND (%(from_date)s::date IS NULL OR a.day >= %(from_date)s)
   AND (%(to_date)s::date   IS NULL OR a.day <= %(to_date)s)
 ORDER BY r.risk_score DESC NULLS LAST, a.day DESC
 LIMIT %(limit)s OFFSET %(offset)s;
