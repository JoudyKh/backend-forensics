-- الخط الزمني اليومي لمستخدم: درجات كل يوم + علم النموذج السلوكي.
SELECT r.day, r.behaviour_score, r.nlp_score, r.risk_score,
       coalesce(a.is_flagged, false) AS is_flagged,
       count(*) OVER ()              AS total
  FROM analytics.risk_scores r
  LEFT JOIN analytics.anomaly_scores a
         ON a.user_id = r.user_id AND a.day = r.day
        AND a.model_run_id = (SELECT max(model_run_id) FROM analytics.anomaly_scores)
 WHERE r.user_id = %(user_id)s
   AND (%(from_date)s::date IS NULL OR r.day >= %(from_date)s)
   AND (%(to_date)s::date   IS NULL OR r.day <= %(to_date)s)
 ORDER BY r.day;
