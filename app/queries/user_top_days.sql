-- أعلى 10 أيام خطورة لمستخدم واحد.
SELECT r.day, r.behaviour_score, r.nlp_score, r.risk_score,
       coalesce(a.is_flagged, false) AS is_flagged
  FROM analytics.risk_scores r
  LEFT JOIN analytics.anomaly_scores a
         ON a.user_id = r.user_id AND a.day = r.day
        AND a.model_run_id = (SELECT max(model_run_id) FROM analytics.anomaly_scores)
 WHERE r.user_id = %(user_id)s
 ORDER BY r.risk_score DESC, r.day
 LIMIT 10;
