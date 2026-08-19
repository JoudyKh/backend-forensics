-- ملخص إحصائي لمستخدم واحد عبر كل أيامه المرصودة.
SELECT count(*)                                    AS days_observed,
       round(avg(r.risk_score)::numeric, 4)        AS avg_risk_score,
       max(r.risk_score)                           AS max_risk_score,
       count(*)  FILTER (WHERE a.is_flagged)       AS anomalous_days_count,
       max(r.day) FILTER (WHERE a.is_flagged)      AS last_anomaly_date
  FROM analytics.risk_scores r
  LEFT JOIN analytics.anomaly_scores a
         ON a.user_id = r.user_id AND a.day = r.day
        AND a.model_run_id = (SELECT max(model_run_id) FROM analytics.anomaly_scores)
 WHERE r.user_id = %(user_id)s;
