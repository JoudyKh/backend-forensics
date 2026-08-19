-- درجات يوم واحد + مصفوفة كل النماذج السلوكية التي قيّمته.
-- jsonb_agg يتوسع تلقائياً حين تضاف تشغيلات نماذج جديدة (ae/svm...).
SELECT r.day, r.behaviour_score, r.nlp_score, r.risk_score,
       coalesce(
           jsonb_agg(
               jsonb_build_object(
                   'model_run_id', m.id,
                   'model_name',   m.model_name,
                   'score',        a.anomaly_score,
                   'flagged',      a.is_flagged)
               ORDER BY m.id)
           FILTER (WHERE m.id IS NOT NULL),
           '[]'::jsonb)                AS behaviour_models
  FROM analytics.risk_scores r
  LEFT JOIN analytics.anomaly_scores a
         ON a.user_id = r.user_id AND a.day = r.day
  LEFT JOIN analytics.model_runs m ON m.id = a.model_run_id
 WHERE r.user_id = %(user_id)s AND r.day = %(day)s
 GROUP BY r.day, r.behaviour_score, r.nlp_score, r.risk_score;
