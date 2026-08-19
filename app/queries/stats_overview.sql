-- أرقام لوحة التحكم في استعلام واحد.
-- confidence لكل (مستخدم، يوم): علم سلوكي + تجاوز NLP للعتبة = عدد الإشارات.
WITH latest_ur AS (
    SELECT max(model_run_id) AS id FROM analytics.user_risk
),
latest_an AS (
    SELECT max(model_run_id) AS id FROM analytics.anomaly_scores
),
tiers AS (
    SELECT jsonb_object_agg(risk_tier, n) AS tier_counts
      FROM (SELECT ur.risk_tier, count(*) AS n
              FROM analytics.user_risk ur
              JOIN latest_ur l ON ur.model_run_id = l.id
             GROUP BY ur.risk_tier) t
),
conf AS (
    SELECT count(*) FILTER (WHERE agree >= 2) AS high,
           count(*) FILTER (WHERE agree = 1)  AS medium,
           count(*) FILTER (WHERE agree = 0)  AS low
      FROM (SELECT coalesce(a.is_flagged, false)::int
                 + (r.nlp_score >= %(nlp_threshold)s)::int AS agree
              FROM analytics.risk_scores r
              LEFT JOIN analytics.anomaly_scores a
                     ON a.user_id = r.user_id AND a.day = r.day
                    AND a.model_run_id = (SELECT id FROM latest_an)) s
)
SELECT (SELECT count(*) FROM investigation.users)                       AS total_users,
       (SELECT count(*) FROM analytics.risk_scores)                     AS total_user_days,
       (SELECT min(day) FROM analytics.risk_scores)                     AS period_start,
       (SELECT max(day) FROM analytics.risk_scores)                     AS period_end,
       (SELECT count(*) FROM analytics.anomaly_scores a
          JOIN latest_an l ON a.model_run_id = l.id
         WHERE a.is_flagged)                                            AS flagged_days,
       (SELECT tier_counts FROM tiers)                                  AS tier_counts,
       (SELECT jsonb_build_object('HIGH', high, 'MEDIUM', medium, 'LOW', low)
          FROM conf)                                                    AS confidence_counts;
