-- أعلى 5 مستخدمين خطورة للوحة التحكم.
SELECT ur.user_id, u.employee_name, u.department,
       ur.risk_score, ur.risk_tier
  FROM analytics.user_risk ur
  JOIN (SELECT max(model_run_id) AS id FROM analytics.user_risk) l
    ON ur.model_run_id = l.id
  LEFT JOIN investigation.users u ON u.user_id = ur.user_id
 ORDER BY ur.risk_score DESC
 LIMIT 5;
