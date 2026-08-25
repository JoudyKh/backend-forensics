-- بطاقة المستخدم الأساسية + خطورته من أحدث تشغيلة.
-- ever_insider مستبعَد عمداً: حقيقة أرضية للتقييم لا تُعرض عبر الـ API.
SELECT u.user_id, u.employee_name, u.email, u.role, u.department,
       u.business_unit, u.functional_unit, u.supervisor,
       u.first_seen, u.last_seen, u.is_terminated,
       ur.risk_score, ur.risk_tier
  FROM investigation.users u
  LEFT JOIN analytics.user_risk ur
         ON ur.user_id = u.user_id
        AND ur.model_run_id = (SELECT max(model_run_id) FROM analytics.user_risk)
 WHERE u.user_id = %(user_id)s;
