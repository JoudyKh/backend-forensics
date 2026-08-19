-- كل سمات يوم واحد كـ JSONB — من أحدث build ميزات (v_latest_features).
SELECT to_jsonb(f) AS features
  FROM analytics.v_latest_features f
 WHERE f.user_id = %(user_id)s AND f.day = %(day)s;
