-- سمات عدة أيام لمستخدم واحد كـ JSONB — نطاق بواسطة from_date/to_date
SELECT f.day, to_jsonb(f) AS features
  FROM analytics.v_latest_features f
 WHERE f.user_id = %(user_id)s
   AND (%(from_date)s::date IS NULL OR f.day >= %(from_date)s::date)
   AND (%(to_date)s::date   IS NULL OR f.day <= %(to_date)s::date)
 ORDER BY f.day;
