-- =============================================================================
--  Digital Forensics Assistant -- Anomaly / risk query API
--
--    analytics.fn_anomaly_score   : one (user, day) anomaly score for a run
--    analytics.fn_anomaly_series  : the (user) time series for charting
--    analytics.fn_top_risk_users  : the analyst worklist, ranked
--
--  A NULL p_model_run_id always resolves to the newest run
--  (max(id) FROM analytics.model_runs).
--
--  STRICT RULE: none of these functions return ever_insider or is_malicious_day.
--  Those are evaluation-only labels and must never reach a model-facing surface.
--
--  Depends on: 05_model_scores.sql, 06_risk_scores.sql, 07_risk_classification.sql,
--              02_feature_store.sql
--
--  Run with:
--    psql -h 127.0.0.1 -U postgres -d forensics_db -f sql/11_anomaly_api.sql
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS analytics;

-- -----------------------------------------------------------------------------
-- fn_anomaly_score : scalar anomaly score for one (user, day)
--   Returns NULL when that (user, day) was not scored in the run.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION analytics.fn_anomaly_score(
    p_user_id      TEXT,
    p_day          DATE,
    p_model_run_id BIGINT DEFAULT NULL)
RETURNS REAL
LANGUAGE plpgsql STABLE
AS $$
DECLARE
    v_run   BIGINT;
    v_score REAL;
BEGIN
    IF p_user_id IS NULL OR btrim(p_user_id) = '' THEN
        RAISE EXCEPTION 'p_user_id is required'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_day IS NULL THEN
        RAISE EXCEPTION 'p_day is required'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    v_run := coalesce(p_model_run_id, (SELECT max(id) FROM analytics.model_runs));
    IF v_run IS NULL THEN
        RAISE EXCEPTION 'no model runs available'
            USING ERRCODE = 'no_data_found';
    END IF;

    SELECT anomaly_score INTO v_score
      FROM analytics.anomaly_scores
     WHERE model_run_id = v_run AND user_id = p_user_id AND day = p_day;

    RETURN v_score;   -- NULL if the (user, day) was not scored
END;
$$;

-- -----------------------------------------------------------------------------
-- fn_anomaly_series : per-day anomaly + fused-risk series for one user
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION analytics.fn_anomaly_series(
    p_user_id      TEXT,
    p_from         DATE,
    p_to           DATE,
    p_model_run_id BIGINT DEFAULT NULL)
RETURNS TABLE (
    day             DATE,
    anomaly_score   REAL,
    is_flagged      BOOLEAN,
    behaviour_score REAL,
    nlp_score       REAL,
    risk_score      REAL,
    total_count     BIGINT)
LANGUAGE plpgsql STABLE
AS $$
DECLARE
    v_run BIGINT;
BEGIN
    IF p_user_id IS NULL OR btrim(p_user_id) = '' THEN
        RAISE EXCEPTION 'p_user_id is required'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_from IS NOT NULL AND p_to IS NOT NULL AND p_from > p_to THEN
        RAISE EXCEPTION 'p_from (%) must be <= p_to (%)', p_from, p_to
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    v_run := coalesce(p_model_run_id, (SELECT max(id) FROM analytics.model_runs));
    IF v_run IS NULL THEN
        RAISE EXCEPTION 'no model runs available'
            USING ERRCODE = 'no_data_found';
    END IF;

    RETURN QUERY
    SELECT a.day, a.anomaly_score, a.is_flagged,
           rs.behaviour_score, rs.nlp_score, rs.risk_score,
           count(*) OVER () AS total_count
      FROM analytics.anomaly_scores a
      LEFT JOIN analytics.risk_scores rs
             ON rs.user_id = a.user_id AND rs.day = a.day
     WHERE a.model_run_id = v_run
       AND a.user_id = p_user_id
       AND (p_from IS NULL OR a.day >= p_from)
       AND (p_to   IS NULL OR a.day <= p_to)
     ORDER BY a.day;
END;
$$;

-- -----------------------------------------------------------------------------
-- fn_top_risk_users : the ranked analyst worklist
--   user_id, risk_score, risk_tier, peak_day, top_reasons (+ total_count)
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION analytics.fn_top_risk_users(
    p_limit INT DEFAULT 20)
RETURNS TABLE (
    user_id     TEXT,
    risk_score  REAL,
    risk_tier   TEXT,
    peak_day    DATE,
    top_reasons TEXT[],
    total_count BIGINT)
LANGUAGE plpgsql STABLE
AS $$
BEGIN
    IF p_limit IS NULL OR p_limit <= 0 OR p_limit > 500 THEN
        RAISE EXCEPTION 'p_limit must be between 1 and 500 (got %)', p_limit
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    RETURN QUERY
    WITH ranked AS (
        SELECT ur.user_id, ur.risk_score, ur.risk_tier,
               count(*) OVER () AS total_count
          FROM analytics.v_user_risk ur
         ORDER BY ur.risk_score DESC NULLS LAST, ur.user_id
         LIMIT p_limit
    )
    SELECT r.user_id, r.risk_score, r.risk_tier,
           pk.peak_day,
           coalesce(rn.top_reasons, ARRAY[]::text[]) AS top_reasons,
           r.total_count
      FROM ranked r
      LEFT JOIN LATERAL (
          SELECT rs.day AS peak_day
            FROM analytics.risk_scores rs
           WHERE rs.user_id = r.user_id
           ORDER BY rs.risk_score DESC, rs.day
           LIMIT 1
      ) pk ON true
      LEFT JOIN LATERAL (
          SELECT array_remove(ARRAY[
                     CASE WHEN f.after_hours_logons > 0 THEN 'after_hours_logons' END,
                     CASE WHEN f.http_leak_site     > 0 THEN 'visited_leak_site' END,
                     CASE WHEN f.http_job_search    > 0 THEN 'job_search_browsing' END,
                     CASE WHEN f.http_cloud_storage > 0 THEN 'cloud_storage_use' END,
                     CASE WHEN f.email_external      > 0 THEN 'external_email' END,
                     CASE WHEN f.email_attachments   > 0 THEN 'email_attachments' END,
                     CASE WHEN f.device_connects     > 0 THEN 'removable_device' END,
                     CASE WHEN f.file_exe            > 0 THEN 'executable_files' END,
                     CASE WHEN f.file_archive        > 0 THEN 'archive_files' END,
                     CASE WHEN f.logon_on_shared_pc  > 0 THEN 'shared_pc_logon' END
                 ], NULL) AS top_reasons
            FROM analytics.v_latest_features f
           WHERE f.user_id = r.user_id AND f.day = pk.peak_day
           LIMIT 1
      ) rn ON true
     ORDER BY r.risk_score DESC NULLS LAST, r.user_id;
END;
$$;
