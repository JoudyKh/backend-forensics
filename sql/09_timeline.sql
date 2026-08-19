-- =============================================================================
--  Digital Forensics Assistant -- Timeline API
--
--  investigation.fn_timeline : the paginated activity timeline for the frontend,
--  built on investigation.v_timeline and LEFT JOINed to analytics.risk_scores on
--  (user_id, day) so each event can be coloured by that day's fused risk score.
--
--  Notes:
--    * p_from / p_to are half-open [p_from, p_to). NULL means unbounded on that
--      side. Both carry DEFAULT NULL so that p_user_id can default to NULL
--      (Postgres requires every parameter after a defaulted one to be defaulted).
--    * The day used for the risk join is derived in UTC ((ts AT TIME ZONE 'UTC')
--      ::date) to stay deterministic regardless of session timezone. The ETL
--      must bucket analytics.risk_scores.day the same way.
--    * Returns total_count for pagination. Does NOT expose is_malicious_day.
--
--  Depends on: 03_investigation.sql, 06_risk_scores.sql
--
--  Run with:
--    psql -h 127.0.0.1 -U postgres -d forensics_db -f sql/09_timeline.sql
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS investigation;

CREATE OR REPLACE FUNCTION investigation.fn_timeline(
    p_user_id          TEXT        DEFAULT NULL,   -- NULL = all users
    p_from             TIMESTAMPTZ DEFAULT NULL,
    p_to               TIMESTAMPTZ DEFAULT NULL,
    p_source_types     TEXT[]      DEFAULT NULL,   -- {'logon','device','http','email','file'}
    p_only_after_hours BOOLEAN     DEFAULT FALSE,
    p_limit            INT         DEFAULT 200,
    p_offset           INT         DEFAULT 0)
RETURNS TABLE (
    ts                TIMESTAMPTZ,
    user_id           TEXT,
    role              TEXT,
    department        TEXT,
    source_type       TEXT,
    activity          TEXT,
    object            TEXT,
    category          TEXT,
    is_after_hours    BOOLEAN,
    is_external       BOOLEAN,
    evidence_file_id  BIGINT,
    risk_of_day       REAL,
    total_count       BIGINT)
LANGUAGE plpgsql STABLE
AS $$
DECLARE
    v_allowed TEXT[] := ARRAY['logon','device','http','email','file'];
BEGIN
    IF p_limit IS NULL OR p_limit <= 0 OR p_limit > 1000 THEN
        RAISE EXCEPTION 'p_limit must be between 1 and 1000 (got %)', p_limit
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_offset IS NULL OR p_offset < 0 THEN
        RAISE EXCEPTION 'p_offset must be >= 0 (got %)', p_offset
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_from IS NOT NULL AND p_to IS NOT NULL AND p_from > p_to THEN
        RAISE EXCEPTION 'p_from (%) must be <= p_to (%)', p_from, p_to
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_source_types IS NOT NULL AND NOT (p_source_types <@ v_allowed) THEN
        RAISE EXCEPTION 'p_source_types may only contain %', v_allowed
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    RETURN QUERY
    WITH tl AS (
        SELECT v.ts, v.user_id, v.role, v.department, v.source_type,
               v.activity, v.object, v.category, v.is_after_hours,
               v.is_external, v.evidence_file_id,
               rs.risk_score AS risk_of_day,
               count(*) OVER () AS total_count
          FROM investigation.v_timeline v
          LEFT JOIN analytics.risk_scores rs
                 ON rs.user_id = v.user_id
                AND rs.day = (v.ts AT TIME ZONE 'UTC')::date
         WHERE (p_user_id IS NULL OR v.user_id = p_user_id)
           AND (p_from IS NULL OR v.ts >= p_from)
           AND (p_to   IS NULL OR v.ts <  p_to)
           AND (p_source_types IS NULL OR v.source_type = ANY (p_source_types))
           AND (NOT p_only_after_hours OR v.is_after_hours)
    )
    SELECT tl.ts, tl.user_id, tl.role, tl.department, tl.source_type,
           tl.activity, tl.object, tl.category, tl.is_after_hours,
           tl.is_external, tl.evidence_file_id, tl.risk_of_day, tl.total_count
      FROM tl
     ORDER BY tl.ts DESC
     LIMIT p_limit OFFSET p_offset;
END;
$$;
