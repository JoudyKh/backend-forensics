-- =============================================================================
--  Digital Forensics Assistant -- People API (frontend contract)
--
--  Read-only, display-ready surface over investigation.users + the risk layer:
--
--    investigation.v_people           : one row per employee, risk joined in
--    investigation.fn_people_list     : searchable / filterable / paginated list
--    investigation.fn_person_profile  : full profile card (JSONB)
--    investigation.fn_person_stats    : daily feature series for charts
--
--  Output contract (see 00_run_all.sql header):
--    * snake_case columns / keys
--    * scores already normalized 0..1 (risk_score)
--    * timestamps emitted as ISO-8601 UTC ("...Z") in JSONB outputs
--    * every list function returns total_count for pagination
--    * errors raised with RAISE EXCEPTION ... USING ERRCODE
--
--  Depends on: 03_investigation.sql, 07_risk_classification.sql, 02_feature_store.sql
--
--  Run with:
--    psql -h 127.0.0.1 -U postgres -d forensics_db -f sql/08_frontend_people.sql
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS investigation;

-- -----------------------------------------------------------------------------
-- v_people : the master people view for the frontend
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW investigation.v_people AS
SELECT u.user_id, u.employee_name, u.email, u.role, u.department,
       u.business_unit, u.functional_unit, u.supervisor,
       u.first_seen, u.last_seen, u.is_terminated,
       r.risk_score, r.risk_tier,
       u.ever_insider          -- evaluation / internal display only
  FROM investigation.users u
  LEFT JOIN analytics.v_user_risk r ON r.user_id = u.user_id;

-- -----------------------------------------------------------------------------
-- fn_people_list : paginated, searchable, filterable people list
--   ordered by risk_score DESC (highest risk first)
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION investigation.fn_people_list(
    p_search      TEXT DEFAULT NULL,
    p_department  TEXT DEFAULT NULL,
    p_risk_tier   TEXT DEFAULT NULL,
    p_limit       INT  DEFAULT 50,
    p_offset      INT  DEFAULT 0)
RETURNS TABLE (
    user_id          TEXT,
    employee_name    TEXT,
    email            TEXT,
    role             TEXT,
    department       TEXT,
    business_unit    TEXT,
    functional_unit  TEXT,
    supervisor       TEXT,
    first_seen       DATE,
    last_seen        DATE,
    is_terminated    BOOLEAN,
    risk_score       REAL,
    risk_tier        TEXT,
    ever_insider     BOOLEAN,
    total_count      BIGINT)
LANGUAGE plpgsql STABLE
AS $$
DECLARE
    v_search TEXT := nullif(btrim(p_search), '');
    v_dept   TEXT := nullif(btrim(p_department), '');
    v_tier   TEXT := nullif(btrim(p_risk_tier), '');
BEGIN
    IF p_limit IS NULL OR p_limit <= 0 OR p_limit > 500 THEN
        RAISE EXCEPTION 'p_limit must be between 1 and 500 (got %)', p_limit
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_offset IS NULL OR p_offset < 0 THEN
        RAISE EXCEPTION 'p_offset must be >= 0 (got %)', p_offset
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF v_tier IS NOT NULL AND upper(v_tier) NOT IN ('LOW','MEDIUM','HIGH') THEN
        RAISE EXCEPTION 'p_risk_tier must be one of LOW / MEDIUM / HIGH (got %)', p_risk_tier
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    RETURN QUERY
    WITH filtered AS (
        SELECT p.*, count(*) OVER () AS total_count
          FROM investigation.v_people p
         WHERE (v_search IS NULL
                OR p.employee_name ILIKE '%' || v_search || '%'
                OR p.user_id       ILIKE '%' || v_search || '%'
                OR p.email         ILIKE '%' || v_search || '%')
           AND (v_dept IS NULL OR p.department ILIKE v_dept)
           AND (v_tier IS NULL OR p.risk_tier = upper(v_tier))
    )
    SELECT f.user_id, f.employee_name, f.email, f.role, f.department,
           f.business_unit, f.functional_unit, f.supervisor,
           f.first_seen, f.last_seen, f.is_terminated,
           f.risk_score, f.risk_tier, f.ever_insider,
           f.total_count
      FROM filtered f
     ORDER BY f.risk_score DESC NULLS LAST, f.user_id
     LIMIT p_limit OFFSET p_offset;
END;
$$;

-- -----------------------------------------------------------------------------
-- fn_person_profile : one JSONB card for a single employee
--   LDAP + OCEAN + risk + activity counters + last evidence integrity check
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION investigation.fn_person_profile(p_user_id TEXT)
RETURNS JSONB
LANGUAGE plpgsql STABLE
AS $$
DECLARE
    v_user   investigation.users%ROWTYPE;
    v_risk   RECORD;
    v_act    JSONB;
    v_check  JSONB;
BEGIN
    IF p_user_id IS NULL OR btrim(p_user_id) = '' THEN
        RAISE EXCEPTION 'p_user_id is required'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    SELECT * INTO v_user FROM investigation.users WHERE user_id = p_user_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'user % not found', p_user_id
            USING ERRCODE = 'no_data_found';
    END IF;

    SELECT risk_score, risk_tier INTO v_risk
      FROM analytics.v_user_risk WHERE user_id = p_user_id;

    -- activity counters from the normalized event stream
    SELECT jsonb_build_object(
             'total_events',       count(*),
             'first_event',        to_char(min(ts) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
             'last_event',         to_char(max(ts) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
             'after_hours_events', count(*) FILTER (WHERE is_after_hours),
             'external_emails',    count(*) FILTER (WHERE source_type = 'email' AND is_external),
             'by_source', jsonb_build_object(
                 'logon',  count(*) FILTER (WHERE source_type = 'logon'),
                 'device', count(*) FILTER (WHERE source_type = 'device'),
                 'http',   count(*) FILTER (WHERE source_type = 'http'),
                 'email',  count(*) FILTER (WHERE source_type = 'email'),
                 'file',   count(*) FILTER (WHERE source_type = 'file')))
      INTO v_act
      FROM investigation.events
     WHERE user_id = p_user_id;

    -- most recent integrity check on any evidence backing this user's events
    SELECT jsonb_build_object(
             'evidence_file_id', ic.file_id,
             'relative_path',    ef.relative_path,
             'checked_at',       to_char(ic.checked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
             'status',           ic.status::text)
      INTO v_check
      FROM evidence.integrity_checks ic
      JOIN evidence.evidence_files   ef ON ef.id = ic.file_id
     WHERE ic.file_id IN (SELECT DISTINCT evidence_file_id
                            FROM investigation.events
                           WHERE user_id = p_user_id
                             AND evidence_file_id IS NOT NULL)
     ORDER BY ic.checked_at DESC
     LIMIT 1;

    RETURN jsonb_build_object(
        'user_id',       v_user.user_id,
        'employee_name', v_user.employee_name,
        'email',         v_user.email,
        'ldap', jsonb_build_object(
            'role',             v_user.role,
            'department',       v_user.department,
            'business_unit',    v_user.business_unit,
            'functional_unit',  v_user.functional_unit,
            'supervisor',       v_user.supervisor,
            'first_seen',       to_jsonb(v_user.first_seen),
            'last_seen',        to_jsonb(v_user.last_seen),
            'ldap_first_month', to_jsonb(v_user.ldap_first_month),
            'ldap_last_month',  to_jsonb(v_user.ldap_last_month),
            'is_terminated',    v_user.is_terminated),
        'ocean', jsonb_build_object(
            'openness',          v_user.o_score,
            'conscientiousness', v_user.c_score,
            'extraversion',      v_user.e_score,
            'agreeableness',     v_user.a_score,
            'neuroticism',       v_user.n_score),
        'risk', jsonb_build_object(
            'risk_score', v_risk.risk_score,
            'risk_tier',  v_risk.risk_tier),
        'activity',            coalesce(v_act, '{}'::jsonb),
        'last_evidence_check', v_check,          -- null when none
        'ever_insider',        v_user.ever_insider,  -- evaluation / internal only
        'generated_at',        to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'));
END;
$$;

-- -----------------------------------------------------------------------------
-- fn_person_stats : daily feature series (latest build) for charting
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION investigation.fn_person_stats(
    p_user_id TEXT,
    p_from    DATE DEFAULT NULL,
    p_to      DATE DEFAULT NULL)
RETURNS TABLE (
    day                 DATE,
    logon_count         INT,
    after_hours_logons  INT,
    device_connects     INT,
    after_hours_device  INT,
    http_count          INT,
    http_job_search     INT,
    http_cloud_storage  INT,
    http_leak_site      INT,
    email_sent          INT,
    email_external      INT,
    email_attachments   INT,
    file_count          INT,
    file_exe            INT,
    file_archive        INT,
    total_count         BIGINT)
LANGUAGE plpgsql STABLE
AS $$
BEGIN
    IF p_user_id IS NULL OR btrim(p_user_id) = '' THEN
        RAISE EXCEPTION 'p_user_id is required'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_from IS NOT NULL AND p_to IS NOT NULL AND p_from > p_to THEN
        RAISE EXCEPTION 'p_from (%) must be <= p_to (%)', p_from, p_to
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    RETURN QUERY
    SELECT f.day,
           f.logon_count, f.after_hours_logons,
           f.device_connects, f.after_hours_device,
           f.http_count, f.http_job_search, f.http_cloud_storage, f.http_leak_site,
           f.email_sent, f.email_external, f.email_attachments,
           f.file_count, f.file_exe, f.file_archive,
           count(*) OVER () AS total_count
      FROM analytics.v_latest_features f
     WHERE f.user_id = p_user_id
       AND (p_from IS NULL OR f.day >= p_from)
       AND (p_to   IS NULL OR f.day <= p_to)
     ORDER BY f.day;
END;
$$;
