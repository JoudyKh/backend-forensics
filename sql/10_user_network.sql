-- =============================================================================
--  Digital Forensics Assistant -- User relationship network
--
--    investigation.user_links          : edge list between employees (built in ETL)
--    investigation.fn_rebuild_user_links : optional SQL builder for the edges
--    investigation.fn_user_network     : JSONB {nodes, edges} for a graph library
--
--  Edge sources (per the spec):
--    * supervisor / subordinate : from investigation.users.supervisor, matched
--      against employee_name (or the name derived from the corporate email)
--    * email                    : recipient addresses in extracted_text --
--      investigation.events stores only sender + recipient COUNT in detail,
--      the actual addresses live in the text corpus
--    * shared_pc                : users who logged on to the same PC
--  ('same_department' is a valid type but is intentionally NOT materialised here
--   to avoid O(n^2) cliques; add it in the ETL only if a use case needs it.)
--
--  Depends on: 03_investigation.sql, 07_risk_classification.sql
--
--  Run with:
--    psql -h 127.0.0.1 -U postgres -d forensics_db -f sql/10_user_network.sql
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS investigation;

CREATE TABLE IF NOT EXISTS investigation.user_links (
    src_user   TEXT NOT NULL,
    dst_user   TEXT NOT NULL,
    link_type  TEXT NOT NULL CHECK (link_type IN
                 ('supervisor','subordinate','email','shared_pc','same_department')),
    weight     INTEGER NOT NULL DEFAULT 1,   -- number of messages / shared sessions
    first_ts   TIMESTAMPTZ,
    last_ts    TIMESTAMPTZ,
    PRIMARY KEY (src_user, dst_user, link_type)
);
CREATE INDEX IF NOT EXISTS idx_user_links_src ON investigation.user_links (src_user, link_type);

-- -----------------------------------------------------------------------------
-- fn_rebuild_user_links : (re)build the edge list from the derived tables.
--   Idempotent full rebuild. The Python ETL may replace this, but having it in
--   SQL keeps fn_user_network demonstrable without an external step.
--   p_max_pc_users bounds the shared_pc fan-out (skip shared/kiosk PCs used by
--   many people, which would otherwise create huge cliques).
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION investigation.fn_rebuild_user_links(
    p_max_pc_users INT DEFAULT 4)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    v_count BIGINT;
BEGIN
    TRUNCATE investigation.user_links;

    -- 1) supervisor / subordinate (supervisor column holds the manager's full
    --    name; match employee_name, falling back to the email-derived name)
    INSERT INTO investigation.user_links (src_user, dst_user, link_type, weight)
    SELECT u.user_id, m.user_id, 'supervisor', 1
      FROM investigation.users u
      JOIN investigation.users m
        ON u.supervisor IN (m.employee_name,
                            replace(split_part(m.email, '@', 1), '.', ' '))
     WHERE u.supervisor IS NOT NULL AND m.user_id <> u.user_id
    ON CONFLICT DO NOTHING;

    INSERT INTO investigation.user_links (src_user, dst_user, link_type, weight)
    SELECT m.user_id, u.user_id, 'subordinate', 1
      FROM investigation.users u
      JOIN investigation.users m
        ON u.supervisor IN (m.employee_name,
                            replace(split_part(m.email, '@', 1), '.', ' '))
     WHERE u.supervisor IS NOT NULL AND m.user_id <> u.user_id
    ON CONFLICT DO NOTHING;

    -- 2) email : sender -> internal recipient. Recipient ADDRESSES only exist in
    --    the text corpus (investigation.events keeps just sender + a recipient
    --    count in detail), so build from extracted_text. Weight therefore counts
    --    corpus messages, not all traffic.
    INSERT INTO investigation.user_links (src_user, dst_user, link_type, weight, first_ts, last_ts)
    SELECT t.user_id, r.user_id, 'email', count(*)::int, min(t.ts), max(t.ts)
      FROM investigation.extracted_text t
      CROSS JOIN LATERAL regexp_split_to_table(coalesce(t.object,''), '[;,\s]+') AS addr(a)
      JOIN investigation.users r ON lower(r.email) = lower(btrim(addr.a))
     WHERE t.source_type = 'email'
       AND btrim(addr.a) <> ''
       AND r.user_id <> t.user_id
     GROUP BY t.user_id, r.user_id
    ON CONFLICT (src_user, dst_user, link_type) DO UPDATE
        SET weight   = EXCLUDED.weight,
            first_ts = LEAST(investigation.user_links.first_ts, EXCLUDED.first_ts),
            last_ts  = GREATEST(investigation.user_links.last_ts, EXCLUDED.last_ts);

    -- 3) shared_pc : distinct user pairs who used the same PC (bounded fan-out),
    --    inserted in both directions so the graph is symmetric.
    INSERT INTO investigation.user_links (src_user, dst_user, link_type, weight, first_ts, last_ts)
    SELECT a_user, b_user, 'shared_pc', count(DISTINCT pc)::int, min(first_ts), max(last_ts)
      FROM (
        SELECT e1.user_id AS a_user, e2.user_id AS b_user, e1.pc,
               least(e1.ts, e2.ts) AS first_ts, greatest(e1.ts, e2.ts) AS last_ts
          FROM investigation.events e1
          JOIN investigation.events e2
            ON e1.pc = e2.pc AND e1.user_id <> e2.user_id
         WHERE e1.source_type = 'logon' AND e2.source_type = 'logon'
           AND e1.pc IS NOT NULL
           AND e1.pc IN (
               SELECT pc FROM investigation.events
                WHERE source_type = 'logon' AND pc IS NOT NULL
                GROUP BY pc
               HAVING count(DISTINCT user_id) <= p_max_pc_users)
      ) pairs
     GROUP BY a_user, b_user
    ON CONFLICT (src_user, dst_user, link_type) DO UPDATE
        SET weight   = EXCLUDED.weight,
            first_ts = LEAST(investigation.user_links.first_ts, EXCLUDED.first_ts),
            last_ts  = GREATEST(investigation.user_links.last_ts, EXCLUDED.last_ts);

    SELECT count(*) INTO v_count FROM investigation.user_links;
    RETURN v_count;
END;
$$;

-- -----------------------------------------------------------------------------
-- fn_user_network : BFS out from a user up to p_depth, as a graph-ready JSONB
--   { "nodes":[{id,name,role,risk_tier}], "edges":[{source,target,type,weight}] }
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION investigation.fn_user_network(
    p_user_id    TEXT,
    p_depth      INT    DEFAULT 1,
    p_link_types TEXT[] DEFAULT NULL)
RETURNS JSONB
LANGUAGE plpgsql STABLE
AS $$
DECLARE
    v_result JSONB;
BEGIN
    IF p_user_id IS NULL OR btrim(p_user_id) = '' THEN
        RAISE EXCEPTION 'p_user_id is required'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_depth IS NULL OR p_depth < 0 OR p_depth > 4 THEN
        RAISE EXCEPTION 'p_depth must be between 0 and 4 (got %)', p_depth
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM investigation.users WHERE user_id = p_user_id) THEN
        RAISE EXCEPTION 'user % not found', p_user_id
            USING ERRCODE = 'no_data_found';
    END IF;

    WITH RECURSIVE nbrs (user_id, depth) AS (
        SELECT p_user_id, 0
        UNION
        SELECT l.dst_user, n.depth + 1
          FROM nbrs n
          JOIN investigation.user_links l ON l.src_user = n.user_id
         WHERE n.depth < p_depth
           AND (p_link_types IS NULL OR l.link_type = ANY (p_link_types))
    ),
    node_ids AS (
        SELECT DISTINCT user_id FROM nbrs
    ),
    node_arr AS (
        SELECT coalesce(jsonb_agg(
                   jsonb_build_object(
                       'id',        u.user_id,
                       'name',      u.employee_name,
                       'role',      u.role,
                       'risk_tier', r.risk_tier)
                   ORDER BY u.user_id), '[]'::jsonb) AS arr
          FROM node_ids ni
          JOIN investigation.users u ON u.user_id = ni.user_id
          LEFT JOIN analytics.v_user_risk r ON r.user_id = u.user_id
    ),
    edge_arr AS (
        SELECT coalesce(jsonb_agg(DISTINCT
                   jsonb_build_object(
                       'source', l.src_user,
                       'target', l.dst_user,
                       'type',   l.link_type,
                       'weight', l.weight)), '[]'::jsonb) AS arr
          FROM investigation.user_links l
         WHERE l.src_user IN (SELECT user_id FROM node_ids)
           AND l.dst_user IN (SELECT user_id FROM node_ids)
           AND (p_link_types IS NULL OR l.link_type = ANY (p_link_types))
    )
    SELECT jsonb_build_object(
               'root',  p_user_id,
               'depth', p_depth,
               'nodes', (SELECT arr FROM node_arr),
               'edges', (SELECT arr FROM edge_arr))
      INTO v_result;

    RETURN v_result;
END;
$$;
