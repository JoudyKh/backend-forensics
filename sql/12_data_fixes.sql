-- =============================================================================
--  Digital Forensics Assistant -- Derived-data fixes (idempotent)
--
--  employee_name arrived empty from the ETL, but CERT r6.2 encodes the full
--  name in the corporate email local part (First.Middle.Last@dtaa.com).
--  The name is needed by v_people, fn_user_network node labels, and the
--  supervisor link matching. This only touches DERIVED data (investigation
--  layer), never evidence.
--
--  Run with:
--    psql -h 127.0.0.1 -U postgres -d forensics_db -f sql/12_data_fixes.sql
-- =============================================================================

UPDATE investigation.users
   SET employee_name = replace(split_part(email, '@', 1), '.', ' ')
 WHERE (employee_name IS NULL OR btrim(employee_name) = '')
   AND email LIKE '%@dtaa.com';
