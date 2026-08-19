-- =============================================================================
--  Digital Forensics Assistant -- master build script
--
--  Runs every schema file in DEPENDENCY ORDER against an existing (empty)
--  database. \ir includes relative to THIS file, so it works from any CWD.
--
--  Order rationale:
--    01 evidence           -> base (evidence_files referenced by 03/04)
--    02 feature_store      -> feature_build_runs referenced by 05
--    03 investigation      -> users referenced by 05/06/07/08/10; events by 09
--    04 extracted_text     -> NLP corpus (references evidence_files)
--    05 model_scores       -> model_runs referenced by 07 and 11   <-- before 07
--    06 risk_scores        -> risk_scores + v_user_risk_daily
--    07 risk_classification-> user_risk + canonical v_user_risk (tier)
--    08 people API         -> v_people + fn_people_* (needs 07 + 02)
--    09 timeline API       -> fn_timeline (needs 03 + 06)
--    10 user network       -> user_links + fn_user_network (needs 03 + 07)
--    11 anomaly API        -> fn_anomaly_* / fn_top_risk_users (needs 05/06/07/02)
--
--  Usage:
--    createdb forensics_db
--    psql -h 127.0.0.1 -U postgres -d forensics_db -f sql/00_run_all.sql
-- =============================================================================

\set ON_ERROR_STOP on
\timing off

\echo '== 01 evidence registry =='
\ir 01_evidence_registry.sql
\echo '== 02 feature store =='
\ir 02_feature_store.sql
\echo '== 03 investigation =='
\ir 03_investigation.sql
\echo '== 04 extracted text =='
\ir 04_extracted_text.sql
\echo '== 05 model scores =='
\ir 05_model_scores.sql
\echo '== 06 risk scores =='
\ir 06_risk_scores.sql
\echo '== 07 risk classification =='
\ir 07_risk_classification.sql
\echo '== 08 people API =='
\ir 08_frontend_people.sql
\echo '== 09 timeline API =='
\ir 09_timeline.sql
\echo '== 10 user network =='
\ir 10_user_network.sql
\echo '== 11 anomaly API =='
\ir 11_anomaly_api.sql
\echo '== 12 data fixes =='
\ir 12_data_fixes.sql

\echo '== build complete =='
