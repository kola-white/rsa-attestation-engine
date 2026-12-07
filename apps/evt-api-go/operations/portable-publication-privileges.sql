-- Trusted schema owner, after 000026. Role/password creation and an approved
-- scope are separate governed operations. This script never activates either.
DO $privileges$
DECLARE s text:=current_schema();r text:=current_setting('cvera.publication_role',true);entry record;fn text;
BEGIN
 IF s IS NULL OR s IN ('pg_catalog','information_schema') OR s LIKE 'pg_temp%' OR to_regclass(format('%I.portable_publications',s)) IS NULL THEN RAISE EXCEPTION 'trusted publication schema required'; END IF;
 SELECT * INTO entry FROM pg_roles WHERE rolname=r;
 IF NOT FOUND OR r=current_user OR entry.rolsuper OR entry.rolcreaterole OR entry.rolcreatedb OR entry.rolbypassrls OR entry.rolinherit OR NOT entry.rolcanlogin OR entry.rolconnlimit<>1
 OR EXISTS(SELECT 1 FROM pg_auth_members WHERE member=entry.oid) THEN RAISE EXCEPTION 'dedicated one-connection non-inheriting publisher required'; END IF;
 IF EXISTS(SELECT 1 FROM pg_class WHERE relnamespace=s::regnamespace AND relname IN ('portable_publication_configs','portable_publication_control','portable_publications','portable_publication_version') AND (relowner<>current_user::regrole OR relrowsecurity OR relforcerowsecurity)) THEN RAISE EXCEPTION 'unsafe publication ownership'; END IF;
 EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I',s,r);
 -- All writable publication state stays behind bounded owner functions. The
 -- existing authority reader is reused; no direct journal/evidence grants.
 FOREACH fn IN ARRAY ARRAY['portable_publication_source()','prepare_portable_publication(bigint,uuid,bigint,bigint,bigint,timestamptz,timestamptz,text,text)','attempt_portable_publication(bigint)','confirm_portable_publication(bigint,text,text)','pending_portable_publication()','portable_publication_destination(bigint)','read_evidence_authority()'] LOOP
  EXECUTE format('GRANT EXECUTE ON FUNCTION %I.%s TO %I',s,fn,r);
 END LOOP;
END $privileges$;
