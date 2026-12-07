-- Owner only, after 000024. Preserved legacy organization assignments are not a
-- substitute for a fresh per-request mandate on the genuine portable path.
DO $migration$
DECLARE s text:=current_schema(); obj record; acl record; spec record; saved jsonb:='{}';
BEGIN
 IF s IS NULL OR s IN ('pg_catalog','information_schema') OR s LIKE 'pg_temp%' OR to_regclass(format('%I.request_issuer_grants',s)) IS NULL THEN RAISE EXCEPTION 'trusted 000024 schema required'; END IF;
 IF to_regprocedure(format('%I.require_scoped_portable_issuer(uuid,uuid,text)',s)) IS NOT NULL THEN RAISE EXCEPTION '000025 already present'; END IF;
 FOR spec IN SELECT * FROM (VALUES ('prepare_portable_issuance','uuid,uuid,text,text'),('commit_bound_issuance','uuid,uuid,text,text,text,jsonb')) v(name,args) LOOP
  SELECT * INTO STRICT obj FROM pg_proc WHERE oid=to_regprocedure(format('%I.%I(%s)',s,spec.name,spec.args));
  IF obj.proowner<>current_user::regrole OR NOT obj.prosecdef THEN RAISE EXCEPTION 'trusted bounded issuer routine required'; END IF;
  saved:=saved||jsonb_build_object(spec.name,coalesce((SELECT jsonb_agg(jsonb_build_object('grantee',grantee,'grantable',is_grantable)) FROM aclexplode(coalesce(obj.proacl,acldefault('f',obj.proowner))) WHERE grantee<>obj.proowner),'[]'::jsonb));
  EXECUTE format('ALTER FUNCTION %I.%I(%s) RENAME TO %I',s,spec.name,spec.args,spec.name||'_before_scoped');
 END LOOP;
 EXECUTE format($ddl$
 CREATE FUNCTION %1$I.require_scoped_portable_issuer(p_principal uuid,p_request uuid,p_employer text) RETURNS void
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 BEGIN
  -- Reuse its established READ COMMITTED/RLS and principal-lock protocol, but
  -- deliberately do not use the legacy organization-wide boolean as approval.
  PERFORM %1$I.check_employer_hr_assignment(p_principal,p_employer);
  IF EXISTS(SELECT 1 FROM pg_class WHERE oid IN (%2$L::regclass,%3$L::regclass) AND (relrowsecurity OR relforcerowsecurity OR relowner<>current_user::regrole)) THEN RAISE EXCEPTION 'unsafe scoped issuer relations' USING ERRCODE='55000'; END IF;
  IF NOT EXISTS(SELECT 1 FROM %1$I.domain_users WHERE id=p_principal AND status='active' AND role='hr_reviewer')
   OR NOT EXISTS(SELECT 1 FROM %1$I.request_issuer_grants g JOIN %1$I.evt_requests r USING(request_id)
    WHERE g.principal_id=p_principal AND g.request_id=p_request AND g.employer_id=p_employer
     AND r.employer_id=p_employer AND r.candidate_personid<>p_principal AND g.revoked_at IS NULL
     AND g.granted_at<=clock_timestamp() AND g.expires_at>clock_timestamp()
     AND g.claim_digest=encode(sha256(convert_to(coalesce(r.claim_snapshot,'{}')::text,'UTF8')),'hex'))
  THEN RAISE EXCEPTION 'not found' USING ERRCODE='P0002'; END IF;
 END $fn$;
 CREATE FUNCTION %1$I.prepare_portable_issuance(p_principal uuid,p_request uuid,p_employer text,p_kid text) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 BEGIN
  PERFORM %1$I.require_scoped_portable_issuer(p_principal,p_request,p_employer);
  RETURN %1$I.prepare_portable_issuance_before_scoped(p_principal,p_request,p_employer,p_kid);
 END $fn$;
 CREATE FUNCTION %1$I.commit_bound_issuance(p_principal uuid,p_request uuid,p_employer text,p_kid text,p_token text,p_claims jsonb) RETURNS void
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 BEGIN
  PERFORM %1$I.require_scoped_portable_issuer(p_principal,p_request,p_employer);
  PERFORM %1$I.commit_bound_issuance_before_scoped(p_principal,p_request,p_employer,p_kid,p_token,p_claims);
 END $fn$;
 $ddl$,s,format('%I.request_issuer_grants',s),format('%I.evt_requests',s));
 FOR obj IN SELECT * FROM pg_proc WHERE pronamespace=s::regnamespace AND proname IN ('require_scoped_portable_issuer','prepare_portable_issuance','commit_bound_issuance','prepare_portable_issuance_before_scoped','commit_bound_issuance_before_scoped') LOOP
  FOR acl IN SELECT DISTINCT grantee FROM aclexplode(coalesce(obj.proacl,acldefault('f',obj.proowner))) WHERE grantee<>obj.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',obj.oid::regprocedure,CASE WHEN acl.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(acl.grantee)) END);
  END LOOP;
  IF saved ? obj.proname THEN
   FOR acl IN SELECT (v->>'grantee')::oid grantee,(v->>'grantable')::boolean grantable FROM jsonb_array_elements(saved->obj.proname) v LOOP
    IF acl.grantee=0 THEN RAISE EXCEPTION 'unexpected PUBLIC issuer routine'; END IF;
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I%s',obj.oid::regprocedure,pg_get_userbyid(acl.grantee),CASE WHEN acl.grantable THEN ' WITH GRANT OPTION' ELSE '' END);
   END LOOP;
  END IF;
 END LOOP;
END $migration$;
