-- Owner only after 000026. No authority, credential or public scope activated.
DO $migration$
DECLARE s text:=current_schema();obj record;acl record;spec record;saved jsonb:='{}';
BEGIN
 IF s IS NULL OR s IN ('pg_catalog','information_schema') OR s LIKE 'pg_temp%'
  OR to_regclass(format('%I.portable_publication_control',s)) IS NULL THEN RAISE EXCEPTION 'trusted 000026 schema required'; END IF;
 IF to_regprocedure(format('%I.portable_issuance_authorization(text)',s)) IS NOT NULL THEN RAISE EXCEPTION '000027 already present'; END IF;
 FOR spec IN SELECT * FROM (VALUES ('prepare_portable_issuance','uuid,uuid,text,text'),('prepare_request_evidence','uuid,uuid,text'),('commit_bound_issuance','uuid,uuid,text,text,text,jsonb')) v(name,args) LOOP
  SELECT * INTO STRICT obj FROM pg_proc WHERE oid=to_regprocedure(format('%I.%I(%s)',s,spec.name,spec.args));
  IF obj.proowner<>current_user::regrole OR NOT obj.prosecdef THEN RAISE EXCEPTION 'trusted bounded issuer routine required'; END IF;
  saved:=saved||jsonb_build_object(spec.name,coalesce((SELECT jsonb_agg(jsonb_build_object('grantee',grantee,'grantable',is_grantable)) FROM aclexplode(coalesce(obj.proacl,acldefault('f',obj.proowner))) WHERE grantee<>obj.proowner),'[]'::jsonb));
  EXECUTE format('ALTER FUNCTION %I.%I(%s) RENAME TO %I',s,spec.name,spec.args,spec.name||'_before_publication');
 END LOOP;
 EXECUTE format($ddl$
 CREATE FUNCTION %1$I.portable_issuance_authorization(p_employer text) RETURNS text
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE selected text;
 BEGIN
  PERFORM %1$I.guard_evidence_issuance();
  IF EXISTS(SELECT 1 FROM pg_class WHERE oid IN ('%1$I.portable_publication_control'::regclass,'%1$I.portable_publication_configs'::regclass) AND (relowner<>current_user::regrole OR relrowsecurity OR relforcerowsecurity)) THEN RAISE EXCEPTION 'unsafe publication configuration' USING ERRCODE='55000'; END IF;
  -- Lock configuration before status allocation, matching publisher lock order.
  SELECT c.authorization_id INTO STRICT selected FROM %1$I.portable_publication_control p
   JOIN %1$I.portable_publication_configs c USING(config_id)
   JOIN %1$I.portable_status_cohort h ON h.list_uri=c.status_uri
   WHERE p.singleton AND c.employer_id=p_employer AND c.issuer_id='https://cvera.app'
    AND c.approved_at<=clock_timestamp() FOR SHARE OF p,c;
  RETURN selected;
 END $fn$;
 CREATE FUNCTION %1$I.prepare_portable_issuance(p_principal uuid,p_request uuid,p_employer text,p_kid text) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE selected text;prepared jsonb;
 BEGIN
  PERFORM %1$I.require_scoped_portable_issuer(p_principal,p_request,p_employer);
  selected:=%1$I.portable_issuance_authorization(p_employer);
  prepared:=%1$I.prepare_portable_issuance_before_publication(p_principal,p_request,p_employer,p_kid);
  RETURN prepared||jsonb_build_object('RequiredAuthorizationID',selected);
 END $fn$;
 CREATE FUNCTION %1$I.prepare_request_evidence(p_principal uuid,p_request uuid,p_employer text) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE prepared jsonb;selected text;
 BEGIN
  prepared:=%1$I.prepare_request_evidence_before_publication(p_principal,p_request,p_employer);
  IF prepared->>'evidenceReady'='true' THEN
   selected:=%1$I.portable_issuance_authorization(p_employer);
   prepared:=prepared||jsonb_build_object('requiredAuthorizationId',selected);
  END IF;
  RETURN prepared;
 END $fn$;
 CREATE FUNCTION %1$I.commit_bound_issuance(p_principal uuid,p_request uuid,p_employer text,p_kid text,p_token text,p_claims jsonb) RETURNS void
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE selected text;claim_grant text;
 BEGIN
  PERFORM %1$I.require_scoped_portable_issuer(p_principal,p_request,p_employer);
  selected:=%1$I.portable_issuance_authorization(p_employer);
  claim_grant:=p_claims->'evidence_binding'->>'authority_grant_id';
  IF claim_grant IS NULL OR left(claim_grant,length(selected)+1)<>selected||':' THEN RAISE EXCEPTION 'selected issuer authority mismatch' USING ERRCODE='23514'; END IF;
  PERFORM %1$I.commit_bound_issuance_before_publication(p_principal,p_request,p_employer,p_kid,p_token,p_claims);
 END $fn$;
 $ddl$,s);
 FOR obj IN SELECT * FROM pg_proc WHERE pronamespace=s::regnamespace AND proname IN ('portable_issuance_authorization','prepare_portable_issuance','prepare_request_evidence','commit_bound_issuance','prepare_portable_issuance_before_publication','prepare_request_evidence_before_publication','commit_bound_issuance_before_publication') LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',obj.oid::regprocedure);
  FOR acl IN SELECT DISTINCT grantee FROM aclexplode(coalesce(obj.proacl,acldefault('f',obj.proowner))) WHERE grantee<>0 AND grantee<>obj.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I CASCADE',obj.oid::regprocedure,pg_get_userbyid(acl.grantee));
  END LOOP;
  IF saved ? obj.proname THEN
   FOR acl IN SELECT * FROM jsonb_to_recordset(saved->obj.proname) AS a(grantee oid,grantable boolean) LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %s %s',obj.oid::regprocedure,CASE WHEN acl.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(acl.grantee)) END,CASE WHEN acl.grantable THEN 'WITH GRANT OPTION' ELSE '' END);
   END LOOP;
  END IF;
 END LOOP;
END $migration$;
