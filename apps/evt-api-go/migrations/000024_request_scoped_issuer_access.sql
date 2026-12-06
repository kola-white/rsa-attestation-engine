-- Trusted owner only, after 000023. No principal, authority or grant is seeded.
-- Application access is separate from the existing issuer-authority journal.
DO $migration$
DECLARE s text:=current_schema(); obj record; acl record; spec record; definition text; needle text; replacement text;
BEGIN
 IF s IS NULL OR s IN ('pg_catalog','information_schema') OR s LIKE 'pg_temp%' THEN RAISE EXCEPTION 'trusted schema required'; END IF;
 IF to_regclass(format('%I.request_issuer_grants',s)) IS NOT NULL THEN RAISE EXCEPTION '000024 already present'; END IF;
 FOR obj IN SELECT * FROM pg_class WHERE oid IN (to_regclass(format('%I.evt_requests',s)),to_regclass(format('%I.portable_holder_bindings',s)),to_regclass(format('%I.domain_users',s))) LOOP
  IF obj.relowner<>current_user::regrole OR obj.relrowsecurity OR obj.relforcerowsecurity THEN RAISE EXCEPTION 'trusted owner-controlled schema required'; END IF;
 END LOOP;
 IF to_regclass(format('%I.portable_holder_bindings',s)) IS NULL THEN RAISE EXCEPTION '000023 required'; END IF;
 EXECUTE format($ddl$
 CREATE TABLE %1$I.request_issuer_grants (
  grant_id uuid PRIMARY KEY,
  principal_id uuid NOT NULL REFERENCES %1$I.domain_users(id) ON DELETE RESTRICT,
  request_id uuid NOT NULL REFERENCES %1$I.evt_requests(request_id) ON DELETE RESTRICT,
  employer_id text NOT NULL REFERENCES %1$I.evt_employer_config(employer_id) ON DELETE RESTRICT,
  claim_digest text NOT NULL CHECK(claim_digest ~ '^[0-9a-f]{64}$'),
  granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NOT NULL CHECK(expires_at>granted_at),
  granted_by text NOT NULL CHECK(btrim(granted_by)<>''),
  basis_ref text NOT NULL CHECK(btrim(basis_ref)<>''),
  revoked_at timestamptz,
  revoked_by text,
  revocation_reason text,
  CHECK((revoked_at IS NULL AND revoked_by IS NULL AND revocation_reason IS NULL) OR
   (revoked_at IS NOT NULL AND revoked_at>=granted_at AND btrim(revoked_by)<>'' AND btrim(revocation_reason)<>'' AND revoked_by IS NOT NULL AND revocation_reason IS NOT NULL))
 );
 CREATE UNIQUE INDEX request_issuer_one_active ON %1$I.request_issuer_grants(principal_id,request_id) WHERE revoked_at IS NULL;
 CREATE FUNCTION %1$I.guard_request_issuer_grant() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE r record; p record;
 BEGIN
  IF TG_OP='DELETE' THEN RAISE EXCEPTION 'issuer grants are retained' USING ERRCODE='23514'; END IF;
  IF TG_OP='UPDATE' THEN
   IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR
    (to_jsonb(NEW)-ARRAY['revoked_at','revoked_by','revocation_reason']) IS DISTINCT FROM
    (to_jsonb(OLD)-ARRAY['revoked_at','revoked_by','revocation_reason']) THEN RAISE EXCEPTION 'only grant revocation permitted' USING ERRCODE='23514'; END IF;
  ELSIF NEW.revoked_at IS NOT NULL THEN RAISE EXCEPTION 'new grant must be active' USING ERRCODE='23514'; END IF;
  -- Same principal lock as organization-wide assignment administration. This
  -- serializes revocation/role changes with authorized issuance transactions.
  SELECT * INTO STRICT p FROM %1$I.lock_employer_hr_principal(NEW.principal_id);
  IF TG_OP='INSERT' THEN
   SELECT * INTO STRICT r FROM %1$I.evt_requests WHERE request_id=NEW.request_id FOR SHARE;
   IF p.status<>'active' OR p.role<>'hr_reviewer' OR r.candidate_personid=NEW.principal_id
    OR r.employer_id<>NEW.employer_id OR r.status::text NOT IN ('SUBMITTED','ATTESTATION_PENDING')
    OR encode(sha256(convert_to(coalesce(r.claim_snapshot,'{}')::text,'UTF8')),'hex')<>NEW.claim_digest
    OR NEW.granted_at>clock_timestamp() OR NEW.expires_at<=clock_timestamp()
   THEN RAISE EXCEPTION 'current scoped issuer mandate required' USING ERRCODE='23514'; END IF;
  END IF;
  RETURN NEW;
 END $fn$;
 CREATE TRIGGER issuer_grant_guard BEFORE INSERT OR UPDATE OR DELETE ON %1$I.request_issuer_grants
 FOR EACH ROW EXECUTE FUNCTION %1$I.guard_request_issuer_grant();
 CREATE FUNCTION %1$I.check_request_issuer_access(p_principal uuid,p_employer text,p_request uuid) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 BEGIN
  -- Existing organization-wide assignments retain their reviewed semantics.
  -- The checker also locks and validates current principal role/status.
  IF %1$I.check_employer_hr_assignment(p_principal,p_employer) THEN
   RETURN EXISTS(SELECT 1 FROM %1$I.evt_requests WHERE request_id=p_request AND employer_id=p_employer AND candidate_personid<>p_principal);
  END IF;
  IF EXISTS(SELECT 1 FROM pg_class WHERE oid IN (%2$L::regclass,%3$L::regclass)
   AND (relrowsecurity OR relforcerowsecurity)) THEN RAISE EXCEPTION 'issuer access RLS requires review' USING ERRCODE='55000'; END IF;
  IF NOT EXISTS(SELECT 1 FROM %1$I.domain_users WHERE id=p_principal AND status='active' AND role='hr_reviewer') THEN RETURN FALSE; END IF;
  RETURN EXISTS(SELECT 1 FROM %1$I.request_issuer_grants g JOIN %1$I.evt_requests r USING(request_id)
   WHERE g.principal_id=p_principal AND g.request_id=p_request AND g.employer_id=p_employer
    AND r.employer_id=g.employer_id AND r.candidate_personid<>p_principal
    AND g.revoked_at IS NULL AND g.granted_at<=clock_timestamp() AND g.expires_at>clock_timestamp()
    AND g.claim_digest=encode(sha256(convert_to(coalesce(r.claim_snapshot,'{}')::text,'UTF8')),'hex'));
 END $fn$;
 -- Owner-operated dispatch only: no adjudication, authority activation, signature
 -- or automatic employer-wide configuration change. A fresh scoped mandate is
 -- required separately; runtime has no EXECUTE permission on this operation.
 CREATE FUNCTION %1$I.dispatch_scoped_request(p_principal uuid,p_request uuid,p_employer text,p_actor text,p_basis text) RETURNS void
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE r record;
 BEGIN
  IF coalesce(btrim(p_actor),'')='' OR coalesce(btrim(p_basis),'')='' THEN RAISE EXCEPTION 'dispatch attribution required' USING ERRCODE='22023'; END IF;
  IF NOT %1$I.check_request_issuer_access(p_principal,p_employer,p_request) THEN RAISE EXCEPTION 'not found' USING ERRCODE='P0002'; END IF;
  SELECT * INTO STRICT r FROM %1$I.evt_requests WHERE request_id=p_request AND employer_id=p_employer FOR UPDATE;
  IF NOT %1$I.check_request_issuer_access(p_principal,p_employer,p_request) OR r.status::text<>'SUBMITTED'
   OR NOT EXISTS(SELECT 1 FROM %1$I.evt_employer_config WHERE employer_id=p_employer AND dispatch_mode='MANUAL')
   OR EXISTS(SELECT 1 FROM %1$I.request_case_bindings WHERE request_id=p_request)
  THEN RAISE EXCEPTION 'manual dispatch not eligible' USING ERRCODE='23514'; END IF;
  UPDATE %1$I.evt_requests SET status='ATTESTATION_PENDING',attestation_dispatched_at=clock_timestamp(),version=version+1 WHERE request_id=p_request;
  INSERT INTO %1$I.evt_request_events(request_id,actor_role,event_type,from_status,to_status,payload)
   VALUES(p_request,'cvera','ATTESTATION_DISPATCHED','SUBMITTED','ATTESTATION_PENDING',
    jsonb_build_object('dispatch_mode','MANUAL','actor',p_actor,'basis_ref',p_basis,'session_user',session_user));
 END $fn$;
 $ddl$,s,format('%I.request_issuer_grants',s),format('%I.evt_requests',s));
 -- Change only the permission predicate in the four existing bounded routines.
 -- Refuse an unexpected implementation rather than weakening any other guard.
 needle:=format('%I.check_employer_hr_assignment(p_principal,p_employer)',s);
 replacement:=format('%I.check_request_issuer_access(p_principal,p_employer,p_request)',s);
 FOR spec IN SELECT * FROM (VALUES
  ('request_requires_evidence_issuance','uuid,uuid,text'),
  ('prepare_request_evidence_before_integrity','uuid,uuid,text'),
  ('guard_claim_review_issuance','uuid,uuid,text'),
  ('prepare_request_evidence','uuid,uuid,text')) v(name,args) LOOP
  SELECT * INTO STRICT obj FROM pg_proc WHERE oid=to_regprocedure(format('%I.%I(%s)',s,spec.name,spec.args));
  IF obj.proowner<>current_user::regrole OR NOT obj.prosecdef THEN RAISE EXCEPTION 'trusted existing routine required'; END IF;
  definition:=pg_get_functiondef(obj.oid);
  IF (length(definition)-length(replace(definition,needle,'')))<>length(needle) THEN RAISE EXCEPTION 'unexpected issuer predicate'; END IF;
  EXECUTE replace(definition,needle,replacement);
 END LOOP;
 -- Strip all inherited defaults. Only trusted operators can manage grants;
 -- runtime receives the same checker EXECUTE recipients as its old checker.
 SELECT * INTO STRICT obj FROM pg_class WHERE oid=to_regclass(format('%I.request_issuer_grants',s));
 FOR acl IN SELECT DISTINCT grantee FROM aclexplode(coalesce(obj.relacl,acldefault('r',obj.relowner))) WHERE grantee<>obj.relowner LOOP
  EXECUTE format('REVOKE ALL ON TABLE %I.request_issuer_grants FROM %s',s,CASE WHEN acl.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(acl.grantee)) END);
 END LOOP;
 FOR obj IN SELECT * FROM pg_proc WHERE pronamespace=s::regnamespace AND proname IN ('guard_request_issuer_grant','check_request_issuer_access','dispatch_scoped_request') LOOP
  FOR acl IN SELECT DISTINCT grantee FROM aclexplode(coalesce(obj.proacl,acldefault('f',obj.proowner))) WHERE grantee<>obj.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',obj.oid::regprocedure,CASE WHEN acl.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(acl.grantee)) END);
  END LOOP;
 END LOOP;
 SELECT * INTO STRICT obj FROM pg_proc WHERE oid=to_regprocedure(format('%I.check_employer_hr_assignment(uuid,text)',s));
 FOR acl IN SELECT grantee,is_grantable FROM aclexplode(coalesce(obj.proacl,acldefault('f',obj.proowner))) WHERE grantee<>obj.proowner AND privilege_type='EXECUTE' LOOP
  IF acl.grantee=0 THEN RAISE EXCEPTION 'unexpected PUBLIC issuer access'; END IF;
  EXECUTE format('GRANT EXECUTE ON FUNCTION %I.check_request_issuer_access(uuid,text,uuid) TO %I%s',s,pg_get_userbyid(acl.grantee),CASE WHEN acl.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END);
 END LOOP;
END $migration$;
