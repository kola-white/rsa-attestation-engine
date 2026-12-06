-- Additive portable issuance state. No authority, accounts, cohort, key or
-- credential is activated by this migration. Apply as the trusted schema owner.
DO $migration$
DECLARE s text:=current_schema(); name text; obj record; acl record; recipients oid[];
BEGIN
 IF s IS NULL OR s IN ('pg_catalog','information_schema') OR s LIKE 'pg_temp%'
 OR to_regprocedure(format('%I.requestor_review_outcomes(uuid,uuid)',s)) IS NULL THEN RAISE EXCEPTION 'trusted schema through 000022 required'; END IF;
 FOREACH name IN ARRAY ARRAY['evt_requests','domain_users','request_case_bindings','request_review_classifications','evidence_issued_credentials'] LOOP
  SELECT * INTO obj FROM pg_class WHERE oid=to_regclass(format('%I.%I',s,name));
  IF NOT FOUND OR obj.relowner<>current_user::regrole OR obj.relrowsecurity OR obj.relforcerowsecurity THEN RAISE EXCEPTION 'trusted owner-controlled issuance schema required'; END IF;
 END LOOP;
 IF to_regclass(format('%I.portable_status_cohort',s)) IS NOT NULL OR to_regprocedure(format('%I.prepare_portable_issuance(uuid,uuid,text,text)',s)) IS NOT NULL THEN RAISE EXCEPTION 'portable lifecycle objects already exist; reconcile, do not rerun'; END IF;
 SELECT array_agg(grantee) INTO recipients FROM aclexplode((SELECT coalesce(proacl,acldefault('f',proowner)) FROM pg_proc WHERE oid=to_regprocedure(format('%I.prepare_bound_issuance(uuid,uuid,text,text)',s)))) WHERE grantee<>current_user::regrole;
 IF recipients IS NULL OR 0=ANY(recipients) THEN RAISE EXCEPTION 'explicit runtime EXECUTE binding required'; END IF;
 EXECUTE format($ddl$
 CREATE TABLE %1$I.portable_holder_challenges(
  challenge_id uuid PRIMARY KEY DEFAULT gen_random_uuid(), request_id uuid NOT NULL REFERENCES %1$I.evt_requests(request_id),
  binding_id uuid NOT NULL REFERENCES %1$I.request_case_bindings(binding_id), subject_id uuid NOT NULL REFERENCES %1$I.domain_users(id),
  nonce text NOT NULL UNIQUE CHECK(nonce ~ '^[A-Za-z0-9_-]{32,128}$'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), expires_at timestamptz NOT NULL,
  consumed_at timestamptz, CHECK(expires_at>created_at AND expires_at<=created_at+interval '5 minutes')
 );
 CREATE TABLE %1$I.portable_holder_bindings(
  request_id uuid PRIMARY KEY REFERENCES %1$I.evt_requests(request_id),
  binding_id uuid NOT NULL REFERENCES %1$I.request_case_bindings(binding_id), subject_id uuid NOT NULL REFERENCES %1$I.domain_users(id),
  challenge_id uuid NOT NULL UNIQUE REFERENCES %1$I.portable_holder_challenges(challenge_id),
  public_jwk jsonb NOT NULL CHECK(jsonb_typeof(public_jwk)='object'),
  proof_sha256 text NOT NULL CHECK(proof_sha256 ~ '^[0-9a-f]{64}$'), confirmed_at timestamptz NOT NULL DEFAULT clock_timestamp()
 );
 CREATE TABLE %1$I.portable_status_cohort(
  singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
  list_uri text NOT NULL UNIQUE CHECK(list_uri ~ '^https://[^?#@ ]+$'),
  established_by text NOT NULL CHECK(established_by<>''), basis_ref text NOT NULL CHECK(basis_ref<>''),
  established_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revision bigint NOT NULL DEFAULT 1 CHECK(revision>0), changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
 );
 CREATE SEQUENCE %1$I.portable_status_index AS bigint MINVALUE 0 MAXVALUE 131071 START 0 NO CYCLE;
 CREATE TABLE %1$I.portable_status_allocations(
  status_index bigint PRIMARY KEY CHECK(status_index BETWEEN 0 AND 131071),
  list_uri text NOT NULL REFERENCES %1$I.portable_status_cohort(list_uri),
  request_id uuid NOT NULL REFERENCES %1$I.evt_requests(request_id), transaction_id bigint NOT NULL,
  credential_id uuid UNIQUE REFERENCES %1$I.evidence_issued_credentials(credential_id),
  state smallint NOT NULL DEFAULT 0 CHECK(state IN (0,1)), allocated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz, revoked_by text, reason text,
  CHECK((state=0 AND revoked_at IS NULL AND revoked_by IS NULL AND reason IS NULL) OR
        (state=1 AND credential_id IS NOT NULL AND revoked_at IS NOT NULL AND coalesce(revoked_by,'')<>'' AND coalesce(reason,'')<>''))
 );
 CREATE FUNCTION %1$I.guard_portable_holder(p_subject uuid,p_request uuid) RETURNS uuid
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE r record; b record;
 BEGIN
  SELECT q.* INTO r FROM %1$I.evt_requests q JOIN %1$I.domain_users u ON u.id=q.candidate_personid
   WHERE q.request_id=p_request AND q.candidate_personid=p_subject AND u.status='active' AND u.role='requestor' FOR UPDATE OF q FOR SHARE OF u;
  IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='P0002'; END IF;
  SELECT * INTO b FROM %1$I.request_case_bindings WHERE request_id=p_request FOR SHARE;
  IF NOT FOUND OR b.revoked_at IS NOT NULL OR b.subject_id<>p_subject OR b.employer_id<>r.employer_id
   OR b.request_version<>r.version::bigint OR b.claim_digest<>encode(sha256(convert_to(r.claim_snapshot::text,'UTF8')),'hex')
   OR r.status::text<>'ATTESTATION_PENDING' OR NOT EXISTS(SELECT 1 FROM %1$I.request_review_classifications WHERE binding_id=b.binding_id AND review_context='AUTHORITATIVE')
   OR EXISTS(SELECT 1 FROM %1$I.evidence_issued_credentials WHERE request_id=p_request) THEN RAISE EXCEPTION 'holder binding ineligible' USING ERRCODE='P0001'; END IF;
  RETURN b.binding_id;
 END $fn$;
 CREATE FUNCTION %1$I.new_portable_holder_challenge(p_subject uuid,p_request uuid,p_nonce text) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE binding uuid; c record; stamp timestamptz:=clock_timestamp();
 BEGIN
  binding:=%1$I.guard_portable_holder(p_subject,p_request);
  IF EXISTS(SELECT 1 FROM %1$I.portable_holder_bindings WHERE request_id=p_request) THEN RAISE EXCEPTION 'holder already bound'; END IF;
  SELECT * INTO c FROM %1$I.portable_holder_challenges WHERE request_id=p_request AND binding_id=binding AND consumed_at IS NULL AND expires_at>clock_timestamp() ORDER BY created_at DESC LIMIT 1;
  IF NOT FOUND THEN
   stamp:=clock_timestamp();
   INSERT INTO %1$I.portable_holder_challenges(request_id,binding_id,subject_id,nonce,created_at,expires_at)
   VALUES(p_request,binding,p_subject,p_nonce,stamp,stamp+interval '5 minutes') RETURNING * INTO c;
  END IF;
  RETURN jsonb_build_object('challengeId',c.challenge_id,'nonce',c.nonce,'issuer','https://cvera.app','expiresAt',c.expires_at);
 END $fn$;
 CREATE FUNCTION %1$I.read_portable_holder_challenge(p_subject uuid,p_request uuid,p_challenge uuid) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE binding uuid; c record;
 BEGIN
  binding:=%1$I.guard_portable_holder(p_subject,p_request);
  SELECT * INTO c FROM %1$I.portable_holder_challenges WHERE challenge_id=p_challenge AND request_id=p_request AND subject_id=p_subject AND binding_id=binding FOR UPDATE;
  IF NOT FOUND OR c.consumed_at IS NOT NULL OR c.expires_at<=clock_timestamp() OR EXISTS(SELECT 1 FROM %1$I.portable_holder_bindings WHERE request_id=p_request) THEN RAISE EXCEPTION 'holder challenge unavailable' USING ERRCODE='P0001'; END IF;
  RETURN jsonb_build_object('nonce',c.nonce,'now',clock_timestamp(),'expiresAt',c.expires_at);
 END $fn$;
 CREATE FUNCTION %1$I.confirm_portable_holder(p_subject uuid,p_request uuid,p_challenge uuid,p_jwk jsonb,p_digest text) RETURNS void
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 BEGIN
  PERFORM %1$I.read_portable_holder_challenge(p_subject,p_request,p_challenge);
  IF jsonb_typeof(p_jwk) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'public JWK required'; END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(p_jwk))<>3 OR p_jwk->>'kty' IS DISTINCT FROM 'RSA' OR p_jwk->>'e' IS DISTINCT FROM 'AQAB'
   OR length(coalesce(p_jwk->>'n','')) NOT BETWEEN 512 AND 1366 OR coalesce(p_jwk->>'n','') !~ '^[A-Za-z0-9_-]+$'
   OR coalesce(p_digest,'') !~ '^[0-9a-f]{64}$' THEN RAISE EXCEPTION 'public holder proof binding required'; END IF;
  INSERT INTO %1$I.portable_holder_bindings(request_id,binding_id,subject_id,challenge_id,public_jwk,proof_sha256)
   SELECT request_id,binding_id,subject_id,challenge_id,p_jwk,p_digest FROM %1$I.portable_holder_challenges WHERE challenge_id=p_challenge;
  UPDATE %1$I.portable_holder_challenges SET consumed_at=clock_timestamp() WHERE challenge_id=p_challenge;
 END $fn$;
 CREATE FUNCTION %1$I.prepare_portable_issuance(p_principal uuid,p_request uuid,p_employer text,p_kid text) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE preparation jsonb; h record; cohort record; idx bigint;
 BEGIN
  preparation:=%1$I.prepare_bound_issuance(p_principal,p_request,p_employer,p_kid);
  SELECT * INTO h FROM %1$I.portable_holder_bindings WHERE request_id=p_request AND binding_id=(preparation->'Context'->>'binding_id')::uuid AND subject_id=(preparation->'Context'->>'subject_id')::uuid FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'confirmed holder key required' USING ERRCODE='P0001'; END IF;
  SELECT * INTO cohort FROM %1$I.portable_status_cohort WHERE singleton FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'portable status publication unconfigured' USING ERRCODE='55000'; END IF;
  idx:=nextval('%1$I.portable_status_index'::regclass);
  INSERT INTO %1$I.portable_status_allocations(status_index,list_uri,request_id,transaction_id) VALUES(idx,cohort.list_uri,p_request,txid_current());
  RETURN preparation||jsonb_build_object('HolderJWK',h.public_jwk,'Status',jsonb_build_object('status_list',jsonb_build_object('idx',idx,'uri',cohort.list_uri)));
 END $fn$;
 CREATE FUNCTION %1$I.protect_portable_state() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 BEGIN
  IF TG_OP='UPDATE' AND TG_TABLE_NAME='portable_holder_challenges' THEN
   IF OLD.consumed_at IS NULL AND NEW.consumed_at IS NOT NULL AND (to_jsonb(NEW)-'consumed_at')=(to_jsonb(OLD)-'consumed_at') THEN RETURN NEW; END IF;
  ELSIF TG_OP='UPDATE' AND TG_TABLE_NAME='portable_status_cohort' THEN
   IF NEW.revision=OLD.revision+1 AND NEW.changed_at>=OLD.changed_at AND (to_jsonb(NEW)-'revision'-'changed_at')=(to_jsonb(OLD)-'revision'-'changed_at') THEN RETURN NEW; END IF;
  ELSIF TG_OP='UPDATE' AND TG_TABLE_NAME='portable_status_allocations' THEN
   IF OLD.credential_id IS NULL AND NEW.credential_id IS NOT NULL AND (to_jsonb(NEW)-'credential_id')=(to_jsonb(OLD)-'credential_id')
    AND EXISTS(SELECT 1 FROM %1$I.evidence_issued_credentials i WHERE i.credential_id=NEW.credential_id AND i.request_id=NEW.request_id AND i.signed_claims->'status'->'status_list'=jsonb_build_object('idx',NEW.status_index,'uri',NEW.list_uri)) THEN RETURN NEW; END IF;
   IF OLD.credential_id IS NOT NULL AND OLD.state=0 AND NEW.state=1 AND (to_jsonb(NEW)-'state'-'revoked_at'-'revoked_by'-'reason')=(to_jsonb(OLD)-'state'-'revoked_at'-'revoked_by'-'reason')
    AND EXISTS(SELECT 1 FROM %1$I.evidence_issued_credentials i WHERE i.credential_id=NEW.credential_id AND i.revoked_at=NEW.revoked_at AND i.revoked_by=NEW.revoked_by AND i.revocation_reason=NEW.reason) THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'immutable portable state' USING ERRCODE='42501';
 END $fn$;
 CREATE FUNCTION %1$I.project_portable_revocation() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 BEGIN
  UPDATE %1$I.portable_status_allocations SET state=1,revoked_at=NEW.revoked_at,revoked_by=NEW.revoked_by,reason=NEW.revocation_reason WHERE credential_id=NEW.credential_id AND state=0;
  IF FOUND THEN UPDATE %1$I.portable_status_cohort SET revision=revision+1,changed_at=clock_timestamp() WHERE singleton; END IF;
  RETURN NEW;
 END $fn$;
 CREATE TRIGGER portable_revocation AFTER UPDATE OF revoked_at ON %1$I.evidence_issued_credentials FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL) EXECUTE FUNCTION %1$I.project_portable_revocation();
 $ddl$,s);
 -- Preserve the guarded implementation as an owner-only helper.
 EXECUTE format('ALTER FUNCTION %I.commit_bound_issuance(uuid,uuid,text,text,text,jsonb) RENAME TO commit_bound_issuance_before_portable',s);
 EXECUTE format($ddl$
 CREATE FUNCTION %1$I.commit_bound_issuance(p_principal uuid,p_request uuid,p_employer text,p_kid text,p_token text,p_claims jsonb) RETURNS void
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE h record; slot record;
 BEGIN
  SELECT * INTO STRICT h FROM %1$I.portable_holder_bindings WHERE request_id=p_request FOR SHARE;
  SELECT * INTO STRICT slot FROM %1$I.portable_status_allocations WHERE request_id=p_request AND transaction_id=txid_current() AND credential_id IS NULL AND status_index=(p_claims->'status'->'status_list'->>'idx')::bigint FOR UPDATE;
  IF p_claims->'cnf' IS DISTINCT FROM jsonb_build_object('jwk',h.public_jwk) OR p_claims->'status' IS DISTINCT FROM jsonb_build_object('status_list',jsonb_build_object('idx',slot.status_index,'uri',slot.list_uri)) THEN RAISE EXCEPTION 'portable binding mismatch'; END IF;
  PERFORM %1$I.commit_bound_issuance_before_portable(p_principal,p_request,p_employer,p_kid,p_token,p_claims);
  UPDATE %1$I.portable_status_allocations SET credential_id=(p_claims->>'jti')::uuid WHERE status_index=slot.status_index;
  UPDATE %1$I.portable_status_cohort SET revision=revision+1,changed_at=clock_timestamp() WHERE singleton;
 END $fn$;
 $ddl$,s);
 FOREACH name IN ARRAY ARRAY['portable_holder_challenges','portable_holder_bindings','portable_status_cohort','portable_status_allocations'] LOOP
  EXECUTE format('CREATE TRIGGER portable_immutable BEFORE UPDATE OR DELETE ON %I.%I FOR EACH ROW EXECUTE FUNCTION %I.protect_portable_state()',s,name,s);
  SELECT * INTO STRICT obj FROM pg_class WHERE oid=to_regclass(format('%I.%I',s,name));
  FOR acl IN SELECT DISTINCT grantee FROM aclexplode(coalesce(obj.relacl,acldefault('r',obj.relowner))) WHERE grantee<>obj.relowner LOOP
   EXECUTE format('REVOKE ALL ON TABLE %I.%I FROM %s',s,name,CASE WHEN acl.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(acl.grantee)) END);
  END LOOP;
 END LOOP;
 FOR obj IN SELECT * FROM pg_proc WHERE pronamespace=to_regnamespace(s) AND proname IN('guard_portable_holder','new_portable_holder_challenge','read_portable_holder_challenge','confirm_portable_holder','prepare_portable_issuance','protect_portable_state','project_portable_revocation','commit_bound_issuance','commit_bound_issuance_before_portable') LOOP
  FOR acl IN SELECT DISTINCT grantee FROM aclexplode(coalesce(obj.proacl,acldefault('f',obj.proowner))) WHERE grantee<>obj.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',obj.oid::regprocedure,CASE WHEN acl.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(acl.grantee)) END);
  END LOOP;
  IF obj.proname IN('new_portable_holder_challenge','read_portable_holder_challenge','confirm_portable_holder','prepare_portable_issuance','commit_bound_issuance') THEN
   FOREACH name IN ARRAY ARRAY(SELECT pg_get_userbyid(x) FROM unnest(recipients) x) LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',obj.oid::regprocedure,name);
   END LOOP;
  END IF;
 END LOOP;
 -- A hostile default ACL must not grant sequence allocation to runtime callers.
 SELECT * INTO STRICT obj FROM pg_class WHERE oid=to_regclass(format('%I.portable_status_index',s));
 FOR acl IN SELECT DISTINCT grantee FROM aclexplode(coalesce(obj.relacl,acldefault('S',obj.relowner))) WHERE grantee<>obj.relowner LOOP
  EXECUTE format('REVOKE ALL ON SEQUENCE %I.portable_status_index FROM %s',s,CASE WHEN acl.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(acl.grantee)) END);
 END LOOP;
END $migration$;
