-- Trusted owner, after 000027. No grant, credential, authority or public scope
-- is activated. Lifecycle operations remain owner-only; no HTTP/runtime grants.
DO $migration$
DECLARE s text:=current_schema();obj record;acl record;name text;saved jsonb:='{}';spec record;
 names text[]:=ARRAY['portable_credential_registry','portable_lifecycle_grants','portable_lifecycle_receipts'];
BEGIN
 IF s IS NULL OR s IN ('pg_catalog','information_schema') OR s LIKE 'pg_temp%'
  OR to_regprocedure(format('%I.portable_issuance_authorization(text)',s)) IS NULL THEN RAISE EXCEPTION 'trusted 000027 schema required'; END IF;
 IF to_regclass(format('%I.portable_credential_registry',s)) IS NOT NULL THEN RAISE EXCEPTION '000028 already present'; END IF;
 FOR obj IN SELECT * FROM pg_class WHERE oid IN (to_regclass(format('%I.evidence_issued_credentials',s)),to_regclass(format('%I.portable_status_allocations',s)),to_regclass(format('%I.portable_status_cohort',s))) LOOP
  IF obj.relowner<>current_user::regrole OR obj.relrowsecurity OR obj.relforcerowsecurity THEN RAISE EXCEPTION 'trusted lifecycle source required'; END IF;
 END LOOP;
 FOR spec IN SELECT * FROM (VALUES ('resolve_bound_credential','text'),('revoke_bound_credential','uuid,text,text'),('portable_publication_source','')) v(name,args) LOOP
  SELECT * INTO STRICT obj FROM pg_proc WHERE oid=to_regprocedure(format('%I.%I(%s)',s,spec.name,spec.args));
  IF obj.proowner<>current_user::regrole OR NOT obj.prosecdef THEN RAISE EXCEPTION 'trusted source routine required'; END IF;
  saved:=saved||jsonb_build_object(spec.name,coalesce((SELECT jsonb_agg(jsonb_build_object('grantee',grantee,'grantable',is_grantable)) FROM aclexplode(coalesce(obj.proacl,acldefault('f',obj.proowner))) WHERE grantee<>obj.proowner),'[]'::jsonb));
  EXECUTE format('ALTER FUNCTION %I.%I(%s) RENAME TO %I',s,spec.name,spec.args,spec.name||'_before_lifecycle');
 END LOOP;
 EXECUTE format($ddl$
 CREATE TABLE %1$I.portable_credential_registry(
  credential_id uuid PRIMARY KEY,root_id uuid NOT NULL REFERENCES %1$I.evidence_issued_credentials(credential_id),
  request_id uuid NOT NULL REFERENCES %1$I.evt_requests(request_id),
  token_sha256 text NOT NULL UNIQUE CHECK(token_sha256 ~ '^[0-9a-f]{64}$'),
  source text NOT NULL CHECK(source IN ('ORIGINAL','LIFECYCLE')),
  CHECK((source='ORIGINAL')=(credential_id=root_id))
 );
 INSERT INTO %1$I.portable_credential_registry SELECT credential_id,credential_id,request_id,token_sha256,'ORIGINAL' FROM %1$I.evidence_issued_credentials;
 CREATE TABLE %1$I.portable_lifecycle_grants(
  grant_id uuid PRIMARY KEY,operation_id uuid NOT NULL UNIQUE,
  parent_id uuid NOT NULL REFERENCES %1$I.portable_credential_registry(credential_id),
  action text NOT NULL CHECK(action IN ('RENEW','SUPERSEDE')),
  actor text NOT NULL CHECK(btrim(actor)<>''),authorization_id text NOT NULL CHECK(btrim(authorization_id)<>''),
  claim_digest text NOT NULL CHECK(claim_digest ~ '^[0-9a-f]{64}$'),manifest_digest text NOT NULL CHECK(manifest_digest ~ '^[0-9a-f]{64}$'),
  technical_mandate_ref text NOT NULL CHECK(btrim(technical_mandate_ref)<>''),
  holder_consent_ref text NOT NULL CHECK(btrim(holder_consent_ref)<>''),
  established_by text NOT NULL CHECK(btrim(established_by)<>''),established_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  valid_from timestamptz NOT NULL,valid_until timestamptz NOT NULL,
  revoked_at timestamptz,revoked_by text,revocation_reason text,
  CHECK(valid_until>valid_from AND valid_until<=valid_from+interval '7 days'),
  CHECK((revoked_at IS NULL AND revoked_by IS NULL AND revocation_reason IS NULL) OR
   (revoked_at IS NOT NULL AND btrim(coalesce(revoked_by,''))<>'' AND btrim(coalesce(revocation_reason,''))<>''))
 );
 CREATE TABLE %1$I.portable_lifecycle_receipts(
  credential_id uuid PRIMARY KEY REFERENCES %1$I.portable_credential_registry(credential_id),
  root_id uuid NOT NULL REFERENCES %1$I.evidence_issued_credentials(credential_id),
  parent_id uuid NOT NULL UNIQUE REFERENCES %1$I.portable_credential_registry(credential_id),
  operation_id uuid NOT NULL UNIQUE,grant_id uuid NOT NULL UNIQUE REFERENCES %1$I.portable_lifecycle_grants(grant_id),
  action text NOT NULL CHECK(action IN ('RENEW','SUPERSEDE')),actor text NOT NULL CHECK(btrim(actor)<>''),
  request_id uuid NOT NULL REFERENCES %1$I.evt_requests(request_id),
  issuer_id text NOT NULL,kid text NOT NULL,FOREIGN KEY(issuer_id,kid) REFERENCES %1$I.evidence_issuer_credentials(issuer_id,kid),
  signed_token text NOT NULL CHECK(length(signed_token) BETWEEN 1 AND 1048576 AND right(signed_token,1)='~'),
  token_sha256 text NOT NULL UNIQUE CHECK(token_sha256=encode(sha256(convert_to(signed_token,'UTF8')),'hex')),
  signed_claims jsonb NOT NULL,claim_snapshot_text text NOT NULL,manifest_text text NOT NULL,
  original_adjudicated_at timestamptz NOT NULL,committed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz,revoked_by text,revocation_reason text,
  CHECK(credential_id<>parent_id AND credential_id<>root_id),
  CHECK((revoked_at IS NULL AND revoked_by IS NULL AND revocation_reason IS NULL) OR
   (revoked_at IS NOT NULL AND btrim(coalesce(revoked_by,''))<>'' AND btrim(coalesce(revocation_reason,''))<>''))
 );
 CREATE FUNCTION %1$I.guard_portable_lifecycle() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 BEGIN
  PERFORM %1$I.guard_evidence_issuance();
  IF (SELECT count(*) FROM pg_class WHERE relnamespace='%1$I'::regnamespace AND relname IN ('portable_credential_registry','portable_lifecycle_grants','portable_lifecycle_receipts','portable_status_allocations','portable_status_cohort') AND relowner=current_user::regrole AND NOT relrowsecurity AND NOT relforcerowsecurity)<>5 THEN RAISE EXCEPTION 'unsafe lifecycle source' USING ERRCODE='55000'; END IF;
 END $fn$;
 CREATE FUNCTION %1$I.protect_portable_registry() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 BEGIN RAISE EXCEPTION 'immutable credential registry' USING ERRCODE='42501'; END $fn$;
 CREATE TRIGGER registry_immutable BEFORE UPDATE OR DELETE ON %1$I.portable_credential_registry FOR EACH ROW EXECUTE FUNCTION %1$I.protect_portable_registry();
 CREATE TRIGGER lifecycle_immutable BEFORE UPDATE OR DELETE ON %1$I.portable_lifecycle_receipts FOR EACH ROW EXECUTE FUNCTION %1$I.protect_evidence_issuance();
 CREATE TRIGGER lifecycle_grant_immutable BEFORE UPDATE OR DELETE ON %1$I.portable_lifecycle_grants FOR EACH ROW EXECUTE FUNCTION %1$I.protect_evidence_issuance();
 CREATE FUNCTION %1$I.register_original_portable_credential() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 BEGIN
  INSERT INTO %1$I.portable_credential_registry VALUES(NEW.credential_id,NEW.credential_id,NEW.request_id,NEW.token_sha256,'ORIGINAL');RETURN NEW;
 END $fn$;
 CREATE TRIGGER original_registry AFTER INSERT ON %1$I.evidence_issued_credentials FOR EACH ROW EXECUTE FUNCTION %1$I.register_original_portable_credential();
 $ddl$,s);
 -- Preserve the one-original-per-request constraint; only the status FK moves
 -- to the immutable shared ID/digest registry. Historical rows are untouched.
 SELECT * INTO STRICT obj FROM pg_constraint WHERE conrelid=to_regclass(format('%I.portable_status_allocations',s)) AND contype='f' AND confrelid=to_regclass(format('%I.evidence_issued_credentials',s));
 EXECUTE format('ALTER TABLE %I.portable_status_allocations DROP CONSTRAINT %I',s,obj.conname);
 EXECUTE format('ALTER TABLE %I.portable_status_allocations ADD CONSTRAINT portable_status_registered_credential FOREIGN KEY(credential_id) REFERENCES %I.portable_credential_registry(credential_id)',s,s);
 EXECUTE format($ddl$
 CREATE OR REPLACE FUNCTION %1$I.protect_portable_state() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 BEGIN
  IF TG_OP='UPDATE' AND TG_TABLE_NAME='portable_holder_challenges' THEN
   IF OLD.consumed_at IS NULL AND NEW.consumed_at IS NOT NULL AND (to_jsonb(NEW)-'consumed_at')=(to_jsonb(OLD)-'consumed_at') THEN RETURN NEW; END IF;
  ELSIF TG_OP='UPDATE' AND TG_TABLE_NAME='portable_status_cohort' THEN
   IF NEW.revision=OLD.revision+1 AND NEW.changed_at>=OLD.changed_at AND (to_jsonb(NEW)-'revision'-'changed_at')=(to_jsonb(OLD)-'revision'-'changed_at') THEN RETURN NEW; END IF;
  ELSIF TG_OP='UPDATE' AND TG_TABLE_NAME='portable_status_allocations' THEN
   IF OLD.credential_id IS NULL AND NEW.credential_id IS NOT NULL AND (to_jsonb(NEW)-'credential_id')=(to_jsonb(OLD)-'credential_id') AND EXISTS(
    SELECT 1 FROM (SELECT credential_id,request_id,signed_claims FROM %1$I.evidence_issued_credentials UNION ALL SELECT credential_id,request_id,signed_claims FROM %1$I.portable_lifecycle_receipts) i
    WHERE i.credential_id=NEW.credential_id AND i.request_id=NEW.request_id AND i.signed_claims->'status'->'status_list'=jsonb_build_object('idx',NEW.status_index,'uri',NEW.list_uri)) THEN RETURN NEW; END IF;
   IF OLD.credential_id IS NOT NULL AND OLD.state=0 AND NEW.state=1 AND (to_jsonb(NEW)-'state'-'revoked_at'-'revoked_by'-'reason')=(to_jsonb(OLD)-'state'-'revoked_at'-'revoked_by'-'reason') AND EXISTS(
    SELECT 1 FROM (SELECT credential_id,revoked_at,revoked_by,revocation_reason FROM %1$I.evidence_issued_credentials UNION ALL SELECT credential_id,revoked_at,revoked_by,revocation_reason FROM %1$I.portable_lifecycle_receipts) i
    WHERE i.credential_id=NEW.credential_id AND i.revoked_at=NEW.revoked_at AND i.revoked_by=NEW.revoked_by AND i.revocation_reason=NEW.reason) THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'immutable portable state' USING ERRCODE='42501';
 END $fn$;
 CREATE TRIGGER lifecycle_status_revocation AFTER UPDATE OF revoked_at ON %1$I.portable_lifecycle_receipts FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL) EXECUTE FUNCTION %1$I.project_portable_revocation();
 CREATE FUNCTION %1$I.resolve_bound_credential(p_digest text) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE reg record;root record;child record;k record;slot record;result jsonb;review_time timestamptz;known boolean;root_known boolean:=true;
 BEGIN
  PERFORM %1$I.guard_portable_lifecycle();
  SELECT * INTO STRICT reg FROM %1$I.portable_credential_registry WHERE token_sha256=p_digest;
  SELECT * INTO STRICT root FROM %1$I.evidence_issued_credentials WHERE credential_id=reg.root_id;
  result:=%1$I.resolve_bound_credential_before_lifecycle(root.token_sha256);
  SELECT max(er.reviewed_at) INTO review_time FROM jsonb_array_elements(root.manifest_text::jsonb->'evidence') e
   JOIN %1$I.evidence_reviews er ON er.review_id=(e->>'reviewId')::uuid
   WHERE er.decision='APPROVED';
  result:=result||jsonb_build_object('OriginalAdjudicatedAt',review_time);
  IF result->'Claims' ? 'status' THEN
   SELECT * INTO slot FROM %1$I.portable_status_allocations WHERE credential_id=reg.root_id FOR SHARE;
   root_known:=FOUND;
   root_known:=root_known AND slot.request_id=reg.request_id AND result->'Claims'->'status'->'status_list'=jsonb_build_object('idx',slot.status_index,'uri',slot.list_uri)
    AND ((result->>'ClaimRevoked')::boolean)=(slot.state=1);
  END IF;
  IF reg.source='LIFECYCLE' THEN
   SELECT * INTO STRICT child FROM %1$I.portable_lifecycle_receipts WHERE credential_id=reg.credential_id FOR SHARE;
   SELECT * INTO STRICT k FROM %1$I.evidence_issuer_credentials WHERE issuer_id=child.issuer_id AND kid=child.kid FOR SHARE;
   result:=result||jsonb_build_object('Claims',child.signed_claims,'TokenDigest',child.token_sha256,
    'BindingValid',coalesce((result->>'BindingValid')::boolean,false) AND child.root_id=reg.root_id AND child.request_id=reg.request_id
     AND child.claim_snapshot_text=root.claim_snapshot_text AND child.manifest_text=root.manifest_text
     AND child.original_adjudicated_at IS NOT DISTINCT FROM review_time,
    'ClaimRevoked',coalesce((result->>'ClaimRevoked')::boolean,true) OR child.revoked_at IS NOT NULL,
    'Key',jsonb_build_object('Issuer',k.issuer_id,'KID',k.kid,'Fingerprint',k.spki_sha256,'PublicPEM',k.public_key_pem,'ValidFrom',k.valid_from,'ValidUntil',k.valid_until,'Revoked',k.revoked_at IS NOT NULL));
  END IF;
  IF result->'Claims' ? 'status' THEN
   SELECT * INTO slot FROM %1$I.portable_status_allocations WHERE credential_id=reg.credential_id FOR SHARE;
   known:=FOUND;
   known:=known AND slot.request_id=reg.request_id AND result->'Claims'->'status'->'status_list'=jsonb_build_object('idx',slot.status_index,'uri',slot.list_uri)
    AND ((result->>'ClaimRevoked')::boolean)=(slot.state=1);
   result:=result||jsonb_build_object('KnownStatus',coalesce(known AND root_known,false));
  END IF;
  RETURN result;
 END $fn$;
 CREATE FUNCTION %1$I.reconcile_portable_lifecycle(p_operation uuid,p_grant uuid,p_parent uuid,p_action text,p_actor text) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE receipt record;
 BEGIN
  PERFORM %1$I.guard_portable_lifecycle();
  IF p_operation IS NULL THEN RAISE EXCEPTION 'operation required' USING ERRCODE='22023'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('%1$I.portable-lifecycle:'||p_operation::text,0));
  SELECT * INTO receipt FROM %1$I.portable_lifecycle_receipts WHERE operation_id=p_operation;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF receipt.grant_id IS DISTINCT FROM p_grant OR receipt.parent_id IS DISTINCT FROM p_parent OR receipt.action IS DISTINCT FROM p_action OR receipt.actor IS DISTINCT FROM p_actor THEN RAISE EXCEPTION 'operation identity mismatch' USING ERRCODE='23514'; END IF;
  RETURN jsonb_build_object('credentialId',receipt.credential_id,'credential',receipt.signed_token,'mediaType','application/dc+sd-jwt','policy','employment.authoritative/manual-evidence-pilot/v1','scanPolicy','MANUAL_REVIEW_PILOT_V1');
 END $fn$;
 CREATE FUNCTION %1$I.portable_lifecycle_context(p_operation uuid,p_grant uuid,p_parent uuid,p_action text,p_actor text,p_kid text) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE reg record;root record;g record;selected text;facts jsonb;key jsonb;cohort record;stamp timestamptz;h record;lifetime integer;
 BEGIN
  PERFORM %1$I.guard_portable_lifecycle();
  IF p_operation IS NULL OR p_grant IS NULL OR p_parent IS NULL OR p_action IS NULL OR p_action NOT IN ('RENEW','SUPERSEDE') OR btrim(coalesce(p_actor,''))='' THEN RAISE EXCEPTION 'bounded operation required' USING ERRCODE='22023'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('%1$I.portable-lifecycle:'||p_operation::text,0));
  SELECT * INTO STRICT reg FROM %1$I.portable_credential_registry WHERE credential_id=p_parent;
  SELECT * INTO STRICT root FROM %1$I.evidence_issued_credentials WHERE credential_id=reg.root_id;
  selected:=%1$I.portable_issuance_authorization(root.signed_claims->'evidence_binding'->>'employer_id');
  -- Same order as publication: selected configuration, cohort, credential/key.
  SELECT * INTO STRICT cohort FROM %1$I.portable_status_cohort WHERE singleton FOR UPDATE;
  facts:=%1$I.resolve_bound_credential(reg.token_sha256);
  SELECT * INTO STRICT g FROM %1$I.portable_lifecycle_grants WHERE grant_id=p_grant FOR SHARE;
  stamp:=clock_timestamp();
  IF g.operation_id<>p_operation OR g.parent_id<>p_parent OR g.action<>p_action OR g.actor<>p_actor OR g.authorization_id<>selected
   OR g.claim_digest<>facts->'Claims'->'evidence_binding'->>'snapshot_sha256' OR g.manifest_digest<>facts->'Claims'->'evidence_binding'->>'manifest_sha256'
   OR g.revoked_at IS NOT NULL OR g.established_at>stamp OR stamp<g.valid_from OR stamp>=g.valid_until
   OR coalesce((facts->>'BindingValid')::boolean,false) IS NOT TRUE OR coalesce((facts->>'KnownStatus')::boolean,false) IS NOT TRUE OR coalesce((facts->>'ClaimRevoked')::boolean,true)
   OR facts->>'OriginalAdjudicatedAt' IS NULL OR (facts->>'OriginalAdjudicatedAt')::timestamptz>to_timestamp((root.signed_claims->>'iat')::double precision)+interval '1 second'
   OR NOT EXISTS(SELECT 1 FROM %1$I.request_review_classifications WHERE binding_id=root.binding_id AND review_context='AUTHORITATIVE')
   OR EXISTS(SELECT 1 FROM %1$I.portable_lifecycle_receipts WHERE parent_id=p_parent OR operation_id=p_operation)
  THEN RAISE EXCEPTION 'lifecycle prerequisites not satisfied' USING ERRCODE='23514'; END IF;
  -- A root withdrawal disqualifies its complete lineage. Dedicated supersession
  -- therefore operates on a derived artifact and preserves the primary receipt.
  IF p_action='SUPERSEDE' AND reg.source='ORIGINAL' THEN RAISE EXCEPTION 'supersede a dedicated derived credential, preserve primary attestation' USING ERRCODE='23514'; END IF;
  SELECT * INTO STRICT h FROM %1$I.portable_holder_bindings WHERE request_id=root.request_id AND binding_id=root.binding_id FOR SHARE;
  IF facts->'Claims'->'cnf' IS DISTINCT FROM jsonb_build_object('jwk',h.public_jwk) OR facts->'Claims'->'status'->'status_list'->>'uri' IS DISTINCT FROM cohort.list_uri THEN RAISE EXCEPTION 'portable parent required' USING ERRCODE='23514'; END IF;
  key:=%1$I.active_evidence_signing_credential(p_kid);
  IF key IS NULL THEN RAISE EXCEPTION 'current signer unavailable' USING ERRCODE='55000'; END IF;
  SELECT claim_lifetime_seconds INTO STRICT lifetime FROM %1$I.evidence_issuer_credentials WHERE issuer_id='https://cvera.app' AND kid=p_kid;
  RETURN jsonb_build_object('RequiredAuthorizationID',selected,'ParentDigest',reg.token_sha256,'RootID',reg.root_id,'ParentFacts',facts,
   'Context',facts->'Claims'->'evidence_binding','Snapshot',facts->>'Snapshot','Manifest',facts->>'Manifest','Key',key,'HolderJWK',h.public_jwk,
   'Now',stamp,'ExpiresAt',least((key->>'ValidUntil')::timestamptz,stamp+make_interval(secs=>lifetime)),'StatusURI',cohort.list_uri);
 END $fn$;
 CREATE FUNCTION %1$I.prepare_portable_lifecycle(p_operation uuid,p_grant uuid,p_parent uuid,p_action text,p_actor text,p_kid text) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE prepared jsonb;idx bigint;
 BEGIN
  prepared:=%1$I.portable_lifecycle_context(p_operation,p_grant,p_parent,p_action,p_actor,p_kid);
  idx:=nextval('%1$I.portable_status_index'::regclass);
  IF idx<=(SELECT coalesce(max(status_index),-1) FROM %1$I.portable_status_allocations) OR idx<=(SELECT coalesce(max(status_index_floor),-1) FROM %1$I.portable_publications) THEN RAISE EXCEPTION 'status counter rollback' USING ERRCODE='55000'; END IF;
  INSERT INTO %1$I.portable_status_allocations(status_index,list_uri,request_id,transaction_id) VALUES(idx,prepared->>'StatusURI',(prepared->'Context'->>'request_id')::uuid,txid_current());
  RETURN prepared||jsonb_build_object('Status',jsonb_build_object('status_list',jsonb_build_object('idx',idx,'uri',prepared->>'StatusURI')));
 END $fn$;
 CREATE FUNCTION %1$I.commit_portable_lifecycle(p_operation uuid,p_grant uuid,p_parent uuid,p_action text,p_actor text,p_kid text,p_token text,p_claims jsonb) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE prepared jsonb;parent jsonb;slot record;review_time timestamptz;selected text;grant_identity text;position bigint;permitted text[]:=ARRAY['jti','iat','nbf','exp','credential_spki_sha256','evidence_binding','status','cvera_lifecycle'];
 BEGIN
  prepared:=%1$I.portable_lifecycle_context(p_operation,p_grant,p_parent,p_action,p_actor,p_kid);
  parent:=prepared->'ParentFacts'->'Claims';review_time:=(prepared->'ParentFacts'->>'OriginalAdjudicatedAt')::timestamptz;
  SELECT * INTO STRICT slot FROM %1$I.portable_status_allocations WHERE request_id=(prepared->'Context'->>'request_id')::uuid AND transaction_id=txid_current() AND credential_id IS NULL AND status_index=(p_claims->'status'->'status_list'->>'idx')::bigint FOR UPDATE;
  selected:=prepared->>'RequiredAuthorizationID';grant_identity:=p_claims->'evidence_binding'->>'authority_grant_id';
  SELECT committed_position INTO STRICT position FROM %1$I.authority_recording_boundary WHERE singleton FOR SHARE;
  IF p_claims IS NULL OR p_claims-'jti' IS NULL OR (p_claims-permitted) IS DISTINCT FROM (parent-permitted)
   OR ((p_claims->'evidence_binding')-'authority_grant_id'-'authority_recording_position') IS DISTINCT FROM ((parent->'evidence_binding')-'authority_grant_id'-'authority_recording_position')
   OR grant_identity IS NULL OR left(grant_identity,length(selected)+1)<>selected||':' OR (p_claims->'evidence_binding'->>'authority_recording_position')::bigint IS DISTINCT FROM position
   OR p_claims->>'credential_spki_sha256' IS DISTINCT FROM prepared->'Key'->>'Fingerprint'
   OR p_claims->'cnf' IS DISTINCT FROM jsonb_build_object('jwk',prepared->'HolderJWK')
   OR p_claims->'status' IS DISTINCT FROM jsonb_build_object('status_list',jsonb_build_object('idx',slot.status_index,'uri',slot.list_uri))
   OR slot.list_uri<>prepared->>'StatusURI' OR p_claims->'status' IS NOT DISTINCT FROM parent->'status'
   OR p_claims->'cvera_lifecycle' IS DISTINCT FROM jsonb_build_object('action',p_action,'parent_id',p_parent,'root_id',prepared->>'RootID','parent_sha256',prepared->>'ParentDigest','original_adjudicated_at',floor(extract(epoch FROM review_time)))
   OR coalesce((p_claims->>'iat')::numeric,0)<floor(extract(epoch FROM transaction_timestamp()))
   OR (p_claims->>'iat')::numeric>extract(epoch FROM clock_timestamp()) OR p_claims->>'nbf' IS DISTINCT FROM p_claims->>'iat'
   OR coalesce((p_claims->>'exp')::numeric,0)<=extract(epoch FROM clock_timestamp()) OR (p_claims->>'exp')::numeric>extract(epoch FROM (prepared->>'ExpiresAt')::timestamptz)
   OR p_token IS NULL OR length(p_token)>1048576 OR right(p_token,1)<>'~'
  THEN RAISE EXCEPTION 'lifecycle commitment mismatch' USING ERRCODE='23514'; END IF;
  INSERT INTO %1$I.portable_credential_registry VALUES((p_claims->>'jti')::uuid,(prepared->>'RootID')::uuid,(prepared->'Context'->>'request_id')::uuid,encode(sha256(convert_to(p_token,'UTF8')),'hex'),'LIFECYCLE');
  INSERT INTO %1$I.portable_lifecycle_receipts(credential_id,root_id,parent_id,operation_id,grant_id,action,actor,request_id,issuer_id,kid,signed_token,token_sha256,signed_claims,claim_snapshot_text,manifest_text,original_adjudicated_at)
   VALUES((p_claims->>'jti')::uuid,(prepared->>'RootID')::uuid,p_parent,p_operation,p_grant,p_action,p_actor,(prepared->'Context'->>'request_id')::uuid,'https://cvera.app',p_kid,p_token,encode(sha256(convert_to(p_token,'UTF8')),'hex'),p_claims,prepared->>'Snapshot',prepared->>'Manifest',review_time);
  UPDATE %1$I.portable_status_allocations SET credential_id=(p_claims->>'jti')::uuid WHERE status_index=slot.status_index;
  UPDATE %1$I.portable_status_cohort SET revision=revision+1,changed_at=clock_timestamp() WHERE singleton;
  IF p_action='SUPERSEDE' THEN
   UPDATE %1$I.portable_lifecycle_receipts SET revoked_at=clock_timestamp(),revoked_by=p_actor,revocation_reason='SUPERSEDED:'||(p_claims->>'jti') WHERE credential_id=p_parent AND revoked_at IS NULL;
   IF NOT FOUND THEN RAISE EXCEPTION 'supersession parent unavailable' USING ERRCODE='23514'; END IF;
  END IF;
 END $fn$;
 CREATE FUNCTION %1$I.revoke_bound_credential(p_id uuid,p_actor text,p_reason text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE reg record;
 BEGIN
  PERFORM %1$I.guard_portable_lifecycle();
  IF btrim(coalesce(p_actor,''))='' OR btrim(coalesce(p_reason,''))='' THEN RAISE EXCEPTION 'attribution required'; END IF;
  -- Lock cohort before source rows, matching lifecycle/publication operations.
  PERFORM 1 FROM %1$I.portable_status_cohort WHERE singleton FOR UPDATE;
  SELECT * INTO STRICT reg FROM %1$I.portable_credential_registry WHERE credential_id=p_id;
  -- Root resolution takes the established case/evidence locks before revocation.
  PERFORM %1$I.resolve_bound_credential(reg.token_sha256);
  IF reg.source='ORIGINAL' THEN
   PERFORM %1$I.revoke_bound_credential_before_lifecycle(p_id,p_actor,p_reason);
   UPDATE %1$I.portable_lifecycle_receipts SET revoked_at=clock_timestamp(),revoked_by=p_actor,revocation_reason=p_reason WHERE root_id=p_id AND revoked_at IS NULL;
  ELSE
   WITH RECURSIVE lineage AS (SELECT p_id id UNION ALL SELECT c.credential_id FROM %1$I.portable_lifecycle_receipts c JOIN lineage l ON c.parent_id=l.id)
   UPDATE %1$I.portable_lifecycle_receipts SET revoked_at=clock_timestamp(),revoked_by=p_actor,revocation_reason=p_reason WHERE credential_id IN(SELECT id FROM lineage) AND revoked_at IS NULL;
   IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='P0002'; END IF;
  END IF;
 END $fn$;
 CREATE FUNCTION %1$I.portable_publication_source() RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE result jsonb;
 BEGIN
  PERFORM %1$I.guard_portable_lifecycle();
  result:=%1$I.portable_publication_source_before_lifecycle();
  IF EXISTS(SELECT 1 FROM %1$I.portable_lifecycle_receipts i LEFT JOIN %1$I.portable_status_allocations a USING(credential_id)
   WHERE a.credential_id IS NULL OR a.request_id<>i.request_id OR a.list_uri<>result->'Config'->>'StatusURI'
    OR i.signed_claims->'status'->'status_list' IS DISTINCT FROM jsonb_build_object('idx',a.status_index,'uri',a.list_uri)
    OR (i.revoked_at IS NULL) IS DISTINCT FROM (a.state=0)
    OR EXISTS(SELECT 1 FROM %1$I.evidence_issued_credentials root WHERE root.credential_id=i.root_id AND root.revoked_at IS NOT NULL AND i.revoked_at IS NULL))
  THEN RAISE EXCEPTION 'incomplete lifecycle status source' USING ERRCODE='55000'; END IF;
  RETURN result;
 END $fn$;
 $ddl$,s);
 FOREACH name IN ARRAY names LOOP
  SELECT * INTO STRICT obj FROM pg_class WHERE oid=to_regclass(format('%I.%I',s,name));
  FOR acl IN SELECT DISTINCT grantee FROM aclexplode(coalesce(obj.relacl,acldefault('r',obj.relowner))) WHERE grantee<>obj.relowner LOOP
   EXECUTE format('REVOKE ALL ON TABLE %I.%I FROM %s CASCADE',s,name,CASE WHEN acl.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(acl.grantee)) END);
  END LOOP;
 END LOOP;
 FOR obj IN SELECT * FROM pg_proc WHERE pronamespace=s::regnamespace AND proname IN ('guard_portable_lifecycle','protect_portable_registry','register_original_portable_credential','protect_portable_state','resolve_bound_credential','reconcile_portable_lifecycle','portable_lifecycle_context','prepare_portable_lifecycle','commit_portable_lifecycle','revoke_bound_credential','portable_publication_source','resolve_bound_credential_before_lifecycle','revoke_bound_credential_before_lifecycle','portable_publication_source_before_lifecycle') LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',obj.oid::regprocedure);
  FOR acl IN SELECT DISTINCT grantee FROM aclexplode(coalesce(obj.proacl,acldefault('f',obj.proowner))) WHERE grantee<>0 AND grantee<>obj.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I CASCADE',obj.oid::regprocedure,pg_get_userbyid(acl.grantee));
  END LOOP;
  IF saved ? obj.proname THEN
   FOR acl IN SELECT * FROM jsonb_to_recordset(saved->obj.proname) AS a(grantee oid,grantable boolean) LOOP
    IF acl.grantee=0 THEN RAISE EXCEPTION 'unexpected PUBLIC workflow access'; END IF;
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I %s',obj.oid::regprocedure,pg_get_userbyid(acl.grantee),CASE WHEN acl.grantable THEN 'WITH GRANT OPTION' ELSE '' END);
   END LOOP;
  END IF;
 END LOOP;
END $migration$;
