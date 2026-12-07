-- Trusted owner after 000025. No scope, role, root or publication is activated.
DO $migration$
DECLARE s text:=current_schema(); obj record; acl record; name text;
BEGIN
 IF s IS NULL OR s IN ('pg_catalog','information_schema') OR s LIKE 'pg_temp%' OR to_regprocedure(format('%I.require_scoped_portable_issuer(uuid,uuid,text)',s)) IS NULL THEN RAISE EXCEPTION 'trusted 000025 schema required'; END IF;
 IF to_regclass(format('%I.portable_publications',s)) IS NOT NULL THEN RAISE EXCEPTION '000026 already present'; END IF;
 FOR obj IN SELECT * FROM pg_class WHERE oid IN (to_regclass(format('%I.portable_status_cohort',s)),to_regclass(format('%I.portable_status_allocations',s)),to_regclass(format('%I.evidence_issuer_credentials',s))) LOOP
  IF obj.relowner<>current_user::regrole OR obj.relrowsecurity OR obj.relforcerowsecurity THEN RAISE EXCEPTION 'trusted publication source required'; END IF;
 END LOOP;
 EXECUTE format($ddl$
 CREATE TABLE %1$I.portable_publication_configs(
  config_id uuid PRIMARY KEY, authorization_id text NOT NULL CHECK(btrim(authorization_id)<>''),
  employer_id text NOT NULL REFERENCES %1$I.evt_employer_config(employer_id),
  issuer_id text NOT NULL CHECK(issuer_id='https://cvera.app'),root_kid text NOT NULL,
  FOREIGN KEY(issuer_id,root_kid) REFERENCES %1$I.evidence_issuer_credentials(issuer_id,kid),
  trust_uri text NOT NULL CHECK(trust_uri ~ '^https://[^?#@ ]+$'),
  status_uri text NOT NULL REFERENCES %1$I.portable_status_cohort(list_uri),
  approved_by text NOT NULL CHECK(btrim(approved_by)<>''),basis_ref text NOT NULL CHECK(btrim(basis_ref)<>''),
  approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),CHECK(trust_uri<>status_uri)
 );
 CREATE TABLE %1$I.portable_publication_control(
  singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),config_id uuid NOT NULL REFERENCES %1$I.portable_publication_configs(config_id),
  changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),changed_by text NOT NULL CHECK(btrim(changed_by)<>''),basis_ref text NOT NULL CHECK(btrim(basis_ref)<>'')
 );
 CREATE SEQUENCE %1$I.portable_publication_version AS bigint MINVALUE 1 MAXVALUE 9007199254740991 START 1 NO CYCLE;
 CREATE TABLE %1$I.portable_publications(
  version bigint PRIMARY KEY CHECK(version BETWEEN 1 AND 9007199254740991),
  config_id uuid NOT NULL REFERENCES %1$I.portable_publication_configs(config_id),
  source_revision bigint NOT NULL CHECK(source_revision>0),authority_position bigint NOT NULL CHECK(authority_position>=0),
  status_index_floor bigint NOT NULL CHECK(status_index_floor BETWEEN -1 AND 131071),
  captured_at timestamptz NOT NULL,expires_at timestamptz NOT NULL CHECK(expires_at>captured_at),
  trust_jws text NOT NULL CHECK(length(trust_jws) BETWEEN 1 AND 1048576),
  status_jws text NOT NULL CHECK(length(status_jws) BETWEEN 1 AND 1048576),
  trust_sha256 text NOT NULL CHECK(trust_sha256=encode(sha256(convert_to(trust_jws,'UTF8')),'hex')),
  status_sha256 text NOT NULL CHECK(status_sha256=encode(sha256(convert_to(status_jws,'UTF8')),'hex')),
  prepared_at timestamptz NOT NULL DEFAULT clock_timestamp(),attempted_at timestamptz,published_at timestamptz,
  CHECK(published_at IS NULL OR attempted_at IS NOT NULL),CHECK(attempted_at IS NULL OR attempted_at>=prepared_at),
  CHECK(published_at IS NULL OR published_at>=attempted_at)
 );
 CREATE UNIQUE INDEX portable_publication_one_pending ON %1$I.portable_publications((true)) WHERE published_at IS NULL;
 CREATE FUNCTION %1$I.guard_portable_publication_records() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE oldconfig record;nextconfig record;
 BEGIN
  IF TG_TABLE_NAME='portable_publication_control' AND TG_OP='UPDATE' THEN
   SELECT * INTO STRICT oldconfig FROM %1$I.portable_publication_configs WHERE config_id=OLD.config_id;
   SELECT * INTO STRICT nextconfig FROM %1$I.portable_publication_configs WHERE config_id=NEW.config_id;
   IF NEW.config_id=OLD.config_id OR NEW.changed_at<OLD.changed_at OR nextconfig.employer_id<>oldconfig.employer_id OR nextconfig.trust_uri<>oldconfig.trust_uri OR nextconfig.status_uri<>oldconfig.status_uri THEN RAISE EXCEPTION 'governed same-scope configuration transition required' USING ERRCODE='23514'; END IF;
   IF EXISTS(SELECT 1 FROM %1$I.portable_publications WHERE published_at IS NULL) THEN RAISE EXCEPTION 'reconcile pending publication before root transition' USING ERRCODE='55000'; END IF;
   RETURN NEW;
  END IF;
  IF TG_TABLE_NAME='portable_publications' AND TG_OP='UPDATE' THEN
   IF (to_jsonb(NEW)-ARRAY['attempted_at','published_at'])=(to_jsonb(OLD)-ARRAY['attempted_at','published_at'])
    AND (OLD.attempted_at IS NULL OR NEW.attempted_at=OLD.attempted_at) AND (OLD.published_at IS NULL OR NEW.published_at=OLD.published_at)
    AND NEW.attempted_at IS NOT NULL THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'immutable publication record' USING ERRCODE='42501';
 END $fn$;
 CREATE TRIGGER publication_config_immutable BEFORE UPDATE OR DELETE ON %1$I.portable_publication_configs FOR EACH ROW EXECUTE FUNCTION %1$I.guard_portable_publication_records();
 CREATE TRIGGER publication_control_guard BEFORE UPDATE OR DELETE ON %1$I.portable_publication_control FOR EACH ROW EXECUTE FUNCTION %1$I.guard_portable_publication_records();
 CREATE TRIGGER publication_journal_immutable BEFORE UPDATE OR DELETE ON %1$I.portable_publications FOR EACH ROW EXECUTE FUNCTION %1$I.guard_portable_publication_records();
 CREATE FUNCTION %1$I.portable_publication_source() RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 DECLARE cfg record;cohort record;k record;slots jsonb;keys jsonb;v bigint;floor bigint;
 BEGIN
  PERFORM %1$I.guard_evidence_issuance();
  PERFORM pg_advisory_xact_lock(hashtextextended('%1$I.portable-publication',0));
  IF EXISTS(SELECT 1 FROM %1$I.portable_publications WHERE published_at IS NULL) THEN RAISE EXCEPTION 'pending publication requires reconciliation' USING ERRCODE='55000'; END IF;
  SELECT c.* INTO STRICT cfg FROM %1$I.portable_publication_control p JOIN %1$I.portable_publication_configs c USING(config_id) WHERE p.singleton FOR SHARE OF p,c;
  SELECT * INTO STRICT cohort FROM %1$I.portable_status_cohort WHERE list_uri=cfg.status_uri FOR UPDATE;
  SELECT * INTO STRICT k FROM %1$I.evidence_issuer_credentials WHERE issuer_id=cfg.issuer_id AND kid=cfg.root_kid FOR SHARE;
  IF k.revoked_at IS NOT NULL OR clock_timestamp()<k.valid_from OR clock_timestamp()+interval '15 minutes'>=k.valid_until THEN RAISE EXCEPTION 'eligible publication root unavailable' USING ERRCODE='55000'; END IF;
  -- Reconcile every committed portable receipt against its immutable slot. No
  -- missing private allocation may silently become an affirmative public bit.
  IF EXISTS(SELECT 1 FROM %1$I.evidence_issued_credentials i LEFT JOIN %1$I.portable_status_allocations a USING(credential_id)
   WHERE i.signed_claims ? 'status' AND (a.credential_id IS NULL OR a.request_id<>i.request_id OR a.list_uri<>cfg.status_uri
    OR i.signed_claims->'status'->'status_list' IS DISTINCT FROM jsonb_build_object('idx',a.status_index,'uri',a.list_uri)
    OR (i.revoked_at IS NULL) IS DISTINCT FROM (a.state=0))) THEN RAISE EXCEPTION 'incomplete portable status source' USING ERRCODE='55000'; END IF;
  SELECT coalesce(jsonb_agg(jsonb_build_object('Index',status_index,'Revoked',state=1) ORDER BY status_index),'[]'::jsonb) INTO slots FROM %1$I.portable_status_allocations WHERE list_uri=cfg.status_uri AND credential_id IS NOT NULL;
  SELECT CASE WHEN is_called THEN last_value ELSE -1 END INTO floor FROM %1$I.portable_status_index;
  IF floor<(SELECT coalesce(max(status_index),-1) FROM %1$I.portable_status_allocations) OR floor<(SELECT coalesce(max(status_index_floor),-1) FROM %1$I.portable_publications) THEN RAISE EXCEPTION 'status counter rollback' USING ERRCODE='55000'; END IF;
  SELECT coalesce(jsonb_agg(jsonb_build_object('Issuer',issuer_id,'KID',kid,'Fingerprint',spki_sha256,'PublicPEM',public_key_pem,'ValidFrom',valid_from,'ValidUntil',valid_until,'Revoked',false) ORDER BY kid),'[]'::jsonb) INTO keys FROM %1$I.evidence_issuer_credentials WHERE issuer_id=cfg.issuer_id AND revoked_at IS NULL;
  v:=nextval('%1$I.portable_publication_version'::regclass);
  IF v<=(SELECT coalesce(max(version),0) FROM %1$I.portable_publications) THEN RAISE EXCEPTION 'publication counter rollback' USING ERRCODE='55000'; END IF;
  RETURN jsonb_build_object('ConfigID',cfg.config_id,'Config',jsonb_build_object('AuthorizationID',cfg.authorization_id,'Employer',cfg.employer_id,'TrustURI',cfg.trust_uri,'StatusURI',cfg.status_uri),
   'Root',jsonb_build_object('Issuer',k.issuer_id,'KID',k.kid,'Fingerprint',k.spki_sha256,'PublicPEM',k.public_key_pem,'ValidFrom',k.valid_from,'ValidUntil',k.valid_until,'Revoked',false),
   'Keys',keys,'Slots',slots,'Version',v,'SourceRevision',cohort.revision,'StatusIndexFloor',floor);
 END $fn$;
 CREATE FUNCTION %1$I.prepare_portable_publication(p_version bigint,p_config uuid,p_revision bigint,p_position bigint,p_floor bigint,p_captured timestamptz,p_expires timestamptz,p_trust text,p_status text) RETURNS void
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('%1$I.portable-publication',0));
  IF NOT EXISTS(SELECT 1 FROM %1$I.portable_publication_control p JOIN %1$I.portable_publication_configs c USING(config_id) JOIN %1$I.portable_status_cohort s ON s.list_uri=c.status_uri WHERE p.singleton AND c.config_id=p_config AND s.revision=p_revision)
   OR p_version<>(SELECT last_value FROM %1$I.portable_publication_version)
   OR p_version<=(SELECT coalesce(max(version),0) FROM %1$I.portable_publications)
   OR p_floor IS DISTINCT FROM (SELECT CASE WHEN is_called THEN last_value ELSE -1 END FROM %1$I.portable_status_index)
   OR p_floor<(SELECT coalesce(max(status_index_floor),-1) FROM %1$I.portable_publications)
   OR p_position IS DISTINCT FROM (SELECT committed_position FROM %1$I.authority_recording_boundary WHERE singleton)
   OR p_position<(SELECT coalesce(max(authority_position),0) FROM %1$I.portable_publications)
   OR p_captured>clock_timestamp() OR p_captured<clock_timestamp()-interval '30 seconds'
   OR p_expires<=clock_timestamp()+interval '15 minutes'
  THEN RAISE EXCEPTION 'publication source changed or invalid' USING ERRCODE='55000'; END IF;
  INSERT INTO %1$I.portable_publications(version,config_id,source_revision,authority_position,status_index_floor,captured_at,expires_at,trust_jws,status_jws,trust_sha256,status_sha256)
   VALUES(p_version,p_config,p_revision,p_position,p_floor,p_captured,p_expires,p_trust,p_status,encode(sha256(convert_to(p_trust,'UTF8')),'hex'),encode(sha256(convert_to(p_status,'UTF8')),'hex'));
 END $fn$;
 CREATE FUNCTION %1$I.attempt_portable_publication(p_version bigint) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 BEGIN
  UPDATE %1$I.portable_publications SET attempted_at=coalesce(attempted_at,clock_timestamp()) WHERE version=p_version AND published_at IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='P0002'; END IF;
 END $fn$;
 CREATE FUNCTION %1$I.confirm_portable_publication(p_version bigint,p_trust_hash text,p_status_hash text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
 BEGIN
  UPDATE %1$I.portable_publications SET published_at=clock_timestamp() WHERE version=p_version AND published_at IS NULL AND attempted_at IS NOT NULL AND trust_sha256=p_trust_hash AND status_sha256=p_status_hash;
  IF NOT FOUND THEN RAISE EXCEPTION 'publication confirmation mismatch' USING ERRCODE='P0002'; END IF;
 END $fn$;
 CREATE FUNCTION %1$I.pending_portable_publication() RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
  SELECT to_jsonb(p) FROM %1$I.portable_publications p WHERE published_at IS NULL;
 $fn$;
 CREATE FUNCTION %1$I.portable_publication_destination(p_version bigint) RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,%1$I,pg_temp AS $fn$
  SELECT jsonb_build_object('Now',clock_timestamp(),
   'Config',jsonb_build_object('AuthorizationID',c.authorization_id,'Employer',c.employer_id,'TrustURI',c.trust_uri,'StatusURI',c.status_uri),
   'Root',jsonb_build_object('Issuer',k.issuer_id,'KID',k.kid,'Fingerprint',k.spki_sha256,'PublicPEM',k.public_key_pem,'ValidFrom',k.valid_from,'ValidUntil',k.valid_until,'Revoked',false))
  FROM %1$I.portable_publications p JOIN %1$I.portable_publication_configs c USING(config_id)
   JOIN %1$I.evidence_issuer_credentials k ON k.issuer_id=c.issuer_id AND k.kid=c.root_kid
  WHERE p.version=p_version AND p.published_at IS NULL AND k.revoked_at IS NULL;
 $fn$;
 $ddl$,s);
 FOREACH name IN ARRAY ARRAY['portable_publication_configs','portable_publication_control','portable_publications','portable_publication_version'] LOOP
  SELECT * INTO STRICT obj FROM pg_class WHERE oid=to_regclass(format('%I.%I',s,name));
  FOR acl IN SELECT DISTINCT grantee FROM aclexplode(coalesce(obj.relacl,acldefault(CASE WHEN obj.relkind='S' THEN 'S'::"char" ELSE 'r'::"char" END,obj.relowner))) WHERE grantee<>obj.relowner LOOP
   EXECUTE format('REVOKE ALL ON %s %I.%I FROM %s',CASE WHEN obj.relkind='S' THEN 'SEQUENCE' ELSE 'TABLE' END,s,name,CASE WHEN acl.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(acl.grantee)) END);
  END LOOP;
 END LOOP;
 FOR obj IN SELECT * FROM pg_proc WHERE pronamespace=s::regnamespace AND proname IN ('guard_portable_publication_records','portable_publication_source','prepare_portable_publication','attempt_portable_publication','confirm_portable_publication','pending_portable_publication','portable_publication_destination') LOOP
  FOR acl IN SELECT DISTINCT grantee FROM aclexplode(coalesce(obj.proacl,acldefault('f',obj.proowner))) WHERE grantee<>obj.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',obj.oid::regprocedure,CASE WHEN acl.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(acl.grantee)) END);
  END LOOP;
 END LOOP;
END $migration$;
