-- MCP03 state only. No issuer, reviewer, credential or publication permission.
-- Apply once after000028 IN ONE OWNER TRANSACTION; never use autocommit -f.
-- Source inclusion does not activate a service.
DO $migration$
BEGIN
 IF current_user<>'cvera_data_owner' OR current_schema()<>'public'
  OR to_regclass('public.portable_lifecycle_receipts') IS NULL
  OR to_regclass('public.connector_control') IS NOT NULL THEN
  RAISE EXCEPTION 'trusted owner and unmigrated connector schema required';
 END IF;
END $migration$;

CREATE TABLE public.connector_control(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 enabled boolean NOT NULL DEFAULT false,
 installed boolean NOT NULL DEFAULT false,
 install_ref text NOT NULL DEFAULT '' CHECK(length(install_ref)<=256),
 CHECK(NOT installed OR length(install_ref)>0),
 recovery_epoch text NOT NULL CHECK(recovery_epoch ~ '^[A-Za-z0-9_-]{16,128}$'),
 mode text NOT NULL DEFAULT 'SYNTHETIC' CHECK(mode IN ('SYNTHETIC','GENUINE')),
 genuine_ready boolean NOT NULL DEFAULT false,
 readiness_ref text NOT NULL DEFAULT '' CHECK(length(readiness_ref)<=256),
 CHECK(NOT genuine_ready OR (installed AND mode='GENUINE' AND length(readiness_ref)>0)),
 row_limit integer NOT NULL DEFAULT 10000 CHECK(row_limit BETWEEN 1 AND 100000),
 byte_limit bigint NOT NULL DEFAULT 67108864 CHECK(byte_limit BETWEEN 1048576 AND 268435456)
);
-- Deliberately disabled. A separate acceptance/activation operation must set
-- the epoch in protected configuration; startup never creates fresh state.
INSERT INTO public.connector_control(singleton,recovery_epoch)
 VALUES(true,replace(gen_random_uuid()::text,'-',''));

CREATE TABLE public.connector_records(
 kind text NOT NULL CHECK(kind IN ('client','oauth_code','oauth_access','oauth_refresh','oauth_pkce','oauth_pending','transaction','holder_transfer','presentation','receipt','trust','integration','usage')),
 record_key text NOT NULL CHECK(length(record_key) BETWEEN 1 AND 256),
 subject text NOT NULL CHECK(length(subject)<=256),
 request_id text NOT NULL CHECK(length(request_id)<=256),
 expires_at timestamptz NOT NULL,
 active boolean NOT NULL,
 payload_revision bigint NOT NULL CHECK(payload_revision BETWEEN 1 AND 9007199254740991),
 payload bytea NOT NULL CHECK(octet_length(payload) BETWEEN 29 AND 2097180),
 PRIMARY KEY(kind,record_key)
);
CREATE INDEX connector_records_expiry ON public.connector_records(expires_at);
CREATE INDEX connector_records_request ON public.connector_records(request_id);

CREATE FUNCTION public.connector_state_guard(p_epoch text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $f$
BEGIN
 IF current_user<>'cvera_data_owner' OR
  (SELECT count(*) FROM pg_class WHERE oid IN ('public.connector_control'::regclass,'public.connector_records'::regclass)
    AND relowner=current_user::regrole AND NOT relrowsecurity AND NOT relforcerowsecurity)<>2
  OR NOT EXISTS(SELECT 1 FROM public.connector_control WHERE singleton AND enabled AND installed AND recovery_epoch=p_epoch)
 THEN RAISE EXCEPTION 'connector unavailable' USING ERRCODE='55000'; END IF;
END $f$;

-- Readiness is separate from connectivity. Runtime cannot set it, and it never
-- grants issuance authority or substitutes for actual human acceptance evidence.
CREATE FUNCTION public.connector_state_ready(p_epoch text,p_mode text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $f$
BEGIN
 PERFORM public.connector_state_guard(p_epoch);
 RETURN EXISTS(SELECT 1 FROM public.connector_control WHERE singleton AND mode=p_mode
  AND (p_mode='SYNTHETIC' OR (p_mode='GENUINE' AND genuine_ready AND length(readiness_ref)>0)));
END $f$;

-- Expired connector copies are removed even while service readiness is held.
-- No caller-provided cutoff, cross-namespace deletion or recovery reset exists.
CREATE FUNCTION public.connector_state_prune(p_epoch text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $f$
DECLARE n bigint;
BEGIN
 IF current_user<>'cvera_data_owner' OR
  (SELECT count(*) FROM pg_class WHERE oid IN ('public.connector_control'::regclass,'public.connector_records'::regclass)
   AND relowner=current_user::regrole AND NOT relrowsecurity AND NOT relforcerowsecurity)<>2
  OR NOT EXISTS(SELECT 1 FROM public.connector_control WHERE singleton AND recovery_epoch=p_epoch)
 THEN RAISE EXCEPTION 'connector unavailable' USING ERRCODE='55000';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('cvera.connector-state.v1',0));
 PERFORM 1 FROM public.connector_control WHERE singleton FOR SHARE;
 IF NOT EXISTS(SELECT 1 FROM public.connector_control WHERE singleton AND recovery_epoch=p_epoch)
 THEN RAISE EXCEPTION 'connector unavailable' USING ERRCODE='55000';END IF;
 -- Public verifier high-water state is bounded by namespace/payload quotas,
 -- not a personal-data lease. Never lose rollback knowledge during a hold.
 DELETE FROM public.connector_records WHERE kind<>'trust' AND expires_at<=clock_timestamp();
 GET DIAGNOSTICS n=ROW_COUNT;RETURN n;
END $f$;

CREATE FUNCTION public.connector_state_lock(p_epoch text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $f$
BEGIN
 PERFORM public.connector_state_guard(p_epoch);
 -- One bounded pilot writer also serializes code consumption, trust floors,
 -- verification receipts and storage budgeting across application instances.
 PERFORM pg_advisory_xact_lock(hashtextextended('cvera.connector-state.v1',0));
 PERFORM 1 FROM public.connector_control WHERE singleton FOR SHARE;
 PERFORM public.connector_state_guard(p_epoch);
END $f$;

CREATE FUNCTION public.connector_state_get(p_epoch text,p_kind text,p_key text)
 RETURNS TABLE(subject text,request_id text,expires_at timestamptz,active boolean,payload bytea,payload_revision bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $f$
BEGIN
 PERFORM public.connector_state_guard(p_epoch);
 RETURN QUERY SELECT r.subject,r.request_id,r.expires_at,r.active,r.payload,r.payload_revision
  FROM public.connector_records r WHERE r.kind=p_kind AND r.record_key=p_key
   AND (r.kind='trust' OR r.expires_at>clock_timestamp());
END $f$;

CREATE FUNCTION public.connector_state_put(p_epoch text,p_kind text,p_key text,p_subject text,p_request text,p_expires timestamptz,p_active boolean,p_payload bytea,p_revision bigint) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $f$
DECLARE old_bytes bigint:=0;old_revision bigint;total_bytes bigint;total_rows bigint;limits record;
BEGIN
 PERFORM public.connector_state_lock(p_epoch);
 IF p_expires<=clock_timestamp() OR p_expires>clock_timestamp()+interval '31 days'
  OR (p_kind NOT IN ('presentation','transaction','receipt','trust') AND octet_length(p_payload)>65564)
 THEN RAISE EXCEPTION 'connector record bounds' USING ERRCODE='22023';END IF;
 -- Private copy leases cannot erase retained public rollback floors. Public
 -- material freshness/authority is always checked by the original engine.
 DELETE FROM public.connector_records WHERE kind<>'trust' AND expires_at<=clock_timestamp();
 SELECT * INTO STRICT limits FROM public.connector_control WHERE singleton;
 SELECT count(*),coalesce(sum(octet_length(payload)),0) INTO total_rows,total_bytes FROM public.connector_records;
 SELECT octet_length(payload),payload_revision INTO old_bytes,old_revision FROM public.connector_records WHERE kind=p_kind AND record_key=p_key;
 IF p_revision IS DISTINCT FROM coalesce(old_revision,0) THEN
  RAISE EXCEPTION 'stale connector revision' USING ERRCODE='40001';END IF;
 IF old_revision IS NOT NULL AND p_kind IN ('oauth_code','oauth_access','oauth_refresh','oauth_pkce','oauth_pending','holder_transfer','receipt') THEN
  RAISE EXCEPTION 'immutable connector record' USING ERRCODE='42501';END IF;
 IF old_bytes IS NULL AND (
  (p_kind='client' AND (SELECT count(*) FROM public.connector_records WHERE kind='client')>=512)
  OR (p_kind='integration' AND (SELECT count(*) FROM public.connector_records WHERE kind='integration' AND subject=p_subject)>=8)
 ) THEN RAISE EXCEPTION 'connector enrollment budget exhausted' USING ERRCODE='53000';END IF;
 IF (old_bytes IS NULL AND total_rows>=limits.row_limit) OR total_bytes-coalesce(old_bytes,0)+octet_length(p_payload)>limits.byte_limit
 THEN RAISE EXCEPTION 'connector storage budget exhausted' USING ERRCODE='53000';END IF;
 INSERT INTO public.connector_records(kind,record_key,subject,request_id,expires_at,active,payload,payload_revision)
  VALUES(p_kind,p_key,p_subject,p_request,p_expires,p_active,p_payload,p_revision+1)
 ON CONFLICT(kind,record_key) DO UPDATE SET subject=excluded.subject,request_id=excluded.request_id,
  expires_at=excluded.expires_at,active=excluded.active,payload=excluded.payload,payload_revision=excluded.payload_revision;
END $f$;

CREATE FUNCTION public.connector_state_invalidate(p_epoch text,p_kind text,p_key text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $f$
DECLARE n bigint;
BEGIN
 PERFORM public.connector_state_lock(p_epoch);
 UPDATE public.connector_records SET active=false WHERE kind=p_kind AND record_key=p_key AND active;
 GET DIAGNOSTICS n=ROW_COUNT;RETURN n=1;
END $f$;

CREATE FUNCTION public.connector_state_delete(p_epoch text,p_kind text,p_key text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $f$
BEGIN
 PERFORM public.connector_state_lock(p_epoch);
 IF p_kind NOT IN ('oauth_pkce','oauth_pending','presentation','receipt') THEN
  RAISE EXCEPTION 'connector tombstone required' USING ERRCODE='42501';END IF;
 DELETE FROM public.connector_records WHERE kind=p_kind AND record_key=p_key;
END $f$;

CREATE FUNCTION public.connector_state_revoke(p_epoch text,p_request text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $f$
BEGIN
 PERFORM public.connector_state_lock(p_epoch);
 UPDATE public.connector_records SET active=false WHERE request_id=p_request
  AND kind IN ('oauth_code','oauth_access','oauth_refresh','oauth_pkce');
END $f$;

CREATE FUNCTION public.connector_state_connections(p_epoch text,p_account text)
 RETURNS TABLE(record_key text,subject text,request_id text,expires_at timestamptz,active boolean,payload bytea,payload_revision bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $f$
BEGIN
 PERFORM public.connector_state_guard(p_epoch);
 RETURN QUERY SELECT r.record_key,r.subject,r.request_id,r.expires_at,r.active,r.payload,r.payload_revision
  FROM public.connector_records r WHERE r.kind='integration' AND r.subject=p_account AND r.expires_at>clock_timestamp()
  ORDER BY r.record_key LIMIT 8;
END $f$;

CREATE FUNCTION public.connector_state_disconnect(p_epoch text,p_tenant text,p_account text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $f$
BEGIN
 PERFORM public.connector_state_lock(p_epoch);
 IF NOT EXISTS(SELECT 1 FROM public.connector_records WHERE kind='integration' AND record_key=p_tenant AND subject=p_account AND expires_at>clock_timestamp()) THEN RETURN false;END IF;
 -- Reconnection must never rearm access/refresh tokens from earlier grants.
 UPDATE public.connector_records SET active=false WHERE
  (kind='integration' AND record_key=p_tenant AND subject=p_account)
  OR (kind IN ('oauth_code','oauth_access','oauth_refresh','oauth_pkce') AND subject=p_tenant);
 RETURN true;
END $f$;

REVOKE ALL ON public.connector_control,public.connector_records FROM PUBLIC,cvera_api_runtime;
DO $acl$
DECLARE f record;a record;
BEGIN
 FOR f IN SELECT oid,relowner,relacl FROM pg_class WHERE oid IN ('public.connector_control'::regclass,'public.connector_records'::regclass) LOOP
  FOR a IN SELECT DISTINCT grantee FROM aclexplode(coalesce(f.relacl,acldefault('r',f.relowner))) WHERE grantee<>f.relowner LOOP
   EXECUTE format('REVOKE ALL ON TABLE %s FROM %s CASCADE',f.oid::regclass,CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(a.grantee)) END);
  END LOOP;
 END LOOP;
 FOR f IN SELECT oid,proname,proowner,proacl FROM pg_proc WHERE pronamespace='public'::regnamespace
  AND proname IN ('connector_state_guard','connector_state_ready','connector_state_prune','connector_state_lock','connector_state_get','connector_state_put','connector_state_invalidate','connector_state_delete','connector_state_revoke','connector_state_connections','connector_state_disconnect') LOOP
  FOR a IN SELECT DISTINCT grantee FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) WHERE grantee<>f.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',f.oid::regprocedure,CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(a.grantee)) END);
  END LOOP;
  IF f.proname<>'connector_state_guard' THEN
   EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO cvera_api_runtime',f.oid::regprocedure);
  END IF;
 END LOOP;
END $acl$;
