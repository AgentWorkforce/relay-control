-- Read-only. Run as the actual Control runtime, never as the installer.
-- This checks effective privileges, including inherited and PUBLIC grants.
DO $trial$
DECLARE
  required oid[] := ARRAY[
    'shepherd_dispatch.check_writer(uuid,text,bigint,text,uuid,text,uuid)'::regprocedure::oid,
    'shepherd_dispatch.reserve_assignment(uuid,text,bigint,text,uuid,text,uuid,uuid,integer,text,text)'::regprocedure::oid,
    'shepherd_dispatch.record_assignment(uuid,text,bigint,text,uuid,text,uuid,uuid,integer,text,text,text)'::regprocedure::oid
  ];
  protected regclass;
BEGIN
  IF NOT has_schema_privilege('shepherd_dispatch','USAGE')
     OR has_schema_privilege('shepherd_dispatch','CREATE,USAGE WITH GRANT OPTION')
     OR EXISTS (SELECT FROM pg_namespace n,
         LATERAL aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) acl
       WHERE n.nspname='shepherd_dispatch' AND acl.grantee=0)
     OR EXISTS (SELECT FROM pg_roles WHERE rolname=current_user AND
       (rolsuper OR rolcreaterole OR rolbypassrls OR rolreplication)) THEN
    RAISE EXCEPTION 'unexpected trial runtime or schema permissions';
  END IF;
  FOREACH protected IN ARRAY ARRAY['public.shepherd_writers'::regclass,
      'public.shepherd_effects'::regclass,'shepherd_dispatch.lanes'::regclass,
      'shepherd_dispatch.wake_replies'::regclass] LOOP
    IF has_table_privilege(protected,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
       OR (CASE WHEN current_setting('server_version_num')::int >= 170000
            THEN has_table_privilege(protected,'MAINTAIN') ELSE false END)
       OR has_any_column_privilege(protected,'SELECT,INSERT,UPDATE,REFERENCES')
       OR pg_has_role((SELECT relowner FROM pg_class WHERE oid=protected),'MEMBER') THEN
      RAISE EXCEPTION 'trial runtime has protected table rights on %', protected;
    END IF;
  END LOOP;
  IF EXISTS (SELECT FROM pg_proc WHERE pronamespace='shepherd_dispatch'::regnamespace
      AND (has_function_privilege(oid,'EXECUTE') <> (oid=ANY(required))
        OR has_function_privilege(oid,'EXECUTE WITH GRANT OPTION')
        OR EXISTS (SELECT FROM aclexplode(coalesce(proacl,acldefault('f',proowner))) acl WHERE acl.grantee=0)
        OR pg_has_role(proowner,'MEMBER')
        OR (oid=ANY(required) AND NOT prosecdef))) THEN
    RAISE EXCEPTION 'unexpected trial dispatch function permissions';
  END IF;
END $trial$;
