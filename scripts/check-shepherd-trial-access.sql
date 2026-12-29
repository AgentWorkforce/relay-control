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
  fn_owner oid;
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
  -- A prior reply-only rehearsal can leave the same functions installed
  -- with intentionally narrower privileges. Runtime EXECUTE alone is insufficient.
  SELECT proowner INTO STRICT fn_owner FROM pg_proc WHERE oid=required[1];
  IF EXISTS (SELECT FROM pg_proc WHERE oid=ANY(required) AND proowner<>fn_owner)
     OR NOT EXISTS (SELECT FROM pg_roles WHERE oid=fn_owner AND NOT
       (rolcanlogin OR rolinherit OR rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
     OR NOT has_function_privilege(fn_owner,required[1],'EXECUTE')
     OR NOT has_schema_privilege(fn_owner,'public','USAGE')
     OR NOT has_schema_privilege(fn_owner,'shepherd_dispatch','USAGE')
     OR has_schema_privilege(fn_owner,'shepherd_dispatch','CREATE') THEN
    RAISE EXCEPTION 'unexpected assignment function owner';
  END IF;

  -- Match the installer on the assignment path, including the row lock.
  -- Never call check_writer here, since that would touch the writer timestamp.
  IF EXISTS (
    WITH expected(rel,op,cols) AS (VALUES
      ('public.relay_tasks','SELECT','id workspace_id created_by_user_id orchestrator_agent_id owner_agent_id revision'),
      ('public.shepherd_tasks','SELECT','task_id repo_id details'),
      ('public.shepherd_history','SELECT','task_id actor_id action receipt_id details'),
      ('public.shepherd_writers','SELECT','workspace_id repo_id epoch writer_hash frozen'),
      ('public.shepherd_writers','UPDATE','updated_at'),
      ('public.shepherd_effects','SELECT','workspace_id repo_id epoch task_id effect_id generation kind intent_hash state'),
      ('public.shepherd_effects','INSERT','workspace_id repo_id epoch task_id effect_id generation kind intent_hash state'),
      ('public.shepherd_effects','UPDATE','state evidence_id updated_at'),
      ('shepherd_dispatch.lanes','SELECT','workspace_id repo_id user_id agent_id lock_guard'),
      ('shepherd_dispatch.lanes','UPDATE','lock_guard')
    ), wanted AS (
      SELECT rel::regclass AS obj,op,unnest(string_to_array(cols,' ')) AS col FROM expected
    ), actual AS (
      SELECT a.attrelid AS obj,op,a.attname::text AS col,
        has_column_privilege(fn_owner,a.attrelid,a.attnum,op||' WITH GRANT OPTION') AS elevated
      FROM pg_attribute a CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) op
      WHERE a.attrelid IN (SELECT obj FROM wanted) AND a.attnum>0 AND NOT a.attisdropped
        AND has_column_privilege(fn_owner,a.attrelid,a.attnum,op)
    )
    SELECT FROM wanted w FULL JOIN actual a USING(obj,op,col)
      WHERE w.obj IS NULL OR a.obj IS NULL OR a.elevated
      OR EXISTS (SELECT FROM pg_class WHERE oid=w.obj AND relrowsecurity)
      OR has_table_privilege(fn_owner,w.obj,'DELETE,TRUNCATE,TRIGGER')
      OR CASE WHEN current_setting('server_version_num')::int >= 170000
              THEN has_table_privilege(fn_owner,w.obj,'MAINTAIN') ELSE false END
  ) THEN
    RAISE EXCEPTION 'unexpected assignment function owner privileges';
  END IF;
END $trial$;
