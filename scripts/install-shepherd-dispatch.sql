-- Optional operator installation AFTER 0167. See docs/shepherd-effect-fence.md.
-- One atomic statement. No replacement, role creation, runtime grants or lanes.
-- Run as the table owner with a dedicated, previously reviewed NOLOGIN role
-- named by SET LOCAL shepherd_dispatch.function_owner in the same transaction.
DO $install$
DECLARE
  previous_path text := pg_catalog.current_setting('search_path');
  definer_name text := pg_catalog.current_setting('shepherd_dispatch.function_owner',true);
  definer_id oid;
  operator_id oid;
BEGIN
  PERFORM pg_catalog.set_config('search_path','pg_catalog,pg_temp',true);
  SELECT oid INTO STRICT operator_id FROM pg_roles WHERE rolname=current_user;
  SELECT oid INTO definer_id FROM pg_roles
   WHERE rolname=definer_name AND oid>=16384 AND oid<>operator_id AND NOT rolcanlogin AND NOT rolinherit
     AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls);
  IF definer_id IS NULL OR EXISTS (
    SELECT FROM pg_auth_members WHERE member=definer_id OR (roleid=definer_id AND member<>operator_id)
  ) OR EXISTS (
    SELECT FROM pg_shdepend WHERE refclassid='pg_authid'::regclass AND refobjid=definer_id
      AND deptype IN ('o','a','r')
  ) THEN
    RAISE EXCEPTION 'require a dedicated unused NOLOGIN NOINHERIT function owner';
  END IF;

  CREATE SCHEMA shepherd_dispatch;
  REVOKE ALL ON SCHEMA shepherd_dispatch FROM PUBLIC;
  CREATE TABLE shepherd_dispatch.lanes (
    workspace_id uuid NOT NULL,
    repo_id text NOT NULL CHECK (repo_id ~ '^[1-9][0-9]{0,19}$'),
    user_id uuid NOT NULL,
    agent_id text NOT NULL CHECK (length(agent_id)>0),
    -- PostgreSQL requires UPDATE on one column for SELECT FOR SHARE.
    -- Never grant the function owner UPDATE on the enrollment fields.
    lock_guard boolean NOT NULL DEFAULT true CHECK (lock_guard),
    PRIMARY KEY (workspace_id,repo_id)
  );
  REVOKE ALL ON shepherd_dispatch.lanes FROM PUBLIC;

  CREATE FUNCTION shepherd_dispatch.check_writer(w uuid,r text,e bigint,h text,u uuid,a_id text,t uuid)
  RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
  BEGIN
    -- Serialize enrollment changes even for writes without a task ID.
    PERFORM 1 FROM shepherd_dispatch.lanes
      WHERE workspace_id=w AND repo_id=r AND user_id=u AND agent_id=a_id FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE public.shepherd_writers SET updated_at=clock_timestamp()
      WHERE workspace_id=w AND repo_id=r AND epoch=e AND writer_hash=h AND NOT frozen;
    IF NOT FOUND THEN RETURN false; END IF;
    RETURN t IS NULL OR (
      EXISTS(SELECT FROM public.relay_tasks a JOIN public.shepherd_tasks s ON s.task_id=a.id
        JOIN shepherd_dispatch.lanes l ON l.workspace_id=a.workspace_id AND l.repo_id=s.repo_id
          AND l.user_id=a.created_by_user_id AND l.agent_id=a.orchestrator_agent_id
        WHERE a.id=t AND a.workspace_id=w AND s.repo_id=r)
      AND NOT EXISTS(SELECT FROM public.shepherd_effects
        WHERE workspace_id=w AND repo_id=r AND task_id=t AND state IN ('reserved','sending')));
  END $fn$;

  -- Unlike assignments, wake replies have a canonical event instead of a task.
  -- Keep a durable tombstone after the event and callback proof expire.
  CREATE TABLE shepherd_dispatch.wake_replies (
    workspace_id uuid NOT NULL,
    event_id text NOT NULL CHECK (event_id ~ '^evt_[a-f0-9]{32}$'),
    repo_id text NOT NULL,
    epoch bigint NOT NULL,
    user_id uuid NOT NULL,
    agent_id text NOT NULL,
    intent_hash text NOT NULL CHECK (intent_hash ~ '^[a-f0-9]{64}$'),
    reserved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- Only the table owner can record evidence of definitive refusal.
    -- The runtime settlement function accepts positive Relay IDs only.
    receipt_id text CHECK (receipt_id ~ '^relay-reply:[1-9][0-9]{0,19}$'
      OR receipt_id ~ '^operator-refused:[a-f0-9]{64}$'),
    PRIMARY KEY (workspace_id,event_id)
  );
  CREATE UNIQUE INDEX wake_replies_receipt ON shepherd_dispatch.wake_replies(workspace_id,receipt_id)
    WHERE receipt_id IS NOT NULL;
  CREATE INDEX pending_wake_replies ON shepherd_dispatch.wake_replies(workspace_id,repo_id)
    WHERE receipt_id IS NULL;
  REVOKE ALL ON shepherd_dispatch.wake_replies FROM PUBLIC;

  -- Touch the same writer row as check_writer. Even an older transfer client
  -- cannot advance, rotate or remove that writer with an uncertain reply.
  CREATE FUNCTION shepherd_dispatch.guard_pending_replies()
  RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
  BEGIN
    IF EXISTS (SELECT FROM shepherd_dispatch.wake_replies
        WHERE workspace_id=OLD.workspace_id AND repo_id=OLD.repo_id AND receipt_id IS NULL)
    THEN RAISE EXCEPTION 'unresolved_effect: pending wake reply'; END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
  END $fn$;
  CREATE TRIGGER guard_pending_replies BEFORE DELETE OR UPDATE OF workspace_id,repo_id,epoch,writer_hash
    ON public.shepherd_writers FOR EACH ROW EXECUTE FUNCTION shepherd_dispatch.guard_pending_replies();

  CREATE FUNCTION shepherd_dispatch.reserve_wake_reply(w uuid,r text,e bigint,h text,u uuid,a_id text,ev text,i text)
  RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
  BEGIN
    IF ev IS NULL OR ev !~ '^evt_[a-f0-9]{32}$' OR i IS NULL OR i !~ '^[a-f0-9]{64}$'
      OR NOT shepherd_dispatch.check_writer(w,r,e,h,u,a_id,NULL)
    THEN RETURN false; END IF;
    INSERT INTO shepherd_dispatch.wake_replies(workspace_id,event_id,repo_id,epoch,user_id,agent_id,intent_hash)
      VALUES(w,ev,r,e,u,a_id,i) ON CONFLICT DO NOTHING;
    RETURN FOUND;
  END $fn$;

  CREATE FUNCTION shepherd_dispatch.record_wake_reply(w uuid,r text,e bigint,h text,u uuid,a_id text,ev text,i text,v text)
  RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
  BEGIN
    IF v IS NULL OR v !~ '^relay-reply:[1-9][0-9]{0,19}$' THEN RETURN false; END IF;
    PERFORM 1 FROM shepherd_dispatch.lanes
      WHERE workspace_id=w AND repo_id=r AND user_id=u AND agent_id=a_id FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    -- A freeze permits only settlement of the original verified send.
    UPDATE public.shepherd_writers SET updated_at=clock_timestamp()
      WHERE workspace_id=w AND repo_id=r AND epoch=e AND writer_hash=h;
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE shepherd_dispatch.wake_replies SET receipt_id=v
      WHERE workspace_id=w AND event_id=ev AND repo_id=r AND epoch=e
        AND user_id=u AND agent_id=a_id AND intent_hash=i AND receipt_id IS NULL;
    RETURN FOUND;
  END $fn$;

  CREATE FUNCTION shepherd_dispatch.reserve_reminder(w uuid,r text,e bigint,h text,u uuid,a_id text,t uuid,k uuid,g integer,i text)
  RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
  BEGIN
    IF t IS NULL OR NOT shepherd_dispatch.check_writer(w,r,e,h,u,a_id,t) THEN RETURN false; END IF;
    -- Called after saving the pending task under lock in this transaction.
    IF NOT EXISTS (SELECT FROM public.shepherd_tasks s WHERE s.task_id=t AND s.repo_id=r
      AND s.details->>'pendingFollowUp'=k::text AND s.details->'generation'=to_jsonb(g))
    THEN RETURN false; END IF;
    INSERT INTO public.shepherd_effects(workspace_id,repo_id,epoch,task_id,effect_id,generation,kind,intent_hash,state)
      VALUES(w,r,e,t,k,g,'follow_up',i,'sending') ON CONFLICT DO NOTHING;
    RETURN FOUND;
  END $fn$;

  CREATE FUNCTION shepherd_dispatch.record_verified(w uuid,r text,e bigint,h text,u uuid,a_id text,t uuid,k uuid,g integer,i text,v text)
  RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
  BEGIN
    -- Freeze allows settlement only. Relay verification belongs to Control.
    -- Serialize enrollment changes even for writes without a task ID.
    PERFORM 1 FROM shepherd_dispatch.lanes
      WHERE workspace_id=w AND repo_id=r AND user_id=u AND agent_id=a_id FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE public.shepherd_writers SET updated_at=clock_timestamp()
      WHERE workspace_id=w AND repo_id=r AND epoch=e AND writer_hash=h;
    IF NOT FOUND OR v IS NULL OR v !~ '^relay-reply:[1-9][0-9]{0,19}$' THEN RETURN false; END IF;
    IF NOT EXISTS (
      SELECT FROM public.relay_tasks a JOIN public.shepherd_tasks s ON s.task_id=a.id
      JOIN shepherd_dispatch.lanes l ON l.workspace_id=a.workspace_id AND l.repo_id=s.repo_id
        AND l.user_id=a.created_by_user_id AND l.agent_id=a.orchestrator_agent_id
      JOIN public.shepherd_history j ON j.task_id=a.id AND j.actor_id=l.agent_id
      WHERE a.id=t AND a.workspace_id=w AND s.repo_id=r AND NOT (s.details ? 'pendingFollowUp')
        AND s.details->'generation'=to_jsonb(g) AND j.action='follow_up_sent'
        AND 'relay-reply:' || j.receipt_id = v AND j.details->'attempt'->>'id'=k::text
        AND j.details->'attempt'->'generation'=to_jsonb(g)
    ) THEN RETURN false; END IF;
    UPDATE public.shepherd_effects SET state='sent',evidence_id=v,updated_at=clock_timestamp()
      WHERE workspace_id=w AND repo_id=r AND epoch=e AND task_id=t AND effect_id=k
        AND generation=g AND intent_hash=i AND kind='follow_up' AND state='sending';
    RETURN FOUND;
  END $fn$;
  -- Only a persisted, server-reserved assignment to the recorded owner may
  -- enter sending. This grant is independent of the reminder-only contract.
  CREATE FUNCTION shepherd_dispatch.reserve_assignment(w uuid,r text,e bigint,h text,u uuid,a_id text,t uuid,k uuid,g integer,i text,worker text)
  RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
  BEGIN
    IF t IS NULL OR NOT shepherd_dispatch.check_writer(w,r,e,h,u,a_id,t) THEN RETURN false; END IF;
    IF NOT EXISTS (
      SELECT FROM public.relay_tasks a JOIN public.shepherd_tasks s ON s.task_id=a.id
      JOIN public.shepherd_history j ON j.task_id=a.id AND j.actor_id=a_id
      WHERE a.id=t AND a.workspace_id=w AND s.repo_id=r AND a.owner_agent_id=worker AND worker<>a_id
        AND j.action='reserve_dispatch' AND j.details @> jsonb_build_object('dispatchId',k,
          'parentId',s.details->'dispatch'->>'assignmentThread','generation',g,'revision',a.revision)
        AND s.details->'dispatch'->>'assignmentThread' ~ '^[1-9][0-9]{0,19}$'
        AND NOT (s.details ? 'pendingFollowUp') AND s.details->'generation'=to_jsonb(g)
        AND s.details->'dispatch' @> jsonb_build_object('kind','manual','state','sending','id',k,
          'manualRoot',format('Task %s, generation %s, dispatch %s.',t,g,k))
        AND NOT (s.details->'dispatch' ?| ARRAY['receipt','manualProof'])
    ) THEN RETURN false; END IF;
    INSERT INTO public.shepherd_effects(workspace_id,repo_id,epoch,task_id,effect_id,generation,kind,intent_hash,state)
      VALUES(w,r,e,t,k,g,'assignment',i,'sending') ON CONFLICT DO NOTHING;
    RETURN FOUND;
  END $fn$;

  CREATE FUNCTION shepherd_dispatch.record_assignment(w uuid,r text,e bigint,h text,u uuid,a_id text,t uuid,k uuid,g integer,i text,worker text,v text)
  RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
  BEGIN
    -- A freeze permits only the original writer to record a verified send.
    PERFORM 1 FROM shepherd_dispatch.lanes
      WHERE workspace_id=w AND repo_id=r AND user_id=u AND agent_id=a_id FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE public.shepherd_writers SET updated_at=clock_timestamp()
      WHERE workspace_id=w AND repo_id=r AND epoch=e AND writer_hash=h;
    IF NOT FOUND OR v IS NULL OR v !~ '^relay-reply:[1-9][0-9]{0,19}$' THEN RETURN false; END IF;
    IF NOT EXISTS (
      SELECT FROM public.relay_tasks a JOIN public.shepherd_tasks s ON s.task_id=a.id
      JOIN public.shepherd_history j ON j.task_id=a.id AND j.actor_id=a_id
      WHERE a.id=t AND a.workspace_id=w AND s.repo_id=r AND a.created_by_user_id=u AND a.orchestrator_agent_id=a_id
        AND a.owner_agent_id=worker AND worker<>a_id AND s.details->'generation'=to_jsonb(g)
        AND s.details->'dispatch' @> jsonb_build_object('kind','manual','state','sent','id',k,'receipt',j.receipt_id,
          'manualRoot',format('Task %s, generation %s, dispatch %s.',t,g,k))
        AND s.details->'dispatch'->>'manualProof' ~ '^[a-f0-9]{64}$'
        AND j.action='receipt' AND 'relay-reply:' || j.receipt_id=v
        AND j.details @> jsonb_build_object('dispatchId',k,'delivery','sent','messageId',j.receipt_id,
          'generation',g,'revision',a.revision)
    ) THEN RETURN false; END IF;
    UPDATE public.shepherd_effects SET state='sent',evidence_id=v,updated_at=clock_timestamp()
      WHERE workspace_id=w AND repo_id=r AND epoch=e AND task_id=t AND effect_id=k
        AND generation=g AND intent_hash=i AND kind='assignment' AND state='sending';
    RETURN FOUND;
  END $fn$;
  REVOKE ALL ON ALL FUNCTIONS IN SCHEMA shepherd_dispatch FROM PUBLIC;

  EXECUTE format('GRANT USAGE ON SCHEMA public TO %I',definer_name);
  EXECUTE format('GRANT USAGE,CREATE ON SCHEMA shepherd_dispatch TO %I',definer_name);
  EXECUTE format('GRANT SELECT, UPDATE(lock_guard) ON shepherd_dispatch.lanes TO %I',definer_name);
  EXECUTE format('GRANT SELECT(id,workspace_id,created_by_user_id,orchestrator_agent_id,owner_agent_id,revision)
    ON public.relay_tasks TO %I',definer_name);
  EXECUTE format('GRANT SELECT(task_id,repo_id,details) ON public.shepherd_tasks TO %I',definer_name);
  EXECUTE format('GRANT SELECT(task_id,actor_id,action,receipt_id,details)
    ON public.shepherd_history TO %I',definer_name);
  EXECUTE format('GRANT SELECT(workspace_id,repo_id,epoch,writer_hash,frozen), UPDATE(updated_at)
    ON public.shepherd_writers TO %I',definer_name);
  EXECUTE format('GRANT SELECT(workspace_id,repo_id,epoch,task_id,effect_id,generation,kind,intent_hash,state),
    INSERT(workspace_id,repo_id,epoch,task_id,effect_id,generation,kind,intent_hash,state),
    UPDATE(state,evidence_id,updated_at) ON public.shepherd_effects TO %I',definer_name);
  EXECUTE format('GRANT SELECT(workspace_id,event_id,repo_id,epoch,user_id,agent_id,intent_hash,receipt_id),
    INSERT(workspace_id,event_id,repo_id,epoch,user_id,agent_id,intent_hash),
    UPDATE(receipt_id) ON shepherd_dispatch.wake_replies TO %I',definer_name);
  EXECUTE format('ALTER FUNCTION shepherd_dispatch.guard_pending_replies() OWNER TO %I',definer_name);
  EXECUTE format('ALTER FUNCTION shepherd_dispatch.reserve_wake_reply(uuid,text,bigint,text,uuid,text,text,text)
    OWNER TO %I',definer_name);
  EXECUTE format('ALTER FUNCTION shepherd_dispatch.record_wake_reply(uuid,text,bigint,text,uuid,text,text,text,text)
    OWNER TO %I',definer_name);
  EXECUTE format('ALTER FUNCTION shepherd_dispatch.check_writer(uuid,text,bigint,text,uuid,text,uuid) OWNER TO %I',definer_name);
  EXECUTE format('ALTER FUNCTION shepherd_dispatch.reserve_reminder(uuid,text,bigint,text,uuid,text,uuid,uuid,integer,text)
    OWNER TO %I',definer_name);
  EXECUTE format('ALTER FUNCTION shepherd_dispatch.record_verified(uuid,text,bigint,text,uuid,text,uuid,uuid,integer,text,text)
    OWNER TO %I',definer_name);
  EXECUTE format('ALTER FUNCTION shepherd_dispatch.reserve_assignment(uuid,text,bigint,text,uuid,text,uuid,uuid,integer,text,text)
    OWNER TO %I',definer_name);
  EXECUTE format('ALTER FUNCTION shepherd_dispatch.record_assignment(uuid,text,bigint,text,uuid,text,uuid,uuid,integer,text,text,text)
    OWNER TO %I',definer_name);
  EXECUTE format('REVOKE CREATE ON SCHEMA shepherd_dispatch FROM %I',definer_name);

  -- Reject unexpected grants from default ACLs, including named roles.
  IF EXISTS (SELECT FROM pg_proc p,aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
    WHERE p.pronamespace='shepherd_dispatch'::regnamespace AND a.grantee<>definer_id)
    OR EXISTS (SELECT FROM pg_class c,aclexplode(c.relacl) a
      WHERE c.oid='shepherd_dispatch.lanes'::regclass AND a.grantee<>operator_id
        AND (a.grantee<>definer_id OR a.privilege_type<>'SELECT' OR a.is_grantable))
    OR EXISTS (SELECT FROM pg_class c,aclexplode(c.relacl) a
      WHERE c.oid='shepherd_dispatch.wake_replies'::regclass
        AND a.grantee<>operator_id)
    OR EXISTS (SELECT FROM pg_namespace n,aclexplode(n.nspacl) a
      WHERE n.nspname='shepherd_dispatch' AND a.grantee<>operator_id
        AND (a.grantee<>definer_id OR a.privilege_type<>'USAGE' OR a.is_grantable))
  THEN RAISE EXCEPTION 'unexpected default dispatch permissions'; END IF;
  PERFORM pg_catalog.set_config('search_path',previous_path,true);
END
$install$;
