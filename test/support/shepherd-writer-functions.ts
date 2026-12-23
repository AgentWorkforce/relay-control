// Disposable test contract only. No migration or production installer. These
// fixtures model operator-approved lanes and trust the synthetic Relay verifier.
import type { Database, SqlExecutor } from "../../src/database.js";
import type { ShepherdBinding } from "../../src/shepherd/bindings.js";
import { installWriter } from "../../src/shepherd/effect-fence.js";

export async function writerFunctions(tx: SqlExecutor, b: ShepherdBinding, owner?: string) {
  if (owner && !/^fixture_fn_[a-f0-9]{32}$/.test(owner)) throw Error("invalid fixture owner");
  await tx.exec(`
    CREATE SCHEMA shepherd_dispatch;
    REVOKE ALL ON SCHEMA shepherd_dispatch FROM PUBLIC;
    CREATE TABLE shepherd_dispatch.lanes (
      workspace_id uuid NOT NULL, repo_id text NOT NULL, PRIMARY KEY (workspace_id,repo_id)
    );
  `);
  await tx.query("INSERT INTO shepherd_dispatch.lanes VALUES ($1,$2)",[b.workspaceId,b.repoId]);
  if (owner) await tx.exec(`
    GRANT USAGE ON SCHEMA public TO ${owner};
    GRANT USAGE,CREATE ON SCHEMA shepherd_dispatch TO ${owner};
    GRANT SELECT ON shepherd_dispatch.lanes TO ${owner};
    GRANT SELECT(workspace_id,repo_id,epoch,writer_hash,frozen), UPDATE(updated_at)
      ON public.shepherd_writers TO ${owner};
    GRANT SELECT(workspace_id,repo_id,epoch,task_id,effect_id,generation,kind,intent_hash,state),
      INSERT(workspace_id,repo_id,epoch,task_id,effect_id,generation,kind,intent_hash,state),
      UPDATE(state,evidence_id,updated_at) ON public.shepherd_effects TO ${owner};
    SET LOCAL ROLE ${owner};
  `);
  await tx.exec(`
    CREATE FUNCTION shepherd_dispatch.check_writer(w uuid,r text,e bigint,h text,t uuid)
    RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      UPDATE public.shepherd_writers SET updated_at=clock_timestamp()
        WHERE workspace_id=w AND repo_id=r AND epoch=e AND writer_hash=h AND NOT frozen
          AND EXISTS(SELECT FROM shepherd_dispatch.lanes WHERE workspace_id=w AND repo_id=r);
      IF NOT FOUND THEN RETURN false; END IF;
      RETURN t IS NULL OR NOT EXISTS(SELECT FROM public.shepherd_effects
        WHERE workspace_id=w AND repo_id=r AND task_id=t AND state IN ('reserved','sending'));
    END $$;

    CREATE FUNCTION shepherd_dispatch.reserve_reminder(w uuid,r text,e bigint,h text,t uuid,k uuid,g integer,i text)
    RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      IF t IS NULL OR NOT shepherd_dispatch.check_writer(w,r,e,h,t) THEN RETURN false; END IF;
      INSERT INTO public.shepherd_effects(workspace_id,repo_id,epoch,task_id,effect_id,generation,kind,intent_hash,state)
        VALUES(w,r,e,t,k,g,'follow_up',i,'sending') ON CONFLICT DO NOTHING;
      RETURN FOUND;
    END $$;

    CREATE FUNCTION shepherd_dispatch.record_verified(w uuid,r text,e bigint,h text,t uuid,k uuid,g integer,i text,v text)
    RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      UPDATE public.shepherd_writers SET updated_at=clock_timestamp()
        WHERE workspace_id=w AND repo_id=r AND epoch=e AND writer_hash=h
          AND EXISTS(SELECT FROM shepherd_dispatch.lanes WHERE workspace_id=w AND repo_id=r);
      IF NOT FOUND OR v IS NULL OR v !~ '^relay-reply:[1-9][0-9]{0,19}$' THEN RETURN false; END IF;
      UPDATE public.shepherd_effects SET state='sent',evidence_id=v,updated_at=clock_timestamp()
        WHERE workspace_id=w AND repo_id=r AND epoch=e AND task_id=t AND effect_id=k
          AND generation=g AND intent_hash=i AND kind='follow_up' AND state='sending';
      RETURN FOUND;
    END $$;
    REVOKE ALL ON ALL FUNCTIONS IN SCHEMA shepherd_dispatch FROM PUBLIC;
  `);
  if (owner) await tx.exec(`RESET ROLE; REVOKE CREATE ON SCHEMA shepherd_dispatch FROM ${owner}`);
}

export async function installTestWriter(db: Database,b: ShepherdBinding) {
  await db.transaction(tx => writerFunctions(tx,b));
  await installWriter(db,b);
}
