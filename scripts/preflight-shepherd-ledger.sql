-- Read only. Run after draining ledger writers. See src/shepherd/ledger.md
-- for upgrade, change-of-workflow and rollback gates. No decision content.
SELECT t.workspace_id, s.repo_id, s.task_id, t.revision,
       s.next_check_at IS NOT NULL AS open_task,
       s.details->>'ownerRequestId' IS NOT NULL AS stored_reference,
       s.details->>'branch' IS NOT NULL AND t.pr_url IS NOT NULL AS branch_and_pull,
       s.details->>'watchRefresh' IS NOT NULL AS pending_refresh,
       s.details @> '{"hold":true}'::jsonb AS held
  FROM shepherd_tasks s JOIN relay_tasks t ON t.id=s.task_id
 WHERE s.next_check_at IS NOT NULL OR s.details->>'ownerRequestId' IS NOT NULL
 ORDER BY t.workspace_id, s.repo_id, s.task_id;
