/**
 * The runtime needs the schema from migrations 0172, 0177, 0178, 0179, 0180, 0182 and 0184.
 * A highest migration number cannot prove the batch committed. Inspect
 * public objects and effective runtime privileges rather than reading the
 * migration ledger. The operator still checks exact migration checksums.
 */
export const runtimeSchemaPresent = `
  NOT EXISTS (
    SELECT 1 FROM (VALUES
      ('human_inbox_dedupe_replays', 'SELECT INSERT DELETE',
       'workspace_id owner_user_id requester_agent_id item_kind idempotency_ref request_id terms_fingerprint created_at'),
      ('relay_task_loop_state', 'SELECT INSERT UPDATE',
       'task_id workspace_id activity_at epoch_at stalled_at marked_stalled prior_reconcile_state nudge_count ' ||
       'last_nudged_at next_action_at escalated_at escalation_request_id pr_synced_at updated_at'),
      ('relay_task_loop_actions', 'SELECT INSERT UPDATE DELETE',
       'id task_id workspace_id kind recipient detail attempts created_at sent_at outcome'),
      ('relay_task_outbox_cursors', 'SELECT INSERT UPDATE', 'consumer xact_id seq updated_at'),
      ('approval_preference_observations', 'SELECT INSERT',
       'request_id action_index model_version workspace_id owner_user_id action_class key_l0 key_l1 key_l2 ' ||
       'floor_reason features outcome latency_ms decided_auth_method request_created_at decided_at ingested_at'),
      ('approval_preference_shadow', 'SELECT INSERT',
       'request_id model_version config_hash workspace_id owner_user_id predicted actual confidence_lb ' ||
       'action_classes pattern_keys explanation request_created_at decided_at evaluated_at'),
      ('approval_preference_cursors', 'SELECT INSERT UPDATE', 'name workspace_id decided_at request_id updated_at'),
      ('linear_plugin_installs', 'SELECT INSERT UPDATE',
       'workspace_id provider_org_id provider_actor_id encrypted_credentials runner_hash webhook_id ' ||
       'team_ids enabled dry_run suggestions opted_out_teams opted_out_issues'),
      ('linear_plugin_user_opt_outs', 'SELECT INSERT DELETE', 'workspace_id user_id'),
      ('linear_plugin_issue_intake', 'SELECT INSERT UPDATE', 'workspace_id issue_id issue_key title observed_at'),
      ('linear_plugin_comment_bindings', 'SELECT INSERT UPDATE',
       'workspace_id comment_id issue_id retired custody_token erased'),
      ('mcp_chat_event_deliveries', 'SELECT UPDATE', 'callback_started_at callback_accepted_at'),
      ('ios_session_revocation_credentials', 'SELECT INSERT', 'session_id token_hash')
    ) AS required(table_name, operations, columns)
    LEFT JOIN pg_catalog.pg_class c ON c.oid = to_regclass('public.' || required.table_name)
    WHERE c.oid IS NULL OR c.relkind <> 'r'
       OR EXISTS (
         SELECT 1 FROM unnest(string_to_array(required.operations, ' ')) AS op(name)
         WHERE has_table_privilege(c.oid, op.name) IS NOT TRUE
       )
       OR EXISTS (
         SELECT 1 FROM unnest(string_to_array(required.columns, ' ')) AS col(name)
         WHERE NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_attribute a
           WHERE a.attrelid = c.oid AND a.attname = col.name AND a.attnum > 0 AND NOT a.attisdropped
         )
       )
  )
  AND EXISTS (
    SELECT 1 FROM pg_catalog.pg_index i
    JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
    WHERE i.indexrelid = to_regclass('public.human_inbox_dedupe_replays_created')
      AND i.indrelid = to_regclass('public.human_inbox_dedupe_replays')
      AND i.indisready AND i.indisvalid AND i.indpred IS NULL AND i.indnkeyatts = 1
      -- Retention scans ordered ranges. A hash index cannot supply that
      -- access path. Restricted runtimes may not read pg_am directly.
      AND pg_catalog.pg_index_column_has_property(i.indexrelid, 1, 'orderable') IS TRUE
      AND a.attname = 'created_at' AND NOT a.attisdropped
  )
`;
