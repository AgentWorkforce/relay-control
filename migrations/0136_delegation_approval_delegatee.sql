ALTER TABLE delegation_approval_requests
  ADD COLUMN delegatee_agent_id text,
  ADD COLUMN delegatee_address text;

ALTER TABLE delegation_approvals
  ADD COLUMN delegatee_agent_id text;
