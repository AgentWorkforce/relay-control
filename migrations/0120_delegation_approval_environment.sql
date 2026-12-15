-- Additive environment binding for owner approvals and their requests.
-- Existing records predate the explicit scope and use the production default.
ALTER TABLE delegation_approval_requests
  ADD COLUMN environment text NOT NULL DEFAULT 'production';

ALTER TABLE delegation_approvals
  ADD COLUMN environment text NOT NULL DEFAULT 'production';
