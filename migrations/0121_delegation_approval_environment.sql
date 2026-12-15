-- Additive environment binding for owner approvals and their requests.
-- Existing records predate the explicit scope; NULL resolves to this control plane.
ALTER TABLE delegation_approval_requests
  ADD COLUMN environment text;

ALTER TABLE delegation_approvals
  ADD COLUMN environment text;
