-- A password reset link an owner or admin creates for a member (no email)
-- belongs to the organization it was created in: completing it is refused
-- unless the person is still a member of that organization and belongs to,
-- and has an open invite to, no other organization. An emailed reset (the
-- mailbox is the proof) leaves it NULL. Deleting the organization deletes
-- its outstanding links.
ALTER TABLE password_reset_tokens
  ADD COLUMN IF NOT EXISTS organization_id uuid REFERENCES organizations(id) ON DELETE CASCADE;
