-- A password reset link an owner or admin creates for a member (no email)
-- belongs to the organization it was created in: completing it is refused
-- unless the person is still a member of that organization and belongs to,
-- and has an open invite to, no other organization. An emailed reset (the
-- mailbox is the proof) leaves it NULL. Deleting the organization deletes
-- its outstanding links.
ALTER TABLE password_reset_tokens
  ADD COLUMN IF NOT EXISTS organization_id uuid REFERENCES organizations(id) ON DELETE CASCADE;

-- Whether the address of a password was proven by its mailbox. A password
-- chosen from an invite link or an owner's reset link proves only what that
-- organization asserted: signing in with it is not treated as a verified
-- address, so it accepts no other organization's open invite without that
-- invite's own link, and earns no admin-email grant or domain auto-join.
-- An emailed registration or reset proves it again. Existing credentials
-- keep today's behaviour (true).
ALTER TABLE password_credentials
  ADD COLUMN IF NOT EXISTS address_proven boolean NOT NULL DEFAULT true;
