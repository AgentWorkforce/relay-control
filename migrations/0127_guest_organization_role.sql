-- Allow the limited 'guest' organization role on memberships and invitations.
-- Widens two CHECK constraints: every stored row already satisfies them, and no
-- row changes. 0126 is left for a migration already in review.
ALTER TABLE organization_memberships
  DROP CONSTRAINT membership_role,
  ADD CONSTRAINT membership_role CHECK (role IN ('owner', 'admin', 'member', 'guest'));
ALTER TABLE organization_invitations
  DROP CONSTRAINT invitation_role,
  ADD CONSTRAINT invitation_role CHECK (role IN ('owner', 'admin', 'member', 'guest'));
