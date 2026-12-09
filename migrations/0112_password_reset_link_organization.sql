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

-- The organization an unproven password is confined to: the one whose invite
-- link or reset link set it. NULL exactly when the address is proven. The
-- password is usable only while the person belongs to no other
-- organization: joining another one, by any path, deletes it and revokes
-- every session, pending device approval and device credential of the
-- person (a session of this password could otherwise switch into the new
-- membership). The session the joining sign-in issues afterwards stays.
-- Deleting that organization deletes the password.
--
-- Concurrency: a password sign-in re-reads the credential FOR SHARE as the
-- last step of its transaction (PasswordStore.assertCredentialUnchanged).
-- If it got there first, the DELETE below waits for it to commit, and the
-- revocations that follow (new statements) see its session. If the DELETE
-- got there first, the sign-in finds no credential and rolls back. Expiring
-- approvals first waits on a device poll in flight; the second session pass
-- sees what it, or a Desktop handoff exchange the first pass waited on,
-- committed.
ALTER TABLE password_credentials
  ADD COLUMN IF NOT EXISTS confined_organization_id uuid REFERENCES organizations(id) ON DELETE CASCADE;
ALTER TABLE password_credentials DROP CONSTRAINT IF EXISTS password_credentials_confinement;
ALTER TABLE password_credentials ADD CONSTRAINT password_credentials_confinement
  CHECK (address_proven = (confined_organization_id IS NULL));

CREATE OR REPLACE FUNCTION end_confined_password_on_other_membership() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  DELETE FROM password_credentials
   WHERE user_id = NEW.user_id
     AND confined_organization_id IS NOT NULL
     AND confined_organization_id <> NEW.organization_id;
  IF FOUND THEN
    UPDATE device_authorizations
       SET status = 'expired', updated_at = now()
     WHERE approved_by_user_id = NEW.user_id AND status = 'approved';
    UPDATE token_sessions
       SET revoked_at = now(), revoked_reason = 'confined_password_ended', updated_at = now()
     WHERE user_id = NEW.user_id AND revoked_at IS NULL;
    UPDATE token_sessions
       SET revoked_at = now(), revoked_reason = 'confined_password_ended', updated_at = now()
     WHERE user_id = NEW.user_id AND revoked_at IS NULL;
    -- Every device credential of the person, including the shared web one
    -- (session_id NULL), as revokeAllForUser does.
    UPDATE person_device_credentials
       SET revoked_at = now(), upstream_revoked_at = NULL, updated_at = now()
     WHERE user_id = NEW.user_id AND revoked_at IS NULL;
  END IF;
  RETURN NULL;
END $$;

DROP TRIGGER IF EXISTS end_confined_password_on_other_membership ON organization_memberships;
CREATE TRIGGER end_confined_password_on_other_membership
  AFTER INSERT ON organization_memberships
  FOR EACH ROW EXECUTE FUNCTION end_confined_password_on_other_membership();
