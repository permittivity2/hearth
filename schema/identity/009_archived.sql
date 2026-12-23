-- identity 009: an account can be archived -- locked out of sign-in and mail like a disabled one, its sessions
-- ended, but meant to stay that way: out of the day-to-day lists, everything it owns kept, until it is restored
-- or deprovisioned. Every gate that asks for status 'active' keeps an archived account out by itself.
ALTER TABLE identity.accounts DROP CONSTRAINT accounts_status_check;
ALTER TABLE identity.accounts ADD CONSTRAINT accounts_status_check CHECK (status IN ('active', 'disabled', 'archived', 'deleted'));
ALTER TABLE identity.accounts ADD COLUMN archived_at timestamptz;
