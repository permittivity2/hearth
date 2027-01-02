-- identity 034: the Vault's availability (docs/vault.md; Hearth::Identity::Vault). Whether an account MAY turn its Vault on,
-- never whether it did.
--
--   vault_grants      who may enrol and until when: one row per grant. source: `admin` (an administrator or an operator
--                     granted it), `stripe` (a payment, later), `realm-default` (reserved; the realm-wide default is the
--                     setting vault.available_to_all in the config, not rows). starts_at/ends_at: a term (ends_at NULL = no
--                     end, "0 = forever"). granted_by: the address (or `operator`, `stripe`) that made it; note: a few
--                     words. revoked_at: taken back (the row stays as the history). A grant is ACTIVE when it is not
--                     revoked, has started, and has no end or one in the future.
--   vault_enrollment  whether the person enrolled: a row per account once they do (the enrolment step comes later: nothing
--                     writes here yet). Administrators may see that the row exists and nothing else about it.
--   vault_available() true when a grant is active at the given time, or the realm's default (a parameter: the config is not
--                     in the database) says so.
--
-- New tables and a function: safe on a populated realm. IF NOT EXISTS / OR REPLACE everywhere (several identity nodes apply
-- their migrations at an upgrade).
CREATE TABLE IF NOT EXISTS identity.vault_grants (
    grant_id    bigserial   PRIMARY KEY,
    account_id  bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    source      text        NOT NULL DEFAULT 'admin' CHECK (source IN ('admin', 'stripe', 'realm-default')),
    starts_at   timestamptz NOT NULL DEFAULT now(),
    ends_at     timestamptz,
    granted_by  text        NOT NULL DEFAULT '' CHECK (length(granted_by) <= 254),
    note        text        NOT NULL DEFAULT '' CHECK (length(note) <= 200),
    created_at  timestamptz NOT NULL DEFAULT now(),
    revoked_at  timestamptz,
    CHECK (ends_at IS NULL OR ends_at > starts_at)
);
CREATE INDEX IF NOT EXISTS vault_grants_account_idx ON identity.vault_grants (account_id, created_at DESC);

CREATE TABLE IF NOT EXISTS identity.vault_enrollment (
    account_id  bigint      PRIMARY KEY REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    enrolled_at timestamptz NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION identity.vault_available(p_account bigint, p_now timestamptz DEFAULT now(), p_realm_default boolean DEFAULT false)
RETURNS boolean LANGUAGE sql STABLE AS $fn$
    SELECT coalesce(p_realm_default, false) OR EXISTS (
        SELECT 1 FROM identity.vault_grants g
         WHERE g.account_id = p_account AND g.revoked_at IS NULL AND g.starts_at <= p_now AND (g.ends_at IS NULL OR g.ends_at > p_now))
$fn$;
