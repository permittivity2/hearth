-- identity 021: the suite's domains (docs/domains.md): one row per domain the suite serves or is bringing in -- who
-- owns it (an account, or nobody), at which registrar account (the name under features.registrar.providers; '' when
-- none is known), where it is in its life, and what the last checks said: the registrar's standing (hourly at most)
-- and the glue as two public resolvers see it (every 5 minutes while it is pending). The rows are written by
-- `hearth domains import|check` (Hearth::Domains) on a node with the domains feature and read by the admin page,
-- the API and the doctor. The owner is an account: a deleted account leaves the domain with nobody (SET NULL), it
-- never takes the domain with it. IF NOT EXISTS: several identity nodes apply their migrations at an upgrade.
CREATE TABLE IF NOT EXISTS identity.domains (
    domain            text        PRIMARY KEY CHECK (domain = lower(domain) AND domain <> ''),
    registrar         text        NOT NULL DEFAULT '',            -- the provider account's name, '' = unknown / by hand
    account_id        bigint      REFERENCES identity.accounts (account_id) ON DELETE SET NULL,   -- the owner; NULL = no user
    state             text        NOT NULL DEFAULT 'added' CHECK (state IN ('added', 'glue-pending', 'active', 'removing')),
    base              boolean     NOT NULL DEFAULT false,         -- the suite's own base_domain
    added_at          timestamptz NOT NULL DEFAULT now(),
    added_by          text        NOT NULL DEFAULT '',
    state_at          timestamptz NOT NULL DEFAULT now(),
    active_since      timestamptz,
    notes             text        NOT NULL DEFAULT '',
    -- the registrar's word, the last time it was asked
    reg_checked_at    timestamptz,
    reg_ok            boolean,                                    -- in good standing: registered, not expired, not on hold
    reg_status        text,
    reg_expires       date,
    reg_locked        boolean,
    reg_auto_renew    boolean,
    reg_whois_privacy boolean,
    reg_nameservers   text[],
    reg_error         text,
    -- the glue as the public resolvers see it: { "<resolver>": { ns: [...], a: { host: [ips] }, ok, error, at } }
    glue_checked_at   timestamptz,
    glue_ok           boolean,
    glue              jsonb,
    expected          jsonb                                       -- what the check compared against: { nameservers, addresses }
);
CREATE INDEX IF NOT EXISTS domains_account_idx ON identity.domains (account_id);
CREATE INDEX IF NOT EXISTS domains_state_idx ON identity.domains (state);
