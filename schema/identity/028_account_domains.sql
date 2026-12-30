-- identity 028: leasing domains (docs/domains.md "Leasing domains"; Hearth::Domains::Account). The realm (its operator)
-- registers each domain at a registrar for a term and is always its registrant: a domain is never in an account's name.
-- An account LEASES from the realm a part of what the domain does -- its mail, its catch-all, the masked addresses at it --
-- for a term of whole years: from the realm's pool (free for now), by an OFFER another holder makes and it accepts, or by
-- a REQUEST the holder (or, for a domain leased to nobody, an administrator) approves. The holder itself stays where it
-- always was -- identity.domains.account_id, moved by the one assign of Hearth::Domains::Manage (the catch-all with it);
-- these tables record the lease and what waits for an answer. New tables only: no column of an existing table is
-- touched, so the migration is safe on a populated realm. IF NOT EXISTS everywhere (several identity nodes apply their
-- migrations at an upgrade).
--
--   domain_leases    one row per lease: how it came (lease | offer | request | admin), since when, its term in years and
--                    when it runs out (term_years / expires_at NULL: no end -- a domain an administrator assigned), the
--                    last renewal, the reminder mailed before the end (once), and when and why it ended (removed | given |
--                    revoked | expired | reassigned). An offer or an approved request hands the lease on with the same
--                    expires_at (a new row, the same end). One open lease per domain (the partial unique index).
--   domain_offers    a lease offered by its holder (from_account) to another account -- or by an administrator for a domain
--                    leased to nobody (from_account NULL: the realm, with the term it offers, term_years). The lease stays
--                    with the giver until the other accepts; withdrawn, declined, expired or void (the holder changed).
--                    One open offer per domain at a time.
--   domain_requests  an account asking for the lease of a domain: its holder answers (approve hands the lease on at once),
--                    or the realm's administrators when it has none (term_years: the term asked for then). One open
--                    request per domain and asker; the per-account limit is a setting (domains.max_open_requests, 5).
CREATE TABLE IF NOT EXISTS identity.domain_leases (
    lease_id     bigserial   PRIMARY KEY,
    domain       text        NOT NULL CHECK (domain = lower(domain) AND domain <> ''),
    domain_uuid  uuid,                                                 -- identity.domains.uuid when the lease began
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    how          text        NOT NULL DEFAULT 'lease' CHECK (how IN ('lease', 'offer', 'request', 'admin')),
    price_cents  integer     NOT NULL DEFAULT 0 CHECK (price_cents >= 0),   -- free for now
    leased_at    timestamptz NOT NULL DEFAULT now(),
    term_years   integer     CHECK (term_years IS NULL OR term_years > 0),  -- the years leased so far (renewals add)
    expires_at   timestamptz,                                          -- NULL: no end
    renewed_at   timestamptz,
    reminded_at  timestamptz,                                          -- the mail before the end went (once)
    ended_at     timestamptz,
    ended_why    text,
    by_who       text        NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS domain_leases_open_idx ON identity.domain_leases (domain) WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS domain_leases_account_idx ON identity.domain_leases (account_id, leased_at DESC);
CREATE INDEX IF NOT EXISTS domain_leases_expires_idx ON identity.domain_leases (expires_at) WHERE ended_at IS NULL;

CREATE TABLE IF NOT EXISTS identity.domain_offers (
    offer_id     bigserial   PRIMARY KEY,
    domain       text        NOT NULL CHECK (domain = lower(domain) AND domain <> ''),
    from_account bigint      REFERENCES identity.accounts (account_id) ON DELETE CASCADE,   -- NULL: the realm (an administrator)
    to_account   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    term_years   integer     CHECK (term_years IS NULL OR term_years > 0),                  -- the realm's offer: the term offered
    state        text        NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'accepted', 'declined', 'withdrawn', 'expired', 'void')),
    note         text        NOT NULL DEFAULT '' CHECK (length(note) <= 500),
    by_who       text        NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    ended_at     timestamptz,
    ended_by     text
);
CREATE UNIQUE INDEX IF NOT EXISTS domain_offers_open_idx ON identity.domain_offers (domain) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS domain_offers_to_idx ON identity.domain_offers (to_account, created_at DESC);
CREATE INDEX IF NOT EXISTS domain_offers_from_idx ON identity.domain_offers (from_account, created_at DESC);

CREATE TABLE IF NOT EXISTS identity.domain_requests (
    request_id   bigserial   PRIMARY KEY,
    domain       text        NOT NULL CHECK (domain = lower(domain) AND domain <> ''),
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,   -- who asks
    holder_id    bigint      REFERENCES identity.accounts (account_id) ON DELETE SET NULL,           -- the holder now; NULL: the realm
    term_years   integer     CHECK (term_years IS NULL OR term_years > 0),                           -- asked for (a domain leased to nobody)
    state        text        NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'approved', 'declined', 'withdrawn', 'expired', 'void')),
    message      text        NOT NULL DEFAULT '' CHECK (length(message) <= 500),
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    ended_at     timestamptz,
    ended_by     text
);
CREATE UNIQUE INDEX IF NOT EXISTS domain_requests_open_idx ON identity.domain_requests (domain, account_id) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS domain_requests_account_idx ON identity.domain_requests (account_id, created_at DESC);
CREATE INDEX IF NOT EXISTS domain_requests_domain_idx ON identity.domain_requests (domain, created_at DESC);
