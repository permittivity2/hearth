-- identity 028: domains of an account's own (docs/domains.md "Domains of your own"; Hearth::Domains::Account). An account
-- leases a domain from the realm's pool (free for now), removes it (back to the pool), gives it to another account by an
-- OFFER the other accepts, or asks the owner for one by a REQUEST the owner approves. The owner itself stays where it
-- always was -- identity.domains.account_id, moved by the one assign of Hearth::Domains::Manage (the catch-all with it);
-- these tables only record how an account came to hold a domain and what waits for an answer. New tables only: no
-- column of an existing table is touched, so the migration is safe on a populated realm. IF NOT EXISTS everywhere
-- (several identity nodes apply their migrations at an upgrade).
--
--   domain_leases    one row per holding an account has through these doors: how it came (lease | offer | request |
--                    admin), since when, until when (expires_at NULL: no end -- leases are free and open-ended for now;
--                    billing comes later), and when and why it ended (removed | given | revoked | reassigned).
--                    One open lease per domain (the partial unique index).
--   domain_offers    a domain offered by its owner (from_account) -- or by an administrator for a domain with no owner
--                    (from_account NULL: the realm) -- to another account. The domain stays with the giver until the
--                    other accepts; withdrawn, declined, expired (expires_at passed) or void (the owner changed meanwhile).
--                    One open offer per domain at a time.
--   domain_requests  an account asking for a domain: its owner answers (approve moves it at once: the asker asked), or the
--                    realm's administrators when it has none. One open request per domain and asker; the per-account
--                    limit of open requests is a setting (domains.max_open_requests, 5).
CREATE TABLE IF NOT EXISTS identity.domain_leases (
    lease_id     bigserial   PRIMARY KEY,
    domain       text        NOT NULL CHECK (domain = lower(domain) AND domain <> ''),
    domain_uuid  uuid,                                                 -- identity.domains.uuid when the holding began
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    how          text        NOT NULL DEFAULT 'lease' CHECK (how IN ('lease', 'offer', 'request', 'admin')),
    price_cents  integer     NOT NULL DEFAULT 0 CHECK (price_cents >= 0),   -- free for now
    leased_at    timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz,                                          -- NULL: no end
    ended_at     timestamptz,
    ended_why    text,
    by_who       text        NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS domain_leases_open_idx ON identity.domain_leases (domain) WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS domain_leases_account_idx ON identity.domain_leases (account_id, leased_at DESC);

CREATE TABLE IF NOT EXISTS identity.domain_offers (
    offer_id     bigserial   PRIMARY KEY,
    domain       text        NOT NULL CHECK (domain = lower(domain) AND domain <> ''),
    from_account bigint      REFERENCES identity.accounts (account_id) ON DELETE CASCADE,   -- NULL: the realm (an administrator)
    to_account   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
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
    owner_id     bigint      REFERENCES identity.accounts (account_id) ON DELETE SET NULL,           -- the owner when asked; NULL: the realm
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
