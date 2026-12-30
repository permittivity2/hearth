-- identity 024: domain purchases (docs/domains.md "Buying a domain"; Hearth::Domains::Buy). One row per ATTEMPT to buy a
-- domain at a registrar account, written BEFORE the order leaves: its Idempotency-Key is here first, so a crash, a
-- failover of the domains vip or the administrator's own re-run within the registrar's 24 hours sends the SAME key and
-- gets the first order back -- never a second order, never a second charge.
--   state  sent     the order left (or was about to): the outcome is unknown until the registrar answers; a re-run reuses
--                   the key (within 24 hours of sent_at; after that the row says to look in the account by hand)
--          ordered  the registrar took it: order_id, the price paid
--          failed   the registrar refused it in words (error): nothing was bought; a new attempt gets a new key
-- A dry run writes no row: it buys nothing and needs no key.
CREATE TABLE IF NOT EXISTS identity.domain_purchases (
    purchase_id  bigserial   PRIMARY KEY,
    domain       text        NOT NULL CHECK (domain = lower(domain) AND domain <> ''),
    registrar    text        NOT NULL,                          -- the account's name under features.registrar.providers
    years        integer     NOT NULL DEFAULT 1 CHECK (years > 0),
    cost_cents   integer     NOT NULL CHECK (cost_cents > 0),   -- the registrar's own price, as confirmed
    idem_key     text        NOT NULL UNIQUE,                   -- the Idempotency-Key the order carries (a v4 UUID)
    state        text        NOT NULL DEFAULT 'sent' CHECK (state IN ('sent', 'ordered', 'failed')),
    order_id     text,
    request_id   text,                                          -- the registrar's requestId of the last answer
    error        text,
    by_who       text        NOT NULL DEFAULT '',
    node         text        NOT NULL DEFAULT '',
    sent_at      timestamptz NOT NULL DEFAULT now(),
    ended_at     timestamptz,
    answer       jsonb
);
CREATE INDEX IF NOT EXISTS domain_purchases_domain_idx ON identity.domain_purchases (domain, sent_at DESC);
-- one unresolved order per domain at a time: a second 'sent' row for the same domain cannot exist
CREATE UNIQUE INDEX IF NOT EXISTS domain_purchases_one_open_idx ON identity.domain_purchases (domain) WHERE state = 'sent';
