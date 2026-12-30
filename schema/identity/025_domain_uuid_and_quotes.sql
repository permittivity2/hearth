-- identity 025: a uuid per domain, and the purchase quotes (docs/domains.md "Confirming with the domain's id", "Buying a
-- domain"). A change that cannot be taken back -- the nameservers at the registrar, a removal, a purchase -- is confirmed
-- with the domain's name AND an id the list shows, so a name typed from memory, or a script run against the wrong realm,
-- does nothing.
--   identity.domains.uuid   made once per row (a row a release before this one made gets one here; a new row gets one
--                           at its insert), unique, never changed: it stays through a removal and a restore (the row is
--                           the same); a domain added again after its tombstone is a new row with a new id
--   identity.domain_quotes  a dry run of a purchase that found nothing in the way: the price the registrar gave, for one
--                           domain at one registrar account, good for 15 minutes and for ONE order -- the real order
--                           names it (quote_id) and the price typed must be its price
-- Safe on a populated table: ADD COLUMN with a volatile default fills every existing row with its own value in the one
-- statement (the table is small: a realm's domains); IF NOT EXISTS everywhere (several identity nodes apply at an upgrade).
ALTER TABLE identity.domains ADD COLUMN IF NOT EXISTS uuid uuid NOT NULL DEFAULT gen_random_uuid();
CREATE UNIQUE INDEX IF NOT EXISTS domains_uuid_idx ON identity.domains (uuid);

CREATE TABLE IF NOT EXISTS identity.domain_quotes (
    quote_id    uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    domain      text        NOT NULL CHECK (domain = lower(domain) AND domain <> ''),
    registrar   text        NOT NULL,                            -- the account's name under features.registrar.providers
    years       integer     NOT NULL DEFAULT 1 CHECK (years > 0),
    cost_cents  integer     NOT NULL CHECK (cost_cents > 0),     -- the registrar's price at the dry run
    by_who      text        NOT NULL DEFAULT '',
    node        text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL DEFAULT now() + interval '15 minutes',
    used_at     timestamptz,                                     -- the order that named it (once: never again)
    purchase_id bigint      REFERENCES identity.domain_purchases (purchase_id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS domain_quotes_domain_idx ON identity.domain_quotes (domain, created_at DESC);
