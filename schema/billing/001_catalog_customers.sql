-- billing 001: the realm's billing switches, the catalog and the customers (docs/billing.md). Stripe keeps the money (the
-- card, the charge, the retries, the invoice PDF); Hearth keeps the meaning. All money is integer cents. A price row has a
-- start and an end, so an old invoice never changes when a price does: a new amount is a new lookup key (`-v2`), the old
-- price is retired (ends_at) and `hearth billing catalog sync` archives it in Stripe.
CREATE SCHEMA IF NOT EXISTS billing;

-- one row: the realm's switches and what the runs remember. `mode` is recorded at the first call that reaches Stripe
-- (test or live, from features.billing.mode); from then on a node whose config or key says the other mode is refused, so
-- a test key can never write into a live realm's records or the reverse.
CREATE TABLE billing.settings (
    id                 smallint    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    mode               text        NULL CHECK (mode IN ('test', 'live')),
    currency           text        NOT NULL DEFAULT 'usd',
    grace_days         integer     NOT NULL DEFAULT 14,
    dunning            jsonb       NOT NULL DEFAULT '[]'::jsonb,       -- the reminder ladder (a later stage)
    stripe_account     text        NULL,                               -- acct_... the key belongs to (status asks)
    webhook            jsonb       NOT NULL DEFAULT '{}'::jsonb,       -- the endpoint as the last check found it: {url, id, ok, status, checked_at, error}
    last_reconcile_at  timestamptz NULL,
    last_reconcile     jsonb       NULL,                               -- what the last reconcile did (counts, errors)
    last_event_created bigint      NULL,                               -- the newest Stripe event time (epoch) the reconcile has seen
    updated_at         timestamptz NOT NULL DEFAULT now()
);
INSERT INTO billing.settings (id) VALUES (1);

-- a thing for sale; `key` is Hearth's name for it (storage-mail), `kind` what it unlocks (an entitlement kind)
CREATE TABLE billing.products (
    product_id        bigserial   PRIMARY KEY,
    key               text        NOT NULL UNIQUE CHECK (key ~ '^[a-z][a-z0-9-]*$'),
    name              text        NOT NULL,
    description       text        NULL,
    kind              text        NOT NULL CHECK (kind IN ('storage_mail', 'storage_drive', 'offsite_backup', 'domain_licence', 'vault')),
    unit              text        NOT NULL CHECK (unit IN ('block_100gb', 'domain', 'flat')),
    active            boolean     NOT NULL DEFAULT true,
    stripe_product_id text        NULL,
    synced_at         timestamptz NULL,
    created_at        timestamptz NOT NULL DEFAULT now()
);

-- one price of a product, by its lookup key (offsite-100gb-year-v1): the same key in test and in live mode
CREATE TABLE billing.prices (
    price_id        bigserial   PRIMARY KEY,
    product_id      bigint      NOT NULL REFERENCES billing.products (product_id) ON DELETE CASCADE,
    lookup_key      text        NOT NULL UNIQUE CHECK (lookup_key ~ '^[a-z0-9][a-z0-9_-]*$'),
    cents           integer     NOT NULL CHECK (cents >= 0),
    currency        text        NOT NULL DEFAULT 'usd',
    interval        text        NOT NULL CHECK (interval IN ('month', 'year', 'once')),
    tax_inclusive   boolean     NULL,                                  -- NULL: not said (the tax rules are a later stage)
    starts_at       timestamptz NOT NULL DEFAULT now(),
    ends_at         timestamptz NULL,                                  -- retired from then on: archived in Stripe by the sync
    active          boolean     NOT NULL DEFAULT true,
    stripe_price_id text        NULL,
    synced_at       timestamptz NULL
);
CREATE INDEX prices_product_idx ON billing.prices (product_id);

-- an account <-> a Stripe customer, per mode. Kept after the account is deleted (account_id NULL): the records of what
-- was bought and paid stay.
CREATE TABLE billing.customers (
    customer_id        bigserial   PRIMARY KEY,
    account_id         bigint      REFERENCES identity.accounts (account_id) ON DELETE SET NULL,
    email              text        NOT NULL,
    stripe_customer_id text        NOT NULL UNIQUE,
    mode               text        NOT NULL CHECK (mode IN ('test', 'live')),
    country            text        NULL,                               -- the billing address, for the tax line (a later stage)
    state              text        NULL,
    postcode           text        NULL,
    created_at         timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX customers_account_mode_key ON billing.customers (account_id, mode) WHERE account_id IS NOT NULL;
