-- billing 002: Stripe's subscriptions mirrored, their lines, the checkouts Hearth started, and the entitlements -- what an
-- account may use because of a purchase or a gift (docs/billing.md). The mirror is written only from an object fetched
-- fresh from Stripe (a webhook's own copy is never trusted: events arrive out of order); the entitlements are derived
-- from it. Nothing reads the entitlements to change a limit in this release: their effects are a later stage.
CREATE TABLE billing.subscriptions (
    subscription_id        bigserial   PRIMARY KEY,
    account_id             bigint      REFERENCES identity.accounts (account_id) ON DELETE SET NULL,
    customer_id            bigint      NULL REFERENCES billing.customers (customer_id) ON DELETE SET NULL,
    stripe_subscription_id text        NOT NULL UNIQUE,
    mode                   text        NOT NULL CHECK (mode IN ('test', 'live')),
    status                 text        NOT NULL,                       -- Stripe's: active, past_due, unpaid, canceled, incomplete, incomplete_expired, trialing, paused
    current_period_start   timestamptz NULL,
    current_period_end     timestamptz NULL,
    cancel_at_period_end   boolean     NOT NULL DEFAULT false,
    canceled_at            timestamptz NULL,
    ended_at               timestamptz NULL,
    stripe_created         timestamptz NULL,
    last_synced_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX subscriptions_account_idx ON billing.subscriptions (account_id);

CREATE TABLE billing.subscription_items (
    item_id          bigserial PRIMARY KEY,
    subscription_id  bigint    NOT NULL REFERENCES billing.subscriptions (subscription_id) ON DELETE CASCADE,
    stripe_item_id   text      NOT NULL UNIQUE,
    price_id         bigint    NULL REFERENCES billing.prices (price_id) ON DELETE SET NULL,
    stripe_price_id  text      NULL,
    lookup_key       text      NULL,
    quantity         integer   NOT NULL DEFAULT 1                     -- the number of 100 GB blocks, for a block product
);

-- a Checkout session Hearth asked Stripe for: the row's id is the Idempotency-Key of the call, so a retried call never makes
-- a second session; the person pays on Stripe's page, and nothing is granted until Stripe's webhook says so
CREATE TABLE billing.checkouts (
    checkout_id       bigserial   PRIMARY KEY,
    account_id        bigint      REFERENCES identity.accounts (account_id) ON DELETE SET NULL,
    customer_id       bigint      NULL REFERENCES billing.customers (customer_id) ON DELETE SET NULL,
    price_id          bigint      NULL REFERENCES billing.prices (price_id) ON DELETE SET NULL,
    lookup_key        text        NOT NULL,
    quantity          integer     NOT NULL CHECK (quantity > 0),
    mode              text        NOT NULL CHECK (mode IN ('test', 'live')),
    state             text        NOT NULL DEFAULT 'creating' CHECK (state IN ('creating', 'open', 'complete', 'expired', 'failed')),
    stripe_session_id text        NULL UNIQUE,
    url               text        NULL,
    expires_at        timestamptz NULL,
    asked_by          text        NULL,                                -- who asked: the account's address, an operator, the API's app
    error             text        NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    completed_at      timestamptz NULL
);

CREATE TABLE billing.entitlements (
    entitlement_id  bigserial   PRIMARY KEY,
    account_id      bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    kind            text        NOT NULL CHECK (kind IN ('storage_mail', 'storage_drive', 'offsite_backup', 'domain_licence', 'vault')),
    quantity        integer     NOT NULL DEFAULT 1 CHECK (quantity >= 0),
    subject         text        NULL,                                  -- the domain name of a licence
    source          text        NOT NULL CHECK (source IN ('stripe', 'manual', 'perk')),
    item_id         bigint      NULL REFERENCES billing.subscription_items (item_id) ON DELETE SET NULL,
    stripe_item_id  text        NULL UNIQUE,                           -- the subscription line it comes from (source stripe)
    stripe_subscription_id text NULL,                                  -- ... and its subscription
    state           text        NOT NULL CHECK (state IN ('active', 'grace', 'paused', 'ended')),
    starts_at       timestamptz NULL,
    ends_at         timestamptz NULL,
    granted_by      text        NULL,                                  -- a manual grant: who, and why
    reason          text        NULL,
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX entitlements_account_idx ON billing.entitlements (account_id);
