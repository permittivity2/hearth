-- billing 003: Stripe's invoices mirrored for the pages and the API (number, status, totals, the hosted page and the PDF),
-- their lines, each payment attempt, credits outside an invoice, and the configured tax lines (docs/billing.md). Money in
-- integer cents. The invoice PDF stays Stripe's: only its link is here.
CREATE TABLE billing.invoices (
    invoice_id        bigserial   PRIMARY KEY,
    account_id        bigint      REFERENCES identity.accounts (account_id) ON DELETE SET NULL,
    customer_id       bigint      NULL REFERENCES billing.customers (customer_id) ON DELETE SET NULL,
    subscription_id   bigint      NULL REFERENCES billing.subscriptions (subscription_id) ON DELETE SET NULL,
    stripe_invoice_id text        NOT NULL UNIQUE,
    mode              text        NOT NULL CHECK (mode IN ('test', 'live')),
    number            text        NULL,
    status            text        NOT NULL,                            -- draft, open, paid, uncollectible, void
    currency          text        NOT NULL DEFAULT 'usd',
    period_start      timestamptz NULL,
    period_end        timestamptz NULL,
    subtotal          integer     NOT NULL DEFAULT 0,
    tax               integer     NOT NULL DEFAULT 0,
    total             integer     NOT NULL DEFAULT 0,
    amount_paid       integer     NOT NULL DEFAULT 0,
    amount_due        integer     NOT NULL DEFAULT 0,
    hosted_url        text        NULL,
    pdf_url           text        NULL,
    stripe_created    timestamptz NULL,
    last_synced_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX invoices_account_idx ON billing.invoices (account_id, stripe_created DESC);

CREATE TABLE billing.invoice_lines (
    line_id        bigserial   PRIMARY KEY,
    invoice_id     bigint      NOT NULL REFERENCES billing.invoices (invoice_id) ON DELETE CASCADE,
    stripe_line_id text        NULL,
    kind           text        NOT NULL DEFAULT 'block' CHECK (kind IN ('block', 'overage', 'domain', 'tax', 'credit', 'other')),
    description    text        NULL,
    lookup_key     text        NULL,
    quantity       integer     NULL,
    period_start   timestamptz NULL,
    period_end     timestamptz NULL,
    amount         integer     NOT NULL DEFAULT 0
);
CREATE INDEX invoice_lines_invoice_idx ON billing.invoice_lines (invoice_id);

-- one row per attempt at paying an invoice (attempt = Stripe's attempt_count when it was seen)
CREATE TABLE billing.payments (
    payment_id  bigserial   PRIMARY KEY,
    invoice_id  bigint      NOT NULL REFERENCES billing.invoices (invoice_id) ON DELETE CASCADE,
    attempt     integer     NOT NULL DEFAULT 1,
    method      text        NULL,                                      -- card, cashapp (when Stripe says)
    cents       integer     NOT NULL DEFAULT 0,
    status      text        NOT NULL,                                  -- succeeded, failed, pending
    failure     text        NULL,                                      -- the words, when it failed
    at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (invoice_id, attempt)
);

-- credits and debits outside an invoice (a later stage writes them)
CREATE TABLE billing.balance_events (
    balance_event_id   bigserial   PRIMARY KEY,
    account_id         bigint      REFERENCES identity.accounts (account_id) ON DELETE SET NULL,
    cents              integer     NOT NULL,                           -- negative = a credit
    reason             text        NOT NULL,
    by_whom            text        NULL,
    stripe_txn_id      text        NULL UNIQUE,
    at                 timestamptz NOT NULL DEFAULT now()
);

-- the configured tax line by the customer's location, never hard-coded (a later stage reads them)
CREATE TABLE billing.tax_rules (
    tax_rule_id        bigserial   PRIMARY KEY,
    country            text        NOT NULL,
    region             text        NULL,
    basis_points       integer     NOT NULL CHECK (basis_points >= 0),
    label              text        NOT NULL,
    inclusive          boolean     NOT NULL DEFAULT false,
    starts_at          timestamptz NOT NULL DEFAULT now(),
    ends_at            timestamptz NULL,
    stripe_tax_rate_id text        NULL
);
