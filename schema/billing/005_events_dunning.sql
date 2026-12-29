-- billing 005: every event Stripe sent (or the reconcile found), stored once by its id before anything else is done with
-- it -- a repeat finds the row and is answered at once -- and processed by fetching the object it names fresh from Stripe;
-- and the dunning ladder's place per account (a later stage). docs/billing.md "Webhooks".
CREATE TABLE billing.stripe_events (
    event_id       text        PRIMARY KEY,                            -- evt_...
    type           text        NOT NULL,
    livemode       boolean     NOT NULL DEFAULT false,
    api_version    text        NULL,
    stripe_created timestamptz NULL,
    object_type    text        NULL,                                   -- what data.object is: subscription, invoice, checkout.session ...
    object_id      text        NULL,
    source         text        NOT NULL DEFAULT 'webhook' CHECK (source IN ('webhook', 'reconcile', 'replay')),
    received_at    timestamptz NOT NULL DEFAULT now(),
    attempts       integer     NOT NULL DEFAULT 0,
    processed_at   timestamptz NULL,
    result         text        NULL,                                   -- what processing did, in words
    error          text        NULL,                                   -- the last failure (cleared by a success)
    payload        jsonb       NOT NULL
);
CREATE INDEX stripe_events_pending_idx ON billing.stripe_events (received_at) WHERE processed_at IS NULL;

CREATE TABLE billing.dunning (
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    stage        text        NOT NULL,
    since        timestamptz NOT NULL DEFAULT now(),
    next_mail_at timestamptz NULL,
    PRIMARY KEY (account_id)
);
