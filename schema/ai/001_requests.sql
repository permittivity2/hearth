-- ai 001: one row per request that went through the AI service (hearth-ai), whether it
-- succeeded or not. This is the suite's record of what it asks a third party and what that
-- costs. No prompt or answer text is ever stored here: the callers hold the consent for the
-- content; this table holds the accounting. Not owned by an account (the account column is
-- an opaque key the caller chooses, never an identity.accounts id), so there is nothing to
-- cascade on deprovisioning.
CREATE SCHEMA IF NOT EXISTS ai;
CREATE TABLE IF NOT EXISTS ai.requests (
    id                 bigserial   PRIMARY KEY,
    created_at         timestamptz NOT NULL DEFAULT now(),
    client             text        NOT NULL,          -- the caller, by the name it sends (search, calendar, ...)
    consent            text        NOT NULL,          -- the consent the caller says this was made under (its notice's hash)
    account            text,                          -- opaque per-account key from the caller, if it sends one
    model              text,                          -- what was asked for
    model_used         text,                          -- what answered (a server-side fallback may differ)
    status             integer     NOT NULL,          -- upstream HTTP status; 0 = never reached; 429 = our own budget
    error              text,
    latency_ms         integer,
    input_tokens       integer,
    output_tokens      integer,
    cache_read_tokens  integer,
    cache_write_tokens integer,
    max_tokens         integer
);
CREATE INDEX IF NOT EXISTS ai_requests_client_day_idx ON ai.requests (client, created_at);
CREATE INDEX IF NOT EXISTS ai_requests_account_idx ON ai.requests (account, created_at) WHERE account IS NOT NULL;
