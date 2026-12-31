-- contacts 003: a person's "Merge all" runs (docs/contacts.md, "Merge & fix"). One row per tier merged whole from the
-- Merge & fix page, the API (contacts-merge-all) or hearth-cli when it is too big for the request: the pairs to merge as
-- they were listed when the person pressed the button (`plan`, in order), how far the run is (`position`) and what became
-- of each pair (`results`: merged or skipped, with why). A row of kind contacts.merge in fleet.requests brings the worker
-- on the node whose Radicale is live; it merges pair by pair over CardDAV as the account, saves its place after every
-- pair, and a run that stopped (a restart, a crash) is taken up again by the minute's housekeeping from where it was.
-- Account-scoped: the page and the API list an account's own rows only. ON DELETE CASCADE: an account that goes takes
-- its runs with it; finished rows are purged after 30 days (`hearth contacts purge`). A new table: nothing of an
-- existing one changes.
CREATE TABLE contacts.merges (
    merge_id     bigserial   PRIMARY KEY,
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    email        text        NOT NULL,                       -- the account, as CardDAV names it (X-Remote-User)
    request_id   bigint,                                     -- the fleet.requests row carrying it now (a long run may take several)
    tier         text        NOT NULL CHECK (tier IN ('sure', 'likely')),
    state        text        NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    pairs_found  integer     NOT NULL DEFAULT 0,             -- the plan's length
    position     integer     NOT NULL DEFAULT 0,             -- pairs dealt with so far (a resumed run starts here)
    merged       integer     NOT NULL DEFAULT 0,
    skipped      integer     NOT NULL DEFAULT 0,
    plan         jsonb,                                      -- [ { keep, drop, keep_name, drop_name, why } ], in order
    results      jsonb,                                      -- [ { keep, drop, result, why } ], one per pair dealt with
    reasons      jsonb,                                      -- the first 50 skipped pairs as sentences
    attempts     integer     NOT NULL DEFAULT 0,             -- runs that took it again after a stop (5 at most)
    lease_until  timestamptz,                                -- a worker holds it until then (renewed after every pair)
    node         text,                                       -- the hostname that ran it last
    error        text,                                       -- why it failed
    asked_at     timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz,
    touched_at   timestamptz,
    ended_at     timestamptz
);
CREATE INDEX merges_account_idx ON contacts.merges (account_id, merge_id DESC);
CREATE INDEX merges_open_idx ON contacts.merges (asked_at) WHERE state IN ('queued', 'running');
