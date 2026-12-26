-- calendar 003: a person's calendar imports (docs/calendar.md, "Importing a calendar"). One row per file a person
-- brought to the calendar page, the API or hearth-cli -- an .ics, or a .zip of them. A small file is imported inside
-- the request and its row is written done at once; a big one keeps its bytes here (bytea, capped by
-- features.calendar.import_max_mb) and a row of kind calendar.import in fleet.requests, which a calendar node's
-- `hearth fleet requests run` claims within the minute: it reads the bytes, writes the events over CalDAV as the
-- account, keeps progress here and the result, and drops the bytes. The database is the one place every member of a
-- calendar pool and the worker read alike (the web daemon's user cannot make a file radicale owns, and on a shared
-- store root is squashed), so nothing of an upload touches a disk. Account-scoped: the page and the API list an
-- account's own rows only; fleet.requests is the administrator's. ON DELETE CASCADE: an account that goes takes its
-- imports with it; finished rows are purged after 30 days (`hearth calendar purge`).
CREATE TABLE calendar.imports (
    import_id        bigserial   PRIMARY KEY,
    account_id       bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    email            text        NOT NULL,                       -- the account, as CalDAV names it (X-Remote-User)
    request_id       bigint,                                     -- the fleet.requests row of a queued import
    file_name        text        NOT NULL,
    size             bigint      NOT NULL,                       -- of the upload, bytes
    bytes            bytea,                                      -- the upload, while the import waits or runs; NULL once done
    target           text,                                       -- a calendar's slug to import into; NULL: new calendars from the file
    replace_existing boolean     NOT NULL DEFAULT false,         -- an event there already (by UID) is replaced, not skipped
    state            text        NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'done', 'failed')),
    progress         jsonb,                                      -- { done, total } while running
    result           jsonb,                                      -- the counts and the first errors (done), { error } (failed)
    node             text,                                       -- the hostname that ran it
    asked_at         timestamptz NOT NULL DEFAULT now(),
    started_at       timestamptz,
    ended_at         timestamptz
);
CREATE INDEX imports_account_idx ON calendar.imports (account_id, import_id DESC);
CREATE INDEX imports_open_idx ON calendar.imports (asked_at) WHERE state IN ('queued', 'running');
