-- drive 003: what each folder holds, as a running total instead of a walk on
-- every request. The daemon adds and subtracts what it writes and removes
-- itself (the page's uploads and trash, a WebDAV PUT of known size), marks the
-- row stale after a WebDAV DELETE, MOVE or COPY (whose effect it cannot know),
-- and recounts the folder once when the row is missing, stale or older than six
-- hours. hearth drive recount forces one. Owned by the account: ON DELETE CASCADE.
CREATE TABLE drive.usage (
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    bytes      bigint      NOT NULL DEFAULT 0 CHECK (bytes >= 0),
    files      bigint      NOT NULL DEFAULT 0 CHECK (files >= 0),
    counted_at timestamptz NOT NULL DEFAULT now(),
    stale      boolean     NOT NULL DEFAULT false,
    PRIMARY KEY (account_id)
);
