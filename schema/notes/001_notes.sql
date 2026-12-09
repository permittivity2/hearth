-- notes 001: one person's notes. A note is a title and a plain-text body; it
-- can be pinned (sorted first) and moved to the trash (deleted_at), where it
-- stays until `hearth notes purge` (the hearth-notes-purge timer) drops it after
-- features.notes.trash_days. Owned by the account: ON DELETE CASCADE
-- (REWRITE-PLAN §K), so deprovisioning an account takes its notes with it.
-- revision is bumped on every save; a save that carries an older revision is
-- refused, so two tabs cannot silently overwrite each other. The search column
-- is Postgres full text over title (weight A) and body (B), language-neutral
-- ('simple'), kept by the database itself.
CREATE SCHEMA IF NOT EXISTS notes;
CREATE TABLE notes.notes (
    note_id    bigserial   PRIMARY KEY,
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    title      text        NOT NULL DEFAULT '',
    body       text        NOT NULL DEFAULT '',
    pinned     boolean     NOT NULL DEFAULT false,
    revision   integer     NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz,
    search     tsvector    GENERATED ALWAYS AS (
                   setweight(to_tsvector('simple', title), 'A') ||
                   setweight(to_tsvector('simple', left(body, 200000)), 'B')) STORED
);
CREATE INDEX notes_account_idx ON notes.notes (account_id, pinned DESC, updated_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX notes_trash_idx   ON notes.notes (account_id, deleted_at DESC) WHERE deleted_at IS NOT NULL;
CREATE INDEX notes_search_idx  ON notes.notes USING gin (search);
