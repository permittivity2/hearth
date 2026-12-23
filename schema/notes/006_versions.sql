-- notes 006: earlier versions. A save that changes the title, the body or the
-- format first copies what was there into notes.versions, with the revision it
-- had; the last features.notes.versions_kept (20) stay. Restoring one is a save
-- of its text, so the version that was current is kept in its turn and nothing
-- is lost by restoring. Owned by the note (gone with it) and by the account
-- (REWRITE-PLAN §K: deprovisioning takes them too).
CREATE TABLE notes.versions (
    version_id bigserial   PRIMARY KEY,
    note_id    bigint      NOT NULL REFERENCES notes.notes (note_id) ON DELETE CASCADE,
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    revision   integer     NOT NULL,
    title      text        NOT NULL DEFAULT '',
    format     text        NOT NULL DEFAULT 'markdown',
    body       text        NOT NULL DEFAULT '',
    saved_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX versions_note_idx ON notes.versions (note_id, version_id DESC);
