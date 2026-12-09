-- notes 003: public read-only share links. A share is a random URL-safe token
-- that opens the current text of one note to anyone who has the link
-- (notes.<base_domain>/s/<token>, past nginx without a session), until it
-- expires (expires_at, NULL: never), the owner stops sharing (the row goes), or
-- the note is trashed or deleted (ON DELETE CASCADE from the note). Owned by the
-- account as well (REWRITE-PLAN §K), so deprovisioning takes the links with it.
CREATE TABLE notes.shares (
    token      text        PRIMARY KEY,
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    note_id    bigint      NOT NULL REFERENCES notes.notes (note_id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz
);
CREATE INDEX shares_note_idx ON notes.shares (note_id);
