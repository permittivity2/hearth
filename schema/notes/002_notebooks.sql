-- notes 002: notebooks. A note sits in at most one notebook, named on the note
-- itself (NULL: none). There is no notebooks table: a notebook exists while a
-- note names it, the editor offers the names in use, and renaming one is a single
-- UPDATE over the account's notes.
ALTER TABLE notes.notes ADD COLUMN notebook text;
CREATE INDEX notes_notebook_idx ON notes.notes (account_id, notebook);
