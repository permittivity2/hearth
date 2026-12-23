-- notes 004: the body's format. A note is written in markdown (the default,
-- what every note so far is), text (shown as typed), html (an allowlist of
-- tags; scripts, styles, handlers and odd URLs never reach the page) or wiki
-- (MediaWiki markup). The body is stored as typed and rendered on read, so a
-- better renderer later improves every note. The title index serves the
-- [[Title]] links between notes (case ignored, live notes only).
ALTER TABLE notes.notes ADD COLUMN format text NOT NULL DEFAULT 'markdown'
    CONSTRAINT notes_format_check CHECK (format IN ('markdown', 'text', 'html', 'wiki'));
CREATE INDEX notes_title_idx ON notes.notes (account_id, lower(title)) WHERE deleted_at IS NULL;
