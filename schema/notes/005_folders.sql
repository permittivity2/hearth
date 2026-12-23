-- notes 005: folders inside a notebook. Like the notebook, a folder is a name
-- on the note and nothing more: a path such as 'Taxes/2025' (NULL: the
-- notebook's root). A folder exists while a note names it; nesting is the
-- path's slashes; renaming one is a single UPDATE over the notes under it. A
-- note without a notebook has no folder.
ALTER TABLE notes.notes ADD COLUMN folder text;
CREATE INDEX notes_folder_idx ON notes.notes (account_id, notebook, folder) WHERE deleted_at IS NULL;
