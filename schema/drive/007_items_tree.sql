-- drive 007: drive.items becomes the truth about what an account has and how it is arranged, instead of a
-- cache of the disk (docs/drive.md, "The layout on disk"). The disk holds bytes under ids from now on
-- (`hearth drive convert` moves an account over; until then its rows are the index's as before):
--   parent_id     the folder this sits in; NULL for the account's one root row (is_dir, name '') -- and, this
--                 release, for the index's own rows of an account still in the tree layout, and for a
--                 trashed item (detached from its folder: deleted_from remembers where it was)
--   blob          the file's bytes: <root>/<account id>/blobs/<ab>/<uuid> (NULL for a folder)
--   sha256        of the bytes, filled by the extractor after a write (integrity checks, duplicates later)
--   deleted_at    the trash: when it went there; its children stay attached to it (one mark is enough)
--   deleted_from  the folder it came from -- Restore puts it back there if that folder still lives, else at the top
-- Names are unique within a folder without regard to case (what Finder and Explorer assume): the partial unique
-- index below, over the live rows only; the trash may hold ten "report.pdf". Names are stored in Unicode NFC
-- (Hearth::Drive::Store normalises on the way in). `rel` stays one release (the search, the shares and the
-- metadata code read it): the Store keeps it in step on every rename and move.
-- Nothing here touches the rows the 0.84.0 index wrote: they keep their facts, people, faces and tags, and the
-- conversion matches them by rel.
ALTER TABLE drive.items
    ADD COLUMN parent_id    bigint REFERENCES drive.items (item_id) ON DELETE CASCADE,
    ADD COLUMN blob         uuid UNIQUE,
    ADD COLUMN sha256       bytea,
    ADD COLUMN deleted_at   timestamptz,
    ADD COLUMN deleted_from bigint,
    ADD COLUMN created_at   timestamptz NOT NULL DEFAULT now();
CREATE UNIQUE INDEX items_name_idx   ON drive.items (account_id, parent_id, lower(name)) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX items_root_idx   ON drive.items (account_id) WHERE parent_id IS NULL AND name = '';
CREATE INDEX        items_parent_idx ON drive.items (parent_id) WHERE deleted_at IS NULL;
CREATE INDEX        items_trash_idx  ON drive.items (account_id, deleted_at DESC) WHERE deleted_at IS NOT NULL;

-- a share or a grant follows a rename or a move from now on: it names the row, not the path (rel stays this
-- release for the links already handed out; the conversion fills item_id by rel)
ALTER TABLE drive.shares ADD COLUMN item_id bigint REFERENCES drive.items (item_id) ON DELETE CASCADE;
ALTER TABLE drive.grants ADD COLUMN item_id bigint REFERENCES drive.items (item_id) ON DELETE CASCADE;
CREATE INDEX shares_item_idx ON drive.shares (item_id);
CREATE INDEX grants_item_idx ON drive.grants (item_id);

-- WebDAV locks, shared by every node of the pool (nginx's lock zone was per node: a Mac that locked a file on one
-- node was not holding it on the next). token is the client's lock token (urn:uuid:...), owner the client's own
-- string, depth 0 or infinity, scope exclusive only; a lock is gone when it expires or on UNLOCK, and goes with
-- its item and with the account (REWRITE-PLAN §K).
CREATE TABLE drive.locks (
    token      text        PRIMARY KEY,
    item_id    bigint      NOT NULL REFERENCES drive.items (item_id) ON DELETE CASCADE,
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    owner      text,
    depth      text        NOT NULL DEFAULT '0' CHECK (depth IN ('0', 'infinity')),
    scope      text        NOT NULL DEFAULT 'exclusive' CHECK (scope = 'exclusive'),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX locks_item_idx ON drive.locks (item_id);
