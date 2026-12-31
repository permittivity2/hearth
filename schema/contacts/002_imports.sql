-- contacts 002: a person's contact imports (docs/contacts.md, "Importing"). One row per file a person brought to the
-- contacts page, the API (contacts-import) or hearth-cli -- a .vcf (vCard 3.0 or 4.0) or Google's CSV export. A small
-- file (200 cards or fewer) is imported inside the request and its row is written done at once; a big one keeps its
-- bytes here (bytea, 50 MB at most) and a row of kind contacts.import in fleet.requests, which the contacts node that
-- holds the calendar's vip claims within the minute: it reads the bytes, writes the cards into the account's address
-- book, keeps its place here (position and the counts, every few dozen cards) so a restart resumes where it stopped,
-- and drops the bytes when it ends. The database is the one place every member of a pool and the worker read alike,
-- so nothing of an upload touches a node's disk. Account-scoped: the page and the API list an account's own rows
-- only; fleet.requests is the administrator's. ON DELETE CASCADE: an account that goes takes its imports with it;
-- finished rows (and the cards that failed, kept for the download) are purged after 30 days (`hearth contacts purge`).
-- A new table: nothing of an existing one changes.
CREATE TABLE contacts.imports (
    import_id    bigserial   PRIMARY KEY,
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    email        text        NOT NULL,                       -- the account, as CardDAV names it (X-Remote-User)
    request_id   bigint,                                     -- the fleet.requests row carrying it now (a big import may take several)
    file_name    text        NOT NULL,
    size         bigint      NOT NULL,                       -- of the upload, bytes
    kind         text        NOT NULL DEFAULT 'vcard' CHECK (kind IN ('vcard', 'csv')),
    cards_found  integer     NOT NULL DEFAULT 0,             -- what the scan counted at the upload
    with_email   integer     NOT NULL DEFAULT 0,
    with_phone   integer     NOT NULL DEFAULT 0,
    book         text,                                       -- the address book's slug asked for; NULL: the account's first (made when none)
    book_name    text,                                       -- the book the cards went into, once known
    bytes        bytea,                                      -- the upload, while the import waits or runs; NULL once it ended
    state        text        NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    position     integer     NOT NULL DEFAULT 0,             -- cards of the file dealt with so far (a resumed run starts here)
    added        integer     NOT NULL DEFAULT 0,
    skipped      integer     NOT NULL DEFAULT 0,             -- there already, by UID
    updated      integer     NOT NULL DEFAULT 0,             -- an import never overwrites a card: 0 (kept for the answer's shape)
    failed       integer     NOT NULL DEFAULT 0,
    errors       jsonb,                                      -- the first 20 failures: [ { card, name, why } ]
    failed_cards text,                                       -- the failed cards as a .vcf (2 MB at most), for the page's download
    attempts     integer     NOT NULL DEFAULT 0,             -- runs that took it (a stopped worker's import is taken again, 5 at most)
    lease_until  timestamptz,                                -- a worker holds it until then (it renews as it goes)
    node         text,                                       -- the hostname that ran it last
    error        text,                                       -- why it failed
    asked_at     timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz,
    touched_at   timestamptz,
    ended_at     timestamptz
);
CREATE INDEX imports_account_idx ON contacts.imports (account_id, import_id DESC);
CREATE INDEX imports_open_idx ON contacts.imports (asked_at) WHERE state IN ('queued', 'running');
