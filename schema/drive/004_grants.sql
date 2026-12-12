-- drive 004: sharing with a person. An owner shares a file or a folder of theirs
-- read-only with another account of the suite, named by an address (the account's
-- own or one of its aliases); the other sees it under "Shared with me" on the
-- drive page (https://drive.<base_domain>/shared/<grant_id>). Both ends are
-- accounts and both cascade (REWRITE-PLAN §K): deprovisioning the owner takes
-- what they shared, deprovisioning the other takes what was shared with them.
-- address is the address the owner named, as typed: it is what the owner's page
-- shows, so sharing with an alias never tells the owner whose alias it is. The
-- drive daemon makes, serves and revokes them; hearth drive grants | ungrant
-- reads and removes them for the operator.
CREATE TABLE drive.grants (
    grant_id   bigserial   PRIMARY KEY,
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,   -- the owner
    rel        text        NOT NULL,
    kind       text        NOT NULL CHECK (kind IN ('file', 'folder')),
    grantee_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,   -- who it is shared with
    address    text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (account_id, rel, address),
    CHECK (account_id <> grantee_id)
);
CREATE INDEX grants_grantee_idx ON drive.grants (grantee_id);
