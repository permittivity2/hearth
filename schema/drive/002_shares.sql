-- drive 002: share links. An owner shares a file or a folder of theirs read-only
-- by link (https://drive.<base_domain>/s/<token>); the visitor needs no account.
-- Owned by the account: ON DELETE CASCADE (REWRITE-PLAN §K), so deprovisioning
-- takes the links with it. The drive daemon makes, serves and revokes them;
-- hearth drive shares | unshare reads and removes them for the operator.
CREATE TABLE drive.shares (
    token      text        NOT NULL,
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    rel        text        NOT NULL,
    kind       text        NOT NULL CHECK (kind IN ('file', 'folder')),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    downloads  bigint      NOT NULL DEFAULT 0,
    PRIMARY KEY (token)
);
CREATE INDEX shares_account_idx ON drive.shares (account_id);
