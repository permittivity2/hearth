-- identity 002: aliases. An alias is an extra address that delivers to an
-- account (ann@example.com also receives sales@example.com), or forwards to an
-- outside address. Owned by the account: ON DELETE CASCADE (REWRITE-PLAN §K).
CREATE TABLE identity.aliases (
    alias_id   bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    address    text        NOT NULL,
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    forward_to text,                                   -- NULL: deliver to the account; else an outside address
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX aliases_address_key ON identity.aliases (lower(address));
CREATE INDEX aliases_account_idx ON identity.aliases (account_id);
