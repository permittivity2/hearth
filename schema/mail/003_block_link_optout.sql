-- mail 003: accounts that do not want the click-to-block link in their incoming mail.
-- A row = opted out (the default is the link, when the node's block_link mode is on).
-- Deletability: cascades from identity.accounts.
CREATE TABLE mail.block_link_optout (
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    since      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id)
);
