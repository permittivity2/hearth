-- identity 027: the registrar accounts' rules, one row per account (docs/domains.md "Registrar accounts: caps and who may
-- buy"; Hearth::Domains::Policy). The account itself -- its type, its settings, its key -- stays where it was: in
-- features.registrar.providers and a root-only key file on the domains nodes. What an administrator decides about it lives
-- here, in the realm's database, so every login and API node reads the same rules and the node that buys obeys them:
--   max_cents/window_days  what may be spent at the account in any window_days days, in cents (0 = no limit). NULL: not set
--                          -- the default cap, $0.01 a day (buying there stays off), or for the default registrar the
--                          realm's older guard (identity.settings domains_buy_max_usd, else features.domains.buy.max_usd)
--   allow / deny           who besides the administrators may buy there: the JSON string "all" or "none", or an array of
--                          account addresses and ids. NULL: the default -- allow "none", deny "all" (deny wins)
--   verified_*             the last check of the account's credentials, by the node that holds it
-- A new table: nothing existing is touched, so the migration is safe on a populated database and harmless run twice.
CREATE TABLE IF NOT EXISTS identity.registrar_policies (
    registrar      text        PRIMARY KEY CHECK (registrar ~ '^[a-z][a-z0-9-]*$'),
    max_cents      bigint      CHECK (max_cents IS NULL OR max_cents >= 0),
    window_days    integer     CHECK (window_days IS NULL OR window_days BETWEEN 1 AND 3650),
    allow          jsonb,
    deny           jsonb,
    verified_at    timestamptz,
    verified_ok    boolean,
    verified_words text,
    verified_node  text,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    updated_by     text        NOT NULL DEFAULT ''
);
-- the spend in a window is read from the purchases by account and time
CREATE INDEX IF NOT EXISTS domain_purchases_registrar_idx ON identity.domain_purchases (registrar, sent_at DESC);
