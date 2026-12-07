-- identity 004: an alias can be paused. Postfix only resolves enabled aliases, so mail
-- to a paused one is refused at SMTP time (the sender sees it bounce) until it is
-- resumed -- the masked-address use: hand out an alias, turn it off when it leaks.
ALTER TABLE identity.aliases ADD COLUMN enabled boolean NOT NULL DEFAULT true;
