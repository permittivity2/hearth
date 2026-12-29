-- identity 018: the suite's settings an administrator changes on the admin page (login.<base_domain>/admin/settings),
-- the API (second-factor-lifetime) or `hearth account 2fa lifetime`, one row per name; a name missing here is the
-- code's default (Hearth::Identity::Store). The first is second_factor_minutes: how long a second factor proved on a
-- session holds -- the admin page's step-up and the API's admin token (60 by default, 5 to 1440).
-- sessions.second_factor_until says when a session's proof runs out, written at the step-up from the setting of that
-- moment, so a change of the setting moves only the step-ups after it. A session that proved the factor before this
-- schema keeps its hour (second_factor_at + 1 hour). IF NOT EXISTS where it can be said: several identity nodes apply
-- their migrations at an upgrade.
CREATE TABLE IF NOT EXISTS identity.settings (
    name       text        PRIMARY KEY,
    value      text        NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by text        NOT NULL DEFAULT ''
);
ALTER TABLE identity.sessions ADD COLUMN IF NOT EXISTS second_factor_until timestamptz;
UPDATE identity.sessions SET second_factor_until = second_factor_at + interval '1 hour'
 WHERE second_factor_at IS NOT NULL AND second_factor_until IS NULL;
