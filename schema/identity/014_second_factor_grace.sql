-- identity 014: the second factor's grace period and the enrolment-only session (docs/login.md "The second factor",
-- step 4 of the plan: enforcement for administrators). identity.accounts.second_factor_required_since says when the
-- account was told it must have a second factor (hearth account 2fa require, the admin role granted while
-- features.login.admin_second_factor is on, the login's apply marking today's administrators): the grace
-- (features.login.second_factor_grace_days, 7) runs from it, and when it has run a sign-in without a factor gets a
-- session that may do nothing but enrol one. identity.sessions.enrol_only marks such a session: the login's /auth and
-- /whoami answer 401 for it, every other app sends the person back to the login, which sends them to the account page's
-- Security block; the moment a factor is confirmed the mark is cleared. An account required before this migration gets
-- its clock set now: the grace starts at the upgrade. The administrators themselves are marked by the login feature's
-- apply (Hearth::Login::reconcile), which knows whether the suite asks its administrators for the factor at all; a plain
-- migration cannot read the config.
-- IF NOT EXISTS where it can be said: several identity nodes apply their migrations at an upgrade, and the second to
-- get here must not fail on what the first added.
ALTER TABLE identity.accounts ADD COLUMN IF NOT EXISTS second_factor_required_since timestamptz;
ALTER TABLE identity.sessions ADD COLUMN IF NOT EXISTS enrol_only boolean NOT NULL DEFAULT false;
UPDATE identity.accounts SET second_factor_required_since = now() WHERE second_factor_required AND second_factor_required_since IS NULL;
