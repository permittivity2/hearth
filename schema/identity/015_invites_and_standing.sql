-- identity 015: invites from one account to a person outside the suite, the account's standing (good, limited,
-- banned) with its history, the social credit score's event log and its constants, the perks by score, and the
-- per-day count of a limited account's outgoing mail (docs/invites.md).
--
-- identity.accounts.invited_by is the invite tree: the account whose invite made this one (SET NULL when that one is
-- purged; the tree above loses a link, nothing else). standing is apart from status: status says whether the account
-- may sign in at all (the admin's Suspend is the emergency lock, unchanged); standing says how far it is trusted --
-- limited (mail in as usual, mail out capped per day, its share links paused, no invites) or banned (no mail in, no
-- mail out but to the suite's whathappened address, every link off, a sign-in lands on a page that says why).
-- IF NOT EXISTS where it can be said: several identity nodes apply their migrations at an upgrade.
ALTER TABLE identity.accounts ADD COLUMN IF NOT EXISTS invited_by bigint REFERENCES identity.accounts (account_id) ON DELETE SET NULL;
ALTER TABLE identity.accounts ADD COLUMN IF NOT EXISTS standing text NOT NULL DEFAULT 'good';
ALTER TABLE identity.accounts DROP CONSTRAINT IF EXISTS accounts_standing_check;
ALTER TABLE identity.accounts ADD CONSTRAINT accounts_standing_check CHECK (standing IN ('good', 'limited', 'banned'));
ALTER TABLE identity.accounts ADD COLUMN IF NOT EXISTS standing_at timestamptz;
ALTER TABLE identity.accounts ADD COLUMN IF NOT EXISTS standing_reason text;
CREATE INDEX IF NOT EXISTS accounts_invited_by_idx ON identity.accounts (invited_by);

-- one row per invite an account sent: the address as typed, its similar-address key (lowercase, no +tag, gmail's
-- dots gone: Hearth::Identity::Invites::canonical), the SHA-256 of the link's token. One live (sent, not expired) or
-- accepted invite per key, suite-wide: the partial unique index keeps two at once out even when two pages race.
CREATE TABLE IF NOT EXISTS identity.invites (
    invite_id   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id  bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    address     text        NOT NULL,
    address_key text        NOT NULL,
    token_hash  text        NOT NULL UNIQUE,
    status      text        NOT NULL DEFAULT 'sent' CHECK (status IN ('sent', 'accepted', 'expired', 'revoked')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    accepted_at timestamptz,
    accepted_account_id bigint REFERENCES identity.accounts (account_id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS invites_account_idx ON identity.invites (account_id);
CREATE UNIQUE INDEX IF NOT EXISTS invites_live_key ON identity.invites (address_key) WHERE status IN ('sent', 'accepted');

-- every change of an account's standing, append-only: who did it, why, from what to what. A reinstate names the event
-- it undoes; the admin page counts the limits and bans from here.
CREATE TABLE IF NOT EXISTS identity.standing_events (
    event_id    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id  bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    action      text        NOT NULL CHECK (action IN ('limit', 'ban', 'reinstate', 'auto-limit', 'review')),
    from_standing text      NOT NULL,
    to_standing text        NOT NULL,
    reason      text        NOT NULL DEFAULT '',
    abuse       boolean     NOT NULL DEFAULT true,
    by_account  bigint      REFERENCES identity.accounts (account_id) ON DELETE SET NULL,
    by_email    text        NOT NULL DEFAULT '',
    at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS standing_events_account_idx ON identity.standing_events (account_id, at);

-- the social credit score's log, append-only: a good day (points from the streak), a penalty because an account in
-- the invite tree below was limited or banned for abuse (depth 1 = someone this account invited), a penalty's undoing
-- (that account was reinstated), and an administrator's adjustment. The score is derived from these rows and the
-- constants below (Hearth::Identity::Credit), never stored, so a change of a constant is a replay.
CREATE TABLE IF NOT EXISTS identity.scs_events (
    event_id    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id  bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    kind        text        NOT NULL CHECK (kind IN ('good-day', 'penalty', 'restore', 'adjust')),
    day         date        NOT NULL DEFAULT current_date,
    at          timestamptz NOT NULL DEFAULT now(),
    points      numeric     NOT NULL DEFAULT 0,
    streak      integer,
    depth       integer,
    cause       text,
    cause_account bigint    REFERENCES identity.accounts (account_id) ON DELETE SET NULL,
    cause_event bigint      REFERENCES identity.standing_events (event_id) ON DELETE SET NULL,
    undoes      bigint      REFERENCES identity.scs_events (event_id) ON DELETE SET NULL,
    note        text        NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS scs_events_account_idx ON identity.scs_events (account_id, at);
CREATE UNIQUE INDEX IF NOT EXISTS scs_events_good_day ON identity.scs_events (account_id, day) WHERE kind = 'good-day';

-- the constants of the score and the standing, in one table so they can be tuned without code (a replay uses
-- whatever is here). A name missing here falls back to Hearth::Identity::Credit's default.
CREATE TABLE IF NOT EXISTS identity.scs_rules (
    name  text    PRIMARY KEY,
    value numeric NOT NULL,
    about text    NOT NULL DEFAULT ''
);
INSERT INTO identity.scs_rules (name, value, about) VALUES
    ('day_step',            0.25, 'points a good day adds per day of the streak'),
    ('streak_cap',          20,   'the streak counts up to this many days (so at most day_step x streak_cap a day)'),
    ('limit_penalty',       100,  'what an inviter loses when someone they invited is limited for abuse'),
    ('limit_floor',         10,   'the limit penalty halves per level down the tree, never below this'),
    ('ban_penalty',         500,  'what an inviter loses when someone they invited is banned'),
    ('ban_floor',           30,   'the ban penalty halves per level down the tree, never below this'),
    ('loss_cap',            300,  'the most an account loses from its tree in loss_cap_days'),
    ('loss_cap_days',       90,   'the window of loss_cap'),
    ('heal_days',           180,  'a penalty fades to nothing over this many days'),
    ('review_score',        -100, 'at or under this score an administrator is asked to review the account'),
    ('review_days',         30,   'or after this many days below 0'),
    ('reinstate_grace_days', 30,  'after an administrator reinstates an account, a low score does not limit it again for this long'),
    ('limited_daily_sends', 20,   'recipients a limited account may send to in a day'),
    ('invite_block_days',   14,   'days after a limit or a ban is lifted before the account may invite again')
ON CONFLICT (name) DO NOTHING;

-- what a score unlocks, a ladder: extra invites (on top of features.login.invites.quota), and two perks written down
-- but not wired to anything yet (more storage, billing in arrears).
CREATE TABLE IF NOT EXISTS identity.perks (
    min_score     numeric PRIMARY KEY,
    extra_invites integer NOT NULL DEFAULT 0,
    storage_gb    integer NOT NULL DEFAULT 0,
    arrears       boolean NOT NULL DEFAULT false,
    about         text    NOT NULL DEFAULT ''
);
INSERT INTO identity.perks (min_score, extra_invites, storage_gb, arrears, about) VALUES
    (0,   0, 0, false, 'every account in good standing'),
    (100, 2, 0, true,  'good credit: two more invites'),
    (250, 5, 0, true,  'long good standing: five more invites')
ON CONFLICT (min_score) DO NOTHING;

-- a limited account's outgoing mail, counted per recipient per day by identity.send_check (Postfix asks it at RCPT)
CREATE TABLE IF NOT EXISTS identity.send_counts (
    account_id  bigint  NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    day         date    NOT NULL DEFAULT current_date,
    sent        integer NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id, day)
);

-- Postfix's submission asks this for every recipient of an authenticated sender (check_sasl_access): DUNNO lets the
-- mail through; a banned account is refused (the suite's whathappened address is let through before this is asked); a
-- limited one is counted and refused past limited_daily_sends a day. Runs as the schema's owner, so the mail role needs
-- EXECUTE on it and nothing else (the mail feature grants it). The answer is always a row: DUNNO also stops Postfix
-- from asking again with parts of the login name.
CREATE OR REPLACE FUNCTION identity.send_check(p_login text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = identity, pg_temp AS $fn$
DECLARE
    v_id bigint;
    v_standing text;
    v_cap integer;
    v_n integer;
BEGIN
    SELECT account_id, standing INTO v_id, v_standing FROM identity.accounts WHERE lower(email) = lower(p_login) AND status = 'active';
    IF v_id IS NULL OR v_standing = 'good' THEN
        RETURN 'DUNNO';
    END IF;
    IF v_standing = 'banned' THEN
        RETURN 'REJECT 5.7.1 This account is banned: it may write only to the whathappened address of this suite';
    END IF;
    SELECT coalesce((SELECT value FROM identity.scs_rules WHERE name = 'limited_daily_sends'), 20)::integer INTO v_cap;
    INSERT INTO identity.send_counts (account_id, day, sent) VALUES (v_id, current_date, 0) ON CONFLICT DO NOTHING;
    UPDATE identity.send_counts SET sent = sent + 1 WHERE account_id = v_id AND day = current_date AND sent < v_cap RETURNING sent INTO v_n;
    IF v_n IS NULL THEN
        RETURN 'REJECT 5.7.1 This account is limited to ' || v_cap || ' recipients a day; try again tomorrow';
    END IF;
    RETURN 'DUNNO';
END
$fn$;
REVOKE ALL ON FUNCTION identity.send_check(text) FROM PUBLIC;

-- The mail feature's role reads the standing (a banned account takes no mail), the roles (whathappened@<base_domain>
-- reaches every administrator) and asks send_check. Granted here when the role exists already -- the schema's owner may
-- grant on its own objects -- so no mail node renders a query its role may not run; the mail feature grants the same on
-- a node that makes the role later, and renders these queries only once the role holds them.
DO $grant$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mail') THEN
        GRANT SELECT (standing) ON identity.accounts TO mail;
        GRANT SELECT (account_id, role) ON identity.account_roles TO mail;
        GRANT EXECUTE ON FUNCTION identity.send_check(text) TO mail;
    END IF;
END
$grant$;
