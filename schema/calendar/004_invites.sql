-- calendar 004: invitations (docs/calendar.md, "Guests and invitations").
--
-- invites: one row per event an account of the suite organizes with guests -- the event's UID and where it is (the calendar's
-- slug and the file, as CalDAV names them), the SEQUENCE last sent, and when it ends (NULL: a series with no end). The reply
-- runner (`hearth calendar invite-replies`) reads the organizers' mail for answers only while one of their events is open
-- here (not ended a week ago), and an answer by mail is applied only to an event that has a row: nobody can change an event by
-- mailing a REPLY for a UID it never sent out.
--
-- reply_cursor: per organizer, where the runner stopped in the INBOX (its UIDVALIDITY and the last UID looked at), so each
-- message is read once.
--
-- inbox: invitations to accounts of the suite -- the guest's side, no mail reading needed: when an organizer of the suite
-- sends one, a row for every guest that is an account here (the address it was sent to, the iTIP text, the state). The
-- calendar page and the API list them; Accept/Maybe puts the event into the guest's calendar (cal_slug/file: where it went)
-- and tells the organizer's event at once; a cancel takes the copy out again. ON DELETE CASCADE on both accounts.
CREATE TABLE calendar.invites (
    account_id  bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    uid         text        NOT NULL,
    cal_slug    text        NOT NULL,
    file        text        NOT NULL,
    sequence    integer     NOT NULL DEFAULT 0,
    summary     text,
    guests      integer     NOT NULL DEFAULT 0,
    ends_at     timestamptz,
    sent_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, uid)
);
CREATE INDEX invites_open_idx ON calendar.invites (account_id) WHERE guests > 0;

CREATE TABLE calendar.reply_cursor (
    account_id  bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    uidvalidity bigint      NOT NULL,
    last_uid    bigint      NOT NULL,
    checked_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id)
);

CREATE TABLE calendar.inbox (
    invite_id    bigserial   PRIMARY KEY,
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    address      text        NOT NULL,
    organizer_id bigint      REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    organizer    text        NOT NULL,
    uid          text        NOT NULL,
    sequence     integer     NOT NULL DEFAULT 0,
    ics          text        NOT NULL,
    summary      text,
    starts_at    timestamptz,
    state        text        NOT NULL DEFAULT 'new' CHECK (state IN ('new', 'accepted', 'tentative', 'declined', 'cancelled')),
    cal_slug     text,
    file         text,
    received_at  timestamptz NOT NULL DEFAULT now(),
    answered_at  timestamptz,
    UNIQUE (account_id, uid)
);
CREATE INDEX inbox_account_idx ON calendar.inbox (account_id, received_at DESC);
