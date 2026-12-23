-- fleet 002: admin requests and facts (docs/fleet.md, "Admin requests and facts"). The login daemon asks
-- nothing of any node: a button on the admin page that needs a node (renew a certificate bundle, back a
-- node up, upgrade the fleet, purge a deleted account's mailbox) writes a ROW here, and every node with a
-- database block runs `hearth fleet requests run` on hearth-fleet-requests.timer each minute: it claims
-- the queued rows of the kinds its enabled features serve (one UPDATE with FOR UPDATE SKIP LOCKED, so
-- three nodes of a pool never take the same row), runs the method and records the result. The same run
-- writes each feature's FACTS -- the small hash the admin page shows for that feature on that node
-- (certificates and their days left, the last backup, the mail queue, hearthd's version and the apt
-- candidate) -- one row per feature and node, replaced each minute. No account_id: nothing of a person's
-- is here (a purge-account request names an account in its args; the row goes with the purge, 30 days on).
CREATE TABLE fleet.requests (
    request_id bigserial    PRIMARY KEY,
    kind       text         NOT NULL,                     -- '<feature>.<verb-ish>': certificates.renew, backup.run, fleet.upgrade, mail.purge-account
    args       jsonb        NOT NULL DEFAULT '{}',        -- what the method gets ({ bundle, force }, { email, account_id })
    target     text         NULL,                         -- a hostname: only that node may take it; NULL: any node that serves the kind
    asked_by   text         NOT NULL,                     -- the admin's email, or 'cli'
    asked_at   timestamptz  NOT NULL DEFAULT now(),
    state      text         NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    node       text         NULL,                         -- the hostname that took it
    started_at timestamptz  NULL,
    ended_at   timestamptz  NULL,
    result     text         NULL                          -- the method's lines (done), its error (failed), why it expired
);
CREATE INDEX requests_queued_idx ON fleet.requests (asked_at) WHERE state = 'queued';   -- the claim and the expiry read the queue alone

CREATE TABLE fleet.facts (
    feature text        NOT NULL,                         -- a feature's name, or 'node' for hearthd itself
    node    text        NOT NULL,                         -- the hostname
    facts   jsonb       NOT NULL,
    at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (feature, node)
);
