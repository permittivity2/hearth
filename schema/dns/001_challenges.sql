-- dns 001: the pending DNS-01 proofs (docs/dns.md, "DNS-01 proofs in the database"). `hearth dns challenge
-- set` on any dns node (or asked through its fleet listener) writes the TXT value here; every dns node's zone
-- refresh includes these rows, so a refresh on another node no longer erases a proof certbot is waiting on.
-- A row is removed by `challenge clear` and purged an hour after it was set. Several values per name coexist
-- (a wildcard and the apex of one domain are two TXT values at one name). Nothing of a person's.
CREATE SCHEMA IF NOT EXISTS dns;
CREATE TABLE dns.challenges (
    name   text        NOT NULL,                 -- the host the certificate names (the record is _acme-challenge.<name>)
    value  text        NOT NULL,
    set_by text        NOT NULL DEFAULT '',      -- the node whose `hearth dns challenge set` wrote it
    set_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (name, value)
);
