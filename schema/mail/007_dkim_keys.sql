-- mail 007: a DKIM key made by one mail node is the key of every mail node (docs/mail.md "DKIM in a pool"). A new mail
-- domain -- one added through the domains API, no config edit, no `hearth export | import` -- must sign with the same key on
-- every node of the pool, or the receivers check two of three messages against a record that is not theirs. The first
-- mail node that needs a key for a (domain, selector) it does not have on disk writes it here; every other node takes
-- this one instead of making its own. A key already on a node's disk is never replaced from here. The private key is the
-- suite role's to read (as every other row of the suite's database); the mail role is granted nothing on this table.
CREATE TABLE IF NOT EXISTS mail.dkim_keys (
    domain      text        NOT NULL CHECK (domain = lower(domain) AND domain <> ''),
    selector    text        NOT NULL CHECK (selector <> ''),
    private_pem text        NOT NULL,
    public_pem  text        NOT NULL,
    made_by     text        NOT NULL DEFAULT '',
    made_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (domain, selector)
);
