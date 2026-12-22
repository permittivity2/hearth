-- certificates 001: the suite's certificate bundles (docs/certificates.md, "Suite scope: bundles").
-- Under features.certificates.scope: suite the dns nodes order wildcard certificates for the whole suite,
-- grouped in bundles: `suite` (base_domain and *.base_domain) and `domains-N` (the other domains, apex and
-- wildcard each, at most features.certificates.bundle_domains of them per bundle). bundles holds what the
-- issued certificate covers and who may renew it now; the private KEY is never here -- it lives on the issuer
-- nodes' disks and travels only over the fleet listener's TLS. bundle_domains is the one lasting piece of
-- state: which bundle a domain belongs to, for life. Nothing of a person's: no account_id.
CREATE SCHEMA IF NOT EXISTS certificates;
CREATE TABLE certificates.bundles (
    name           text        PRIMARY KEY CHECK (name ~ '^(suite|domains-[0-9]+)$'),
    kind           text        NOT NULL CHECK (kind IN ('suite', 'domains')),
    names          jsonb       NOT NULL DEFAULT '[]'::jsonb,   -- the DNS names the certificate covers
    cert_pem       text,                                       -- the leaf certificate
    chain_pem      text,                                       -- leaf and intermediates, as served
    fingerprint    text,                                       -- sha256 of the leaf, lower-case hex
    not_before     timestamptz,
    not_after      timestamptz,
    issued_by      text,                                       -- the node that ordered it
    issued_at      timestamptz,
    renewing_since timestamptz,                                -- the claim: a node is ordering it now
    renewing_by    text,
    last_error     text,                                       -- why the last order failed (cleared by the next success)
    last_attempt   timestamptz
);
CREATE TABLE certificates.bundle_domains (
    domain           text        PRIMARY KEY,
    bundle           text        NOT NULL REFERENCES certificates.bundles (name) ON DELETE CASCADE,
    added_at         timestamptz NOT NULL DEFAULT now(),
    dropped_at       timestamptz,                              -- no longer wanted: falls off at the bundle's next renewal
    set_aside_reason text,                                     -- the pre-flight said no: left out of the order, retried
    set_aside_at     timestamptz
);
CREATE INDEX bundle_domains_bundle_idx ON certificates.bundle_domains (bundle);
