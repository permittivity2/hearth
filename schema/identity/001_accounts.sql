-- identity 001: accounts, roles, credentials, sessions, audit.
--
-- Design for deletability: every table that belongs to an account carries
-- account_id REFERENCES identity.accounts (account_id) ON DELETE CASCADE, so
-- `hearth account deprovision --purge` is one cascading DELETE and the
-- deprovision walk (pg_constraint) can list what goes. The audit log keeps its
-- rows and loses the link instead (ON DELETE SET NULL). t/07-identity.t and
-- `hearth account check-schema` enforce the rule.
CREATE SCHEMA IF NOT EXISTS identity;

CREATE TABLE identity.accounts (
    account_id   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email        text        NOT NULL,
    display_name text,
    status       text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'deleted')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    disabled_at  timestamptz,
    deleted_at   timestamptz
);
CREATE UNIQUE INDEX accounts_email_key ON identity.accounts (lower(email));

CREATE TABLE identity.roles (
    role        text PRIMARY KEY,
    description text NOT NULL DEFAULT ''
);
INSERT INTO identity.roles (role, description) VALUES
    ('admin', 'may administer the suite'),
    ('user',  'an ordinary account');

CREATE TABLE identity.account_roles (
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    role       text        NOT NULL REFERENCES identity.roles (role) ON DELETE CASCADE,
    granted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, role)
);

CREATE TABLE identity.credentials (
    account_id  bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    kind        text        NOT NULL DEFAULT 'password' CHECK (kind IN ('password')),
    secret_hash text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, kind)
);

CREATE TABLE identity.sessions (
    session_id   text        PRIMARY KEY,
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    client       text
);
CREATE INDEX sessions_account_idx ON identity.sessions (account_id);
CREATE INDEX sessions_expires_idx ON identity.sessions (expires_at);

CREATE TABLE identity.audit (
    audit_id   bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id bigint      REFERENCES identity.accounts (account_id) ON DELETE SET NULL,
    event      text        NOT NULL,
    details    jsonb       NOT NULL DEFAULT '{}'::jsonb,
    at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_account_idx ON identity.audit (account_id);
