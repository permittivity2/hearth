-- drive 005: the drive's own index of what each account has, and the facts read from the files.
-- drive.items is one row per file or folder under an account's folder, kept by the sweep
-- (hearth drive index) and by an upload: its path, size and mtime (a file is read again only when
-- one of them changed), the best "when was this made" (content_created_at: the photo's own date
-- beats the upload's by years), the mime type, the extractor version the facts were read with
-- (NULL = never read; a bumped Hearth::Drive::Extract::EXTRACTOR_VERSION re-reads the older ones
-- only) and gone_at (the file left the folder; the row is dropped some days later). haystack is
-- the lower-cased path plus the words of the facts (keywords, description, tags, people, camera,
-- document title ...): what a search matches words against, so the search is one indexed read of
-- one table instead of a walk of the NAS.
-- drive.metadata_keys is the catalogue: the key decides the value's kind (text, num, at) and
-- `sensitive` marks the facts that are the owner's alone (a photo's coordinates): shown to the
-- owner, never handed to anything else. drive.metadata holds one row per file and key, exactly
-- one of the three value columns filled. drive.people + drive.photo_faces are who appears in
-- an account's photos (case-insensitively one row per name) and where; drive.tags is the tag
-- tree a person built by hand ("Places|USA|Utah"), one row per file and path.
-- Every table with an account_id cascades from identity.accounts, so deprovisioning takes the
-- whole index (REWRITE-PLAN §K); the composite keys make a fact belonging to another account's
-- file impossible rather than unlikely.
CREATE TABLE drive.items (
    item_id            bigserial   PRIMARY KEY,
    account_id         bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    rel                text        NOT NULL,
    name               text        NOT NULL,
    is_dir             boolean     NOT NULL DEFAULT false,
    kind               text,
    size               bigint,
    mtime              bigint      NOT NULL,
    content_created_at timestamptz,
    mime_type          text,
    mime_subtype       text,
    extractor_version  smallint,
    haystack           text        NOT NULL DEFAULT '',
    seen_at            timestamptz NOT NULL DEFAULT now(),
    gone_at            timestamptz,
    UNIQUE (account_id, rel),
    UNIQUE (item_id, account_id)
);
CREATE INDEX items_extractor_idx ON drive.items (account_id, extractor_version) WHERE gone_at IS NULL AND NOT is_dir;
CREATE INDEX items_taken_idx     ON drive.items (account_id, content_created_at) WHERE gone_at IS NULL AND content_created_at IS NOT NULL;
CREATE INDEX items_mtime_idx     ON drive.items (account_id, mtime DESC) WHERE gone_at IS NULL;

CREATE TABLE drive.metadata_keys (
    key_id     smallserial PRIMARY KEY,
    key_name   text        NOT NULL UNIQUE CHECK (key_name = lower(key_name)),
    label      text        NOT NULL,
    value_kind text        NOT NULL CHECK (value_kind IN ('text', 'num', 'at')),
    sensitive  boolean     NOT NULL DEFAULT false
);

CREATE TABLE drive.metadata (
    item_id    bigint           NOT NULL,
    account_id bigint           NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    key_id     smallint         NOT NULL REFERENCES drive.metadata_keys (key_id),
    value_text text,
    value_num  double precision,
    value_at   timestamptz,
    PRIMARY KEY (item_id, key_id),
    FOREIGN KEY (item_id, account_id) REFERENCES drive.items (item_id, account_id) ON DELETE CASCADE,
    CONSTRAINT metadata_one_value CHECK (num_nonnulls(value_text, value_num, value_at) = 1)
);
CREATE INDEX metadata_text_idx ON drive.metadata (account_id, key_id, value_text) WHERE value_text IS NOT NULL;
CREATE INDEX metadata_num_idx  ON drive.metadata (account_id, key_id, value_num)  WHERE value_num IS NOT NULL;
CREATE INDEX metadata_at_idx   ON drive.metadata (account_id, key_id, value_at)   WHERE value_at IS NOT NULL;

CREATE TABLE drive.people (
    person_id    bigserial PRIMARY KEY,
    account_id   bigint    NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    display_name text      NOT NULL CHECK (length(display_name) > 0),
    UNIQUE (person_id, account_id)
);
CREATE UNIQUE INDEX people_name_idx ON drive.people (account_id, lower(display_name));

CREATE TABLE drive.photo_faces (
    face_id     bigserial PRIMARY KEY,
    item_id     bigint    NOT NULL,
    account_id  bigint    NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    person_id   bigint,
    region_type text      NOT NULL DEFAULT 'Face',
    area_x      double precision CHECK (area_x BETWEEN 0 AND 1),
    area_y      double precision CHECK (area_y BETWEEN 0 AND 1),
    area_w      double precision CHECK (area_w BETWEEN 0 AND 1),
    area_h      double precision CHECK (area_h BETWEEN 0 AND 1),
    FOREIGN KEY (item_id, account_id) REFERENCES drive.items (item_id, account_id) ON DELETE CASCADE,
    FOREIGN KEY (person_id, account_id) REFERENCES drive.people (person_id, account_id) ON DELETE CASCADE
);
CREATE INDEX faces_item_idx   ON drive.photo_faces (item_id);
CREATE INDEX faces_person_idx ON drive.photo_faces (account_id, person_id);

CREATE TABLE drive.tags (
    item_id    bigint NOT NULL,
    account_id bigint NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    path       text   NOT NULL CHECK (length(path) > 0),
    PRIMARY KEY (item_id, path),
    FOREIGN KEY (item_id, account_id) REFERENCES drive.items (item_id, account_id) ON DELETE CASCADE
);
CREATE INDEX tags_path_idx ON drive.tags (account_id, lower(path) text_pattern_ops);

-- when the sweep last ran for an account, and what it found: the doctor and `hearth drive status` read it
CREATE TABLE drive.sweeps (
    account_id  bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    started_at  timestamptz NOT NULL,
    finished_at timestamptz,
    ok          boolean,
    seen        bigint      NOT NULL DEFAULT 0,
    changed     bigint      NOT NULL DEFAULT 0,
    gone        bigint      NOT NULL DEFAULT 0,
    extracted   bigint      NOT NULL DEFAULT 0,
    error       text,
    PRIMARY KEY (account_id)
);
