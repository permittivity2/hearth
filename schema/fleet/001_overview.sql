-- fleet 001: the fleet overview (docs/fleet.md, "The fleet screen") as suite state. One row: the
-- structure `hearth fleet overview --write` makes on a master (every node's status and doctor merged
-- into the grid), as JSON, who wrote it and when. Every master's refresh upserts it; every login node
-- reads it for the admin page, so a login node behind an edge's round robin needs no master key and no
-- file of its own. The file /var/lib/hearth/fleet-overview.json stays as the fallback where there is no
-- database (an edge, the backup server) or the database is away. No account_id: nothing of a person's.
CREATE SCHEMA IF NOT EXISTS fleet;
CREATE TABLE fleet.overview (
    singleton  boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
    json       jsonb       NOT NULL,
    written_at timestamptz NOT NULL DEFAULT now(),
    by_host    text        NOT NULL
);
