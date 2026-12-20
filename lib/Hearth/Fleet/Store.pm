package Hearth::Fleet::Store;
use v5.36;
use Hearth::DB::Client;

# The fleet overview in the suite's database (docs/fleet.md, "The fleet screen"): the one row of
# fleet.overview (schema/fleet/001_overview.sql), upserted by every master's refresh and read by every
# login node and by `hearth fleet overview` on a node that asks no nodes. One object per database handle,
# like Hearth::Identity::Store; Hearth::Fleet::Overview::store and ::load are the callers.

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { $self->{dbh} }

# a store on a fresh connection from the config's database block, or undef where there is none (the
# fleet feature on an edge or the backup server: the file alone). A database that cannot be reached dies
# as Hearth::DB::Client does (one line, never the password).
sub for_config ($class, $cfg) {
    return undef unless ref $cfg eq 'HASH' && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    return $class->new(dbh => Hearth::DB::Client->connect($cfg));
}

# is the table there yet (hearth apply migrates it; hearth db migrate fleet)
sub table_ok ($self) { my ($ok) = $self->{dbh}->selectrow_array("SELECT to_regclass('fleet.overview') IS NOT NULL"); return $ok ? 1 : 0 }

# the overview as JSON text, who made it (a hostname) and when (unix time): the one row, replaced
sub save ($self, $json, $by_host, $written_at) {
    $self->{dbh}->do(<<'SQL', undef, $json, $by_host, $written_at);
INSERT INTO fleet.overview (singleton, json, by_host, written_at) VALUES (true, ?::jsonb, ?, to_timestamp(?::double precision))
ON CONFLICT (singleton) DO UPDATE SET json = EXCLUDED.json, by_host = EXCLUDED.by_host, written_at = EXCLUDED.written_at
SQL
    return 1;
}

# the row as { json => $text, by_host, written_at (unix time) }, or undef when none was written yet
sub row ($self) {
    return $self->{dbh}->selectrow_hashref('SELECT json::text AS json, by_host, extract(epoch FROM written_at)::bigint AS written_at FROM fleet.overview WHERE singleton');
}

1;
