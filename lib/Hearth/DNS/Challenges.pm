package Hearth::DNS::Challenges;
use v5.36;
use Hearth::DB::Client;

# The pending DNS-01 proofs in the suite's database (schema/dns/001_challenges.sql, docs/dns.md): one row per
# (name, value), written by `hearth dns challenge set` on whichever dns node certbot's hook reached, read by
# every dns node's zone derivation -- so a zone refresh on another dns node includes a proof that is still
# waiting instead of erasing it (the gap this closes: a refresh every minute on three dns nodes, and a proof
# only the first knew). A node without a database block keeps the proofs in its state file as before
# (Hearth::DNS::challenges_file); the DNS module chooses. One object per database handle.
#
#   my $st = Hearth::DNS::Challenges->for_config($cfg);        # undef without a database block
#   $st->set('www.example.com', $value, 'node1.example.com');  # two values at one name coexist
#   $st->all;                                                  # { name => [ value, ... ] }, rows older than an hour purged first
#   $st->clear('www.example.com');                             # every value of the name

use constant KEEP_SECONDS => 3600;      # a proof is needed for minutes; one older than this belongs to an order that died

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { $self->{dbh} }

# a store on a fresh connection from the config's database block, or undef where there is none
sub for_config ($class, $cfg) {
    return undef unless ref $cfg eq 'HASH' && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    return $class->new(dbh => Hearth::DB::Client->connect($cfg));
}

# is the table there yet (hearth apply migrates the dns schema; hearth db migrate dns)
sub table_ok ($self) { my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('dns.challenges') IS NOT NULL") }; return $ok ? 1 : 0 }

sub set ($self, $name, $value, $by = '') {
    $self->{dbh}->do('INSERT INTO dns.challenges (name, value, set_by) VALUES (?, ?, ?) ON CONFLICT (name, value) DO UPDATE SET set_by = EXCLUDED.set_by, set_at = now()', undef, lc $name, $value, $by);
    return 1;
}
sub clear ($self, $name) { $self->{dbh}->do('DELETE FROM dns.challenges WHERE name = ?', undef, lc $name); return 1 }

# every pending proof, the old ones gone first: { name => [ value, ... ] } in the order they were set
sub all ($self) {
    $self->{dbh}->do('DELETE FROM dns.challenges WHERE set_at < now() - (? * interval \'1 second\')', undef, KEEP_SECONDS);
    my $rows = $self->{dbh}->selectall_arrayref('SELECT name, value FROM dns.challenges ORDER BY set_at, value', { Slice => {} }) // [];
    my %c;
    push @{ $c{ $_->{name} } }, $_->{value} for @$rows;
    return \%c;
}

# the rows as { name, value, set_by, age } for a person (hearth dns challenge list is not a verb; the doctor and tests read this)
sub rows ($self) {
    return $self->{dbh}->selectall_arrayref('SELECT name, value, set_by, extract(epoch FROM now() - set_at)::bigint AS age FROM dns.challenges ORDER BY set_at, value', { Slice => {} }) // [];
}

1;
