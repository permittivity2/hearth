package Pg;
use v5.36;
use File::Temp qw(tempdir);
use FindBin ();

# A throwaway PostgreSQL for a test, with the identity schema applied (or the modules named): Pg::start(modules =>
# [...]) answers { dbh, connect, stop, dsn } or undef with $Pg::why (no server here, no DBD::Pg, running as root).
our $why;
sub start (%o) {
    my ($bindir) = grep { -x "$_/initdb" && -x "$_/pg_ctl" && -x "$_/postgres" } ((sort { $b cmp $a } glob('/usr/lib/postgresql/*/bin')), '/usr/bin', '/usr/local/bin');
    $why = 'no PostgreSQL server here (initdb, pg_ctl, postgres)', return undef unless $bindir;
    $why = 'DBD::Pg is not installed', return undef unless eval { require DBI; require DBD::Pg; 1 };
    $why = 'initdb will not run as root', return undef if $> == 0;
    require Hearth::DB::Schema;
    my $d = tempdir(CLEANUP => 1);
    my ($pgdata, $sock) = ("$d/pg", "$d/s");
    mkdir $sock;
    my $port = 57000 + ($$ % 1000);
    my $quiet = sub (@cmd) { my $out = `@cmd 2>&1`; return ($? >> 8, $out) };
    my ($rc, $out) = $quiet->("$bindir/initdb", '-D', $pgdata, '--auth=trust', '-U', 'postgres', '--no-sync', '-E', 'UTF8', '--locale=C');
    $why = "initdb does not run here: $out", return undef if $rc;
    ($rc, $out) = $quiet->("$bindir/pg_ctl", '-D', $pgdata, '-l', "$d/pg.log", '-w', '-s', '-o', "\"-k $sock -p $port -c listen_addresses='' -c fsync=off -c synchronous_commit=off\"", 'start');
    $why = "a throwaway postgres would not start: $out", return undef if $rc;
    my $stopped = 0;
    my $stop = sub { return if $stopped++; system("$bindir/pg_ctl", '-D', $pgdata, '-m', 'immediate', '-s', 'stop') if -f "$pgdata/postmaster.pid" };
    my $dsn = "dbi:Pg:dbname=postgres;host=$sock;port=$port";
    my $connect = sub (%c) { my $h = DBI->connect($dsn, $c{user} // 'postgres', $c{password} // '', { RaiseError => 1, PrintError => 0, AutoCommit => 1 }); $h->do('SET client_min_messages TO warning'); $h };
    my $dbh = $connect->();
    my $schema = Hearth::DB::Schema->new(dbh => $dbh, dir => "$FindBin::Bin/../schema");
    $schema->ensure;
    $schema->apply($_) for @{ $o{modules} // ['identity'] };
    return { dbh => $dbh, connect => $connect, stop => $stop, dsn => $dsn, dir => $d, sock => $sock, port => $port };
}

1;
