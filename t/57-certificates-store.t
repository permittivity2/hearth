# The SQL of the suite scope, against the real schema (schema/certificates, schema/dns) on a throwaway PostgreSQL cluster made
# for the test (initdb, a unix socket in a temp dir, gone afterwards): the migrations apply, the bundles and the domains in
# them, the claim between two connections (FOR UPDATE SKIP LOCKED), publish and fail, the dropped domains falling off, and the
# DNS-01 proofs -- several values per name, cleared, purged after an hour. Skipped where no PostgreSQL server is installed.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Util qw(slurp);

my ($bindir) = grep { -x "$_/initdb" && -x "$_/pg_ctl" && -x "$_/postgres" } ((sort { $b cmp $a } glob('/usr/lib/postgresql/*/bin')), '/usr/bin', '/usr/local/bin');
plan skip_all => 'no PostgreSQL server here (initdb, pg_ctl, postgres)' unless $bindir;
plan skip_all => 'DBD::Pg is not installed' unless eval { require DBI; require DBD::Pg; 1 };
plan skip_all => 'initdb will not run as root' if $> == 0;
require Hearth::DB::Schema;
require Hearth::Certificates::Store;
require Hearth::Certificates::Suite;
require Hearth::DNS::Challenges;

my $d = tempdir(CLEANUP => 1);
my ($pgdata, $sock) = ("$d/pg", "$d/s");
mkdir $sock;
my $port = 55000 + ($$ % 1000);
my $quiet = sub (@cmd) { my $out = `@cmd 2>&1`; return ($? >> 8, $out) };
my ($rc, $out) = $quiet->("$bindir/initdb", '-D', $pgdata, '--auth=trust', '-U', 'postgres', '--no-sync', '-E', 'UTF8', '--locale=C');
plan skip_all => "initdb does not run here: $out" if $rc;
END { system("$bindir/pg_ctl", '-D', $pgdata, '-m', 'immediate', '-s', 'stop') if defined $pgdata && -f "$pgdata/postmaster.pid" }
($rc, $out) = $quiet->("$bindir/pg_ctl", '-D', $pgdata, '-l', "$d/pg.log", '-w', '-s', '-o', "\"-k $sock -p $port -c listen_addresses='' -c fsync=off -c synchronous_commit=off\"", 'start');
plan skip_all => 'a throwaway postgres would not start: ' . ($out . (-f "$d/pg.log" ? slurp("$d/pg.log") : '')) if $rc;

my $connect = sub { my $h = DBI->connect("dbi:Pg:dbname=postgres;host=$sock;port=$port", 'postgres', '', { RaiseError => 1, PrintError => 0, AutoCommit => 1 }); $h->do('SET client_min_messages TO warning'); $h };
my $dbh = $connect->();
my $root = "$FindBin::Bin/..";

# ---- the migrations, by the migration runner -------------------------------------------------------------------
my $schema = Hearth::DB::Schema->new(dbh => $dbh, dir => "$root/schema");
$schema->ensure;
my @done = $schema->apply('certificates');
is_deeply [ map { sprintf '%03d_%s', $_->{version}, $_->{name} } @done ], ['001_bundles'], 'the certificates schema migrates';
@done = $schema->apply('dns');
is_deeply [ map { sprintf '%03d_%s', $_->{version}, $_->{name} } @done ], ['001_challenges'], 'and the dns one';
is_deeply [ $schema->apply('certificates'), $schema->apply('dns') ], [], 'once';

# ---- the bundles and the domains --------------------------------------------------------------------------------
my $st = Hearth::Certificates::Store->new(dbh => $dbh);
ok $st->table_ok, 'the schema is there'; ok !Hearth::Certificates::Store->new(dbh => $connect->())->table_ok == 0, 'seen from another connection';
is_deeply [ $st->bundles ], [], 'no bundle yet';
$st->ensure_bundle('suite'); $st->ensure_bundle('domains-1'); $st->ensure_bundle('domains-1');
is_deeply [ map { "$_->{name}/$_->{kind}" } $st->bundles ], [ 'suite/suite', 'domains-1/domains' ], 'suite first, the kind from the name';
eval { $dbh->do("INSERT INTO certificates.bundles (name, kind) VALUES ('nonsense', 'suite')") }; like $@, qr/bundles_name_check|violates check constraint/, 'a bundle name is suite or domains-N';
is_deeply $st->bundle('suite')->{names}, [], 'no names yet'; is $st->bundle('nope'), undef, 'no such bundle';
$st->assign('a.example', 'domains-1', 1_700_000_000); $st->assign('B.example', 'domains-1', 1_700_000_100); $st->assign('c.example', 'domains-2', 1_700_000_200);
is_deeply [ map { "$_->{domain}:$_->{bundle}" } $st->domains ], [ 'a.example:domains-1', 'b.example:domains-1', 'c.example:domains-2' ], 'domains by bundle (a bundle made when its first domain comes), lower-cased';
is [ $st->domains ]->[0]{added_at}, 1_700_000_000, 'with the time they came';
$st->assign('a.example', 'domains-2', 1_800_000_000);
is [ $st->domains ]->[0]{bundle}, 'domains-1', 'assigned again: it keeps its bundle for life';
$st->drop('a.example', 1_700_000_500); $st->drop('a.example', 1_700_000_900);
my ($a) = grep { $_->{domain} eq 'a.example' } $st->domains; is $a->{dropped_at}, 1_700_000_500, 'dropped: when (the first time counts)';
$st->assign('a.example', 'domains-1', 1_700_001_000); ($a) = grep { $_->{domain} eq 'a.example' } $st->domains; ok !defined $a->{dropped_at}, 'wanted again: back';
$st->set_aside('b.example', 'no delegation', 1_700_002_000); my ($b) = grep { $_->{domain} eq 'b.example' } $st->domains;
is_deeply [ @$b{qw(set_aside_reason set_aside_at)} ], [ 'no delegation', 1_700_002_000 ], 'set aside, with the reason'; $st->clear_aside('b.example'); ($b) = grep { $_->{domain} eq 'b.example' } $st->domains; ok !defined $b->{set_aside_reason}, 'and cleared';
$st->drop('b.example', 1); $st->remove_domains('a.example', 'b.example'); is_deeply [ map { $_->{domain} } $st->domains ], [ 'a.example', 'c.example' ], 'remove_domains takes only the dropped ones (a is wanted, b fell off)';

# ---- the claim between two connections ---------------------------------------------------------------------------------
my $other = Hearth::Certificates::Store->new(dbh => $connect->());
is $st->claim('suite', 'dns1', 1_700_010_000, 5400), 1, 'the first node takes it';
is $other->claim('suite', 'dns2', 1_700_010_060, 5400), 0, 'the second finds it held';
is $st->bundle('suite')->{renewing_by}, 'dns1', 'who holds it'; is $st->bundle('suite')->{renewing_since}, 1_700_010_000, 'since when';
is $other->claim('suite', 'dns2', 1_700_010_000 + 5401, 5400), 1, 'a claim older than the limit is taken over (a node that died)';
is $other->bundle('suite')->{renewing_by}, 'dns2', 'now the second holds it';
$other->release('suite'); ok !defined $st->bundle('suite')->{renewing_since}, 'released';
# a row another transaction has locked is skipped, not waited for
$other->{dbh}->begin_work; $other->{dbh}->do("SELECT 1 FROM certificates.bundles WHERE name = 'suite' FOR UPDATE");
is $st->claim('suite', 'dns1', 1_700_020_000, 5400), 0, 'a row locked by another transaction: skipped at once (SKIP LOCKED), not waited for';
$other->{dbh}->rollback;
is $st->claim('suite', 'dns1', 1_700_020_000, 5400), 1, 'and free again';
is $st->claim('domains-9', 'dns1', 1_700_020_000, 5400), 1, 'a bundle that has no row yet is made and claimed';

# ---- publish and fail ----------------------------------------------------------------------------------------------------------
$st->publish('suite', names => [ 'home.test', '*.home.test' ], cert_pem => "CERT\n", chain_pem => "CHAIN\n", fingerprint => 'ab' x 32, not_before => 1_700_000_000, not_after => 1_707_776_000, issued_by => 'dns1', issued_at => 1_700_030_000);
my $row = $st->bundle('suite');
is_deeply $row->{names}, [ 'home.test', '*.home.test' ], 'the names as a list'; is $row->{cert_pem}, "CERT\n", 'the certificate'; is $row->{chain_pem}, "CHAIN\n", 'the chain';
is_deeply [ @$row{qw(not_before not_after issued_by issued_at fingerprint)} ], [ 1_700_000_000, 1_707_776_000, 'dns1', 1_700_030_000, 'ab' x 32 ], 'the dates, the issuer, the fingerprint';
ok !defined $row->{renewing_since} && !defined $row->{renewing_by}, 'publishing releases the claim'; ok !defined $row->{last_error}, 'and clears the error';
$st->fail('suite', 'x' x 3000, 1_700_040_000); $row = $st->bundle('suite');
is length $row->{last_error}, 2000, 'the reason, cut to 2000'; is $row->{last_attempt}, 1_700_040_000, 'when'; is $row->{names}[0], 'home.test', 'the certificate it keeps';
$st->claim('suite', 'dns1', 1_700_050_000, 5400); $st->fail('suite', 'again', 1_700_050_001); ok !defined $st->bundle('suite')->{renewing_by}, 'a failure releases the claim';
$dbh->do("DELETE FROM certificates.bundles WHERE name = 'domains-1'"); is_deeply [ map { $_->{domain} } grep { $_->{bundle} eq 'domains-1' } $st->domains ], [], 'a bundle that goes takes its domains with it (cascade)';

# ---- the suite on the real store: sync, plan, order, publish ---------------------------------------------------------------------
{
    {
        package FakeCerts; our @ISA = ('Hearth::Certificates');
        sub new { my ($c, %o) = @_; bless { %o }, $c }
        sub fcfg ($s) { $s->{fcfg} } sub now ($s) { $s->{now}->() } sub base_domain { 'home.test' } sub dry_run { 0 } sub renew_days { 30 }
    }
    my $certs = FakeCerts->new(store => $st, now => sub { 1_700_100_000 }, fcfg => {});
    my $suite = Hearth::Certificates::Suite->new(certs => $certs);
    $dbh->do('DELETE FROM certificates.bundle_domains'); $dbh->do('DELETE FROM certificates.bundles');
    my @c = $suite->sync_domains({ domains => [ 'm1.example', 'm2.example' ], suite_extra => [], notes => [] });
    is_deeply \@c, [ 'added m1.example to bundle domains-1', 'added m2.example to bundle domains-1' ], 'sync_domains on the real tables';
    is_deeply [ $suite->sync_domains({ domains => [ 'm1.example', 'm2.example' ], suite_extra => [], notes => [] }) ], [], 'and again: nothing';
    @c = $suite->sync_domains({ domains => ['m1.example'], suite_extra => [], notes => [] });
    is_deeply \@c, [ 'm2.example is no longer wanted: it leaves bundle domains-1 at the bundle\'s next renewal' ], 'a removal';
    my %rows = map { $_->{name} => $_ } $st->bundles;
    ok $rows{suite} && $rows{'domains-1'}, 'both bundle rows exist';
    my @mem = grep { $_->{bundle} eq 'domains-1' } $st->domains;
    my $p = $suite->plan_bundle('domains-1', $rows{'domains-1'}, \@mem);
    is $p->{reason}, 'no certificate yet', 'a bundle row with no certificate: no certificate yet'; is_deeply $p->{names}, [ 'm1.example', '*.m1.example' ], 'the wanted domain only';
    is_deeply $p->{dropped}, ['m2.example'], 'the dropped one leaves';
}

# ---- the DNS-01 proofs ----------------------------------------------------------------------------------------------------------------
{
    my $ch = Hearth::DNS::Challenges->new(dbh => $dbh); my $other = Hearth::DNS::Challenges->new(dbh => $connect->());
    ok $ch->table_ok, 'the table is there'; is_deeply $ch->all, {}, 'no proofs';
    $ch->set('Home.test', 'tok-apex', 'dns1'); $ch->set('home.test', 'tok-wild', 'dns1'); $ch->set('home.test', 'tok-wild', 'dns1'); $ch->set('www.alpha.example', 'tok-x', 'dns2');
    is_deeply $other->all, { 'home.test' => [ 'tok-apex', 'tok-wild' ], 'www.alpha.example' => ['tok-x'] }, 'another connection (another dns node) sees them: two values at one name, once each';
    is_deeply [ map { "$_->{name} $_->{value} $_->{set_by}" } @{ $other->rows } ], [ 'home.test tok-apex dns1', 'home.test tok-wild dns1', 'www.alpha.example tok-x dns2' ], 'with who set them';
    $other->clear('HOME.test'); is_deeply $ch->all, { 'www.alpha.example' => ['tok-x'] }, 'cleared by name, whoever set them';
    $dbh->do("UPDATE dns.challenges SET set_at = now() - interval '61 minutes'");
    is_deeply $ch->all, {}, 'a proof older than an hour is gone (an order that died)'; is scalar @{ $ch->rows }, 0, 'and out of the table';
    $ch->set('x.example', 'v', ''); $dbh->do('DROP TABLE dns.challenges'); ok !$ch->table_ok, 'without the table: not ok (the dns module then keeps its file)';
}

done_testing;
