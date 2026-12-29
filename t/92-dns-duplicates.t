# The dns feature's zone lock and duplicate records (docs/dns.md, "Several dns nodes writing one zone"): on a throwaway
# PostgreSQL with PowerDNS's tables -- why two writers without a lock store a zone twice (READ COMMITTED, shown with two
# connections), the zone lock making a second writer wait and then find nothing to do, four writers at once leaving one
# copy, the lock's deadline, a zone holding duplicates healed by the next sync, the doctor's problem, dns.prom, and
# `hearth dns dedupe` (--dry-run, the lowest id kept, idempotent, the journal). Skipped where no PostgreSQL can be made.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::DNS;
use Pg;

my $pg = Pg::start(modules => []) or plan skip_all => $Pg::why;
my $root = "$FindBin::Bin/..";

# PowerDNS's own tables (the gpgsql backend's schema.pgsql.sql, the parts that matter: no unique key on records)
$pg->{dbh}->do($_) for split /;\n/, <<'SQL';
CREATE SCHEMA pdns;
SET search_path TO pdns;
CREATE TABLE domains (id SERIAL PRIMARY KEY, name VARCHAR(255) NOT NULL, master VARCHAR(128) DEFAULT NULL, last_check INT DEFAULT NULL, type TEXT NOT NULL, notified_serial BIGINT DEFAULT NULL, account VARCHAR(40) DEFAULT NULL, options TEXT DEFAULT NULL, catalog TEXT DEFAULT NULL, CONSTRAINT c_lowercase_name CHECK (((name)::TEXT = LOWER((name)::TEXT))));
CREATE UNIQUE INDEX name_index ON domains(name);
CREATE TABLE records (id BIGSERIAL PRIMARY KEY, domain_id INT DEFAULT NULL, name VARCHAR(255) DEFAULT NULL, type VARCHAR(10) DEFAULT NULL, content VARCHAR(65535) DEFAULT NULL, ttl INT DEFAULT NULL, prio INT DEFAULT NULL, disabled BOOL DEFAULT 'f', ordername VARCHAR(255), auth BOOL DEFAULT 't', CONSTRAINT domain_exists FOREIGN KEY(domain_id) REFERENCES domains(id) ON DELETE CASCADE, CONSTRAINT c_lowercase_name CHECK (((name)::TEXT = LOWER((name)::TEXT))));
CREATE INDEX nametype_index ON records(name,type);
CREATE INDEX domain_id ON records(domain_id)
SQL
my $conn = sub { my $h = $pg->{connect}->(); $h->{AutoInactiveDestroy} = 1; $h->do('SET search_path TO pdns'); $h };
my $dbh = $conn->();

my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features state secrets pdns prom);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(dns web db);
spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml"; $ENV{HEARTH_PROC} = "$d/noproc";
$ENV{HEARTH_NO_ROOT_CHECK} = 1; $ENV{HEARTH_SECRETS_DIR} = "$d/secrets"; $ENV{HEARTH_PDNS_DIR} = "$d/pdns"; $ENV{HEARTH_TEXTFILE_DIR} = "$d/prom";
$ENV{HEARTH_NGINX_DIR} = "$d/nginx"; $ENV{HEARTH_WWW_DIR} = "$d/www"; $ENV{HEARTH_LANDING_DIR} = "$d/landing";

my @ran;
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1] eq 'HASH'; push @ran, "@cmd"; return (0, "2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n", '') if "@cmd" =~ /^ip -4/; return (3, '', '') if "@cmd" =~ /is-active/; return (0, '', '') };
require Hearth::CLI;
my ($out, $err) = ('', '');
sub cli ($cfg, %opt) { open my $o, '>', \$out; open my $e, '>', \$err; return bless { out => $o, err => $e, opt => {%opt}, config => $cfg }, 'Hearth::CLI' }
# a dns node: its own connection (a node of the pool), public_ip and a few records from the config
sub node (%o) {
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $h = $o{dbh} // $conn->();
    my $m = Hearth::DNS->new(cli => cli($cfg, %{ $o{opt} // {} }), name => 'dns', config => $cfg, runner => $runner, connect => sub { $h }, probe => sub { die "no probe\n" },
                             state_file => "$d/state/fleet-records-$$.json", challenge_store => undef,
                             fcfg => { enabled => 1, public_ip => '203.0.113.5', zones => ['other.test'], records => [ { name => 'mail', type => 'A', content => '203.0.113.6' }, { name => '@', type => 'MX', content => '10 mail.home.test' },
                                                                                                                   { zone => 'other.test', name => '@', type => 'A', content => '203.0.113.7' } ] });
    $m->{domains_rows} = [];
    $m->{lock_wait} = $o{lock_wait} if $o{lock_wait};
    return $m;
}
sub zone_id ($zone) { my ($id) = $dbh->selectrow_array('SELECT id FROM domains WHERE name = ?', undef, $zone); return $id }
sub count ($zone) { my ($n) = $dbh->selectrow_array('SELECT count(*) FROM records r JOIN domains d ON d.id = r.domain_id WHERE d.name = ?', undef, $zone); return $n + 0 }
sub dups ($zone) { my ($n) = $dbh->selectrow_array("SELECT coalesce(sum(n - 1), 0) FROM (SELECT count(*) AS n FROM records r JOIN domains d ON d.id = r.domain_id WHERE d.name = ? GROUP BY r.name, r.type, r.prio, CASE WHEN r.type = 'SOA' THEN '' ELSE r.content END) g", undef, $zone); return $n + 0 }

# ---- the first write, and what one zone holds
my @w = node()->sync_zones;
like "@w", qr/wrote zone home\.test \(\d+ records/, 'the first sync writes the zones';
my $want = scalar @{ node()->desired->{'home.test'} };
is count('home.test'), $want, "home.test holds the $want records once";
is dups('home.test'), 0, 'no duplicates after one writer';
is_deeply [ node()->sync_zones ], [], 'a second sync with nothing new writes nothing';

# ---- why the lock: two rewrites without it at READ COMMITTED store the zone twice (what 0.123.1 did on 2026-12-28)
{
    my ($one, $two) = ($conn->(), $conn->());
    my $id = zone_id('home.test');
    my $rows = $dbh->selectall_arrayref('SELECT name, type, content, ttl, prio FROM records WHERE domain_id = ?', { Slice => {} }, $id);
    my $ins = sub ($h) { $h->do('INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled, auth) VALUES (?, ?, ?, ?, ?, ?, false, true)', undef, $id, @$_{qw(name type content ttl prio)}) for @$rows };
    $one->begin_work; $one->do('DELETE FROM records WHERE domain_id = ?', undef, $id); $ins->($one);
    $two->begin_work; my $sth = $two->prepare('DELETE FROM records WHERE domain_id = ?', { pg_async => DBD::Pg::PG_ASYNC() }); $sth->execute($id);    # waits for the first's rows
    for (1 .. 100) { last if ($dbh->selectrow_array('SELECT count(*) FROM pg_locks WHERE NOT granted'))[0]; select undef, undef, undef, 0.05 }    # the second's DELETE has begun, and waits
    $one->commit;
    $two->pg_result;      # the first's old rows are gone, the first's new rows were not in the second's snapshot: it deleted nothing of them
    $ins->($two); $two->commit;
    is count('home.test'), 2 * $want, 'without the zone lock: two writers in the same moment leave every record twice';
    is dups('home.test'), $want, '... each one a duplicate';
}

# ---- the doctor and dns.prom see them; the next sync heals them
{
    my $m = node();
    my $dupl = $m->duplicates;
    is_deeply [ map { $_->{zone} } @$dupl ], ['home.test'], 'duplicates(): the zone';
    is $dupl->[0]{extra}, $want, '... and how many rows are extra';
    my ($p) = grep { /duplicate record/ } @{ $m->check->{problems} };
    like $p, qr/^$want duplicate records in 1 zone \(home\.test $want\): the same record stored twice -- sudo hearth dns dedupe --dry-run, then sudo hearth dns dedupe$/, 'the doctor: a problem naming the zone and the command';
    ok $m->write_metrics, 'dns.prom written';
    my $prom = slurp("$d/prom/dns.prom");
    like $prom, qr/^hearth_dns_duplicate_records\{zone="home\.test"\} $want$/m, 'dns.prom: the duplicates of home.test';
    like $prom, qr/^hearth_dns_duplicate_records\{zone="other\.test"\} 0$/m, 'dns.prom: a clean zone is 0';
}

# ---- hearth dns dedupe: a dry run counts, the run removes (the lowest id stays), a second run finds nothing
{
    my $lowest = $dbh->selectcol_arrayref('SELECT min(id) FROM records WHERE domain_id = ? GROUP BY name, type, prio, content ORDER BY 1', undef, zone_id('home.test'));
    my $m = node(opt => { 'dry-run' => 1 });
    $out = '';
    is $m->cmd_dedupe, 0, 'dedupe --dry-run';
    like $out, qr/^home\.test: would remove $want duplicate rows \($want records held more than once\)$/m, '... says what it would remove';
    like $out, qr/would remove $want rows in 1 zone \(a dry run: nothing changed\)/, '... and that nothing changed';
    is count('home.test'), 2 * $want, '... and removes nothing';
    my @journal; local $Hearth::DNS::JOURNAL = sub (@l) { push @journal, @l };
    @ran = ();
    $out = '';
    is node()->cmd_dedupe('home.test'), 0, 'dedupe home.test';
    like $out, qr/^home\.test: removed $want duplicate rows/m, '... removed them';
    is count('home.test'), $want, '... the zone holds each record once';
    is_deeply $dbh->selectcol_arrayref('SELECT id FROM records WHERE domain_id = ? ORDER BY id', undef, zone_id('home.test')), $lowest, '... the lowest id of each record stayed';
    like "@journal", qr/^dedupe: home\.test: removed $want duplicate rows/, '... a line in the journal';
    ok scalar(grep { $_ eq 'pdns_control purge' } @ran), '... pdns caches purged';
    like slurp("$d/prom/dns.prom"), qr/^hearth_dns_duplicate_records\{zone="home\.test"\} 0$/m, '... dns.prom back to 0';
    $out = '';
    is node()->cmd_dedupe, 0, 'dedupe again';
    like $out, qr/no record is held twice in any zone/, '... nothing to do (idempotent)';
    is_deeply [ grep { /duplicate record/ } @{ node()->check->{problems} } ], [], 'the doctor is quiet again';
    like exception(sub { node()->cmd_dedupe('--bogus') }), qr/^usage: hearth dns dedupe/, 'dedupe: a bad argument is a usage error';
}

# ---- a zone holding a duplicate made by hand: the next sync rewrites it whole, once
{
    $dbh->do(q{INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled, auth) SELECT domain_id, name, type, content, ttl, prio, disabled, auth FROM records WHERE domain_id = ? AND type = 'MX'}, undef, zone_id('home.test'));
    is dups('home.test'), 1, 'a hand-made duplicate MX';
    my @w = node()->sync_zones;
    like "@w", qr/updated zone home\.test .*; 1 duplicate record dropped/, 'the next sync rewrites the zone and says so';
    is dups('home.test'), 0, '... no duplicate left';
    is count('home.test'), $want, '... every record once';
}

# ---- the zone lock: a second writer waits for the first, then finds the zone as it would write it and writes nothing
{
    $dbh->do(q{DELETE FROM records WHERE domain_id = ? AND type = 'A' AND name = 'mail.home.test'}, undef, zone_id('home.test'));    # the zone needs writing again
    my $holder = $conn->();
    $holder->begin_work;
    $holder->do('SELECT pg_advisory_xact_lock(hashtext(?))', undef, Hearth::DNS::zone_lock_key('home.test'));
    pipe(my $r, my $w) or die;
    my $pid = fork // die;
    if (!$pid) { close $r; my @l = eval { node()->sync_zones }; print $w join("\n", $@ ? "DIED $@" : @l), "\n"; close $w; POSIX::_exit(0) }
    close $w;
    sleep 1;
    my ($waiting) = $dbh->selectrow_array(q{SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted});
    is $waiting, 1, 'the second writer waits at the zone lock';
    # the first writer (another dns node) writes the zone the same way, and commits
    my $first = node(dbh => $holder);
    $first->_sync_zone_locked($holder, 'home.test', $first->desired->{'home.test'}, [], {});
    $holder->commit;
    my $got = do { local $/; <$r> };
    waitpid $pid, 0;
    unlike $got, qr/home\.test/, 'the second writer, once let in, found nothing to write for home.test';
    is count('home.test'), $want, '... the zone holds each record once';
    is dups('home.test'), 0, '... no duplicate';
}

# ---- four dns nodes rewriting the same new zone at the same moment: one copy, one domains row
{
    $dbh->do(q{DELETE FROM domains WHERE name = 'other.test'});
    my @kids;
    for (1 .. 4) {
        my $pid = fork // die;
        if (!$pid) { my $ok = eval { node()->sync_zones; 1 }; POSIX::_exit($ok ? 0 : 1) }
        push @kids, $pid;
    }
    my $fails = 0; for (@kids) { waitpid $_, 0; $fails++ if $? }
    is $fails, 0, 'four writers at once: none failed';
    my ($rows) = $dbh->selectrow_array(q{SELECT count(*) FROM domains WHERE name = 'other.test'});
    is $rows, 1, '... one domains row';
    is count('other.test'), scalar @{ node()->desired->{'other.test'} }, '... every record once';
    is dups('other.test'), 0, '... no duplicate';
}

# ---- the deadline: a lock another node holds past features.db.lock_wait_seconds is a plain error
{
    my $holder = $conn->();
    $holder->begin_work;
    $holder->do('SELECT pg_advisory_xact_lock(hashtext(?))', undef, Hearth::DNS::zone_lock_key('home.test'));
    $dbh->do(q{DELETE FROM records WHERE domain_id = ? AND type = 'MX'}, undef, zone_id('home.test'));
    my $t = time;
    my $e = exception(sub { node(lock_wait => 5)->sync_zones });
    like $e, qr/^dns: waited 5 s for the lock on zone home\.test, another dns node is writing it -- run it again, or raise features\.db\.lock_wait_seconds$/m, 'the wait runs out with the plain error';
    cmp_ok time - $t, '<', 15, '... after about the deadline';
    $holder->rollback;
    like join(' ', node()->sync_zones), qr/updated zone home\.test/, 'the lock released: the next sync writes';
}

sub exception ($code) { return eval { $code->(); 1 } ? undef : $@ }
require POSIX;
$pg->{stop}->();
done_testing;
