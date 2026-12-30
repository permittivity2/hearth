# The admin requests and facts (docs/fleet.md "Admin requests and facts"): the store's SQL against the real schema on a
# throwaway PostgreSQL (skipped where none can be made), the worker with a fake store and fake feature modules (the
# facts, a dying method, a kind nobody serves, the journal lines), the fleet module's timer and fleet.upgrade, and the
# verbs through the CLI.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use JSON::PP ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Fleet::Requests;
use Hearth::Fleet;

my $root = "$FindBin::Bin/..";

# ---- the store, against the real schema -------------------------------------------------------------------------
SKIP: {
    my ($bindir) = grep { -x "$_/initdb" && -x "$_/pg_ctl" && -x "$_/postgres" } ((sort { $b cmp $a } glob('/usr/lib/postgresql/*/bin')), '/usr/bin', '/usr/local/bin');
    skip 'no PostgreSQL server here (initdb, pg_ctl, postgres)', 1 unless $bindir;
    skip 'DBD::Pg is not installed', 1 unless eval { require DBI; require DBD::Pg; 1 };
    skip 'initdb will not run as root', 1 if $> == 0;
    require Hearth::DB::Schema;
    my $d = tempdir(CLEANUP => 1);
    my ($pgdata, $sock) = ("$d/pg", "$d/s");
    mkdir $sock;
    my $port = 56000 + ($$ % 1000);
    my $quiet = sub (@cmd) { my $out = `@cmd 2>&1`; return ($? >> 8, $out) };
    my ($rc, $out) = $quiet->("$bindir/initdb", '-D', $pgdata, '--auth=trust', '-U', 'postgres', '--no-sync', '-E', 'UTF8', '--locale=C');
    skip "initdb does not run here: $out", 1 if $rc;
    ($rc, $out) = $quiet->("$bindir/pg_ctl", '-D', $pgdata, '-l', "$d/pg.log", '-w', '-s', '-o', "\"-k $sock -p $port -c listen_addresses='' -c fsync=off -c synchronous_commit=off\"", 'start');
    skip 'a throwaway postgres would not start: ' . ($out . (-f "$d/pg.log" ? slurp("$d/pg.log") : '')), 1 if $rc;
    my $stop = sub { system("$bindir/pg_ctl", '-D', $pgdata, '-m', 'immediate', '-s', 'stop') if -f "$pgdata/postmaster.pid" };
    my $connect = sub { my $h = DBI->connect("dbi:Pg:dbname=postgres;host=$sock;port=$port", 'postgres', '', { RaiseError => 1, PrintError => 0, AutoCommit => 1 }); $h->do('SET client_min_messages TO warning'); $h };
    my $dbh = $connect->();
    my $schema = Hearth::DB::Schema->new(dbh => $dbh, dir => "$root/schema");
    $schema->ensure;
    is_deeply [ map { sprintf '%03d_%s', $_->{version}, $_->{name} } $schema->apply('fleet') ], [ '001_overview', '002_requests' ], 'the fleet schema migrates: the overview, then the requests and facts';
    my $rq = Hearth::Fleet::Requests->new(dbh => $dbh);
    ok $rq->table_ok, 'the table is there'; ok !Hearth::Fleet::Requests->new(dbh => $connect->())->table_ok == 0, 'seen from another connection';
    is_deeply [ $rq->list ], [], 'nothing queued'; is $rq->in_flight, 0, 'nothing in flight';
    my $id1 = $rq->add(kind => 'certificates.renew', args => { bundle => 'suite', force => 1 }, asked_by => 'ann@example.com');
    my $id2 = $rq->add(kind => 'backup.run', args => {}, target => 'node-b', asked_by => 'cli');
    my $id3 = $rq->add(kind => 'fleet.upgrade', asked_by => 'ann@example.com');
    ok $id1 && $id2 == $id1 + 1 && $id3 == $id2 + 1, 'ids in order';
    my @l = $rq->list;
    is_deeply [ map { $_->{request_id} } @l ], [ $id3, $id2, $id1 ], 'list: newest first';
    is_deeply [ map { $_->{request_id} } $rq->list(state => 'queued', kind => 'backup.run') ], [$id2], 'list by state and kind';
    is_deeply [ map { $_->{request_id} } $rq->list(limit => 1) ], [$id3], 'limit';
    my $r1 = $rq->get($id1);
    is_deeply $r1->{args}, { bundle => 'suite', force => 1 }, 'args decoded'; is $r1->{state}, 'queued', 'queued'; is $r1->{asked_by}, 'ann@example.com', 'who';
    ok $r1->{asked_at} > time - 60 && $r1->{asked_at} <= time + 1, 'asked_at a unix time'; is $r1->{target}, undef, 'no target'; is $r1->{node}, undef, 'nobody took it';
    is $rq->get(999_999), undef, 'no such request';
    is $rq->in_flight, 3, 'three in flight';
    eval { $rq->add(kind => 'nonsense', asked_by => 'cli') }; like $@, qr/^a request kind is '<feature>\.<verb>'/, 'a kind is <feature>.<verb>';
    eval { $rq->add(kind => 'a.b', asked_by => '') }; like $@, qr/says who asked/, 'asked_by is required';
    eval { $rq->add(kind => 'a.b', args => [], asked_by => 'cli') }; like $@, qr/args are a hash/, 'args are a hash';
    # the claim: the kinds served, the target, the order; SKIP LOCKED between two connections
    is $rq->claim(node => 'node-a', kinds => ['mail.purge-account']), undef, 'a kind nobody queued: nothing';
    is $rq->claim(node => 'node-a', kinds => ['backup.run']), undef, 'a request for node-b: node-a cannot take it';
    is $rq->claim(node => 'node-a', kinds => []), undef, 'no kinds: nothing';
    my $other = Hearth::Fleet::Requests->new(dbh => $connect->());
    $other->dbh->begin_work;
    $other->dbh->do('SELECT request_id FROM fleet.requests WHERE request_id = ? FOR UPDATE', undef, $id1);      # another node's statement holds the oldest row this instant
    my $c = $rq->claim(node => 'node-a', kinds => [ 'certificates.renew', 'fleet.upgrade' ]);
    is $c->{request_id}, $id3, 'a locked row is skipped, not waited for: the next one is taken' or diag explain $c;
    is $c->{state}, 'running', 'running'; is $c->{node}, 'node-a', 'by this node'; ok $c->{started_at}, 'started_at set'; is_deeply $c->{args}, {}, 'empty args';
    $other->dbh->rollback;
    $c = $rq->claim(node => 'node-a', kinds => [ 'certificates.renew', 'fleet.upgrade' ]);
    is $c->{request_id}, $id1, 'released: the oldest is taken'; is_deeply $c->{args}, { bundle => 'suite', force => 1 }, 'with its args';
    is $rq->claim(node => 'node-a', kinds => [ 'certificates.renew', 'fleet.upgrade' ]), undef, 'nothing left of those kinds';
    $c = $rq->claim(node => 'node-b', kinds => ['backup.run']);
    is $c->{request_id}, $id2, 'the targeted node takes its request';
    is $rq->in_flight, 3, 'running counts as in flight';
    ok $rq->finish($id1, ok => 1, result => "ordered bundle suite\ntold 3 nodes"), 'finish ok';
    ok $rq->finish($id3, ok => 0, result => 'this node asks no nodes'), 'finish failed';
    ok !$rq->finish($id3, ok => 1, result => 'x'), 'a finished request is not finished again';
    is $rq->get($id1)->{state}, 'done', 'done'; is $rq->get($id1)->{result}, "ordered bundle suite\ntold 3 nodes", 'the lines'; ok $rq->get($id1)->{ended_at}, 'ended_at';
    is $rq->get($id3)->{state}, 'failed', 'failed'; is $rq->get($id3)->{result}, 'this node asks no nodes', 'the reason';
    is $rq->in_flight, 1, 'one left running';
    # cancel: queued only
    my $id4 = $rq->add(kind => 'drive.purge-account', args => { email => 'x@example.com', account_id => 7 }, asked_by => 'ann@example.com');
    ok $rq->cancel($id4), 'cancel a queued request'; is $rq->get($id4)->{state}, 'cancelled', 'cancelled'; ok $rq->get($id4)->{ended_at}, '... when';
    ok !$rq->cancel($id4), 'not twice'; ok !$rq->cancel($id2), 'a running one cannot be cancelled'; is $rq->get($id2)->{state}, 'running', 'still running';
    # expire: queued longer than the window
    my $id5 = $rq->add(kind => 'mail.purge-account', args => {}, asked_by => 'cli');
    is $rq->expire(minutes => 60), 0, 'a fresh request stays';
    $dbh->do("UPDATE fleet.requests SET asked_at = now() - interval '61 minutes' WHERE request_id = ?", undef, $id5);
    is $rq->expire(minutes => 60), 1, 'one expired'; is $rq->get($id5)->{state}, 'failed', 'failed'; is $rq->get($id5)->{result}, 'no node took it within an hour', 'with the reason';
    $dbh->do("UPDATE fleet.requests SET asked_at = now() - interval '61 minutes', state = 'queued', result = NULL WHERE request_id = ?", undef, $id5);
    is $rq->expire(minutes => 90), 0, 'a longer window: not yet'; is $rq->expire(minutes => 30), 1, 'a shorter one: expired'; is $rq->get($id5)->{result}, 'no node took it within 30 minutes', 'the window in the words';
    # F4 (the review of 2026-12-30): a row that ends keeps no sealed secret -- expired, cancelled, done or failed
    my %sealed = (name => 'pb', sealed_key => 'v1:x', key_ref => 'r');
    my $s1 = $rq->add(kind => 'domains.registrar-add', args => { %sealed }, asked_by => 'cli');
    $dbh->do("UPDATE fleet.requests SET asked_at = now() - interval '61 minutes' WHERE request_id = ?", undef, $s1);
    $rq->expire(minutes => 60);
    is_deeply $rq->get($s1)->{args}, { name => 'pb' }, 'expired: the sealed key and its ref gone, the rest kept';
    my $s2 = $rq->add(kind => 'domains.registrar-add', args => { %sealed }, asked_by => 'cli');
    is_deeply $rq->get($s2)->{args}, { %sealed }, 'queued: still there (the node that serves it opens it)';
    $rq->cancel($s2); is_deeply $rq->get($s2)->{args}, { name => 'pb' }, 'cancelled: gone';
    my $s3 = $rq->add(kind => 'domains.registrar-add', args => { %sealed }, asked_by => 'cli');
    my $c3 = $rq->claim(node => 'n', kinds => ['domains.registrar-add']); is $c3->{args}{sealed_key}, 'v1:x', 'claimed: the node gets it';
    $rq->finish($s3, ok => 0, result => 'x'); is_deeply $rq->get($s3)->{args}, { name => 'pb' }, 'finished: gone';
    $dbh->do(q{UPDATE fleet.requests SET args = ?::jsonb WHERE request_id = ?}, undef, '{"name":"pb","sealed_key":"v1:x","key_ref":"r"}', $s3);
    $rq->expire(minutes => 60); is_deeply $rq->get($s3)->{args}, { name => 'pb' }, 'an ended row from before: gone at the next expire';
    $dbh->do('DELETE FROM fleet.requests WHERE request_id IN (?, ?, ?)', undef, $s1, $s2, $s3);
    # live_account: a purge-account is carried out only for an address that is no live account (the worker asks it first)
    like $rq->live_account('ann@example.com'), qr/^unknown \(the accounts table could not be read/, 'no identity schema: unknown, so refused';
    $schema->apply('identity');
    $dbh->do("INSERT INTO identity.accounts (email, status) VALUES ('ann\@example.com', 'active'), ('gone\@example.com', 'deleted'), ('arch\@example.com', 'disabled')");
    is $rq->live_account('Ann@Example.com'), 'active', 'a live account, any case: its status';
    is $rq->live_account('arch@example.com'), 'disabled', 'a disabled one is still an account';
    is $rq->live_account('gone@example.com'), undef, 'a deleted one: go ahead';
    is $rq->live_account('never@example.com'), undef, 'no row at all: go ahead';
    like $rq->live_account(undef), qr/^unknown/, 'no address: refused';
    # purge: finished rows older than the window
    is $rq->purge(days => 30), 0, 'nothing old enough';
    $dbh->do("UPDATE fleet.requests SET ended_at = now() - interval '31 days' WHERE request_id IN (?, ?)", undef, $id1, $id4);
    $dbh->do("UPDATE fleet.requests SET asked_at = now() - interval '40 days' WHERE request_id = ?", undef, $id2);      # running: never purged
    is $rq->purge(days => 30), 2, 'two purged'; is $rq->get($id1), undef, 'gone'; is $rq->get($id4), undef, 'gone'; is $rq->get($id2)->{state}, 'running', 'the running one stays';
    # facts
    is_deeply [ $rq->facts ], [], 'no facts yet';
    ok $rq->set_facts(feature => 'certificates', node => 'node-b', facts => { certificates => [ { names => ['a.example'], days_left => 40 } ] }), 'set';
    $rq->set_facts(feature => 'node', node => 'node-a', facts => { hearthd => '0.89.0' });
    $rq->set_facts(feature => 'node', node => 'node-b', facts => { hearthd => '0.88.5' });
    my @f = $rq->facts;
    is_deeply [ map { "$_->{feature}\@$_->{node}" } @f ], [ 'node@node-a', 'certificates@node-b', 'node@node-b' ], 'by node, then feature';
    is_deeply $f[1]{facts}, { certificates => [ { names => ['a.example'], days_left => 40 } ] }, 'decoded'; ok $f[1]{at} > time - 60, 'at a unix time';
    $rq->set_facts(feature => 'node', node => 'node-b', facts => { hearthd => '0.89.0' });
    is_deeply [ map { $_->{facts}{hearthd} } $rq->facts(feature => 'node') ], [ '0.89.0', '0.89.0' ], 'replaced, and one feature alone';
    eval { $rq->set_facts(feature => 'x', node => 'n', facts => 'text') }; like $@, qr/facts are a hash/, 'facts are a hash';
    is $rq->drop_facts(node => 'node-b', keep => ['node']), 1, 'drop_facts: the rows of features not kept'; is_deeply [ map { $_->{feature} } $rq->facts ], [ 'node', 'node' ], 'certificates@node-b gone';
    is $rq->drop_facts(node => 'node-b', keep => ['node']), 0, 'nothing more';
    $stop->();
}

# ---- the worker: fake store, fake features --------------------------------------------------------------------------
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state proc proc/sys proc/sys/kernel);
spew_atomic("$d/proc/sys/kernel/hostname", "node-a\n"); spew_atomic("$d/proc/uptime", "12345.67 24000.00\n");
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\ndatabase:\n  host: 10.0.0.9\n  name: hearth\n  user: hearth\n");
spew_atomic("$d/features/certs.yml", "name: certs\nsummary: c\nmodule: Hearth::Module::FakeCerts\n");
spew_atomic("$d/features/bak.yml", "name: bak\nsummary: b\nmodule: Hearth::Module::FakeBak\n");
spew_atomic("$d/features/plain.yml", "name: plain\nsummary: p\nunits: [nginx.service]\n");
spew_atomic("$d/features/mute.yml", "name: mute\nsummary: m\nmodule: Hearth::Module::FakeMute\n");
spew_atomic("$d/features/broken.yml", "name: broken\nsummary: x\nmodule: Hearth::Module::FakeBroken\n");
spew_atomic("$d/config.d/on.yml", "features:\n  certs:\n    enabled: true\n  bak:\n    enabled: true\n  plain:\n    enabled: true\n  mute:\n    enabled: false\n  broken:\n    enabled: true\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/proc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1; $ENV{HEARTH_FLEET_DIR} = "$d/fleet";
our ($certs_serves, @ran) = (0);
{
    package Hearth::Module::FakeCerts;      # declares a kind, serves it only when told (the dns node); facts
    use parent 'Hearth::Module';
    sub admin_facts ($self) { return { certificates => [ { names => ['home.test'], days_left => 70, bundle => undef } ] } }
    sub admin_requests ($self) { return ('certs.renew' => { summary => 'reissue a bundle now', code => 'request_renew' }) }
    sub serves_requests ($self) { return $main::certs_serves }
    sub request_renew ($self, $args) { push @main::ran, [ 'renew', $args ]; die "no bundle '$args->{bundle}'\n" if ($args->{bundle} // '') eq 'nope'; return ("ordered bundle $args->{bundle}", 'told 2 nodes') }
}
{
    package Hearth::Module::FakeBak;        # serves by default (enabled here); facts that die
    use parent 'Hearth::Module';
    sub admin_facts ($self) { die "borg is not installed\n" }
    sub admin_requests ($self) { return ('bak.run' => { summary => 'back this node up now', code => 'request_run' }) }
    sub request_run ($self, $args) { push @main::ran, [ 'backup', $args ]; return ('archive node-a-20260101 made') }
}
{
    package Hearth::Module::FakePur;        # a purge-account kind, served here
    use parent 'Hearth::Module';
    sub admin_requests ($self) { return ('pur.purge-account' => { summary => 'remove a deleted account', code => 'request_purge' }) }
    sub request_purge ($self, $args) { push @main::ran, [ 'purge', $args->{email} ]; return ("removed the folder of $args->{email}") }
}
{ package Hearth::Module::FakeMute; use parent 'Hearth::Module'; sub admin_facts ($self) { return { never => 1 } } sub admin_requests ($self) { return ('mute.x' => { code => 'x' }) } }
{ package Hearth::Module::FakeBroken; use parent 'Hearth::Module'; sub admin_facts ($self) { return 'not a hash' } }
$INC{"Hearth/Module/Fake$_.pm"} = 1 for qw(Certs Bak Mute Broken Pur);
{
    # the same methods as Hearth::Fleet::Requests, in memory; asked_at is a unix time, expire reads the clock
    package FakeRequests;
    sub new { bless { rows => [], facts => {}, next => 1, calls => [], table => 1 }, shift }
    sub table_ok ($s) { $s->{table} }
    sub add ($s, %o) { my $r = { request_id => $s->{next}++, kind => $o{kind}, args => $o{args} // {}, target => $o{target}, asked_by => $o{asked_by}, asked_at => $o{asked_at} // time, state => 'queued', node => undef, started_at => undef, ended_at => undef, result => undef }; push @{ $s->{rows} }, $r; return $r->{request_id} }
    sub list ($s, %o) { my @r = grep { (!defined $o{state} || $_->{state} eq $o{state}) && (!defined $o{kind} || $_->{kind} eq $o{kind}) } reverse @{ $s->{rows} }; splice @r, $o{limit} if defined $o{limit} && @r > $o{limit}; return map { { %$_ } } @r }
    sub get ($s, $id) { my ($r) = grep { $_->{request_id} == $id } @{ $s->{rows} }; return $r ? { %$r } : undef }
    sub claim ($s, %o) { push @{ $s->{calls} }, [ 'claim', $o{node}, [ @{ $o{kinds} } ] ]; my %k = map { $_ => 1 } @{ $o{kinds} };
        my ($r) = sort { $a->{asked_at} <=> $b->{asked_at} || $a->{request_id} <=> $b->{request_id} } grep { $_->{state} eq 'queued' && $k{ $_->{kind} } && (!defined $_->{target} || $_->{target} eq $o{node}) } @{ $s->{rows} };
        return undef unless $r; @$r{qw(state node started_at)} = ('running', $o{node}, time); return { %$r } }
    sub finish ($s, $id, %o) { my ($r) = grep { $_->{request_id} == $id } @{ $s->{rows} }; @$r{qw(state ended_at result)} = ($o{ok} ? 'done' : 'failed', time, $o{result}); 1 }
    sub cancel ($s, $id) { my ($r) = grep { $_->{request_id} == $id && $_->{state} eq 'queued' } @{ $s->{rows} }; return 0 unless $r; @$r{qw(state ended_at)} = ('cancelled', time); 1 }
    sub expire ($s, %o) { push @{ $s->{calls} }, [ 'expire', $o{minutes} ]; my $n = 0; for (grep { $_->{state} eq 'queued' && $_->{asked_at} < time - $o{minutes} * 60 } @{ $s->{rows} }) { @$_{qw(state ended_at result)} = ('failed', time, 'no node took it within an hour'); $n++ } return $n }
    sub purge ($s, %o) { push @{ $s->{calls} }, [ 'purge', $o{days} ]; return 0 }
    sub set_facts ($s, %o) { $s->{facts}{"$o{feature}\@$o{node}"} = { feature => $o{feature}, node => $o{node}, facts => $o{facts}, at => time }; 1 }
    sub facts ($s, %o) { return map { $s->{facts}{$_} } sort grep { !defined $o{feature} || $s->{facts}{$_}{feature} eq $o{feature} } keys %{ $s->{facts} } }
    sub drop_facts ($s, %o) { my %k = map { $_ => 1 } @{ $o{keep} }; my $n = 0; for (grep { $s->{facts}{$_}{node} eq $o{node} && !$k{ $s->{facts}{$_}{feature} } } keys %{ $s->{facts} }) { delete $s->{facts}{$_}; $n++ } return $n }
    sub live_account ($s, $email) { return $s->{live}{ lc($email // '') } }
    sub in_flight ($s) { return scalar grep { $_->{state} =~ /^(?:queued|running)$/ } @{ $s->{rows} } }
}
my $fake = FakeRequests->new;
my @apt = (0, "hearthd:\n  Installed: 0.88.5\n  Candidate: 0.89.0\n  Version table:\n", '');
my $runner = sub (@cmd) { return @apt if "@cmd" eq 'apt-cache policy hearthd'; return (0, '', '') };
require Hearth::CLI;
sub run (@argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) } close $o; close $e; return ($rc, $out, $err) }
our $STORE = $fake;
{
    no warnings 'redefine';
    my $orig = \&Hearth::Fleet::new;
    *Hearth::Fleet::new = sub ($class, %o) { $orig->($class, %o, runner => $runner, (exists $o{requests} ? () : (requests => $STORE))) };
}
my @log; my $opened = 0;
{ require Sys::Syslog; no warnings qw(redefine once); *Sys::Syslog::openlog = sub { $opened++ }; *Sys::Syslog::syslog = sub ($pri, $fmt, @a) { push @log, sprintf $fmt, @a } }
$Hearth::Fleet::JOURNAL = 1;

my ($rc, $out, $err) = run('fleet', 'requests');
is $rc, 0, 'requests (list) ok' or diag $err;
like $out, qr/^no admin requests \(hearth fleet requests add <kind> \[<json>\] queues one; the admin page does the same\)$/m, 'an empty queue says so' or diag $out;
like $out, qr/^kinds served here: bak\.run; declared here but left to other nodes: certs\.renew$/m, 'the kinds: bak serves (enabled here), certs declares but does not serve (not a dns node)' or diag $out;
# add: served here, left to others, unknown
($rc, $out, $err) = run('fleet', 'requests', 'add', 'bak.run');
is $rc, 0, 'add ok' or diag $err; like $out, qr/^queued request #1: bak\.run \(served here: hearth fleet requests run takes it now, the timer within a minute\)$/, 'a kind served here' or diag $out;
($rc, $out, $err) = run('fleet', 'requests', 'add', 'certs.renew', '{"bundle":"suite","force":true}');
like $out, qr/^queued request #2: certs\.renew \(declared here but not served on this node: a node that serves it takes it within a minute, or it expires after an hour\)$/, 'a kind declared but not served here' or diag $out;
is_deeply $fake->get(2)->{args}, { bundle => 'suite', force => JSON::PP::true }, 'the JSON args kept';
($rc, $out, $err) = run('fleet', 'requests', 'add', 'mail.purge-account', '{"email":"x@home.test","account_id":4}', '--target', 'node-c');
like $out, qr/^queued request #3: mail\.purge-account for node-c \(no feature enabled here serves it: a node that does takes it within a minute, or it expires after an hour\)$/, 'a kind of no feature here, with a target' or diag $out;
is $fake->get(3)->{target}, 'node-c', 'the target kept';
($rc, $out, $err) = run('fleet', 'requests', 'add', 'nonsense');
is $rc, 1, 'a bad kind'; like $err, qr/a kind is '<feature>\.<verb>' \(certificates\.renew, backup\.run, fleet\.upgrade\); got 'nonsense'/, 'says so';
($rc, $out, $err) = run('fleet', 'requests', 'add', 'bak.run', '[1,2]');
is $rc, 1, 'args not an object'; like $err, qr/the arguments are one JSON object/, 'says so';
($rc, $out, $err) = run('fleet', 'requests', 'add', 'bak.run', '{not json');
is $rc, 1, 'bad JSON'; like $err, qr/one JSON object/, 'says so too';
($rc, $out, $err) = run('--dry-run', 'fleet', 'requests', 'add', 'bak.run', '{"a":1}');
is $rc, 0; like $out, qr/^would queue a request: bak\.run \{"a":1\} \(served here/, 'dry run'; is scalar @{ $fake->{rows} }, 3, '... queues nothing';
($rc, $out, $err) = run('fleet', 'requests', 'add');
is $rc, 2, 'add without a kind: usage'; like $err, qr/^usage: hearth fleet requests \[list/, 'the usage line';
($rc, $out, $err) = run('fleet', 'requests', 'nonsense');
is $rc, 2, 'an unknown word: usage';
# the list: a * on the kinds nobody here serves
($rc, $out, $err) = run('fleet', 'requests', 'list');
like $out, qr/^ID\s+KIND\s+STATE\s+ASKED\s+BY\s+TARGET\s+NODE\s+RESULT$/m, 'the table header' or diag $out;
like $out, qr/^3\s+mail\.purge-account\s+queued\*\s+\d{4}-\d\d-\d\d \d\d:\d\d\s+cli\s+node-c\s+-$/m, 'a kind nobody here serves is starred, its target shown' or diag $out;
like $out, qr/^2\s+certs\.renew\s+queued\*\s/m, 'declared but not served: starred too'; like $out, qr/^1\s+bak\.run\s+queued\s+\d/m, 'served here: no star';
like $out, qr/^  \* no feature enabled here serves this kind: another node of the realm takes it, or it expires after an hour$/m, 'the star explained' or diag $out;
($rc, $out, $err) = run('--json', 'fleet', 'requests', 'list', '--state', 'queued');
my $j = JSON::PP->new->decode($out);
is scalar @{ $j->{requests} }, 3, 'json: the rows'; is $j->{in_flight}, 3, 'in_flight'; is_deeply $j->{served_here}, ['bak.run'], 'served_here'; is_deeply $j->{left_to_others}, ['certs.renew'], 'left_to_others'; is_deeply $j->{facts}, [], 'no facts yet';
($rc, $out, $err) = run('fleet', 'requests', 'list', '--state', 'odd');
is $rc, 1, 'a bad state'; like $err, qr/--state is one of queued, running, done, failed, cancelled/, 'the states named';
# run: the facts (a dying admin_facts becomes an error fact, a non-hash too; node facts with the apt candidate), the claims, the journal
@ran = (); @log = ();
($rc, $out, $err) = run('fleet', 'requests', 'run');
is $rc, 0, 'run ok' or diag $err;
like $out, qr/^facts of node, bak, broken, certs written for node-a$/m, 'the facts written: every enabled module with admin_facts (mute is disabled, plain has no module)' or diag $out;
like $out, qr/^kinds served here: bak\.run; declared here but left to other nodes: certs\.renew$/m, 'the kinds';
like $out, qr/^#1 bak\.run \(asked by cli\): done\n  archive node-a-20260101 made$/m, 'the request run, its lines under it' or diag $out;
unlike $out, qr/#2 /, 'certs.renew was left alone'; unlike $out, qr/#3 /, 'the targeted request of another node too';
is_deeply [ map { $_->[0] } @ran ], ['backup'], 'only bak\'s method ran';
is $fake->get(1)->{state}, 'done', 'done in the store'; is $fake->get(1)->{result}, 'archive node-a-20260101 made', 'the result'; is $fake->get(1)->{node}, 'node-a', 'by this node';
is $fake->get(2)->{state}, 'queued', 'the declared-but-not-served kind stays queued'; is $fake->get(3)->{state}, 'queued', 'the other node\'s too';
my %facts = map { $_->{feature} => $_->{facts} } $fake->facts;
is_deeply $facts{node}, { hearthd => $Hearth::VERSION, candidate => '0.89.0', hostname => 'node-a', uptime => 12345 }, 'node facts: version, the apt candidate, hostname, uptime' or diag explain \%facts;
is_deeply $facts{certs}, { certificates => [ { names => ['home.test'], days_left => 70, bundle => undef } ] }, 'a feature\'s facts';
is_deeply $facts{bak}, { error => 'borg is not installed' }, 'a dying admin_facts: the error as the fact';
is_deeply $facts{broken}, { error => 'broken: admin_facts returned no hash' }, 'a non-hash: said';
ok !exists $facts{mute}, 'a disabled feature writes nothing';
is_deeply \@log, [ 'fleet requests: #1 bak.run (asked by cli) done: archive node-a-20260101 made' ], 'one journal line per request' or diag explain \@log; is $opened, 1, 'the journal opened once';
is_deeply [ grep { $_->[0] ne 'claim' } @{ $fake->{calls} } ], [ [ 'expire', 60 ], [ 'purge', 30 ] ], 'expire(60) and purge(30) each run';
is_deeply [ map { "@{$_}[1] @{$_->[2]}" } grep { $_->[0] eq 'claim' } @{ $fake->{calls} } ], [ 'node-a bak.run', 'node-a bak.run' ], 'claimed the served kinds until none was left';
# a dying method: failed with the message; the facts of a node replaced, stale ones dropped
$fake->{calls} = []; @log = ();
$certs_serves = 1;
$fake->add(kind => 'certs.renew', args => { bundle => 'nope' }, asked_by => 'ann@home.test');
($rc, $out, $err) = run('fleet', 'requests', 'run');
like $out, qr/^#2 certs\.renew \(asked by cli\): done\n  ordered bundle suite\n  told 2 nodes$/m, 'now served here: the earlier request taken, its two lines' or diag $out;
like $out, qr/^#4 certs\.renew \(asked by ann\@home\.test\): FAILED\n  no bundle 'nope'$/m, 'a dying method: FAILED with its message' or diag $out;
is $fake->get(4)->{state}, 'failed', 'failed in the store'; is $fake->get(4)->{result}, "no bundle 'nope'", 'the message is the result';
is_deeply \@log, [ 'fleet requests: #2 certs.renew (asked by cli) done: ordered bundle suite', 'fleet requests: #4 certs.renew (asked by ann@home.test) FAILED: no bundle \'nope\'' ], 'journal: done with the first line, FAILED with the message' or diag explain \@log;
like $out, qr/^kinds served here: bak\.run, certs\.renew$/m, 'both kinds served now';
$fake->set_facts(feature => 'gone', node => 'node-a', facts => { old => 1 }); $fake->set_facts(feature => 'gone', node => 'node-b', facts => { old => 1 });
($rc, $out, $err) = run('fleet', 'requests', 'run');
like $out, qr/^no request taken$/m, 'nothing queued for us: said';
is_deeply [ map { "$_->{feature}\@$_->{node}" } $fake->facts(feature => 'gone') ], ['gone@node-b'], 'a stale fact of this node goes, another node\'s stays';
# the expiry through the worker (the fake store expires by the clock, like the SQL)
$fake->add(kind => 'mail.purge-account', args => {}, asked_by => 'cli', asked_at => time - 3700);
($rc, $out, $err) = run('fleet', 'requests', 'run');
like $out, qr/^expired 1 request nobody took within an hour$/m, 'an old queued request expired' or diag $out;
is $fake->get(5)->{state}, 'failed', 'failed'; is $fake->get(5)->{result}, 'no node took it within an hour', 'with the reason';
is $fake->get(3)->{state}, 'queued', 'a fresh one for another node stays';
# a purge-account of an address that is still an account: refused by the worker before the feature's method runs
spew_atomic("$d/features/pur.yml", "name: pur\nsummary: p\nmodule: Hearth::Module::FakePur\n");
spew_atomic("$d/config.d/pur.yml", "features:\n  pur:\n    enabled: true\n");
$fake->{live} = { 'ann@home.test' => 'active' };
my $pl = $fake->add(kind => 'pur.purge-account', args => { email => 'ann@home.test', account_id => 1 }, asked_by => 'cli');
my $pg2 = $fake->add(kind => 'pur.purge-account', args => { email => 'gone@home.test', account_id => 2 }, asked_by => 'cli');
@ran = ();
($rc, $out, $err) = run("fleet", "requests", "run");
is $fake->get($pl)->{state}, 'failed', 'a live account\'s purge: failed'; like $fake->get($pl)->{result}, qr/^refused: ann\@home\.test is still an account \(status active\): nothing removed/, '... with the reason' or diag explain $fake->get($pl);
is $fake->get($pg2)->{state}, 'done', 'a deleted account\'s purge: done';
is_deeply \@ran, [ [ 'purge', 'gone@home.test' ] ], 'the feature ran for the deleted address only';
unlink "$d/config.d/pur.yml";
# --quiet, --json, dry run
($rc, $out, $err) = run('fleet', 'requests', 'run', '--quiet');
is $rc, 0, 'run --quiet ok'; is $out, '', '... says nothing';
($rc, $out, $err) = run('--json', 'fleet', 'requests', 'run');
$j = JSON::PP->new->decode($out); is $j->{node}, 'node-a', 'json: the node'; is_deeply $j->{served}, [ 'bak.run', 'certs.renew' ], 'the kinds served'; is_deeply $j->{facts}, [ 'node', 'bak', 'broken', 'certs' ], 'the facts written';
@ran = ();
($rc, $out, $err) = run('--dry-run', 'fleet', 'requests', 'run');
like $out, qr/^would write the facts of node, bak, broken, certs, expire requests queued over an hour, take the queued requests of the kinds served here \(bak\.run, certs\.renew\) and purge finished ones older than 30 days$/, 'dry run says' or diag $out;
is_deeply \@ran, [], '... and runs nothing';
# cancel
my $id6 = $fake->add(kind => 'bak.run', args => {}, asked_by => 'cli');
($rc, $out, $err) = run('fleet', 'requests', 'cancel', $id6);
is $rc, 0, 'cancel ok' or diag $err; like $out, qr/^cancelled request #$id6 \(bak\.run\)$/, 'says so'; is $fake->get($id6)->{state}, 'cancelled', 'cancelled';
($rc, $out, $err) = run('fleet', 'requests', 'cancel', $id6);
is $rc, 1, 'not twice'; like $err, qr/request #$id6 is cancelled, not queued: only a queued request can be cancelled/, 'says why';
($rc, $out, $err) = run('fleet', 'requests', 'cancel', '999');
is $rc, 1, 'no such request'; like $err, qr/^hearth: no request #999$/m, 'says so';
($rc, $out, $err) = run('fleet', 'requests', 'cancel', 'x');
is $rc, 2, 'cancel wants a number';
# no table yet; no database block; the database away
$fake->{table} = 0;
($rc, $out, $err) = run('fleet', 'requests', 'list');
is $rc, 0, 'list without the table: exit 0'; like $out, qr/^the fleet schema is not in the realm's database yet: sudo hearth apply, or hearth db migrate fleet$/, '... with the note' or diag $out;
($rc, $out, $err) = run('fleet', 'requests', 'run');
is $rc, 1, 'run without the table: exit 1'; like $err, qr/the fleet schema is not in the realm's database yet/, 'says so';
$fake->{table} = 1;
{
    local $STORE = undef;      # Hearth::Fleet::Requests->for_config: no database block
    ($rc, $out, $err) = run('fleet', 'requests');
    is $rc, 0, 'no database block: list exits 0' or diag $err;
    like $out, qr/^admin requests live in the realm's database, and this node has no database block \(an edge, the backup server\): hearth fleet requests runs on a node that has one$/, '... and says so plainly' or diag $out;
    ($rc, $out, $err) = run('fleet', 'requests', 'add', 'bak.run');
    is $rc, 1, 'add: exit 1'; like $err, qr/this node has no database block/, 'the same words';
    ($rc, $out, $err) = run('fleet', 'requests', 'run');
    is $rc, 1, 'run: exit 1'; like $err, qr/this node has no database block/, 'the same words';
    ($rc, $out, $err) = run('--json', 'fleet', 'requests', 'list');
    like $out, qr/"note" : "admin requests live in the realm's database/, 'json: the note';
}
{
    # without the override: the real store class on a config without a database block says the same
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
    my $fl = Hearth::Fleet->new(cli => Hearth::CLI->new, requests => undef);
    delete $fl->{requests};
    is $fl->requests_store, undef, 'for_config: undef without a database block';
    like $fl->requests_why_not, qr/^admin requests live in the realm's database, and this node has no database block/, 'the reason';
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\ndatabase:\n  host: 10.0.0.9\n  name: hearth\n  user: hearth\n");
}
# apt-cache policy: the candidate, none, no apt-cache
is Hearth::Fleet::apt_candidate_of(sub { (0, "hearthd:\n  Installed: 0.88.5\n  Candidate: 0.88.5\n", '') }), '0.88.5', 'the candidate';
is Hearth::Fleet::apt_candidate_of(sub { (0, "hearthd:\n  Installed: (none)\n  Candidate: (none)\n", '') }), undef, '(none) is no candidate';
is Hearth::Fleet::apt_candidate_of(sub { (0, "N: Unable to locate package hearthd\n", '') }), undef, 'no such package';
is Hearth::Fleet::apt_candidate_of(sub { (127, '', '') }), undef, 'no apt-cache';
is Hearth::Fleet::apt_candidate_of(sub { die "x\n" }), undef, 'a runner that dies';
# help and completion know the verb
($rc, $out, $err) = run('fleet', 'help');
like $out, qr/^  requests list \[--json\]/m, 'hearth fleet help lists it' or diag $out;
like slurp("$root/completions/hearth"), qr/fleet\) COMPREPLY=.*\brequests\b/, 'bash completion knows it';
like slurp("$root/debian/hearthd.install"), qr/^systemd\/hearth-fleet-requests\.service usr\/lib\/systemd\/system\nsystemd\/hearth-fleet-requests\.timer usr\/lib\/systemd\/system$/m, 'the units are shipped';
like slurp("$root/systemd/hearth-fleet-requests.service"), qr/^ExecStart=\/usr\/bin\/hearth fleet requests run --quiet$/m, 'the service runs the worker quietly';
like slurp("$root/systemd/hearth-fleet-requests.timer"), qr/^OnBootSec=2min\nOnUnitActiveSec=1min\nAccuracySec=10s$/m, 'the timer: two minutes after boot, then every minute';
unlike slurp("$root/systemd/hearth-fleet-requests.timer"), qr/^\[Install\]/m, 'no [Install]: hearth ties it';

# ---- the fleet feature module: the timer with a database block, fleet.upgrade on a master -----------------------------
{
    require Hearth::Fleet::Listener; require Hearth::Systemd;
    my @runs; my ($active, $busy) = (0, '');
    my $lrunner = sub (@c) { push @runs, [@c];
        return ($active && $c[-1] eq 'hearth-fleet-requests.timer' ? 0 : 3, '', '') if $c[0] eq 'systemctl' && $c[2] eq 'is-active';
        return (0, $busy, '') if $c[0] eq 'systemctl' && $c[1] eq 'list-units';
        return (0, '', '') };
    my $mk = sub (%o) { my $cli = Hearth::CLI->new; $cli->{systemd} = Hearth::Systemd->new(runner => $lrunner, etc_dir => "$d/etc");
        return ($cli, Hearth::Fleet::Listener->new(cli => $cli, name => 'fleet', config => $cli->config, fcfg => { enabled => 1 }, runner => $lrunner, probe => sub { { up => 1, answers => 1, hearthd => $Hearth::VERSION } }, %o)) };
    my ($cli, $mod) = $mk->();
    ok $mod->has_database, 'a database block here';
    is_deeply [ $mod->units ], ['hearth-fleet-requests.timer'], 'with a database block: the requests timer is the feature\'s (no master key: not the refresh timer)';
    is_deeply [ $mod->_requests_timer_off ], [], 'nothing to stop where it belongs';
    is_deeply $mod->admin_facts, { hearthd => $Hearth::VERSION, candidate => undef, master => JSON::PP::false, nodes => undef }, 'fleet facts, not a master: no node count (apt-cache faked silent)' or diag explain $mod->admin_facts;
    is_deeply [ $mod->admin_requests ], [ 'fleet.upgrade', { summary => 'upgrade hearthd on every node of the fleet -- one node first, then waves of one node per pool (what hearth fleet upgrade does, started as a unit of its own on a master)', code => 'request_upgrade' } ], 'declares fleet.upgrade';
    ok !$mod->serves_requests, 'not a master: does not serve it';
    eval { $mod->request_upgrade({}) }; like $@, qr/^fleet\.upgrade: this node asks no nodes \(no master key here \(sudo hearth fleet key makes one\)\)$/, 'asked anyway: dies with the reason' or diag $@;
    # a master: a key and fleet.nodes
    mkdir "$d/fleet"; spew_atomic("$d/fleet/master.key", "x\n", 0600);
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\ndatabase:\n  host: 10.0.0.9\n  name: hearth\n  user: hearth\nfleet:\n  nodes: [10.0.0.1, 10.0.0.2, 10.0.0.3]\n");
    ($cli, $mod) = $mk->();
    ok $mod->serves_requests, 'a master serves fleet.upgrade';
    is_deeply $mod->admin_facts, { hearthd => $Hearth::VERSION, candidate => undef, master => JSON::PP::true, nodes => 3 }, 'fleet facts on a master: the node count';
    local $ENV{HEARTH_BIN} = "$d/hearth";
    @runs = ();
    my @l = $mod->request_upgrade({});
    is scalar @l, 1, 'one line';
    like $l[0], qr/^started as hearth-upgrade-\d{8}-\d{6} on node-a; each node's line goes to the journal \(journalctl -t hearth\) and to \/var\/log\/hearth-fleet-upgrade-\d{8}-\d{6}\.log$/, 'the answer: the unit, the host, where to look' or diag $l[0];
    my ($unit) = $l[0] =~ /started as (\S+)/; (my $stamp = $unit) =~ s/^hearth-upgrade-//;
    is_deeply $runs[0], [ 'systemctl', 'list-units', '--plain', '--no-legend', '--state=active,activating', 'hearth-upgrade-*' ], 'asked systemd for a running roll-out first';
    is_deeply $runs[1], [ 'systemd-run', '--unit', $unit, '--collect', '-p', "StandardOutput=append:/var/log/hearth-fleet-upgrade-$stamp.log", '-p', "StandardError=append:/var/log/hearth-fleet-upgrade-$stamp.log", '--', "$d/hearth", 'fleet', 'upgrade' ], 'the transient unit: collected when done, output appended to its log, no --wait' or diag explain \@runs;
    $busy = "hearth-upgrade-20260101-120000.service loaded active running hearth fleet upgrade\n"; @runs = ();
    eval { $mod->request_upgrade({}) }; like $@, qr/^a roll-out is already running as hearth-upgrade-20260101-120000 \(journalctl -t hearth follows it; its log is \/var\/log\/hearth-fleet-upgrade-\*\.log\)$/, 'a second roll-out while one runs is refused' or diag $@;
    ok !(grep { $_->[0] eq 'systemd-run' } @runs), '... nothing started';
    $busy = '';
    # no database block: the timer is not the feature's; one left behind is stopped and untied
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.0.0.1, 10.0.0.2, 10.0.0.3]\n");
    ($cli, $mod) = $mk->();
    ok !$mod->has_database, 'no database block now'; is_deeply [ $mod->units ], [], 'the requests timer is not this node\'s';
    is_deeply [ $mod->_requests_timer_off ], [], 'nothing tied, nothing active: nothing to do';
    my $sd = $cli->systemd;
    $sd->add_want('hearth-fleet-requests.timer'); $sd->add_dropin('hearth-fleet-requests.timer'); $sd->{reload_needed} = 0; $active = 1; @runs = ();
    is_deeply [ $mod->_requests_timer_off ], ['stopped hearth-fleet-requests.timer (admin requests live in the realm\'s database, and this node has no database block)'], 'a timer left from when the node had a database block: stopped';
    ok((grep { "@$_" eq 'systemctl --no-ask-password stop -- hearth-fleet-requests.timer' } @runs), '... with systemctl stop');
    ok !$sd->has_want('hearth-fleet-requests.timer') && !-e $sd->dropin_path('hearth-fleet-requests.timer'), '... and untied';
    $active = 0;
    { local $cli->{opt}{'dry-run'} = 1; $active = 1; like join('|', $mod->_requests_timer_off), qr/^would stop hearth-fleet-requests\.timer/, 'dry run says so'; $active = 0 }
    # reconcile runs both the refresh and the requests checks before the daemon's own
    { no warnings qw(redefine once); local *Hearth::Daemon::reconcile = sub { ('daemon ok') }; $active = 1; $sd->add_want('hearth-fleet-requests.timer');
      is_deeply [ $mod->reconcile ], [ 'stopped hearth-fleet-requests.timer (admin requests live in the realm\'s database, and this node has no database block)', 'daemon ok' ], 'reconcile stops it and goes on' or diag explain [ $mod->reconcile ]; $active = 0 }
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\ndatabase:\n  host: 10.0.0.9\n  name: hearth\n  user: hearth\n");
}

# ---- the Module base class documents the hooks; no module here but the fakes declares them by accident
like slurp("$root/lib/Hearth/Module.pm"), qr/^#   admin_facts\(\)/m, 'Hearth::Module documents admin_facts'; like slurp("$root/lib/Hearth/Module.pm"), qr/^#   admin_requests\(\)/m, '... admin_requests'; like slurp("$root/lib/Hearth/Module.pm"), qr/^#   serves_requests\(\)/m, '... serves_requests';
ok !Hearth::Module->can('admin_requests') && !Hearth::Module->can('admin_facts') && !Hearth::Module->can('serves_requests'), 'the hooks are optional: the base class has none (a module that declares none is left alone)';

done_testing;
