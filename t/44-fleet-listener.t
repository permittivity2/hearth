# The fleet listener (Hearth::Fleet::App under Test::Mojo with a fake runner and a fake
# systemd-run), the feature module's checks, and the client against a real TLS listener in a
# forked daemon: signing end to end, the certificate name pinned on first contact, a changed
# name refused, the error lines a person reads.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use IO::Socket::INET ();
use JSON::PP ();
use POSIX ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic slurp run_cmd);

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
plan skip_all => 'CryptX is not installed (apt install libcryptx-perl)' unless eval { require Crypt::PK::Ed25519; 1 };
require Hearth::Fleet::Sign;
require Hearth::Fleet::App;
require Hearth::Fleet::Client;
require Hearth::Fleet::Listener;

my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(jobs keys state config.d features etc tls);
$ENV{HEARTH_FLEET_JOBS} = "$d/jobs"; $ENV{HEARTH_FLEET_SEEN} = "$d/state/seen.json"; $ENV{HEARTH_BIN} = "$d/hearth";
$ENV{HEARTH_PROC} = "$d/noproc"; delete $ENV{HEARTH_FLEET_AUDIT};

# two masters: one trusted below, one not
my $line  = Hearth::Fleet::Sign::keygen("$d/keys/master.key", 'master');
my $pk    = Hearth::Fleet::Sign::load_private("$d/keys/master.key");
my $other_line = Hearth::Fleet::Sign::keygen("$d/keys/other.key", 'other');
my $other = Hearth::Fleet::Sign::load_private("$d/keys/other.key");
my $T0 = 1_800_000_000;

# ---- the fake machine: hearth, systemd-run, systemctl --------------------------------------------------
my (@cmds, %unit);     # %unit: unit name -> { shows => n, state => 'running'|'exited'|'failed', rc }
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, [@cmd];
    if ($cmd[0] eq "$d/hearth") {
        my $verb = $cmd[2];
        $main::inside = $ENV{HEARTH_FLEET_INSIDE};
        return (0, ($cmd[3] eq 'set' ? "published _acme-challenge.$cmd[4] TXT\n" : "removed the _acme-challenge.$cmd[4] records\n"), '') if $cmd[1] eq 'dns' && $verb eq 'challenge';
        return (0, qq({"hearth":"$Hearth::VERSION","hostname":"node1","ok":true,"features":[{"name":"web","enabled":true}]}\n), '') if $verb eq 'status';
        return (1, qq({"hearth":"$Hearth::VERSION","healthy":false,"problems":["web: nginx.service inactive"]}\n), '') if $verb eq 'doctor';
        return (0, qq([{"name":"web","summary":"w"}]\n), '') if $verb eq 'features';
        return (2, '', "usage: nonsense\n");
    }
    if ($cmd[0] eq 'systemd-run' && grep { $_ eq '--wait' } @cmd) {      # a remote verb: systemd-run --wait --pipe ... -- timeout -k 5 N hearth <argv>
        push @main::verb_runs, { cmd => [@cmd], opt => $opt };
        my ($i) = grep { $cmd[$_] eq "$d/hearth" } 0 .. $#cmd;
        my @argv = @cmd[ $i + 1 .. $#cmd ];
        $main::verb_inside = (grep { $_ eq 'HEARTH_FLEET_INSIDE=1' } @cmd) ? 1 : 0;
        return (0, "quota set to 5G\n", "a warning\n") if "@argv" eq 'mail quota x@example.com 5G';
        return (0, qq({"hearthd":"$Hearth::VERSION","hostname":"node1","sections":{"os":{"kernel":"6.8"}},"missing":[]}\n), '') if "@argv" eq '--json security facts';   # GET /security
        return (124, '', '') if $argv[0] eq 'sleepy';
        if ($argv[0] eq 'cut') { $opt->{truncated} = 1; return (0, 'x' x 10, '') }
        return (3, '', "boom: @argv\n") if $argv[0] eq 'bad';
        return (0, "ran @argv\n", '');
    }
    if ($cmd[0] eq 'systemd-run') {
        my ($u) = map { $cmd[$_ + 1] } grep { $cmd[$_] eq '--unit' } 0 .. $#cmd;
        my ($log) = map { s/^StandardOutput=append://r } grep { /^StandardOutput=append:/ } @cmd;
        return (1, '', "Failed to start transient service unit: Unit $u.service already exists.\n") if $unit{"$u.service"};
        $unit{"$u.service"} = { state => 'running', rc => 0, log => $log };
        if (defined $log) { open my $fh, '>>', $log; print {$fh} "job started\n"; close $fh }
        return (0, '', '');
    }
    if ($cmd[0] eq 'systemctl') {
        my $u = $cmd[-1];
        if ($cmd[2] eq 'show') {
            return (1, '', "Failed to get properties: Connection timed out\n") if $main::systemd_down;   # systemd reloading (the upgrade installs units)
            my $j = $unit{$u} or return (0, "LoadState=not-found\nActiveState=inactive\nSubState=dead\nResult=success\nExecMainStatus=0\n", '');
            my ($a, $s) = $j->{state} eq 'running' ? ('active', 'running') : $j->{state} eq 'exited' ? ('active', 'exited') : ('failed', 'failed');
            return (0, "LoadState=loaded\nActiveState=$a\nSubState=$s\nResult=" . ($j->{state} eq 'failed' ? 'exit-code' : 'success') . "\nExecMainStatus=$j->{rc}\n", '');
        }
        if ($cmd[2] eq 'stop' || $cmd[2] eq 'reset-failed') { delete $unit{$u}; return (0, '', '') }
    }
    return (0, '', '');
};
sub finish_job ($id, $rc = 0) {   # the job ends on the fake machine
    my $u = "hearth-job-$id.service";
    open my $fh, '>>', $unit{$u}{log}; print {$fh} ($rc ? "something failed\n" : "  nothing to change\n"); close $fh;
    $unit{$u}{state} = $rc ? 'failed' : 'exited'; $unit{$u}{rc} = $rc;
}

my @audit;
my $now = $T0;
my $t = Test::Mojo->new('Hearth::Fleet::App');
my $app = $t->app;
$app->hearth({ base_domain => 'home.test', features => {}, fleet => { masters => [ { key => $line, from => ['127.0.0.1'] }, { key => 'junk', from => ['127.0.0.1'] } ] } });
$app->node_name('node1.home.test');
$app->runner($runner);
$app->now(sub { $now });
$app->audit_to(sub ($l) { push @audit, $l });
$app->cache_seconds(0);      # every ask runs hearth here; the cache has its own section below
ok $app->plugins->has_subscribers('before_server_start'), 'the listener hooks the server start (its sockets close on exec)';
{
    require Mojo::Server::Daemon; require Mojo::IOLoop::Server; require Fcntl;
    my $d = Mojo::Server::Daemon->new(app => $app, listen => [ 'http://127.0.0.1:' . Mojo::IOLoop::Server->generate_port ], silent => 1);
    $d->start; Mojo::IOLoop->one_tick;
    my $h = $d->ioloop->acceptor($d->acceptors->[0])->handle;
    ok((fcntl($h, Fcntl::F_GETFD(), 0) // 0) & Fcntl::FD_CLOEXEC(), 'the listening socket is close-on-exec: a child the daemon runs does not inherit it (Hearth::Util::close_listeners_on_exec)');
    $d->stop;
}
$app->inline(1);             # the runs in this process, so the fakes above record what ran (the real children: the last section)

# one signed request: the four headers for this method and path (a fresh nonce unless given)
sub signed ($key, $method, $path, $body = '', %o) { return { Hearth::Fleet::Sign::sign($key, $method, $path, $body, $o{time} // $now, $o{nonce}) } }

# ---- healthz, unsigned ---------------------------------------------------------------------------------
$t->get_ok('/healthz')->status_is(200)->json_is('/ok' => JSON::PP::true)->json_is('/hearthd' => $Hearth::VERSION)->json_is('/node' => 'node1.home.test')
  ->header_is('X-Hearth-Node' => 'node1.home.test')->header_is('Cache-Control' => 'no-store');
is scalar @audit, 0, 'healthz is not logged';

# ---- unsigned and badly signed: 401 with the reason, one audit line each -------------------------------
$t->get_ok('/status')->status_is(401)->json_is('/error' => 'refused: unsigned request');
like $audit[-1], qr/^from=127\.0\.0\.1 GET \/status refused "unsigned request" \d+ms$/, 'the refusal is logged: peer, verb, reason, ms' or diag $audit[-1];
$t->get_ok('/status' => signed($other, 'GET', '/status'))->status_is(401)->json_is('/error' => 'refused: unknown key');
$t->get_ok('/status' => signed($pk, 'GET', '/status', '', time => $now - 61))->status_is(401)->json_like('/error' => qr/^refused: stale time: the request is 61 s behind this node's clock \(allowed 60 s either way\)$/);
$t->get_ok('/status' => signed($pk, 'GET', '/status', '', time => $now + 61))->status_is(401)->json_like('/error' => qr/61 s ahead of this node's clock/);
my $h = signed($pk, 'GET', '/status');
$t->get_ok('/status' => $h)->status_is(200);
$t->get_ok('/status' => $h)->status_is(401)->json_is('/error' => 'refused: replayed nonce');
like $audit[-1], qr/refused "replayed nonce"/, 'the replay is logged';
$h = signed($pk, 'GET', '/status');
$t->get_ok('/doctor' => $h)->status_is(401)->json_is('/error' => 'refused: bad signature', 'a signature for another path');
$t->post_ok('/status' => $h)->status_is(401)->json_is('/error' => 'refused: bad signature', 'a signature for another method');
{ my %part = %$h; delete $part{'X-Hearth-Nonce'}; $t->get_ok('/status' => \%part)->status_is(401)->json_like('/error' => qr/^refused: incomplete signature/) }
# the wrong address: the master may only ask from elsewhere
$app->hearth({ base_domain => 'home.test', features => {}, fleet => { masters => [ { key => $line, from => ['203.0.113.9'] } ] } });
$t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(401)->json_is('/error' => 'refused: address 127.0.0.1 not allowed for the key of master');
$app->hearth({ base_domain => 'home.test', features => {}, fleet => { masters => [ { key => $line, from => ['127.0.0.0/8'] } ] } });
$t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200, 'a network in from');
$app->hearth({ base_domain => 'home.test', features => {}, fleet => { masters => [ { key => $line, from => ['127.0.0.1'] }, { key => 'junk', from => ['127.0.0.1'] } ] } });

# ---- the verbs: hearth --json as it printed it, the exit code in a header -------------------------------
@cmds = ();
$t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->content_type_like(qr{^application/json})->header_is('X-Hearth-Exit' => '0')
  ->json_is('/hostname' => 'node1')->json_is('/ok' => JSON::PP::true)->header_is('X-Hearth-Node' => 'node1.home.test');
is_deeply $cmds[-1], [ "$d/hearth", '--json', 'status' ], 'hearth --json status, a fixed argv';
is $main::inside, 1, 'hearth runs with HEARTH_FLEET_INSIDE set: its fleet check must not probe the listener that runs it';
ok !$ENV{HEARTH_FLEET_INSIDE}, 'and the mark does not outlive the call';
like $audit[-1], qr/^key=master from=127\.0\.0\.1 GET \/status ok exit=0 \d+ms$/, 'a good call is logged with the master' or diag $audit[-1];
$t->get_ok('/doctor' => signed($pk, 'GET', '/doctor'))->status_is(200)->header_is('X-Hearth-Exit' => '1')->json_is('/healthy' => JSON::PP::false);
$t->get_ok('/features' => signed($pk, 'GET', '/features'))->status_is(200)->json_is('/0/name' => 'web');
ok -f "$d/state/seen.json", 'the master is remembered';
my $seen = JSON::PP->new->decode(slurp("$d/state/seen.json"));
my ($b64) = $line =~ /^hearth-key ed25519 (\S+)/;
is $seen->{$b64}{label}, 'master', '... by key, with its label'; is $seen->{$b64}{from}, '127.0.0.1', '... and where from'; is $seen->{$b64}{at}, $now, '... and when';
$t->get_ok('/nonsense' => signed($pk, 'GET', '/nonsense'))->status_is(404)->json_is('/error' => 'no such path');
$t->post_ok('/status' => signed($pk, 'POST', '/status'))->status_is(404, 'a verb with the wrong method is no path');
$t->get_ok('/nonsense')->status_is(401, 'unsigned: 401 before anything else');
ok((grep { /^key=master from=127\.0\.0\.1 GET \/nonsense no such path \d+ms$/ } @audit), 'an unknown path is logged') or diag explain \@audit;
# hearth breaking is a 500
{
    my $saved = $app->runner;
    $app->runner(sub (@c) { return (3, '', "hearth: boom\n") });
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(500)->json_like('/error' => qr/^hearth status exited 3: hearth: boom$/);
    $app->runner(sub (@c) { return (0, "not json\n", '') });
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(500)->json_like('/error' => qr/^no JSON from hearth status/);
    $app->runner($saved);
}

# ---- the answers kept: N masters asking within the window cost one run of hearth; a job here or a hearth apply
# here (the stamp) empties it; cache_seconds from the config, 0 turns it off ---------------------------------------
{
    my $runs = sub { scalar grep { $_->[0] eq "$d/hearth" } @cmds };
    $app->hearth({ base_domain => 'home.test', features => {}, fleet => { masters => [ { key => $line, from => ['127.0.0.1'] }, { key => $other_line, from => ['127.0.0.1'] } ] } });
    $app->cache_seconds(undef);          # the config's: nothing set, so the default
    is $app->cache_seconds, 30, 'cache_seconds: 30 by default';
    $app->applied_stamp("$d/applied");
    $app->forget_cached;
    @cmds = ();
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '0')->header_is('X-Hearth-Exit' => '0')->json_is('/hostname' => 'node1');
    my $body = $t->tx->res->body;
    is $runs->(), 1, 'the first ask runs hearth';
    like $audit[-1], qr/^key=master from=127\.0\.0\.1 GET \/status ok exit=0 \d+ms$/, 'a fresh answer is logged as before' or diag $audit[-1];
    $now += 10;
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '10')->header_is('X-Hearth-Exit' => '0');
    is $t->tx->res->body, $body, 'the same body 10 s later'; is $runs->(), 1, '... without running hearth again';
    like $audit[-1], qr/^key=master from=127\.0\.0\.1 GET \/status ok exit=0 \d+ms age=10$/, 'the audit line carries the age' or diag $audit[-1];
    $t->get_ok('/status' => signed($other, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '10');
    is $runs->(), 1, 'another master within the window gets the same answer: nine masters cost one run';
    # the doctor is its own entry, with its own exit code
    $t->get_ok('/doctor' => signed($pk, 'GET', '/doctor'))->status_is(200)->header_is('X-Hearth-Exit' => '1')->header_is('X-Hearth-Age' => '0')->json_is('/healthy' => JSON::PP::false);
    is $runs->(), 2, 'doctor ran once';
    $now += 5;
    $t->get_ok('/doctor' => signed($pk, 'GET', '/doctor'))->status_is(200)->header_is('X-Hearth-Exit' => '1')->header_is('X-Hearth-Age' => '5');
    is $runs->(), 2, '... and is served from its own entry, exit code and all';
    # a variant is its own entry (the signature covers the path alone)
    $t->get_ok('/status?feature=web' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '0');
    is $runs->(), 3, 'a query makes another entry: a variant never gets another\'s answer';
    # past the window hearth runs again
    $now += 15;      # the status entry is 30 s old now
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '0');
    is $runs->(), 4, 'after the window hearth runs again';
    $now += 29;
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '29', 'kept to the last second');
    is $runs->(), 4;
    # a job starting or ending here empties it
    $t->post_ok('/jobs/apply' => signed($pk, 'POST', '/jobs/apply'))->status_is(202);
    my $cj = $t->tx->res->json->{job};
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '0');
    is $runs->(), 5, 'a job starting empties the cache';
    $now += 3;
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '3');
    is $runs->(), 5, '... and the answer is kept again while it runs';
    finish_job($cj);
    $t->get_ok("/jobs/$cj" => signed($pk, 'GET', "/jobs/$cj"))->status_is(200)->json_is('/state' => 'done');
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '0');
    is $runs->(), 6, 'a job seen ending empties it';
    # hearth apply here: the stamp it touches
    $now += 2;
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '2');
    is $runs->(), 6;
    spew_atomic("$d/applied", '');
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '0');
    is $runs->(), 7, 'hearth apply here (the stamp touched) empties it';
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200);
    is $runs->(), 7, '... and the answer is kept again';
    spew_atomic("$d/applied", '');     # within the same second: the mtime is read to the microsecond
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '0');
    is $runs->(), 8, 'a second apply within the same second is seen too';
    # an error is not kept
    {
        my $saved = $app->runner;
        $app->runner(sub (@c) { return (3, '', "hearth: boom\n") });
        $t->get_ok('/doctor' => signed($pk, 'GET', '/doctor'))->status_is(500);
        $app->runner($saved);
        @cmds = ();
        $t->get_ok('/doctor' => signed($pk, 'GET', '/doctor'))->status_is(200)->header_is('X-Hearth-Age' => '0');
        is $runs->(), 1, 'after an error the next ask runs hearth';
    }
    # cache_seconds from the config: 0 runs every time; junk is the default; a number is that
    $app->hearth({ base_domain => 'home.test', features => { fleet => { enabled => JSON::PP::true, cache_seconds => 0 } }, fleet => { masters => [ { key => $line, from => ['127.0.0.1'] } ] } });
    is $app->cache_seconds, 0, 'cache_seconds: 0 from the config';
    @cmds = ();
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '0');
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '0');
    is $runs->(), 2, 'with cache_seconds 0 every ask runs hearth';
    $app->hearth({ base_domain => 'home.test', features => { fleet => { enabled => JSON::PP::true, cache_seconds => 'soon' } }, fleet => { masters => [ { key => $line, from => ['127.0.0.1'] } ] } });
    is $app->cache_seconds, 30, 'a value that is not a number of seconds: the default (the doctor says so)';
    $app->hearth({ base_domain => 'home.test', features => { fleet => { enabled => JSON::PP::true, cache_seconds => 5 } }, fleet => { masters => [ { key => $line, from => ['127.0.0.1'] } ] } });
    is $app->cache_seconds, 5, 'a number is that';
    $app->forget_cached; @cmds = ();
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '0');
    $now += 5;
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '0');
    is $runs->(), 2, '5 s later the 5 s window is over';
    # back to the flow above
    $app->hearth({ base_domain => 'home.test', features => {}, fleet => { masters => [ { key => $line, from => ['127.0.0.1'] }, { key => 'junk', from => ['127.0.0.1'] } ] } });
    $app->cache_seconds(0); $app->forget_cached;
}

# ---- DNS-01 proofs for a node without the dns feature: POST /dns/challenge, /dns/challenge/clear, GET /dns/challenge
{
    my $enc = JSON::PP->new->canonical;
    my $body = $enc->encode({ name => 'Edge.home.test.', value => 'abc_DEF-123' });
    # the dns feature is not enabled here (no features in the config above): 501 with the one line, nothing runs
    @cmds = ();
    $t->post_ok('/dns/challenge' => signed($pk, 'POST', '/dns/challenge', $body), $body)->status_is(501)->json_is('/error' => 'this node runs no dns feature: fleet.dns must name one that does');
    ok !@cmds, 'nothing ran without the dns feature';
    like $audit[-1], qr/^key=master from=127\.0\.0\.1 POST \/dns\/challenge no dns here \d+ms name=edge\.home\.test status=501$/, 'logged' or diag $audit[-1];
    $t->get_ok('/dns/challenge' => signed($pk, 'GET', '/dns/challenge'))->status_is(501)->json_is('/dns' => JSON::PP::false)->json_like('/error' => qr/runs no dns feature/);
    # with the dns feature enabled here
    $app->hearth({ base_domain => 'home.test', features => { dns => { enabled => JSON::PP::true } }, fleet => { masters => [ { key => $line, from => ['127.0.0.1'] } ] } });
    ok $app->dns_enabled, 'dns enabled as the listener reads the config';
    $t->get_ok('/dns/challenge' => signed($pk, 'GET', '/dns/challenge'))->status_is(200)->json_is('/ok' => JSON::PP::true)->json_is('/dns' => JSON::PP::true)->json_is('/base_domain' => 'home.test')->json_is('/realm' => 'home.test')->json_is('/node' => 'node1.home.test');
    like $audit[-1], qr/GET \/dns\/challenge ok \d+ms$/, 'the probe is logged';
    @cmds = ();
    $t->post_ok('/dns/challenge' => signed($pk, 'POST', '/dns/challenge', $body), $body)->status_is(200)->json_is('/ok' => JSON::PP::true)->json_is('/what' => 'set')
      ->json_is('/name' => 'edge.home.test')->json_is('/record' => '_acme-challenge.edge.home.test')->json_is('/value' => 'abc_DEF-123')->json_is('/node' => 'node1.home.test')->json_is('/output/0' => 'published _acme-challenge.edge.home.test TXT');
    is_deeply $cmds[-1], [ "$d/hearth", 'dns', 'challenge', 'set', 'edge.home.test', 'abc_DEF-123' ], 'hearth dns challenge set with a fixed argv: the name lower-cased, its trailing dot gone';
    is $main::inside, 1, 'run with HEARTH_FLEET_INSIDE';
    like $audit[-1], qr/^key=master from=127\.0\.0\.1 POST \/dns\/challenge ok \d+ms name=edge\.home\.test value=abc_DEF-123$/, 'the audit line carries the name and the value (published in DNS, not a secret)' or diag $audit[-1];
    my $clear = $enc->encode({ name => 'edge.home.test' });
    $t->post_ok('/dns/challenge/clear' => signed($pk, 'POST', '/dns/challenge/clear', $clear), $clear)->status_is(200)->json_is('/what' => 'clear')->json_is('/record' => '_acme-challenge.edge.home.test')->json_hasnt('/value');
    is_deeply $cmds[-1], [ "$d/hearth", 'dns', 'challenge', 'clear', 'edge.home.test' ], 'clear: the same, without a value';
    like $audit[-1], qr/POST \/dns\/challenge\/clear ok \d+ms name=edge\.home\.test$/, 'clear logged';
    my $apex = $enc->encode({ name => 'home.test', value => 'v' });
    $t->post_ok('/dns/challenge' => signed($pk, 'POST', '/dns/challenge', $apex), $apex)->status_is(200, 'base_domain itself is under base_domain');
    # refused before anything runs: a name outside base_domain, not a name, a bad value, no body
    @cmds = ();
    for my $bad ([ { name => 'www.elsewhere.test', value => 'v' }, qr/^'www\.elsewhere\.test' is not under a zone this node serves \(home\.test\)$/ ],
                 [ { name => 'nothome.test', value => 'v' }, qr/is not under a zone this node serves/ ],
                 [ { name => 'home.test.evil.example', value => 'v' }, qr/is not under a zone this node serves/ ],
                 [ { name => 'bad name.home.test', value => 'v' }, qr/is not a DNS name/ ],
                 [ { name => '-x.home.test', value => 'v' }, qr/is not a DNS name/ ],
                 [ { name => ('a' x 64) . '.home.test', value => 'v' }, qr/is not a DNS name/ ],
                 [ { name => 'x.home.test', value => 'has space' }, qr/^value must be 1 to 128 characters of A-Z a-z 0-9 - _$/ ],
                 [ { name => 'x.home.test', value => 'a' x 129 }, qr/value must be/ ],
                 [ { name => 'x.home.test', value => 'semi;colon' }, qr/value must be/ ],
                 [ { name => 'x.home.test' }, qr/^value is missing$/ ],
                 [ { value => 'v' }, qr/^name is missing$/ ],
                 [ { name => ['x.home.test'], value => 'v' }, qr/^name is missing$/ ]) {
        my $b = $enc->encode($bad->[0]);
        $t->post_ok('/dns/challenge' => signed($pk, 'POST', '/dns/challenge', $b), $b)->status_is(400)->json_like('/error' => $bad->[1]);
    }
    $t->post_ok('/dns/challenge' => signed($pk, 'POST', '/dns/challenge', 'not json'), 'not json')->status_is(400)->json_like('/error' => qr/must be a JSON object/);
    $t->post_ok('/dns/challenge' => signed($pk, 'POST', '/dns/challenge', '[1]'), '[1]')->status_is(400, 'a JSON list is no body');
    $t->post_ok('/dns/challenge/clear' => signed($pk, 'POST', '/dns/challenge/clear', $enc->encode({ name => 'x.elsewhere.test' })), $enc->encode({ name => 'x.elsewhere.test' }))->status_is(400)->json_like('/error' => qr/not under a zone this node serves/);
    ok !@cmds, 'nothing ran for any of them';
    like $audit[-1], qr/POST \/dns\/challenge\/clear bad request \d+ms name=x\.elsewhere\.test status=400$/, 'a refusal is logged with the name as sent' or diag $audit[-1];
    # unsigned: 401 before the body is read; the body is part of the signature
    $t->post_ok('/dns/challenge' => $body)->status_is(401)->json_is('/error' => 'refused: unsigned request');
    my $h = signed($pk, 'POST', '/dns/challenge', $body);
    my $other_body = $enc->encode({ name => 'other.home.test', value => 'abc' });
    $t->post_ok('/dns/challenge' => $h, $other_body)->status_is(401)->json_is('/error' => 'refused: bad signature', 'a body other than the signed one');
    $t->get_ok('/dns/challenge')->status_is(401, 'the probe is signed too');
    # hearth failing there is a 500 with its words
    {
        my $saved = $app->runner;
        $app->runner(sub (@c) { return (1, '', "challenge: 'x' is not under a zone hearth serves here\n") });
        $t->post_ok('/dns/challenge' => signed($pk, 'POST', '/dns/challenge', $body), $body)->status_is(500)->json_like('/error' => qr/^hearth dns challenge set exited 1: challenge: 'x' is not under a zone hearth serves here$/);
        like $audit[-1], qr/POST \/dns\/challenge error \d+ms name=edge\.home\.test status=500$/, 'the failure is logged';
        $app->runner($saved);
    }
    # the zones this node serves besides base_domain (features.dns.zones): a proof for a name under any of them -- a pool
    # node's certificate carries the sites and mail domains of other zones -- and a name under none refused as before
    {
        $app->hearth({ base_domain => 'home.test', features => { dns => { enabled => JSON::PP::true, zones => ['Other.Test', 'home.test'] } }, fleet => { masters => [ { key => $line, from => ['127.0.0.1'] } ] } });
        is_deeply [ $app->zones ], ['home.test', 'other.test'], 'the zones as the listener reads them: base_domain first, lower-cased, once';
        $t->get_ok('/dns/challenge' => signed($pk, 'GET', '/dns/challenge'))->status_is(200)->json_is('/zones' => ['home.test', 'other.test'])->json_is('/base_domain' => 'home.test');
        @cmds = ();
        for my $ok ('www.other.test', 'Other.Test.', 'mail.other.test', 'deep.er.other.test', 'x.home.test') {
            my $b = $enc->encode({ name => $ok, value => 'v' });
            $t->post_ok('/dns/challenge' => signed($pk, 'POST', '/dns/challenge', $b), $b)->status_is(200, "$ok: under a zone served here")->json_is('/name' => lc($ok =~ s/\.$//r));
        }
        is_deeply [ map { $_->[4] } @cmds ], [ 'www.other.test', 'other.test', 'mail.other.test', 'deep.er.other.test', 'x.home.test' ], 'hearth dns challenge set ran for each, the name as checked';
        @cmds = ();
        for my $bad ('www.elsewhere.test', 'other.test.evil.example', 'notother.test') {
            my $b = $enc->encode({ name => $bad, value => 'v' });
            $t->post_ok('/dns/challenge' => signed($pk, 'POST', '/dns/challenge', $b), $b)->status_is(400)->json_is('/error' => "'$bad' is not under a zone this node serves (home.test, other.test)");
        }
        ok !@cmds, 'nothing ran for a name under none of them';
        my $clear = $enc->encode({ name => 'www.other.test' });
        $t->post_ok('/dns/challenge/clear' => signed($pk, 'POST', '/dns/challenge/clear', $clear), $clear)->status_is(200)->json_is('/record' => '_acme-challenge.www.other.test');
        $app->hearth({ base_domain => 'home.test', features => { dns => { enabled => JSON::PP::true, zones => 'other.test' } }, fleet => { masters => [ { key => $line, from => ['127.0.0.1'] } ] } });
        is_deeply [ $app->zones ], ['home.test', 'other.test'], 'zones as one string: the same';
    }
    $app->hearth({ base_domain => 'home.test', features => {}, fleet => { masters => [ { key => $line, from => ['127.0.0.1'] }, { key => 'junk', from => ['127.0.0.1'] } ] } });
}

# ---- the realm's certificate bundles: GET /cert/bundles, GET /cert/bundle/<name>, POST /cert/refresh ---------
{
    $app->tls_dir("$d/tls");
    my $masters = [ { key => $line, from => ['127.0.0.1'] } ];
    $app->hearth({ base_domain => 'home.test', features => {}, fleet => { masters => $masters } });
    $t->get_ok('/cert/bundles')->status_is(401)->json_is('/error' => 'refused: unsigned request');
    $t->get_ok('/cert/bundles' => signed($pk, 'GET', '/cert/bundles'))->status_is(200)->json_is('/ok' => JSON::PP::true)->json_is('/scope' => 'node')->json_is('/bundles' => [], 'a node with no bundles: an empty list');
    $t->get_ok('/cert/bundle/suite' => signed($pk, 'GET', '/cert/bundle/suite'))->status_is(404)->json_like('/error' => qr/holds no bundle suite/);
    my $meta = { name => 'suite', names => [ 'home.test', '*.home.test' ], fingerprint => 'ab12', not_before => $T0 - 100, not_after => $T0 + 86400 * 80, issued_by => 'dns1', issued_at => $T0 - 100, installed_at => $T0 - 90 };
    my $enc = JSON::PP->new->canonical;
    for my $n ('suite', 'domains-1') {
        mkdir "$d/tls/bundles" unless -d "$d/tls/bundles"; mkdir "$d/tls/bundles/$n";
        spew_atomic("$d/tls/bundles/$n/meta.json", $enc->encode({ %$meta, name => $n }));
        spew_atomic("$d/tls/bundles/$n/fullchain.crt", "-----BEGIN CERTIFICATE-----\nCHAIN-$n\n-----END CERTIFICATE-----\n");
        spew_atomic("$d/tls/bundles/$n/key", "-----BEGIN PRIVATE KEY-----\nKEY-$n\n-----END PRIVATE KEY-----\n", 0600);
    }
    mkdir "$d/tls/bundles/domains-2"; mkdir "$d/tls/bundles/junk";
    spew_atomic("$d/tls/bundles/domains-2/meta.json", $enc->encode({ name => 'domains-2' }));        # no key: not a bundle this node can give
    $t->get_ok('/cert/bundles' => signed($pk, 'GET', '/cert/bundles'))->status_is(200)->json_is('/bundles/0/name' => 'suite')->json_is('/bundles/1/name' => 'domains-1')->json_is('/bundles/0/fingerprint' => 'ab12')
      ->json_is('/bundles/0/names' => [ 'home.test', '*.home.test' ])->json_hasnt('/bundles/2')->json_hasnt('/bundles/0/key', 'the list carries no key');
    $t->get_ok('/cert/bundle/domains-1' => signed($pk, 'GET', '/cert/bundle/domains-1'))->status_is(200)->json_is('/name' => 'domains-1')->json_like('/fullchain' => qr/CHAIN-domains-1/)->json_like('/key' => qr/KEY-domains-1/)
      ->json_is('/issued_by' => 'dns1')->header_is('Cache-Control' => 'no-store');
    ok !(grep { /KEY-|PRIVATE/ } @audit), 'no key in the audit lines';
    like $audit[-1], qr/GET \/cert\/bundle\/domains-1 ok \d+ms bundle=domains-1$/, 'the bundle is named in the log line' or diag $audit[-1];
    $t->get_ok('/cert/bundle/domains-2' => signed($pk, 'GET', '/cert/bundle/domains-2'))->status_is(404, 'a meta without a key is no bundle');
    $t->get_ok('/cert/bundle/junk' => signed($pk, 'GET', '/cert/bundle/junk'))->status_is(404)->json_is('/error' => 'no such path');
    $t->get_ok('/cert/bundle/..%2fnode' => signed($pk, 'GET', '/cert/bundle/..%2fnode'))->status_is(404, 'a name that is no bundle name is no path');
    $t->get_ok('/cert/bundle/suite')->status_is(401, 'the key is signed for too');
    # the refresh: nothing to do where scope is not suite, a pull in a unit of its own where it is
    @cmds = ();
    $t->post_ok('/cert/refresh' => signed($pk, 'POST', '/cert/refresh', '{}'), '{}')->status_is(200)->json_like('/ignored' => qr/does not run the certificates feature with scope suite/);
    ok !(grep { $_->[0] eq 'systemd-run' } @cmds), 'scope node: nothing started';
    $app->hearth({ base_domain => 'home.test', features => { certificates => { enabled => JSON::PP::true, manager => 'letsencrypt', scope => 'suite' } }, fleet => { masters => $masters } });
    $t->get_ok('/cert/bundles' => signed($pk, 'GET', '/cert/bundles'))->json_is('/scope' => 'suite');
    $t->post_ok('/cert/refresh' => signed($pk, 'POST', '/cert/refresh', '{}'), '{}')->status_is(202)->json_is('/ok' => JSON::PP::true)->json_like('/unit' => qr/^hearth-cert-pull-[0-9a-f]{6}$/);
    my ($sr) = grep { $_->[0] eq 'systemd-run' } @cmds;
    like join(' ', @$sr), qr/^systemd-run --quiet --unit hearth-cert-pull-[0-9a-f]{6} --description Hearth: pull the realm's certificate bundles --no-block --collect --service-type exec -- \Q$d\E\/hearth cert pull$/, 'a transient unit running hearth cert pull' or diag "@$sr";
    like $audit[-1], qr/POST \/cert\/refresh ok \d+ms unit=hearth-cert-pull-/, 'logged';
    $app->hearth({ base_domain => 'home.test', features => {}, fleet => { masters => [ { key => $line, from => ['127.0.0.1'] }, { key => 'junk', from => ['127.0.0.1'] } ] } });
}

# ---- jobs: a transient unit, one at a time, its state and log -------------------------------------------
@cmds = ();
$t->post_ok('/jobs/apply' => signed($pk, 'POST', '/jobs/apply'))->status_is(202)->json_is('/what' => 'apply')->json_is('/state' => 'running')->json_like('/job' => qr/^\d{8}-\d{6}-[0-9a-f]{6}$/);
my $id = $t->tx->res->json->{job};
my ($sr) = grep { $_->[0] eq 'systemd-run' } @cmds;
my $argv = join ' ', @$sr;
like $argv, qr/^systemd-run --quiet --unit hearth-job-\Q$id\E --description Hearth fleet job: apply --no-block --service-type exec -p RemainAfterExit=yes -p StandardOutput=append:\Q$d\E\/jobs\/\Q$id\E\.log -p StandardError=inherit -- \Q$d\E\/hearth apply$/, 'systemd-run: a unit of its own, output appended to the job log, hearth apply' or diag $argv;
like $audit[-1], qr/POST \/jobs\/apply ok \d+ms job=\Q$id\E$/, 'the job id in the log line';
ok -f "$d/jobs/$id.json" && -f "$d/jobs/$id.log", 'the record and the log';
$t->post_ok('/jobs/upgrade' => signed($pk, 'POST', '/jobs/upgrade'))->status_is(409)->json_is('/job' => $id)->json_like('/error' => qr/^a apply job is already running: \Q$id\E$/);
like $audit[-1], qr/POST \/jobs\/upgrade busy \d+ms job=\Q$id\E$/, 'busy is logged';
$t->get_ok("/jobs/$id" => signed($pk, 'GET', "/jobs/$id"))->status_is(200)->json_is('/state' => 'running')->json_is('/log' => "job started\n")->json_is('/started' => $now)->json_hasnt('/rc');
finish_job($id);
$now += 30;
$t->get_ok("/jobs/$id" => signed($pk, 'GET', "/jobs/$id"))->status_is(200)->json_is('/state' => 'done')->json_is('/rc' => 0)->json_is('/finished' => $now)->json_is('/log' => "job started\n  nothing to change\n");
ok((grep { "@$_" eq "systemctl --no-ask-password stop -- hearth-job-$id.service" } @cmds), 'a finished unit is stopped (unloaded)');
is JSON::PP->new->decode(slurp("$d/jobs/$id.json"))->{state}, 'done', 'the outcome is kept in the record';
@cmds = ();
$t->get_ok("/jobs/$id" => signed($pk, 'GET', "/jobs/$id"))->status_is(200)->json_is('/state' => 'done');
ok !(grep { $_->[0] eq 'systemctl' } @cmds), 'a finished job is answered from the record, systemd is not asked again';
# the upgrade: apt through sh -c with the noninteractive frontend
@cmds = ();
$t->post_ok('/jobs/upgrade' => signed($pk, 'POST', '/jobs/upgrade'))->status_is(202)->json_is('/what' => 'upgrade');
my $uid = $t->tx->res->json->{job};
($sr) = grep { $_->[0] eq 'systemd-run' } @cmds;
like join(' ', @$sr), qr/-p Environment=DEBIAN_FRONTEND=noninteractive -- \/bin\/sh -c apt-get -q update >\/dev\/null && apt-get -q -y -o APT::Keep-Downloaded-Packages=false install hearthd && \Q$d\E\/hearth apply$/, 'the upgrade command: apt, then a full hearth apply (the postinst installs no packages)' or diag "@$sr";
finish_job($uid, 100);
$t->get_ok("/jobs/$uid" => signed($pk, 'GET', "/jobs/$uid"))->status_is(200)->json_is('/state' => 'failed')->json_is('/rc' => 100)->json_like('/log' => qr/something failed/);
ok((grep { "@$_" eq "systemctl --no-ask-password reset-failed -- hearth-job-$uid.service" } @cmds), 'a failed unit is reset');
# a job whose unit vanished (the node rebooted)
$t->post_ok('/jobs/apply' => signed($pk, 'POST', '/jobs/apply'))->status_is(202);
my $gone = $t->tx->res->json->{job};
delete $unit{"hearth-job-$gone.service"};
$t->get_ok("/jobs/$gone" => signed($pk, 'GET', "/jobs/$gone"))->status_is(200)->json_is('/state' => 'failed')->json_like('/note' => qr/unit is gone/);
# systemd not answering for a moment (the hearthd upgrade the job runs reloads it): the job is still running, not gone,
# and nothing is written to the record until systemd answers again
$t->post_ok('/jobs/apply' => signed($pk, 'POST', '/jobs/apply'))->status_is(202);
my $quiet = $t->tx->res->json->{job};
$main::systemd_down = 1;
$t->get_ok("/jobs/$quiet" => signed($pk, 'GET', "/jobs/$quiet"))->status_is(200)->json_is('/state' => 'running')->json_like('/note' => qr/^systemd did not answer when asked; asked again next time$/);
is JSON::PP->new->decode(slurp("$d/jobs/$quiet.json"))->{state}, 'running', 'nothing concluded in the record while systemd is silent';
$main::systemd_down = 0;
finish_job($quiet);
$t->get_ok("/jobs/$quiet" => signed($pk, 'GET', "/jobs/$quiet"))->status_is(200)->json_is('/state' => 'done')->json_hasnt('/note');
$t->get_ok('/jobs/20250101-000000-abcdef' => signed($pk, 'GET', '/jobs/20250101-000000-abcdef'))->status_is(404)->json_is('/error' => 'no such job');
$t->get_ok('/jobs/../etc' => signed($pk, 'GET', '/jobs/../etc'))->status_is(404, 'an id that is not one is no path');
# pruning: a day later the finished jobs are gone, the record of one still running stays
$now += 86401;
is $app->prune_jobs, 5, 'five finished jobs pruned (four here, one from the cache section)';
ok !-e "$d/jobs/$id.json" && !-e "$d/jobs/$id.log", 'record and log gone';
$t->post_ok('/jobs/apply' => signed($pk, 'POST', '/jobs/apply'))->status_is(202, 'and a new job starts');
my $live = $t->tx->res->json->{job};
is $app->prune_jobs, 0, 'the running one stays';
finish_job($live);
# systemd-run failing is a 500 with its words
{
    my $saved = $app->runner;
    $app->runner(sub (@c) { return $c[0] eq 'systemd-run' ? (1, '', "Failed to start transient service unit: Access denied\n") : $saved->(@c) });
    $t->post_ok('/jobs/apply' => signed($pk, 'POST', '/jobs/apply'))->status_is(500)->json_like('/error' => qr/^cannot start the job: systemd-run failed: Failed to start transient service unit: Access denied$/);
    $app->runner($saved);
}

# ---- POST /verb: any verb of a feature this node runs, for a master (docs/fleet.md "One hearth") ------------
{
    my $call = sub ($argv, %o) {
        my $body = JSON::PP->new->canonical->encode({ argv => $argv, %o });
        return $t->post_ok('/verb' => signed($pk, 'POST', '/verb', $body), $body);
    };
    local $ENV{HEARTH_FEATURES_DIR} = "$FindBin::Bin/../features";     # the first word of an argv -> a feature, by the manifests' command:
    $app->hearth({ base_domain => 'home.test', features => { mail => { enabled => JSON::PP::true } }, fleet => { masters => [ { key => $line, from => ['127.0.0.1'] } ] } });
    @main::verb_runs = (); @audit = ();
    $call->(['mail', 'quota', 'x@example.com', '5G'])->status_is(200)->json_is('/rc' => 0)->json_is('/out' => "quota set to 5G\n")->json_is('/err' => "a warning\n");
    my $run = $main::verb_runs[-1];
    is_deeply [ @{ $run->{cmd} }[ 0 .. 3 ] ], [ 'systemd-run', '--quiet', '--wait', '--pipe' ], 'a transient unit that waits and pipes: root outside the listener\'s sandbox';
    my ($ti) = grep { $run->{cmd}[$_] eq 'timeout' } 0 .. $#{ $run->{cmd} };
    is_deeply [ @{ $run->{cmd} }[ $ti .. $#{ $run->{cmd} } ] ], [ 'timeout', '-k', '5', 60, "$d/hearth", 'mail', 'quota', 'x@example.com', '5G' ], 'timeout(1) around hearth <argv>, the default 60 s, no shell';
    is $run->{opt}{stdin}, '', 'stdin is empty: nothing is forwarded'; is $run->{opt}{max}, 1048576, 'each stream is capped at 1 MB';
    is $main::verb_inside, 1, 'HEARTH_FLEET_INSIDE for the verb: a feature verb must not probe the listener';
    like $audit[-1], qr/^key=master from=127\.0\.0\.1 POST \/verb ok \d+ms argv="mail quota x\@example\.com 5G" rc=0$/, 'the audit line: who, from where, the argv, rc, ms' or diag $audit[-1];
    # a verb of a feature this node does not run: 409 and the reason, nothing runs (the asker's map was stale; it looks elsewhere)
    @main::verb_runs = (); @audit = ();
    $call->(['drive', 'list'])->status_is(409)->json_is('/error' => 'drive is not enabled on node1.home.test');
    is scalar @main::verb_runs, 0, 'not here: nothing ran';
    like $audit[-1], qr/POST \/verb not here \d+ms argv="drive list" status=409$/, 'not here: logged as such' or diag $audit[-1];
    $call->(['account', 'list'])->status_is(409)->json_like('/error' => qr/^identity is not enabled on /, 'a feature by its command word (account -> identity)');
    @main::verb_runs = ();
    $call->(['status'])->status_is(200, 'a built-in word is no feature\'s: it runs'); is scalar @main::verb_runs, 1;

    # the node's own exit code and words come back, whatever they are
    $call->(['bad', 'a b'])->status_is(200)->json_is('/rc' => 3)->json_is('/out' => '')->json_is('/err' => "boom: bad a b\n");
    like $audit[-1], qr/argv="bad a b" rc=3$/, 'rc 3 logged';
    # a timeout: 124 and the words; the clock a master may set is capped at 600 and defaulted at 60
    $call->(['sleepy'], timeout => 5)->status_is(200)->json_is('/rc' => 124)->json_is('/err' => "timed out after 5 s\n");
    is $main::verb_runs[-1]{cmd}[ (grep { $main::verb_runs[-1]{cmd}[$_] eq "timeout" } 0 .. $#{ $main::verb_runs[-1]{cmd} })[0] + 3 ], 5, 'the master\'s timeout reaches timeout(1)';
    $call->(['x'], timeout => 100000)->status_is(200);
    is $main::verb_runs[-1]{cmd}[ (grep { $main::verb_runs[-1]{cmd}[$_] eq "timeout" } 0 .. $#{ $main::verb_runs[-1]{cmd} })[0] + 3 ], 600, 'at most 600 s';
    $call->(['x'], timeout => 0)->status_is(400)->json_like('/error' => qr/^timeout must be a whole number/);
    $call->(['x'], timeout => 'soon')->status_is(400);
    # cut output says so
    $call->(['cut'])->status_is(200)->json_like('/err' => qr/\[output cut at 1048576 bytes\]/);

    # the refusals: a reason, 403, nothing run, and a line in the audit
    for my $w (qw(enable disable forget apply import export mcp fleet help)) {
        @main::verb_runs = (); @audit = ();
        $call->([ $w, 'x' ])->status_is(403)->json_like('/error' => qr/^refused: '\Q$w\E' is not run through the listener/);
        is scalar @main::verb_runs, 0, "$w: nothing ran";
        like $audit[-1], qr/POST \/verb refused \d+ms argv="\Q$w\E x" status=403$/, "$w: the refusal is logged" or diag $audit[-1];
    }
    $call->(['--json', 'mail'])->status_is(403)->json_like('/error' => qr/is an option/);
    $call->(['-v'])->status_is(403);
    $call->([])->status_is(403)->json_like('/error' => qr/non-empty list/);
    $call->(['mail', ''])->status_is(403);
    $call->(['mail', "a\nb"])->status_is(403);
    $call->('mail quota')->status_is(403);
    $t->post_ok('/verb' => signed($pk, 'POST', '/verb', 'junk'), 'junk')->status_is(400);
    is scalar @main::verb_runs, 0, 'nothing of that ran';
    # a word that merely starts like a refused one is a feature
    $call->(['applying'])->status_is(200);
    # signed: an unsigned or other key's call is refused before any of it
    $t->post_ok('/verb' => { 'Content-Type' => 'application/json' }, '{"argv":["mail"]}')->status_is(401);
    my $b = '{"argv":["mail"]}';
    $t->post_ok('/verb' => signed($other, 'POST', '/verb', $b), $b)->status_is(401)->json_is('/error' => 'refused: unknown key');
    # a verb may have changed the node: the status cache is emptied
    $app->cache_seconds(30); $app->forget_cached;
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '0');
    $t->get_ok('/status' => signed($pk, 'GET', '/status'))->status_is(200)->header_is('X-Hearth-Age' => '0', 'in the window: served from the cache (age 0 at the same second)');
    ok scalar keys %{ $app->cache }, 'something is kept';
    $call->(['mail', 'x'])->status_is(200);
    is scalar keys %{ $app->cache }, 0, 'a verb run here empties the kept answers';
    $app->cache_seconds(0);
}

# ---- GET /security: hearth --json security facts through run_verb (systemd-run --wait: OUTSIDE the listener's sandbox, where the
# authorized_keys files are visible -- a child of this ProtectHome=yes process would see none), a fixed argv, kept 60 s whatever
# cache_seconds says (0 here), the audit line as the verbs' -----------------------------------------------------------------------
{
    @main::verb_runs = (); @cmds = (); @audit = ();
    $app->applied_stamp("$d/applied-sec"); $app->forget_cached;
    $t->get_ok('/security' => signed($pk, 'GET', '/security'))->status_is(200)->content_type_like(qr{^application/json})->header_is('X-Hearth-Exit' => '0')->header_is('X-Hearth-Age' => '0')
      ->json_is('/hostname' => 'node1')->json_is('/sections/os/kernel' => '6.8');
    my $run = $main::verb_runs[-1];
    ok $run, 'ran as a transient unit through run_verb (systemd-run --wait --pipe), not as a child of the sandboxed listener' or diag explain \@cmds;
    is_deeply [ @{ $run->{cmd} }[ 0 .. 3 ] ], [ 'systemd-run', '--quiet', '--wait', '--pipe' ], 'systemd-run --wait --pipe';
    my ($ti) = grep { $run->{cmd}[$_] eq 'timeout' } 0 .. $#{ $run->{cmd} };
    is_deeply [ @{ $run->{cmd} }[ $ti .. $#{ $run->{cmd} } ] ], [ 'timeout', '-k', '5', 300, "$d/hearth", '--json', 'security', 'facts' ], 'exactly hearth --json security facts, under a 300 s clock: nothing a master sends reaches the argv';
    ok !(grep { $_->[0] eq "$d/hearth" } @cmds), 'run_hearth (in the sandbox) was never used';
    is $main::verb_inside, 1, 'HEARTH_FLEET_INSIDE is set for it';
    like $audit[-1], qr/^key=master from=127\.0\.0\.1 GET \/security ok exit=0 \d+ms$/, 'the audit line' or diag $audit[-1];
    $now += 59;
    $t->get_ok('/security' => signed($pk, 'GET', '/security'))->status_is(200)->header_is('X-Hearth-Age' => '59')->json_is('/hostname' => 'node1');
    is scalar @main::verb_runs, 1, '59 s later: served from the cache, though cache_seconds is 0 (its own 60 s window)';
    like $audit[-1], qr/GET \/security ok exit=0 \d+ms age=59$/, 'the age in the audit line';
    $t->get_ok('/security' => signed($other_line =~ /./ ? $pk : $pk, 'GET', '/security'))->status_is(200)->header_is('X-Hearth-Age' => '59');
    $now += 1;
    $t->get_ok('/security' => signed($pk, 'GET', '/security'))->status_is(200)->header_is('X-Hearth-Age' => '0');
    is scalar @main::verb_runs, 2, 'after 60 s it runs again';
    spew_atomic("$d/applied-sec", '');
    $t->get_ok('/security' => signed($pk, 'GET', '/security'))->status_is(200)->header_is('X-Hearth-Age' => '0');
    is scalar @main::verb_runs, 3, 'a hearth apply here (the stamp) empties it too';
    # a run that fails is a 500 and is not kept
    {
        my $saved = $app->runner;
        $app->runner(sub (@c) { my $opt = ref $c[-1] eq 'HASH' ? pop @c : {}; return (3, '', "hearth: boom\n") });
        $now += 61;
        $t->get_ok('/security' => signed($pk, 'GET', '/security'))->status_is(500)->json_like('/error' => qr/^hearth security facts exited 3: hearth: boom/);
        like $audit[-1], qr/GET \/security error \d+ms status=500$/;
        $app->runner($saved);
        $t->get_ok('/security' => signed($pk, 'GET', '/security'))->status_is(200)->header_is('X-Hearth-Age' => '0', 'after an error the next ask runs it');
    }
    # the status cache (cache_seconds) is untouched by it, and unsigned asks are refused before anything runs
    @main::verb_runs = ();
    $t->get_ok('/security')->status_is(401);
    $t->get_ok('/security' => signed($other, 'GET', '/security'))->status_is(401)->json_is('/error' => 'refused: unknown key');
    is scalar @main::verb_runs, 0, 'refused: nothing ran';
    $app->applied_stamp("$d/applied"); $app->forget_cached;
}

# the real run_cmd: what the listener's runner does with the caps and the clock
{
    my $o = { stdin => '', max => 1000 };
    my ($rc, $out, $err) = run_cmd('/bin/sh', '-c', 'head -c 3000000 /dev/zero; head -c 5000 /dev/zero >&2; exit 4', $o);
    is $rc, 4, 'run_cmd: the exit code'; is length $out, 1000, 'stdout cut at max'; is length $err, 1000, 'stderr cut at max'; ok $o->{truncated}, 'and says so';
    ($rc, $out, $err) = run_cmd('/bin/sh', '-c', 'echo hi; cat', { stdin => '', max => 1000 });
    is $out, "hi\n", 'empty stdin: cat ends at once';
    my $t0 = time;
    $o = { timeout => 1 };
    ($rc, $out, $err) = run_cmd('/bin/sh', '-c', 'echo before; sleep 30', $o);
    is $rc, 124, 'a timeout: 124'; ok $o->{timed_out}, 'flagged'; ok time - $t0 < 10, 'and the child is gone, not waited for';
    ($rc, $out, $err) = run_cmd('/bin/sh', '-c', 'echo fine; exit 0', {});
    is $out, "fine\n", 'without options: as before';
}
# the client's side: verb() posts { argv, timeout } and returns the node's answer, or dies with the reason
{
    my $c = Hearth::Fleet::Client->new(key_file => "$d/keys/master.key");
    my @seen;
    my $reply;
    no warnings qw(redefine once);
    local *Hearth::Fleet::Client::request = sub ($self, $node, $method, $path, $body = undef, %o) { push @seen, [ $node, $method, $path, JSON::PP->new->decode($body), $self->{read_wait} ]; return $reply };
    $reply = { status => 200, json => { rc => 3, out => "o\n", err => "e\n" } };
    is_deeply $c->verb('10.0.0.9', [ 'mail', 'quota', 'x' ], timeout => 120), { node => '10.0.0.9', rc => 3, out => "o\n", err => "e\n" }, 'the answer, whole';
    is_deeply $seen[0], [ '10.0.0.9', 'POST', '/verb', { argv => [ 'mail', 'quota', 'x' ], timeout => 120 }, 160 ], 'POST /verb, and the wait is the timeout plus the node\'s overhead';
    $c->verb('10.0.0.9', ['x']); is $seen[1][3]{timeout}, 60, 'default 60 s'; ok !defined $c->{read_wait}, 'the longer wait does not outlive the call';
    $reply = { status => 403, json => { error => "refused: 'apply' is not run through the listener" } };
    eval { $c->verb('10.0.0.9', ['apply']) }; is $@, "10.0.0.9: refused: 'apply' is not run through the listener\n", 'a refusal dies with the node\'s reason';
    $reply = { error => 'no listener on 10.0.0.9:8470 (sudo hearth enable fleet there)' };
    eval { $c->verb('10.0.0.9', ['x']) }; like $@, qr/^no listener on 10\.0\.0\.9/, 'unreachable: its line';
    $reply = { status => 404, reason => 'Not Found', json => { error => 'no such path' } };
    eval { $c->verb('10.0.0.9', ['x']) }; like $@, qr/answered HTTP 404: no such path \(a hearthd older than remote verbs\?\)/, 'an older node';
    eval { $c->verb('10.0.0.9', []) }; like $@, qr/^verb: argv/, 'no argv';
}
# ... and ask('security'): GET /security with the long wait and the big body; the other asks as before
{
    my $c = Hearth::Fleet::Client->new(key_file => "$d/keys/master.key");
    my @seen;
    no warnings qw(redefine once);
    local *Hearth::Fleet::Client::request = sub ($self, $node, $method, $path, $body = undef, %o) { push @seen, [ $node, $method, $path, $self->{read_wait}, $self->{read_deadline}, $self->{max_body} ]; return { status => 200, json => { hostname => 'n', sections => {} }, headers => { 'x-hearth-age' => '12', 'x-hearth-exit' => '0' }, content => '{"hostname":"n","sections":{}}', exit => 0 } };
    my $a = $c->ask('10.0.0.9', 'security');
    is_deeply $seen[0], [ '10.0.0.9', 'GET', '/security', 330, 330, 16_000_000 ], 'GET /security: a 330 s wait for the node, a 16 MB body';
    is $a->{hostname}, 'n', 'the document rides along'; is $a->{age}, 12, 'with its age'; is $a->{text}, '{"hostname":"n","sections":{}}', 'and the text as the node printed it';
    $c->ask('10.0.0.9', 'status');
    is_deeply [ @{ $seen[1] }[ 2 .. 5 ] ], [ '/status', undef, undef, undef ], 'status: the usual waits, the long ones did not outlive the call';
    eval { $c->ask('10.0.0.9', 'nonsense') }; like $@, qr/^ask: nonsense is not one of status, doctor, features, security/, 'the whitelist';
}

# ---- the masters as the app reads them: junk left out;the config re-read when it changes on disk -------
is_deeply [ map { $_->{label} } @{ $app->masters } ], ['master'], 'a junk entry is not a master';
{
    local $ENV{HEARTH_CONF} = "$d/hearth.conf"; local $ENV{HEARTH_CONF_D} = "$d/config.d";
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
    my $a2 = Hearth::Fleet::App->new;
    is_deeply $a2->masters, [], 'no masters configured';
    is $a2->node_name, 'node.home.test', 'no hostname readable: node.<base_domain>';
    spew_atomic("$d/config.d/fleet-masters.yml", "fleet:\n  masters:\n    - key: \"$line\"\n      from: [127.0.0.1]\n");
    is_deeply [ map { $_->{label} } @{ $a2->masters } ], ['master'], 'the new drop-in is seen without a restart';
    # deny right after allow, within the same second (CI did): the stamp is inode+size+mtime to the microsecond, so the second write is seen too
    spew_atomic("$d/config.d/fleet-masters.yml", "fleet:\n  masters: []\n");
    is_deeply $a2->masters, [], 'a second write within the same second is seen too (deny right after allow)';
    spew_atomic("$d/config.d/fleet-masters.yml", "fleet:\n  masters:\n    - key: \"$line\"\n      from: [127.0.0.1]\n");
    is_deeply [ map { $_->{label} } @{ $a2->masters } ], ['master'], 'and a third';
}

# ---- the feature module ----------------------------------------------------------------------------------
{
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [198.51.100.7, 198.51.100.8]\n  masters:\n    - key: \"$line\"\n      from: [198.51.100.7]\n    - key: nonsense\n      from: [198.51.100.7]\n");
    unlink "$d/config.d/fleet-masters.yml";
    spew_atomic("$d/features/fleet.yml", slurp("$FindBin::Bin/../features/fleet.yml"));
    spew_atomic("$d/features/certificates.yml", slurp("$FindBin::Bin/../features/certificates.yml"));
    spew_atomic("$d/config.d/fleet.yml", "features:\n  fleet:\n    enabled: true\n  certificates:\n    enabled: true\n");
    local $ENV{HEARTH_CONF} = "$d/hearth.conf"; local $ENV{HEARTH_FEATURES_DIR} = "$d/features"; local $ENV{HEARTH_STATE} = "$d/state.yml";
    local $ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; local $ENV{HEARTH_LOCK} = "$d/lock"; local $ENV{HEARTH_NO_ROOT_CHECK} = 1;
    local $ENV{HEARTH_TLS_DIR} = "$d/tls"; local $ENV{HEARTH_FLEET_DIR} = "$d/fleetdir"; local $ENV{HEARTH_FLEET_STATE} = "$d/fleetstate"; local $ENV{HEARTH_FLEET_SEEN} = "$d/fleetstate/seen.json";
    require Hearth::CLI;
    { package FakeNode; sub hostname { 'Node-One' } sub ipv4_addresses { ('203.0.113.1', '198.51.100.8') } }
    my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, node => bless({}, 'FakeNode') }, 'Hearth::CLI';
    my (@runs, $probe);
    my $timer_active = 0;     # what the fake systemctl says of hearth-fleet-refresh.timer
    my $runner = sub (@c) { push @runs, [@c]; return ($c[0] eq 'systemctl' && $c[2] eq 'is-active' ? ($timer_active && $c[-1] eq 'hearth-fleet-refresh.timer' ? 0 : 3) : 0, '', '') };
    require Hearth::Systemd;
    $cli->{systemd} = Hearth::Systemd->new(runner => $runner, etc_dir => "$d/etc");     # the CLI's, with the fake systemctl
    my $mod = Hearth::Fleet::Listener->new(cli => $cli, name => 'fleet', config => $cli->config, fcfg => { enabled => 1 }, runner => $runner, probe => sub ($m) { $probe });
    is $mod->address, '198.51.100.8', 'the fleet address: the fleet.nodes entry that is ours';
    is $mod->listen, 'https://198.51.100.8:8470', 'where it listens';
    is $mod->listen_url, "https://198.51.100.8:8470?cert=$d/tls/node-fullchain.crt&key=$d/tls/node.key", 'the daemon\'s listen URL with the node certificate';
    is $mod->node_name, 'node-one.home.test', 'the node\'s name: the hostname\'s first label, lower-cased, under base_domain';
    is_deeply [ $mod->tls_names ], ['node-one.home.test'], 'asked of the certificate';
    is_deeply [ $mod->firewall_ports ], [ { port => 8470, proto => 'tcp', from => ['198.51.100.7/32'] } ], 'the firewall: 8470 from the masters alone (a bad entry opens nothing)';
    is_deeply [ $mod->http_sites ], [], 'no nginx site'; is_deeply [ $mod->verbs ], [], 'no verbs of its own (hearth fleet ... is the command)';
    is_deeply [ $mod->prepare ], [ "made $d/fleetdir (root only)", "made $d/fleetstate (root only)", "made $d/fleetstate/jobs (root only)" ], 'prepare: the root-only directories';
    is((stat "$d/fleetstate")[2] & 0777, 0700, '... 0700'); is_deeply [ $mod->prepare ], [], 'prepare is idempotent';
    is_deeply [ $mod->tls_changed ], ['restarted hearth-fleet (new certificate)'], 'a new certificate restarts the daemon';
    is "@{ $runs[-1] }", 'systemctl --no-ask-password restart -- hearth-fleet.service', '... with systemctl';
    # check: no certificate yet
    my $c = $mod->check;
    is_deeply $c->{problems}, ['fleet.masters: entry 2: key is not a \'hearth-key ed25519 <base64> <label>\' line'], 'a bad master entry is a problem';
    is_deeply $c->{notes}, ['no certificate yet (hearth apply issues one)', 'master has never asked this node', 'no master key on this node (hearth fleet key) -- only needed to ask other nodes'], 'the notes' or diag explain $c;
    spew_atomic("$d/tls/node-fullchain.crt", "x\n"); spew_atomic("$d/tls/node.key", "x\n");
    $probe = { up => 0, answers => 0, error => 'no listener on 198.51.100.8:8470 (sudo hearth enable fleet there)' };
    $c = $mod->check;
    like $c->{problems}[0], qr/^hearth-fleet is not answering on https:\/\/198\.51\.100\.8:8470 \(no listener on .*; journalctl -u hearth-fleet\.service\)$/, 'not answering is a problem';
    is $mod->status_text, 'not answering', 'status text';
    $probe = { up => 1, answers => 1, hearthd => $Hearth::VERSION, node => 'node-one.home.test', names => ['home.test', 'www.home.test'] };
    $c = $mod->check;
    is_deeply $c->{problems}, ["the certificate does not carry this node's name node-one.home.test (hearth cert renew)", 'fleet.masters: entry 2: key is not a \'hearth-key ed25519 <base64> <label>\' line'], 'the certificate without the node name';
    $probe->{names} = ['home.test', '*.home.test'];
    is_deeply $mod->check->{problems}, ["fleet.masters: entry 2: key is not a 'hearth-key ed25519 <base64> <label>' line"], 'a wildcard certificate (the suite bundle) carries the node\'s name: *.home.test covers node-one.home.test';
    $probe->{names} = ['home.test', '*.sub.home.test'];
    like $mod->check->{problems}[0], qr/does not carry this node's name node-one\.home\.test/, 'a wildcard of another domain does not';
    $probe->{names} = ['home.test', 'node-one.home.test'];
    spew_atomic("$d/fleetstate/seen.json", JSON::PP->new->encode({ $b64 => { label => 'master', from => '198.51.100.7', at => 1 } }));
    is_deeply [ $mod->units ], [], 'no master key: the overview timer is not this node\'s';
    spew_atomic("$d/fleetdir/master.key", "x\n");
    local $ENV{HEARTH_FLEET_OVERVIEW} = "$d/fleetstate/overview.json";
    # a master now (a key, and fleet.nodes in the config) -- but the timer follows only where the overview is read
    is_deeply [ $mod->units ], [], 'a key and fleet.nodes, nothing here reads the overview: the timer is not tied';
    is_deeply [ $mod->overview_consumed ], [ 0, 'nothing here reads it: no login feature, not the metrics server' ], '... and why';
    is_deeply $mod->check->{notes}, [], 'no note about an overview where none is refreshed';
    # ... a timer tied here under the earlier rule (a key alone) is stopped and untied by reconcile
    my $sd = $cli->systemd;
    $sd->add_want('hearth-fleet-refresh.timer'); $sd->add_dropin('hearth-fleet-refresh.timer'); $sd->{reload_needed} = 0;
    $timer_active = 1; @runs = ();
    $probe = { up => 1, answers => 1, hearthd => $Hearth::VERSION, node => 'node-one.home.test', names => ['home.test', 'node-one.home.test'] };
    is_deeply [ $mod->reconcile ], ['stopped hearth-fleet-refresh.timer (the fleet overview is not refreshed here: nothing here reads it: no login feature, not the metrics server)'], 'reconcile stops a timer left from the key-alone rule';
    ok((grep { "@$_" eq 'systemctl --no-ask-password stop -- hearth-fleet-refresh.timer' } @runs), '... with systemctl stop');
    ok !$sd->has_want('hearth-fleet-refresh.timer') && !-e $sd->dropin_path('hearth-fleet-refresh.timer'), '... and unties it (the want and the drop-in gone)';
    ok $sd->{reload_needed}, '... systemd is reloaded at the end of the apply';
    $timer_active = 0; @runs = ();
    is_deeply [ $mod->reconcile ], [], 'nothing to do the next time';
    ok !(grep { $_->[2] eq 'stop' } @runs), '... no stop';
    { local $cli->{opt}{'dry-run'} = 1; $timer_active = 1; like join('|', $mod->reconcile), qr/^would stop hearth-fleet-refresh\.timer \(the fleet overview is not refreshed here/, 'dry run says so'; $timer_active = 0 }
    # the four cases: the login feature here, the metrics server here, overview: true by hand, overview: false over the login
    spew_atomic("$d/config.d/metrics.yml", "features:\n  metrics:\n    enabled: true\n");
    is_deeply [ $mod->units ], [], 'the metrics feature as a client (an edge): not tied';
    spew_atomic("$d/config.d/metrics.yml", "features:\n  metrics:\n    enabled: true\n    server: true\n");
    is_deeply [ $mod->units ], ['hearth-fleet-refresh.timer'], 'the metrics server here: tied (fleet.prom)';
    is_deeply [ $mod->overview_consumed ], [ 1, 'this node is the metrics server: fleet.prom' ];
    unlink "$d/config.d/metrics.yml";
    my $by_hand = Hearth::Fleet::Listener->new(cli => $cli, name => 'fleet', config => $cli->config, fcfg => { enabled => 1, overview => 1 }, runner => $runner, probe => sub ($m) { $probe });
    is_deeply [ $by_hand->units ], ['hearth-fleet-refresh.timer'], 'features.fleet.overview: true: tied whatever else is here';
    is_deeply [ $by_hand->overview_consumed ], [ 1, 'features.fleet.overview: true' ];
    is_deeply [ $by_hand->reconcile ], [], 'reconcile stops nothing where the timer belongs';
    spew_atomic("$d/config.d/login.yml", "features:\n  login:\n    enabled: true\n");
    is_deeply [ $mod->units ], ['hearth-fleet-refresh.timer'], 'the login feature enabled here: tied (the admin page shows the grid)';
    is_deeply [ $mod->overview_consumed ], [ 1, 'the login feature is enabled here: the admin page shows the grid, and the realm\'s database carries it to every login node' ];
    my $off = Hearth::Fleet::Listener->new(cli => $cli, name => 'fleet', config => $cli->config, fcfg => { enabled => 1, overview => 0 }, runner => $runner, probe => sub ($m) { $probe });
    is_deeply [ $off->units ], [], 'features.fleet.overview: false: not tied even with the login feature here';
    is_deeply [ $off->overview_consumed ], [ 0, 'features.fleet.overview: false' ];
    spew_atomic("$d/config.d/login.yml", "features:\n  login:\n    enabled: true\n  fleet:\n    overview: false\n");
    my $cli_off = bless { out => \*STDOUT, err => \*STDERR, opt => {}, node => bless({}, 'FakeNode') }, 'Hearth::CLI';
    is_deeply [ Hearth::Fleet::Listener->new(cli => $cli_off, name => 'fleet', config => $cli_off->config, fcfg => $cli_off->config->feature('fleet'), runner => $runner, probe => sub ($m) { $probe })->units ], [], 'overview: false from a drop-in (a YAML false) reads as false';
    spew_atomic("$d/config.d/login.yml", "features:\n  login:\n    enabled: true\n");
    # cache_seconds is checked
    like join('|', @{ Hearth::Fleet::Listener->new(cli => $cli, name => 'fleet', config => $cli->config, fcfg => { enabled => 1, cache_seconds => 'soon' }, runner => $runner, probe => sub ($m) { $probe })->check->{problems} }),
        qr/cache_seconds must be a whole number of seconds \(got 'soon'; the listener uses 30\)/, 'a cache_seconds that is not a number is a problem';
    # so are the roll-out's parallel and canary (hearth fleet upgrade in waves, docs/fleet.md "Upgrading the fleet")
    my $fc_problems = sub (%fc) { join '|', @{ Hearth::Fleet::Listener->new(cli => $cli, name => 'fleet', config => $cli->config, fcfg => { enabled => 1, %fc }, runner => $runner, probe => sub ($m) { $probe })->check->{problems} } };
    like $fc_problems->(parallel => 0), qr/parallel must be a whole number of nodes, at least 1 \(got '0'; hearth fleet upgrade uses 10\)/, 'parallel 0 is a problem';
    like $fc_problems->(parallel => [ 3 ]), qr/parallel must be a whole number of nodes, at least 1 \(got 'a list'/, 'a list is too';
    unlike $fc_problems->(parallel => 3, canary => '203.0.113.9'), qr/parallel|canary/, 'parallel 3 and a canary address: fine';
    like $fc_problems->(canary => ''), qr/canary must name one node \(an address of fleet\.nodes, or a node's name\)/, 'an empty canary is a problem';
    # a master that refreshes the overview (the login feature is here): the overview it writes is checked
    $c = $mod->check;
    is_deeply $c->{problems}, ['fleet.masters: entry 2: key is not a \'hearth-key ed25519 <base64> <label>\' line'], 'healthy but for the bad entry';
    is_deeply $c->{notes}, ['no fleet overview yet (hearth-fleet-refresh.timer writes it within a minute; sudo hearth fleet overview --write now)'], 'a master without an overview yet: a note';
    require Hearth::Fleet::Overview;
    Hearth::Fleet::Overview::write(Hearth::Fleet::Overview::build(answers => [], features => [], now => time), $ENV{HEARTH_FLEET_OVERVIEW});
    $c = $mod->check;
    is_deeply $c->{notes}, [], 'no notes once the master has asked, a key is here and the overview is fresh';
    # realm_name (docs/vault.md): nodes that call the realm by different names are noted, naming the odd ones out
    {
        my $o = Hearth::Fleet::Overview::build(answers => [], features => [], now => time);
        $o->{nodes} = [ map { { hostname => $_->[0], reachable => 1, realm_name => $_->[1] } } [ 'hearth-a', 'MailMasker' ], [ 'hearth-b', 'MailMasker' ], [ 'hearth-c', 'Old Name' ], [ 'hearth-d', undef ] ];
        delete $_->{realm_name} for grep { !defined $_->{realm_name} } @{ $o->{nodes} };
        Hearth::Fleet::Overview::write($o, $ENV{HEARTH_FLEET_OVERVIEW});
        is_deeply $mod->check->{notes}, ["realm_name differs between nodes: most say 'MailMasker', but 'Old Name': hearth-c (set realm_name the same everywhere; hearth export | hearth import carries it to a joining node)"], 'one node with another name: a note naming it (a node that says nothing is not counted)';
        $o->{nodes}[2]{realm_name} = 'MailMasker';
        Hearth::Fleet::Overview::write($o, $ENV{HEARTH_FLEET_OVERVIEW});
        is_deeply $mod->check->{notes}, [], 'all alike: no note';
        Hearth::Fleet::Overview::write(Hearth::Fleet::Overview::build(answers => [], features => [], now => time), $ENV{HEARTH_FLEET_OVERVIEW});
    }
    Hearth::Fleet::Overview::write(Hearth::Fleet::Overview::build(answers => [], features => [], now => time - 1800), $ENV{HEARTH_FLEET_OVERVIEW});
    $c = $mod->check;
    like $c->{problems}[-1], qr/^the fleet overview is 30 min ago old -- hearth-fleet-refresh\.timer is not refreshing it/, 'an overview half an hour old: the timer is not running it';
    Hearth::Fleet::Overview::write(Hearth::Fleet::Overview::build(answers => [], features => [], now => time), $ENV{HEARTH_FLEET_OVERVIEW});
    is $mod->status_text, 'answering on 198.51.100.8:8470, 1 master', 'status text with the masters';
    { local $ENV{HEARTH_FLEET_INSIDE} = 1; is_deeply $mod->health, { up => 1, answers => 1, hearthd => $Hearth::VERSION, inside => 1 }, 'inside the listener: answering, no probe' }
    is_deeply [ $mod->data ], [ { what => 'the pinned node names, the job logs and who asked', path => "$d/fleetstate" }, { what => 'the fleet overview the admin page shows', path => "$d/fleetstate/overview.json" } ], 'what forget keeps: the state, and the overview';
    # the realm's database: with a database block here the fleet schema is migrated on prepare (a stand-in), the
    # overview row is data forget names, and the doctor says when the refresh does not reach the database
    our $fleet_db_fail;
    {
        package FakeFleetStore44; sub new { bless {}, $_[0] } sub dbh ($self) { $self } sub row ($self) { die $main::fleet_db_fail if $main::fleet_db_fail; return undef }
        no warnings qw(redefine once);
        require Hearth::Fleet::Store;
        *Hearth::Fleet::Store::for_config = sub ($class, $cfg) { return (ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} }) ? FakeFleetStore44->new : undef };
    }
    is $mod->has_database, 0, 'no database block: the file alone'; is_deeply [ $mod->migrate ], [], '... and no migration';
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 203.0.113.30\n  name: hearth\n  user: hearth\n");
    is $mod->has_database, 1, 'a database block';
    my $with_db = Hearth::Fleet::Listener->new(cli => $cli, name => 'fleet', config => $cli->config, fcfg => { enabled => 1 }, runner => $runner, probe => sub ($m) { $probe }, migrate => sub ($self) { ('migrated fleet to 001') });
    is_deeply [ $with_db->prepare ], ['migrated fleet to 001'], 'prepare migrates the fleet schema (the directories are there already)';
    is_deeply [ grep { $_->{db} } $with_db->data ], [ { what => 'the fleet overview in the realm\'s database (schema fleet)', db => 1 } ], 'the overview row is data forget names (hearth forget db --data drops it)';
    $fleet_db_fail = "DBD::Pg::st execute failed: ERROR:  relation \"fleet.overview\" does not exist\n";
    $c = $with_db->check;
    like join('|', @{ $c->{problems} }), qr/the fleet overview does not reach the realm's database: ERROR: relation "fleet\.overview" does not exist -- the fleet schema is not in the realm's database yet: sudo hearth apply \(or hearth db migrate fleet\) on a node with a database block/, 'the table missing: a problem with what to do' or diag explain $c;
    $fleet_db_fail = undef;
    $c = $with_db->check;
    like join('|', @{ $c->{problems} }), qr/the fleet overview is in the file here but not in the realm's database -- the refresh is not writing it there \(journalctl -u hearth-fleet-refresh\); the other login nodes read the database/, 'a file here and no row: the refresh is not reaching the database' or diag explain $c;
    unlink "$d/config.d/database.yml";
    # reconcile (Hearth::Daemon's): an old daemon is restarted
    @runs = ();
    $probe = { up => 1, answers => 1, hearthd => '0.1.0', names => [] };
    like join('|', $mod->reconcile), qr/^restarted hearth-fleet \(ran 0\.1\.0, now \Q$Hearth::VERSION\E\)$/, 'reconcile restarts a daemon from an older hearthd';
    # a config with no masters and the address given by hand
    $mod = Hearth::Fleet::Listener->new(cli => $cli, name => 'fleet', config => $cli->config, fcfg => { enabled => 1, address => '203.0.113.5', port => 9000 }, runner => sub { (0, '', '') }, probe => sub { $probe });
    is $mod->listen, 'https://203.0.113.5:9000', 'address and port from the config';
    $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, node => bless({}, 'FakeNode') }, 'Hearth::CLI';
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
    $mod = Hearth::Fleet::Listener->new(cli => $cli, name => 'fleet', config => $cli->config, fcfg => { enabled => 1 }, runner => sub { (0, '', '') }, probe => sub { $probe });
    is $mod->address, '203.0.113.1', 'no fleet.nodes: the first global address';
    is_deeply [ $mod->firewall_ports ], [], 'no masters: nothing opened';
    like $mod->check->{notes}[-1], qr/^no master may ask this node yet: on the master, hearth fleet key; here, hearth fleet allow/, 'says how to allow one';
    # fleet.dns: the dns node this one asks for its DNS-01 proofs is noted, answering or not; never probed when it is this node
    my (@probed, $np);
    my $with_dns = sub ($conf) {
        spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n$conf");
        my $c = bless { out => \*STDOUT, err => \*STDERR, opt => {}, node => bless({}, 'FakeNode') }, 'Hearth::CLI';
        return Hearth::Fleet::Listener->new(cli => $c, name => 'fleet', config => $c->config, fcfg => { enabled => 1 }, runner => sub { (0, '', '') }, probe => sub { $probe }, node_probe => sub ($n) { push @probed, $n; $np });
    };
    $np = { answers => 1, node => 'ns.home.test', hearthd => $Hearth::VERSION };
    like join("\n", @{ $with_dns->("fleet:\n  dns: 198.51.100.9\n")->check->{notes} }), qr/^fleet\.dns 198\.51\.100\.9: listener answering \(ns\.home\.test\) -- the DNS-01 proofs of this node go through it$/m, 'fleet.dns answering: a note with its name';
    $np = { answers => 0, error => 'no listener on 198.51.100.9:8470 (sudo hearth enable fleet there)' };
    like join("\n", @{ $with_dns->("fleet:\n  dns: 198.51.100.9\n")->check->{notes} }), qr/^fleet\.dns 198\.51\.100\.9: listener not answering \(no listener on 198\.51\.100\.9:8470 .*\) -- the DNS-01 proofs of this node go through it$/m, 'fleet.dns not answering: says so';
    is_deeply \@probed, [ '198.51.100.9', '198.51.100.9' ], 'the dns node probed';
    @probed = ();
    $np = { answers => 1, node => 'ns.home.test', hearthd => $Hearth::VERSION };
    my $two = $with_dns->("fleet:\n  dns: [198.51.100.9, 198.51.100.19]\n")->check;
    like join("\n", @{ $two->{notes} }), qr/^fleet\.dns 198\.51\.100\.9: listener answering \(ns\.home\.test\) -- the DNS-01 proofs of this node go through it\nfleet\.dns 198\.51\.100\.19: listener answering/m, 'a list: a note per dns node';
    is_deeply \@probed, [ '198.51.100.9', '198.51.100.19' ], 'both probed';
    @probed = ();
    like join("\n", @{ $with_dns->("fleet:\n  dns: [203.0.113.1, 198.51.100.9]\n")->check->{problems} }), qr/^fleet\.dns names this node \(203\.0\.113\.1\), but the dns feature is not enabled here/m, 'a list naming this node without the feature: still a problem';
    is_deeply \@probed, [ '198.51.100.9' ], '... the other one probed, not this node';
    @probed = ();
    like join("\n", @{ $with_dns->("fleet:\n  dns: 203.0.113.1\n")->check->{problems} }), qr/^fleet\.dns names this node \(203\.0\.113\.1\), but the dns feature is not enabled here -- the DNS-01 proofs of the nodes that ask it cannot be published$/m, 'fleet.dns naming this node without the feature: a problem';
    spew_atomic("$d/features/dns.yml", slurp("$FindBin::Bin/../features/dns.yml")); spew_atomic("$d/config.d/dns.yml", "features:\n  dns:\n    enabled: true\n");
    my $self_dns = $with_dns->("fleet:\n  dns: 198.51.100.9\n")->check;
    like join("\n", @{ $self_dns->{notes} }), qr/^fleet\.dns 198\.51\.100\.9 is not used here: the dns feature answers this node's own DNS-01 proofs$/m, 'with the dns feature here, fleet.dns is noted as unused';
    like join("\n", @{ $with_dns->("fleet:\n  dns: [203.0.113.1, 198.51.100.9]\n")->check->{notes} }), qr/^fleet\.dns 198\.51\.100\.9 is not used here/m, 'a list with this node in it: the others noted as unused, this node fine';
    is_deeply \@probed, [], '... and nothing was probed in either case';
    unlink "$d/config.d/dns.yml";
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
}

# ---- the client tries a connect again when it failed for a moment (the listener busy: the TLS handshake not
# answered, "SSL wants a read first"; a reset), 1 s then 2 s later; refused or no route is final at once --------
{
    package FlakyClient; our @ISA = ('Hearth::Fleet::Client');
    our (@fail, $connects);     # the error each connect gives, in turn; none left: a connection
    sub _connect ($self, $host, $port, %o) { $connects++; my $e = shift @fail; return defined $e ? (undef, $e) : (bless {}, 'FakeSock') }
    sub _peer_names ($self, $sock) { return ('node1.home.test') }
    sub _exchange ($self, $sock, $host, $port, $method, $path, $body, $sig) {
        return { status => 200, reason => 'OK', headers => { 'x-hearth-node' => 'node1.home.test', 'x-hearth-exit' => '0', 'x-hearth-age' => '12' }, content => '{"hostname":"node1","ok":true}', json => { hostname => 'node1', ok => 1 }, exit => 0 };
    }
    package main;
    my @slept;
    my $fc = FlakyClient->new(key_file => "$d/keys/master.key", base_domain => 'home.test', pins_file => "$d/state/nodes-flaky.yml", sleep => sub ($s) { push @slept, $s });
    my $busy = 'cannot connect to 203.0.113.9:8470: the listener did not finish the TLS handshake in 10 s -- busy? (SSL wants a read first; Resource temporarily unavailable)';
    @FlakyClient::fail = ($busy); $FlakyClient::connects = 0;
    my $a = $fc->ask('203.0.113.9', 'status');
    ok !$a->{error}, 'a want-read on the first connect, an answer on the second' or diag $a->{error};
    is $a->{hostname}, 'node1', 'the answer'; is $FlakyClient::connects, 2, 'two connects'; is_deeply \@slept, [1], 'one pause of 1 s between them';
    is $a->{age}, 12, 'the age of an answer the node served from its cache rides along';
    is $fc->pin('203.0.113.9')->{name}, 'node1.home.test', 'the name pinned as usual';
    @slept = (); $FlakyClient::connects = 0;
    @FlakyClient::fail = ('cannot connect to 203.0.113.9:8470: x (Resource temporarily unavailable)', 'cannot connect to 203.0.113.9:8470: Connection reset by peer', 'cannot connect to 203.0.113.9:8470: SSL wants a write first');
    $a = $fc->ask('203.0.113.9', 'status');
    is $a->{error}, 'cannot connect to 203.0.113.9:8470: SSL wants a write first (tried 3 times)', 'three failures: the last error, and how often it was tried';
    is $FlakyClient::connects, 3; is_deeply \@slept, [1, 2], '1 s, then 2 s';
    @slept = (); $FlakyClient::connects = 0; @FlakyClient::fail = ('no listener on 203.0.113.9:8470 (sudo hearth enable fleet there)');
    $a = $fc->ask('203.0.113.9', 'status');
    is $a->{error}, 'no listener on 203.0.113.9:8470 (sudo hearth enable fleet there)', 'refused: final at once'; is $FlakyClient::connects, 1; is_deeply \@slept, [], 'no pause';
    @FlakyClient::fail = ('no answer from 203.0.113.9:8470 in 10 s (is fleet enabled there, and its firewall open to this node?)'); $FlakyClient::connects = 0;
    like $fc->ask('203.0.113.9', 'status')->{error}, qr/^no answer from/, 'a timeout: final at once'; is $FlakyClient::connects, 1;
    @FlakyClient::fail = ($busy, 'no route to 203.0.113.9 (x)'); $FlakyClient::connects = 0; @slept = ();
    is $fc->ask('203.0.113.9', 'status')->{error}, 'no route to 203.0.113.9 (x)', 'a final error after a transient one is reported as it is (no count)'; is_deeply \@slept, [1];
    my $none = FlakyClient->new(key_file => "$d/keys/master.key", base_domain => 'home.test', pins_file => "$d/state/nodes-flaky.yml", sleep => sub ($s) { push @slept, $s }, retries => 0);
    @FlakyClient::fail = ($busy); $FlakyClient::connects = 0; @slept = ();
    is $none->ask('203.0.113.9', 'status')->{error}, $busy, 'retries => 0: one try, the error as it is'; is $FlakyClient::connects, 1;
    # a POST is tried again too: nothing had been sent
    @FlakyClient::fail = ($busy); $FlakyClient::connects = 0;
    ok !$fc->request('203.0.113.9', 'POST', '/jobs/apply', '{}')->{error}, 'a POST that could not connect is tried again (nothing was sent)'; is $FlakyClient::connects, 2;
}

# ---- the client against a real listener: TLS, the signature end to end, the pinned name ------------------
SKIP: {
    my ($orc) = run_cmd('openssl', 'version');
    skip 'openssl is not installed', 80 if $orc != 0;
    # a CA and two node certificates: node1.home.test and node2.home.test (a rebuilt node)
    my $ssl = "$d/ssl"; mkdir $ssl;
    sub ossl (@a) { my ($rc, $out, $err) = run_cmd('openssl', @a); die "openssl @a: $err" if $rc != 0; return $out }
    ossl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', "$ssl/ca.key", '-out', "$ssl/ca.crt", '-subj', '/CN=Test Fleet CA', '-days', '2');
    ossl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', "$ssl/other-ca.key", '-out', "$ssl/other-ca.crt", '-subj', '/CN=Another CA', '-days', '2');
    for my $n (qw(node1 node2 wild)) {
        spew_atomic("$ssl/$n.ext", "basicConstraints=CA:FALSE\nsubjectAltName=" . ($n eq 'wild' ? 'DNS:*.home.test' : "DNS:home.test,DNS:$n.home.test") . "\n");
        ossl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', "$ssl/$n.key");
        ossl('req', '-new', '-key', "$ssl/$n.key", '-subj', '/CN=home.test', '-out', "$ssl/$n.csr");
        ossl('x509', '-req', '-in', "$ssl/$n.csr", '-CA', "$ssl/ca.crt", '-CAkey', "$ssl/ca.key", '-CAcreateserial', '-days', '1', '-sha256', '-extfile', "$ssl/$n.ext", '-out', "$ssl/$n.crt");
        spew_atomic("$ssl/$n-fullchain.crt", slurp("$ssl/$n.crt") . slurp("$ssl/ca.crt"));
    }
    my @ports = map { my $s = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, ReuseAddr => 1) or die "no port: $!"; my $p = $s->sockport; close $s; $p } 1 .. 4;
    my @kids;
    # a listener in a child: the app with a fake machine, the certificate of $node, trusting $line from 127.0.0.1
    my $serve = sub ($node, $port, $masters, $features = {}) {
        my $pid = fork // die "fork: $!";
        if (!$pid) {
            require Mojo::Server::Daemon;
            $ENV{HEARTH_FLEET_JOBS} = "$d/jobs-$node"; mkdir $ENV{HEARTH_FLEET_JOBS};
            $ENV{HEARTH_FLEET_SEEN} = "$d/state/seen-$node.json";
            $ENV{HEARTH_FLEET_AUDIT} = "$d/audit-$node.log";
            $ENV{HEARTH_TLS_DIR} = "$d/tls";
            my %shows;
            my $kid_runner = sub (@c) {
                pop @c if ref $c[-1];
                if ($c[0] eq "$d/hearth") { return $c[1] eq 'dns' ? (0, "published on $node\n", '') : $c[2] eq 'status' ? (0, qq({"hearth":"$Hearth::VERSION","hostname":"$node","ok":true,"features":[]}\n), '') : $c[2] eq 'doctor' ? (1, qq({"healthy":false,"problems":["x"]}\n), '') : (0, "[]\n", '') }
                if ($c[0] eq 'systemd-run') { my ($log) = map { s/^StandardOutput=append://r } grep { /^StandardOutput=append:/ } @c; open my $fh, '>>', $log; print {$fh} "applying on $node\n"; close $fh; return (0, '', '') }
                if ($c[0] eq 'systemctl' && $c[2] eq 'show') {
                    my $u = $c[-1];
                    if ($shows{$u}++ < 1) { return (0, "LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nExecMainStatus=0\n", '') }
                    my ($log) = $u =~ /^hearth-job-(.+)\.service$/; open my $fh, '>>', "$ENV{HEARTH_FLEET_JOBS}/$log.log"; print {$fh} "  nothing to change\n"; close $fh;
                    return (0, "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\n", '');
                }
                return (0, '', '');
            };
            my $app = Hearth::Fleet::App->new;
            $app->hearth({ base_domain => 'home.test', features => $features, fleet => { masters => $masters } });
            $app->node_name("$node.home.test");
            $app->runner($kid_runner);
            $app->log->level('fatal');
            my $daemon = Mojo::Server::Daemon->new(app => $app, listen => ["https://127.0.0.1:$port?cert=$ssl/$node-fullchain.crt&key=$ssl/$node.key"], silent => 1);
            $daemon->run;
            POSIX::_exit(0);
        }
        push @kids, $pid;
        for (1 .. 600) { last if IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'tcp', Timeout => 1); select undef, undef, undef, 0.05 }   # up to 30 s: a loaded CI runner takes longer than 5 s to bring the forked listener up (0.110.0's first run)
        return $pid;
    };
    END { kill 'TERM', $_ for @kids }
    my @masters = ({ key => $line, from => ['127.0.0.1'] });
    $serve->('node1', $ports[0], \@masters, { dns => { enabled => 1, zones => ['other.test'] } });     # node1 runs the dns feature, for home.test and other.test
    $serve->('node2', $ports[1], \@masters);     # the "rebuilt" node: another certificate name on the same address
    $serve->('wild', $ports[3], \@masters);     # the scope suite's certificate: *.home.test, no name of its own
    my $cnow = time;
    my %copts = (key_file => "$d/keys/master.key", ca_file => "$ssl/ca.crt", base_domain => 'home.test', pins_file => "$d/state/nodes.yml", timeout => 5);
    my $c = Hearth::Fleet::Client->new(%copts, port => $ports[0]);
    # first contact: the chain verifies, the node names itself, the name is in the certificate and under .home.test -> pinned
    my $a = $c->ask('127.0.0.1', 'status');
    ok !$a->{error}, 'ask status over TLS with the signature' or diag $a->{error};
    is $a->{hostname}, 'node1', 'the node\'s answer'; is $a->{exit}, 0, 'hearth\'s exit code'; like $a->{text}, qr/^\{"hearth"/, 'the JSON text as the node printed it';
    my $pin = $c->pin('127.0.0.1');
    is $pin->{name}, 'node1.home.test', 'the certificate name pinned on first contact'; is $pin->{hearthd}, $Hearth::VERSION, '... with the hearthd version'; ok $pin->{first_seen} >= $cnow && $pin->{last_contact} >= $cnow, '... and when';
    like slurp("$d/state/nodes.yml"), qr/^# Hearth: the certificate name each node showed/, 'the pins file says what it is'; is((stat "$d/state/nodes.yml")[2] & 0777, 0600, 'root-only');
    $a = $c->ask('127.0.0.1', 'doctor');
    is $a->{exit}, 1, 'doctor: exit 1 rides along'; ok !$a->{healthy}, 'and its JSON';
    $a = $c->ask('ops@127.0.0.1', 'features');
    is_deeply $a->{features}, [], 'features (a list); a user@ prefix from the ssh days is dropped';
    # the realm's certificate bundles through the real listener (docs/certificates.md): the list, one bundle with its key, a refusal, the refresh
    mkdir "$d/tls/bundles"; mkdir "$d/tls/bundles/suite";
    spew_atomic("$d/tls/bundles/suite/meta.json", '{"name":"suite","names":["home.test","*.home.test"],"fingerprint":"cafe","issued_at":1,"not_after":2}'); spew_atomic("$d/tls/bundles/suite/fullchain.crt", "CHAIN\n"); spew_atomic("$d/tls/bundles/suite/key", "KEY\n", 0600);
    my $bl = $c->cert_bundles('127.0.0.1');
    ok $bl->{ok} && $bl->{bundles}[0]{name} eq 'suite' && $bl->{bundles}[0]{fingerprint} eq 'cafe', 'cert_bundles: the list of what the node holds' or diag explain $bl;
    my $bg = $c->cert_bundle('127.0.0.1', 'suite');
    ok $bg->{ok} && $bg->{fullchain} eq "CHAIN\n" && $bg->{key} eq "KEY\n" && $bg->{names}[1] eq '*.home.test', 'cert_bundle: the chain and the key' or diag explain $bg;
    like $c->cert_bundle('127.0.0.1', 'domains-3')->{error}, qr/holds no bundle domains-3/, 'a bundle the node does not hold: said';
    like $c->cert_refresh('127.0.0.1')->{ignored}, qr/does not run the certificates feature with scope suite/, 'cert_refresh: a node that does not run the scope suite ignores it';
    ok eval { $c->cert_bundle('127.0.0.1', '../etc'); 0 } || $@ =~ /not a bundle name/, 'a name that is no bundle name is refused before anything is sent';
    my $h = $c->healthz('127.0.0.1');
    is $h->{name}, 'node1.home.test', 'healthz: unsigned, the pinned name'; is $h->{hearthd}, $Hearth::VERSION, '... the version'; is_deeply $h->{names}, ['home.test', 'node1.home.test'], '... the certificate\'s names';
    # a job, followed to its end
    my @log;
    my $r = $c->run('127.0.0.1', 'apply', on_log => sub ($t) { push @log, $t }, sleep => sub { });
    is $r->{state}, 'done', 'run apply: done' or diag explain $r; is $r->{rc}, 0, 'rc 0'; like $r->{job}, qr/^\d{8}-\d{6}-[0-9a-f]{6}$/, 'the job id';
    is join('', @log), "applying on node1\n  nothing to change\n", 'the log, as it appeared';
    my $j = $c->job('127.0.0.1', $r->{job});
    is $j->{state}, 'done', 'job: looked at again';
    {
        # the listener away for a while (an upgrade restarts it mid-job): follow waits up to the grace, then gives up
        package AwayClient; our @ISA = ('Hearth::Fleet::Client');
        our (@answers, $calls);
        sub job ($self, $node, $id) { $calls++; return shift @answers // { node => $node, error => "no listener on $node:1 (sudo hearth enable fleet there)" } }
        package main;
        my $clock = 1000;
        my $ac = AwayClient->new(%copts, now => sub { $clock });
        @AwayClient::answers = ({ node => 'n', error => 'no listener on n:1 (x)' }, { node => 'n', error => 'cannot connect to n:1: y' }, { node => 'n', job => 'j', state => 'running', log => "a\n" }, { node => 'n', job => 'j', state => 'done', rc => 0, log => "a\nb\n" });
        my @l;
        my $fr = $ac->follow('n', '20250101-000000-abcdef', on_log => sub ($t) { push @l, $t }, sleep => sub ($n) { $clock += $n });
        is $fr->{state}, 'done', 'follow rode out two connection errors'; is join('', @l), "a\nb\n", 'and lost no log';
        @AwayClient::answers = (); $AwayClient::calls = 0;
        $fr = $ac->follow('n', '20250101-000000-abcdef', sleep => sub ($n) { $clock += $n }, grace => 10);
        like $fr->{error}, qr/^no listener on n:1 .* -- the listener went away while job 20250101-000000-abcdef ran; hearth fleet job n 20250101-000000-abcdef looks again$/, 'gone for longer than the grace: gives up and says how to look again';
        ok $AwayClient::calls >= 5 && $AwayClient::calls <= 7, 'polled through the grace' or diag $AwayClient::calls;
        @AwayClient::answers = ({ node => 'n', error => 'n refused: unknown key' });
        is $ac->follow('n', '20250101-000000-abcdef')->{error}, 'n refused: unknown key', 'any other error ends the follow at once';
    }
    like(eval { $c->job('127.0.0.1', '../x'); 1 } ? '' : $@, qr/is not a job id/, 'a job id is checked before it goes on the wire');
    # the audit on the node
    my $audit = slurp("$d/audit-node1.log");
    like $audit, qr/^key=master from=127\.0\.0\.1 GET \/status ok exit=0 \d+ms$/m, 'the node logged the call' or diag $audit;
    like $audit, qr/POST \/jobs\/apply ok \d+ms job=\Q$r->{job}\E/, 'and the job';
    # refusals: a key the node does not trust, a clock out of step
    my $c2 = Hearth::Fleet::Client->new(%copts, key_file => "$d/keys/other.key", port => $ports[0]);
    $a = $c2->ask('127.0.0.1', 'status');
    is $a->{error}, '127.0.0.1 refused: unknown key -- on 127.0.0.1: hearth fleet allow "<this node\'s line>" --from <this node\'s address>', 'an untrusted key: the listener\'s reason and what to do';
    my $c3 = Hearth::Fleet::Client->new(%copts, port => $ports[0], now => sub { time - 300 });
    $a = $c3->ask('127.0.0.1', 'status');
    like $a->{error}, qr/^127\.0\.0\.1 refused: stale time: the request is \d+ s behind this node's clock \(allowed 60 s either way\) -- the clocks differ: check NTP on both nodes$/, 'a clock out of step';
    like slurp("$d/audit-node1.log"), qr/refused "unknown key"/, 'refusals are logged on the node';
    # the "rebuilt" node: same address, another certificate name -> refused before anything is sent
    my $c4 = Hearth::Fleet::Client->new(%copts, port => $ports[1]);
    $a = $c4->ask('127.0.0.1', 'status');
    is $a->{error}, '127.0.0.1: certificate name changed -- it was node1.home.test, the certificate now carries home.test, node2.home.test (if the node was rebuilt: sudo hearth fleet forget 127.0.0.1)', 'a changed certificate name is refused' or diag $a->{error};
    ok !-e "$d/audit-node2.log" || slurp("$d/audit-node2.log") eq '', 'nothing reached node2: the request was never sent';
    ok $c4->forget('127.0.0.1'), 'forget clears the pin'; ok !$c4->forget('127.0.0.1'), 'twice: nothing to clear';
    $a = $c4->ask('127.0.0.1', 'status');
    ok !$a->{error}, 'after forget the new name is accepted' or diag $a->{error}; is $c4->pin('127.0.0.1')->{name}, 'node2.home.test', 'and pinned';
    # a wildcard certificate (the suite bundle of docs/certificates.md) carries the node's name: *.home.test covers wild.home.test
    my $cw = Hearth::Fleet::Client->new(%copts, port => $ports[3], pins_file => "$d/state/nodes-wild.yml");
    $a = $cw->ask('127.0.0.1', 'status');
    ok !$a->{error}, 'a wildcard certificate: the node is reached' or diag $a->{error}; is $cw->pin('127.0.0.1')->{name}, 'wild.home.test', 'and pinned under the name it calls itself';
    $a = $cw->ask('127.0.0.1', 'status');
    ok !$a->{error}, 'a second ask, against the pin: the wildcard still covers the pinned name' or diag $a->{error};
    # no listener; the wrong CA; a certificate without a name under base_domain
    my $c5 = Hearth::Fleet::Client->new(%copts, port => $ports[2]);
    $a = $c5->ask('127.0.0.1', 'status');
    is $a->{error}, "no listener on 127.0.0.1:$ports[2] (sudo hearth enable fleet there, then hearth fleet allow \"<this line>\" --from <this address>)", 'no listener: says to enable fleet there, then allow this node';
    my $c6 = Hearth::Fleet::Client->new(%copts, port => $ports[1], ca_file => "$ssl/other-ca.crt");
    $a = $c6->ask('127.0.0.1', 'status');
    like $a->{error}, qr/^127\.0\.0\.1: certificate not trusted here \(.*certificate verify failed.*\) -- the fleet's CA: sudo hearth cert ca export/, 'another CA: not trusted, and what to do' or diag $a->{error};
    my $c7 = Hearth::Fleet::Client->new(%copts, port => $ports[1], base_domain => 'elsewhere.test', pins_file => "$d/state/nodes2.yml");
    $a = $c7->ask('127.0.0.1', 'status');
    like $a->{error}, qr/^127\.0\.0\.1: the certificate carries no name of this node under \.elsewhere\.test \(home\.test, node2\.home\.test; it calls itself node2\.home\.test\) -- is that a Hearth node of this realm\? \(a node of another realm: sudo hearth fleet trust 127\.0\.0\.1 <its name>\)$/, 'a certificate of another realm: refused, and how to trust it by hand' or diag $a->{error};
    # ... trusted by hand: the pinned name wins over the base_domain rule
    my $tp = $c7->trust('127.0.0.1', 'Node2.Home.Test');
    is_deeply [ @$tp{qw(name by_hand)} ], [ 'node2.home.test', 1 ], 'trust: the pin, lower-cased, marked by hand';
    $a = $c7->ask('127.0.0.1', 'status');
    ok !$a->{error}, 'a node of another realm answers once its name is trusted by hand' or diag $a->{error}; is $a->{hostname}, 'node2', '... with its answer';
    ok $c7->pin('127.0.0.1')->{by_hand}, 'the contact keeps the hand mark'; is $c7->pin('127.0.0.1')->{hearthd}, $Hearth::VERSION, '... and records the version';
    $c7->trust('127.0.0.1', 'node3.home.test');
    $a = $c7->ask('127.0.0.1', 'status');
    is $a->{error}, '127.0.0.1: the certificate does not carry node3.home.test, the name trusted by hand; it carries home.test, node2.home.test (sudo hearth fleet trust 127.0.0.1 <the right name>, or hearth fleet forget 127.0.0.1)', 'a hand pin the certificate does not carry: refused before anything is sent';
    ok !$c7->pin('127.0.0.1')->{hearthd}, 'a new name by hand starts a fresh record';
    ok $c7->forget('127.0.0.1'), 'forget clears the hand pin';
    like $c7->ask('127.0.0.1', 'status')->{error}, qr/carries no name of this node under \.elsewhere\.test/, 'without the pin the base_domain rule refuses it again';
    # the trust roots: the Hearth CA file AND the system directory, both loaded; the name decides identity
    my $hashed = "$ssl/hashed"; mkdir $hashed;
    spew_atomic("$hashed/fleet-ca.pem", slurp("$ssl/ca.crt"));
    my ($hrc, $hout, $herr) = run_cmd('openssl', 'rehash', $hashed);
    SKIP: {
        skip "openssl rehash: $herr", 2 if $hrc != 0;
        my $c9 = Hearth::Fleet::Client->new(%copts, port => $ports[1], ca_file => "$ssl/other-ca.crt", ca_path => $hashed, pins_file => "$d/state/nodes3.yml");
        $a = $c9->ask('127.0.0.1', 'status');
        ok !$a->{error}, 'the CA in the directory is trusted while the file names another CA: both roots are loaded' or diag $a->{error};
        my $c10 = Hearth::Fleet::Client->new(%copts, port => $ports[1], ca_file => undef, ca_path => $hashed, pins_file => "$d/state/nodes3.yml");
        ok !$c10->ask('127.0.0.1', 'status')->{error}, 'no CA file, the directory alone';
    }
    my $c11 = Hearth::Fleet::Client->new(%copts, port => $ports[1], ca_file => "$ssl/ca.crt", ca_path => '/etc/ssl/certs', pins_file => "$d/state/nodes3.yml");
    ok !$c11->ask('127.0.0.1', 'status')->{error}, 'the Hearth CA file with the system store beside it (an estate with Let\'s Encrypt on other nodes)';
    my $c12 = Hearth::Fleet::Client->new(%copts, port => $ports[1], ca_file => undef, ca_path => '/etc/ssl/certs', pins_file => "$d/state/nodes3.yml");
    like $c12->ask('127.0.0.1', 'status')->{error}, qr/^127\.0\.0\.1: certificate not trusted here/, 'the system store alone does not know the test CA';
    my $c13 = Hearth::Fleet::Client->new(%copts, port => $ports[1], ca_file => "$d/no-such-ca.crt", ca_path => "$d/no-such-dir", pins_file => "$d/state/nodes3.yml");
    like $c13->ask('127.0.0.1', 'status')->{error}, qr/certificate not trusted here/, 'roots that do not exist are left out, not an error of their own';
    # the pins file is not a heartbeat: written when a field changed or the last write is over a minute old
    {
        package CountingClient; our @ISA = ('Hearth::Fleet::Client'); our $saves = 0;
        sub _save_pins ($self, $d) { $saves++; return $self->SUPER::_save_pins($d) }
        package main;
        my $clock = time;
        my $cc = CountingClient->new(%copts, port => $ports[0], pins_file => "$d/state/nodes4.yml", now => sub { $clock });
        ok !$cc->ask('127.0.0.1', 'status')->{error}, 'first contact'; is $CountingClient::saves, 1, '... written once';
        $clock += 2; $cc->ask('127.0.0.1', 'status'); $clock += 2; $cc->healthz('127.0.0.1');
        is $CountingClient::saves, 1, 'two more contacts within the minute: not written again';
        $clock += 61; $cc->ask('127.0.0.1', 'status');
        is $CountingClient::saves, 2, 'over a minute later: written'; is $cc->pin('127.0.0.1')->{last_contact}, $clock, '... with the contact time';
        $clock += 2; $cc->trust('127.0.0.1', 'node1.home.test');
        is $CountingClient::saves, 3, 'trust always writes';
    }
    like slurp("$d/audit-node1.log"), qr/GET \/status ok exit=0 \d+ms age=\d+$/m, 'the node served the repeated status asks from its cache (the audit says the age)';
    ok((grep { /GET \/status ok exit=0 \d+ms$/ } split /\n/, slurp("$d/audit-node1.log")), '... after running it once');
    # DNS-01 proofs through the listener (docs/fleet.md): node1 runs the dns feature, node2 does not
    {
        my $dc = Hearth::Fleet::Client->new(%copts, port => $ports[0], pins_file => "$d/state/nodes-dns.yml");
        my $r = $dc->dns_challenge('127.0.0.1', 'set', 'Edge.home.test', 'tok-123_X');
        ok $r->{ok}, 'dns_challenge set over TLS, signed' or diag $r->{error};
        is_deeply [ @$r{qw(what name record value node_name)} ], [ 'set', 'edge.home.test', '_acme-challenge.edge.home.test', 'tok-123_X', 'node1.home.test' ], 'what the dns node answered'; is_deeply $r->{output}, ['published on node1'], 'and what hearth said there';
        like slurp("$d/audit-node1.log"), qr/^key=master from=127\.0\.0\.1 POST \/dns\/challenge ok \d+ms name=edge\.home\.test value=tok-123_X$/m, 'the dns node logged it';
        $r = $dc->dns_challenge('127.0.0.1', 'clear', 'edge.home.test');
        ok $r->{ok}, 'clear' or diag $r->{error}; is $r->{what}, 'clear';
        my $w = $dc->dns_answers('127.0.0.1');
        ok $w->{ok}, 'dns_answers: node1 publishes proofs' or diag $w->{error}; is $w->{base_domain}, 'home.test', '... for home.test'; is $w->{name}, 'node1.home.test', '... its name';
        is_deeply $w->{zones}, ['home.test', 'other.test'], '... and the zones it publishes proofs for (base_domain and features.dns.zones)';
        $r = $dc->dns_challenge('127.0.0.1', 'set', 'www.other.test', 'v');
        ok $r->{ok}, 'a name under another zone the dns node serves: taken' or diag $r->{error}; is $r->{record}, '_acme-challenge.www.other.test', '... the record';
        $r = $dc->dns_challenge('127.0.0.1', 'set', 'www.elsewhere.test', 'v');
        is $r->{error}, "127.0.0.1 refused the challenge: 'www.elsewhere.test' is not under a zone this node serves (home.test, other.test)", 'a name of a zone it does not serve: the dns node\'s refusal, one line';
        like(eval { $dc->dns_challenge('127.0.0.1', 'set', 'x.home.test'); 1 } ? '' : $@, qr/set needs a value/, 'checked before the wire');
        # the untrusted key: the same line as every other verb, with what to do
        my $dc2 = Hearth::Fleet::Client->new(%copts, key_file => "$d/keys/other.key", port => $ports[0], pins_file => "$d/state/nodes-dns.yml");
        $r = $dc2->dns_challenge('127.0.0.1', 'set', 'x.home.test', 'v');
        is $r->{error}, '127.0.0.1 refused: unknown key -- on 127.0.0.1: hearth fleet allow "<this node\'s line>" --from <this node\'s address>', 'refused: how to allow this node';
        $w = $dc2->dns_answers('127.0.0.1');
        is $w->{refused}, 'unknown key', 'dns_answers tells a refused key apart'; like $w->{error}, qr/refused: unknown key/, '... with the line';
        # node2 runs no dns feature
        my $dc3 = Hearth::Fleet::Client->new(%copts, port => $ports[1], pins_file => "$d/state/nodes-dns2.yml");
        $w = $dc3->dns_answers('127.0.0.1');
        ok $w->{no_dns}, 'dns_answers: node2 runs no dns feature'; is $w->{error}, '127.0.0.1: this node runs no dns feature: fleet.dns must name one that does', '... the line';
        $r = $dc3->dns_challenge('127.0.0.1', 'set', 'x.home.test', 'v');
        is $r->{error}, '127.0.0.1: this node runs no dns feature: fleet.dns must name one that does', 'and a challenge sent there says the same'; ok $r->{no_dns}, '... marked';
        ok !-e "$d/audit-node2.log" || slurp("$d/audit-node2.log") !~ /POST \/dns\/challenge ok/, 'nothing was published on node2';
    }
    # no master key here
    my $c8 = Hearth::Fleet::Client->new(%copts, key_file => "$d/keys/none.key", port => $ports[1]);
    is $c8->ask('127.0.0.1', 'status')->{error}, 'no master key on this node (sudo hearth fleet key makes one)', 'no key: says to make one';
    # the liveness probe the feature module uses: no chain check, the names it saw
    my $p = Hearth::Fleet::Client->probe('127.0.0.1', port => $ports[1], timeout => 3);
    is_deeply [ @$p{qw(up answers hearthd node)} ], [ 1, 1, $Hearth::VERSION, 'node2.home.test' ], 'probe: up, the version, the name' or diag explain $p;
    is_deeply $p->{names}, ['home.test', 'node2.home.test'], '... and the certificate\'s names';
    $p = Hearth::Fleet::Client->probe('127.0.0.1', port => $ports[2], timeout => 3);
    is_deeply [ @$p{qw(up answers)} ], [ 0, 0 ], 'probe: nothing there'; like $p->{error}, qr/^no listener on/, '... says so';
    kill 'TERM', $_ for @kids; waitpid $_, 0 for @kids; @kids = ();
}

# ---- the runs leave the loop free: one slow answer does not hold up the node's other askers --------------------------
# (the listener had answered one thing at a time: a master's status computing 3 s stalled a routed verb behind it)
{
    require Mojo::Promise; require Time::HiRes;
    $app->inline(0); $app->cache_seconds(0);
    my $log = "$d/runs.log";
    my $saved = $app->runner;
    $app->runner(sub (@c) {        # in a child: every run is a line in a file, and takes a second
        my $opt = ref $c[-1] eq 'HASH' ? pop @c : {};
        open my $fh, '>>', $log; print {$fh} "@c[1..$#c]\n"; close $fh;
        Time::HiRes::sleep(1);
        return (0, qq({"hearth":"$Hearth::VERSION","hostname":"node1","ok":true,"verb":"$c[2]"}\n), '') if $c[0] eq "$d/hearth";
        return (0, "slow verb\n", '');
    });
    my $t0 = Time::HiRes::time();
    my $body = JSON::PP->new->canonical->encode({ argv => ['mail', 'list'] });
    my @p = ($t->ua->get_p('/status' => signed($pk, 'GET', '/status')), $t->ua->get_p('/status' => signed($pk, 'GET', '/status')),
             $t->ua->get_p('/doctor' => signed($pk, 'GET', '/doctor')), $t->ua->post_p('/verb' => signed($pk, 'POST', '/verb', $body), $body));
    my @tx; Mojo::Promise->all(@p)->then(sub (@r) { @tx = map { $_->[0] } @r })->wait;
    my $took = Time::HiRes::time() - $t0;
    cmp_ok $took, '<', 2.5, "four requests, each a one-second run, answered together (took ${\ sprintf '%.1f', $took} s)";
    is_deeply [ map { $_->res->code } @tx ], [ 200, 200, 200, 200 ], 'all answered';
    is $tx[0]->res->json->{verb}, 'status', 'status is status'; is $tx[2]->res->json->{verb}, 'doctor', 'doctor is doctor';
    is $tx[3]->res->json->{out}, "slow verb\n", 'the verb\'s answer';
    my @runs = split /\n/, slurp($log);
    is scalar(grep { $_ eq '--json status' } @runs), 1, 'two status asks at the same moment: one run, both answered from it';
    is scalar(grep { $_ eq '--json doctor' } @runs), 1, 'the doctor ran beside it';
    is scalar(grep { /mail list/ } @runs), 1, 'and the verb';
    $app->runner($saved); $app->inline(1);
}

done_testing;
