# Two chat daemons, two processes, one database (the plan's 2.3: a post on one chat node wakes a waiter on another):
# each child runs Hearth::Chat::App on a port of its own with its own connections to a throwaway PostgreSQL; a long
# poll and a WebSocket held on node A are woken by a post made through node B, by PostgreSQL's NOTIFY alone (the
# fallback look is set to 30 s on both, so only the wake-up can answer within a second or two). Then node A loses its
# LISTEN connection (terminated in the database): it says so, and still delivers by looking once a second until it is
# back.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use IO::Socket::IP;
use MIME::Base64 qw(encode_base64 encode_base64url);
use Time::HiRes ();
use POSIX ();

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
use Pg;
my $pg = Pg::start(modules => [qw(identity chat)]) or plan skip_all => $Pg::why;
$ENV{MOJO_LOG_LEVEL} = 'warn';
$ENV{HEARTH_THEME_DIR} = "$pg->{dir}/no-theme";
require Mojo::UserAgent;
require Mojo::IOLoop;

my $dbh = $pg->{dbh};
my %acct = map { my ($id) = $dbh->selectrow_array('INSERT INTO identity.accounts (email) VALUES (?) RETURNING account_id', undef, "$_\@example.com"); ($_ => $id) } qw(ann bob);
sub free_port () { my $s = IO::Socket::IP->new(LocalHost => '127.0.0.1', LocalPort => 0, Listen => 1, ReuseAddr => 1) or die "no port: $@"; my $p = $s->sockport; close $s; return $p }
sub rnd ($n) { open my $fh, '<:raw', '/dev/urandom' or die; my $b; read $fh, $b, $n; return $b }
sub b64 ($b) { encode_base64($b, '') }

# a chat node: a child process with its own app, store and LISTEN connection
my @kids;
sub node ($port) {
    my $pid = fork // die "fork: $!";
    if ($pid) { push @kids, $pid; return $pid }
    $dbh->{InactiveDestroy} = 1;
    require Hearth::Chat::App; require Hearth::Chat::Store; require Mojo::Server::Daemon;
    {
        package FakeIds;
        sub api_token_resolve ($self, $raw) { my ($who) = $raw =~ /^(ann|bob)+$/ or return undef; return { account_id => $acct{$who}, email => "$who\@example.com", roles => ['user'], status => 'active', kind => 'session', scope => 'write', session_id => "s-$who" } }
        sub session { undef } sub touch_session { 1 } sub _audit { 1 } sub count_sessions { 1 }
    }
    my $app = Hearth::Chat::App->new;
    $app->log->level('fatal');
    $app->hearth({ base_domain => 'example.com', features => { chat => { enabled => 1, preview => 1, wake_fallback_seconds => 30 }, login => { enabled => 1 } } });
    $app->identity(bless {}, 'FakeIds');
    $app->store_for('chat', 'Hearth::Chat::Store', Hearth::Chat::Store->new(dbh => $pg->{connect}->()));
    $app->{live_connect} = sub { my $h = $pg->{connect}->(); $h->do(q{SET application_name = 'chat-live'}); $h };
    Mojo::Server::Daemon->new(app => $app, listen => ["http://127.0.0.1:$port"], silent => 1)->run;
    POSIX::_exit(0);
}
my ($pa, $pb) = (free_port(), free_port());
node($pa); node($pb);
my $ua = Mojo::UserAgent->new(request_timeout => 40, inactivity_timeout => 40);
sub up ($port) { for (1 .. 100) { my $r = eval { $ua->get("http://127.0.0.1:$port/healthz")->result }; return 1 if $r && $r->code == 200; Time::HiRes::sleep(0.1) } return 0 }
ok up($pa) && up($pb), 'two chat daemons answer';
my %H = map { my $w = $_; ($w => { Authorization => 'Bearer ' . ($w x 16) }) } qw(ann bob);
my $call = sub ($port, $method, $path, $who, $dev, $json = undef) {
    my $tx = $ua->build_tx($method => "http://127.0.0.1:$port/api$path" => { %{ $H{$who} }, (defined $dev ? ('X-Hearth-Device' => $dev) : ()) } => (defined $json ? (json => $json) : ()));
    return $ua->start($tx)->result;
};

# ann on node B, bob on node A
my $da = $call->($pb, POST => '/devices', 'ann', undef, { kind => 'cli', setup_epoch => 2 })->json->{device_id};
my $db = $call->($pa, POST => '/devices', 'bob', undef, { kind => 'cli', setup_epoch => 2 })->json->{device_id};
is $call->($pa, POST => '/keypackages', 'bob', $db, { key_packages => [ b64(rnd(279)) ], last_resort => b64(rnd(279)) })->code, 201;
my $gid = encode_base64url(rnd(16));
is $call->($pb, POST => '/conversations', 'ann', $da, { group_id => $gid, epoch => 1, devices => [$db], welcomes => [ { device_id => $db, body => b64(rnd(300)) } ] })->code, 201, 'ann starts a conversation through node B';
my $cur = $call->($pa, GET => '/changes', 'bob', $db)->json->{cursor};

# ---- the long poll on A, the post through B
my ($got, $t_answer);
my $wait = $ua->build_tx(GET => "http://127.0.0.1:$pa/api/wait?since=$cur&timeout=20" => { %{ $H{bob} }, 'X-Hearth-Device' => $db });
my $t0 = Time::HiRes::time;
$ua->start($wait => sub ($u, $tx) { $got = $tx->result->json; $t_answer = Time::HiRes::time; Mojo::IOLoop->stop });
my $t_post;
Mojo::IOLoop->timer(1 => sub {
    my $post = $ua->build_tx(POST => "http://127.0.0.1:$pb/api/conversations/$gid/messages" => { %{ $H{ann} }, 'X-Hearth-Device' => $da } => json => { epoch => 1, body => b64(rnd(200)), client_id => 'node-b-00001' });
    $t_post = Time::HiRes::time;
    $ua->start($post => sub { });
});
Mojo::IOLoop->timer(25 => sub { Mojo::IOLoop->stop });
Mojo::IOLoop->start;
is $got->{items}[0]{kind}, 'app', 'the waiter on node A has the message posted through node B';
ok defined $t_answer && $t_answer - $t_post < 1.5, sprintf('woken across nodes in %.2f s (the fallback look is 30 s)', ($t_answer // 99) - ($t_post // 0));
$cur = $got->{cursor};

# ---- a WebSocket on A, a post through B
my (@frames, $ws);
$ua->websocket("ws://127.0.0.1:$pa/api/live?since=$cur" => { %{ $H{bob} }, 'X-Hearth-Device' => $db } => sub ($u, $tx) {
    $ws = $tx;
    $tx->on(message => sub ($tx, $m) { push @frames, [ Time::HiRes::time, $m ]; Mojo::IOLoop->stop if $m =~ /"items"/ });
    Mojo::IOLoop->timer(0.5 => sub {
        $t_post = Time::HiRes::time;
        $ua->start($ua->build_tx(POST => "http://127.0.0.1:$pb/api/conversations/$gid/messages" => { %{ $H{ann} }, 'X-Hearth-Device' => $da } => json => { epoch => 1, body => b64(rnd(200)), client_id => 'node-b-00002' }) => sub { });
    });
});
Mojo::IOLoop->timer(25 => sub { Mojo::IOLoop->stop });
Mojo::IOLoop->start;
my ($items) = grep { $_->[1] =~ /"items"/ } @frames;
ok $items, 'the socket on node A was pushed the message posted through node B';
ok $items && $items->[0] - $t_post < 1.5, sprintf('in %.2f s', $items ? $items->[0] - $t_post : 99);
like $frames[0][1], qr/"type":"hello"/, 'after its hello';
my ($health) = $ua->get("http://127.0.0.1:$pa/healthz")->result->json;
is $health->{live}, 'listening', 'node A: listening'; is $health->{sockets}, 1, 'one socket held';

# ---- node A's LISTEN connection killed in the database: down, and it still delivers by looking once a second
my ($killed) = $dbh->selectrow_array(q{SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE application_name = 'chat-live'});
ok $killed >= 1, "the LISTEN connections terminated in the database ($killed)";
Time::HiRes::sleep(0.5);
is $ua->get("http://127.0.0.1:$pa/healthz")->result->json->{live}, 'down', 'node A says its live connection is down';
@frames = ();
Mojo::IOLoop->timer(1 => sub {
    $t_post = Time::HiRes::time;
    $ua->start($ua->build_tx(POST => "http://127.0.0.1:$pb/api/conversations/$gid/messages" => { %{ $H{ann} }, 'X-Hearth-Device' => $da } => json => { epoch => 1, body => b64(rnd(200)), client_id => 'node-b-00003' }) => sub { });
});
Mojo::IOLoop->timer(20 => sub { Mojo::IOLoop->stop });
Mojo::IOLoop->start;
($items) = grep { $_->[1] =~ /"items"/ } @frames;
ok $items, 'with its LISTEN connection gone, node A still delivers';
ok $items && $items->[0] - $t_post < 3, sprintf('within seconds (%.2f s): it looks once a second until it reconnects', $items ? $items->[0] - $t_post : 99);
Time::HiRes::sleep(5.5);
is $ua->get("http://127.0.0.1:$pa/healthz")->result->json->{live}, 'listening', 'and reconnects by itself';
$ws->finish if $ws;

kill 'TERM', @kids;
waitpid $_, 0 for @kids;
$pg->{stop}->();
done_testing;
