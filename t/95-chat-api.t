# Hearth Chat's relay over HTTP, end to end in one process: the API app (Test::Mojo) relays /api/v1/chat/... with the
# token and X-Hearth-Device to the chat daemon (Hearth::Chat::App, on the loopback) whose store is a throwaway
# PostgreSQL with the identity and chat schemas. Checked: the preview gate (503 until features.chat.preview, the page
# says "Coming end of Q1 2027 or before" either way), devices and X-Hearth-Device (missing 400, another account's 403,
# removed 403), key packages, a conversation made, messages both ways, the 409 of a stale commit with the epoch now,
# a removed device's last fetch, chat-wait (an empty page after the timeout; woken by a post), acks, bad base64 and
# ids refused, the read token refused on a write -- and that no chat ability is an MCP tool. Bodies here are random
# bytes standing in for ciphertext (hearth-chat-core makes the real ones: its own tests and the sandbox proof), plus a
# canary that must never reach a log line of either daemon.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use IO::Socket::IP;
use MIME::Base64 qw(encode_base64 encode_base64url);
use Time::HiRes ();
use Hearth;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
use Pg;
my $pg = Pg::start(modules => [qw(identity chat)]) or plan skip_all => $Pg::why;
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{MOJO_LOG_LEVEL} = 'info';
$ENV{HEARTH_THEME_DIR} = "$pg->{dir}/no-theme";
require Hearth::API::App;
require Hearth::API::Relay;
require Hearth::API::MCP;
require Hearth::Chat::App;
require Hearth::Chat::Store;
require Mojo::IOLoop;
require Mojo::Server::Daemon;

my $dbh = $pg->{dbh};
my $mk = sub ($email) { my ($id) = $dbh->selectrow_array('INSERT INTO identity.accounts (email) VALUES (?) RETURNING account_id', undef, $email); $id };
my %acct = map { $_ => $mk->("$_\@example.com") } qw(ann bob cat);
{
    package FakeIds;
    # sign-in tokens of ann, bob, cat (write), a read token of ann; no sessions (the apps ask for one first)
    sub new ($class, $acct) {
        my %t;
        for my $who (keys %$acct) { $t{ $who x 16 } = { account_id => $acct->{$who}, email => "$who\@example.com", roles => ['user'], status => 'active', kind => 'session', scope => 'write', session_id => "s-$who" } }
        $t{ 'r' x 48 } = { %{ $t{ 'ann' x 16 } }, kind => 'personal', scope => 'read', session_id => undef };
        return bless { t => \%t }, $class;
    }
    sub api_token_resolve ($self, $raw) { my $t = $self->{t}{$raw} or return undef; return { %$t } }
    sub session ($self, $id) { return undef }
    sub touch_session ($self, $id) { 1 }
    sub _audit ($self, @) { 1 }
    sub count_sessions ($self) { 1 }
}
my $ids = FakeIds->new(\%acct);
my %tok = map { $_ => 'Bearer ' . ($_ x 16) } keys %acct;

# the chat daemon on the loopback, its log kept
sub free_port () { my $s = IO::Socket::IP->new(LocalHost => '127.0.0.1', LocalPort => 0, Listen => 1, ReuseAddr => 1) or die "no port: $@"; my $p = $s->sockport; close $s; return $p }
my $port = free_port();
my $chat = Hearth::Chat::App->new;
my $cfg = { base_domain => 'example.com', features => { chat => { enabled => 1, preview => 0, epoch_lag => 2 }, api => {}, identity => {}, web => {}, login => { enabled => 1 } } };
$chat->hearth($cfg);
$chat->identity($ids);
$chat->store_for('chat', 'Hearth::Chat::Store', Hearth::Chat::Store->new(dbh => $dbh));
my @log;
$chat->log->unsubscribe('message')->on(message => sub ($log, $level, @lines) { push @log, "chat $level: @lines" });
my $chat_server = Mojo::Server::Daemon->new(app => $chat, listen => ["http://127.0.0.1:$port"], silent => 1)->start;

# the API app relaying to it
my $t = Test::Mojo->new('Hearth::API::App');
$t->ua->ioloop(Mojo::IOLoop->singleton); $t->ua->server->ioloop(Mojo::IOLoop->singleton);
my $api = $t->app;
$api->hearth($cfg);
$api->identity($ids);
$api->log->unsubscribe('message')->on(message => sub ($log, $level, @lines) { push @log, "api $level: @lines" });
$api->relay(Hearth::API::Relay->new(app => $api, scheme => 'http', port => $port, nodes_for => sub ($f) { $f eq 'chat' ? [ { address => '127.0.0.1', name => 'node-a' } ] : [] }));

my $canary = 'HEARTH-PLAINTEXT-CANARY-' . join('', map { ('a' .. 'z')[rand 26] } 1 .. 12);
sub rnd ($n) { open my $fh, '<:raw', '/dev/urandom' or die; my $b; read $fh, $b, $n; return $b }
sub b64 ($b) { encode_base64($b, '') }
sub H ($who, $dev = undef) { return { Authorization => $tok{$who}, (defined $dev ? ('X-Hearth-Device' => $dev) : ()) } }

# ---- the gate: preview off
$t->get_ok('/api/v1/chat/devices' => H('ann'))->status_is(503)->json_is('/error' => 'chat is not open on this realm yet');
$cfg->{features}{chat}{preview} = 1;

# ---- devices
$t->post_ok('/api/v1/chat/devices' => H('ann') => json => { label => 'terminal', kind => 'cli', setup_epoch => 1 })->status_is(201)->json_like('/device_id' => qr/^[A-Za-z0-9_-]{22}$/);
my $a1 = $t->tx->res->json->{device_id};
$t->post_ok('/api/v1/chat/devices' => H('bob') => json => { label => 'phone', kind => 'android', setup_epoch => 1 })->status_is(201);
my $b1 = $t->tx->res->json->{device_id};
$t->post_ok('/api/v1/chat/devices' => H('cat') => json => { kind => 'web', setup_epoch => 1 })->status_is(201);
my $c1 = $t->tx->res->json->{device_id};
$t->post_ok('/api/v1/chat/devices' => { Authorization => 'Bearer ' . ('r' x 48) } => json => { kind => 'cli' })->status_is(403, 'a read token may not register a device');
$t->get_ok('/api/v1/chat/devices' => H('ann', $a1))->status_is(200)->json_is('/devices/0/device_id' => $a1)->json_is('/devices/0/current' => 1);
$t->get_ok('/api/v1/chat/keypackages' => H('ann'))->status_is(400, 'no X-Hearth-Device')->json_like('/error' => qr/X-Hearth-Device/);
$t->get_ok('/api/v1/chat/keypackages' => H('ann', $b1))->status_is(403, 'bob\'s device is not ann\'s')->json_is('/error' => 'X-Hearth-Device names no device of yours');

# ---- key packages (random bytes standing in for MLS key packages)
for ([ bob => $b1 ], [ cat => $c1 ], [ ann => $a1 ]) {
    my ($who, $d) = @$_;
    $t->post_ok('/api/v1/chat/keypackages' => H($who, $d) => json => { key_packages => [ map { b64(rnd(279)) } 1 .. 3 ], last_resort => b64(rnd(279)) })->status_is(201)->json_is('/count' => 3)->json_is('/last_resort' => 1);
}
$t->post_ok('/api/v1/chat/keypackages' => H('bob', $b1) => json => { key_packages => ['not base64!'] })->status_is(400)->json_is('/error' => 'a key package is not base64');
$t->post_ok('/api/v1/chat/keypackages/claim' => H('ann', $a1) => json => { addresses => [ 'bob@example.com', 'nobody@example.com' ] })->status_is(200)
  ->json_is('/key_packages/0/device_id' => $b1)->json_is('/missing/0' => 'nobody@example.com');
$t->get_ok('/api/v1/chat/keypackages' => H('bob', $b1))->json_is('/count' => 2, 'one handed out');

# ---- a conversation: ann and bob
my $gid = encode_base64url(rnd(16));
$t->post_ok('/api/v1/chat/conversations' => H('ann', $a1) => json => { group_id => $gid, epoch => 1, devices => [$b1], welcomes => [ { device_id => $b1, body => b64(rnd(600)) } ] })
  ->status_is(201)->json_is('/group_id' => $gid)->json_is('/epoch' => 1)->json_like('/seq' => qr/^c1\.\d+$/);
$t->post_ok('/api/v1/chat/conversations' => H('ann', $a1) => json => { group_id => 'short', epoch => 1, devices => [$b1], welcomes => [] })->status_is(400);
$t->get_ok("/api/v1/chat/conversations/$gid" => H('bob', $b1))->status_is(200)->json_is('/epoch' => 1)->json_is('/members/0/address' => 'ann@example.com');
$t->get_ok("/api/v1/chat/conversations/$gid" => H('cat', $c1))->status_is(404, 'not cat\'s');
$t->get_ok('/api/v1/chat/changes' => H('bob', $b1))->status_is(200)->json_is('/items/0/kind' => 'welcome')->json_is('/items/0/group_id' => $gid)->json_is('/more' => 0);
my $bob_cursor = $t->tx->res->json->{cursor};

# messages both ways; the canary rides inside a body (as a client never would: the real ones are ciphertext) to prove the
# daemons never write a body into a log line
my $secret = "padding-$canary-padding" . rnd(200);
$t->post_ok("/api/v1/chat/conversations/$gid/messages" => H('ann', $a1) => json => { epoch => 1, body => b64($secret), client_id => 'cid-ann-0001' })->status_is(201)->json_like('/seq' => qr/^c1\.\d+$/);
my $seq1 = $t->tx->res->json->{seq};
$t->post_ok("/api/v1/chat/conversations/$gid/messages" => H('ann', $a1) => json => { epoch => 1, body => b64($secret), client_id => 'cid-ann-0001' })->status_is(200)->json_is('/seq' => $seq1)->json_is('/duplicate' => 1);
$t->post_ok("/api/v1/chat/conversations/$gid/messages" => H('bob', $b1) => json => { epoch => 1, body => b64(rnd(256)), client_id => 'cid-bob-0001' })->status_is(201);
$t->post_ok("/api/v1/chat/conversations/$gid/messages" => H('cat', $c1) => json => { epoch => 1, body => b64(rnd(256)), client_id => 'cid-cat-0001' })->status_is(404, 'cat may not post into it');
$t->get_ok("/api/v1/chat/changes?since=$bob_cursor" => H('bob', $b1))->status_is(200)->json_is('/items/0/kind' => 'app')->json_is('/items/0/seq' => $seq1)
  ->json_is('/items/0/sender_device' => $a1)->json_is('/items/0/body' => b64($secret), 'the bytes as posted')->json_is('/items/1' => undef, 'not bob\'s own');
$bob_cursor = $t->tx->res->json->{cursor};
$t->get_ok('/api/v1/chat/changes' => H('ann', $a1))->json_is('/items/0/sender_device' => $b1, 'ann gets bob\'s');
$t->get_ok('/api/v1/chat/changes?since=nonsense' => H('ann', $a1))->status_is(400);

# ---- commits: bob adds cat; ann's commit at the old epoch is refused 409 with the epoch now
$t->post_ok('/api/v1/chat/keypackages/claim' => H('bob', $b1) => json => { addresses => ['cat@example.com'] })->status_is(200);
$t->post_ok("/api/v1/chat/conversations/$gid/commits" => H('bob', $b1) => json => { epoch => 1, body => b64(rnd(700)), added_devices => [$c1], welcomes => [ { device_id => $c1, body => b64(rnd(800)) } ] })
  ->status_is(201)->json_is('/epoch' => 2);
$t->post_ok("/api/v1/chat/conversations/$gid/commits" => H('ann', $a1) => json => { epoch => 1, body => b64(rnd(700)), removed_devices => [$b1] })
  ->status_is(409)->json_is('/error' => 'the conversation moved on')->json_is('/epoch' => 2);
$t->get_ok('/api/v1/chat/changes' => H('cat', $c1))->json_is('/items/0/kind' => 'welcome')->json_is('/items/1' => undef, 'cat: her Welcome only');
# ann retries at epoch 2 and removes bob; bob gets that commit and nothing after it
$t->post_ok("/api/v1/chat/conversations/$gid/commits" => H('ann', $a1) => json => { epoch => 2, body => b64(rnd(700)), removed_devices => [$b1] })->status_is(201)->json_is('/epoch' => 3);
my $rm = $t->tx->res->json->{seq};
$t->post_ok("/api/v1/chat/conversations/$gid/messages" => H('ann', $a1) => json => { epoch => 3, body => b64(rnd(256)), client_id => 'cid-ann-0002' })->status_is(201);
$t->get_ok("/api/v1/chat/changes?since=$bob_cursor" => H('bob', $b1))->json_is('/items/0/kind' => 'commit')->json_is('/items/0/seq' => $rm)
  ->json_is('/items/0/removed_devices/0' => $b1)->json_is('/items/1' => undef, 'nothing past bob\'s removal');
$t->post_ok("/api/v1/chat/conversations/$gid/messages" => H('bob', $b1) => json => { epoch => 3, body => b64(rnd(256)), client_id => 'cid-bob-0002' })->status_is(404, 'bob may not post any more');

# ---- the long poll: nothing for a second, then an empty page with the same cursor; and woken by a post
$t->get_ok('/api/v1/chat/changes' => H('cat', $c1));
my $cc = $t->tx->res->json->{cursor};
my $t0 = Time::HiRes::time;
$t->get_ok("/api/v1/chat/wait?since=$cc&timeout=1" => H('cat', $c1))->status_is(200)->json_is('/items' => [])->json_is('/cursor' => $cc);
ok Time::HiRes::time - $t0 >= 0.9, 'it waited';
Mojo::IOLoop->timer(0.3 => sub { $chat->store->send_message($chat->store->device_for($acct{ann}, $a1), MIME::Base64::decode_base64url($gid), epoch => 3, body => rnd(256), client_id => 'cid-ann-0003') });
$t0 = Time::HiRes::time;
$t->get_ok("/api/v1/chat/wait?since=$cc&timeout=10" => H('cat', $c1))->status_is(200)->json_is('/items/0/kind' => 'app');
ok Time::HiRes::time - $t0 < 5, 'woken by the post, not by the timeout';
my $cat_cursor = $t->tx->res->json->{cursor};

# ---- ack
$t->post_ok('/api/v1/chat/ack' => H('cat', $c1) => json => { cursor => $cat_cursor })->status_is(200)->json_is('/acked' => $cat_cursor);
$t->post_ok('/api/v1/chat/ack' => H('cat', $c1) => json => { cursor => 'c1.99999999' })->status_is(400);

# ---- removing a device
$t->delete_ok("/api/v1/chat/devices/$c1" => H('cat'))->status_is(200)->json_like('/revoked_at' => qr/^\d{4}-/);
$t->get_ok('/api/v1/chat/changes' => H('cat', $c1))->status_is(403)->json_is('/error' => 'this device was removed from the account');

# ---- not MCP: no chat ability is a tool for any token
my @tools = Hearth::API::MCP::tools_for($api, { scope => 'write', kind => 'session', roles => ['user'] });
ok scalar(@tools) > 20, 'the MCP tools of a write token';
is_deeply [ grep { $_->{id} =~ /^chat-/ } @tools ], [], 'none of them is a chat ability';

# ---- the logs: every relayed call is one line (method, path, status); never a body, never the canary
ok((grep { /relay chat -> 127\.0\.0\.1 POST \/api\/conversations\/\S+\/messages 201/ } @log), 'the relay\'s journal line');
is_deeply [ grep { /\Q$canary\E/ || index($_, b64($secret)) >= 0 } @log ], [], 'no log line holds the canary or a body';
my $dumped = join "\n", map { join "\x1f", map { $_ // '' } @$_ } @{ $dbh->selectall_arrayref("SELECT seq, kind, encode(group_id, 'hex'), sender_device, client_id, array_to_string(added_devices, ','), array_to_string(removed_devices, ',') FROM chat.messages") };
unlike $dumped, qr/\Q$canary\E/, 'the store copies nothing of a body into another column';

$pg->{stop}->();
done_testing;
