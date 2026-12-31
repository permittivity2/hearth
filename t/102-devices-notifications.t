# Devices and notifications (identity 029; docs/notifications.md), on a throwaway PostgreSQL: the registry of kinds (what
# notify refuses), Hearth::Identity::Devices (register, the person's name kept, the limit, rename, remove revokes the
# device's sessions and tokens), Hearth::Notifications (the fan-out at write time, the per-device seq, a later device gets no
# old ones, check/get/ack, the purge), the store's links (a sign-in's session, an app's tokens and their refresh), the API
# (the sign-in's `device`, the devices abilities, notifications-check with the cursor, the ETag's 304 and the long poll,
# get, ack -- another device's is 404 --, device-register tying a personal token, device-remove ending it, the admin
# abilities) and the root verbs (`hearth account devices|notifications`, the minute's purge).
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use File::Temp qw(tempdir);
use JSON::PP ();
use Time::HiRes ();
use Hearth::Util qw(slurp spew_atomic);

plan skip_all => 'Mojolicious is not installed' unless eval { require Test::Mojo; 1 };
require Pg; no warnings 'once';
my $pg = Pg::start();
plan skip_all => $Pg::why unless $pg;
$ENV{MOJO_REVERSE_PROXY} = 1;
my $dbh = $pg->{dbh};
require Hearth::Identity::Store; require Hearth::Identity::Password; require Hearth::API::App;
require Hearth::Identity::Devices; require Hearth::Notifications; require Hearth::Notifications::Kinds;
my $store = Hearth::Identity::Store->new(dbh => $dbh);
my $pw = 'a long test password';
my $mk = sub ($name, @roles) { return $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user', @roles]) };
my ($ann, $bob, $root) = ($mk->('ann'), $mk->('bob'), $mk->('root', 'admin'));
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/') ON CONFLICT DO NOTHING");
my $n = sub ($sql, @b) { my ($v) = $dbh->selectrow_array($sql, undef, @b); return $v // 0 };
my @U = ('3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d', '0b9f8e7d-6c5b-4a39-8281-706f5e4d3c2b', 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', '11111111-2222-4333-8444-555555555555');

# ---- the kinds
{
    is_deeply [ Hearth::Notifications::Kinds::names() ], [qw(chat device-control mail security system)], 'five kinds';
    my $ck = sub ($k, $p) { my $t = eval { Hearth::Notifications::Kinds::check($k, $p) }; return $t // "ERR: $@" };
    like $ck->('nope', {}), qr/^ERR: no such kind of notification: 'nope'/, 'an unknown kind is refused';
    like $ck->('chat', { text => 'hello' }), qr/^ERR: a chat notification takes no field 'text'/, 'a chat notification carries no content';
    like $ck->('security', {}), qr/^ERR: a security notification needs event/, 'a required field';
    like $ck->('device-control', { action => 'explode' }), qr/^ERR: action is one of lock, unlock/, 'an action outside the list';
    like $ck->('mail', { count => 'many' }), qr/^ERR: count is a number/, 'a number';
    like $ck->('mail', { uids => [ { a => 1 } ] }), qr/^ERR: uids is a list of plain values/, 'a list of plain values';
    like $ck->('system', { body => 'x' x 5000 }), qr/^ERR: the payload is \d+ bytes of JSON; 4096 at most/, 'over 4 KB';
    like $ck->('system', { body => "\x{e9}" x 2050 }), qr/^ERR: the payload is \d+ bytes/, 'counted in UTF-8 bytes, not characters';
    is $ck->('mail', { count => '3', mailbox => 'INBOX' }), '{"count":3,"mailbox":"INBOX"}', 'canonical JSON, a number made a number';
    my $p = { count => '3' }; $ck->('mail', $p); is $p->{count}, '3', 'the caller\'s payload is left alone';
    is Hearth::Notifications::Kinds::summary('mail', { count => 2 }), '2 new messages in INBOX', 'a summary';
    is length(Hearth::Notifications::Kinds::summary('system', { title => 'y' x 500 })), 140, 'a summary is one short line';
    ok Hearth::Notifications::Kinds::needs_ack('security') && !Hearth::Notifications::Kinds::needs_ack('mail'), 'security is acknowledged, mail is not';
}

# ---- devices
{
    ok Hearth::Identity::Devices::ready($store), 'identity 029 is there';
    ok $store->devices_col, 'the store sees the token columns';
    my $d = Hearth::Identity::Devices::register($store, $ann, uuid => uc $U[0], name => 'Pixel 9', kind => 'android', addr => '192.0.2.10');
    is $d->{uuid}, $U[0], 'the uuid stored lower-case'; is $d->{name}, 'Pixel 9'; ok $d->{new}, 'new';
    Hearth::Identity::Devices::set_name($store, $ann, $U[0], 'Work phone');
    my $again = Hearth::Identity::Devices::register($store, $ann, uuid => $U[0], name => 'Pixel 9', kind => 'android');
    is $again->{name}, 'Work phone', 'the person\'s name is kept: the client only suggests one'; ok !$again->{new}, 'not new';
    is $again->{device_id}, $d->{device_id}, 'the same device';
    my $bobs = Hearth::Identity::Devices::register($store, $bob, uuid => $U[0], kind => 'cli');
    isnt $bobs->{device_id}, $d->{device_id}, 'the same uuid on another account is another device';
    is $bobs->{name}, 'a terminal', 'a word for the kind when none was given';
    eval { Hearth::Identity::Devices::register($store, $ann, uuid => 'not-a-uuid') }; like $@, qr/device\.uuid must be a UUID/, 'a bad uuid';
    eval { Hearth::Identity::Devices::register($store, $ann, uuid => $U[1], kind => 'toaster') }; like $@, qr/device\.kind is one of cli, android, ios, web, other/, 'a bad kind';
    is scalar(Hearth::Identity::Devices::list($store, $ann)), 1, 'ann has one device';
    is $n->("SELECT count(*) FROM identity.audit WHERE account_id = ? AND event = 'device.registered'", $ann), 1, 'registered once in the audit';
    # the limit
    local $Hearth::Identity::Devices::MAX_DEVICES = 2;
    Hearth::Identity::Devices::register($store, $bob, uuid => $U[1], kind => 'cli');
    eval { Hearth::Identity::Devices::register($store, $bob, uuid => $U[2], kind => 'cli') }; like $@, qr/has 2 devices already/, 'past the limit: refused';
    Hearth::Identity::Devices::remove($store, $bob, $U[1]);
    ok Hearth::Identity::Devices::register($store, $bob, uuid => $U[2], kind => 'cli'), 'a removed one makes room';
    eval { Hearth::Identity::Devices::register($store, $bob, uuid => $U[1], kind => 'cli') }; like $@, qr/devices already/, 'bringing a removed one back counts too';
}

# ---- notifications: the fan-out, the seq, check/get/ack
{
    my ($d1) = Hearth::Identity::Devices::get($store, $ann, $U[0]);
    my $d2 = Hearth::Identity::Devices::register($store, $ann, uuid => $U[1], kind => 'cli', name => 'laptop');
    my $r = Hearth::Notifications::notify($store, $ann, kind => 'system', payload => { title => 'hello' });
    is $r->{devices}, 2, 'every live device of the account'; like $r->{uuid}, qr/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, 'a v4 uuid';
    my $r2 = Hearth::Notifications::notify($store, $ann, kind => 'mail', payload => { count => 1 }, device => $U[1]);
    is $r2->{devices}, 1, 'one device by its uuid';
    my $r3 = Hearth::Notifications::notify($store, $ann, kind => 'mail', payload => { count => 2 }, device => $d1->{device_id});
    is $r3->{devices}, 1, 'one device by its id';
    eval { Hearth::Notifications::notify($store, $ann, kind => 'mail', device => $U[3]) }; like $@, qr/^no such device of the account/, 'a device the account has not';
    eval { Hearth::Notifications::notify($store, $ann, kind => 'mail', device => (Hearth::Identity::Devices::get($store, $bob, $U[0]))->{device_id}) }; like $@, qr/^no such device/, 'another account\'s device, by id';
    my $late = Hearth::Identity::Devices::register($store, $ann, uuid => $U[3], kind => 'web');
    my $c1 = Hearth::Notifications::check($store, $d1->{device_id});
    is_deeply [ map { $_->{seq} } @{ $c1->{items} } ], [1, 2], 'device 1: seq 1 and 2, in order'; is $c1->{cursor}, '2', 'the cursor';
    my $c2 = Hearth::Notifications::check($store, $d2->{device_id});
    is_deeply [ map { $_->{kind} } @{ $c2->{items} } ], [qw(system mail)], 'device 2: its own two';
    is_deeply Hearth::Notifications::check($store, $late->{device_id})->{items}, [], 'a device registered later gets no old ones';
    is_deeply Hearth::Notifications::check($store, $d1->{device_id}, after => 2)->{items}, [], 'nothing after the cursor';
    is Hearth::Notifications::check($store, $d1->{device_id}, after => 2)->{cursor}, '2', 'and the same cursor';
    my $lim = Hearth::Notifications::check($store, $d1->{device_id}, limit => 1);
    is scalar @{ $lim->{items} }, 1, 'a limit'; ok $lim->{more}, 'more'; is $lim->{cursor}, '1', 'the cursor at the last one given';
    ok $n->('SELECT count(*) FROM identity.notifications WHERE device_id = ? AND delivered_at IS NOT NULL', $d1->{device_id}) == 2, 'delivered stamped';
    my $g = Hearth::Notifications::get($store, $d2->{device_id}, $r->{uuid});
    is_deeply $g->{payload}, { title => 'hello' }, 'get: the payload';
    ok !Hearth::Notifications::get($store, $late->{device_id}, $r->{uuid}), 'not for another device';
    my $a = Hearth::Notifications::ack($store, $d2->{device_id}, $r->{uuid});
    ok $a->{acked_at}, 'acked'; my $first = $a->{acked_at};
    is Hearth::Notifications::ack($store, $d2->{device_id}, $r->{uuid})->{acked_at}, $first, 'idempotent: the first stamp stays';
    ok !Hearth::Notifications::ack($store, $late->{device_id}, $r->{uuid}), 'one device never acks another\'s';
    is Hearth::Notifications::notify($store, $root, kind => 'system')->{devices}, 0, 'an account without devices: nothing stored';
    # a removed device: no more notifications, its rows stay until purged
    Hearth::Identity::Devices::remove($store, $ann, $U[3]);
    is Hearth::Notifications::notify($store, $ann, kind => 'system')->{devices}, 2, 'a removed device is left out of a fan-out';
    # inside the caller's transaction
    $dbh->begin_work; Hearth::Notifications::notify($store, $ann, kind => 'system', device => $U[1]); $dbh->rollback;
    is $n->('SELECT count(*) FROM identity.notifications WHERE device_id = ?', $d2->{device_id}), 3, 'a caller\'s rollback takes it back';
    # the purge
    $dbh->do("UPDATE identity.notifications SET expires_at = now() - interval '1 second' WHERE device_id = ? AND seq = 1", undef, $d1->{device_id});
    $dbh->do("UPDATE identity.devices SET revoked_at = now() - interval '91 days' WHERE device_uuid = ? AND account_id = ?", undef, $U[3], $ann);
    is_deeply Hearth::Notifications::purge($store), { notifications => 1, devices => 1 }, 'the purge: the expired one and the long-removed device';
    is_deeply [ map { $_->{seq} } @{ Hearth::Notifications::check($store, $d1->{device_id})->{items} } ], [2, 3], 'the expired one is gone, the seq goes on';
}

# ---- the store's links: a sign-in's session, a personal token, an app's tokens and their refresh
{
    my $d = Hearth::Identity::Devices::get($store, $ann, $U[0]);
    my $in = $store->api_session({ account_id => $ann, email => 'ann@example.com' }, ip => '192.0.2.1', ua => 'test', device_id => $d->{device_id});
    is $store->api_token_resolve($in->{token})->{device_id}, $d->{device_id}, 'a sign-in token carries its session\'s device';
    my $plain = $store->api_session({ account_id => $ann, email => 'ann@example.com' }, ip => '192.0.2.1', ua => 'test');
    is $store->api_token_resolve($plain->{token})->{device_id}, undef, 'none without one';
    $store->register_oauth_app(client_id => 'app_phone', name => 'Phone', redirect_uris => ['com.example.app:/cb'], registered_by => '192.0.2.50');
    $store->grant_consent($ann, 'app_phone', 'read write offline_access');
    my $app = $store->issue_app_tokens(account_id => $ann, client_id => 'app_phone', scope => 'read write offline_access', device_id => $d->{device_id});
    is $store->api_token_resolve($app->{token})->{device_id}, $d->{device_id}, 'an app\'s token carries its device';
    my $next = $store->app_refresh($app->{refresh_token}, 'app_phone');
    is $store->api_token_resolve($next->{token})->{device_id}, $d->{device_id}, 'and its refresh keeps it';
    my $r = Hearth::Identity::Devices::remove($store, $ann, $U[0]);
    ok $r->{sessions} >= 1 && $r->{tokens} >= 2, "removing it: $r->{sessions} session(s) ended, $r->{tokens} token(s) deleted";
    ok !$store->api_token_resolve($in->{token}), 'the sign-in token is gone'; ok !$store->api_token_resolve($next->{token}), 'the app\'s token is gone';
    ok !$store->app_refresh($next->{refresh_token}, 'app_phone'), 'and its refresh token';
    ok $store->api_token_resolve($plain->{token}), 'a session of no device is untouched';
    is $n->("SELECT count(*) FROM identity.audit WHERE account_id = ? AND event = 'device.removed'", $ann), 2, 'audited';
    my $back = Hearth::Identity::Devices::register($store, $ann, uuid => $U[0], kind => 'android');
    ok !defined $back->{revoked_at} && $back->{returned}, 'signing in again brings it back';
}

# ---- the OAuth token exchange: device_uuid, device_name, device_kind beside the code
{
    require Hearth::Login::App; require Digest::SHA; require Mojo::Util;
    my $L = Test::Mojo->new('Hearth::Login::App');
    $L->app->hearth({ base_domain => 'example.com', features => { login => {}, api => {}, identity => {}, web => {} } });
    $L->app->store($store);
    my $V = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    my $CH = Mojo::Util::b64_encode(Digest::SHA::sha256($V), '') =~ tr{+/}{-_}r =~ s/=+\z//r;
    my $sid = $store->create_session(session_id => Hearth::Util::random_token(48, 'alnum'), account_id => $bob, days => 1, client => '192.0.2.1');
    my $mkcode = sub { my $c = Hearth::Util::random_token(40, 'alnum'); $store->create_oauth_code(code => $c, client_id => 'app_phone', session_id => $sid, account_id => $bob, redirect_uri => 'com.example.app:/cb', minutes => 5, code_challenge => $CH, scope => 'read write offline_access'); $c };
    $store->grant_consent($bob, 'app_phone', 'read write offline_access');
    my %tok = (grant_type => 'authorization_code', client_id => 'app_phone', redirect_uri => 'com.example.app:/cb', code_verifier => $V);
    my $PH = '0decaf00-5555-4666-8777-888888888888';
    $L->post_ok('/oauth/token' => form => { %tok, code => $mkcode->(), device_uuid => 'nope' })->status_is(400)->json_is('/error' => 'invalid_request')->json_like('/error_description' => qr/device_uuid must be a UUID/, 'a bad device: refused');
    $L->post_ok('/oauth/token' => form => { %tok, code => $mkcode->(), device_uuid => $PH, device_name => 'Bob\'s iPhone', device_kind => 'ios' })->status_is(200)->json_has('/access_token');
    my $at = $L->tx->res->json->{access_token};
    my $dev = Hearth::Identity::Devices::get($store, $bob, $PH);
    is $dev->{name}, 'Bob\'s iPhone', 'the app\'s device is made'; is $dev->{kind}, 'ios';
    is $store->api_token_resolve($at)->{device_id}, $dev->{device_id}, 'its token belongs to it';
    $L->post_ok('/oauth/token' => form => { %tok, code => $mkcode->() })->status_is(200, 'no device: as before');
    is $store->api_token_resolve($L->tx->res->json->{access_token})->{device_id}, undef, 'a token of no device';
    Hearth::Identity::Devices::remove($store, $bob, $PH);
    ok !$store->api_token_resolve($at), 'removing the device ends the app\'s token';
}

# ---- the API
my $t = Test::Mojo->new('Hearth::API::App');
$t->app->hearth({ base_domain => 'example.com', features => { api => {}, login => { admin_second_factor => JSON::PP::false }, identity => {}, web => {} } });
$t->app->identity($store);
my $H = sub ($tok) { return { Authorization => "Bearer $tok" } };
my $CAT = $mk->('cat');
my $DEV = 'c0ffee00-1234-4abc-8def-0123456789ab';
$t->post_ok('/api/v1/auth/login' => json => { email => 'cat@example.com', password => $pw, device => { uuid => $DEV, name => 'cat-laptop', kind => 'cli' } })->status_is(200)
  ->json_is('/device/uuid' => $DEV)->json_is('/device/name' => 'cat-laptop')->json_is('/device/kind' => 'cli')->json_is('/device/current' => JSON::PP::true);
my $tok = $t->tx->res->json->{token};
$t->post_ok('/api/v1/auth/login' => json => { email => 'cat@example.com', password => $pw, device => { uuid => 'nope' } })->status_is(400)->json_like('/error' => qr/device\.uuid must be a UUID/, 'a bad device: 400 before anything');
$t->post_ok('/api/v1/auth/login' => json => { email => 'cat@example.com', password => 'wrong password!!', device => { uuid => $DEV } })->status_is(401, 'a wrong password registers nothing');
$t->post_ok('/api/v1/auth/login' => json => { email => 'cat@example.com', password => $pw })->status_is(200)->json_hasnt('/device', 'no device asked: none in the answer');
my $plain = $t->tx->res->json->{token};
{
    local $Hearth::Identity::Devices::MAX_DEVICES = 1;
    $t->post_ok('/api/v1/auth/login' => json => { email => 'cat@example.com', password => $pw, device => { uuid => $U[2], kind => 'web' } })->status_is(200, 'too many devices: signed in anyway')
      ->json_like('/device_error' => qr/devices already/)->json_hasnt('/device');
}
$t->get_ok('/api/v1/devices' => $H->($tok))->status_is(200)->json_is('/total' => 1)->json_is('/items/0/uuid' => $DEV)->json_is('/items/0/current' => JSON::PP::true)->json_is('/items/0/last_seen_addr' => '127.0.0.1');
$t->get_ok("/api/v1/devices/$DEV" => $H->($tok))->status_is(200)->json_is('/name' => 'cat-laptop');
$t->get_ok("/api/v1/devices/$U[0]" => $H->($tok))->status_is(404, 'ann\'s device is not cat\'s');
$t->patch_ok("/api/v1/devices/$DEV" => $H->($tok) => json => { name => '  my laptop ' })->status_is(200)->json_is('/name' => 'my laptop');
$t->patch_ok("/api/v1/devices/$DEV" => $H->($tok) => json => { name => '' })->status_is(400);
# notifications-check: the token's device
$t->get_ok('/api/v1/notifications' => $H->($tok))->status_is(200)->json_is('/items' => [])->json_is('/cursor' => '0');
my $etag = $t->tx->res->headers->etag; ok $etag, 'an ETag on the empty answer';
$t->get_ok('/api/v1/notifications' => { %{ $H->($tok) }, 'If-None-Match' => $etag })->status_is(304, 'the same ETag while nothing came: 304');
$t->get_ok('/api/v1/notifications' => $H->($plain))->status_is(400)->json_like('/error' => qr/which device/, 'a token of no device must name one');
$t->get_ok("/api/v1/notifications?device=$DEV" => $H->($plain))->status_is(200, 'naming it works with any token of the account');
$t->get_ok("/api/v1/notifications?device=$U[0]" => $H->($plain))->status_is(404, 'another account\'s device: 404');
$t->get_ok('/api/v1/notifications?after=x' => $H->($tok))->status_is(400);
$t->get_ok('/api/v1/notifications?wait=99' => $H->($tok))->status_is(400);
my $sent = Hearth::Notifications::notify($store, $CAT, kind => 'security', payload => { event => 'login.new-place', title => 'A new sign-in from 192.0.2.10' });
$t->get_ok('/api/v1/notifications' => { %{ $H->($tok) }, 'If-None-Match' => $etag })->status_is(200, 'something came: no 304')
  ->json_is('/items/0/uuid' => $sent->{uuid})->json_is('/items/0/kind' => 'security')->json_is('/items/0/seq' => 1)->json_is('/items/0/summary' => 'A new sign-in from 192.0.2.10')
  ->json_is('/items/0/needs_ack' => JSON::PP::true)->json_hasnt('/items/0/payload', 'no payload in the check')->json_is('/cursor' => '1')->json_is('/more' => JSON::PP::false);
$t->get_ok("/api/v1/notifications/$sent->{uuid}" => $H->($tok))->status_is(200)->json_is('/payload/event' => 'login.new-place');
$t->post_ok("/api/v1/notifications/$sent->{uuid}/ack" => $H->($tok))->status_is(200)->json_is('/uuid' => $sent->{uuid})->json_has('/acked_at');
$t->post_ok("/api/v1/notifications/$sent->{uuid}/ack" => $H->($plain) => json => { device => $DEV })->status_is(200, 'again, naming the device: fine');
$t->post_ok("/api/v1/notifications/$sent->{uuid}/ack" => $H->($plain) => json => { device => $U[0] })->status_is(404, 'ann\'s device for cat\'s notification: 404');
my $anns = Hearth::Notifications::notify($store, $ann, kind => 'system', payload => { title => 'ann' });
$t->get_ok("/api/v1/notifications/$anns->{uuid}" => $H->($tok))->status_is(404, 'another account\'s notification: 404');
$t->post_ok("/api/v1/notifications/$anns->{uuid}/ack" => $H->($tok))->status_is(404, 'and its ack');
# the long poll: an empty page after the wait, woken by an arrival
my $t0 = Time::HiRes::time;
$t->get_ok('/api/v1/notifications?after=1&wait=1' => $H->($tok))->status_is(200)->json_is('/items' => [])->json_is('/cursor' => '1');
ok Time::HiRes::time - $t0 >= 0.9, 'it waited';
Mojo::IOLoop->timer(0.3 => sub { Hearth::Notifications::notify($store, $CAT, kind => 'mail', payload => { count => 1, mailbox => 'INBOX' }) });
$t0 = Time::HiRes::time;
$t->get_ok('/api/v1/notifications?after=1&wait=20' => $H->($tok))->status_is(200)->json_is('/items/0/kind' => 'mail')->json_is('/cursor' => '2');
ok Time::HiRes::time - $t0 < 5, 'woken by the arrival, not by the wait';
is Hearth::API::Devices::waiters(), 0, 'no waiter left behind';
{
    local $Hearth::API::Devices::MAX_WAITERS = 0;
    $t->get_ok('/api/v1/notifications?after=2&wait=5' => $H->($tok))->status_is(503)->header_is('Retry-After' => 5, 'too many waiting: 503');
}
# device-register: a personal token tied to a device, then the device removed: the token is gone
# (no second factor: the current password -- the review of 2026-12-31, S1b; made with the token of no device, so it belongs to none yet)
$t->post_ok('/api/v1/auth/tokens' => $H->($plain) => json => { name => 'script', scope => 'write' })->status_is(400)->json_like('/error' => qr/current_password/, 'a session token alone mints no personal token');
$t->post_ok('/api/v1/auth/tokens' => $H->($plain) => json => { name => 'script', scope => 'write', current_password => 'not it' })->status_is(403);
$t->post_ok('/api/v1/auth/tokens' => $H->($plain) => json => { name => 'script', scope => 'write', current_password => $pw })->status_is(201);
my $pt = $t->tx->res->json->{token};
my $PDEV = 'feedface-0000-4000-8000-00000000beef';
$t->post_ok('/api/v1/devices' => $H->($pt) => json => { uuid => $PDEV, name => 'cron box', kind => 'other' })->status_is(201)->json_is('/linked' => JSON::PP::true)->json_is('/new' => JSON::PP::true);
$t->post_ok('/api/v1/devices' => $H->($pt) => json => { uuid => $PDEV, name => 'other name', kind => 'other' })->status_is(200)->json_is('/name' => 'cron box')->json_is('/new' => JSON::PP::false);
$t->get_ok('/api/v1/notifications' => $H->($pt))->status_is(200, 'the personal token now checks for its device');
$t->post_ok('/api/v1/devices' => $H->($pt) => json => { uuid => 'zz' })->status_is(400);
$t->delete_ok("/api/v1/devices/$PDEV" => $H->($tok))->status_is(200)->json_has('/revoked_at')->json_is('/revoked/tokens' => 1);
$t->get_ok('/api/v1/auth/introspect' => $H->($pt))->status_is(401, 'the personal token died with its device');
$t->get_ok('/api/v1/devices?all=1' => $H->($tok))->status_is(200)->json_is('/total' => 2);
$t->delete_ok("/api/v1/devices/$U[1]" => $H->($tok))->status_is(404, 'not cat\'s');
# removing the device the call comes from signs that token out
$t->delete_ok("/api/v1/devices/$DEV" => $H->($tok))->status_is(200)->json_is('/revoked/sessions' => 1);
$t->get_ok('/api/v1/devices' => $H->($tok))->status_is(401, 'the calling token went with it');
# sign in again with it: back
$t->post_ok('/api/v1/auth/login' => json => { email => 'cat@example.com', password => $pw, device => { uuid => $DEV, kind => 'cli', name => 'ignored' } })->status_is(200)->json_is('/device/revoked_at' => undef)->json_is('/device/name' => 'my laptop');
$tok = $t->tx->res->json->{token};
# the administrator's
my $adm_in = $store->api_session({ account_id => $root, email => 'root@example.com' }, ip => '192.0.2.1', ua => 'test');
my $adm = $store->admin_step_up($root, $store->api_token_resolve($adm_in->{token})->{session_id})->{token};
$t->get_ok('/api/v1/admin/accounts/cat@example.com/devices' => $H->($adm))->status_is(200)->json_is('/email' => 'cat@example.com')->json_is('/total' => 1);
$t->get_ok('/api/v1/admin/accounts/cat@example.com/devices' => $H->($tok))->status_is(403, 'a plain account: no');
$t->post_ok('/api/v1/admin/accounts/cat@example.com/notifications' => $H->($adm) => json => { kind => 'system', payload => { title => 'Maintenance tonight' } })->status_is(201)->json_is('/devices' => 1);
$t->post_ok('/api/v1/admin/accounts/cat@example.com/notifications' => $H->($adm) => json => { kind => 'system', payload => '{"title": "as text"}' })->status_is(201, 'a payload as JSON text');
$t->post_ok('/api/v1/admin/accounts/cat@example.com/notifications' => $H->($adm) => json => { kind => 'nope' })->status_is(400)->json_like('/error' => qr/no such kind/);
$t->post_ok('/api/v1/admin/accounts/cat@example.com/notifications' => $H->($adm) => json => { kind => 'chat', payload => { text => 'secret' } })->status_is(400, 'chat content refused');
$t->post_ok('/api/v1/admin/accounts/cat@example.com/notifications' => $H->($adm) => json => { kind => 'system', device => $U[0] })->status_is(404, 'a device not the account\'s');
is $n->("SELECT count(*) FROM identity.audit WHERE account_id = ? AND event = 'notification.sent'", $CAT), 2, 'the sends are audited';
$t->get_ok('/api/v1/notifications' => $H->($tok))->status_is(200)->json_is('/items/1/payload' => undef)->json_is('/items/0/summary' => 'Maintenance tonight');
# an app's token may not remove a device (the person's door)
ok Hearth::API::Abilities::not_for_apps({ id => 'device-remove', path => '/devices/:uuid' }), 'device-remove is not for apps';

# ---- the root verbs, and the minute's purge
{
    my $d = tempdir(CLEANUP => 1);
    mkdir "$d/$_" for qw(config.d features etc);
    spew_atomic("$d/features/identity.yml", slurp("$FindBin::Bin/../features/identity.yml"));
    spew_atomic("$d/hearth.conf", "base_domain: example.com\ninclude: $d/config.d/\n");
    spew_atomic("$d/config.d/identity.yml", "features:\n  identity:\n    enabled: true\n");
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
    local $ENV{HEARTH_CONF} = "$d/hearth.conf"; local $ENV{HEARTH_FEATURES_DIR} = "$d/features"; local $ENV{HEARTH_STATE} = "$d/state.yml";
    local $ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; local $ENV{HEARTH_PROC} = "$d/noproc"; local $ENV{HEARTH_LOCK} = "$d/lock"; local $ENV{HEARTH_NO_ROOT_CHECK} = 1;
    require Hearth::CLI;
    no warnings 'redefine';
    my $orig = \&Hearth::CLI::module;
    local *Hearth::CLI::module = sub ($self, $name) { my $m = $orig->($self, $name); if ($m->isa('Hearth::Identity')) { $m->{dbh} = $dbh } $m };
    my $run = sub (@argv) {
        my ($out, $err) = ('', '');
        open my $o, '>', \$out; open my $e, '>', \$err;
        my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) }
        return ($rc, $out, $err);
    };
    my ($rc, $out, $err) = $run->('account', 'devices', 'cat@example.com');
    is $rc, 0, 'devices' or diag $err; like $out, qr/^cat\@example\.com: 1 device$/m; like $out, qr/^  \Q$DEV\E  cli +my laptop · made /m, 'one line a device';
    ($rc, $out, $err) = $run->('account', 'notifications', 'kinds');
    is $rc, 0, 'kinds'; like $out, qr/^device-control +a hint to the device itself/m; like $out, qr/fields: action \(string\), event \(string\), reason \(string\); required: action/;
    my ($rc2, $out2) = $run->('notifications', 'kinds');
    is $rc2, 0, 'hearth notifications ... is hearth account notifications ...'; is $out2, $out, 'the same answer';
    ($rc, $out, $err) = $run->('account', 'notifications', 'send', 'cat@example.com', '--kind', 'device-control', '--payload', '{"action":"lock"}');
    is $rc, 0, 'send' or diag $err; like $out, qr/^identity: device-control notification [0-9a-f-]{36} for cat\@example\.com: 1 device$/m;
    ($rc, $out, $err) = $run->('account', 'notifications', 'send', 'cat@example.com', '--kind', 'device-control', '--payload', '{"action":"boom"}');
    isnt $rc, 0, 'a bad payload: refused'; like $err, qr/action is one of/;
    ($rc, $out, $err) = $run->('account', 'notifications', 'send', 'cat@example.com', '--kind', 'system', '--payload', 'not json');
    isnt $rc, 0, 'not JSON: refused'; like $err, qr/--payload is not JSON/;
    ($rc, $out, $err) = $run->('account', 'notifications', 'ls', 'cat@example.com', '--device', $DEV);
    is $rc, 0, 'ls' or diag $err; like $out, qr/device-control +my laptop #\d+ cat\@example\.com · device: lock · waiting/, 'the send is listed';
    ($rc, $out, $err) = $run->('account', 'notifications', 'ls', '--json');
    is $rc, 0; ok scalar @{ JSON::PP->new->decode($out)->{notifications} } >= 3, 'every account\'s, as JSON';
    $dbh->do("UPDATE identity.notifications SET expires_at = now() - interval '1 minute' WHERE account_id = ?", undef, $CAT);
    require Hearth::Identity;
    my $mod = Hearth::CLI->new->module('identity');
    my @l = $mod->minutely;
    like $l[0], qr/^deleted \d+ expired notifications? and 0 removed devices$/, 'the minute\'s purge says what it did';
    is_deeply [ $mod->minutely ], [], 'and nothing when there is nothing';
    ($rc, $out, $err) = $run->('account', 'devices', 'rm', 'cat@example.com', $DEV);
    is $rc, 0, 'devices rm' or diag $err; like $out, qr/^identity: the device my laptop \(\Q$DEV\E\) of cat\@example\.com is removed; 1 session ended, 0 tokens revoked$/m;
    ($rc, $out, $err) = $run->('account', 'notifications', 'purge');
    is $rc, 0, 'purge'; like $out, qr/^identity: 0 expired notifications and 0 removed devices deleted$/m;
    # the MCP tools: their own names
    require Hearth::MCP::Tools;
    my %tl = map { $_->{name} => $_ } grep { ($_->{verb} // '') =~ /^(?:devices|notifications)$/ } Hearth::MCP::Tools->new(cli => Hearth::CLI->new)->all;
    ok $tl{account_devices} && $tl{account_devices}{read}, 'account_devices (a read)'; ok $tl{account_devices_rm} && !$tl{account_devices_rm}{read}, 'account_devices_rm (a write)';
    ok $tl{account_notifications_send} && !$tl{account_notifications_send}{read}, 'account_notifications_send (a write)';
}

$pg->{stop}->();
done_testing;
