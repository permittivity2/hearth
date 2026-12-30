# Session ids at rest (docs/login.md "Sessions"; the security review of 2026-12-30, finding 8): the cookie holds a random
# id, the row may hold the id itself (every session made before, and every one while the realm's setting
# session_ids_hashed is off) or 'sha256:' and its hex SHA-256. Every lookup by a cookie asks for both forms; a stored
# hash presented as a cookie never resolves; `hearth account sessions hash` (Store::hash_sessions) turns the setting on
# and rewrites the live plain rows with the tokens, codes and challenges that hang from them, signing nobody out. The
# login's sign-in, whoami and sign-out, and the API's sign-in tokens, work on either form -- on a throwaway
# PostgreSQL, skipped where none can be made.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Digest::SHA qw(sha256_hex);
use Hearth::Util ();

plan skip_all => 'Mojolicious is not installed' unless eval { require Test::Mojo; 1 };
require Pg; no warnings "once";
my $pg = Pg::start();
plan skip_all => $Pg::why unless $pg;
$ENV{MOJO_REVERSE_PROXY} = 1;
my $dbh = $pg->{dbh};
require Hearth::Identity::Store; require Hearth::Identity::Password; require Hearth::Login::App;
my $store = Hearth::Identity::Store->new(dbh => $dbh);
my $pw = 'a long test password';
my $mk = sub ($name) { return $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user']) };
my $ann = $mk->('ann'); my $bob = $mk->('bob');
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/') ON CONFLICT DO NOTHING");
my $rows = sub ($sql, @b) { my ($n) = $dbh->selectrow_array($sql, undef, @b); return $n };
my $cookie = sub { return Hearth::Util::random_token(48, 'alnum') };

# ---- off by default: a plain row, found by its cookie ------------------------------------------------------------------
is $store->sessions_hashed, 0, 'off until `hearth account sessions hash`';
my $plain = $cookie->();
is $store->create_session(session_id => $plain, account_id => $ann, days => 1, client => '192.0.2.1'), $plain, 'create_session answers the id as stored: the plain id';
is $store->session($plain)->{account_id}, $ann, 'the cookie finds its plain row';
ok $store->session_proved($plain), 'session_proved by the cookie';
ok defined $store->session($plain)->{second_factor_epoch}, '... and it is proved';
# what hangs from the plain session: an OAuth code, an access token and a step-up challenge
$store->create_oauth_code(code => 'c' x 40, client_id => 'hearth-api', session_id => $plain, account_id => $ann, redirect_uri => 'https://api.example.com/', minutes => 5);
$store->create_oauth_token(token => 't' x 48, kind => 'access', client_id => 'hearth-api', session_id => $plain, account_id => $ann, seconds => 3600);
my $ch = eval { $store->create_challenge($ann, kind => 'step-up', session_id => $plain, client => '192.0.2.1', user_agent => 'test') };
ok $ch, 'a step-up challenge on the plain session' or diag $@;
my $old_expired = $cookie->();
$store->create_session(session_id => $old_expired, account_id => $bob, days => 1, client => '192.0.2.2');
$dbh->do("UPDATE identity.sessions SET expires_at = now() - interval '1 hour' WHERE session_id = ?", undef, $old_expired);
my $bobs = $cookie->();
$store->create_session(session_id => $bobs, account_id => $bob, days => 1, client => '192.0.2.2');

# ---- the switch: every live plain row rewritten, nobody signed out ------------------------------------------------------
my $r = $store->hash_sessions;
is_deeply $r, { hashed => 2, left => 0, expired => 1 }, 'two live sessions rewritten, the expired one deleted';
is $store->sessions_hashed, 1, 'the setting is on';
is $rows->("SELECT count(*) FROM identity.sessions WHERE session_id NOT LIKE 'sha256:%'"), 0, 'no plain id left in the table';
my $key = 'sha256:' . sha256_hex($plain);
is $rows->('SELECT count(*) FROM identity.sessions WHERE session_id = ?', $key), 1, 'the row is under the hash of the cookie';
is $store->session($plain)->{account_id}, $ann, 'the same cookie still finds it';
is $store->session($plain)->{session_id}, $key, '... and the row says its stored id';
ok defined $store->session($plain)->{second_factor_epoch}, 'its proved step-up came along';
is $rows->('SELECT count(*) FROM identity.oauth_codes WHERE session_id = ?', $key), 1, 'the OAuth code moved over';
is $rows->('SELECT count(*) FROM identity.oauth_tokens WHERE session_id = ?', $key), 1, 'the access token moved over';
is $rows->('SELECT count(*) FROM identity.second_factor_challenges WHERE session_id = ?', $key), 1, 'the challenge moved over';
is $store->session($key), undef, 'the stored hash presented as a cookie finds nothing';
is $store->session(substr($key, 7)), undef, '... nor the hex without its prefix';
is_deeply $store->hash_sessions, { hashed => 0, left => 0, expired => 0 }, 'a second run has nothing to do';

# ---- new sessions are stored hashed; every door works by the cookie --------------------------------------------------------
my $new = $cookie->();
my $stored = $store->create_session(session_id => $new, account_id => $ann, days => 1, client => '192.0.2.1');
is $stored, 'sha256:' . sha256_hex($new), 'a new session is stored as the hash';
is $rows->('SELECT count(*) FROM identity.sessions WHERE session_id = ?', $new), 0, 'the cookie\'s value is nowhere in the table';
$dbh->do("UPDATE identity.sessions SET last_seen_at = now() - interval '1 hour' WHERE session_id = ?", undef, $stored);
$store->touch_session($new);
ok $rows->("SELECT count(*) FROM identity.sessions WHERE session_id = ? AND last_seen_at > now() - interval '1 minute'", $stored), 'touch_session by the cookie';
ok $store->session_proved($new) && defined $store->session($new)->{second_factor_epoch}, 'session_proved by the cookie';
my @mine = $store->sessions_of($ann);
is scalar(@mine), 2, 'the account\'s list has both';
is $store->delete_other_sessions($ann, $stored), 1, 'sign out everywhere else, keeping the row\'s own id';
ok $store->session($new), '... the kept one stays';
ok !$store->session($plain), '... the other went';
ok $store->delete_session($new), 'sign-out by the cookie';
ok !$store->session($new), '... gone';
# the API's sign-in: its tokens hang from the stored id
my $api = $store->api_login('bob@example.com', $pw, ip => '192.0.2.3', ua => 'test');
ok $api && $api->{token}, 'the API signs in with hashing on';
ok $rows->("SELECT count(*) FROM identity.oauth_tokens t JOIN identity.sessions s USING (session_id) WHERE t.token_hash = ? AND s.session_id LIKE 'sha256:%'", sha256_hex($api->{token})), 'the access token hangs from the hashed session';
ok $store->end_session_of_token($api->{token}), 'the API\'s sign-out ends it';

# ---- the login app end to end, with hashing on -------------------------------------------------------------------------
my $cfg = { base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false }, mail => { domains => [] } } };
my $t = Test::Mojo->new('Hearth::Login::App');
$t->app->hearth($cfg); $t->app->store($store); $t->ua->max_redirects(0);
$t->post_ok('/login' => {} => form => { email => 'ann@example.com', password => $pw, next => '/account' })->status_is(302);
my ($c) = grep { $_->name eq 'hearth_session' } @{ $t->ua->cookie_jar->all };
ok $c && $c->value =~ /^[A-Za-z0-9]{32,128}$/, 'the cookie is the plain random id';
is $rows->('SELECT count(*) FROM identity.sessions WHERE session_id = ?', 'sha256:' . sha256_hex($c->value)), 1, 'its row is the hash';
$t->get_ok('/whoami')->status_is(200)->json_is('/email' => 'ann@example.com');
$t->get_ok('/account')->status_is(200);
$t->get_ok('/logout')->status_is(302);
is $rows->('SELECT count(*) FROM identity.sessions WHERE session_id = ?', 'sha256:' . sha256_hex($c->value)), 0, 'sign-out deleted the hashed row';
# the hash itself as the cookie: nobody
$store->create_session(session_id => (my $z = $cookie->()), account_id => $ann, days => 1, client => '192.0.2.1');
$t->ua->cookie_jar->empty;
$t->get_ok('/whoami' => { Cookie => 'hearth_session=' . 'sha256:' . sha256_hex($z) })->status_isnt(200);
$t->get_ok('/whoami' => { Cookie => 'hearth_session=' . sha256_hex($z) })->status_isnt(200);
$t->get_ok('/whoami' => { Cookie => "hearth_session=$z" })->status_is(200)->json_is('/email' => 'ann@example.com');

# ---- a plain row made by a node still on the version before (mixed roll-out) is found ------------------------------------
my $legacy = $cookie->();
$dbh->do("INSERT INTO identity.sessions (session_id, account_id, expires_at, client) VALUES (?, ?, now() + interval '1 day', '192.0.2.9')", undef, $legacy, $bob);
is $store->session($legacy)->{account_id}, $bob, 'a plain row is still found while the setting is on';
ok $store->delete_session($legacy), '... and signed out';

$pg->{stop}->();
done_testing;
