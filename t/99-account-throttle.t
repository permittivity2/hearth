# The sign-in throttle's two counts (docs/login.md "Brute force"; the security review of 2026-12-30, finding 6), on a
# throwaway PostgreSQL: a client's own failures against features.login.max_failures (10), an account's failures from
# every client against features.login.max_failures_account (50). Guesses from many addresses no longer lock the owner out
# at ten; at the account's number every door refuses for the rest of the window -- the sign-in page, the API's sign-in and
# HTTP Basic at /auth -- and a trusted browser of that very account (the page's cookie, the API's `browser` token) goes past
# the account's count, never past the client's.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Mojo::Util ();

plan skip_all => 'Mojolicious is not installed' unless eval { require Test::Mojo; 1 };
require Pg; no warnings "once";
my $pg = Pg::start();
plan skip_all => $Pg::why unless $pg;
$ENV{MOJO_REVERSE_PROXY} = 1;
my $dbh = $pg->{dbh};
require Hearth::Identity::Store; require Hearth::Identity::Password; require Hearth::Identity::Throttle; require Hearth::Login::App; require Hearth::API::App;
my $store = Hearth::Identity::Store->new(dbh => $dbh);
my $pw = 'a long test password';
my $mk = sub ($name) { return $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user']) };
my $ann = $mk->('ann'); my $bob = $mk->('bob');
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/') ON CONFLICT DO NOTHING");
my $clear = sub { $dbh->do("DELETE FROM identity.audit WHERE event IN ('login.failed', 'login.throttled')") };
my $fail = sub ($email, @clients) { $store->login_failed($email, $_) for @clients };

# ---- the rule itself -------------------------------------------------------------------------------------------------------
is_deeply [ Hearth::Identity::Throttle::limits(undef) ], [10, 50], 'the defaults: 10 per client, 50 per account';
is_deeply [ Hearth::Identity::Throttle::limits({ max_failures => 3, max_failures_account => 7 }) ], [3, 7], 'both from features.login';
is_deeply [ Hearth::Identity::Throttle::limits({ max_failures => 0, max_failures_account => 'x' }) ], [10, 50], 'nonsense: the defaults';
$fail->('ann@example.com', ('198.51.100.1') x 10);
is_deeply Hearth::Identity::Throttle::check($store, 'ann@example.com', '198.51.100.1'), { client => 10, account => 10, by => 'client', minutes => 15 }, 'ten from one client: that client';
is_deeply Hearth::Identity::Throttle::check($store, 'ann@example.com', '198.51.100.2'), { client => 0, account => 10, by => undef, minutes => 15 }, 'the owner elsewhere: through (before, ten for the address refused her too)';
is Hearth::Identity::Throttle::check($store, 'bob@example.com', '198.51.100.1')->{by}, 'client', 'the guesser is refused for another account too';
$clear->();
$fail->('ann@example.com', map { "203.0.113.$_" } 1 .. 50);
is_deeply Hearth::Identity::Throttle::check($store, 'ANN@example.com', '198.51.100.2'), { client => 0, account => 50, by => 'account', minutes => 15 }, 'fifty from fifty clients: the account, wherever from';
is Hearth::Identity::Throttle::check($store, 'bob@example.com', '198.51.100.2')->{by}, undef, 'another account is not touched';
is Hearth::Identity::Throttle::check($store, 'ann@example.com', '198.51.100.2', max_account => 60)->{by}, undef, 'a higher number: through';
{   # a store from before (a fake without recent_failures_for): the old rule, the address or the client against the client's number
    package OldStore; sub new { bless {}, shift } sub recent_failures { 10 } sub recent_failures_from { 0 }
}
is Hearth::Identity::Throttle::check(OldStore->new, 'ann@example.com', '198.51.100.2')->{by}, 'account', 'an older store: the old rule';
$clear->();

# ---- the sign-in page --------------------------------------------------------------------------------------------------------
my $cfg = { base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false, max_failures => 10, max_failures_account => 50 }, mail => { domains => [] } } };
my $login = sub {
    my $t = Test::Mojo->new('Hearth::Login::App');
    $t->app->hearth($cfg); $t->app->store($store); $t->ua->max_redirects(0);
    return $t;
};
my $from = sub ($ip) { return { 'X-Forwarded-For' => $ip } };
{
    my $t = $login->();
    $fail->('ann@example.com', map { "203.0.113.$_" } 1 .. 9);
    $fail->('ann@example.com', ('198.51.100.66') x 10);
    $t->post_ok('/login' => $from->('198.51.100.66') => form => { email => 'ann@example.com', password => $pw })->status_is(429, 'the guesser: refused, the right password or not');
    $t->post_ok('/login' => $from->('192.0.2.10') => form => { email => 'ann@example.com', password => $pw })->status_is(302, 'the owner, with 19 failures on her account from elsewhere: in');
    $t->ua->cookie_jar->empty;
    $fail->('ann@example.com', map { "203.0.113.$_" } 10 .. 40);
    $t->post_ok('/login' => $from->('192.0.2.10') => form => { email => 'ann@example.com', password => $pw })->status_is(429, 'at fifty for the account: refused everywhere')
      ->text_like('.error' => qr/Too many failed sign-ins/);
    $t->post_ok('/login' => $from->('192.0.2.10') => form => { email => 'bob@example.com', password => $pw })->status_is(302, 'bob from the same place: in');
    $t->ua->cookie_jar->empty;
    # a trusted browser of ann's goes past the account's count, never the client's
    my $raw = $store->trust_browser($ann, client => '192.0.2.10', user_agent => 'test');
    $t->post_ok('/login' => { %{ $from->('192.0.2.10') }, Cookie => "hearth_browser=$raw" } => form => { email => 'ann@example.com', password => $pw })->status_is(302, 'her trusted browser: in');
    $t->ua->cookie_jar->empty;
    $t->post_ok('/login' => { %{ $from->('192.0.2.10') }, Cookie => "hearth_browser=$raw" } => form => { email => 'ann@example.com', password => 'wrong wrong wrong' })->status_is(401, '... the password still has to be right');
    $t->post_ok('/login' => { %{ $from->('198.51.100.66') }, Cookie => "hearth_browser=$raw" } => form => { email => 'ann@example.com', password => $pw })->status_is(429, '... and never past the client\'s own count');
    my $bobs = $store->trust_browser($bob, client => '192.0.2.10', user_agent => 'test');
    $t->post_ok('/login' => { %{ $from->('192.0.2.11') }, Cookie => "hearth_browser=$bobs" } => form => { email => 'ann@example.com', password => $pw })->status_is(429, 'another account\'s trusted browser does not carry her through');
    # HTTP Basic at /auth: the same counts, no cookie to go past them
    my $basic = sub ($email, $p) { return { 'X-Forwarded-For' => '192.0.2.12', Authorization => 'Basic ' . Mojo::Util::b64_encode("$email:$p", '') } };
    $t->get_ok('/auth' => $basic->('ann@example.com', $pw))->status_is(429, 'Basic for ann: refused at the account\'s number');
    $t->get_ok('/auth' => $basic->('bob@example.com', $pw))->status_is(200, 'Basic for bob: in');
    $clear->();
    $t->get_ok('/auth' => $basic->('ann@example.com', $pw))->status_is(200, 'the window cleared: Basic for ann is in');
}

# ---- the API's sign-in ------------------------------------------------------------------------------------------------------
{
    my $api = Test::Mojo->new('Hearth::API::App');
    $api->app->hearth({ base_domain => 'example.com', features => { api => {}, login => { admin_second_factor => JSON::PP::false, max_failures => 10, max_failures_account => 20 }, identity => {}, web => {} } });
    $api->app->identity($store);
    $fail->('ann@example.com', map { "203.0.113.$_" } 1 .. 19);
    $api->post_ok('/api/v1/auth/login' => $from->('192.0.2.20') => json => { email => 'ann@example.com', password => $pw })->status_is(200, '19 for the account, 20 its number: in')->json_has('/token');
    $fail->('ann@example.com', '203.0.113.99');
    $api->post_ok('/api/v1/auth/login' => $from->('192.0.2.20') => json => { email => 'ann@example.com', password => $pw })->status_is(429, 'at features.login.max_failures_account: refused')
        ->json_is('/error' => 'too many failed sign-ins for this address or from here; wait 15 minutes')->header_is('Retry-After' => 900);
    my $raw = $store->trust_browser($ann, client => '192.0.2.20', user_agent => 'hearth-cli/1');
    $api->post_ok('/api/v1/auth/login' => $from->('192.0.2.20') => json => { email => 'ann@example.com', password => $pw, browser => $raw })->status_is(200, 'a trusted device\'s token of hers: past the account\'s count')->json_has('/token');
    $api->post_ok('/api/v1/auth/login' => $from->('192.0.2.20') => json => { email => 'ann@example.com', password => 'wrong wrong wrong', browser => $raw })->status_is(401, '... the password still checked');
    $fail->('ann@example.com', ('198.51.100.77') x 10);
    $api->post_ok('/api/v1/auth/login' => $from->('198.51.100.77') => json => { email => 'ann@example.com', password => $pw, browser => $raw })->status_is(429, '... never past the client\'s');
    $api->post_ok('/api/v1/auth/login' => $from->('192.0.2.21') => json => { email => 'bob@example.com', password => $pw })->status_is(200, 'bob: in');
    $clear->();
}

$pg->{stop}->();
done_testing;
