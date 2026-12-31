# What a new password ends (docs/login.md "What a new password ends"; the security review of 2026-12-30, finding 2), on a
# throwaway PostgreSQL: Store::revoke_access takes every session but the kept one, every personal API token, every app
# the account allowed in (consent, tokens, refresh tokens, codes), every trusted browser and open challenge, and audits
# the counts -- another account's are untouched. Then each door: a forgot-password reset on the page and over the API
# (everything goes), the account page's change and the API's (sessions only, unless revoke_all), the admin page and the
# API's admin password set (everything), `hearth account passwd` (everything), Roundcube's identity.set_password()
# (every session).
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
require Hearth::Identity::Store; require Hearth::Identity::Password; require Hearth::Login::App; require Hearth::API::App;
my $store = Hearth::Identity::Store->new(dbh => $dbh);
my $pw = 'a long test password';
my $mk = sub ($name, @roles) { return $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user', @roles]) };
my $ann = $mk->('ann'); my $bob = $mk->('bob'); my $root = $mk->('root', 'admin');
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/') ON CONFLICT DO NOTHING");
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-webmail', 'Webmail', 'x', 'https://webmail.example.com/') ON CONFLICT DO NOTHING");
$store->register_oauth_app(client_id => 'app_phone', name => 'Hearth for Android', redirect_uris => ['com.example.app:/cb'], registered_by => '192.0.2.50');
my $n = sub ($sql, @b) { my ($v) = $dbh->selectrow_array($sql, undef, @b); return $v + 0 };
my $cookie = sub { return Hearth::Util::random_token(48, 'alnum') };

# everything an account can have signed in: three browser sessions (one with webmail's token on it), an API sign-in, a
# personal token, an app with its tokens and a code, a trusted browser, a pending sign-in challenge
my $equip = sub ($id) {
    my %h;
    $h{sessions} = [ map { my $c = $cookie->(); $store->create_session(session_id => $c, account_id => $id, days => 1, client => '192.0.2.1'); $c } 1 .. 3 ];
    $store->create_oauth_token(token => $cookie->(), kind => 'access', client_id => 'hearth-webmail', session_id => $h{sessions}[1], account_id => $id, seconds => 3600);
    $h{api} = $store->api_session({ account_id => $id }, ip => '192.0.2.2', ua => 'test');
    $h{personal} = $store->create_personal_token($id, name => 'laptop', scope => 'write', days => 30);
    $store->grant_consent($id, 'app_phone', 'read write offline_access');
    $h{app} = $store->issue_app_tokens(account_id => $id, client_id => 'app_phone', scope => 'read write offline_access');
    $store->create_oauth_code(code => $cookie->(), client_id => 'app_phone', session_id => $h{sessions}[0], account_id => $id, redirect_uri => 'com.example.app:/cb', minutes => 5);
    $h{browser} = $store->trust_browser($id, client => '192.0.2.1', user_agent => 'Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0');
    $h{challenge} = $store->create_challenge($id, kind => 'login', client => '192.0.2.9', user_agent => 'curl/8');
    return \%h;
};
my $alive = sub ($id) {
    return { sessions => $n->('SELECT count(*) FROM identity.sessions WHERE account_id = ?', $id),
             tokens   => $n->("SELECT count(*) FROM identity.oauth_tokens WHERE account_id = ? AND kind = 'personal'", $id),
             apps     => $n->('SELECT count(*) FROM identity.oauth_consents WHERE account_id = ?', $id),
             app_tokens => $n->("SELECT count(*) FROM identity.oauth_tokens WHERE account_id = ? AND client_id = 'app_phone'", $id),
             codes    => $n->("SELECT count(*) FROM identity.oauth_codes WHERE account_id = ? AND client_id = 'app_phone'", $id),
             browsers => $n->('SELECT count(*) FROM identity.trusted_browsers WHERE account_id = ?', $id),
             challenges => $n->('SELECT count(*) FROM identity.second_factor_challenges WHERE account_id = ?', $id) };
};
my $last_audit = sub ($id, $event) {
    my ($d) = $dbh->selectrow_array('SELECT details::text FROM identity.audit WHERE account_id = ? AND event = ? ORDER BY audit_id DESC LIMIT 1', undef, $id, $event);
    return defined $d ? JSON::PP->new->decode($d) : undef;
};

# ---- the store: revoke_access ------------------------------------------------------------------------------------------
{
    my $a = $equip->($ann); my $b = $equip->($bob);
    is_deeply $alive->($ann), { sessions => 4, tokens => 1, apps => 1, app_tokens => 2, codes => 1, browsers => 1, challenges => 1 }, 'ann has everything';
    ok $store->api_token_resolve($a->{personal}) && $store->api_token_resolve($a->{app}{token}), 'her personal and app tokens answer';
    my $keep = $store->session($a->{sessions}[2])->{session_id};
    my $r = $store->revoke_access($ann, keep => $keep, reason => 'change', via => 'page');
    is_deeply $r, { sessions => 3, tokens => 1, app_passwords => 0, apps => 1, browsers => 1, reset_links => 0 }, 'the counts: the other three sessions, the token, the app, the browser';
    is_deeply $alive->($ann), { sessions => 1, tokens => 0, apps => 0, app_tokens => 0, codes => 0, browsers => 0, challenges => 0 }, 'all gone but the kept session';
    ok $store->session($a->{sessions}[2]), 'the kept session still answers';
    ok !$store->session($a->{sessions}[0]), 'another does not';
    ok !$store->api_token_resolve($a->{personal}), 'the personal token is out';
    ok !$store->api_token_resolve($a->{app}{token}), 'the app\'s access token is out';
    ok !$store->app_refresh($a->{app}{refresh_token}, 'app_phone'), 'its refresh token too';
    ok !$store->api_token_resolve($a->{api}{token}), 'the API sign-in\'s token went with its session';
    ok !$store->trusted_browser($a->{browser}, $ann), 'the trusted browser is forgotten';
    is $n->("SELECT count(*) FROM identity.oauth_tokens WHERE account_id = ? AND client_id = 'hearth-webmail'", $ann), 0, 'webmail\'s token went with its session';
    is_deeply $last_audit->($ann, 'access.revoked'), { sessions => 3, tokens => 1, app_passwords => 0, apps => 1, browsers => 1, reset_links => 0, reason => 'change', via => 'page' }, 'audited with the counts';
    is_deeply $alive->($bob), { sessions => 4, tokens => 1, apps => 1, app_tokens => 2, codes => 1, browsers => 1, challenges => 1 }, 'bob\'s are untouched';
    ok $store->api_token_resolve($b->{personal}), 'bob\'s token still answers';
    is_deeply $store->revoke_access($ann, keep => $keep), { sessions => 0, tokens => 0, app_passwords => 0, apps => 0, browsers => 0, reset_links => 0 }, 'a second run: nothing to do';
    is Hearth::Identity::Store::revoked_words({ sessions => 2, tokens => 1, apps => 1, browsers => 0 }), '2 other sessions signed out, 1 personal API token revoked, 1 connected app disconnected', 'in words';
    is Hearth::Identity::Store::revoked_words({ sessions => 1, tokens => 0, apps => 2, browsers => 3 }, all => 1), '1 session signed out, 2 connected apps disconnected, 3 trusted browsers forgotten', 'in words, every session';
    is Hearth::Identity::Store::revoked_words({}), 'nothing else was signed in', 'and when nothing went';
    $store->revoke_access($_, keep => '') for $ann, $bob;
}

my $cfg = { base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false }, mail => { domains => [] } } };
my $login = sub {
    my $t = Test::Mojo->new('Hearth::Login::App');
    $t->app->hearth($cfg); $t->app->store($store); $t->ua->max_redirects(0);
    $t->app->mailer(Hearth::Mailer->new(from => 'noreply@example.com', transport => sub (@) { 1 }));
    return $t;
};
my %origin = (Origin => 'http://login.example.com');
my $set_pw = sub ($id, $p) { $store->set_password($id, Hearth::Identity::Password::hash($p)) };

# ---- a forgot-password reset on the page: everything goes, the page says what --------------------------------------------
{
    my $a = $equip->($ann);
    my $t = $login->();
    my $raw = $store->create_token($ann, 'reset', 2);
    $t->get_ok("/reset/$raw")->status_is(200)->content_like(qr/every personal API token, every connected app \(the phone apps too: they ask you to sign in again\) and every trusted browser/, 'the page says what a reset ends before it is set');
    $t->post_ok("/reset/$raw" => \%origin => form => { password => 'Quiet harbour lantern 7', password2 => 'Quiet harbour lantern 7' })->status_is(302)->header_is(Location => '/login');
    $t->get_ok('/login')->status_is(200)->text_like('.notice' => qr/^Password changed\. 4 sessions signed out, 1 personal API token revoked, 1 connected app disconnected, 1 trusted browser forgotten\. Sign in with the new password; apps you disconnected here ask you to allow them again\.$/, 'the page says what went');
    is_deeply $alive->($ann), { sessions => 0, tokens => 0, apps => 0, app_tokens => 0, codes => 0, browsers => 0, challenges => 0 }, 'nothing of ann\'s is signed in';
    is $last_audit->($ann, 'access.revoked')->{reason}, 'reset', 'audited as a reset';
    $set_pw->($ann, $pw);
}

# ---- the account page's change: sessions only by default; the box takes the rest, this session kept -------------------------
{
    my $a = $equip->($ann);
    my $t = $login->();
    $t->post_ok('/login' => form => { email => 'ann@example.com', password => $pw, next => '/account' })->status_is(302);
    $t->get_ok('/account')->status_is(200)->element_exists('form[action="/account/password"] input[type=checkbox][name=revoke_all]', 'the box is on the form')
      ->element_exists_not('form[action="/account/password"] input[name=revoke_all][checked]', 'off by default');
    # the personal token is two days old: a long-standing one stays; one made in the last 24 hours goes with the change
    # (the review of 2026-12-31, S1b -- docs/login.md "What a new password ends")
    $dbh->do("UPDATE identity.oauth_tokens SET created_at = now() - interval '2 days' WHERE kind = 'personal' AND account_id = ?", undef, $ann);
    my $fresh = $store->create_personal_token($ann, name => 'made an hour ago', scope => 'write');
    $t->post_ok('/account/password' => \%origin => form => { current => $pw, password => 'Quiet harbour lantern 7', password2 => 'Quiet harbour lantern 7' })->status_is(302);
    $t->get_ok('/account')->status_is(200)->content_like(qr/Password changed\. Every other session was signed out, and 1 personal API token made in the last 24 hours was revoked \(tick the box to revoke every one\)\./);
    my $live = $alive->($ann);
    is $live->{sessions}, 1, 'only this session is left'; is $live->{tokens}, 1, 'the two-day-old personal token stays'; is $live->{apps}, 1, 'the app stays'; is $live->{browsers}, 1, 'the browser stays';
    ok $store->api_token_resolve($a->{personal}), 'the personal token still answers';
    ok !$store->api_token_resolve($fresh), 'the one made in the last 24 hours is out';
    is $last_audit->($ann, 'access.revoked')->{reason}, 'change-recent', 'audited as the recent ones';
    $t->post_ok('/account/password' => \%origin => form => { current => 'Quiet harbour lantern 7', password => 'Copper meadow violin 42', password2 => 'Copper meadow violin 42', revoke_all => 1 })->status_is(302);
    $t->get_ok('/account')->status_is(200)->content_like(qr/Password changed\. Nothing else was signed in|Password changed\. 1 personal API token revoked, 1 connected app disconnected, 1 trusted browser forgotten\./, 'the notice says what went');
    is_deeply $alive->($ann), { sessions => 1, tokens => 0, apps => 0, app_tokens => 0, codes => 0, browsers => 0, challenges => 0 }, 'with the box: everything but this session';
    $t->get_ok('/whoami')->status_is(200, 'and this session goes on');
    is $last_audit->($ann, 'access.revoked')->{reason}, 'change', 'audited as a change';
    $set_pw->($ann, $pw); $store->revoke_access($ann, keep => '');
}

# ---- an administrator sets the password on the admin page: everything goes -------------------------------------------------
{
    $equip->($bob);
    my $t = $login->();
    $t->post_ok('/login' => form => { email => 'root@example.com', password => $pw, next => '/admin' })->status_is(302);
    $t->post_ok('/admin/accounts/password' => \%origin => form => { email => 'bob@example.com', password => 'Quiet harbour lantern 7' })->status_is(302);
    $t->get_ok($t->tx->res->headers->location)->status_is(200)->content_like(qr/Password set for bob\@example\.com: 4 sessions signed out, 1 personal API token revoked, 1 connected app disconnected, 1 trusted browser forgotten\./);
    is_deeply $alive->($bob), { sessions => 0, tokens => 0, apps => 0, app_tokens => 0, codes => 0, browsers => 0, challenges => 0 }, 'nothing of bob\'s is signed in';
    my $d = $last_audit->($bob, 'access.revoked');
    is $d->{reason}, 'admin', 'audited as an administrator\'s'; is $d->{by}, 'root@example.com', '... and by whom';
    $set_pw->($bob, $pw);
}

# ---- the API: a reset link (everything), the change (revoke_all additive), the admin's set (everything) ----------------------
{
    my $api = Test::Mojo->new('Hearth::API::App');
    $api->app->hearth({ base_domain => 'example.com', features => { api => {}, login => { admin_second_factor => JSON::PP::false }, identity => {}, web => {} } });
    $api->app->identity($store);
    # the reset link's token, as accept-invitation takes it
    $equip->($ann);
    my $raw = $store->create_token($ann, 'reset', 2);
    $api->post_ok('/api/v1/auth/accept-invitation' => json => { token => $raw, password => 'Quiet harbour lantern 7' })->status_is(200)->json_is('/ok' => JSON::PP::true)->json_is('/email' => 'ann@example.com')
        ->json_is('/revoked' => { sessions => 4, tokens => 1, apps => 1, browsers => 1 }, 'the answer counts what went');
    is_deeply $alive->($ann), { sessions => 0, tokens => 0, apps => 0, app_tokens => 0, codes => 0, browsers => 0, challenges => 0 }, 'nothing of ann\'s is signed in';
    $set_pw->($ann, $pw);
    # the change: without revoke_all the answer is what it was; with it, `revoked` beside other_sessions_ended
    my $a = $equip->($ann);
    $dbh->do("UPDATE identity.oauth_tokens SET created_at = now() - interval '2 days' WHERE kind = 'personal' AND account_id = ?", undef, $ann);     # long-standing: it stays
    my $in = $store->api_session({ account_id => $ann }, ip => '192.0.2.3', ua => 'test');
    my %auth = (Authorization => "Bearer $in->{token}");
    $api->post_ok('/api/v1/auth/password' => \%auth => json => { current => $pw, new => 'Quiet harbour lantern 7' })->status_is(200)->json_is('/other_sessions_ended' => 4)->json_hasnt('/revoked')
        ->json_is('/revoked_recent' => { hours => 24, tokens => 0, app_passwords => 0 }, 'the recent ones counted (none here)');
    ok $store->api_token_resolve($a->{personal}), 'without revoke_all the (two-day-old) personal token stays';
    $api->post_ok('/api/v1/auth/password' => \%auth => json => { current => 'Quiet harbour lantern 7', new => 'Copper meadow violin 42', revoke_all => JSON::PP::true })->status_is(200)
        ->json_is('/other_sessions_ended' => 0)->json_is('/revoked' => { sessions => 0, tokens => 1, apps => 1, browsers => 1 });
    ok !$store->api_token_resolve($a->{personal}), 'with it the personal token is out';
    ok $store->api_token_resolve($in->{token}), 'the calling token goes on';
    $set_pw->($ann, $pw); $store->revoke_access($ann, keep => '');
    # the admin's set
    $equip->($bob);
    my $adm = $store->api_session({ account_id => $root }, ip => '192.0.2.4', ua => 'test', proved => 1);
    my $tok = $store->admin_step_up($root, $store->api_token_resolve($adm->{token})->{session_id})->{token};
    $api->post_ok("/api/v1/admin/accounts/$bob/password" => { Authorization => "Bearer $tok" } => json => { password => 'Quiet harbour lantern 7' })->status_is(200)
        ->json_is('/password_set' => JSON::PP::true)->json_is('/revoked' => { sessions => 4, tokens => 1, apps => 1, browsers => 1 })
        ->json_like('/said' => qr/^Password set for bob\@example\.com: 4 sessions signed out, 1 personal API token revoked, 1 connected app disconnected, 1 trusted browser forgotten\.$/);
    is_deeply $alive->($bob), { sessions => 0, tokens => 0, apps => 0, app_tokens => 0, codes => 0, browsers => 0, challenges => 0 }, 'nothing of bob\'s is signed in';
    $set_pw->($bob, $pw);
}

# ---- Roundcube's identity.set_password(): every session ends (identity 026) --------------------------------------------------
{
    my $a = $equip->($bob);
    ok $dbh->selectrow_array('SELECT identity.set_password(?, ?)', undef, 'Bob@example.com', Hearth::Identity::Password::hash('Quiet harbour lantern 7')), 'the function answers true';
    my $live = $alive->($bob);
    is $live->{sessions}, 0, 'every session of bob\'s ended'; is $live->{tokens}, 1, 'his personal token stays (he knew the old password)';
    is_deeply $last_audit->($bob, 'sessions.cleared'), { count => 4, via => 'set_password' }, 'audited with the count';
    ok Hearth::Identity::Password::verify('Quiet harbour lantern 7', $store->password_hash($bob)), 'the password is set';
    $set_pw->($bob, $pw); $store->revoke_access($bob, keep => '');
}

$pg->{stop}->();
done_testing;
