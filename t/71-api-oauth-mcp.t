# Phase 4 of the API (docs/api.md "Apps and AI clients", docs/login.md "Apps and AI clients", docs/mcp.md): OAuth 2.1 at
# the login service for apps and AI clients -- the metadata documents, the self-registration (RFC 7591) with its rules and
# its cap, the authorization code flow with PKCE and the consent page, the token endpoint (a wrong verifier, a code twice, a
# redirect URI that differs), the refresh rotation, the revocation, the connected apps on the account page -- and at the
# API: the protected-resource metadata (RFC 9728), an app's token resolving and what it may not do, the connected-apps
# abilities, and the MCP server at /mcp (the 401 that starts the flow, initialize, tools/list per token, tools/call in
# process, resources, prompts, batches, the audit). Both daemons run under Test::Mojo over fake stores; the SQL itself is
# exercised on a sandbox.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Digest::SHA ();
use JSON::PP ();
use Hearth;
use Hearth::Util qw(spew_atomic);
use Hearth::Identity::Password;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{MOJO_LOG_LEVEL} //= 'fatal';
require Hearth::Login::App;
require Hearth::Login::OAuth;
require Hearth::API::App;
require Hearth::API::MCP;
require Hearth::API::Reference;
require Mojo::JSON;
require Mojo::Util;

# ---- the fake identity store both daemons share: accounts, sessions, the OAuth clients, codes, consents and tokens
{
    package FakeStore;
    sub new ($class) {
        my $h = Hearth::Identity::Password::hash('open sesame');
        return bless { now => 1_800_000_000,
                       accounts => { 1 => { account_id => 1, email => 'ann@example.com', display_name => 'Ann', status => 'active', roles => 'user', hash => $h, created_at => '2026-12-01 09:00:00+00' },
                                     2 => { account_id => 2, email => 'bob@example.com', display_name => 'Bob', status => 'active', roles => 'admin,user', hash => $h, created_at => '2026-12-01 09:00:00+00' } },
                       sessions => {}, clients => {}, codes => {}, consents => {}, tokens => {}, audit => [], registrations => [], app_cols => 1 }, $class;
    }
    # what the pages and the API need of an account
    sub find ($self, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $self->{accounts} }; return $a ? { %$a } : undef }
    sub find_by_id ($self, $id) { my $a = $self->{accounts}{$id} or return undef; return { %$a } }
    sub password_hash ($self, $id) { return $self->{accounts}{$id}{hash} }
    sub roles_of ($self, $id) { return grep { length } split /,/, $self->{accounts}{$id}{roles} // '' }
    sub create_session ($self, %s) { $self->{sessions}{ $s{session_id} } = { %s, expires_at => '2027-01-01 00:00:00+00', created_at => 'now', created_epoch => time, last_seen_at => 'now' }; $self->_audit($s{account_id}, 'login.ok', {}); 1 }
    sub session ($self, $id) { my $s = $self->{sessions}{$id} or return undef; my $a = $self->{accounts}{ $s->{account_id} }; return undef unless $a->{status} eq 'active';
                               return { %$s, email => $a->{email}, display_name => $a->{display_name}, status => $a->{status}, roles => $a->{roles}, recovery_email => $a->{recovery_email} } }
    sub touch_session ($self, $id) { 1 }
    sub delete_session ($self, $id, %o) { return 0 unless delete $self->{sessions}{$id}; 1 }
    sub sessions_of ($self, $id) { return map { { %$_ } } grep { $_->{account_id} == $id } values %{ $self->{sessions} } }
    sub delete_other_sessions ($self, $id, $keep, %o) { 0 }
    sub count_sessions ($self) { return scalar keys %{ $self->{sessions} } }
    sub login_failed ($self, $email, $client) { push @{ $self->{failures} }, [ lc $email, $client ]; 1 }
    sub recent_failures ($self, $email, $client, $m = 15) { return scalar grep { $_->[0] eq lc $email || $_->[1] eq ($client // '') } @{ $self->{failures} // [] } }
    sub recent_failures_from ($self, $client, $m = 15) { return scalar grep { $_->[1] eq ($client // '') } @{ $self->{failures} // [] } }
    sub login_throttled ($self, $email, $client) { 1 }
    sub aliases_of ($self, $id) { () }
    sub personal_tokens_of ($self, $id) { [] }
    sub second_factor_of ($self, $id) { undef }
    sub audit_rows ($self, %o) { () }
    sub step_ups ($self, @x) { () }
    sub recovery_codes_left ($self, $id) { 0 }
    sub token_refused ($self, $client, $raw) { push @{ $self->{refused} }, $client; 1 }
    # the API's token resolver, as Hearth::Identity::Store answers it: the kinds session, personal, admin -- and app
    sub api_token_resolve ($self, $raw) {
        my $t = $self->{tokens}{ $raw // '' } or return undef;
        return undef unless $t->{kind} =~ /^(?:access|personal|admin|app)$/ && $t->{expires} > $self->{now};
        return undef if $t->{kind} ne 'personal' && $t->{kind} ne 'app' && !$self->{sessions}{ $t->{session_id} // '' };
        my $a = $self->{accounts}{ $t->{account_id} }; return undef unless $a && $a->{status} eq 'active';
        my $kind = $t->{kind} eq 'access' ? 'session' : $t->{kind};
        $self->{consents}{"$t->{account_id}:$t->{client_id}"}{last_used_at} = 'now' if $kind eq 'app' && $self->{consents}{"$t->{account_id}:$t->{client_id}"};
        return { token_hash => Digest::SHA::sha256_hex($raw), kind => $kind, scope => $t->{scope}, name => ($kind eq 'app' ? $self->{clients}{ $t->{client_id} }{name} : $t->{name}), client_id => $t->{client_id},
                 session_id => $t->{session_id}, account_id => $t->{account_id}, expires_at => $t->{expires}, email => $a->{email}, display_name => $a->{display_name}, status => $a->{status}, roles => [ grep { length } split /,/, $a->{roles} ] };
    }
    # the OAuth side, as the store spells it (schema 007 and 012)
    sub oauth_app_cols ($self) { $self->{app_cols} }
    sub oauth_client ($self, $id) { my $c = $self->{clients}{ $id // '' } or return undef; return { %$c, kind => $c->{kind} // 'suite', public => $c->{public} // 0, redirect_uris => $c->{redirect_uris} // [ $c->{redirect_uri} ] } }
    sub oauth_client_ok ($self, $id, $secret) { my $c = $self->{clients}{$id} or return undef; return (defined $secret && Digest::SHA::sha256_hex($secret) eq ($c->{secret_hash} // '')) ? $c : undef }
    sub register_oauth_app ($self, %m) { die "no tables\n" unless $self->{app_cols}; $self->{clients}{ $m{client_id} } = { %m, kind => 'app', public => 1, redirect_uri => $m{redirect_uris}[0], created_at => 'now' }; push @{ $self->{registrations} }, $m{registered_by}; $self->_audit(undef, 'app.registered', { client => $m{client_id}, name => $m{name}, by => $m{registered_by} }); return $self->oauth_client($m{client_id}) }
    sub registrations_from ($self, $client, $m = 60) { return scalar grep { $_ eq $client } @{ $self->{registrations} } }
    sub oauth_apps ($self) { return [ map { my $cid = $_; +{ %{ $self->oauth_client($cid) }, accounts => scalar(grep { $self->{consents}{$_}{client_id} eq $cid } keys %{ $self->{consents} }), tokens => 0 } } grep { ($self->{clients}{$_}{kind} // '') eq 'app' } sort keys %{ $self->{clients} } ] }
    sub remove_oauth_app ($self, $id, %o) { my $c = $self->{clients}{$id}; return 0 unless $c && ($c->{kind} // '') eq 'app'; delete $self->{clients}{$id}; delete $self->{consents}{$_} for grep { $self->{consents}{$_}{client_id} eq $id } keys %{ $self->{consents} }; delete $self->{tokens}{$_} for grep { ($self->{tokens}{$_}{client_id} // '') eq $id } keys %{ $self->{tokens} }; $self->_audit(undef, 'app.removed', { client => $id }); 1 }
    sub create_oauth_code ($self, %c) { $self->{codes}{ $c{code} } = { %c, expires => $self->{now} + ($c{minutes} // 5) * 60 }; 1 }
    sub take_oauth_code ($self, $raw) { return undef unless defined $raw; my $c = delete $self->{codes}{$raw} or return undef; return undef unless $c->{expires} > $self->{now}; return { %$c } }
    sub create_oauth_token ($self, %t) { $self->{tokens}{ $t{token} } = { %t, expires => $self->{now} + $t{seconds}, scope => $t{scope} // 'write' }; 1 }
    sub oauth_token ($self, $raw, $kind) { my $t = $self->{tokens}{ $raw // '' } or return undef; return undef unless $t->{kind} eq $kind; my $a = $self->{accounts}{ $t->{account_id} }; return { %$t, email => $a->{email}, display_name => $a->{display_name}, expires => $t->{expires} } }
    sub delete_oauth_token ($self, $raw) { return delete $self->{tokens}{ $raw // '' } ? 1 : 0 }
    sub consent ($self, $aid, $cid) { my $k = $self->{consents}{"$aid:$cid"} or return undef; return { %$k } }
    sub grant_consent ($self, $aid, $cid, $scope, %o) { my %s = map { $_ => 1 } split /\s+/, $scope; my $have = $self->{consents}{"$aid:$cid"}; $s{$_} = 1 for split /\s+/, ($have ? $have->{scope} : '');
                                                      my $all = join ' ', grep { $s{$_} } qw(read write offline_access); $self->{consents}{"$aid:$cid"} = { account_id => $aid, client_id => $cid, scope => $all, granted_at => '2026-12-25 15:00:00+00', last_used_at => ($have ? $have->{last_used_at} : undef) };
                                                      $self->_audit($aid, 'app.connected', { client => $cid, scope => $all, %o }); return $all }
    sub consents_of ($self, $aid) { return [ map { my $k = $self->{consents}{$_}; my $c = $self->{clients}{ $k->{client_id} } // {}; +{ %$k, name => $c->{name}, client_uri => $c->{client_uri}, logo_uri => undef, tokens => scalar grep { ($self->{tokens}{$_}{client_id} // '') eq $k->{client_id} && $self->{tokens}{$_}{account_id} == $aid } keys %{ $self->{tokens} } } } sort grep { $self->{consents}{$_}{account_id} == $aid } keys %{ $self->{consents} } ] }
    sub revoke_consent ($self, $aid, $cid, %o) { delete $self->{consents}{"$aid:$cid"} or return 0; delete $self->{tokens}{$_} for grep { ($self->{tokens}{$_}{client_id} // '') eq $cid && $self->{tokens}{$_}{account_id} == $aid } keys %{ $self->{tokens} }; $self->_audit($aid, 'app.revoked', { client => $cid, %o }); 1 }
    sub touch_consent ($self, $aid, $cid) { 1 }
    sub issue_app_tokens ($self, %o) {
        my @s = split /\s+/, $o{scope}; my $offline = grep { $_ eq 'offline_access' } @s; my $scope = (grep { $_ eq 'write' } @s) ? 'write' : 'read';
        my ($a, $r) = (Hearth::Util::random_token(48, 'alnum'), $offline ? Hearth::Util::random_token(48, 'alnum') : undef);
        $self->create_oauth_token(token => $a, kind => 'app', client_id => $o{client_id}, account_id => $o{account_id}, seconds => $o{access_seconds}, scope => $scope);
        $self->create_oauth_token(token => $r, kind => 'refresh', client_id => $o{client_id}, account_id => $o{account_id}, seconds => $o{refresh_days} * 86400, scope => $scope) if $r;
        return { token => $a, refresh_token => $r, expires_in => $o{access_seconds}, scope => join(' ', $scope, ($offline ? 'offline_access' : ())) };
    }
    # the rotation: a spent token has a successor and is refused (the grace path is the real store's, t/61 walks the API's)
    sub app_refresh ($self, $raw, $cid, %o) {
        my $t = $self->{tokens}{ $raw // '' } or return undef;
        return undef unless $t->{kind} eq 'refresh' && $t->{client_id} eq $cid && !$t->{spent} && $self->{consents}{"$t->{account_id}:$cid"};
        $t->{spent} = 1;
        my $n = $self->issue_app_tokens(account_id => $t->{account_id}, client_id => $cid, scope => "$t->{scope} offline_access", access_seconds => $o{access_seconds}, refresh_days => $o{refresh_days});
        $n->{recovered} = 0; return $n;
    }
    sub revoke_app_token ($self, $raw, $cid) { my $t = $self->{tokens}{ $raw // '' }; return 0 unless $t && $t->{client_id} eq $cid && $t->{kind} =~ /^(?:app|refresh)$/; delete $self->{tokens}{$raw}; 1 }
    sub _audit ($self, $id, $event, $d) { push @{ $self->{audit} }, { account_id => $id, event => $event, details => { %$d } }; 1 }
    sub audit ($self, $id, $event, $d = {}) { $self->_audit($id, $event, $d) }
    package FakeQuotas; sub new { bless {}, shift } sub table_ok { 0 }
}

my $store = FakeStore->new;
my $d = tempdir(CLEANUP => 1);
my %cfg = (base_domain => 'example.com', features => { login => { session_days => 7 }, api => {}, identity => {}, web => {} });

# ---- the login service: the authorization server
my $L = Test::Mojo->new('Hearth::Login::App');
$L->app->hearth({ %cfg });
$L->app->store($store);
$L->ua->max_redirects(0);
my %from = ('X-Forwarded-For' => '203.0.113.9');
my %origin = (%from, Origin => 'https://login.example.com');

# the metadata documents
$L->get_ok('/.well-known/oauth-authorization-server')->status_is(200)->header_is('Access-Control-Allow-Origin' => '*')
  ->json_is('/issuer' => 'https://login.example.com')->json_is('/authorization_endpoint' => 'https://login.example.com/oauth/authorize')->json_is('/token_endpoint' => 'https://login.example.com/oauth/token')
  ->json_is('/registration_endpoint' => 'https://login.example.com/oauth/register')->json_is('/revocation_endpoint' => 'https://login.example.com/oauth/revoke')
  ->json_is('/code_challenge_methods_supported' => ['S256'])->json_is('/scopes_supported' => [qw(read write offline_access)])->json_is('/response_types_supported' => ['code'])
  ->json_is('/grant_types_supported' => [qw(authorization_code refresh_token)])->json_is('/token_endpoint_auth_methods_supported' => [qw(none client_secret_post client_secret_basic)])
  ->json_is('/authorization_response_iss_parameter_supported' => Mojo::JSON->true);
$L->get_ok('/.well-known/openid-configuration')->status_is(200)->json_is('/issuer' => 'https://login.example.com', 'the same document under the other name');
{
    my $off = Test::Mojo->new('Hearth::Login::App'); $off->app->hearth({ %cfg, features => { login => { oauth => { registration => 0 } } } }); $off->app->store($store);
    $off->get_ok('/.well-known/oauth-authorization-server')->status_is(200)->json_hasnt('/registration_endpoint', 'registration off: no endpoint named');
    $off->post_ok('/oauth/register' => \%from => json => { redirect_uris => ['https://app.example.com/cb'] })->status_is(403)->json_is('/error' => 'access_denied', 'registration off: refused');
    is_deeply [ Hearth::Login::OAuth::setting_problems({ oauth => { registration => 'maybe', refresh_days => 'x', nope => 1 } }) ],
              [ "features.login.oauth.registration must be true or false (got 'maybe')", 'features.login.oauth.refresh_days must be a whole number', "features.login.oauth: unknown key 'nope'" ], 'the settings are checked';
    is_deeply [ Hearth::Login::OAuth::setting_problems({ oauth => 'yes' }) ], [ 'features.login.oauth must be a mapping: registration, registrations_per_hour, access_seconds, refresh_days' ];
    is_deeply [ Hearth::Login::OAuth::setting_problems({}) ], [], 'no block: nothing to say';
    is Hearth::Login::OAuth::settings($L->app)->{access_seconds}, 3600, 'an app\'s access token: an hour by default';
    is Hearth::Login::OAuth::settings($L->app)->{refresh_days}, 90, 'its refresh token: ninety days';
}

# registration (RFC 7591): public clients, https or loopback redirect URIs, the cap
$L->post_ok('/oauth/register' => \%from => json => { client_name => 'Claude', redirect_uris => ['https://claude.example.com/api/mcp/auth_callback', 'http://localhost:33418/callback'], token_endpoint_auth_method => 'none', client_uri => 'https://claude.example.com' })
  ->status_is(201)->json_like('/client_id' => qr/^app_[A-Za-z0-9]{24}$/)->json_is('/client_name' => 'Claude')->json_is('/token_endpoint_auth_method' => 'none')->json_is('/scope' => 'read write offline_access')
  ->json_is('/grant_types' => [qw(authorization_code refresh_token)])->json_is('/response_types' => ['code'])->json_is('/client_uri' => 'https://claude.example.com')->header_is('Cache-Control' => 'no-store');
my $CID = $L->tx->res->json->{client_id};
ok $store->{clients}{$CID} && $store->{clients}{$CID}{public} && $store->{clients}{$CID}{kind} eq 'app', 'the client is registered as a public app';
is $store->{audit}[-1]{event}, 'app.registered', 'audited'; is $store->{audit}[-1]{details}{by}, '203.0.113.9', 'by the client address';
$L->post_ok('/oauth/register' => \%from => json => { redirect_uris => ['http://evil.example/cb'] })->status_is(400)->json_is('/error' => 'invalid_redirect_uri', 'plain http elsewhere: refused')->json_like('/error_description' => qr/https, or http on localhost/);
$L->post_ok('/oauth/register' => \%from => json => { redirect_uris => ['https://app.example.com/cb#frag'] })->status_is(400)->json_is('/error' => 'invalid_redirect_uri', 'a fragment: refused');
$L->post_ok('/oauth/register' => \%from => json => { redirect_uris => [] })->status_is(400)->json_is('/error' => 'invalid_redirect_uri', 'none: refused');
$L->post_ok('/oauth/register' => \%from => json => { redirect_uris => ['https://app.example.com/cb'], token_endpoint_auth_method => 'client_secret_basic' })->status_is(400)->json_is('/error' => 'invalid_client_metadata', 'a confidential client cannot register itself');
$L->post_ok('/oauth/register' => \%from => json => { redirect_uris => ['https://app.example.com/cb'], scope => 'read admin' })->status_is(400)->json_is('/error' => 'invalid_client_metadata', 'the admin scope does not exist for apps');
$L->post_ok('/oauth/register' => \%from => json => { redirect_uris => ['https://app.example.com/cb'], grant_types => ['password'] })->status_is(400)->json_is('/error' => 'invalid_client_metadata');
$L->post_ok('/oauth/register' => \%from => 'not json')->status_is(400)->json_is('/error' => 'invalid_client_metadata', 'not JSON: refused');
$L->post_ok('/oauth/register' => \%from => json => { redirect_uris => ['http://127.0.0.1:8765/cb'] })->status_is(201)->json_like('/client_name' => qr/^An app at 127\.0\.0\.1$/, 'a loopback URI is fine; a name is made when none was given');
is Hearth::Login::OAuth::clean_name("  My\tlittle\n script\x00 ", 64), 'My little script', 'a name keeps its spaces, one each, and loses control characters';
is Hearth::Login::OAuth::clean_name('x' x 70, 64), 'x' x 64, 'cut to 64'; is Hearth::Login::OAuth::clean_name(" \n ", 64), undef, 'nothing left: none';
my $LOOP = $L->tx->res->json->{client_id};
{
    my $n0 = @{ $store->{registrations} };
    push @{ $store->{registrations} }, ('203.0.113.9') x (10 - $n0);
    $L->post_ok('/oauth/register' => \%from => json => { redirect_uris => ['https://more.example.com/cb'] })->status_is(429)->json_is('/error' => 'rate_limited')->header_is('Retry-After' => 3600, 'the cap: ten an hour per client address');
    $L->post_ok('/oauth/register' => { 'X-Forwarded-For' => '198.51.100.7' } => json => { redirect_uris => ['https://more.example.com/cb'] })->status_is(201, 'another address may still');
    splice @{ $store->{registrations} }, $n0;
}
{
    local $store->{app_cols} = 0;
    $L->post_ok('/oauth/register' => \%from => json => { redirect_uris => ['https://app.example.com/cb'] })->status_is(503)->json_like('/error_description' => qr/identity 012/, 'before the migration: says so');
}

# the authorization request: what is refused before and after the redirect URI is known to be the client's
my $CB = 'https://claude.example.com/api/mcp/auth_callback';
my $V = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';                                               # RFC 7636's example verifier...
my $CH = Mojo::Util::b64_encode(Digest::SHA::sha256($V), '') =~ tr{+/}{-_}r =~ s/=+\z//r;         # ...and its S256 challenge
is $CH, 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', 'the S256 challenge as RFC 7636 computes it';
my $auth = sub (%over) {
    my %q = (response_type => 'code', client_id => $CID, redirect_uri => $CB, scope => 'read write offline_access', state => 'xyz', code_challenge => $CH, code_challenge_method => 'S256', resource => 'https://api.example.com/mcp', %over);
    return '/oauth/authorize?' . join '&', map { defined $q{$_} ? "$_=" . Mojo::Util::url_escape($q{$_}) : () } sort keys %q;
};
$L->get_ok($auth->(client_id => 'nope'))->status_is(400)->content_like(qr/Unknown OAuth client/);
$L->get_ok($auth->(redirect_uri => 'https://evil.example/cb'))->status_is(400)->content_like(qr/not one registered for this app/, 'a redirect URI that is not the client\'s: a plain 400, never a redirect');
$L->get_ok($auth->(code_challenge => undef, code_challenge_method => undef))->status_is(302)->header_like(Location => qr{^https://claude\.example\.com/api/mcp/auth_callback\?.*error=invalid_request.*PKCE.*state=xyz}, 'no PKCE: back to the client with the error and the state');
$L->get_ok($auth->(code_challenge_method => 'plain'))->status_is(302)->header_like(Location => qr/error=invalid_request/, 'plain is not S256');
$L->get_ok($auth->(response_type => 'token'))->status_is(302)->header_like(Location => qr/error=unsupported_response_type/);
$L->get_ok($auth->(scope => 'read admin'))->status_is(302)->header_like(Location => qr/error=invalid_scope/);
$L->get_ok($auth->(resource => 'https://other.example/'))->status_is(302)->header_like(Location => qr/error=invalid_target/, 'a resource that is not the API');
$L->get_ok($auth->())->status_is(302)->header_like(Location => qr{^/login\?next=%2Foauth%2Fauthorize%3F}, 'a stranger signs in first and comes back');
like Mojo::Util::url_unescape(($L->tx->res->headers->location =~ /next=(.*)$/)[0]), qr/code_challenge=\Q$CH\E/, 'with the whole request kept';
# Ann signs in (the cookie), sees the consent page
$L->post_ok('/login' => \%from => form => { email => 'ann@example.com', password => 'open sesame', next => '/account' })->status_is(302);
my $cookie = $L->tx->res->cookie('hearth_session'); ok $cookie, 'signed in';
$L->get_ok($auth->())->status_is(200)->text_is('h1' => 'Allow Claude?')->content_like(qr/asks to act as <strong>ann\@example\.com<\/strong>/)
  ->content_like(qr/see your mail, files, notes, calendar and contacts/)->content_like(qr/change them: send mail/)->content_like(qr/stay connected after you close this page/)
  ->element_exists('form[action=/oauth/authorize] input[name=code_challenge][value="' . $CH . '"]', 'the request travels in the form')->element_exists('button[name=decision][value=allow]')->element_exists('button[name=decision][value=deny]')
  ->content_like(qr/https:\/\/claude\.example\.com/, 'the client\'s address shown')->header_is('Cache-Control' => 'no-store');
is scalar(grep { $_->{event} eq 'app.connected' } @{ $store->{audit} }), 0, 'looking at the page allows nothing';
$L->get_ok($auth->(scope => 'read'))->status_is(200)->content_like(qr/see your mail/)->content_unlike(qr/change them/, 'the page says what was asked and no more');
$L->get_ok($auth->(scope => undef))->status_is(200)->content_like(qr/change them/)->content_like(qr/stay connected/, 'no scope asked: all three');
# Deny
$L->post_ok('/oauth/authorize' => \%origin => form => { response_type => 'code', client_id => $CID, redirect_uri => $CB, scope => 'read write offline_access', state => 'xyz', code_challenge => $CH, code_challenge_method => 'S256', decision => 'deny' })
  ->status_is(302)->header_like(Location => qr/error=access_denied.*state=xyz/, 'denied: back with access_denied');
$L->post_ok('/oauth/authorize' => \%from => form => { response_type => 'code', client_id => $CID, redirect_uri => $CB, code_challenge => $CH, code_challenge_method => 'S256', decision => 'allow' })->status_is(403, 'the decision must come from a page of ours');
# Allow
$L->post_ok('/oauth/authorize' => \%origin => form => { response_type => 'code', client_id => $CID, redirect_uri => $CB, scope => 'read write offline_access', state => 'xyz', code_challenge => $CH, code_challenge_method => 'S256', resource => 'https://api.example.com/mcp', decision => 'allow' })
  ->status_is(302)->header_like(Location => qr/^\Q$CB\E\?code=[A-Za-z0-9]{48}&iss=https%3A%2F%2Flogin\.example\.com&state=xyz$/, 'allowed: the code, iss and state');
my ($CODE) = $L->tx->res->headers->location =~ /code=([A-Za-z0-9]+)/;
is $store->{consents}{"1:$CID"}{scope}, 'read write offline_access', 'the consent recorded';
is $store->{codes}{$CODE}{code_challenge}, $CH, 'the code remembers the challenge'; is $store->{codes}{$CODE}{scope}, 'read write offline_access'; is $store->{codes}{$CODE}{minutes}, 10, 'ten minutes'; is $store->{codes}{$CODE}{resource}, 'https://api.example.com/mcp';
is_deeply [ map { $_->{event} } grep { $_->{event} =~ /^app\./ } @{ $store->{audit} } ], [ 'app.registered', 'app.registered', 'app.registered', 'app.connected' ], 'audited app.connected';
# a second time: the consent covers it, no page
$L->get_ok($auth->(state => 'again'))->status_is(302)->header_like(Location => qr/^\Q$CB\E\?code=.*state=again$/, 'allowed before: straight to the code');
my ($CODE2) = $L->tx->res->headers->location =~ /code=([A-Za-z0-9]+)/;
$L->get_ok($auth->(prompt => 'consent'))->status_is(200)->text_is('h1' => 'Allow Claude?', 'prompt=consent asks again');
$L->get_ok($auth->(scope => 'read', client_id => $LOOP, redirect_uri => 'http://127.0.0.1:8765/cb'))->status_is(200, 'another client: its own consent page');
# prompt=login / max_age=0: the session is not used silently; the person signs in again, then the code (consent covers it: no page)
{
    $store->{sessions}{$_}{created_epoch} -= 100 for keys %{ $store->{sessions} };          # every session so far is a little old
    for my $ask ([ prompt => 'login' ], [ max_age => '0' ], [ prompt => 'login consent' ]) {
        $L->get_ok($auth->(@$ask))->status_is(302)->header_like(Location => qr{^/login\?next=%2Foauth%2Fauthorize%3F}, "$ask->[0]=$ask->[1]: not used silently: the sign-in page");
        my ($next) = Mojo::Util::url_unescape(($L->tx->res->headers->location =~ /next=([^&]*)/)[0]);
        unlike $next, qr/prompt=login|max_age/, 'the way back has neither'; like $next, qr/reauth=\d{10}/, 'but a reauth time';
        like $next, qr/prompt=consent/, 'the other prompt word stays' if $ask->[1] =~ /consent/;
        like $next, qr/code_challenge=\Q$CH\E/, 'and the whole request';
    }
    $L->get_ok($auth->(prompt => 'login'));
    my ($again) = Mojo::Util::url_unescape(($L->tx->res->headers->location =~ /next=([^&]*)/)[0]);
    $L->get_ok($again)->status_is(302)->header_like(Location => qr{^/login\?next=}, 'going back with the OLD session asks again (no skip, no loop)');
    my ($again2) = Mojo::Util::url_unescape(($L->tx->res->headers->location =~ /next=([^&]*)/)[0]);
    my ($t1) = $again =~ /reauth=(\d+)/; my ($t2) = $again2 =~ /reauth=(\d+)/; ok $t2 >= $t1, 'with a fresh reauth time';
    $L->get_ok($auth->(reauth => time - 3600))->status_is(302)->header_like(Location => qr{^/login\?next=}, 'a reauth that is old: asked again');
    $L->get_ok($auth->(reauth => 'soon'))->status_is(302)->header_like(Location => qr{^/login\?next=}, 'a reauth that is no time: asked again');
    $L->get_ok($auth->(reauth => time + 3600))->status_is(302)->header_like(Location => qr{^/login\?next=}, 'one in the future: asked again');
    sleep 1;        # the new session is made after the request (whole seconds)
    $L->post_ok('/login' => \%from => form => { email => 'ann@example.com', password => 'open sesame', next => $again2 })->status_is(302)->header_like(Location => qr{^/oauth/authorize\?}, 'signed in again: back to the request');
    $L->get_ok($again2)->status_is(302)->header_like(Location => qr/^\Q$CB\E\?code=[A-Za-z0-9]{48}&iss=.*state=xyz$/, 'the code is issued (the consent covers it)');
    $L->get_ok($auth->(prompt => 'login', state => 'third'))->status_is(302)->header_like(Location => qr{^/login\?next=}, 'the next prompt=login asks again');
    sleep 1;
    $L->post_ok('/login' => \%from => form => { email => 'ann@example.com', password => 'open sesame', next => '/account' })->status_is(302);     # keep a session for the tests below
    # a stranger with prompt=login: sign in, and the way back does not loop
    my $X = Test::Mojo->new($L->app); $X->ua->max_redirects(0);
    $X->get_ok($auth->(prompt => 'login'))->status_is(302)->header_like(Location => qr{^/login\?next=.*reauth%3D\d+}, 'a stranger: the sign-in page, the way back already carries reauth');
    my ($xn) = Mojo::Util::url_unescape(($X->tx->res->headers->location =~ /next=([^&]*)/)[0]);
    unlike $xn, qr/prompt=login/, 'no prompt=login on the way back';
    sleep 1;
    $X->post_ok('/login' => \%from => form => { email => 'ann@example.com', password => 'open sesame', next => $xn })->status_is(302);
    $X->get_ok($xn)->status_is(302)->header_like(Location => qr/^\Q$CB\E\?code=/, 'after the sign-in: the code, no loop');
}
# an API token is no way to consent
$store->{tokens}{'p' x 48} = { kind => 'personal', client_id => 'hearth-api', account_id => 1, scope => 'write', name => 'laptop', expires => 2_000_000_000 };
{
    my $tk = Test::Mojo->new('Hearth::Login::App'); $tk->app->hearth({ %cfg }); $tk->app->store($store); $tk->ua->max_redirects(0);
    $tk->get_ok($auth->() => { Authorization => 'Bearer ' . ('p' x 48) })->status_is(403)->content_like(qr/Consent is given in a browser/);
}

# the token endpoint: PKCE checked, a code once, the redirect URI as it was, a public client by its id alone
my %tok = (grant_type => 'authorization_code', client_id => $CID, redirect_uri => $CB, code => $CODE, code_verifier => $V);
$L->post_ok('/oauth/token' => \%from => form => { %tok, client_id => 'nope' })->status_is(401)->json_is('/error' => 'invalid_client');
$L->post_ok('/oauth/token' => \%from => form => { %tok, code_verifier => 'wrong' . ('x' x 40) })->status_is(400)->json_is('/error' => 'invalid_grant')->json_like('/error_description' => qr/code_verifier does not match/, 'a wrong verifier: refused');
ok !$store->{codes}{$CODE}, 'and the code is spent on the attempt';
$L->post_ok('/oauth/token' => \%from => form => { %tok })->status_is(400)->json_is('/error' => 'invalid_grant', 'the same code again: nothing');
$L->post_ok('/oauth/token' => \%from => form => { %tok, code => $CODE2, redirect_uri => 'https://claude.example.com/other' })->status_is(400)->json_like('/error_description' => qr/redirect_uri is not the one/, 'a redirect URI that differs');
# a fresh code, the right exchange
$L->get_ok($auth->(state => 's3'))->status_is(302); my ($CODE3) = $L->tx->res->headers->location =~ /code=([A-Za-z0-9]+)/;
$L->post_ok('/oauth/token' => \%from => form => { %tok, code => $CODE3 })->status_is(200)->json_is('/token_type' => 'Bearer')->json_is('/expires_in' => 3600)->json_is('/scope' => 'write offline_access')
  ->json_like('/access_token' => qr/^[A-Za-z0-9]{48}$/)->json_like('/refresh_token' => qr/^[A-Za-z0-9]{48}$/)->header_is('Cache-Control' => 'no-store');
my ($ACCESS, $REFRESH) = @{ $L->tx->res->json }{qw(access_token refresh_token)};
is $store->{tokens}{$ACCESS}{kind}, 'app', 'the access token is of kind app'; is $store->{tokens}{$ACCESS}{client_id}, $CID, 'under the app'; is $store->{tokens}{$ACCESS}{scope}, 'write'; ok !$store->{tokens}{$ACCESS}{session_id}, 'bound to no session';
is $store->{tokens}{$REFRESH}{kind}, 'refresh'; is $store->{tokens}{$REFRESH}{seconds}, 90 * 86400, 'ninety days';
# a client that asked read alone gets no refresh token without offline_access
$L->get_ok($auth->(state => 'r', scope => 'read'))->status_is(302); my ($CODE4) = $L->tx->res->headers->location =~ /code=([A-Za-z0-9]+)/;
$L->post_ok('/oauth/token' => \%from => form => { %tok, code => $CODE4 })->status_is(200)->json_is('/scope' => 'read')->json_hasnt('/refresh_token', 'read alone: an access token and no refresh token');
my $READ = $L->tx->res->json->{access_token};
# the refresh: rotation, the old one dead
$L->post_ok('/oauth/token' => \%from => form => { grant_type => 'refresh_token', client_id => $CID, refresh_token => $REFRESH })->status_is(200)->json_is('/scope' => 'write offline_access')->json_is('/recovered' => Mojo::JSON->false);
my ($ACCESS2, $REFRESH2) = @{ $L->tx->res->json }{qw(access_token refresh_token)};
isnt $REFRESH2, $REFRESH, 'a new refresh token'; isnt $ACCESS2, $ACCESS, 'a new access token';
$L->post_ok('/oauth/token' => \%from => form => { grant_type => 'refresh_token', client_id => $CID, refresh_token => $REFRESH })->status_is(400)->json_is('/error' => 'invalid_grant', 'the spent one is refused');
$L->post_ok('/oauth/token' => \%from => form => { grant_type => 'refresh_token', client_id => $LOOP, refresh_token => $REFRESH2 })->status_is(400)->json_is('/error' => 'invalid_grant', 'another client cannot use it');
$L->post_ok('/oauth/token' => \%from => form => { grant_type => 'password', client_id => $CID })->status_is(400)->json_is('/error' => 'unsupported_grant_type');
# revocation (RFC 7009)
$L->post_ok('/oauth/revoke' => \%from => form => { token => $ACCESS2, client_id => $CID })->status_is(200)->json_is('' => {}, 'revoked: 200 and nothing');
ok !$store->{tokens}{$ACCESS2}, 'the token is gone';
$L->post_ok('/oauth/revoke' => \%from => form => { token => 'nothing', client_id => $CID })->status_is(200, 'an unknown token: 200 all the same');
$L->post_ok('/oauth/revoke' => \%from => form => { token => $ACCESS })->status_is(401)->json_is('/error' => 'invalid_client', 'no client: refused');
# the account page: Connected apps, and Disconnect
$L->get_ok('/account')->status_is(200)->element_exists('nav a[href="#apps"]', 'the menu has Connected apps')->text_like('#apps .panel__title' => qr/Connected apps/)->content_like(qr/<span class="addr">Claude<\/span>/)
  ->content_like(qr/may read and change your things, stays connected/)->element_exists("#apps form[action=/account/apps/revoke] input[value=$CID]");
$L->post_ok('/account/apps/revoke' => \%origin => form => { client_id => $CID })->status_is(302)->header_is(Location => '/account#apps');
ok !$store->{consents}{"1:$CID"}, 'the consent is gone'; ok !$store->{tokens}{$ACCESS} && !$store->{tokens}{$REFRESH2} && !$store->{tokens}{$READ}, 'and every token of the app for the account';
is $store->{audit}[-1]{event}, 'app.revoked'; is $store->{audit}[-1]{details}{via}, 'page';
$L->get_ok('/account')->status_is(200)->text_like('.notice' => qr/The app is disconnected/)->content_like(qr/None\. An app appears here once you allow it/);
$L->post_ok('/account/apps/revoke' => \%origin => form => { client_id => $CID })->status_is(302); $L->get_ok('/account')->text_like('.notice' => qr/No such connected app/);
$L->get_ok($auth->(state => 'after'))->status_is(200)->text_is('h1' => 'Allow Claude?', 'disconnected: the app asks again');
# a session that may only set up a second factor (identity 014, enrol_only) allows no app in: the door sends it to the login (which sends it to enrol)
$_->{enrol_only} = 1 for values %{ $store->{sessions} };
$L->get_ok($auth->(state => 'limited'))->status_is(302)->header_like(Location => qr{^/login\?next=%2Foauth%2Fauthorize}, 'an enrolment-only session: to the login, no consent page');
$L->post_ok('/oauth/authorize' => \%origin => form => { %{ Mojo::URL->new($auth->(state => 'limited'))->query->to_hash }, decision => 'allow' })->status_is(302)->header_like(Location => qr{^/login\?next=}, 'nor may it consent');
delete $_->{enrol_only} for values %{ $store->{sessions} };
$L->get_ok($auth->(state => 'again'))->status_is(200)->text_is('h1' => 'Allow Claude?', 'a full session again: the consent page');
# the realm's own client keeps the plain flow (no PKCE, no consent page, the secret required)
{
    $store->{clients}{roundcube} = { client_id => 'roundcube', name => 'Roundcube', secret_hash => Digest::SHA::sha256_hex('rc-s3cret'), redirect_uri => 'https://webmail.example.com/index.php/login/oauth' };
    $L->get_ok('/oauth/authorize?response_type=code&client_id=roundcube&redirect_uri=https%3A%2F%2Fwebmail.example.com%2Findex.php%2Flogin%2Foauth&state=s')->status_is(302)->header_like(Location => qr{^https://webmail\.example\.com/index\.php/login/oauth\?code=[A-Za-z0-9]+&state=s$}, 'Roundcube: a code at once, as before');
    my ($rc) = $L->tx->res->headers->location =~ /code=([A-Za-z0-9]+)/;
    $L->post_ok('/oauth/token' => \%from => form => { grant_type => 'authorization_code', code => $rc, redirect_uri => 'https://webmail.example.com/index.php/login/oauth', client_id => 'roundcube' })->status_is(401)->json_is('/error' => 'invalid_client', 'the realm client needs its secret');
    $L->post_ok('/oauth/token' => \%from => form => { grant_type => 'authorization_code', code => $rc, redirect_uri => 'https://webmail.example.com/index.php/login/oauth', client_id => 'roundcube', client_secret => 'rc-s3cret' })->status_is(200)->json_is('/scope' => 'email', 'and works as it did');
    $L->post_ok('/oauth/authorize' => \%origin => form => { response_type => 'code', client_id => 'roundcube', redirect_uri => 'https://webmail.example.com/index.php/login/oauth', decision => 'allow' })->status_is(400)->content_like(qr/no consent page/);
}

# ---- the API: the protected resource, an app's token, the connected apps, the MCP server
my $A = Test::Mojo->new('Hearth::API::App');
my $api = $A->app;
$api->hearth({ %cfg });
$api->identity($store);
$api->store_for('quotas', 'Hearth::Quotas', FakeQuotas->new);
$api->docs_dir("$d/docs");
# the reference files the MCP resources read: written from the shipped records, both sets
{
    my @all = @{ $api->abilities };
    my $full = Hearth::API::Reference->new(abilities => \@all, base_domain => 'example.com')->files;
    my $user = Hearth::API::Reference->new(abilities => [ grep { $_->{who} ne 'admin' } @all ], base_domain => 'example.com')->files;
    for my $set ([ '', $full ], [ '/user', $user ]) { for my $name (keys %{ $set->[1] }) { my $p = "$d/docs$set->[0]/$name"; (my $dir = $p) =~ s{/[^/]+$}{}; require File::Path; File::Path::make_path($dir); spew_atomic($p, $set->[1]{$name}) } }
}
my $bearer = sub ($t) { return { %from, Authorization => "Bearer $t" } };
# the documents
$A->get_ok('/.well-known/oauth-protected-resource')->status_is(200)->json_is('/resource' => 'https://api.example.com')->json_is('/authorization_servers' => ['https://login.example.com'])->json_is('/scopes_supported' => [qw(read write offline_access)])->json_is('/bearer_methods_supported' => ['header'])->header_is('Access-Control-Allow-Origin' => '*');
$A->get_ok('/.well-known/oauth-protected-resource/mcp')->status_is(200)->json_is('/resource' => 'https://api.example.com/mcp')->json_like('/resource_name' => qr/MCP/);
$A->get_ok('/.well-known/oauth-authorization-server')->status_is(200)->json_is('/issuer' => 'https://login.example.com')->json_is('/registration_endpoint' => 'https://login.example.com/oauth/register', 'the login\'s metadata, served by the API too');
$A->get_ok('/.well-known/openid-configuration')->status_is(200)->json_is('/token_endpoint' => 'https://login.example.com/oauth/token');
# an app's tokens: Ann allows Claude again and the client gets a write pair and a read token
$store->grant_consent(1, $CID, 'read write offline_access');
my $W = $store->issue_app_tokens(account_id => 1, client_id => $CID, scope => 'read write offline_access', access_seconds => 3600, refresh_days => 90);
my $R = $store->issue_app_tokens(account_id => 1, client_id => $CID, scope => 'read', access_seconds => 3600, refresh_days => 90);
my ($APPW, $APPR) = ($W->{token}, $R->{token});
$A->get_ok('/api/v1/auth/introspect' => $bearer->($APPW))->status_is(200)->json_is('/kind' => 'app')->json_is('/scope' => 'write')->json_is('/email' => 'ann@example.com')->json_is('/name' => 'Claude', 'an app\'s token resolves: kind app, the app\'s name');
$A->get_ok('/api/v1/account' => $bearer->($APPW))->status_is(200)->json_is('/email' => 'ann@example.com')->json_is('/token/kind' => 'app')->json_is('/token/name' => 'Claude', 'the account answers an app\'s token');
$A->get_ok('/api/v1/account' => $bearer->($APPR))->status_is(200)->json_is('/token/scope' => 'read');
$A->post_ok('/api/v1/blocks' => $bearer->($APPR) => json => { address => 'shop.ann@example.com' })->status_is(403)->json_is('/error' => 'this token may only read', 'a read token is refused on a write');
$A->get_ok('/api/v1/auth/tokens' => $bearer->($APPW))->status_is(403)->json_like('/error' => qr/^an app's token may not do this/, 'the auth group is not an app\'s business');
$A->post_ok('/api/v1/auth/tokens' => $bearer->($APPW) => json => { name => 'escape' })->status_is(403, 'nor minting a personal token that would outlive the consent');
$A->patch_ok('/api/v1/account' => $bearer->($APPW) => json => { recovery_email => 'me@example.com' })->status_is(403, 'nor the recovery address');
$A->post_ok('/api/v1/auth/logout' => $bearer->($APPW))->status_is(403)->json_like('/error' => qr/^an app's token may not do this/, 'nor signed out: it is disconnected');
$A->post_ok('/api/v1/auth/admin-token' => $bearer->($APPW) => json => { code => '123456' })->status_is(403, 'an app\'s token never steps up (the auth group)');
# the connected apps over the API, as the person (a personal token)
$A->get_ok('/api/v1/auth/apps' => $bearer->('p' x 48))->status_is(200)->json_is('/total' => 1)->json_is('/items/0/client_id' => $CID)->json_is('/items/0/name' => 'Claude')->json_is('/items/0/scope' => 'read write offline_access')->json_is('/items/0/tokens' => 3)->json_is('/items/0/granted_at' => '2026-12-25T15:00:00Z');
$A->delete_ok('/api/v1/auth/apps/nope' => $bearer->('p' x 48))->status_is(404)->json_is('/error' => 'no such connected app of yours');
$A->get_ok('/api/v1/auth/apps' => $bearer->($APPW))->status_is(403, 'an app cannot list the apps');
# the admin's view (Bob's admin token)
$store->{tokens}{'a' x 48} = { kind => 'admin', client_id => 'hearth-api', account_id => 2, scope => 'admin', session_id => 'sb', expires => 2_000_000_000 }; $store->{sessions}{sb} = { account_id => 2 };
$store->{tokens}{'b' x 48} = { kind => 'access', client_id => 'hearth-api', account_id => 2, scope => 'write', session_id => 'sb', expires => 2_000_000_000 };
$A->get_ok('/api/v1/admin/oauth-clients' => $bearer->('a' x 48))->status_is(200)->json_is('/total' => 3, 'the three registered apps (Claude, the loopback one, the other address\'s)');
{
    my ($cl) = grep { $_->{client_id} eq $CID } @{ $A->tx->res->json->{items} };
    is $cl->{accounts}, 1, 'Claude: one account allowed it'; is $cl->{public}, Mojo::JSON->true; is $cl->{redirect_uris}[0], $CB; is $cl->{registered_by}, '203.0.113.9'; is $cl->{name}, 'Claude';
    ok !(grep { $_->{client_id} eq 'roundcube' } @{ $A->tx->res->json->{items} }), 'the realm\'s own client is not an app';
}
$A->get_ok('/api/v1/admin/oauth-clients' => $bearer->('b' x 48))->status_is(403, 'the admin token is needed');
$A->delete_ok('/api/v1/admin/oauth-clients/roundcube' => $bearer->('a' x 48))->status_is(409)->json_like('/error' => qr/one of the realm's own/, 'a realm client is not removed');
$A->delete_ok('/api/v1/admin/oauth-clients/nope' => $bearer->('a' x 48))->status_is(404);
$A->delete_ok("/api/v1/admin/oauth-clients/$LOOP" => $bearer->('a' x 48))->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/accounts_disconnected' => 0);
ok !$store->{clients}{$LOOP}, 'the app is gone';

# ---- the MCP server
my $PRM = 'Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource"';
my $rpc = sub ($id, $method, $params = undef) { return { jsonrpc => '2.0', (defined $id ? (id => $id) : ()), method => $method, (defined $params ? (params => $params) : ()) } };
my %mcp_h = (%from, Accept => 'application/json, text/event-stream');
$A->post_ok('/mcp' => \%mcp_h => json => $rpc->(1, 'initialize', { protocolVersion => '2025-06-18', capabilities => {}, clientInfo => { name => 'claude-code', version => '2.1' } }))
  ->status_is(401)->header_is('WWW-Authenticate' => $PRM, 'no token: 401 with the protected-resource metadata, what starts the OAuth flow')->json_is('/error' => 'not signed in');
$A->post_ok('/mcp' => { %mcp_h, Authorization => 'Bearer ' . ('z' x 48) } => json => $rpc->(1, 'ping'))->status_is(401)->header_is('WWW-Authenticate' => $PRM, 'a dead token too');
$A->get_ok('/mcp' => $bearer->($APPW))->status_is(405)->header_is(Allow => 'POST')->json_like('/error' => qr/opens no stream/);
$A->delete_ok('/mcp' => $bearer->($APPW))->status_is(405)->json_like('/error' => qr/keeps no sessions/);
$A->post_ok('/mcp' => { %mcp_h, Authorization => "Bearer $APPW", Origin => 'https://evil.example' } => json => $rpc->(1, 'ping'))->status_is(403, 'a foreign origin is refused');
$A->post_ok('/mcp' => { %mcp_h, Authorization => "Bearer $APPW", Origin => 'https://notes.example.com' } => json => $rpc->(1, 'ping'))->status_is(200, 'one of ours is fine');
$A->post_ok('/mcp' => { %mcp_h, Authorization => "Bearer $APPW", 'MCP-Protocol-Version' => '2024-11-05' } => json => $rpc->(1, 'ping'))->status_is(400)->json_like('/error' => qr/speaks the protocol versions 2025-06-18, 2025-03-26/);
$A->post_ok('/mcp' => { %mcp_h, Authorization => "Bearer $APPW", 'MCP-Protocol-Version' => '2025-03-26' } => json => $rpc->(1, 'ping'))->status_is(200)->json_is('/result' => {});
$A->post_ok('/mcp' => { %mcp_h, Authorization => "Bearer $APPW" } => 'not json')->status_is(400)->json_is('/error/code' => -32700);
$A->post_ok('/mcp' => { %mcp_h, Authorization => "Bearer $APPW" } => json => [])->status_is(400)->json_is('/error/code' => -32600);
$A->post_ok('/mcp' => { %mcp_h, Authorization => "Bearer $APPW" } => json => { jsonrpc => '1.0', id => 1, method => 'ping' })->status_is(200)->json_is('/error/code' => -32600);
$A->post_ok('/mcp' => { %mcp_h, Authorization => "Bearer $APPW" } => json => $rpc->(1, 'no/such'))->status_is(200)->json_is('/error/code' => -32601)->json_is('/id' => 1);
# initialize
my $call = sub ($tok, $id, $method, $params = undef) { $A->post_ok('/mcp' => { %mcp_h, Authorization => "Bearer $tok" } => json => $rpc->($id, $method, $params)); return $A->tx->res->json };
my $init = $call->($APPW, 1, 'initialize', { protocolVersion => '2025-06-18', capabilities => {}, clientInfo => { name => 'claude-code', version => '2.1' } });
is $init->{result}{protocolVersion}, '2025-06-18', 'the version asked for'; is $init->{result}{serverInfo}{name}, 'Hearth'; is $init->{result}{serverInfo}{version}, $Hearth::VERSION;
ok exists $init->{result}{capabilities}{tools} && exists $init->{result}{capabilities}{resources} && exists $init->{result}{capabilities}{prompts}, 'tools, resources, prompts';
like $init->{result}{instructions}, qr/acting as ann\@example\.com \(a write token.*\d+ tools\)/, 'the instructions say who and what';
like $init->{result}{instructions}, qr/hearth:\/\/api\/llms\.txt/;
is $call->($APPW, 2, 'initialize', { protocolVersion => '2025-03-26', capabilities => {} })->{result}{protocolVersion}, '2025-03-26';
is $call->($APPW, 3, 'initialize', { protocolVersion => '2024-11-05', capabilities => {} })->{result}{protocolVersion}, '2025-06-18', 'a version we do not speak: ours';
$A->post_ok('/mcp' => { %mcp_h, Authorization => "Bearer $APPW" } => json => $rpc->(undef, 'notifications/initialized'))->status_is(202)->content_is('', 'a notification: 202 and nothing');
# tools/list: by the token
my @all = @{ $api->abilities };
my $expect = sub ($rank, $admin) { return [ map { $_->{id} } grep { my $a = $_; $a->{who} ne 'anyone' && $a->{path} !~ m{^/auth(?:/|$)} && !(exists $a->{mcp} && !$a->{mcp}) && ($a->{who} eq 'admin' ? $admin : ({ read => 1, write => 2 }->{ $a->{scope} } <= $rank)) } @all ] };
my $tw = $call->($APPW, 4, 'tools/list')->{result}{tools};
is_deeply [ map { $_->{name} } @$tw ], $expect->(2, 0), 'a write token: the read and write abilities, none of the auth group, none of the admin, nothing that carries bytes';
ok((grep { $_ eq 'account' } map { $_->{name} } @$tw) && (grep { $_ eq 'calendar-events' } map { $_->{name} } @$tw) && (grep { $_ eq 'contacts-list' } map { $_->{name} } @$tw) && (grep { $_ eq 'mail-send' } map { $_->{name} } @$tw), 'account, calendar-events, contacts-list, mail-send are tools');
ok !(grep { /^(?:drive-download|drive-upload|drive-zip|mail-attachment|notes-export|contacts-vcard|contacts-import)$/ } map { $_->{name} } @$tw), 'the bytes carriers are not';
ok !(grep { /^(?:change-password|create-token|list-sessions|list-apps|sign-in|check-token|admin-token|enrol-totp)$/ } map { $_->{name} } @$tw), 'nor the auth group';
ok !(grep { /^(?:list-accounts|fleet|oauth-clients)$/ } map { $_->{name} } @$tw), 'nor the admin abilities';
my $tr = $call->($APPR, 5, 'tools/list')->{result}{tools};
is_deeply [ map { $_->{name} } @$tr ], $expect->(1, 0), 'a read token: the read abilities alone'; ok @$tr < @$tw, 'fewer than the write token sees';
my $ta = $call->('a' x 48, 6, 'tools/list')->{result}{tools};
is_deeply [ map { $_->{name} } @$ta ], $expect->(3, 1), 'the admin token: the admin abilities too'; ok((grep { $_->{name} eq 'oauth-clients' } @$ta), 'oauth-clients among them');
is_deeply [ map { $_->{name} } @{ $call->('b' x 48, 7, 'tools/list')->{result}{tools} } ], $expect->(2, 0), 'an administrator\'s sign-in token: no admin tool without the step-up';
like $init->{result}{instructions}, qr/\(a write token.*; ${\ scalar @$tw} tools\)/, 'the instructions count them';
# the shape of a tool
my ($ev) = grep { $_->{name} eq 'calendar-events' } @$tw;
is $ev->{title}, 'List events'; like $ev->{description}, qr/HTTP: GET \/api\/v1\/calendar\/events \(signed-in, scope read\)/, 'the description names the call';
is $ev->{inputSchema}{type}, 'object'; is $ev->{inputSchema}{properties}{from}{type}, 'string'; ok !$ev->{inputSchema}{required}, 'nothing required'; is $ev->{annotations}{readOnlyHint}, Mojo::JSON->true;
my ($bl) = grep { $_->{name} eq 'block-address' } @$tw; is_deeply $bl->{inputSchema}{required}, ['address']; is $bl->{annotations}{readOnlyHint}, Mojo::JSON->false; is $bl->{annotations}{destructiveHint}, Mojo::JSON->false;
my ($ua) = grep { $_->{name} eq 'unblock-address' } @$tw; is $ua->{annotations}{destructiveHint}, Mojo::JSON->true; is_deeply $ua->{inputSchema}{required}, ['address'];
my ($ml) = grep { $_->{name} eq 'mail-list' } @$tw; is $ml->{inputSchema}{properties}{limit}{type}, 'string', 'an example given as text stays a string';
my ($dm) = grep { $_->{name} eq 'drive-move' } @$tw; is $dm->{inputSchema}{properties}{paths}{type}, 'array', 'a list in the example: an array'; is $dm->{inputSchema}{properties}{paths}{items}{type}, 'string';
# tools/call: an ability run in-process -- the account, and the test's own abilities for the shapes (a write, a stream, a refusal)
$api->ability(id => 'test-echo', title => 'Echo', method => 'GET', path => '/test/echo/:word', who => 'signed-in', summary => 'Echoes.', response => '{"word": "hi"}',
              params => [ { name => 'word', in => 'path', required => 1, about => 'The word.', example => 'hi' }, { name => 'n', in => 'query', about => 'A count.', example => 2 } ],
              handler => sub ($c) { $c->render(json => { word => $c->param('word'), n => $c->param('n'), by => $c->api_current->{email}, client => $c->tx->remote_address }) });
$api->ability(id => 'test-write', title => 'Write', method => 'POST', path => '/test/write', who => 'signed-in', summary => 'Writes.', response => '{"ok": true}', status => 201,
              params => [ { name => 'what', in => 'body', required => 1, about => 'What.', example => 'bear' }, { name => 'many', in => 'body', about => 'Flags.', example => [ 'a' ] } ],
              handler => sub ($c) { my $b = $c->req->json; $c->audit('test.poked', what => $b->{what}); $c->render(json => { ok => \1, got => $b }, status => 201) });
$api->ability(id => 'test-stream', title => 'Stream', method => 'GET', path => '/test/stream', who => 'signed-in', summary => 'Streams.', response => '{"items": []}',
              handler => sub ($c) { $c->render_later; $c->res->code(200); $c->res->headers->content_type('application/json'); $c->write_chunk('{"items": [1,'); Mojo::IOLoop->timer(0.05 => sub { $c->write_chunk('2,3], "total": 3}'); $c->finish }) });
$api->ability(id => 'test-fail', title => 'Fail', method => 'GET', path => '/test/fail', who => 'signed-in', summary => 'Refuses.', response => '{}', handler => sub ($c) { $c->api_error(409, 'it exists already') });
$api->ability(id => 'test-raw', title => 'Raw', method => 'POST', path => '/test/raw', who => 'signed-in', summary => 'A raw body.', response => '{}', body => '{"kind": "x"}', handler => sub ($c) { $c->render(json => { got => $c->req->json }) });
{
    my ($te) = grep { $_->{name} eq 'test-echo' } @{ $call->($APPW, 9, 'tools/list')->{result}{tools} };
    is $te->{inputSchema}{properties}{n}{type}, 'integer', 'a number in the example: an integer'; is_deeply $te->{inputSchema}{required}, ['word'];
    my ($tf) = grep { $_->{name} eq 'test-write' } @{ $call->($APPW, 9, 'tools/list')->{result}{tools} }; is $tf->{inputSchema}{properties}{many}{type}, 'array';
}
my $r = $call->($APPW, 10, 'tools/call', { name => 'account', arguments => {} });
ok !$r->{error}, 'account: no protocol error' or diag explain $r;
is $r->{result}{isError}, Mojo::JSON->false; is $r->{result}{structuredContent}{email}, 'ann@example.com', 'the account, as the ability answers it'; is $r->{result}{structuredContent}{token}{kind}, 'app';
is $r->{result}{content}[0]{type}, 'text'; like $r->{result}{content}[0]{text}, qr/"email":"ann\@example\.com"/, 'the JSON as text';
$r = $call->($APPW, 11, 'tools/call', { name => 'test-echo', arguments => { word => 'sh op', n => 2 } });
is_deeply $r->{result}{structuredContent}, { word => 'sh op', n => 2, by => 'ann@example.com', client => '203.0.113.9' }, 'a path argument escaped and read back, a query one, the account, the client address';
$r = $call->($APPW, 12, 'tools/call', { name => 'test-write', arguments => { what => 'bear', many => [ 'x', 'y' ] } });
is $r->{result}{isError}, Mojo::JSON->false; is_deeply $r->{result}{structuredContent}{got}, { what => 'bear', many => [ 'x', 'y' ] }, 'a JSON body from the arguments';
is scalar(grep { $_->{event} eq 'test.poked' && ($_->{details}{app} // '') eq 'Claude' } @{ $store->{audit} }), 1, 'the ability\'s own audit row carries the app';
my ($mc) = grep { $_->{event} eq 'mcp.call' && $_->{details}{tool} eq 'test-write' } @{ $store->{audit} }; ok $mc, 'and the call is audited'; is $mc->{details}{status}, 201; is $mc->{details}{via}, 'api'; is $mc->{account_id}, 1;
$r = $call->($APPW, 13, 'tools/call', { name => 'test-stream', arguments => {} });
is_deeply $r->{result}{structuredContent}, { items => [ 1, 2, 3 ], total => 3 }, 'a streamed, chunked answer gathered whole' or diag explain $r;
$r = $call->($APPW, 14, 'tools/call', { name => 'test-fail', arguments => {} });
is $r->{result}{isError}, Mojo::JSON->true; is $r->{result}{content}[0]{text}, '409: it exists already', 'a refusal: isError with the API\'s words'; is $r->{result}{structuredContent}{error}, 'it exists already';
$r = $call->($APPW, 15, 'tools/call', { name => 'test-raw', arguments => { body => { kind => 'y' } } });
is_deeply $r->{result}{structuredContent}{got}, { kind => 'y' }, 'a raw body';
$r = $call->($APPW, 16, 'tools/call', { name => 'test-echo', arguments => {} }); is $r->{error}{code}, -32602; like $r->{error}{message}, qr/word is required/;
$r = $call->($APPW, 17, 'tools/call', { name => 'test-echo', arguments => { word => 'x', nope => 1 } }); is $r->{error}{code}, -32602; like $r->{error}{message}, qr/unknown argument nope/;
$r = $call->($APPR, 18, 'tools/call', { name => 'test-write', arguments => { what => 'x' } }); is $r->{error}{code}, -32602; like $r->{error}{message}, qr/Unknown tool: test-write \(not for this token/, 'a read token on a write ability: not a tool of its';
$r = $call->($APPR, 19, 'tools/call', { name => 'test-echo', arguments => { word => 'x' } }); is $r->{result}{structuredContent}{word}, 'x', 'a read token on a read ability: fine';
$r = $call->($APPW, 20, 'tools/call', { name => 'change-password', arguments => {} }); is $r->{error}{code}, -32602, 'the auth group is never a tool';
$r = $call->($APPW, 21, 'tools/call', { name => 'drive-download', arguments => {} }); is $r->{error}{code}, -32602, 'nor a download';
$r = $call->($APPW, 22, 'tools/call', { name => 'list-accounts', arguments => {} }); is $r->{error}{code}, -32602, 'nor an admin ability without the admin token';
$r = $call->($APPW, 23, 'tools/call', { name => 'nothing-here', arguments => {} }); is $r->{error}{message}, 'Unknown tool: nothing-here';
$r = $call->($APPW, 24, 'tools/call', { name => 'test-echo', arguments => 'x' }); is $r->{error}{code}, -32602;
# a batch (2025-03-26): one array back; notifications alone: 202
$A->post_ok('/mcp' => { %mcp_h, Authorization => "Bearer $APPW" } => json => [ $rpc->(30, 'ping'), $rpc->(undef, 'notifications/initialized'), $rpc->(31, 'tools/call', { name => 'test-echo', arguments => { word => 'b' } }) ])->status_is(200);
my $batch = $A->tx->res->json; is ref $batch, 'ARRAY'; is scalar @$batch, 2, 'two answers for two requests (the notification none)'; is $batch->[1]{result}{structuredContent}{word}, 'b';
$A->post_ok('/mcp' => { %mcp_h, Authorization => "Bearer $APPW" } => json => [ $rpc->(undef, 'notifications/cancelled') ])->status_is(202);
$A->post_ok('/mcp' => { %mcp_h, Authorization => "Bearer $APPW" } => json => { jsonrpc => '2.0', id => 5, result => {} })->status_is(202, 'a response from the client: accepted, nothing to say');
# resources and the prompt
$r = $call->($APPW, 40, 'resources/list'); is_deeply [ map { $_->{uri} } @{ $r->{result}{resources} } ], [ map { "hearth://api/$_" } qw(llms.txt getting-started.md apps-and-ai-clients.md reference.md) ], 'the reference as resources';
$r = $call->($APPW, 41, 'resources/read', { uri => 'hearth://api/llms.txt' }); is $r->{result}{contents}[0]{mimeType}, 'text/plain'; like $r->{result}{contents}[0]{text}, qr/^# Hearth API at api\.example\.com/, 'llms.txt read';
unlike $r->{result}{contents}[0]{text}, qr/list-accounts/, 'the user set for a plain account';
$r = $call->('a' x 48, 42, 'resources/read', { uri => 'hearth://api/llms.txt' }); like $r->{result}{contents}[0]{text}, qr/list-accounts/, 'the full set for an administrator';
$r = $call->($APPW, 43, 'resources/read', { uri => 'hearth://api/apps-and-ai-clients.md' }); like $r->{result}{contents}[0]{text}, qr/claude mcp add --transport http hearth https:\/\/api\.example\.com\/mcp/, 'the apps page tells how to connect';
$r = $call->($APPW, 44, 'resources/read', { uri => 'hearth://api/nope.md' }); is $r->{error}{code}, -32002;
$r = $call->($APPW, 45, 'resources/templates/list'); is_deeply $r->{result}{resourceTemplates}, [];
$r = $call->($APPW, 46, 'prompts/list'); is $r->{result}{prompts}[0]{name}, 'getting-started';
$r = $call->($APPW, 47, 'prompts/get', { name => 'getting-started' }); is $r->{result}{messages}[0]{role}, 'user'; like $r->{result}{messages}[0]{content}{text}, qr/^# Getting started with the Hearth API/;
$r = $call->($APPW, 48, 'prompts/get', { name => 'other' }); is $r->{error}{code}, -32602;
# the disconnected app: its token is dead at the API and at the MCP server at once
$store->revoke_consent(1, $CID, via => 'api');
$A->get_ok('/api/v1/account' => $bearer->($APPW))->status_is(401, 'disconnected: the token opens nothing');
$A->post_ok('/mcp' => { %mcp_h, Authorization => "Bearer $APPW" } => json => $rpc->(50, 'ping'))->status_is(401)->header_is('WWW-Authenticate' => $PRM, 'and the MCP client is sent back into the flow');

# ---- a phone app (RFC 8252): a private-use redirect scheme of the reverse-domain kind is registered, the scheme compared case-
# insensitively; dotless and browser schemes are refused; the authorize and token endpoints send the code to it like any other
{
    $L->post_ok('/oauth/register' => \%from => json => { client_name => 'Hearth for Android', redirect_uris => ['COM.Example.App:/oauth2redirect', 'https://app.example.com/cb'], token_endpoint_auth_method => 'none' })
      ->status_is(201)->json_is('/redirect_uris' => ['com.example.app:/oauth2redirect', 'https://app.example.com/cb'], 'a private-use scheme is taken, its scheme kept in lower case');
    my $PH = $L->tx->res->json->{client_id};
    for my $bad ('myapp:/cb', 'javascript:alert(1)', 'file:///etc/passwd', 'data:text/html,x', 'http://evil.example/cb', 'com.example.app:/cb#frag', 'not a url', 'mailto:a@b.example') {
        $L->post_ok('/oauth/register' => \%from => json => { redirect_uris => [$bad] })->status_is(400)->json_is('/error' => 'invalid_redirect_uri', "refused: $bad");
    }
    $L->tx->res->json; $L->post_ok('/oauth/register' => \%from => json => { redirect_uris => ['myapp:/cb'] })->json_like('/error_description' => qr/https, or http on localhost .* or a private-use scheme of the reverse-domain kind \(com\.example\.app:\/path\)/, 'the rule, said in full');
    $L->post_ok('/oauth/register' => { 'X-Forwarded-For' => '198.51.100.8' } => json => { redirect_uris => ['org.example.thing://callback'] })->status_is(201)->json_is('/client_name' => 'An app at callback')->json_is('/redirect_uris/0' => 'org.example.thing://callback', 'a scheme with an authority: fine, named by its host');
    $L->post_ok('/oauth/register' => { 'X-Forwarded-For' => '198.51.100.8' } => json => { redirect_uris => ['org.example.thing:/cb'] })->status_is(201)->json_is('/client_name' => 'An app at org.example.thing', 'no host: named by its scheme');
    # the round trip to the scheme: Ann's consent, the code at com.example.app:/oauth2redirect, the token with the redirect_uri spelt as the app spells it
    my $RD = 'com.example.app:/oauth2redirect';
    $L->get_ok($auth->(client_id => $PH, redirect_uri => 'com.example.app:/other'))->status_is(400)->content_like(qr/not one registered for this app/, 'another path on the scheme: not registered');
    $L->get_ok($auth->(client_id => $PH, redirect_uri => 'COM.EXAMPLE.APP:/oauth2redirect', state => 'ph1'))->status_is(200)->text_is('h1' => 'Allow Hearth for Android?', 'the scheme in any case: the consent page');
    $L->post_ok('/oauth/authorize' => \%origin => form => { response_type => 'code', client_id => $PH, redirect_uri => $RD, scope => 'read write offline_access', state => 'ph1', code_challenge => $CH, code_challenge_method => 'S256', decision => 'allow' })
      ->status_is(302)->header_like(Location => qr/^com\.example\.app:\/oauth2redirect\?code=[A-Za-z0-9]{48}&iss=https%3A%2F%2Flogin\.example\.com&state=ph1$/, 'allowed: the code travels to the private-use scheme');
    my ($PCODE) = $L->tx->res->headers->location =~ /code=([A-Za-z0-9]+)/;
    is $store->{codes}{$PCODE}{redirect_uri}, $RD, 'the code remembers the redirect URI in its one spelling';
    $L->post_ok('/oauth/token' => \%from => form => { grant_type => 'authorization_code', client_id => $PH, redirect_uri => 'COM.Example.App:/oauth2redirect', code => $PCODE, code_verifier => $V })
      ->status_is(200)->json_is('/token_type' => 'Bearer')->json_is('/scope' => 'write offline_access')->json_like('/access_token' => qr/^[A-Za-z0-9]{48}$/, 'the token: the scheme compared case-insensitively, the rest exactly');
    is $store->{tokens}{ $L->tx->res->json->{access_token} }{kind}, 'app', 'an app token like any other';
    $L->get_ok($auth->(client_id => $PH, redirect_uri => $RD, state => 'ph2'))->status_is(302)->header_like(Location => qr/^com\.example\.app:\/oauth2redirect\?code=/, 'the consent is remembered: straight to the code');
    # the rule as data
    is Hearth::Login::OAuth::redirect_uri_problem('com.example.app:/oauth2redirect'), undef; is Hearth::Login::OAuth::redirect_uri_problem('Org.Example.My-App://cb'), undef, 'case and hyphens';
    like Hearth::Login::OAuth::redirect_uri_problem('myapp:/cb'), qr/private-use scheme/, 'no dot: refused'; like Hearth::Login::OAuth::redirect_uri_problem('javascript:alert(1)'), qr/private-use scheme/; like Hearth::Login::OAuth::redirect_uri_problem('http://a.example/cb'), qr/private-use scheme/, 'plain http elsewhere still refused';
    ok Hearth::Login::OAuth::private_scheme('com.example.app'); ok !Hearth::Login::OAuth::private_scheme('https'); ok !Hearth::Login::OAuth::private_scheme('javascript'); ok !Hearth::Login::OAuth::private_scheme('a.'); ok !Hearth::Login::OAuth::private_scheme('.a');
    is Hearth::Login::OAuth::normalize_redirect_uri('COM.Example.App://CallBack/X'), 'com.example.app://CallBack/X', 'the scheme lowered, the rest as given'; is Hearth::Login::OAuth::normalize_redirect_uri('nonsense'), 'nonsense'; is Hearth::Login::OAuth::normalize_redirect_uri(undef), undef;
}

# ---- the registry: the records and the reference page
{
    my %by = map { $_->{id} => $_ } Hearth::API::Abilities::all();
    is $by{'list-apps'}{path}, '/auth/apps'; is $by{'list-apps'}{scope}, 'read'; is $by{'revoke-app'}{method}, 'DELETE'; is $by{'revoke-app'}{path}, '/auth/apps/:client_id';
    is $by{'oauth-clients'}{who}, 'admin'; is $by{'delete-oauth-client'}{path}, '/admin/oauth-clients/:client_id';
    ok(exists $by{'registrar-add'}{mcp} && !$by{'registrar-add'}{mcp}, 'registrar-add is no MCP tool: a registrar key never goes through an AI client');
    ok((grep { exists $_->{mcp} && !$_->{mcp} && $_->{id} !~ /^(?:chat-|admin-chat-|notification)/ && $_->{id} ne 'registrar-add' } values %by) == 16, 'sixteen records are marked as no MCP tool (bytes in or out: the drive file, upload, a part of an upload and zip, the mail attachment and one MIME part, the notes export, the contacts vcard, export, import, an import\'s failed cards and photo both ways, the calendar import; and app-password-create and app-passwords-require: a password for a program and the rule on the main one are the person\'s)');
    ok((grep { /^admin-chat-/ && $by{$_}{mcp} // 1 } keys %by) == 0, 'nor the administrator\'s chat abilities (the reports carry what a member forwarded: no AI path)');
    ok((grep { /^chat-/ && $by{$_}{mcp} // 1 } keys %by) == 0, 'and every chat ability (docs/chat.md: no MCP, no AI path)');
    ok((grep { /^notification/ && $by{$_}{mcp} // 1 } keys %by) == 0, 'and every notification ability (docs/notifications.md: an AI client is not a device)');
    ok !Hearth::API::App::not_for_apps($by{'check-token'}), 'check-token is for apps'; ok Hearth::API::App::not_for_apps($by{'create-token'}); ok Hearth::API::App::not_for_apps($by{'set-account'}); ok !Hearth::API::App::not_for_apps($by{'account'});
    my $f = Hearth::API::Reference->new(abilities => [ values %by ], base_domain => 'example.com')->files;
    like $f->{'apps-and-ai-clients.md'}, qr/^# Apps and AI clients: OAuth 2\.1 and the MCP server at api\.example\.com/, 'the page';
    like $f->{'apps-and-ai-clients.md'}, qr/https:\/\/login\.example\.com\/oauth\/register/; like $f->{'llms.txt'}, qr/apps-and-ai-clients\.md/, 'linked from the index'; like $f->{'getting-started.md'}, qr/claude mcp add --transport http hearth https:\/\/api\.example\.com\/mcp/;
    # the metadata as data
    my $m = Hearth::Login::OAuth::metadata('example.com', registration => 0); ok !exists $m->{registration_endpoint}; is $m->{issuer}, 'https://login.example.com';
    is Hearth::Login::OAuth::protected_resource('example.com', '/mcp')->{resource}, 'https://api.example.com/mcp';
    ok Hearth::Login::OAuth::verifier_ok($V, $CH); ok !Hearth::Login::OAuth::verifier_ok('short', $CH); ok !Hearth::Login::OAuth::verifier_ok($V, 'other');
    is Hearth::Login::OAuth::scope_of(' write  read '), 'read write', 'scopes in one order'; is Hearth::Login::OAuth::scope_of(undef, 'd'), 'd'; is Hearth::Login::OAuth::scope_of('read admin'), undef;
    is Hearth::Login::OAuth::redirect_uri_problem('https://a.example/cb'), undef; like Hearth::Login::OAuth::redirect_uri_problem('http://a.example/cb'), qr/https, or http on localhost/; is Hearth::Login::OAuth::redirect_uri_problem('http://[::1]:5/cb'), undef; like Hearth::Login::OAuth::redirect_uri_problem('https://'), qr/needs a host/;
    ok Hearth::Identity::Store::consent_covers({ scope => 'read write offline_access' }, 'read offline_access'); ok !Hearth::Identity::Store::consent_covers({ scope => 'read' }, 'read write'); ok !Hearth::Identity::Store::consent_covers(undef, 'read');
    # the migration's promises
    my $sql = do { local (@ARGV, $/) = ("$FindBin::Bin/../schema/identity/012_oauth_apps.sql"); <> };
    like $sql, qr/^-- identity 012:/; like $sql, qr/CREATE TABLE IF NOT EXISTS identity\.oauth_consents/; like $sql, qr/CHECK \(kind IN \('access', 'refresh', 'personal', 'admin', 'app'\)\)/; like $sql, qr/ALTER COLUMN secret_hash DROP NOT NULL/; like $sql, qr/code_challenge text/;
}
# login_hint: a phone that knows the address (from a connect link) sends it; the sign-in page is prefilled with it when it is one
{
    my $U = Test::Mojo->new('Hearth::Login::App'); $U->app->hearth({ %cfg }); $U->app->store($store); $U->ua->max_redirects(0);
    $U->get_ok('/oauth/authorize?response_type=code&client_id=roundcube&redirect_uri=https%3A%2F%2Fwebmail.example.com%2Findex.php%2Flogin%2Foauth&state=s&login_hint=Ann%40Example.test')->status_is(302)
      ->header_like(Location => qr{^/login\?next=.*&email=ann%40example\.test$}, 'login_hint prefills the sign-in page');
    $U->get_ok('/oauth/authorize?response_type=code&client_id=roundcube&redirect_uri=https%3A%2F%2Fwebmail.example.com%2Findex.php%2Flogin%2Foauth&state=s&login_hint=nonsense')->status_is(302)
      ->header_unlike(Location => qr{email=}, '... not when it is no address');
}

done_testing;
