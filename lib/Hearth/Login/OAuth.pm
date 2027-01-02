package Hearth::Login::OAuth;
use v5.36;
use Mojo::URL;
use Mojo::Util ();
use Digest::SHA ();
use JSON::PP ();
use Hearth;
use Hearth::Util ();
use Hearth::Identity::Store ();

# OAuth 2.1 for apps and AI clients (docs/login.md "Apps and AI clients", docs/api.md "Apps and AI clients"): the login
# service is the authorization server of the realm, api.<base_domain> the resource. A client that is not the realm's
# own -- a phone's or a laptop's Claude, a script someone wrote -- registers itself (RFC 7591, public clients only),
# sends the person's browser to /oauth/authorize with PKCE (S256, required), the person signs in as on any site and sees
# the consent page ("<App> asks to ... as <you>", Allow / Deny), and the client trades the code for tokens at
# /oauth/token: an access token that is an API token (identity.oauth_tokens, kind app: good at api.<bd>, at its /mcp
# and at every app of the realm, resolved by api_token_resolve like the rest) and, with offline_access, a refresh
# token rotated with the API's grace window. The account page lists what was allowed under "Connected apps" and
# disconnects it; the API does the same (GET/DELETE /api/v1/auth/apps). The realm's own clients (Roundcube) keep the
# plain code flow Hearth::Login::App had before: a client of kind suite never comes here.
#
#   GET  /.well-known/oauth-authorization-server   the server's metadata (RFC 8414): issuer https://login.<bd>, the endpoints,
#   GET  /.well-known/openid-configuration           the scopes, S256, the auth methods -- the same document at both names,
#                                                    and api.<bd> serves it too (metadata())
#   POST /oauth/register           RFC 7591: {redirect_uris, client_name, client_uri, logo_uri, token_endpoint_auth_method: none,
#                                  grant_types, response_types, scope} -> 201 {client_id, client_id_issued_at, ...}; https
#                                  redirect URIs, http on localhost / 127.0.0.1 / [::1], or a private-use scheme of the
#                                  reverse-domain kind (com.example.app:/oauth2redirect, RFC 8252 7.1: a phone app's); a cap per
#                                  client address an hour; features.login.oauth.registration: false turns it off (403, and the
#                                  metadata names no endpoint)
#   GET  /oauth/authorize          client_id, redirect_uri (one of the registered, exactly), response_type=code, scope (read write
#                                  offline_access; none asked = all three), state, code_challenge + code_challenge_method=S256,
#                                  resource (RFC 8707; the API's address when given), prompt=consent (ask again) -> the sign-in
#                                  first for a stranger, then the consent page, or straight to the code when the account allowed
#                                  this client these scopes before; the code is good ten minutes, once
#   POST /oauth/authorize          the consent page's answer (from a page of ours): decision=allow | deny
#   POST /oauth/token              grant_type=authorization_code (code, redirect_uri, client_id, code_verifier) | refresh_token
#                                  (refresh_token, client_id); a public client sends its id alone, a confidential one its secret
#                                  (client_secret_post or HTTP Basic) -> {access_token, token_type, expires_in, refresh_token, scope}
#   POST /oauth/revoke             RFC 7009: token [, token_type_hint], the client as above -> 200 {} always
#
#   features:
#     login:
#       oauth:
#         registration: true           # may apps register themselves (POST /oauth/register); false: only what an operator registers
#         registrations_per_hour: 10   # how many registrations one client address may make in an hour
#         access_seconds: 3600         # an app's access token (default: features.login.oauth_access_seconds, 3600)
#         refresh_days: 90             # an app's refresh token; each refresh mints a new one with a fresh 90 days
#
# The handlers take the controller and render; they answer the HTTP shapes the RFCs want ({error, error_description}
# as JSON on the token, registration and revocation endpoints; the redirect with error= once the redirect URI is known to
# be the client's, a plain page before). Nothing here is reached by a realm client.

use constant SCOPES   => [qw(read write offline_access)];
use constant DEFAULT_SCOPE => 'read write offline_access';
use constant CODE_MINUTES => 10;
my %SCOPE_WORDS = (read => 'see your mail, files, notes, calendar and contacts -- whatever this realm offers you -- and your account\'s addresses',
                   write => 'change them: send mail, upload and move files, write notes, make events and contacts, block addresses',
                   offline_access => 'stay connected after you close this page, until you disconnect it on your account page');

# ---- the settings ------------------------------------------------------------------------------------------------------

# features.login.oauth.*, with features.login.oauth_access_seconds (the realm clients' setting) behind access_seconds
sub settings ($app) {
    my $f = $app->hearth->{features}{login}; $f = {} unless ref $f eq 'HASH';
    my $o = ref $f->{oauth} eq 'HASH' ? $f->{oauth} : {};
    return { registration => (defined $o->{registration} ? (Hearth::Util::bool($o->{registration}) ? 1 : 0) : 1),
             registrations_per_hour => (defined $o->{registrations_per_hour} && $o->{registrations_per_hour} =~ /^\d+$/ ? $o->{registrations_per_hour} + 0 : 10),
             access_seconds => (defined $o->{access_seconds} && $o->{access_seconds} =~ /^[1-9]\d*$/ ? $o->{access_seconds} + 0 : (defined $f->{oauth_access_seconds} && $f->{oauth_access_seconds} =~ /^[1-9]\d*$/ ? $f->{oauth_access_seconds} + 0 : 3600)),
             refresh_days => (defined $o->{refresh_days} && $o->{refresh_days} =~ /^[1-9]\d*$/ ? $o->{refresh_days} + 0 : 90) };
}
# the problems with the settings, for the feature's check
sub setting_problems ($f) {
    my $o = ref $f eq 'HASH' ? $f->{oauth} : undef;
    return () unless defined $o;
    return ('features.login.oauth must be a mapping: registration, registrations_per_hour, access_seconds, refresh_days') unless ref $o eq 'HASH';
    my @p;
    push @p, "features.login.oauth.registration must be true or false (got '$o->{registration}')" if defined $o->{registration} && (ref $o->{registration} || $o->{registration} !~ /^\s*(?:1|0|true|false|yes|no|on|off)\s*$/i);
    push @p, "features.login.oauth.$_ must be a whole number" for grep { defined $o->{$_} && (ref $o->{$_} || $o->{$_} !~ /^\d+$/) } qw(registrations_per_hour access_seconds refresh_days);
    push @p, "features.login.oauth: unknown key '$_'" for grep { !/^(?:registration|registrations_per_hour|access_seconds|refresh_days)$/ } sort keys %$o;
    return @p;
}

# ---- the metadata documents ---------------------------------------------------------------------------------------------

sub issuer ($bd) { return "https://login.$bd" }
sub api_base ($bd) { return "https://api.$bd" }
# RFC 8414 (and the openid-configuration name clients try second): the login is the issuer, the API the resource
sub metadata ($bd, %o) {
    my $i = issuer($bd);
    my @auth = qw(none client_secret_post client_secret_basic);
    return { issuer => $i, authorization_endpoint => "$i/oauth/authorize", token_endpoint => "$i/oauth/token", revocation_endpoint => "$i/oauth/revoke",
             introspection_endpoint => "$i/oauth/introspect", userinfo_endpoint => "$i/oauth/userinfo",
             ($o{registration} // 1 ? (registration_endpoint => "$i/oauth/register") : ()),
             scopes_supported => [ @{ +SCOPES } ], response_types_supported => ['code'], response_modes_supported => ['query'],
             grant_types_supported => [qw(authorization_code refresh_token)], token_endpoint_auth_methods_supported => \@auth,
             revocation_endpoint_auth_methods_supported => \@auth, code_challenge_methods_supported => ['S256'],
             authorization_response_iss_parameter_supported => JSON::PP::true, subject_types_supported => ['public'],
             service_documentation => api_base($bd) . '/apps-and-ai-clients.md' };
}
# RFC 9728, what an MCP client reads first at api.<bd>/.well-known/oauth-protected-resource[/mcp]: who the authorization
# server is and what scopes mean here. $path is the resource's path ('' for the API itself, '/mcp' for the MCP server).
sub protected_resource ($bd, $path = '') {
    my $b = api_base($bd);
    return { resource => "$b$path", authorization_servers => [ issuer($bd) ], scopes_supported => [qw(read write offline_access)], bearer_methods_supported => ['header'],
             resource_name => "Hearth at $bd" . ($path eq '/mcp' ? ' (MCP)' : ' (API)'), resource_documentation => "$b/apps-and-ai-clients.md" };
}
sub render_metadata ($c, $doc) {
    my $h = $c->res->headers;
    $h->cache_control('public, max-age=300');
    $h->header('Access-Control-Allow-Origin' => '*');      # a public document: a browser-based client may read it from anywhere
    return $c->render(json => $doc);
}

# ---- registration (RFC 7591) ------------------------------------------------------------------------------------------------

# the RFC's error shape, rendered; undef back, so a caller may `return json_error(...)` or test the answer of a helper
sub json_error ($c, $status, $error, $description, %h) {
    $c->res->headers->cache_control('no-store');
    $c->res->headers->header($_ => $h{$_}) for keys %h;
    $c->render(json => { error => $error, error_description => $description }, status => $status);
    return undef;
}
# a redirect URI an app may register: https anywhere (a host, no fragment); plain http on the loopback for a client that
# listens on this machine (Claude Code, a CLI); or a private-use scheme (RFC 8252 7.1) -- a reverse-domain name with at least
# one dot, `com.example.app:/oauth2redirect`, what a phone app registers with its system -- compared case-insensitively.
# Plain http anywhere else, javascript:, file:, data: and every other dotless scheme are refused. undef, or the reason.
use constant SCHEME_RULE => 'a redirect URI is https, or http on localhost / 127.0.0.1 / [::1] for a client on this machine, or a private-use scheme of the reverse-domain kind (com.example.app:/path) for a phone app';
sub redirect_uri_problem ($u) {
    return 'a redirect URI is a string' if !defined $u || ref $u;
    return 'a redirect URI is at most 512 characters' if length $u > 512;
    return 'not a URL' unless $u =~ /^[A-Za-z][A-Za-z0-9+.-]*:/;
    my $url = eval { Mojo::URL->new($u) } or return 'not a URL';
    return 'a redirect URI carries no fragment' if defined $url->fragment;
    my ($scheme, $host) = (lc($url->scheme // ''), lc($url->host // ''));
    if ($scheme eq 'https' || $scheme eq 'http') {
        return 'a redirect URI needs a host' unless length $host;
        return undef if $scheme eq 'https';
        return undef if $host eq 'localhost' || $host eq '127.0.0.1' || $host eq '[::1]' || $host eq '::1';
        return SCHEME_RULE;
    }
    return undef if private_scheme($scheme);
    return SCHEME_RULE;
}
# a private-use scheme of the reverse-domain kind: letters, digits and hyphens in two or more dot-separated words
# (com.example.app, org.example.my-app); never one of the web's or a browser's own
sub private_scheme ($scheme) {
    return 0 unless defined $scheme && lc($scheme) =~ /^[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)+$/;
    return 0 if lc($scheme) =~ /^(?:https?|ftp|file|data|javascript|mailto|tel|sms|ws|wss|about|blob|chrome|vbscript)$/;
    return 1;
}
# the one spelling of a redirect URI: the scheme in lower case (schemes are case-insensitive, RFC 3986 3.1); the rest as given
sub normalize_redirect_uri ($u) { return $u unless defined $u && !ref $u && $u =~ /^([A-Za-z][A-Za-z0-9+.-]*):(.*)\z/s; return lc($1) . ":$2" }
# a name an app gave of itself, fit to show on the consent page: one line, control characters gone, whitespace one space
# each, trimmed, at most $max characters; undef when nothing is left
sub clean_name ($s, $max) { return undef unless defined $s && !ref $s; $s =~ s/\s+/ /g; $s =~ s/\p{Cc}+//g; $s =~ s/^ | $//g; $s = substr($s, 0, $max) =~ s/ $//r if length $s > $max; return length $s ? $s : undef }
sub https_url ($s) { return undef unless defined $s && !ref $s && length $s <= 512 && $s =~ m{^https://[^\s"'<>]+$}; return $s }

sub register ($c) {
    my $app = $c->app;
    my $set = settings($app);
    my $client = $c->tx->remote_address;
    return json_error($c, 403, 'access_denied', 'this realm does not take client registrations: ask its administrator to register the app') unless $set->{registration};
    my $store = $app->store;
    return json_error($c, 503, 'temporarily_unavailable', 'the realm\'s database has no OAuth 2.1 tables yet (identity 012): sudo hearth apply') unless eval { $store->oauth_app_cols };
    my $m = $c->req->json;
    return json_error($c, 400, 'invalid_client_metadata', 'the body must be a JSON object (RFC 7591)') unless ref $m eq 'HASH';
    my $n = eval { $store->registrations_from($client, 60) } // 0;
    return json_error($c, 429, 'rate_limited', "too many registrations from this address in the last hour ($set->{registrations_per_hour} allowed)", 'Retry-After' => 3600) if $n >= $set->{registrations_per_hour};
    my $uris = $m->{redirect_uris};
    return json_error($c, 400, 'invalid_redirect_uri', 'redirect_uris is a list of one to ten URIs') unless ref $uris eq 'ARRAY' && @$uris && @$uris <= 10;
    for my $u (@$uris) { my $why = redirect_uri_problem($u); return json_error($c, 400, 'invalid_redirect_uri', $why) if defined $why }
    my %seen; my @uris = grep { !$seen{$_}++ } map { normalize_redirect_uri($_) } @$uris;
    my $auth = $m->{token_endpoint_auth_method} // 'none';
    return json_error($c, 400, 'invalid_client_metadata', 'only public clients register themselves: token_endpoint_auth_method must be none (PKCE stands in for a secret)') unless !ref $auth && $auth eq 'none';
    my @grants = ref $m->{grant_types} eq 'ARRAY' ? @{ $m->{grant_types} } : qw(authorization_code refresh_token);
    return json_error($c, 400, 'invalid_client_metadata', 'grant_types may hold authorization_code and refresh_token') if grep { ref $_ || !/^(?:authorization_code|refresh_token)$/ } @grants;
    return json_error($c, 400, 'invalid_client_metadata', 'grant_types must hold authorization_code') unless grep { $_ eq 'authorization_code' } @grants;
    my @responses = ref $m->{response_types} eq 'ARRAY' ? @{ $m->{response_types} } : ('code');
    return json_error($c, 400, 'invalid_client_metadata', 'response_types may hold code alone') if grep { ref $_ || $_ ne 'code' } @responses;
    my $scope = scope_of($m->{scope}, DEFAULT_SCOPE);
    return json_error($c, 400, 'invalid_client_metadata', 'scope may hold read, write and offline_access') unless defined $scope;
    my $first = Mojo::URL->new($uris[0]);
    my $name = clean_name($m->{client_name}, 64) // 'An app at ' . ($first->host // $first->scheme // 'somewhere');     # a phone app's private scheme names it
    my $row = eval { $store->register_oauth_app(client_id => 'app_' . Hearth::Util::random_token(24, 'alnum'), name => $name, redirect_uris => \@uris, client_uri => https_url($m->{client_uri}),
                                                logo_uri => https_url($m->{logo_uri}), scope => $scope, registered_by => $client, metadata => $m) };
    unless ($row) { $app->log->error('oauth: an app could not be registered: ' . Hearth::Util::errmsg($@)); return json_error($c, 500, 'server_error', 'the app could not be registered: ' . Hearth::Util::errmsg($@)) }
    $app->log->info("oauth: the app '$name' ($row->{client_id}) registered itself from $client");
    $c->res->headers->cache_control('no-store');
    return $c->render(json => { client_id => $row->{client_id}, client_id_issued_at => time, client_name => $name, redirect_uris => \@uris, token_endpoint_auth_method => 'none',
                                grant_types => [ grep { !$seen{"g$_"}++ } @grants ], response_types => ['code'], scope => $scope,
                                (defined $row->{client_uri} ? (client_uri => $row->{client_uri}) : ()), (defined $row->{logo_uri} ? (logo_uri => $row->{logo_uri}) : ()) }, status => 201);
}
# a scope string checked against the three: the words in the fixed order (no duplicates), the default for none, undef for one we do not know
sub scope_of ($s, $default = undef) {
    return $default unless defined $s && !ref $s && $s =~ /\S/;
    my %ask = map { $_ => 1 } split /\s+/, $s =~ s/^\s+|\s+$//gr;
    return undef if grep { !/^(?:read|write|offline_access)$/ } keys %ask;
    return join ' ', grep { $ask{$_} } @{ +SCOPES };
}

# ---- the authorization code flow with PKCE -----------------------------------------------------------------------------------

sub redirect_with ($c, $uri, %q) {
    my $u = Mojo::URL->new($uri);
    $u->query->merge(map { defined $q{$_} && length $q{$_} ? ($_ => $q{$_}) : () } sort keys %q);
    $c->res->headers->cache_control('no-store');
    return $c->redirect_to($u->to_string);
}
# a plain answer for a request that cannot be sent back to a client (no trusted redirect URI yet); undef back
sub plain ($c, $status, $text) { $c->res->headers->cache_control('no-store'); $c->render(text => "$text\n", status => $status); return undef }

# the request's parameters checked up to the point an error may travel back to the client: { client, redirect_uri, scope,
# state, code_challenge, resource, prompt }, or undef after answering. A client of kind suite never gets here.
sub authorize_request ($c, $client) {
    my %p = map { $_ => ($c->param($_) // '') } qw(response_type redirect_uri scope state code_challenge code_challenge_method resource prompt);
    $p{redirect_uri} = normalize_redirect_uri($p{redirect_uri});     # the scheme case-insensitively, the rest exactly (the registered ones are kept this way)
    return plain($c, 400, 'The redirect URI is not one registered for this app.') unless length $p{redirect_uri} && grep { $_ eq $p{redirect_uri} } @{ $client->{redirect_uris} // [] };
    my $back = sub ($error, $why) { redirect_with($c, $p{redirect_uri}, error => $error, error_description => $why, state => $p{state}, iss => issuer($c->app->base_domain)); return undef };
    return $back->('unsupported_response_type', 'response_type must be code') unless $p{response_type} eq 'code';
    return $back->('invalid_request', 'PKCE is required: code_challenge with code_challenge_method=S256') unless $p{code_challenge} =~ /^[A-Za-z0-9_-]{43,128}$/ && $p{code_challenge_method} eq 'S256';
    my $scope = scope_of($p{scope}, DEFAULT_SCOPE);
    return $back->('invalid_scope', 'scope may hold read, write and offline_access') unless defined $scope;
    my %may = map { $_ => 1 } split /\s+/, ($client->{scope} // DEFAULT_SCOPE);
    return $back->('invalid_scope', 'this app registered for less than it asks') if grep { !$may{$_} } split / /, $scope;
    if (length $p{resource}) {
        my $api = api_base($c->app->base_domain);
        return $back->('invalid_target', "resource must be $api or a path under it") unless $p{resource} eq $api || index($p{resource}, "$api/") == 0;
    }
    return { client => $client, redirect_uri => $p{redirect_uri}, scope => $scope, state => $p{state}, code_challenge => $p{code_challenge}, resource => (length $p{resource} ? $p{resource} : undef), prompt => $p{prompt} };
}
# the code, minted on the session and sent back with state and iss (RFC 9207)
sub issue_code ($c, $s, $r) {
    my $code = Hearth::Util::random_token(48, 'alnum');
    $c->app->store->create_oauth_code(code => $code, client_id => $r->{client}{client_id}, session_id => $s->{session_id}, account_id => $s->{account_id}, redirect_uri => $r->{redirect_uri},
                                       minutes => CODE_MINUTES, code_challenge => $r->{code_challenge}, scope => $r->{scope}, resource => $r->{resource});
    $c->app->log->info("oauth: a code for $r->{client}{name} ($r->{client}{client_id}) as " . Hearth::Util::one_line($s->{email}));
    return redirect_with($c, $r->{redirect_uri}, code => $code, state => $r->{state}, iss => issuer($c->app->base_domain));
}
# the words of the consent page: one line per scope asked for
sub scope_lines ($scope) { return [ map { $SCOPE_WORDS{$_} } grep { $SCOPE_WORDS{$_} } split / /, $scope // '' ] }

# GET /oauth/authorize for an app: a stranger signs in first (and comes back here), a token is no way to consent (a browser
# session is), a consent that covers the scopes skips the page unless prompt=consent, else the page
# not signed in: the sign-in page, back here after; login_hint (OpenID's companion parameter, what a phone sends once a
# connect link named the account) prefills the address when it is one
sub login_url ($c, $next) {
    my $hint = lc($c->param('login_hint') // ''); $hint =~ s/^\s+|\s+$//g;
    return '/login?next=' . Mojo::Util::url_escape($next) . ($hint =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/ && length $hint <= 254 ? '&email=' . Mojo::Util::url_escape($hint) : '');
}
# prompt=login and max_age=0 (OpenID Connect Core 3.1.2.1): an existing session is NOT used silently -- the person signs in again
# (the password, and the second factor when the account has one: the sign-in page's own steps) before a code is issued; the
# consent flow goes on as usual after. The sign-in page sends them back to this address with `prompt=login` (and max_age) taken
# out and `reauth=<unix time of the request>` put in: the request is answered from a session made after that time (and
# the time must be recent, REAUTH_MINUTES), so going back to this address with the old session asks again rather than looping
# or skipping. Other prompt words (consent, none...) are left as they were.
use constant REAUTH_MINUTES => 15;
sub wants_reauth ($c) {
    my $prompt = $c->param('prompt') // '';
    return 1 if grep { $_ eq 'login' } split /\s+/, $prompt;
    my $age = $c->param('max_age');
    return 1 if defined $age && $age =~ /^\s*0+\s*$/;
    return 0;
}
# this request's address without prompt=login and max_age, with reauth=<now>
sub reauth_next ($c) {
    my $q = $c->req->url->query->clone;
    my @rest = grep { $_ ne 'login' } split /\s+/, ($q->param('prompt') // '');
    $q->remove('prompt'); $q->remove('max_age'); $q->remove('reauth');
    $q->append(prompt => join(' ', @rest)) if @rest;
    $q->append(reauth => time);
    return $c->req->url->path->to_string . '?' . $q->to_string;
}
# does the session satisfy a reauth=<time> this request carries (a session of ours made since, within the window)?
sub reauth_ok ($c, $s) {
    my $t = $c->param('reauth');
    return 1 unless defined $t;
    return 0 unless $t =~ /^\d{9,11}$/ && $t <= time + 60 && $t >= time - REAUTH_MINUTES * 60;
    return defined $s->{created_epoch} && $s->{created_epoch} > $t ? 1 : 0;
}
sub authorize ($c, $client) {
    my $r = authorize_request($c, $client) or return;
    my $s = $c->current;
    $s = undef if $s && ($s->{enrol_only} || ($s->{standing} // '') eq 'banned');      # a session that may only set up a second factor (or a banned account) allows no app in
    $s or return $c->redirect_to(login_url($c, wants_reauth($c) ? reauth_next($c) : $c->req->url->path_query));
    if (wants_reauth($c) || defined $c->param('reauth')) {
        # a request that names reauth but no prompt=login is the return from the sign-in page: the session must be the new one
        if (wants_reauth($c) || !reauth_ok($c, $s)) {
            return plain($c, 403, 'Signing in again needs a browser, signed in as yourself; an API token cannot allow an app.') if $s->{api_token};
            return $c->redirect_to(login_url($c, reauth_next($c)));
        }
    }
    return plain($c, 403, 'Consent is given in a browser, signed in as yourself; an API token cannot allow an app.') if $s->{api_token};
    my $have = eval { $c->app->store->consent($s->{account_id}, $client->{client_id}) };
    return issue_code($c, $s, $r) if $r->{prompt} ne 'consent' && Hearth::Identity::Store::consent_covers($have, $r->{scope});
    return consent_page($c, $s, $r);
}
sub consent_page ($c, $s, $r, %o) {
    $c->res->headers->cache_control('no-store');
    my %hidden = map { $_ => ($c->param($_) // '') } qw(response_type client_id redirect_uri scope state code_challenge code_challenge_method resource prompt);
    return $c->render('oauth_consent', s => $s, client => $r->{client}, scope => $r->{scope}, lines => scope_lines($r->{scope}), hidden => \%hidden,
                      client_link => https_url($r->{client}{client_uri}), error => $o{error}, status => ($o{error} ? 400 : 200));
}
# POST /oauth/authorize (from a page of ours): the decision
sub consent ($c, $client) {
    my $r = authorize_request($c, $client) or return;
    my $s = $c->current;
    $s = undef if $s && ($s->{enrol_only} || ($s->{standing} // '') eq 'banned');
    $s or return $c->redirect_to(login_url($c, '/oauth/authorize?' . $c->req->url->query->to_string));
    return plain($c, 403, 'Consent is given in a browser, signed in as yourself; an API token cannot allow an app.') if $s->{api_token};
    my $decision = $c->param('decision') // '';
    if ($decision eq 'allow') {
        eval { $c->app->store->grant_consent($s->{account_id}, $client->{client_id}, $r->{scope}, via => 'page'); 1 }
            or do { $c->app->log->error('oauth: the consent could not be recorded: ' . Hearth::Util::errmsg($@)); return consent_page($c, $s, $r, error => 'The consent could not be recorded: ' . Hearth::Util::errmsg($@)) };
        return issue_code($c, $s, $r);
    }
    $c->app->log->info("oauth: $r->{client}{name} ($r->{client}{client_id}) refused by " . Hearth::Util::one_line($s->{email}));
    return redirect_with($c, $r->{redirect_uri}, error => 'access_denied', error_description => 'the person did not allow it', state => $r->{state}, iss => issuer($c->app->base_domain));
}

# ---- the token endpoint ------------------------------------------------------------------------------------------------------

# the client behind a token or revocation request: client_id and client_secret from the body, or HTTP Basic (RFC 6749 2.3.1).
# ($client, undef) when it checks out -- a public client by its id alone, a confidential one with its secret; (undef, $why)
# otherwise. Shared with the realm clients' path in Hearth::Login::App.
sub client_of ($c) {
    my ($id, $secret) = ($c->param('client_id'), $c->param('client_secret'));
    if ((my $auth = $c->req->headers->authorization // '') =~ /^Basic\s+(\S+)/) { ($id, $secret) = map { defined $_ ? Mojo::Util::url_unescape($_) : undef } split /:/, Mojo::Util::b64_decode($1), 2 }
    return (undef, 'client_id is required') unless defined $id && length $id;
    my $client = eval { $c->app->store->oauth_client($id) } or return (undef, 'no such client');
    if ($client->{public} || !defined $client->{secret_hash}) { return ($client, undef) }
    return (undef, 'the client secret is not right') unless defined $secret && Hearth::Util::same_string(Digest::SHA::sha256_hex($secret), $client->{secret_hash});
    return ($client, undef);
}
# PKCE: BASE64URL(SHA256(verifier)) must be the challenge the code was made with
sub verifier_ok ($verifier, $challenge) {
    return 0 unless defined $verifier && $verifier =~ /^[A-Za-z0-9._~-]{43,128}$/ && defined $challenge;
    my $got = Mojo::Util::b64_encode(Digest::SHA::sha256($verifier), '') =~ tr{+/}{-_}r =~ s/=+\z//r;
    return Hearth::Util::same_string($got, $challenge) ? 1 : 0;
}
sub token_answer ($c, $t) {
    $c->res->headers->cache_control('no-store');
    $c->res->headers->header(Pragma => 'no-cache');
    return $c->render(json => { access_token => $t->{token}, token_type => 'Bearer', expires_in => $t->{expires_in} + 0, scope => $t->{scope},
                                (defined $t->{refresh_token} ? (refresh_token => $t->{refresh_token}) : ()), (exists $t->{recovered} ? (recovered => ($t->{recovered} ? JSON::PP::true : JSON::PP::false)) : ()) });
}
# POST /oauth/token for an app (the client resolved and checked by the caller)
sub token ($c, $client) {
    my $app = $c->app; my $store = $app->store; my $set = settings($app);
    my $grant = $c->param('grant_type') // '';
    if ($grant eq 'authorization_code') {
        my $code = $store->take_oauth_code($c->param('code'));
        return json_error($c, 400, 'invalid_grant', 'the code is unknown, expired or was used already') unless $code;
        return json_error($c, 400, 'invalid_grant', 'the code belongs to another client') unless $code->{client_id} eq $client->{client_id};
        return json_error($c, 400, 'invalid_grant', 'redirect_uri is not the one the code was made for') unless normalize_redirect_uri($c->param('redirect_uri') // '') eq $code->{redirect_uri};
        return json_error($c, 400, 'invalid_grant', 'code_verifier does not match the code_challenge (PKCE S256)') unless verifier_ok($c->param('code_verifier'), $code->{code_challenge});
        # the device the app runs on (identity 029; docs/notifications.md "Devices"), when it names one: device_uuid, device_name,
        # device_kind beside the code -- the tokens belong to it from now on (and their refreshes); a bad one is refused before
        # anything is minted, a device that cannot be made (the account has too many) is left out
        my $device_id;
        if (defined(my $du = $c->param('device_uuid'))) {
            require Hearth::Identity::Devices;
            my $p = eval { Hearth::Identity::Devices::parse({ uuid => $du, name => scalar $c->param('device_name'), kind => scalar $c->param('device_kind') }) }
                or return json_error($c, 400, 'invalid_request', Hearth::Util::errmsg($@) =~ s/^device\./device_/r);
            if (Hearth::Identity::Devices::ready($store)) {
                my $d = eval { Hearth::Identity::Devices::register($store, $code->{account_id}, %$p, addr => $c->tx->remote_address, via => 'oauth') };
                $app->log->warn('oauth: the device was not registered: ' . Hearth::Util::errmsg($@)) unless $d;
                $device_id = $d->{device_id} if $d;
            }
        }
        my $t = eval { $store->issue_app_tokens(account_id => $code->{account_id}, client_id => $client->{client_id}, scope => $code->{scope} // DEFAULT_SCOPE, access_seconds => $set->{access_seconds}, refresh_days => $set->{refresh_days}, device_id => $device_id) };
        unless ($t) { $app->log->error('oauth: tokens could not be minted: ' . Hearth::Util::errmsg($@)); return json_error($c, 500, 'server_error', 'the tokens could not be minted') }
        $app->log->info("oauth: tokens for $client->{name} ($client->{client_id}), account $code->{account_id}, scope $t->{scope}");
        return token_answer($c, $t);
    }
    if ($grant eq 'refresh_token') {
        my $t = eval { $store->app_refresh($c->param('refresh_token'), $client->{client_id}, access_seconds => $set->{access_seconds}, refresh_days => $set->{refresh_days}) };
        if ($@) { $app->log->error('oauth: the refresh failed: ' . Hearth::Util::errmsg($@)); return json_error($c, 500, 'server_error', 'the refresh failed') }
        return json_error($c, 400, 'invalid_grant', 'the refresh token is not valid any more: the person disconnected the app, or it expired -- start the authorization again') unless $t;
        return token_answer($c, $t);
    }
    return json_error($c, 400, 'unsupported_grant_type', 'grant_type must be authorization_code or refresh_token');
}
# POST /oauth/revoke (RFC 7009): 200 whatever the token was, once the client is known
sub revoke ($c) {
    my ($client, $why) = client_of($c);
    return json_error($c, 401, 'invalid_client', $why, 'WWW-Authenticate' => 'Basic realm="oauth"') unless $client;
    my $raw = $c->param('token') // '';
    my $store = $c->app->store;
    if (($client->{kind} // 'suite') eq 'app') { eval { $store->revoke_app_token($raw, $client->{client_id}) } }
    else {
        # a realm client's own tokens: an access or a refresh token of its, by the lookup the realm flow uses
        for my $kind (qw(access refresh)) { my $t = eval { $store->oauth_token($raw, $kind) } or next; $store->delete_oauth_token($raw) if $t->{client_id} eq $client->{client_id}; last }
    }
    $c->res->headers->cache_control('no-store');
    return $c->render(json => {});
}

1;
