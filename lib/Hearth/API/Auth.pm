package Hearth::API::Auth;
use v5.36;
use Hearth::API::Abilities ();
use Digest::SHA qw(sha256_hex);
use POSIX ();
use Time::Local ();
use Mojo::Util ();
use Hearth::Identity::Password;
use Hearth::Identity::Store ();
use Hearth::Identity::TOTP ();
use Hearth::Util ();
use Hearth::App::Metrics ();

# The door of the API (docs/api.md, "Tokens"): sign in and hold a token, refresh it, sign out, see what the
# token is, change the password, the sessions and the personal tokens, accept an invitation. The records are
# Hearth::API::Abilities' (auth(): the contract, and the reference); register($app) adds each with
# $app->ability(...) -- Hearth::API::App's one way to add a route -- bound to the handler here named after its
# id (sign-in -> sign_in). Every handler calls the identity store's functions (Hearth::Identity::Store, "the
# API's tokens"), the same code the sign-in page and the account page run.
#
#   POST   /api/v1/auth/login              sign-in                  {email, password} -> {token, refresh_token, expires_in, account_id,
#                                                                   email, roles, scope}; 401 when they do not match an active account,
#                                                                   429 + Retry-After: 900 when the sign-in throttle is up (the page's);
#                                                                   or Authorization: Basic base64(email:password) with no body, the
#                                                                   standard form (the header wins; 400 when it is not that) -- here only
#   POST   /api/v1/auth/refresh            refresh-token           {refresh_token} -> a new pair; `recovered: true` when the token was
#                                                                   spent in the last five minutes and its answer lost; 401 otherwise
#   POST   /api/v1/auth/logout             sign-out                 the token's session ends, and every token of it; a personal token
#                                                                   is refused with 400 (it is revoked, not signed out)
#   GET    /api/v1/auth/introspect         check-token              {active, account_id, email, display_name, roles, scope, kind, expires_at, name};
#                                                                   kind admin and its expires_at for the one-hour admin token
#   POST   /api/v1/auth/admin-token        admin-token              {code} or {recovery_code}, with a sign-in token of an administrator -> the
#                                                                   one-hour admin token {token, expires_in, expires_at, scope admin}: what every
#                                                                   admin ability takes; 403 + how without an enrolled factor, 401 for a wrong
#                                                                   code, 429 after five wrong ones in ten minutes
#   GET    /api/v1/auth/second-factor      second-factor            {required, enrolled: ["totp"], pending, recovery_codes_left}
#   POST   /api/v1/auth/second-factor/totp enrol-totp               start enrolling an authenticator app: {secret, otpauth, recovery_codes} once
#   POST   /api/v1/auth/second-factor/totp/confirm  confirm-totp    {code}: the first code from the app; the factor counts from then on
#   DELETE /api/v1/auth/second-factor/totp remove-totp              the admin token, or {code} / {recovery_code}: the app and its codes go
#   POST   /api/v1/auth/password           change-password          {current, new} (write); every other session ends, as on the page
#   GET    /api/v1/auth/sessions           list-sessions            items: {id, created_at, last_seen_at, expires_at, client, user_agent, via, current}
#   DELETE /api/v1/auth/sessions/:id       end-session              one session by its id from the list (the current one too)
#   DELETE /api/v1/auth/sessions           sign-out-other-sessions  every session but the token's own (a personal token has none: all go)
#   GET    /api/v1/auth/tokens             list-tokens              the account's personal tokens: {id, name, scope, created_at, last_used_at, expires_at, current}
#   POST   /api/v1/auth/tokens             create-token             {name, scope, expires_days} -> 201 {token, id, name, scope, expires_at}; the
#                                                                   token is shown once; scope read or write -- admin answers 400 (the admin
#                                                                   token above is the one way to the admin abilities)
#   DELETE /api/v1/auth/tokens/:id         revoke-token             the token stops working now
#   GET    /api/v1/auth/apps               list-apps                the apps the account allowed in through OAuth (docs/api.md "Apps and AI
#                                                                   clients"): {client_id, name, client_uri, scope, granted_at, last_used_at, tokens}
#   DELETE /api/v1/auth/apps/:client_id    revoke-app               the app's consent and every token of its for this account go
#   POST   /api/v1/auth/accept-invitation  accept-invitation        {token, password}: the one-time link's token (an invitation, or a reset link)
#                                                                   sets the password and is spent; 410 when it is not valid any more
#
# A session's id in the list is a handle (the first twelve characters of its hash), never the session id itself: that
# one is the cookie, and `Authorization: Bearer <session id>` opens every app of the suite. A personal token's id is
# the same kind of handle (Hearth::Identity::Store::personal_token_id).

my $BEARER = qr/^Bearer\s+([A-Za-z0-9_.~-]{16,256})\s*$/;

sub register ($class, $app) {
    # the records are Hearth::API::Abilities' (the contract); the handler of each is the sub here named after its id
    $app->ability(%$_, handler => Hearth::API::Abilities::handler_of(__PACKAGE__, $_->{id})) for Hearth::API::Abilities::auth();
    return;
}

# ---- helpers ---------------------------------------------------------------------------------------------------

# the JSON body as a hash ({} for no body), or 400 (rendered; undef back) when it is something else
sub body ($c) {
    my $b = $c->req->json;
    return $b if ref $b eq 'HASH';
    return {} unless length($c->req->body // '');
    return $c->api_error(400, 'the body must be a JSON object');
}
sub str ($b, $k) { my $v = $b->{$k}; return (defined $v && !ref $v) ? "$v" : '' }
sub feature ($c, $name, $key, $default) { my $f = $c->app->feature($name); return (ref $f eq 'HASH' && defined $f->{$key}) ? $f->{$key} : $default }
sub token_seconds ($c) { return int(feature($c, 'api', 'token_seconds', 86400)) || 86400 }
sub client ($c) { return $c->tx->remote_address }
sub user_agent ($c) { my $ua = $c->req->headers->user_agent // ''; return length $ua ? substr($ua, 0, 200) : undef }
sub bearer ($c) { my ($raw) = ($c->req->headers->authorization // '') =~ $BEARER; return $raw }
# the public handle of a session: the first twelve characters of its hash (the id itself is the cookie)
sub session_handle ($sid) { return substr(sha256_hex($sid // ''), 0, 12) }
# what a store verb's audit row says of who did it: via api, and a personal token's name (the store's own rows carry
# the event; the API adds no second row of its own for the same deed)
sub via_of ($me) { return (via => 'api', (($me->{kind} // '') eq 'personal' && defined $me->{name} && length $me->{name} ? (token => $me->{name}) : ())) }
sub bool ($x) { return $x ? \1 : \0 }

# a timestamp as the store answers it -- Postgres' '2026-12-24 15:00:00.123+00' (in any offset), or epoch seconds -- as
# ISO 8601 in UTC, 'YYYY-MM-DDTHH:MM:SSZ'; undef stays undef, anything else is passed through as it is
sub iso_time ($ts) {
    return undef unless defined $ts && length $ts;
    return POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime int $ts) if $ts =~ /^\d+(?:\.\d+)?$/;
    my ($Y, $M, $D, $h, $m, $s, $sign, $oh, $om) = $ts =~ /^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)(?:\.\d+)?\s*(?:([+-])(\d\d)(?::?(\d\d))?|Z)?$/ or return "$ts";
    my $epoch = eval { Time::Local::timegm($s, $m, $h, $D, $M - 1, $Y) } // return "$ts";
    $epoch -= ($sign eq '-' ? -1 : 1) * ($oh * 3600 + ($om // 0) * 60) if defined $sign;
    return POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime $epoch);
}

# ---- the handlers ----------------------------------------------------------------------------------------------

# Authorization: Basic base64(email:password), the standard form of a sign-in: what `curl -u you@example.com` sends after
# asking for the password (nothing on the command line, nothing in the shell's history or in ps) and `curl -n` reads from
# a ~/.netrc of mode 0600. Read on the sign-in ability only -- every other reads a bearer token and nothing else -- and
# the header wins over a body. The address and the password, split at the first colon (a password may hold one); a
# header that is not this is answered 400 here and nothing comes back.
sub basic_credentials ($c) {
    my ($b64) = ($c->req->headers->authorization // '') =~ m{^Basic\s+([A-Za-z0-9+/]+={0,2})\s*$};
    my $plain = defined $b64 ? Mojo::Util::decode('UTF-8', Mojo::Util::b64_decode($b64)) : undef;
    return ($1, $2) if defined $plain && $plain =~ /^([^:]*):(.*)\z/s;
    $c->api_error(400, 'the Authorization header is not Basic base64(email:password)');
    return ();
}

sub sign_in ($c) {
    my ($email, $pw);
    if (length($c->req->headers->authorization // '')) { ($email, $pw) = basic_credentials($c) or return }
    else { my $b = body($c) or return; ($email, $pw) = (str($b, 'email'), str($b, 'password')) }
    $email =~ s/^\s+|\s+$//g;
    return $c->api_error(400, 'email and password are required') unless length $email && length $pw;
    my $store = $c->app->identity;
    my $client = client($c);
    # the sign-in page's throttle, through the same store functions: too many failures lately for this address or
    # from this client, and the attempt is refused before the password is even looked at
    my $fails = eval { $store->recent_failures($email, $client, 15) } // 0;
    my $max = int(feature($c, 'login', 'max_failures', 10)) || 10;
    if ($fails >= $max) {
        eval { $store->login_throttled($email, $client) };
        Hearth::App::Metrics::count($c->app, 'hearth_api_signin_throttled_total');     # the daemon's counter: the ApiSignInThrottles alert
        # one journal line per refusal, for the badips feature's rules (docs/badips.md): "throttled" only when this client's own
        # failures reached the limit -- an account under attack from elsewhere must not get its owner's address banned
        $c->app->log->warn(Hearth::Util::throttle_words($email, $client, (eval { $store->recent_failures_from($client, 15) } // 0) >= $max));
        $c->res->headers->header('Retry-After' => 900);
        return $c->api_error(429, 'too many failed sign-ins for this address or from here; wait 15 minutes');
    }
    my $in = $store->api_login($email, $pw, ip => $client, ua => user_agent($c), token_seconds => token_seconds($c),
                               session_days => int(feature($c, 'login', 'session_days', 30)) || 30);
    unless ($in) {
        eval { $store->login_failed($email, $client) };
        $c->app->log->warn('sign-in failed for ' . Hearth::Util::one_line($email) . " from $client");
        return $c->api_error(401, 'that email and password do not match an active account');
    }
    return $c->render(json => { token => $in->{token}, refresh_token => $in->{refresh_token}, expires_in => $in->{expires_in} + 0, token_type => 'Bearer',
                                account_id => $in->{account_id} + 0, email => $in->{email}, roles => $in->{roles}, scope => $in->{scope} });
}

sub refresh_token ($c) {
    my $b = body($c) or return;
    my $raw = str($b, 'refresh_token');
    return $c->api_error(400, 'refresh_token is required') unless length $raw;
    my $r = $c->app->identity->api_refresh($raw, token_seconds => token_seconds($c));
    unless ($r) { $c->res->headers->www_authenticate('Bearer'); return $c->api_error(401, 'that refresh token is not valid any more: sign in again') }
    return $c->render(json => { token => $r->{token}, refresh_token => $r->{refresh_token}, expires_in => $r->{expires_in} + 0, token_type => 'Bearer', recovered => bool($r->{recovered}) });
}

sub sign_out ($c) {
    my $me = $c->api_current;
    return $c->api_error(400, 'a personal token is revoked, not signed out') if ($me->{kind} // '') eq 'personal';
    my $ended = $c->app->identity->end_session_of_token(bearer($c));
    return $c->api_error(401, 'not signed in') unless $ended;
    return $c->render(json => { ok => \1 });
}

sub check_token ($c) {
    my $me = $c->api_current;
    return $c->render(json => { active => \1, account_id => $me->{account_id} + 0, email => $me->{email}, display_name => $me->{display_name},
                                roles => [ Hearth::API::App::roles_of($me) ], scope => $me->{scope} // 'write', kind => $me->{kind},
                                expires_at => iso_time($me->{expires_at}), name => $me->{name} });
}

sub change_password ($c) {
    my $me = $c->api_current;
    my $b = body($c) or return;
    my ($cur, $new) = (str($b, 'current'), str($b, 'new'));
    return $c->api_error(400, 'current and new are required') unless length $cur && length $new;
    my $store = $c->app->identity;
    return $c->api_error(403, 'the current password is not right') unless Hearth::Identity::Password::verify($cur, $store->password_hash($me->{account_id}));
    return $c->api_error(400, 'the new password must be at least 10 characters') if length($new) < 10;
    $store->set_password($me->{account_id}, Hearth::Identity::Password::hash($new), via_of($me));
    my $n = $store->delete_other_sessions($me->{account_id}, $me->{session_id} // '', via_of($me));
    return $c->render(json => { ok => \1, other_sessions_ended => $n + 0 });
}

sub session_row ($s, $me) {
    return { id => session_handle($s->{session_id}), created_at => iso_time($s->{created_at}), last_seen_at => iso_time($s->{last_seen_at}), expires_at => iso_time($s->{expires_at}),
             client => $s->{client}, user_agent => $s->{user_agent}, via => $s->{via}, current => bool(defined $me->{session_id} && $s->{session_id} eq $me->{session_id}) };
}
sub list_sessions ($c) {
    my $me = $c->api_current;
    my @rows = map { session_row($_, $me) } $c->app->identity->sessions_of($me->{account_id});
    return $c->render(json => { items => \@rows, total => scalar @rows });
}
sub end_session ($c) {
    my $me = $c->api_current;
    my $id = $c->param('id') // '';
    my $store = $c->app->identity;
    my ($s) = grep { session_handle($_->{session_id}) eq $id } $store->sessions_of($me->{account_id});
    return $c->api_error(404, 'no such session of yours') unless $s && $store->delete_session($s->{session_id}, via_of($me));
    return $c->render(json => { ok => \1, current => bool(defined $me->{session_id} && $s->{session_id} eq $me->{session_id}) });
}
sub sign_out_other_sessions ($c) {
    my $me = $c->api_current;
    my $n = $c->app->identity->delete_other_sessions($me->{account_id}, $me->{session_id} // '', via_of($me));
    return $c->render(json => { ok => \1, ended => $n + 0 });
}

sub token_row ($t, $me) {
    return { id => $t->{id}, name => $t->{name}, scope => $t->{scope}, created_at => iso_time($t->{created_at}), last_used_at => iso_time($t->{last_used_at}), expires_at => iso_time($t->{expires_at}),
             current => bool(($me->{kind} // '') eq 'personal' && substr($me->{token_hash} // '', 0, 12) eq $t->{id}) };
}
sub list_tokens ($c) {
    my $me = $c->api_current;
    my @rows = map { token_row($_, $me) } @{ $c->app->identity->personal_tokens_of($me->{account_id}) // [] };
    return $c->render(json => { items => \@rows, total => scalar @rows });
}
sub create_token ($c) {
    my $me = $c->api_current;
    my $b = body($c) or return;
    my $name = str($b, 'name') =~ s/^\s+|\s+$//gr;
    my $scope = length str($b, 'scope') ? str($b, 'scope') : 'write';
    my $days = defined $b->{expires_days} && length "$b->{expires_days}" ? "$b->{expires_days}" : 365;
    return $c->api_error(400, 'a token needs a name') unless length $name;
    # no personal token runs the admin abilities: those take the one-hour admin token of the step-up (admin_token), so a
    # token that outlives sign-ins never carries that power
    return $c->api_error(400, Hearth::Identity::Store::ADMIN_NOT_PERSONAL) if $scope eq 'admin';
    return $c->api_error(400, 'a token\'s scope is read or write') unless $scope =~ /^(?:read|write)$/;
    return $c->api_error(400, 'a token lives between 1 and 3650 days') unless $days =~ /^\d+$/ && $days >= 1 && $days <= 3650;
    my $store = $c->app->identity;
    my $raw = eval { $store->create_personal_token($me->{account_id}, name => $name, scope => $scope, days => $days) };
    return $c->api_error(400, $@ =~ s/\s+$//r) unless defined $raw;
    my $id = Hearth::Identity::Store::personal_token_id($raw);
    my ($row) = grep { $_->{id} eq $id } @{ $store->personal_tokens_of($me->{account_id}) // [] };
    return $c->render(json => { token => $raw, id => $id, name => $name, scope => $scope, expires_at => iso_time($row ? $row->{expires_at} : undef) }, status => 201);
}
sub revoke_token ($c) {
    my $me = $c->api_current;
    my $id = $c->param('id') // '';
    return $c->api_error(404, 'no such token of yours') unless $c->app->identity->revoke_personal_token($me->{account_id}, $id);
    return $c->render(json => { ok => \1 });
}

# ---- the connected apps (OAuth 2.1; docs/api.md "Apps and AI clients") -----------------------------------------------------

sub app_row ($k) {
    return { client_id => $k->{client_id}, name => $k->{name}, client_uri => $k->{client_uri}, logo_uri => $k->{logo_uri}, scope => $k->{scope},
             granted_at => iso_time($k->{granted_at}), last_used_at => iso_time($k->{last_used_at}), tokens => ($k->{tokens} // 0) + 0 };
}
sub list_apps ($c) {
    my $me = $c->api_current;
    my @rows = map { app_row($_) } @{ $c->app->identity->consents_of($me->{account_id}) // [] };
    return $c->render(json => { items => \@rows, total => scalar @rows });
}
sub revoke_app ($c) {
    my $me = $c->api_current;
    my $id = $c->param('client_id') // '';
    return $c->api_error(404, 'no such connected app of yours') unless $id =~ /^[A-Za-z0-9_.-]{1,128}$/ && $c->app->identity->revoke_consent($me->{account_id}, $id, via_of($me));
    return $c->render(json => { ok => \1 });
}

# ---- the second factor and the admin step-up ---------------------------------------------------------------------

# does this suite ask its administrators for the factor (features.login.admin_second_factor, on unless switched off)
sub second_factor_required ($c) { my $v = feature($c, 'login', 'admin_second_factor', undef); return defined $v ? Hearth::Util::bool($v) : 1 }
sub is_admin ($me) { return (grep { $_ eq 'admin' } Hearth::API::App::roles_of($me)) ? 1 : 0 }
# the throttle before a code is even looked at: five wrong codes for the account in ten minutes, and the next try is 429
# until they age out (rendered; undef back means go on)
sub code_throttled ($c, $me) {
    my $tries = eval { $c->app->identity->second_factor_tries($me->{account_id}, 10) } // 0;
    return undef if $tries < Hearth::Identity::Store::SECOND_FACTOR_TRIES;
    $c->app->log->warn('second-factor code refused for ' . Hearth::Util::one_line($me->{email}) . ' from ' . client($c) . ': too many wrong codes');
    $c->res->headers->header('Retry-After' => 600);
    $c->api_error(429, 'too many wrong codes for this account; wait ten minutes');
    return 1;
}
# a code that was wrong: the audit row the throttle counts, a journal line, 401 (rendered; undef back)
sub code_wrong ($c, $me) {
    eval { $c->app->identity->second_factor_failed($me->{account_id}, client => client($c), via_of($me)) };
    $c->app->log->warn('second-factor code wrong for ' . Hearth::Util::one_line($me->{email}) . ' from ' . client($c));
    return $c->api_error(401, 'that code is not right');
}
# the code or the recovery code of a body: ('totp'|'recovery', undef) when it checks, (undef, 'why') when neither was sent
sub check_code ($c, $me, $b) {
    my ($code, $rc) = (str($b, 'code'), str($b, 'recovery_code'));
    return (undef, 'code (from the authenticator app) or recovery_code is required') unless length $code || length $rc;
    my $store = $c->app->identity;
    my $how = length $code ? ($store->verify_totp($me->{account_id}, $code) ? 'totp' : undef) : ($store->spend_recovery_code($me->{account_id}, $rc, via_of($me)) ? 'recovery' : undef);
    return ($how, undef);
}

sub admin_token ($c) {
    my $me = $c->api_current;
    my $b = body($c) or return;
    return $c->api_error(400, 'the step-up starts from a sign-in token: a personal or an app\'s token cannot become an admin token') unless ($me->{kind} // '') eq 'session' && defined $me->{session_id};
    return $c->api_error(403, 'needs the admin role') unless is_admin($me);
    my $store = $c->app->identity;
    my $method = 'none';
    if (second_factor_required($c)) {
        my $f = eval { $store->second_factor_of($me->{account_id}) };
        return $c->api_error(403, 'an administrator needs a second factor: enrol one on the account page (or POST /auth/second-factor/totp)', how => '/auth/second-factor') unless $f && $f->{confirmed};
        return if code_throttled($c, $me);
        (my $how, my $why) = check_code($c, $me, $b);
        return $c->api_error(400, $why) if defined $why;
        return code_wrong($c, $me) unless $how;
        $method = $how;
    }
    my $up = $store->admin_step_up($me->{account_id}, $me->{session_id}, method => $method, client => client($c), via_of($me));
    return $c->render(json => { token => $up->{token}, expires_in => $up->{expires_in} + 0, expires_at => iso_time($up->{expires_at}), scope => 'admin', token_type => 'Bearer' });
}

sub second_factor ($c) {
    my $me = $c->api_current;
    my $store = $c->app->identity;
    my $f = $store->second_factor_of($me->{account_id});
    return $c->render(json => { required => bool(is_admin($me) && second_factor_required($c)), enrolled => [ ($f && $f->{confirmed}) ? 'totp' : () ],
                                pending => bool($f && !$f->{confirmed}), recovery_codes_left => ($f && $f->{confirmed}) ? $store->recovery_codes_left($me->{account_id}) + 0 : 0 });
}

sub enrol_totp ($c) {
    my $me = $c->api_current;
    my $store = $c->app->identity;
    my $f = $store->second_factor_of($me->{account_id});
    return $c->api_error(409, 'a second factor is enrolled already: turn it off first (DELETE /auth/second-factor/totp with a current code)') if $f && $f->{confirmed};
    my $e = $store->enrol_totp($me->{account_id});
    return $c->render(json => { secret => $e->{secret}, otpauth => Hearth::Identity::TOTP::otpauth($e->{secret}, $me->{email}, $c->app->base_domain),
                                recovery_codes => $e->{recovery_codes}, confirm => '/auth/second-factor/totp/confirm' });
}

sub confirm_totp ($c) {
    my $me = $c->api_current;
    my $b = body($c) or return;
    my $code = str($b, 'code');
    return $c->api_error(400, 'code is required: the six digits the app shows') unless length $code;
    my $store = $c->app->identity;
    my $f = $store->second_factor_of($me->{account_id});
    return $c->api_error(400, 'nothing to confirm: enrol first (POST /auth/second-factor/totp)') unless $f && !$f->{confirmed};
    return if code_throttled($c, $me);
    return code_wrong($c, $me) unless $store->confirm_totp($me->{account_id}, $code, via_of($me));
    return $c->render(json => { enrolled => \1 });
}

sub remove_totp ($c) {
    my $me = $c->api_current;
    my $b = body($c) or return;
    my $store = $c->app->identity;
    my $f = $store->second_factor_of($me->{account_id});
    return $c->api_error(404, 'no second factor is enrolled') unless $f;
    if (($me->{kind} // '') ne 'admin' && $f->{confirmed}) {
        return if code_throttled($c, $me);
        (my $how, my $why) = check_code($c, $me, $b);
        return $c->api_error(400, $why) if defined $why;
        return code_wrong($c, $me) unless $how;
    }
    $store->remove_second_factor($me->{account_id}, via_of($me));
    return $c->render(json => { enrolled => \0 });
}

sub accept_invitation ($c) {
    my $b = body($c) or return;
    my ($raw, $pw) = (str($b, 'token'), str($b, 'password'));
    return $c->api_error(400, 'token and password are required') unless length $raw && length $pw;
    my $store = $c->app->identity;
    my $t = $raw =~ /^[A-Za-z0-9]{32,128}$/ ? eval { $store->token($raw) } : undef;
    return $c->api_error(410, 'this link is not valid any more') unless $t && ($t->{status} // '') eq 'active';
    return $c->api_error(400, 'the password must be at least 10 characters') if length($pw) < 10;
    $store->set_password($t->{account_id}, Hearth::Identity::Password::hash($pw), via => 'api', link => $t->{kind});
    $store->spend_token($raw);
    $store->delete_other_sessions($t->{account_id}, '', via => 'api');
    return $c->render(json => { ok => \1, email => $t->{email} });
}

1;
