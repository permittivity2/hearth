package Hearth::API::Auth;
use v5.36;
use Digest::SHA qw(sha256_hex);
use POSIX ();
use Time::Local ();
use Mojo::Util ();
use Hearth::Identity::Password;
use Hearth::Identity::Store ();
use Hearth::Identity::TOTP ();
use Hearth::Util ();

# The door of the API (docs/api.md, "Tokens"): sign in and hold a token, refresh it, sign out, see what the
# token is, change the password, the sessions and the personal tokens, accept an invitation. register($app)
# adds the abilities with $app->ability(...) -- Hearth::API::App's one way to add a route; the record is the
# reference -- and every one of them calls the identity store's functions (Hearth::Identity::Store, "the API's
# tokens"), the same code the sign-in page and the account page run.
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
#   POST   /api/v1/auth/accept-invitation  accept-invitation        {token, password}: the one-time link's token (an invitation, or a reset link)
#                                                                   sets the password and is spent; 410 when it is not valid any more
#
# A session's id in the list is a handle (the first twelve characters of its hash), never the session id itself: that
# one is the cookie, and `Authorization: Bearer <session id>` opens every app of the suite. A personal token's id is
# the same kind of handle (Hearth::Identity::Store::personal_token_id).

my $BEARER = qr/^Bearer\s+([A-Za-z0-9_.~-]{16,256})\s*$/;

sub register ($class, $app) {
    $app->ability(
        id => 'sign-in', title => 'Sign in', method => 'POST', path => '/auth/login', who => 'anyone',
        summary => 'Get a token for the account with its email and password.',
        description => 'Makes a session for the account, like the sign-in page, and answers an access token with a refresh token. '
                     . 'Send the access token as `Authorization: Bearer <token>` on every call; it lives `expires_in` seconds (a day by default), '
                     . 'the refresh token as long as the session. The token has the scope `write`, an administrator\'s too: the admin abilities take the one-hour admin token from admin-token, minted with a code from the authenticator app. '
                     . 'The standard form works too, with no body: `Authorization: Basic base64(email:password)`, what `curl -sS -u you@example.com -X POST` sends after '
                     . 'asking for the password (nothing on the command line or in the shell\'s history) and `curl -n` reads from a `~/.netrc` of mode 0600; when both are sent '
                     . 'the header wins. Basic is base64, not secrecy: TLS protects it, as it protects the body.',
        params => [ { name => 'email', in => 'body', required => 1, about => 'The address of the account (or both in the Basic header, with no body).', example => 'you@example.com' },
                    { name => 'password', in => 'body', required => 1, about => 'Its password.', example => '...' } ],
        response => '{"token": "...", "refresh_token": "...", "expires_in": 86400, "token_type": "Bearer", "account_id": 12, "email": "you@example.com", "roles": ["user"], "scope": "write"}',
        notes => [ 'An unknown address answers 401, the same as a wrong password.',
                   'An Authorization header that is not Basic base64(email:password) answers 400. This is the one ability that reads Basic: every other reads a bearer token and nothing else, and answers a Basic header with the usual 401.',
                   'Ten failed sign-ins in fifteen minutes for an address or from a client address answer 429 with `Retry-After: 900` until the window passes.',
                   'The sign-in shows in the account page\'s sessions list as one made through the API, with the client address and user agent.' ],
        handler => \&sign_in);
    $app->ability(
        id => 'refresh-token', title => 'Refresh the token', method => 'POST', path => '/auth/refresh', who => 'anyone',
        summary => 'Trade a refresh token for a new access token and refresh token.',
        description => 'The refresh token is spent and a new pair minted, in one step. A client that lost the answer (the connection dropped) may '
                     . 'present the same refresh token again within five minutes and gets a working pair, flagged `recovered`; a token that was '
                     . 'signed out, or whose successor was already used, answers 401 and the client signs in again.',
        params => [ { name => 'refresh_token', in => 'body', required => 1, about => 'The refresh token from sign-in or the last refresh.', example => '...' } ],
        response => '{"token": "...", "refresh_token": "...", "expires_in": 86400, "token_type": "Bearer", "recovered": false}',
        notes => [ 'The new pair keeps the scope of the one it replaces.' ],
        handler => \&refresh);
    $app->ability(
        id => 'sign-out', title => 'Sign out', method => 'POST', path => '/auth/logout', who => 'signed-in', scope => 'read',
        summary => 'End the token\'s session: this token, its refresh token and every other token of the session stop working.',
        description => 'What the sign-in page\'s sign-out does for the session the token belongs to. A personal token has no session: it is revoked instead (revoke-token), and this answers 400.',
        response => '{"ok": true}',
        notes => [ 'Any token of the session may sign it out, whatever its scope.' ],
        handler => \&sign_out);
    $app->ability(
        id => 'check-token', title => 'Check the token', method => 'GET', path => '/auth/introspect', who => 'signed-in', scope => 'read',
        summary => 'What the token in the Authorization header is: whose, what kind, what scope, until when.',
        description => 'The account behind the token with the token\'s own facts: `kind` is `session` (a sign-in token), `personal`, or `admin` (the one-hour token from admin-token); `name` the personal token\'s name; `expires_at` when the token itself expires -- for an admin token, when the hour is up.',
        response => '{"active": true, "account_id": 12, "email": "you@example.com", "display_name": "You", "roles": ["user"], "scope": "write", "kind": "session", "expires_at": "2026-12-25T10:00:00Z", "name": null}',
        notes => [ 'A token that is not valid any more never gets here: the guard answers 401 `{"error": "not signed in"}`.' ],
        handler => \&check_token);
    $app->ability(
        id => 'change-password', title => 'Change the password', method => 'POST', path => '/auth/password', who => 'signed-in', scope => 'write',
        summary => 'Set a new password; the current one is required.',
        description => 'As on the account page: the current password must be right, the new one at least ten characters, and every other session of the account ends (its tokens with it). The token used here keeps working.',
        params => [ { name => 'current', in => 'body', required => 1, about => 'The password as it is.', example => '...' },
                    { name => 'new', in => 'body', required => 1, about => 'The new password, ten characters or more.', example => '...' } ],
        response => '{"ok": true, "other_sessions_ended": 2}',
        notes => [ 'A wrong current password answers 403 `{"error": "the current password is not right"}`.',
                   'With a personal token there is no session of its own to keep: every session ends.' ],
        handler => \&change_password);
    $app->ability(
        id => 'list-sessions', title => 'List the sessions', method => 'GET', path => '/auth/sessions', who => 'signed-in', scope => 'read',
        summary => 'Where the account is signed in: every live session, the API\'s and the browsers\'.',
        description => 'Newest activity first. `id` is the handle end-session takes; `via` is `api` for a session the API made, null for a browser\'s; `current` marks the session the token used here belongs to.',
        response => '{"items": [{"id": "3f9a1c2b7d4e", "created_at": "2026-12-24T09:00:00Z", "last_seen_at": "2026-12-24T09:30:00Z", "expires_at": "2027-01-23T09:00:00Z", "client": "203.0.113.9", "user_agent": "curl/8.5.0", "via": "api", "current": true}], "total": 1}',
        handler => \&list_sessions);
    $app->ability(
        id => 'end-session', title => 'End a session', method => 'DELETE', path => '/auth/sessions/:id', who => 'signed-in', scope => 'write',
        summary => 'Sign one session out, by its id from the list.',
        description => 'The session and every token of it stop working. Ending the current session is allowed; the token used here then answers 401.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The session\'s id from list-sessions.', example => '3f9a1c2b7d4e' } ],
        response => '{"ok": true, "current": false}',
        notes => [ 'A session that is not the account\'s, or is gone already, answers 404.' ],
        handler => \&end_session);
    $app->ability(
        id => 'sign-out-other-sessions', title => 'Sign out the other sessions', method => 'DELETE', path => '/auth/sessions', who => 'signed-in', scope => 'write',
        summary => 'End every session of the account but the one this token belongs to.',
        description => 'The account page\'s "sign out everywhere else". With a personal token (no session of its own) every session ends.',
        response => '{"ok": true, "ended": 2}',
        handler => \&sign_out_others);
    $app->ability(
        id => 'list-tokens', title => 'List the personal tokens', method => 'GET', path => '/auth/tokens', who => 'signed-in', scope => 'read',
        summary => 'The account\'s personal tokens: name, scope, when made, last used, until when -- never the tokens themselves.',
        description => 'Newest first. `id` is the handle revoke-token takes; `current` marks the token used for this call when it is one of them. The account page lists the same.',
        response => '{"items": [{"id": "9c1d2e3f4a5b", "name": "laptop script", "scope": "write", "created_at": "2026-12-01T10:00:00Z", "last_used_at": "2026-12-24T08:00:00Z", "expires_at": "2027-12-01T10:00:00Z", "current": false}], "total": 1}',
        handler => \&list_tokens);
    $app->ability(
        id => 'create-token', title => 'Make a personal token', method => 'POST', path => '/auth/tokens', who => 'signed-in', scope => 'write', status => 201,
        summary => 'A token of its own for a script or an app: named, scoped, with a life of its own, shown once.',
        description => 'A personal token has no session: it keeps working after the person signs out, until it expires or is revoked (here, or on the account page). '
                     . 'Scope `read` may only read, `write` (the default) reads and writes. There is no personal token for the admin abilities: those run on the one-hour admin token from admin-token, '
                     . 'minted with a code from the authenticator app each time, never on a token that outlives sign-ins. A token cannot make one of a scope above its own.',
        params => [ { name => 'name', in => 'body', required => 1, about => 'What holds it, in a few words (up to 64 characters).', example => 'laptop script' },
                    { name => 'scope', in => 'body', required => 0, about => 'read or write; write when left out.', example => 'write' },
                    { name => 'expires_days', in => 'body', required => 0, about => 'Its life in days, 1 to 3650; 365 when left out.', example => 90 } ],
        response => '{"token": "...", "id": "9c1d2e3f4a5b", "name": "laptop script", "scope": "write", "expires_at": "2027-03-24T10:00:00Z"}',
        notes => [ 'Keep the token in a file of its own, mode 0600: it is not shown again.',
                   'Asking for scope `admin` answers 400 `{"error": "admin abilities run on a one-hour admin token from /auth/admin-token, never on a personal token"}`.' ],
        handler => \&create_token);
    $app->ability(
        id => 'revoke-token', title => 'Revoke a personal token', method => 'DELETE', path => '/auth/tokens/:id', who => 'signed-in', scope => 'write',
        summary => 'The token stops working now.',
        description => 'By its id from the list. Revoking the token used for this call is allowed; it then answers 401.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The token\'s id from list-tokens.', example => '9c1d2e3f4a5b' } ],
        response => '{"ok": true}',
        notes => [ 'A token that is not the account\'s, or is gone already, answers 404.' ],
        handler => \&revoke_token);
    $app->ability(
        id => 'accept-invitation', title => 'Accept an invitation', method => 'POST', path => '/auth/accept-invitation', who => 'anyone',
        summary => 'Set the first password of an invited account with the token from its invitation link.',
        description => 'The invitation link an administrator sent reads login.<base_domain>/reset/<token>; its token is what goes here, with the password to set (ten characters or more). '
                     . 'The link is spent, every session of the account ends, and the account signs in with the new password. A password-reset link\'s token works the same way.',
        params => [ { name => 'token', in => 'body', required => 1, about => 'The token from the link.', example => '...' },
                    { name => 'password', in => 'body', required => 1, about => 'The password to set, ten characters or more.', example => '...' } ],
        response => '{"ok": true, "email": "you@example.com"}',
        notes => [ 'A token that was spent, has expired or is unknown answers 410 `{"error": "this link is not valid any more"}`, so does one of an account that is not active.' ],
        handler => \&accept_invitation);
    # the second factor and the admin step-up (docs/login.md "The second factor"; docs/api.md "Tokens")
    $app->ability(
        id => 'admin-token', title => 'Get the one-hour admin token', method => 'POST', path => '/auth/admin-token', who => 'signed-in', scope => 'write',
        summary => 'Step up: a code from the authenticator app (or a recovery code) with a sign-in token of an administrator buys an admin token for an hour.',
        description => 'Every admin ability takes this token and no other: not an administrator\'s sign-in token (a day on a password alone), never a personal token. '
                     . 'Send a sign-in token of an account with the admin role and the six-digit code the authenticator app shows now (or one of the recovery codes, spent by this); '
                     . 'the answer is a token of scope `admin`, kind `admin`, bound to the same session, good for `expires_in` seconds (an hour) -- then step up again, there is no refresh. '
                     . 'The step-up is audited (`admin.step_up`), and the account page shows the last ones.',
        params => [ { name => 'code', in => 'body', required => 0, about => 'The six digits the authenticator app shows now.', example => '492039' },
                    { name => 'recovery_code', in => 'body', required => 0, about => 'One of the recovery codes instead, used once.', example => 'K7PQ2-XM4HC' } ],
        response => '{"token": "...", "expires_in": 3600, "expires_at": "2026-12-24T11:00:00Z", "scope": "admin", "token_type": "Bearer"}',
        notes => [ 'Without an enrolled authenticator app: 403 `{"error": "an administrator needs a second factor: enrol one on the account page (or POST /auth/second-factor/totp)", "how": "/auth/second-factor"}`.',
                   'A wrong code answers 401 `{"error": "that code is not right"}`; after five wrong codes in ten minutes the account answers 429 with `Retry-After: 600` until they age out.',
                   'An account without the admin role answers 403 `{"error": "needs the admin role"}`; a personal token answers 400: the step-up starts from a sign-in.',
                   'A suite with `features.login.admin_second_factor: false` mints the token on the sign-in token alone, no code asked.' ],
        handler => \&admin_token);
    $app->ability(
        id => 'second-factor', title => 'Show my second factor', method => 'GET', path => '/auth/second-factor', who => 'signed-in', scope => 'write',
        summary => 'Whether this account needs a second factor, what is enrolled, and how many recovery codes are left.',
        description => '`required` is true for an administrator on a suite that asks admins for the factor (the default). `enrolled` lists the confirmed factors (`totp`: an authenticator app); `pending` says an enrolment was started and awaits its first code.',
        response => '{"required": true, "enrolled": ["totp"], "pending": false, "recovery_codes_left": 10}',
        handler => \&second_factor);
    $app->ability(
        id => 'enrol-totp', title => 'Enrol an authenticator app', method => 'POST', path => '/auth/second-factor/totp', who => 'signed-in', scope => 'write',
        summary => 'Start enrolling an authenticator app: the key for it, the otpauth link a QR carries, and ten recovery codes -- shown once.',
        description => 'Add the key to the app (type `secret` in, or make a QR of `otpauth` and scan it), then send the app\'s first code to confirm-totp: the factor counts only from then. '
                     . 'Keep the recovery codes where you keep passwords: each works once in place of the app. Starting again before confirming replaces the key and the codes.',
        response => '{"secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "otpauth": "otpauth://totp/example.com:you@example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=example.com&algorithm=SHA1&digits=6&period=30", "recovery_codes": ["K7PQ2-XM4HC", "..."], "confirm": "/auth/second-factor/totp/confirm"}',
        notes => [ 'While a confirmed app is enrolled this answers 409: turn that one off first (remove-totp, with a current code), so a leaked token cannot swap the factor.',
                   'The key is kept sealed under the suite\'s login secret; nothing here is shown a second time.' ],
        handler => \&enrol_totp);
    $app->ability(
        id => 'confirm-totp', title => 'Confirm the authenticator app', method => 'POST', path => '/auth/second-factor/totp/confirm', who => 'signed-in', scope => 'write',
        summary => 'The first code from the app proves it has the key; the factor counts from now on.',
        params => [ { name => 'code', in => 'body', required => 1, about => 'The six digits the app shows now.', example => '492039' } ],
        response => '{"enrolled": true}',
        notes => [ 'Nothing pending answers 400; a wrong code 401 `{"error": "that code is not right"}` (the same throttle as the step-up).' ],
        handler => \&confirm_totp);
    $app->ability(
        id => 'remove-totp', title => 'Turn the authenticator app off', method => 'DELETE', path => '/auth/second-factor/totp', who => 'signed-in', scope => 'write',
        summary => 'The app and its recovery codes stop counting: with the admin token, or with a current code.',
        description => 'Send the one-hour admin token, or a sign-in or personal token with `code` (the app\'s six digits) or `recovery_code` in the body. An administrator on a suite that asks for the factor is sent to enrol again at the next admin ability.',
        params => [ { name => 'code', in => 'body', required => 0, about => 'The six digits the app shows now (not needed with the admin token).', example => '492039' },
                    { name => 'recovery_code', in => 'body', required => 0, about => 'A recovery code instead.', example => 'K7PQ2-XM4HC' } ],
        response => '{"enrolled": false}',
        notes => [ 'No app enrolled answers 404; a wrong code 401; the throttle of the step-up applies.' ],
        handler => \&remove_totp);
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

sub refresh ($c) {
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
sub sign_out_others ($c) {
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
    return $c->api_error(400, 'the step-up starts from a sign-in token: a personal token cannot become an admin token') unless ($me->{kind} // '') eq 'session' && defined $me->{session_id};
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
