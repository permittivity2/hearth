package Hearth::API::Auth;
use v5.36;
use Hearth::API::Abilities ();
use Digest::SHA qw(sha256_hex);
use POSIX ();
use Time::Local ();
use Mojo::Util ();
use Hearth::Identity::Password;
use Hearth::Identity::Store ();
use Hearth::Identity::Throttle ();
use Hearth::Identity::Security ();
use Hearth::Identity::Admin ();
use Hearth::Identity::TOTP ();
use Hearth::Identity::FactorMail ();
use Hearth::Identity::Lock ();
use Hearth::Security::Notice ();
use Hearth::Util ();
use Hearth::App::Metrics ();
use Hearth::API::Devices ();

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
#                                                                   `device` {uuid, name, kind} in the body (optional, identity 029): the
#                                                                   session and its tokens belong to that device (Hearth::API::Devices); the
#                                                                   answer adds `device`, or `device_error` when it could not be made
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
#   GET    /api/v1/auth/second-factor      second-factor            {required, enrolled: ["totp", "mail"], mail_to, pending, recovery_codes_left, recovery_email,
#                                                                   recovery_email_confirmed, challenge, trusted_browsers}
#   POST   /api/v1/auth/second-factor/totp enrol-totp               start enrolling an authenticator app: {secret, otpauth, recovery_codes} once
#   POST   /api/v1/auth/second-factor/totp/confirm  confirm-totp    {code}: the first code from the app; the factor counts from then on
#   DELETE /api/v1/auth/second-factor/totp remove-totp              the admin token, or {code} / {recovery_code}: the app and its codes go
#   POST   /api/v1/auth/login/second-factor sign-in-second-factor   {attempt, code | recovery_code | send: "mail" | trust}: the second step of a sign-in
#                                                                   that answered 403 "needs a second factor" -> the token pair (identity 013)
#   POST   /api/v1/auth/second-factor/mail enable-mail-factor       the code by mail on (the confirmed recovery address, outside the realm)
#   DELETE /api/v1/auth/second-factor/mail remove-mail-factor       the admin token, or {code} / {recovery_code}: off
#   POST   /api/v1/auth/second-factor/mail/send  send-mail-code     202 {sent, to, expires_in}: a code and an approve link to the recovery address, for this session
#   POST   /api/v1/auth/second-factor/recovery-codes  new-recovery-codes  the admin token or a code: ten fresh codes, once
#   POST   /api/v1/auth/recovery-address/confirm  confirm-recovery-address  202 {sent, to}: the confirmation link, mailed
#   GET    /api/v1/auth/browsers           list-browsers            the trusted browsers: {id, name, client, created_at, last_seen_at, expires_at, current}
#   DELETE /api/v1/auth/browsers/:id       forget-browser           one; DELETE /api/v1/auth/browsers  forget-browsers  every one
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
# one is the cookie, and `Authorization: Bearer <session id>` opens every app of the realm. A personal token's id is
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
# the realm's sign-in security settings (Hearth::Identity::Security), once a request
sub security ($c) { return $c->stash->{'hearth.security'} //= Hearth::Identity::Security::current($c->app->identity, $c->app->hearth) }
# a chosen password's refusal in the API's words ("the <what> must be at least N characters", "the <what> is too easy to
# guess: <why>"), or undef -- the realm's shortest password and whether easy ones are refused
sub password_refusal ($c, $pw, $what, %who) {
    my $v = eval { security($c) } // { min_length => 10, weak_check => 1 };
    return "$what must be at least $v->{min_length} characters" if length($pw) < $v->{min_length};
    return undef unless $v->{weak_check};
    my $why = Hearth::Identity::Password::weak($pw, %who, realm => $c->app->base_domain);
    return defined $why ? "$what is too easy to guess: $why" : undef;
}
# a new password's revocations (Hearth::Identity::Store::revoke_access; docs/login.md "What a new password ends"): the counts
# as the answers carry them in `revoked` -- { sessions, tokens, apps, browsers }, numbers. A store without it (a fake in a
# test) ends the sessions alone, as before.
sub revoke_access ($store, $id, %o) {
    my $n = $store->can('revoke_access') ? $store->revoke_access($id, %o) : { sessions => $store->delete_other_sessions($id, $o{keep} // ''), tokens => 0, apps => 0, browsers => 0 };
    return { map { $_ => ($n->{$_} // 0) + 0 } qw(sessions tokens apps browsers) };
}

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

# the account's count reached, not the client's: a trusted device's token of that very account in the body lets it on (the
# password still has to be right; security review 2026-12-30, #6)
sub trusted_past_throttle ($c, $store, $email, $t) {
    return 0 unless ($t->{by} // '') eq 'account' && $store->can('trusted_browser');
    my $browser = ref $c->req->json eq 'HASH' ? str($c->req->json, 'browser') : '';
    return 0 unless length $browser;
    my $a = $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/ ? eval { $store->find($email) } : undef;
    return 0 unless $a && ($a->{status} // '') eq 'active';
    return eval { $store->trusted_browser($browser, $a->{account_id}) } ? 1 : 0;
}

sub sign_in ($c) {
    my ($email, $pw);
    if (length($c->req->headers->authorization // '')) { ($email, $pw) = basic_credentials($c) or return }
    else { my $b = body($c) or return; ($email, $pw) = (str($b, 'email'), str($b, 'password')) }
    $email =~ s/^\s+|\s+$//g;
    return $c->api_error(400, 'email and password are required') unless length $email && length $pw;
    # the device the client names (identity 029; docs/notifications.md "Devices"): checked before anything else, registered once
    # a session is minted
    my (undef, $dev_in) = Hearth::API::Devices::device_in($c) or return;
    my $store = $c->app->identity;
    my $client = client($c);
    # the sign-in page's throttle (Hearth::Identity::Throttle): too many failures lately from this client, or for this
    # account from every client, and the attempt is refused before the password is even looked at -- a trusted device's
    # token of this very account in the body (`browser`) goes past the account's count, never past the client's
    my $t = Hearth::Identity::Throttle::check_realm($store, $c->app->hearth, $email, $client, settings => security($c));
    if ($t->{by} && !trusted_past_throttle($c, $store, $email, $t)) {
        eval { $store->login_throttled($email, $client) };
        Hearth::App::Metrics::count($c->app, 'hearth_api_signin_throttled_total');     # the daemon's counter: the ApiSignInThrottles alert
        # one journal line per refusal, for the badips feature's rules (docs/badips.md): "throttled" only when this client's own
        # failures reached the limit -- an account under attack from elsewhere must not get its owner's address banned
        $c->app->log->warn(Hearth::Util::throttle_words($email, $client, $t->{by} eq 'client'));
        $c->res->headers->header('Retry-After' => $t->{minutes} * 60);
        return $c->api_error(429, "too many failed sign-ins for this address or from here; wait $t->{minutes} minutes");
    }
    my %session = (ip => $client, ua => user_agent($c), token_seconds => token_seconds($c), session_days => int(feature($c, 'login', 'session_days', 30)) || 30);
    my $a = $store->can('check_credentials') ? $store->check_credentials($email, $pw, ($store->can('lock_cols') ? (locked => 1) : ())) : undef;
    # a locked account (identity 030) whose password was right: why, and how back -- an administrator's, one line and nothing else
    if ($a && defined $a->{locked_at}) {
        eval { $store->audit($a->{account_id}, 'login.refused', { client => $client, via => 'api', reason => 'locked' }) };
        $c->res->headers->cache_control('no-store');
        return $c->render(json => Hearth::Identity::Lock::api_answer($store, $c->app->hearth, $a, base => login_base($c)), status => 403);
    }
    unless ($a) {
        # a store from before identity 013 (a fake in a test) signs in the old way
        my $in = $store->can('check_credentials') ? undef : $store->api_login($email, $pw, %session);
        return $c->render(json => signed_in($in)) if $in;
        eval { $store->login_failed($email, $client) };
        $c->app->log->warn('sign-in failed for ' . Hearth::Util::one_line($email) . " from $client");
        return $c->api_error(401, 'that email and password do not match an active account');
    }
    # the second factor (identity 013): an account with one is asked for it before any session exists -- unless the body names a
    # trusted device's token (sign-in-second-factor with trust: true handed it out)
    my @kinds = eval { $store->factor_kinds($a->{account_id}) };
    if (@kinds) {
        my $browser = ref $c->req->json eq 'HASH' ? str($c->req->json, 'browser') : '';
        my $trusted = length $browser ? eval { $store->trusted_browser($browser, $a->{account_id}) } : undef;
        unless ($trusted) {
            my $ch = eval { $store->create_challenge($a->{account_id}, kind => 'login', client => $client, user_agent => user_agent($c)) };
            return $c->api_error(500, 'the second factor could not be asked for: ' . Hearth::Util::errmsg($@)) unless $ch;
            my $mf = (grep { $_ eq 'mail' } @kinds) ? $store->mail_factor_of($a->{account_id}) : undef;
            $c->res->headers->cache_control('no-store');
            return $c->render(json => { error => 'needs a second factor', how => '/auth/login/second-factor', attempt => $ch->{attempt}, methods => \@kinds,
                                        (defined $mf ? (mail_to => Hearth::Identity::Store::mask_address($mf->{address})) : ()), expires_in => Hearth::Identity::Store::MAIL_CODE_MINUTES * 60 }, status => 403);
        }
        my ($dev, $dev_err) = Hearth::API::Devices::register_for($c, $a->{account_id}, $dev_in);
        return $c->render(json => signed_in($store->api_session($a, %session, factor => 'trusted', device_id => ($dev ? $dev->{device_id} : undef)), Hearth::API::Devices::signed_in_more($dev, $dev_err)));
    }
    # no factor on an account that must have one (identity 014): within the grace the token comes with a word about it; past
    # the grace no token at all -- the factor is set up on the account page, the one place such an account may still go
    my $g = Hearth::Identity::Store::second_factor_grace($a, grace_days($c));
    if ($g && $g->{over}) {
        eval { $store->audit($a->{account_id}, 'login.refused', { client => $client, via => 'api', reason => 'no second factor after the grace' }) } if $store->can('audit');
        $c->app->log->warn('sign-in refused for ' . Hearth::Util::one_line($email) . " from $client: the account must have a second factor and the grace ended " . iso_time($g->{ends_epoch}));
        $c->res->headers->cache_control('no-store');
        return $c->render(json => { error => 'set up a second factor first', how => 'https://account.' . $c->app->base_domain . '/#security', grace_ended_at => iso_time($g->{ends_epoch}) }, status => 403);
    }
    my ($dev, $dev_err) = Hearth::API::Devices::register_for($c, $a->{account_id}, $dev_in);
    return $c->render(json => signed_in($store->api_session($a, %session, device_id => ($dev ? $dev->{device_id} : undef)), ($g ? (second_factor => grace_item($g)) : ()), Hearth::API::Devices::signed_in_more($dev, $dev_err)));
}
# the days of grace to enrol (features.login.second_factor_grace_days, 7)
sub grace_days ($c) { return Hearth::Identity::Admin::grace_days($c->app->hearth) }
# { required, enrolled: [], grace_ends_at, days_left } for a sign-in's answer while the grace runs
sub grace_item ($g) { return { required => \1, enrolled => [], grace_ends_at => iso_time($g->{ends_epoch}), days_left => (defined $g->{days_left} ? $g->{days_left} + 0 : undef) } }
# the sign-in's answer, from what api_session (api_login) gave
sub signed_in ($in, %more) {
    return { token => $in->{token}, refresh_token => $in->{refresh_token}, expires_in => $in->{expires_in} + 0, token_type => 'Bearer',
             account_id => $in->{account_id} + 0, email => $in->{email}, roles => $in->{roles}, scope => $in->{scope}, %more };
}

# POST /auth/login/second-factor: the attempt the sign-in answered with, and what settles it
sub sign_in_second_factor ($c) {
    my $b = body($c) or return;
    my (undef, $dev_in) = Hearth::API::Devices::device_in($c) or return;
    my $store = $c->app->identity;
    my $ch = eval { $store->challenge_by_attempt(str($b, 'attempt')) };
    return $c->api_error(410, 'this sign-in attempt is over: sign in again') unless $ch && $ch->{kind} eq 'login' && $ch->{status} =~ /^(?:open|sent|approved)$/;
    my $a = eval { $store->find_by_id($ch->{account_id}) };
    return $c->api_error(410, 'this sign-in attempt is over: sign in again') unless $a && ($a->{status} // '') eq 'active';
    return $c->render(json => Hearth::Identity::Lock::api_answer($store, $c->app->hearth, $a, base => login_base($c)), status => 403) if defined $a->{locked_at};
    my $me = { account_id => $a->{account_id}, email => $a->{email}, kind => 'attempt' };     # for the throttle and the audit rows
    my ($code, $rc, $send) = (str($b, 'code'), str($b, 'recovery_code'), str($b, 'send'));
    if (length $send) {
        return $c->api_error(400, 'send takes "mail"') unless $send eq 'mail';
        my $m = eval { mail_challenge($c, $ch->{challenge_id}, $a->{email}, 'login') } or return $c->api_error(429, Hearth::Util::errmsg($@));
        return $c->render(json => { sent => \1, to => Hearth::Identity::Store::mask_address($m->{to}), expires_in => Hearth::Identity::Store::MAIL_CODE_MINUTES * 60 }, status => 202);
    }
    my $how;
    if (length $code || length $rc) {
        return if code_throttled($c, $me);
        my $digits = Hearth::Identity::TOTP::normalize($code);
        if (length $code && $digits =~ /^\d{10}$/) { $how = ($ch->{status} eq 'sent' && $store->check_mail_code($ch->{challenge_id}, $digits)) ? 'mail' : undef }
        else { ($how) = check_code($c, $me, $b) }
        return code_wrong($c, $me) unless $how;
        $store->mark_challenge_approved($ch->{challenge_id}, $how) if $how ne 'mail';
    }
    elsif ($ch->{status} eq 'approved') { $how = 'mail' }
    else {
        return $c->render(json => { waiting => \1, status => $ch->{status}, expires_in => $ch->{expires_in} + 0 }, status => 202) if $ch->{status} eq 'sent';
        return $c->api_error(400, 'code (from the authenticator app or the mail), recovery_code, or send: "mail" is required');
    }
    $store->complete_challenge($ch->{challenge_id});
    my %more;
    if ($b->{trust}) {
        my $raw = $store->trust_browser($a->{account_id}, client => client($c), user_agent => user_agent($c), via => 'api');
        %more = (browser_token => $raw, browser_expires_at => iso_time(time + Hearth::Identity::Store::TRUSTED_BROWSER_DAYS * 86400));
    }
    my ($dev, $dev_err) = Hearth::API::Devices::register_for($c, $a->{account_id}, $dev_in);
    my $in = $store->api_session($a, ip => client($c), ua => user_agent($c), token_seconds => token_seconds($c), session_days => int(feature($c, 'login', 'session_days', 30)) || 30, factor => $how, proved => 1,
                                 device_id => ($dev ? $dev->{device_id} : undef));
    return $c->render(json => signed_in($in, %more, Hearth::API::Devices::signed_in_more($dev, $dev_err)));
}

sub refresh_token ($c) {
    my $b = body($c) or return;
    my $raw = str($b, 'refresh_token');
    return $c->api_error(400, 'refresh_token is required') unless length $raw;
    my $store = $c->app->identity;
    my $r = $store->api_refresh($raw, token_seconds => token_seconds($c));
    unless ($r) {
        # a refresh token the account's lock revoked (identity 030): why, and how back
        if ($store->can('lock_tombstone') && (my $la = eval { $store->lock_tombstone($raw) })) { return $c->render(json => Hearth::Identity::Lock::api_answer($store, $c->app->hearth, $la, base => login_base($c)), status => 403) }
        $c->res->headers->www_authenticate('Bearer'); return $c->api_error(401, 'that refresh token is not valid any more: sign in again');
    }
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

# The proof an account WITHOUT a second factor gives for what makes a lasting credential or points the recovery address
# elsewhere (an app password, a personal token, `recovery_email`): its current password, in `current_password` -- a
# stolen session or write token alone must not mint something that outlives it, nor move where a reset link goes (the
# review of 2026-12-31, S1/S1b). An account WITH a factor gives a fresh code instead (the callers check it). 1 when it
# checks; undef with 400 (none given) or 403 (wrong: counted as a failed sign-in, so guesses meet the throttle) rendered.
sub current_password_ok ($c, $me, $b, $what) {
    my $pw = str($b, 'current_password');
    unless (length $pw) { $c->api_error(400, "$what needs your current password (current_password) when the account has no second factor"); return undef }
    my $store = $c->app->identity;
    return 1 if Hearth::Identity::Password::verify($pw, $store->password_hash($me->{account_id}));
    eval { $store->login_failed($me->{email}, client($c)) };
    $c->app->log->warn("current password wrong for " . Hearth::Util::one_line($me->{email}) . ' from ' . client($c) . " ($what)");
    $c->api_error(403, 'the current password is not right');
    return undef;
}

sub change_password ($c) {
    my $me = $c->api_current;
    my $b = body($c) or return;
    my ($cur, $new) = (str($b, 'current'), str($b, 'new'));
    return $c->api_error(400, 'current and new are required') unless length $cur && length $new;
    my $store = $c->app->identity;
    return $c->api_error(403, 'the current password is not right') unless Hearth::Identity::Password::verify($cur, $store->password_hash($me->{account_id}));
    if (defined(my $why = password_refusal($c, $new, 'the new password', email => $me->{email}, name => $me->{display_name}))) { return $c->api_error(400, $why) }
    $store->set_password($me->{account_id}, Hearth::Identity::Password::hash($new), via_of($me));
    # revoke_all (off by default): also every personal API token, connected app and trusted browser, as a reset does -- the
    # calling session stays (a personal token calling has none: it is revoked with the rest)
    # revoke_all left out: the realm's revoke_all_default (off unless an administrator turned it on)
    if (exists $b->{revoke_all} && defined $b->{revoke_all} ? Hearth::Util::bool($b->{revoke_all}) : (eval { security($c)->{revoke_all_default} } // 0)) {
        my $n = revoke_access($store, $me->{account_id}, keep => $me->{session_id} // '', reason => 'change', via_of($me));
        return $c->render(json => { ok => \1, other_sessions_ended => $n->{sessions}, revoked => $n });
    }
    my $n = $store->delete_other_sessions($me->{account_id}, $me->{session_id} // '', via_of($me));
    # without the box: the personal tokens and app passwords made in the last 24 hours go too (the time someone else with the
    # password could have made one); older ones stay (docs/login.md "What a new password ends")
    my $recent = $store->can('revoke_recent_credentials') ? $store->revoke_recent_credentials($me->{account_id}, hours => 24, via_of($me)) : { tokens => 0, app_passwords => 0 };
    return $c->render(json => { ok => \1, other_sessions_ended => $n + 0, revoked_recent => { hours => 24, map { $_ => ($recent->{$_} // 0) + 0 } qw(tokens app_passwords) } });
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
    # a token that outlives sign-ins: an account without a second factor proves the password for it (a stolen session must
    # not mint one; with a factor the session proved the factor at its sign-in)
    unless (has_factor($c, $me)) { current_password_ok($c, $me, $b, 'making a personal token') or return }
    # the token belongs to the device the calling token belongs to (identity 029): removing that device revokes it too
    my $raw = eval { $store->create_personal_token($me->{account_id}, name => $name, scope => $scope, days => $days, (defined $me->{device_id} ? (device_id => $me->{device_id}) : ())) };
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

# does this realm ask its administrators for the factor (features.login.admin_second_factor, on unless switched off)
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
# the code or the recovery code of a body: ('totp'|'mail'|'recovery', undef) when it checks, (undef, 'why') when neither was
# sent. Six digits are the app's; ten are a code mailed for the token's session (send-mail-code: the session's challenge, spent
# by the check); anything else in recovery_code is a recovery code.
sub check_code ($c, $me, $b) {
    require Hearth::Identity::StepUp;
    my ($how, $missing) = Hearth::Identity::StepUp::check($c->app->identity, $me->{account_id}, code => str($b, 'code'), recovery_code => str($b, 'recovery_code'), session_id => $me->{session_id}, via_of($me));
    return ($how, $missing);
}
# does the account have a confirmed factor of any kind (a store from before identity 013 knows the app alone)
sub has_factor ($c, $me) {
    my $store = $c->app->identity;
    return $store->can('has_factor') ? (eval { $store->has_factor($me->{account_id}) } ? 1 : 0) : do { my $f = eval { $store->second_factor_of($me->{account_id}) }; ($f && $f->{confirmed}) ? 1 : 0 };
}
# the mail factor of the account, or undef
sub mail_factor ($c, $me) { my $store = $c->app->identity; return $store->can('mail_factor_of') ? scalar eval { $store->mail_factor_of($me->{account_id}) } : undef }
# where the login's pages live: the approve and confirmation links point there
sub login_base ($c) { return 'https://login.' . $c->app->base_domain }
# a code mailed for a challenge: the store makes it, the mailer sends it with the approve link; { to }, or dies with the reason
sub mail_challenge ($c, $cid, $email, $kind) {
    my $store = $c->app->identity;
    my $m = $store->mail_code_for($cid, client => client($c), via => 'api');
    my $ch = $store->challenge($cid);
    $c->app->mailer->send(to => $m->{to}, Hearth::Identity::FactorMail::code_mail(bd => $c->app->base_domain, email => $email, code => $m->{code}, link => login_base($c) . "/approve/$m->{link}", kind => $kind,
                                                                                  client => $ch->{client}, browser => Hearth::Identity::Store::browser_name($ch->{user_agent}), minutes => Hearth::Identity::Store::MAIL_CODE_MINUTES));
    $c->app->log->info('second-factor code mailed for ' . Hearth::Util::one_line($email) . " ($kind) to " . Hearth::Identity::Store::mask_address($m->{to}));
    return { to => $m->{to} };
}
# the recovery address's confirmation link, mailed; 1, or 0 (logged) when it could not go
sub send_confirmation ($c, $me) {
    my $store = $c->app->identity;
    my $ok = eval {
        my $rec = $store->recovery_address($me->{account_id}) or die "no recovery address is set\n";
        my $raw = $store->recovery_confirm_token($me->{account_id});
        $c->app->mailer->send(to => $rec->{address}, Hearth::Identity::FactorMail::confirm_mail(bd => $c->app->base_domain, email => $me->{email}, link => login_base($c) . "/confirm/$raw", hours => 24));
        1;
    };
    $c->app->log->warn("the confirmation mail for $me->{email} could not be sent: " . Hearth::Util::errmsg($@)) unless $ok;
    return $ok ? 1 : 0;
}
# the account's own mailbox hears that its recovery address changed (someone with the password alone could have done it)
sub notice_recovery_changed ($c, $me, $address) {
    return 1 if Hearth::Security::Notice::ready($c->app->identity);     # identity 030: the store queued a security notice (the old address hears it too)
    eval { $c->app->mailer->send(to => $me->{email}, Hearth::Identity::FactorMail::recovery_changed(bd => $c->app->base_domain, email => $me->{email}, address => $address)); 1 }
        or $c->app->log->warn("the recovery-address notice to $me->{email} could not be sent: " . Hearth::Util::errmsg($@));
    return 1;
}

sub admin_token ($c) {
    my $me = $c->api_current;
    my $b = body($c) or return;
    return $c->api_error(400, 'the step-up starts from a sign-in token: a personal or an app\'s token cannot become an admin token') unless ($me->{kind} // '') eq 'session' && defined $me->{session_id};
    return $c->api_error(403, 'needs the admin role') unless is_admin($me);
    my $store = $c->app->identity;
    my $method = 'none';
    if (second_factor_required($c)) {
        return $c->api_error(403, 'an administrator needs a second factor: enrol one on the account page (or POST /auth/second-factor/totp)', how => '/auth/second-factor') unless has_factor($c, $me);
        if (str($b, 'send') eq 'mail') {
            # a code and an approve link to the recovery address for this session; the code comes back here, or the approval does
            return $c->api_error(404, 'the code by mail is not on for this account') unless mail_factor($c, $me);
            my $ch = eval { $store->create_challenge($me->{account_id}, kind => 'step-up', session_id => $me->{session_id}, client => client($c), user_agent => user_agent($c)) } or return $c->api_error(500, 'the code could not be made: ' . Hearth::Util::errmsg($@));
            my $m = eval { mail_challenge($c, $ch->{challenge_id}, $me->{email}, 'step-up') } or do { $c->res->headers->header('Retry-After' => 3600); return $c->api_error(429, Hearth::Util::errmsg($@)) };
            return $c->render(json => { sent => \1, to => Hearth::Identity::Store::mask_address($m->{to}), expires_in => Hearth::Identity::Store::MAIL_CODE_MINUTES * 60, poll => '/auth/second-factor' }, status => 202);
        }
        my ($how, $why);
        if (!length str($b, 'code') && !length str($b, 'recovery_code') && $store->can('challenge_of_session')) {
            # an empty body: the session's challenge approved from the mail
            my $ch = eval { $store->challenge_of_session($me->{session_id}) };
            if ($ch && $ch->{status} eq 'approved' && $store->complete_challenge($ch->{challenge_id})) { $how = 'mail' }
            else { return $c->api_error(400, $ch && $ch->{status} eq 'sent' ? 'the mailed code has not been approved yet: send it as code, or press Approve in the mail' : 'code (from the authenticator app or the mail), recovery_code, or send: "mail" is required') }
        }
        else {
            return if code_throttled($c, $me);
            ($how, $why) = check_code($c, $me, $b);
            return $c->api_error(400, $why) if defined $why;
            return code_wrong($c, $me) unless $how;
        }
        $method = $how;
    }
    my $up = $store->admin_step_up($me->{account_id}, $me->{session_id}, method => $method, client => client($c), via_of($me));
    return $c->render(json => { token => $up->{token}, expires_in => $up->{expires_in} + 0, expires_at => iso_time($up->{expires_at}), scope => 'admin', token_type => 'Bearer' });
}

sub second_factor ($c) {
    my $me = $c->api_current;
    my $store = $c->app->identity;
    my $f = $store->second_factor_of($me->{account_id});
    my $mf = mail_factor($c, $me);
    my $rec = $store->can('recovery_address') ? scalar eval { $store->recovery_address($me->{account_id}) } : undef;
    my $ch = ($store->can('challenge_of_session') && defined $me->{session_id}) ? scalar eval { $store->challenge_of_session($me->{session_id}) } : undef;
    my $acct = eval { $store->find_by_id($me->{account_id}) } // {};
    my @browsers = $store->can('trusted_browsers_of') ? eval { $store->trusted_browsers_of($me->{account_id}) } : ();
    # the requirement's clock (identity 014): since when, and -- with nothing enrolled -- when the grace ends or ended
    my $g = Hearth::Identity::Store::second_factor_grace($acct, grace_days($c));
    my $any = (($f && $f->{confirmed}) || $mf) ? 1 : 0;
    return $c->render(json => { required => bool((is_admin($me) && second_factor_required($c)) || $acct->{second_factor_required}), enrolled => [ (($f && $f->{confirmed}) ? 'totp' : ()), ($mf ? 'mail' : ()) ],
                                required_since => iso_time($g ? $g->{since_epoch} : undef), grace_ends_at => iso_time(($g && !$any) ? $g->{ends_epoch} : undef),
                                ($mf ? (mail_to => Hearth::Identity::Store::mask_address($mf->{address})) : ()),
                                pending => bool($f && !$f->{confirmed}), recovery_codes_left => ($f && $f->{confirmed}) ? $store->recovery_codes_left($me->{account_id}) + 0 : 0,
                                recovery_email => ($rec ? Hearth::Identity::Store::mask_address($rec->{address}) : undef), recovery_email_confirmed => bool($rec && $rec->{confirmed}),
                                challenge => (($ch && $ch->{status} =~ /^(?:sent|approved|refused|expired)$/) ? { status => $ch->{status}, to => Hearth::Identity::Store::mask_address($ch->{sent_to}), expires_in => $ch->{expires_in} + 0 } : undef),
                                trusted_browsers => scalar(@browsers) + 0 });
}

# ---- the mail factor, a mailed code, new recovery codes, the recovery address's confirmation, trusted browsers (identity 013) ----

sub enable_mail_factor ($c) {
    my $me = $c->api_current;
    my $store = $c->app->identity;
    my $r = eval { $store->enrol_mail_factor($me->{account_id}, domains => Hearth::API::Account::mail_domains($c->app), via_of($me)) } or return $c->api_error(400, Hearth::Util::errmsg($@));
    my $f = eval { $store->second_factor_of($me->{account_id}) };
    unless (Hearth::Security::Notice::ready($store)) {     # identity 030: the store queued a security notice
        eval { $c->app->mailer->send(to => $me->{email}, Hearth::Identity::FactorMail::mail_factor_on(bd => $c->app->base_domain, email => $me->{email}, address => $r->{address}, also_totp => ($f && $f->{confirmed}) ? 1 : 0)); 1 }
            or $c->app->log->warn("the mail-factor notice to $me->{email} could not be sent: " . Hearth::Util::errmsg($@));
    }
    return $c->render(json => { enrolled => \1, to => Hearth::Identity::Store::mask_address($r->{address}) });
}
sub remove_mail_factor ($c) {
    my $me = $c->api_current;
    my $b = body($c) or return;
    my $store = $c->app->identity;
    return $c->api_error(404, 'the code by mail is not on') unless mail_factor($c, $me);
    if (($me->{kind} // '') ne 'admin') {
        return if code_throttled($c, $me);
        my ($how, $why) = check_code($c, $me, $b);
        return $c->api_error(400, $why) if defined $why;
        return code_wrong($c, $me) unless $how;
    }
    $store->remove_mail_factor($me->{account_id}, via_of($me));
    return $c->render(json => { enrolled => \0 });
}
sub send_mail_code ($c) {
    my $me = $c->api_current;
    my $store = $c->app->identity;
    return $c->api_error(400, 'a mailed code belongs to a sign-in\'s session: a personal or an app\'s token has none') unless defined $me->{session_id};
    return $c->api_error(404, 'the code by mail is not on for this account') unless mail_factor($c, $me);
    my $ch = eval { $store->create_challenge($me->{account_id}, kind => 'step-up', session_id => $me->{session_id}, client => client($c), user_agent => user_agent($c)) } or return $c->api_error(500, 'the code could not be made: ' . Hearth::Util::errmsg($@));
    my $m = eval { mail_challenge($c, $ch->{challenge_id}, $me->{email}, 'step-up') } or do { $c->res->headers->header('Retry-After' => 3600); return $c->api_error(429, Hearth::Util::errmsg($@)) };
    return $c->render(json => { sent => \1, to => Hearth::Identity::Store::mask_address($m->{to}), expires_in => Hearth::Identity::Store::MAIL_CODE_MINUTES * 60 }, status => 202);
}
sub new_recovery_codes ($c) {
    my $me = $c->api_current;
    my $b = body($c) or return;
    my $store = $c->app->identity;
    my $f = eval { $store->second_factor_of($me->{account_id}) };
    return $c->api_error(400, 'no authenticator app is enrolled: the recovery codes belong to one') unless $f && $f->{confirmed};
    if (($me->{kind} // '') ne 'admin') {
        return if code_throttled($c, $me);
        my ($how, $why) = check_code($c, $me, $b);
        return $c->api_error(400, $why) if defined $why;
        return code_wrong($c, $me) unless $how;
    }
    my $codes = eval { $store->new_recovery_codes($me->{account_id}, via_of($me)) } or return $c->api_error(400, Hearth::Util::errmsg($@));
    return $c->render(json => { recovery_codes => $codes });
}
sub confirm_recovery_address ($c) {
    my $me = $c->api_current;
    my $store = $c->app->identity;
    my $rec = eval { $store->recovery_address($me->{account_id}) } or return $c->api_error(400, 'no recovery address is set: set-account with recovery_email first');
    return $c->render(json => { confirmed => \1, to => Hearth::Identity::Store::mask_address($rec->{address}) }) if $rec->{confirmed};
    return $c->api_error(500, 'the confirmation mail could not be sent; the log says why') unless send_confirmation($c, $me);
    return $c->render(json => { sent => \1, to => Hearth::Identity::Store::mask_address($rec->{address}) }, status => 202);
}
sub browser_row ($b, $mine) {
    return { id => $b->{id}, name => $b->{name}, client => $b->{client}, created_at => iso_time($b->{created_at}), last_seen_at => iso_time($b->{last_seen_at}), expires_at => iso_time($b->{expires_at}), current => bool(defined $mine && $b->{id} eq $mine) };
}
sub list_browsers ($c) {
    my $me = $c->api_current;
    my $mine = Hearth::Identity::Store::browser_handle(ref $c->req->json eq 'HASH' ? str($c->req->json, 'browser') : scalar $c->param('browser'));
    my @rows = map { browser_row($_, $mine) } $c->app->identity->trusted_browsers_of($me->{account_id});
    return $c->render(json => { items => \@rows, total => scalar @rows });
}
sub forget_browser ($c) {
    my $me = $c->api_current;
    return $c->api_error(404, 'no such trusted browser of yours') unless $c->app->identity->forget_browser($me->{account_id}, $c->param('id') // '', via_of($me));
    return $c->render(json => { ok => \1 });
}
sub forget_browsers ($c) {
    my $me = $c->api_current;
    my $n = $c->app->identity->forget_browsers($me->{account_id}, via_of($me));
    return $c->render(json => { ok => \1, forgotten => $n + 0 });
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
    # the app and its codes alone (identity 013: the code by mail, if on, stays); a store from before takes everything
    $store->can('remove_totp') ? $store->remove_totp($me->{account_id}, via_of($me)) : $store->remove_second_factor($me->{account_id}, via_of($me));
    return $c->render(json => { enrolled => \0 });
}

sub accept_invitation ($c) {
    my $b = body($c) or return;
    my ($raw, $pw) = (str($b, 'token'), str($b, 'password'));
    return $c->api_error(400, 'token and password are required') unless length $raw && length $pw;
    my $store = $c->app->identity;
    my $t = $raw =~ /^[A-Za-z0-9]{32,128}$/ ? eval { $store->token($raw) } : undef;
    # a reset link or an invitation only: another kind of one-time link (a confirmation, a notice's lock link) sets no password
    return $c->api_error(410, 'this link is not valid any more') unless $t && ($t->{kind} // '') =~ /^(?:reset|invite)$/;
    # a locked (identity 030), suspended or archived account takes no password from a link: an intruder's link must not
    # overtake the lock or the administrator (the review of 2026-12-31, S9)
    if (defined $t->{locked_at}) { return $c->render(json => { %{ Hearth::Identity::Lock::api_answer($store, $c->app->hearth, $t, base => login_base($c)) }, link => 'refused' }, status => 403) }
    return $c->api_error(410, 'this account is ' . ($t->{status} // 'not active') . ': its password cannot be set with a link; an administrator restores it first') unless ($t->{status} // '') eq 'active';
    if (defined(my $why = password_refusal($c, $pw, 'the password', email => $t->{email}, name => $t->{display_name}))) { return $c->api_error(400, $why) }
    $store->set_password($t->{account_id}, Hearth::Identity::Password::hash($pw), via => 'api', link => $t->{kind});
    $store->spend_token($raw);
    # a reset link: every session, personal token, connected app (the phone apps too) and trusted browser goes with the old
    # password (security review 2026-12-30, #2); an invitation's new account has none
    my $sec = eval { security($c) } // {};
    my $n = revoke_access($store, $t->{account_id}, keep => '', reason => (($t->{kind} // '') eq 'invite' ? 'invite' : 'reset'), via => 'api',
                          map { $_ => ($sec->{"reset_revokes_$_"} // 1) } qw(tokens apps browsers));
    return $c->render(json => { ok => \1, email => $t->{email}, revoked => $n });
}

# ---- the lock: a notice mail's link, and the ways back (Hearth::Identity::Lock; docs/login.md "Locking an account") -------------

# the public doors' throttle: 429 (rendered) when this client asked too often
sub lock_throttled ($c) {
    return 0 unless Hearth::Identity::Lock::throttled($c->app->identity, client($c));
    $c->res->headers->header('Retry-After' => Hearth::Identity::Lock::CLIENT_MINUTES * 60);
    $c->api_error(429, 'too many tries from here; wait ' . Hearth::Identity::Lock::CLIENT_MINUTES . ' minutes');
    return 1;
}
sub lock_by_link ($c) {
    my $b = body($c) or return;
    my $raw = str($b, 'token');
    return $c->api_error(400, 'token is required') unless length $raw;
    return if lock_throttled($c);
    my $r = eval { Hearth::Identity::Lock::lock_by_link($c->app->identity, $raw, client => client($c)) };
    $c->app->log->error('the lock link could not lock: ' . Hearth::Util::errmsg($@)) if $@;
    return $c->api_error(410, 'this link is not valid any more') unless $r;
    $c->app->log->warn('account ' . Hearth::Util::one_line($r->{email}) . ' locked from a notice mail\'s link by ' . client($c));
    return $c->render(json => { locked => \1, email => $r->{email}, said => "$r->{email} is locked: nothing can sign in to it and nothing is sent from it; mail still arrives." });
}
sub unlock_send_code ($c) {
    my $b = body($c) or return;
    my $email = lc str($b, 'email'); $email =~ s/^\s+|\s+$//g;
    return $c->api_error(400, 'email is required') unless length $email;
    return if lock_throttled($c);
    eval { Hearth::Identity::Lock::send_code($c->app->identity, $c->app->hearth, $email, client => client($c), mailer => $c->app->mailer, base => login_base($c)) };
    $c->app->log->warn('an unlock code could not be sent: ' . Hearth::Util::errmsg($@)) if $@;
    return $c->render(json => { ok => \1, said => "If $email is a locked account with a confirmed recovery address, a code is on its way there." }, status => 202);
}
sub unlock_with_code ($c) {
    my $b = body($c) or return;
    my $email = lc str($b, 'email'); $email =~ s/^\s+|\s+$//g;
    my $code = str($b, 'code');
    return $c->api_error(400, 'email and code are required') unless length $email && length $code;
    return if lock_throttled($c);
    my $a = eval { Hearth::Identity::Lock::unlock_with_code($c->app->identity, $email, $code, client => client($c)) };
    return $c->api_error(403, 'that code is not right, or it ran out: ask for a new one (unlock-send-code), or ask the administrators (unlock-request)') unless $a;
    return $c->render(json => { unlocked => \1, email => $a->{email} });
}
sub unlock_request ($c) {
    my $b = body($c) or return;
    my ($email, $token) = (lc str($b, 'email'), str($b, 'token')); $email =~ s/^\s+|\s+$//g;
    return $c->api_error(400, 'email or token is required') unless length $email || length $token;
    return if lock_throttled($c);
    eval { Hearth::Identity::Lock::request($c->app->identity, (length $token ? (token => $token) : (email => $email)), note => str($b, 'note'), client => client($c), via => 'api') };
    $c->app->log->warn('an unlock request could not be recorded: ' . Hearth::Util::errmsg($@)) if $@;
    return $c->render(json => { ok => \1, said => (length $email ? "If $email is a locked account, the administrators have your request now." : 'If that link belongs to a locked account, the administrators have its request now.') }, status => 202);
}

1;
