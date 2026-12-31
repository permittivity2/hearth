package Hearth::API::AppPasswords;
use v5.36;
use JSON::PP ();
use Hearth::API::Abilities ();
use Hearth::Identity::AppPasswords ();
use Hearth::Util ();

# App passwords through the API (docs/login.md "App passwords", docs/api.md "App passwords"). The records are
# Hearth::API::Abilities' (app_passwords()); the handlers are the subs here named after the ids.
#
#   GET    /api/v1/app-passwords                           app-passwords              the account's, and its rule on the main password
#   POST   /api/v1/app-passwords {name, scopes, device, code}   app-password-create   201, the password once
#   PATCH  /api/v1/app-passwords/<id> {name}               app-password-rename
#   DELETE /api/v1/app-passwords/<id>                      app-password-revoke
#   PUT    /api/v1/app-passwords/required {required, code} app-passwords-require      the account's own choice
#   GET    /api/v1/admin/accounts/<id>/app-passwords       admin-app-passwords
#   DELETE /api/v1/admin/accounts/<id>/app-passwords/<pid> admin-app-password-revoke
#
# Never a secret in any answer but create's own, once. An app's token (OAuth) may not make, rename or revoke one, nor change
# the rule (Hearth::API::Abilities::NOT_FOR_APPS_IDS). A change with a second factor enrolled takes a fresh code (StepUp).

use constant PURPOSE => 'app_passwords';

sub register ($class, $app) {
    $app->ability(%$_, handler => Hearth::API::Abilities::handler_of(__PACKAGE__, $_->{id})) for Hearth::API::Abilities::app_passwords();
    return 1;
}

sub body ($c) {
    my $b = $c->req->json;
    return $b if ref $b eq 'HASH';
    return {} unless length($c->req->body // '');
    return $c->api_error(400, 'the body must be a JSON object');
}
sub ready ($c) {
    return 1 if Hearth::Identity::AppPasswords::ready($c->app->identity);
    return $c->api_error(503, 'app passwords are not in the realm\'s database yet (identity 031): an administrator runs sudo hearth apply on an identity node');
}
sub client ($c) { return $c->tx->remote_address }
sub via_of ($c, $me) { return (via => 'api', client => client($c), (($me->{kind} // '') eq 'personal' && defined $me->{name} ? (token => $me->{name}) : ())) }
sub policy_json ($store, $id) {
    my $p = Hearth::Identity::AppPasswords::policy($store, $id);
    return { %{ Hearth::Identity::AppPasswords::policy_out($p, opted_in => Hearth::Identity::AppPasswords::opted_in($store, $id)) }, words => Hearth::Identity::AppPasswords::policy_words($p) };
}

# a fresh code when the account has a second factor, its current password (`current_password`) when it has none: 1, or undef
# with the refusal rendered. A session or write token alone mints no app password (the review of 2026-12-31, S1b).
sub fresh_code ($c, $me, $b, $what) {
    require Hearth::API::Auth;
    return Hearth::API::Auth::current_password_ok($c, $me, $b, $what) unless Hearth::API::Auth::has_factor($c, $me);
    for my $k (qw(code recovery_code)) { if (ref $b->{$k}) { $c->api_error(400, "$k is a single value"); return undef } }
    require Hearth::Identity::StepUp;
    my %code = defined $b->{recovery_code} && !(defined $b->{code} && length $b->{code}) ? (recovery_code => $b->{recovery_code}) : Hearth::Identity::StepUp::typed($b->{code});
    my ($ok, $why, $reason) = Hearth::Identity::StepUp::confirm($c->app->identity, $me->{account_id}, %code, purpose => PURPOSE, session_id => $me->{session_id}, client => client($c), via => 'api');
    return 1 if $ok;
    $c->app->log->warn("app passwords: the step-up for " . Hearth::Util::one_line($me->{email}) . " ($what) was refused: $reason");
    $c->res->headers->header('Retry-After' => 600) if $reason eq 'too_many';
    $c->api_error($reason eq 'missing' ? 400 : $reason eq 'too_many' ? 429 : 403, "$what needs a fresh second-factor code: $why", reason => $reason);
    return undef;
}
sub id_param ($c, $name = 'id') {
    my $id = $c->param($name) // '';
    return $id =~ /^\d{1,18}$/ ? $id : $c->api_error(404, 'no such app password of yours');
}

sub app_passwords ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $store = $c->app->identity;
    my @rows = Hearth::Identity::AppPasswords::list($store, $me->{account_id}, all => Hearth::Util::bool($c->param('all')));
    return $c->render(json => { items => [ map { Hearth::Identity::AppPasswords::row_out($_) } @rows ], total => scalar @rows, policy => policy_json($store, $me->{account_id}) });
}
sub app_password_create ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $b = body($c) // return;
    my $store = $c->app->identity;
    # the fields are checked before a code is spent: a typo must not cost one
    my $name = $b->{name};
    return $c->api_error(400, 'name is required: what the app password is for ("Thunderbird on the laptop"), up to 100 characters')
        unless defined $name && !ref $name && length Hearth::Identity::AppPasswords::clean_name($name);
    return $c->api_error(400, 'name is up to 100 characters') if length $name > 100;
    my $scopes = eval { Hearth::Identity::AppPasswords::parse_scopes($b->{scopes}) } or return $c->api_error(400, Hearth::Util::errmsg($@));
    my $dev = $b->{device};
    return $c->api_error(400, 'device is the uuid of one of your devices') if defined $dev && (ref $dev || (length $dev && !Hearth::Identity::Devices::valid_uuid($dev)));
    if (defined $dev && length $dev) {
        my $d = Hearth::Identity::Devices::get($store, $me->{account_id}, $dev);
        return $c->api_error(400, "no such device of yours: $dev") unless $d && !defined $d->{revoked_at};
    }
    return $c->api_error(400, "the account has $Hearth::Identity::AppPasswords::MAX_PER_ACCOUNT app passwords already: revoke one first")
        if Hearth::Identity::AppPasswords::live_count($store, $me->{account_id}) >= $Hearth::Identity::AppPasswords::MAX_PER_ACCOUNT;
    fresh_code($c, $me, $b, 'making an app password') or return;
    my $r = eval { Hearth::Identity::AppPasswords::create($store, $me->{account_id}, name => $name, scopes => $scopes, device => $dev, via_of($c, $me)) }
        or return $c->api_error(400, Hearth::Util::errmsg($@));
    $c->app->log->info('app password ' . $r->{row}{id} . ' made for ' . Hearth::Util::one_line($me->{email}) . ' (' . join(', ', @{ $r->{row}{scopes} }) . ')');
    $c->res->headers->cache_control('no-store');
    return $c->render(json => { password => $r->{password}, %{ Hearth::Identity::AppPasswords::row_out($r->{row}) },
                                said => "Type it into the program as its password, with $me->{email} as the user name. It is not shown again." }, status => 201);
}
sub app_password_rename ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $id = id_param($c) // return;
    my $b = body($c) // return;
    my $name = $b->{name};
    return $c->api_error(400, 'name is required: the new name, up to 100 characters') unless defined $name && !ref $name && length Hearth::Identity::AppPasswords::clean_name($name);
    my $r = eval { Hearth::Identity::AppPasswords::set_name($c->app->identity, $me->{account_id}, $id, $name, via_of($c, $me)) };
    return $c->api_error(400, Hearth::Util::errmsg($@)) if $@;
    return $c->api_error(404, 'no such app password of yours') unless $r;
    return $c->render(json => Hearth::Identity::AppPasswords::row_out($r));
}
sub app_password_revoke ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $id = id_param($c) // return;
    my $r = Hearth::Identity::AppPasswords::revoke($c->app->identity, $me->{account_id}, $id, via_of($c, $me)) or return $c->api_error(404, 'no such app password of yours');
    return $c->render(json => Hearth::Identity::AppPasswords::row_out($r));
}
sub app_passwords_require ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $b = body($c) // return;
    my $v = $b->{required};
    my $on = JSON::PP::is_bool($v) ? ($v ? 1 : 0) : (defined $v && !ref $v && $v =~ /^(?:1|true|yes|on)$/i) ? 1 : (defined $v && !ref $v && $v =~ /^(?:0|false|no|off)$/i) ? 0 : undef;
    return $c->api_error(400, 'required is true or false') unless defined $on;
    my $store = $c->app->identity;
    fresh_code($c, $me, $b, 'changing whether app passwords are required') or return;
    eval { Hearth::Identity::AppPasswords::set_opt_in($store, $me->{account_id}, $on, via_of($c, $me)); 1 } or return $c->api_error(400, Hearth::Util::errmsg($@));
    return $c->render(json => policy_json($store, $me->{account_id}));
}

# ---- the administrator's ----------------------------------------------------------------------------------------

sub admin_target ($c) { require Hearth::API::Admin; return Hearth::API::Admin::target($c) }
sub admin_app_passwords ($c) {
    ready($c) or return;
    my $a = admin_target($c) or return;
    my $store = $c->app->identity;
    my @rows = Hearth::Identity::AppPasswords::list($store, $a->{account_id}, all => Hearth::Util::bool($c->param('all')));
    return $c->render(json => { email => $a->{email}, account_id => $a->{account_id} + 0, items => [ map { Hearth::Identity::AppPasswords::row_out($_) } @rows ], total => scalar @rows,
                                policy => policy_json($store, $a->{account_id}) });
}
sub admin_app_password_revoke ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $a = admin_target($c) or return;
    my $pid = id_param($c, 'pid') // return;
    my $r = Hearth::Identity::AppPasswords::revoke($c->app->identity, $a->{account_id}, $pid, why => 'revoked by an administrator', via => 'api', by => $me->{email}, client => client($c))
        or return $c->api_error(404, 'no such app password of that account');
    return $c->render(json => { email => $a->{email}, %{ Hearth::Identity::AppPasswords::row_out($r) } });
}

1;
