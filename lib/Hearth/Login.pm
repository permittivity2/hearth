package Hearth::Login;
use v5.36;
use parent 'Hearth::Daemon';
use POSIX ();
use Hearth::Fleet::Overview ();
use Hearth::Util qw(write_secret random_token table);
use Hearth::Util ();
use Hearth::Login::OAuth ();
use Hearth::Login::Connect ();
use Hearth::Realm ();
use Hearth::Identity::Store ();
use Hearth::Identity::Admin ();

# Feature module `login` (CLI side; the daemon is Hearth::Login::App behind
# /usr/bin/hearth-login and hearth-login.service). Everything a Hearth daemon
# shares -- the service account, the health check, the restart of a daemon
# from an older hearthd, the site at login.<base_domain> -- is Hearth::Daemon's;
# this adds the second site, account.<base_domain>, and the checks on the
# login's own settings.
#
#   features:
#     login:
#       enabled: true
#       listen: http://127.0.0.1:8081   # where the daemon listens (loopback; nginx proxies to it)
#       session_days: 30
#       smtp: 127.0.0.1:25              # where reset and invitation mails go out (default: the mail feature
#                                       #  here, else mail.<base_domain>:25); mail_from: noreply@<base_domain>
#       reset_hours: 2                  # a reset link's life; invite_days: 7
#       admin_second_factor: true       # the admin page asks administrators for an authenticator app's code once an hour
#                                       #  (docs/login.md "The second factor"); false switches the step-up off for the realm --
#                                       #  and every administrator must have a factor: apply marks the ones not marked yet
#       second_factor_grace_days: 7     # the days an account that must have a factor has to enrol one; then a sign-in without
#                                       #  one may do nothing but that (0: no grace)
#       oauth:                          # OAuth 2.1 for apps and AI clients (Hearth::Login::OAuth; docs/login.md "Apps and AI clients")
#         registration: true            #   may apps register themselves (POST /oauth/register)
#         registrations_per_hour: 10    #   how many one client address may register in an hour
#         access_seconds: 3600          #   an app's access token; refresh_days: 90 -- its refresh token
#       app:                            # the phone app's connect link and QR (Hearth::Login::Connect; docs/login.md "The phone app")
#         enabled: true                 #   the "Get the app" block, the paragraph in the welcome mail, the API's `app` block
#         package: com.example.app      #   the app's Android application id ('' = unknown: no intent link, assetlinks.json answers [])
#         android_url: ''               #   the store listing; github_url: the source (default: the stock app's repository)
#         sha256_fingerprints: []       #   the signing certificate's SHA-256 fingerprints for /.well-known/assetlinks.json
#
# The cookie-signing secret (Mojolicious' own session cookie: the form's CSRF token, flash notices) lives
# in /etc/hearth/secrets/login.secret, made here on the first apply and carried by `hearth export |
# hearth import`, so every login node of the realm signs alike and a form rendered by one node is
# accepted by another behind the edge. Readable by the hearth group, like db.password.

sub default_port ($self) { return 8081 }
sub url_label    ($self) { return 'sign in at' }
sub secret_file  ($self) { return Hearth::Daemon::secrets_dir() . '/login.secret' }

sub prepare ($self) {
    my @changed = $self->SUPER::prepare;
    my $f = $self->secret_file;
    unless (-f $f) {
        write_secret($f, random_token(64)) unless $self->dry_run;
        push @changed, "made the login secret ($f; hearth export carries it to the other login nodes)";
    }
    my $gid = (getgrnam('hearth'))[2];
    if (defined $gid && -f $f) {                      # the daemon runs as hearth-login in group hearth
        my @st = stat $f;
        if (($st[2] & 07777) != 0640 || $st[5] != $gid) {
            unless ($self->dry_run) { chown 0, $gid, $f; chmod 0640, $f }
            push @changed, 'login secret readable by the hearth group (0640 root:hearth)';
        }
    }
    return @changed;
}

# Two sites on the one daemon: login.<base_domain> (sign in, /whoami, /auth, the admin page, /metrics for the
# metrics node) and account.<base_domain>, where / is the account page -- the launcher's Account tile and the
# account menu point there, and the name says what the page is. nginx answers / with the redirect itself (no
# round trip to the daemon; absolute_redirect is off on every site, so the Location stays a path behind an
# edge too); everything else, /account and its POSTs, /login for a stranger sent to sign in, /logout, is the
# same daemon and the same cookie (Domain=<base_domain>). login.<base_domain>/account keeps working.
# The login site limits two paths of the OAuth 2.1 flow and nothing else (the pages want no limit): the token endpoint at
# the API's sign-in rate (the zone the api site names for /api/v1/auth/login: one zone, one rate) and the registration at
# one a second -- a client over the rate is answered 429 as JSON by nginx itself (docs/web.md "Rate limits"). The account
# site limits the phone app's connect page and its QR (drawn per request, for anyone) at the same sign-in rate.
use constant LIMIT => { paths => { '/oauth/token' => { zone => 'hearth_api_login', rate => '5r/s', burst => 10 }, '/oauth/register' => { zone => 'hearth_oauth_register', rate => '1r/s', burst => 5 } } };
use constant ACCOUNT_LIMIT => { paths => { '/app/connect' => { zone => 'hearth_api_login', rate => '5r/s', burst => 10 }, '/app/qr' => { zone => 'hearth_api_login', rate => '5r/s', burst => 10 } } };
sub http_sites ($self) {
    my ($login) = $self->SUPER::http_sites;
    $login->{limit} = LIMIT;
    return ($login, { name => 'account', host => 'account', proxy => $self->listen, extra => "    location = / { return 302 /account; }\n", limit => ACCOUNT_LIMIT });
}
sub verbs ($self) {
    return (
        { name => 'status', summary => 'is the daemon answering, which version, how many live sessions', code => 'cmd_status', root => 1, read => 1 },
        { name => 'url', summary => 'where to sign in', code => 'cmd_url', read => 1 },
        { name => 'apps', summary => 'the apps and AI clients registered with the login (OAuth 2.1): how many accounts connected each, live tokens, when last used', code => 'cmd_apps', root => 1, read => 1 },
        { name => 'app', args => 'remove <client_id>', summary => 'remove a registered app: every consent and token of its goes with it (the realm\'s own clients, which features registered, stay)', code => 'cmd_app', root => 1 },
    );
}

# the identity store (the OAuth clients live in identity's schema): the terminal's door to what the admin page and
# the API's admin/oauth-clients abilities show and remove. The database handle as the other feature modules open
# theirs (a test hands a `connect` of its own)
sub dbh ($self) { require Hearth::DB::Client; return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load) }
sub identity ($self) { return $self->{identity} //= Hearth::Identity::Store->new(dbh => $self->dbh) }

# Once a minute (`hearth fleet requests run`, Hearth::Fleet::requests_run's every_minute): the security notices waiting are
# mailed (Hearth::Security::Notice::run; docs/login.md "Security notices") -- every login node asks, an advisory lock lets one
# send. Nothing before identity 030. Answers lines for the journal.
sub every_minute ($self) {
    require Hearth::Security::Notice;
    my $dbh = eval { $self->dbh } or return ();
    return () unless Hearth::Security::Notice::ready($dbh);
    require Hearth::Mailer;
    my $cfg = $self->config->load;
    return Hearth::Security::Notice::run(dbh => $dbh, cfg => $cfg, mailer => $self->{mailer} // Hearth::Mailer->for_suite($cfg));
}

# hearth login apps [--json]: the registered apps (kind app), newest first -- never the realm's own clients
sub cmd_apps ($self, @args) {
    die "usage: hearth login apps [--json]\n" if @args;
    my $rows = $self->identity->oauth_apps // [];
    if ($self->opt('json')) { $self->json($rows); return 0 }
    $self->say(@$rows ? table([ 'CLIENT ID', 'NAME', 'KIND', 'ACCOUNTS', 'TOKENS', 'REGISTERED', 'LAST USED', 'REDIRECT' ],
        map { [ $_->{client_id}, $_->{name} // '', ($_->{public} ? 'public' : 'confidential'), ($_->{accounts} // 0) + 0, ($_->{tokens} // 0) + 0,
                substr($_->{created_at} // '', 0, 16), substr($_->{last_used_at} // '', 0, 16),
                join(' ', @{ ref $_->{redirect_uris} eq 'ARRAY' ? $_->{redirect_uris} : [ grep { defined && length } $_->{redirect_uri} ] }) ] } @$rows)
        : 'no apps registered (an AI client registers itself at the first connection; docs/login.md "Apps and AI clients")');
    return 0;
}

# hearth login app remove <client_id>: the app, its consents and its tokens go (the CASCADEs); audited app.removed via cli
sub cmd_app ($self, @args) {
    my ($what, $id) = @args;
    die "usage: hearth login app remove <client_id>\n" unless defined $what && $what eq 'remove' && defined $id && @args == 2 && $id =~ /^[A-Za-z0-9_.-]{1,128}$/;
    my $k = $self->identity->oauth_client($id) or die "hearth login app remove: no OAuth client $id (hearth login apps lists them)\n";
    die "hearth login app remove: $id is one of the realm's own clients (a feature registered it), not an app: it is not removed here\n" unless ($k->{kind} // 'suite') eq 'app';
    my ($n) = grep { $_->{client_id} eq $id } @{ $self->identity->oauth_apps // [] };
    $self->identity->remove_oauth_app($id, via => 'cli');
    $self->say('removed ' . ($k->{name} // $id) . " ($id): " . (($n ? $n->{accounts} : 0) + 0) . ' account(s) disconnected, their tokens revoked');
    return 0;
}

# After the daemon is up: every administrator must have a second factor (docs/login.md "The second factor") -- with
# features.login.admin_second_factor on, the accounts holding the admin role that are not marked yet are marked here, so
# the grace runs from this apply for the realm's administrators of today, on every realm, by the upgrade itself. Once
# marked, never touched again; a database without identity 014 yet (the identity feature migrates first in the same
# apply, but a login node may run ahead of the leader) is left for the next apply.
sub reconcile ($self) {
    my @changed = $self->SUPER::reconcile;
    push @changed, $self->require_admins;
    return @changed;
}
sub require_admins ($self) {
    my $cfg = eval { $self->config->load } // {};
    return () unless ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    return () unless Hearth::Identity::Admin::admin_second_factor($cfg);
    my $store = eval { $self->identity } or return ();
    return () unless $store->can('require_admins') && eval { $store->grace_cols };
    my @who = $store->require_admins(via => 'apply', dry_run => $self->dry_run);
    return () unless @who;
    my $days = Hearth::Identity::Admin::grace_days($cfg);
    return (($self->dry_run ? 'would require' : 'required') . ' a second factor of ' . scalar(@who) . ' administrator' . (@who == 1 ? '' : 's') . ' (features.login.admin_second_factor): ' . join(', ', @who)
            . ($days ? '; ' . Hearth::Identity::Admin::days_word($days) . ' of grace to enrol one' : '; no grace: a sign-in without one may only enrol one'));
}

sub check ($self) {
    my $r = $self->SUPER::check;
    my $cfg = eval { $self->config->load } // {};
    push @{ $r->{problems} }, 'session_days must be a whole number of days' if defined $self->fcfg->{session_days} && $self->fcfg->{session_days} !~ /^\d+$/;
    push @{ $r->{problems} }, "$_ must be a whole number" for grep { defined $self->fcfg->{$_} && $self->fcfg->{$_} !~ /^\d+$/ } qw(reset_hours invite_days second_factor_grace_days);
    push @{ $r->{notes} }, 'no grace for a second factor (features.login.second_factor_grace_days: 0): an account that must have one and has none may do nothing but enrol it at its next sign-in' if defined $self->fcfg->{second_factor_grace_days} && $self->fcfg->{second_factor_grace_days} =~ /^0+$/;
    push @{ $r->{problems} }, "smtp must be host:port (got '" . $self->fcfg->{smtp} . "')" if defined $self->fcfg->{smtp} && $self->fcfg->{smtp} !~ /^[A-Za-z0-9.\[\]:_-]+:\d+$/;
    push @{ $r->{problems} }, "admin_second_factor must be true or false (got '" . $self->fcfg->{admin_second_factor} . "')" if defined $self->fcfg->{admin_second_factor} && !ref $self->fcfg->{admin_second_factor} && $self->fcfg->{admin_second_factor} !~ /^\s*(?:1|0|true|false|yes|no|on|off)\s*$/i;
    push @{ $r->{notes} }, 'the second factor is switched off for administrators (features.login.admin_second_factor: false): the admin page runs on the password alone' if defined $self->fcfg->{admin_second_factor} && !Hearth::Util::bool($self->fcfg->{admin_second_factor});
    push @{ $r->{problems} }, Hearth::Login::OAuth::setting_problems($self->fcfg);
    push @{ $r->{notes} }, 'apps cannot register themselves (features.login.oauth.registration: false): an AI client connects only once an operator registers it' if ref $self->fcfg->{oauth} eq 'HASH' && defined $self->fcfg->{oauth}{registration} && !Hearth::Util::bool($self->fcfg->{oauth}{registration});
    push @{ $r->{problems} }, Hearth::Login::Connect::setting_problems($self->fcfg);
    push @{ $r->{notes} }, Hearth::Login::Connect::setting_notes($self->fcfg);
    push @{ $r->{problems} }, Hearth::Realm::problems($cfg);
    push @{ $r->{notes} }, Hearth::Realm::notes($cfg);
    push @{ $r->{notes} }, 'no shared login secret yet (' . $self->secret_file . '; hearth apply makes one)' unless -f $self->secret_file;
    push @{ $r->{notes} }, $self->overview_note;
    return $r;
}

# The fleet screen reads the overview the masters keep (the realm's database, else the file here: docs/fleet.md, "The
# fleet screen"). None, or none for five minutes, is a note here, not a problem: the thing to look at is the masters'
# hearth-fleet-refresh.timer, and the fleet feature's own doctor says so where this node is one.
sub overview_note ($self) {
    my $cfg = eval { $self->config->load } // {};
    my $ov = eval { scalar Hearth::Fleet::Overview::load(cfg => $cfg, path => Hearth::Fleet::Overview::file()) };
    return ('no fleet overview yet: no master of this realm has refreshed it (the admin page shows the grid once one has; hearth fleet key and fleet.nodes on a node make it a master)') unless $ov;
    my $age = Hearth::Fleet::Overview::age($ov) // 0;
    return () unless $age > Hearth::Fleet::Overview::OLD_AFTER;
    return ('no master has refreshed the fleet overview since ' . POSIX::strftime('%Y-%m-%d %H:%M:%S', localtime($ov->{generated_at})) . ' (' . Hearth::Fleet::Overview::ago($age) . ', last by ' . ($ov->{written_by} || $ov->{from}{hostname} || 'unknown') . '): check hearth-fleet-refresh.timer on the masters');
}

1;
