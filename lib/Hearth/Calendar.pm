package Hearth::Calendar;
use v5.36;
use parent 'Hearth::Module';
use HTTP::Tiny;
use JSON::PP ();
use File::Path qw(remove_tree make_path);
use Fcntl qw(:flock);
use Digest::SHA qw(sha1_hex);
use Hearth::DB::Client;
use Hearth::DB::Schema;
use Hearth::Identity::Store;
use Hearth::Calendar::Web;
use Hearth::Calendar::ICal qw(parse_vobject vprop fold system_timezone valid_timezone);
use Hearth::Calendar::Import ();
use Hearth::Calendar::DAV ();
use Sys::Hostname ();
use Hearth::Storage;
use Hearth::VIP;
use Hearth::Util qw(run_cmd errmsg slurp spew_atomic table);

# Feature module `calendar`: calendars and contacts that phones and desktops
# sync -- CalDAV and CardDAV served by Radicale (a stock package, certified
# like nginx and Postfix) behind the web feature at calendar.<base_domain>.
# Who you are is the realm account: nginx asks the login service (auth basic:
# the session cookie, or email + password the HTTP way, which is what a phone
# sends), and hands Radicale the answer in X-Remote-User. Radicale itself
# listens on the loopback and never sees a password.
#
# One directory per account under /var/lib/radicale/collections/collection-root/
# holds their calendars and address books (plain .ics/.vcf files): the backup
# feature archives it, `hearth account deprovision --purge` removes it.
#
# The web view -- a month, a week, a day, a form for an event -- is Hearth's own
# daemon (hearth-calendar-web.service, Hearth::Calendar::App behind
# /usr/bin/hearth-calendar-web, user hearth-calendar) served under /app/ of the same
# site; it speaks CalDAV to Radicale as the signed-in account and never reads the
# files. Its daemon half (the service user, /healthz, the restart after an upgrade)
# is Hearth::Calendar::Web, a Hearth::Daemon driven from here.
#
#   features:
#     calendar:
#       enabled: true
#       listen: http://127.0.0.1:5232       # where Radicale listens (loopback; nginx proxies to it)
#       web_listen: http://127.0.0.1:8085   # where the web view's daemon listens (nginx proxies /app/ to it)
#       timezone: Europe/Paris              # the zone the web view shows and types times in (default: the machine's)
#       week_start: monday                  # or sunday
#       import_max_mb: 50                   # the biggest calendar file (.ics, or a .zip of them) a person may import from the page,
#                                           # the API or hearth-cli; a zip may not unpack to more than twice it (docs/calendar.md, "Importing a calendar")
#       storage: auto                       # local | shared | auto: are the collections on storage other nodes share
#                                           # (docs/calendar.md, "Several calendar nodes"; Hearth::Storage)
#       ai:                                 # the calendar's AI (docs/calendar.md, "AI"); needs fleet.ai (docs/ai.md)
#         enabled: true
#         model: claude-sonnet-5-5          # propose, relate, zone
#         research_model: claude-opus-5-5   # "find out more" (web search)
#         auto_per_account_per_day: 50      # the arrival runner's proposals per account per 24 hours (mail links, docs/calendar.md)
#       mail_host: 203.0.113.60             # invitations out (submission) and guests' answers in (IMAP), as the person
#                                           # (docs/calendar.md "Guests and invitations"); left out: what the API would use
#       vip: 203.0.113.50                   # the pool's floating address (Hearth::VIP): Radicale is one writer at a
#                                           # time, so only the node that holds it is reached, and it needs shared storage
#
#   hearth calendar status | url
#   hearth calendar propose-links       the arrival runner, once: mail links with no proposal yet for accounts that turned
#                                       "propose automatically" on (hearth-calendar-propose.timer, every minute)
#   hearth calendar invite-replies      the reply runner, once: guests' answers by mail set on the organizers' events (docs/calendar.md
#                                       "Guests and invitations"; the same timer, every minute; one node of a pool at a time)
#   hearth calendar purge               drop mail links past their days (hearth-calendar-purge.timer, daily)
#   hearth calendar accounts [--json]   who has calendars and address books, how many items -- never the content
#   hearth calendar import <email> <file.ics|file.zip|file.vcf> [--name <display name>]   a calendar (or a zip of them) or an address book from another system
#
# A person's own import -- from the calendar page, the API (calendar-import) or hearth-cli (cal import) -- is the web
# view's (Hearth::Calendar::App, "Importing a calendar" in docs/calendar.md): a small file is written over CalDAV inside
# the request, a big one is kept in calendar.imports and done by the requests worker here (request_import, the kind
# calendar.import that every calendar node serves) within the minute.

use constant IMPORT_KEEP_DAYS => 30;      # finished imports of the page's stay this long in calendar.imports (hearth calendar purge)

sub init ($self, %o) { $self->{runner} = $o{runner}; $self->{http} = $o{http}; $self->{connect} = $o{connect}; $self->{migrate} = $o{migrate} }
sub dbh ($self) { return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load) }
sub identity ($self) { return $self->{identity} //= Hearth::Identity::Store->new(dbh => $self->dbh) }
sub runner ($self) { return $self->{runner} // \&run_cmd }
sub config_path     { return $ENV{HEARTH_RADICALE_CONF}  // '/etc/radicale/config' }
sub collections_dir { return $ENV{HEARTH_RADICALE_DIR}   // '/var/lib/radicale/collections' }
sub cache_dir       { return $ENV{HEARTH_RADICALE_CACHE} // '/var/cache/radicale' }
sub unit ($self) { return 'radicale.service' }
sub service_user ($self) { return 'radicale' }
# the web view's daemon half, built on the same config (a test's fake runner and http reach it too)
sub web ($self) {
    return $self->{web} //= do {
        my $w = Hearth::Calendar::Web->new(cli => $self->cli, name => 'calendar', config => $self->config, fcfg => $self->fcfg, runner => $self->{runner}, http => $self->{http});
        $w->{wait_tries} = $self->{wait_tries} if defined $self->{wait_tries};
        $w;
    };
}
sub timezone ($self) { my $tz = $self->fcfg->{timezone}; return valid_timezone($tz) ? $tz : system_timezone() }

sub verbs ($self) {
    return (
        { name => 'status', summary => 'is Radicale answering, is the web view\'s daemon, where the calendars are served', code => 'cmd_status', root => 1, read => 1 },
        { name => 'url', summary => 'the address to give a phone or a calendar program', code => 'cmd_url', read => 1 },
        { name => 'accounts', args => '[--json]', summary => 'who has calendars and address books, how many items (never the content)', code => 'cmd_accounts', root => 1, read => 1 },
        { name => 'propose-links', args => '[--dry-run]', summary => 'the arrival runner: ask the AI about mail that came in for accounts that switched "propose automatically" on (what hearth-calendar-propose.timer runs, every minute)', code => 'cmd_propose_links', root => 1 },
        { name => 'invite-replies', summary => 'the reply runner: guests\' answers by mail (iTIP REPLY) in the organizers\' INBOX set on their events (what hearth-calendar-propose.service runs first, every minute)', code => 'cmd_invite_replies', root => 1 },
        { name => 'purge', summary => 'drop mail links past their days, and the proposals with them (what hearth-calendar-purge.timer runs, daily)', code => 'cmd_purge', root => 1 },
        { name => 'import', args => '<email> <file.ics|file.zip|file.vcf> [--name <display name>] [--dry-run]', summary => 'a calendar (.ics: events, to-dos, journal entries; a .zip of them, one collection each) or an address book (.vcf: cards) from another system becomes a collection of the account; what is there already (by UID) is left alone', code => 'cmd_import', root => 1 },
    );
}

sub listen ($self) { return $self->fcfg->{listen} // 'http://127.0.0.1:5232' }
sub host_port ($self) { return $self->listen =~ s{^https?://}{}r =~ s{/+$}{}r }

# where to point a phone: https once the web feature serves TLS
sub url ($self) {
    my $cli = $self->cli;
    my $web = $cli && eval { $cli->config->is_enabled('web') && $cli->features->exists('web') } ? eval { $cli->module('web') } : undef;
    my $bd = $self->config->load->{base_domain};
    my $host = $web && $web->can('host_for') ? $web->host_for('calendar') : "calendar.$bd";
    return (($web && $web->can('tls') && eval { $web->tls }) ? 'https' : 'http') . "://$host";
}
# the site: behind the login, email + password the HTTP way; the well-known paths a
# client probes go to the root, where Radicale answers the discovery. Under /app/ the
# web view: the same auth_request (the login's /auth takes the cookie as well as a
# password), but a stranger is sent to sign in instead of being asked for a password --
# a browser visitor has no business with a Basic prompt -- and the answer is proxied
# to the daemon with the headers Hearth::Web::render gives a proxied site.
sub http_sites ($self) {
    my $web = $self->web->listen =~ s{/+$}{}r;
    my $bd = $self->config->load->{base_domain} // 'localhost';
    my $body_mb = Hearth::Calendar::Import::max_mb($self->fcfg);
    $body_mb = 50 if $body_mb < 50;       # address books with photos need the 50 MB whatever the import's cap says
    my $extra = <<"EOT";
    location = /.well-known/caldav { return 301 /; }
    location = /.well-known/carddav { return 301 /; }
    client_max_body_size ${body_mb}m;
    # a browser at the root (or at Radicale's own page) goes to the web view; calendar clients
    # probe the root with PROPFIND/OPTIONS and go on to Radicale
    set \$hearth_to_app 0;
    if (\$request_method = GET) { set \$hearth_to_app 1; }
    if (\$request_uri !~ "^/(\\.web(/.*)?)?(\\?.*)?\$") { set \$hearth_to_app 0; }
    if (\$hearth_to_app) { return 302 /app/; }
    location = /app { return 301 /app/; }
    location /app/ {
        auth_request /_hearth/auth;
        auth_request_set \$hearth_account \$upstream_http_x_hearth_account;
        auth_request_set \$hearth_email \$upstream_http_x_hearth_email;
        auth_request_set \$hearth_roles \$upstream_http_x_hearth_roles;
        error_page 401 = \@hearth_signin_app;
        proxy_pass $web;
        proxy_set_header X-Hearth-Account \$hearth_account;
        proxy_set_header X-Hearth-Email \$hearth_email;
        proxy_set_header X-Hearth-Roles \$hearth_roles;
        proxy_set_header X-Remote-User \$hearth_email;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-Host \$host;
    }
    location \@hearth_signin_app {
        return 302 \$scheme://login.$bd/login?next=\$scheme://\$host\$request_uri;
    }
EOT
    # the metrics (/_hearth/metrics/calendar/ on the default server) are the web view daemon's: Radicale, the site's upstream, has none
    return ({ name => 'calendar', host => 'calendar', proxy => $self->listen, metrics => $self->web->listen, auth => 'basic', service => 'calendar', extra => $extra });
}
sub firewall_ports ($self) { return () }      # loopback; nginx fronts it
# the sites reached at the calendar vip (reported under vips[].hosts; the edge sends them there, docs/edge.md): this
# site, and the contacts page when that feature is on -- it reads and writes this node's Radicale too, so it must
# reach the holder's and no other
sub vip_hosts ($self) {
    my @h = $self->SUPER::vip_hosts;
    my $cli = $self->cli;
    if ($cli && eval { $cli->config->is_enabled('contacts') && $cli->features->exists('contacts') }) {
        my $c = eval { $cli->module('contacts') };
        push @h, $c->vip_hosts if $c && $c->can('vip_hosts');
    }
    return @h;
}

# the schema (schema/calendar/*.sql: the AI consent), applied before the web view's daemon starts and again on
# every apply for the migrations a newer hearthd brings. Radicale itself needs no database, so a database that is
# not there (yet) is not an apply's failure: the error is kept, and `check` says so when the calendar's AI is on.
sub migrate ($self) {
    return $self->{migrate}->($self) if $self->{migrate};
    my $schema = Hearth::DB::Schema->new(dbh => $self->dbh, cfg => $self->config->load);
    if ($self->dry_run) {
        my @p = $schema->pending('calendar');
        return @p ? ('would migrate calendar to ' . sprintf('%03d', $p[-1]{version})) : ();
    }
    $schema->ensure;
    my @d = $schema->apply('calendar');
    return @d ? ('migrated calendar to ' . sprintf('%03d', $d[-1]{version})) : ();
}
sub migrate_quietly ($self) {
    my @m = eval { $self->migrate };
    if ($@) { $self->{migrate_error} = errmsg($@); return () }
    delete $self->{migrate_error};
    $self->{migrated} = 1;
    return @m;
}
sub ai_config ($self) { my $a = $self->fcfg->{ai}; return ref $a eq 'HASH' ? $a : {} }
# fleet.ai lists the nodes with the AI service; a node that runs it names itself
sub ai_service_known ($self) {
    my $cfg = eval { $self->config->load } // {};
    my $fl = ref $cfg->{fleet} eq 'HASH' ? $cfg->{fleet}{ai} : undef;
    return 1 if (ref $fl eq 'ARRAY' && @$fl) || (defined $fl && !ref $fl && length $fl);
    my $f = ref $cfg->{features} eq 'HASH' ? $cfg->{features}{ai} : undef;
    return ref $f eq 'HASH' && $f->{enabled} ? 1 : 0;
}
sub ai_enabled ($self) { my $v = $self->ai_config->{enabled}; return (defined $v && $v && "$v" !~ /^(?:false|no|off|0)$/i) ? 1 : 0 }

sub render_config ($self) {
    my $dir = collections_dir();
    return <<"EOT";
# Written by hearth (the calendar feature): Radicale behind nginx at calendar.<base_domain>.
# Edit /etc/hearth/config.d/calendar.yml and run `hearth apply`; this file is rewritten.
[server]
hosts = @{[ $self->host_port ]}
max_connections = 20
max_content_length = 100000000
timeout = 30

[auth]
# nginx checks the visitor with the login service and passes the account in X-Remote-User (lowercased by the login)
type = http_x_remote_user

[rights]
type = owner_only

[storage]
type = multifilesystem
filesystem_folder = $dir

[web]
type = internal

[logging]
level = warning
EOT
}

# Before the package: the radicale user with its pinned uid (Hearth::Storage), so the files have one
# owner on every node of a pool. The package's postinst makes the user only when there is none.
sub pre_install ($self, @missing) {
    return () unless grep { $_ eq 'radicale' } @missing;
    return Hearth::Storage::ensure_system_user($self, $self->service_user, home => '/var/lib/radicale', comment => 'Radicale CalDAV server');
}

# Before the units start (and on every apply): Radicale's config, its directories
# owned by its user (the package leaves them root's), the web view's service user, and on
# shared storage a RequiresMountsFor= on Radicale's unit. Collections that are to be shared
# with nothing mounted there stop the apply: Radicale must not start into an empty mountpoint.
sub prepare ($self) {
    my $dir = collections_dir();
    if (my $p = Hearth::Storage::mount_problem($self, $dir)) { die "$p\n" }
    my $shared = Hearth::Storage::shared($self, $dir);
    my @changed = $self->web->prepare;
    push @changed, $self->migrate_quietly;
    my $path = config_path();
    my $want = $self->render_config;
    my $have = -f $path ? slurp($path) : '';
    if ($have ne $want) {
        my ($rc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', $self->unit);
        $self->{restart} = 1 if $rc == 0;                      # running on the old config: reconcile restarts it
        spew_atomic($path, $want, 0644) unless $self->dry_run;
        push @changed, ($have eq '' ? 'wrote' : 'updated') . " $path";
    }
    my @pw = getpwnam($self->service_user);
    if (@pw) {
        my ($uid, $gid) = @pw[2, 3];
        for my $d (collections_dir(), cache_dir()) {
            my $exists = -d $d;
            make_path($d, { mode => 0750 }) if !$exists && !$self->dry_run;
            my @st = stat $d;
            next if @st && $st[4] == $uid && $st[5] == $gid;
            chown $uid, $gid, $d unless $self->dry_run;
            push @changed, ($exists ? "$d now owned by " : "created $d for ") . $self->service_user;
        }
    }
    push @changed, Hearth::Storage::requires_mounts($self, $self->unit, $dir, $shared);
    return @changed;
}

sub reconcile ($self) {
    my @changed;
    push @changed, $self->migrate_quietly unless delete $self->{migrated};
    if (delete $self->{restart}) {
        $self->_run('systemctl', '--no-ask-password', 'restart', '--', $self->unit) unless $self->dry_run;
        push @changed, 'restarted radicale (its config changed)';
    }
    unless ($self->dry_run) {
        my $h = $self->wait_up;
        die 'radicale is not answering on ' . $self->host_port . " ($h->{error}; journalctl -u radicale)\n" unless $h->{up};
    }
    return (@changed, $self->web->reconcile);
}

# Radicale's own web page answers without a user; the DAV paths want one
sub health ($self) {
    my $url = $self->listen =~ s{/+$}{}r . '/.web/';
    my $res = $self->{http} ? $self->{http}->($url) : HTTP::Tiny->new(timeout => 3, max_redirect => 0)->get($url);
    my $up = ($res->{status} // 599) =~ /^[23]\d\d$/ ? 1 : 0;
    return { up => $up, error => ($up ? undef : "HTTP $res->{status} $res->{reason}" . ($res->{status} == 599 ? ": $res->{content}" : '')) };
}
sub wait_up ($self) {
    my $h;
    for my $i (1 .. ($self->{wait_tries} // 50)) { $h = $self->health; last if $h->{up}; select(undef, undef, undef, 0.2) }
    return $h;
}

sub check ($self) {
    my (@problems, @notes);
    push @problems, "listen must be http://host:port (got '" . $self->listen . "')" unless $self->listen =~ m{^http://[A-Za-z0-9.\[\]:_-]+:\d+/?$};
    my ($arc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', $self->unit);
    if ($arc == 0) { my $h = $self->health; push @problems, $self->unit . " is running but Radicale does not answer: $h->{error}" unless $h->{up} }
    push @problems, "timezone '" . $self->fcfg->{timezone} . "' is not a zone this machine knows (" . Hearth::Calendar::ICal::zoneinfo_dir() . ")" if defined $self->fcfg->{timezone} && !valid_timezone($self->fcfg->{timezone});
    push @problems, "week_start must be monday or sunday (got '" . $self->fcfg->{week_start} . "')" if defined $self->fcfg->{week_start} && lc $self->fcfg->{week_start} !~ /^(monday|sunday)$/;
    push @problems, "import_max_mb must be a whole number of MB above 0 (got '" . $self->fcfg->{import_max_mb} . "')" if defined $self->fcfg->{import_max_mb} && $self->fcfg->{import_max_mb} !~ /^[1-9]\d*$/;
    my %s = Hearth::Storage::check($self, collections_dir(), $self->service_user);
    push @problems, @{ $s{problems} };
    push @notes, @{ $s{notes} };
    # a floating address means the other nodes take over Radicale's files: they must be shared
    if (my $vip = Hearth::VIP::of($self)) {
        push @problems, "a vip needs shared storage ($vip floats to another node, which must see the same " . collections_dir() . '; features.calendar.storage, docs/calendar.md)'
            unless Hearth::Storage::shared($self, collections_dir());
    }
    if ($self->ai_enabled) {
        my $ai = $self->ai_config;
        for my $k (qw(model research_model)) { push @problems, "features.calendar.ai.$k must be a model name (letters, digits, . _ -; got '$ai->{$k}')" if defined $ai->{$k} && $ai->{$k} !~ /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/ }
        push @problems, "the calendar's AI is on but its schema is not migrated ($self->{migrate_error}; hearth apply tries again)" if $self->{migrate_error};
        push @notes, "the calendar's AI is on, but no AI service is set up for this node (fleet.ai, docs/ai.md): the page says so" unless $self->ai_service_known;
        push @problems, "features.calendar.ai.auto_per_account_per_day must be a whole number (got '$ai->{auto_per_account_per_day}')" if defined $ai->{auto_per_account_per_day} && $ai->{auto_per_account_per_day} !~ /^\d+$/;
        # the arrival runner: links it gave up on in the last day (the doctor says so; the reason is the service's own line, never the mail)
        if (!$self->{migrate_error} && $self->ai_service_known) {
            my ($n, $why) = eval { my $s = $self->links; $s->tables_ok ? $s->failures : (0) };
            push @notes, "the arrival runner gave up on $n mail link" . ($n == 1 ? '' : 's') . ' in the last day' . (length($why // '') ? " (last: $why)" : '') . ' (hearth calendar propose-links)' if $n;
        }
    }
    my $w = $self->web->check;
    push @problems, @{ $w->{problems} };
    push @notes, @{ $w->{notes} };
    return { problems => \@problems, notes => \@notes };
}
sub status_text ($self) {
    return ($self->health->{up} ? 'answering on ' . $self->host_port : 'not answering') . '; web view ' . ($self->web->health->{up} ? 'answering on ' . ($self->web->listen =~ s{^https?://}{}r) : 'not answering');
}

sub cmd_status ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth calendar status [--json]\n" if @args;
    my $h = $self->health;
    my $w = $self->web->health;
    my @u = $self->users;
    if ($self->opt('json')) { $self->json({ %$h, url => $self->url, accounts => scalar @u, timezone => $self->timezone, web => { %$w, url => $self->url . '/app/' } }); return $h->{up} && $w->{up} ? 0 : 1 }
    $self->say($h->{up} ? 'calendar: Radicale answering on ' . $self->host_port : 'calendar: Radicale not answering on ' . $self->host_port . " ($h->{error})");
    $self->say('  ' . (@u ? sprintf('%d account%s with calendars or address books', scalar @u, @u == 1 ? '' : 's') : 'nothing stored yet'));
    $self->say('  phones and calendar programs: ' . $self->url . '/ with the account email and password');
    $self->say('  web view: ' . ($w->{up} ? 'hearth-calendar-web answering on ' . ($self->web->listen =~ s{^https?://}{}r) . (defined $w->{hearthd} ? " (hearthd $w->{hearthd})" : '') : 'hearth-calendar-web not answering on ' . ($self->web->listen =~ s{^https?://}{}r) . " ($w->{error})") . ' at ' . $self->url . '/app/, times in ' . $self->timezone);
    return $h->{up} && $w->{up} ? 0 : 1;
}
sub cmd_url ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth calendar url\n" if @args;
    $self->say($self->url . '/');
    return 0;
}

# ---- mail links (docs/calendar.md, "Mail links") ---------------------------------------------------------------
sub links ($self) { return $self->{links} //= do { require Hearth::Calendar::MailLinks; Hearth::Calendar::MailLinks->new(dbh => $self->dbh) } }
# proposals per account per 24 hours the arrival runner makes (features.calendar.ai.auto_per_account_per_day), default 50
sub auto_cap ($self) { my $n = $self->ai_config->{auto_per_account_per_day}; return (defined $n && $n =~ /^\d+$/) ? $n + 0 : 50 }
sub ai_client ($self) { return $self->{ai_client} //= do { require Hearth::AI::Client; Hearth::AI::Client->new(cfg => $self->config->load) } }
# the arrival runner, once (a systemd timer calls it every minute). Quiet while the AI is off here or no AI service is known.
sub cmd_propose_links ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth calendar propose-links\n" if @args;
    return 0 unless $self->ai_enabled && $self->ai_service_known;
    return 0 if $self->dry_run;
    require Hearth::Calendar::Runner; require Hearth::Calendar::AI; require Hearth::Mailer;
    my $c = $self->ai_config;
    my $cfg = $self->config->load;
    my $ai = $self->{ai} // Hearth::Calendar::AI->new(client => $self->ai_client, (map { defined $c->{$_} && $c->{$_} =~ /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/ ? ($_ => $c->{$_}) : () } qw(model research_model)));
    my $store = $self->links;
    return 0 unless $store->tables_ok;
    my $r = Hearth::Calendar::Runner->new(store => $store, ai => $ai, zone => $self->timezone, cap => $self->auto_cap, own_from => Hearth::Mailer->for_suite($cfg)->from,
                                          log => sub (@l) { $self->say('calendar: ' . $_) for @l })->run;
    $self->say(sprintf('calendar: %d link%s claimed, %d proposed, %d skipped by the gate, %d failed%s', $r->{claimed}, $r->{claimed} == 1 ? '' : 's', @$r{qw(proposed skipped failed)},
                       $r->{released} ? ", $r->{released} released" : '')) if $r->{claimed};
    return $r->{failed} ? 1 : 0;
}
# the reply runner (Hearth::Calendar::Replies): while someone has an event with guests open, their INBOX is read for answers. One node of
# a pool at a time (a PostgreSQL advisory lock taken without waiting: the others skip this minute)
sub cmd_invite_replies ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth calendar invite-replies\n" if @args;
    require Hearth::Calendar::Invites; require Hearth::Calendar::Replies; require Hearth::Calendar::Post;
    my $dbh = eval { $self->dbh } or return 0;          # no database here: nothing to do
    my $store = Hearth::Calendar::Invites->new(dbh => $dbh);
    return 0 unless $store->tables_ok;
    return 0 if $self->dry_run;
    my ($got) = $dbh->selectrow_array("SELECT pg_try_advisory_lock(hashtext('hearth.calendar.invite-replies'))");
    return 0 unless $got;
    my $cfg = $self->config->load;
    my $post = $self->{post} // Hearth::Calendar::Post->new(cfg => $cfg, identity => $self->identity, overview => sub {
        require Hearth::Fleet::Store; require Hearth::Fleet::Overview;
        return Hearth::Fleet::Overview::load(store => Hearth::Fleet::Store->new(dbh => $dbh));
    });
    my $r = eval { Hearth::Calendar::Replies->new(store => $store, post => $post, dav => $self->dav, log => sub (@l) { $self->say('calendar: ' . $_) for @l })->run };
    my $err = $@;
    $dbh->selectrow_array("SELECT pg_advisory_unlock(hashtext('hearth.calendar.invite-replies'))");
    die "calendar: the reply runner failed: " . errmsg($err) . "\n" unless $r;
    $self->say(sprintf('calendar: %d organizer%s, %d message%s looked at, %d answer%s, %d set%s', $r->{organizers}, $r->{organizers} == 1 ? '' : 's', $r->{messages}, $r->{messages} == 1 ? '' : 's',
                       $r->{replies}, $r->{replies} == 1 ? '' : 's', $r->{applied}, $r->{failed} ? ", $r->{failed} failed" : '')) if $r->{replies} || $r->{failed};
    return $r->{failed} ? 1 : 0;
}
sub cmd_purge ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth calendar purge\n" if @args;
    my $store = $self->links;
    unless ($store->tables_ok) { $self->say('calendar: no mail links table here (the schema is not migrated); nothing to drop'); return 0 }
    my $n = $self->dry_run ? 0 : $store->purge;
    $self->say("calendar: dropped $n expired mail link" . ($n == 1 ? '' : 's'));
    # and the finished imports past their days (docs/calendar.md "Importing a calendar"): the rows, never the calendars made
    my $imports = $self->imports;
    if ($imports->tables_ok) { my $i = $self->dry_run ? 0 : $imports->purge(days => IMPORT_KEEP_DAYS); $self->say("calendar: dropped $i finished import" . ($i == 1 ? '' : 's') . ' older than ' . IMPORT_KEEP_DAYS . ' days') }
    return 0;
}

# what is stored, per account: Radicale keeps collection-root/<user>/<collection>/
# with a .Radicale.props (JSON: tag VCALENDAR or VADDRESSBOOK) and one file per item
sub users ($self) {
    my $root = collections_dir() . '/collection-root';
    opendir my $dh, $root or return ();
    my @u;
    for my $user (sort grep { !/^\./ && -d "$root/$_" } readdir $dh) {
        my %r = (email => $user, calendars => 0, address_books => 0, items => 0, bytes => 0);
        opendir my $ch, "$root/$user" or next;
        for my $coll (grep { !/^\./ && -d "$root/$user/$_" } readdir $ch) {
            my $props = eval { JSON::PP->new->decode(slurp("$root/$user/$coll/.Radicale.props")) } // {};
            my $tag = $props->{tag} // '';
            $tag eq 'VCALENDAR' ? $r{calendars}++ : $tag eq 'VADDRESSBOOK' ? $r{address_books}++ : next;
            opendir my $ih, "$root/$user/$coll" or next;
            for my $f (grep { !/^\./ && -f "$root/$user/$coll/$_" } readdir $ih) { $r{items}++; $r{bytes} += -s "$root/$user/$coll/$f" }
        }
        push @u, \%r;
    }
    return @u;
}
sub cmd_accounts ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth calendar accounts [--json]\n" if @args;
    my @u = $self->users;
    if ($self->opt('json')) { $self->json(\@u); return 0 }
    return $self->say('nobody has calendars or address books yet') // 0 unless @u;
    $self->say(table([ 'ACCOUNT', 'CALENDARS', 'ADDRESS BOOKS', 'ITEMS', 'SIZE' ], map { [ $_->{email}, $_->{calendars}, $_->{address_books}, $_->{items}, sprintf('%.1f MB', $_->{bytes} / 1048576) ] } @u));
    return 0;
}

# ---- import: a calendar or an address book from another system ----------------------------------
# Radicale's multifilesystem storage is plain files, so this root verb writes what Radicale would have:
# collection-root/<email>/<collection>/ with a .Radicale.props (JSON: the tag and the display name)
# and one file per item -- <uid>.ics, each a VCALENDAR of its own around one UID's components (a series'
# master with its RECURRENCE-ID overrides, with the VTIMEZONE blocks they refer to), or <uid>.vcf for a
# card. The reading is Hearth::Calendar::Import's, shared with the page's and the API's import (which write
# over CalDAV as the account instead and need neither root nor the vip): an item without a UID gets one made
# from its content, so a second run of the same file finds it there; a .zip of calendars (a Google export)
# gives one collection per member. Radicale's own lock is taken while writing, when Radicale has made one.
my %ITEM = (VEVENT => [ 'event', 'events' ], VTODO => [ 'to-do', 'to-dos' ], VJOURNAL => [ 'journal entry', 'journal entries' ], VCARD => [ 'card', 'cards' ]);

# the UIDs of the items a collection already holds, from the files themselves (a client may have named them as it liked)
sub _uids_in ($dir) {
    opendir my $dh, $dir or return {};
    my %u;
    for my $f (grep { !/^\./ && /\.(ics|vcf)$/ && -f "$dir/$_" } readdir $dh) {
        my $t = eval { slurp("$dir/$f") } // next;
        $t =~ s/\r\n?/\n/g; $t =~ s/\n[ \t]//g;
        $u{ $1 =~ s/^"(.*)"$/$1/r } = $f while $t =~ /^UID(?:;[^:\n]*)?:(.*)$/mg;
    }
    return \%u;
}

sub cmd_import ($self, @args) {
    my $o = $self->getopts(\@args, 'name=s');
    my ($email, $file) = @args;
    die "usage: hearth calendar import <email> <file.ics|file.zip|file.vcf> [--name <display name>] [--dry-run]\n" if @args != 2 || $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    die "usage: hearth calendar import: --name must be 1 to 100 characters\n" if defined $o->{name} && ($o->{name} !~ /\S/ || length $o->{name} > 100);
    die "$file is not a file\n" unless -f $file;
    # the import writes Radicale's files itself: on a pool only the node whose Radicale is live may
    die 'this node does not hold the calendar vip ' . Hearth::VIP::of($self) . ": import on the node that does (hearth fleet status)\n" unless Hearth::VIP::held($self);
    my $a = $self->identity->find($email) or die "no account $email\n";
    die "$email is deleted; only an active or disabled account takes calendars\n" if $a->{status} eq 'deleted';
    my $raw = slurp($file);
    my $rc = 0;
    if (Hearth::Calendar::Import::is_zip($raw)) {
        # a zip of calendars: one collection per member, named by its X-WR-CALNAME (or --name, every member into that one)
        my $parsed = Hearth::Calendar::Import::parse(bytes => $raw, name => $file, max_bytes => Hearth::Calendar::Import::max_mb($self->fcfg) * Hearth::Calendar::Import::MB);
        for my $cal (@{ $parsed->{calendars} }) {
            $rc |= $self->_import_collection($email, 'VCALENDAR', $o->{name} // $cal->{name}, [ $self->_calendar_items($cal) ], cards => $cal->{cards}, other => $cal->{other}, bad => $cal->{bad});
        }
        $self->say("  skipped $_") for @{ $parsed->{skipped_members} };
        return $rc || (@{ $parsed->{skipped_members} } ? 1 : 0);
    }
    my $kind = $file =~ /\.vcf$/i ? 'VADDRESSBOOK' : $file =~ /\.ics$/i ? 'VCALENDAR' : do { my $v = parse_vobject($raw =~ s/^\xEF\xBB\xBF//r); (grep { $_->{tag} eq 'VCARD' } @{ $v->{items} }) ? 'VADDRESSBOOK' : 'VCALENDAR' };
    if ($kind eq 'VCALENDAR') {
        my $cal = Hearth::Calendar::Import::parse_calendar($raw, name => $file);
        die "nothing to import in $file: no VEVENT, VTODO or VJOURNAL component\n" unless @{ $cal->{resources} };
        return $self->_import_collection($email, 'VCALENDAR', $o->{name} // $cal->{name}, [ $self->_calendar_items($cal) ], cards => $cal->{cards}, other => $cal->{other}, bad => $cal->{bad});
    }
    # an address book: one .vcf per card, as it came (a card without a UID gets one, after BEGIN)
    utf8::decode($raw);                                            # as characters (an invalid file stays bytes: Latin-1, re-encoded)
    my $v = parse_vobject($raw);
    my @cards = grep { $_->{tag} eq 'VCARD' } @{ $v->{items} };
    die "nothing to import in $file: no VCARD component\n" unless @cards;
    my @items;
    for (@cards) {
        my ($uid, $made) = ($_->{uid}, 0);
        unless (defined $uid && length $uid) { $uid = 'hearth-' . substr(sha1_hex(join "\n", @{ $_->{lines} }), 0, 32); splice @{ $_->{lines} }, 1, 0, "UID:$uid"; $made = 1 }
        push @items, { tag => 'VCARD', uid => $uid, made_uid => $made, text => join('', map { fold($_) . "\r\n" } @{ $_->{lines} }) };
    }
    my $name = $o->{name} // ($file =~ s{.*/}{}r =~ s/\.(ics|vcf)$//ir);
    return $self->_import_collection($email, 'VADDRESSBOOK', $name, \@items, wrong => (@{ $v->{items} } - @cards), other => $v->{other}, bad => $v->{bad});
}
# the items of a parsed calendar as the collection takes them: one per UID, the whole VCALENDAR text each
sub _calendar_items ($self, $cal) {
    return map { { tag => $_->{tag}, uid => $_->{uid}, made_uid => $_->{made_uid}, text => Hearth::Calendar::Import::resource_text($cal, $_) } } @{ $cal->{resources} };
}
# one collection of the account -- found by its display name (and kind), else made -- takes the items not there yet (by UID);
# %faults: wrong (components of the other kind), cards (VCARDs in a calendar file), other (VFREEBUSY and such), bad (BEGIN/END out
# of step). Says what it did; 1 when something was not taken
sub _import_collection ($self, $email, $kind, $name, $items, %faults) {
    $name =~ s/^\s+|\s+$//g;
    $name = $kind eq 'VCALENDAR' ? 'Imported' : 'contacts' unless length $name;
    my $ext = $kind eq 'VADDRESSBOOK' ? '.vcf' : '.ics';
    my $udir = $self->user_dir($email);
    my ($cdir, $new);
    if (-d $udir) {
        opendir my $dh, $udir or die "cannot read $udir: $!\n";
        for my $c (sort grep { !/^\./ && -d "$udir/$_" } readdir $dh) {
            my $p = eval { JSON::PP->new->decode(slurp("$udir/$c/.Radicale.props")) } // next;
            next unless ($p->{tag} // '') eq $kind && lc($p->{'D:displayname'} // '') eq lc $name;
            $cdir = "$udir/$c"; last;
        }
    }
    unless ($cdir) {
        my $slug = Hearth::Calendar::Import::slug_of($name);
        $slug = $kind eq 'VCALENDAR' ? 'calendar' : 'contacts' if $slug eq 'calendar' && $name !~ /calendar/i;
        my $try = $slug; my $i = 1;
        $try = $slug . '-' . ++$i while -e "$udir/$try";
        ($cdir, $new) = ("$udir/$try", 1);
    }
    my $have = $new ? {} : _uids_in($cdir);
    my (@add, %kinds, $there);
    for (@$items) { if ($have->{ $_->{uid} }) { $there++ } else { push @add, $_; $kinds{ $_->{tag} }++ } }
    my $dry = $self->dry_run;
    my $base = collections_dir();
    my $rel = $cdir =~ s{^\Q$base\E/}{}r;
    $self->say(sprintf('%s: %s "%s" at %s (%s)', $email, $kind eq 'VCALENDAR' ? 'calendar' : 'address book', $name, $rel, $new ? ($dry ? 'would be created' : 'new') : 'exists'));
    unless ($dry) {
        my @pw = getpwnam($self->service_user);
        my $own = sub ($p) { chown $pw[2], $pw[3], $p if @pw };
        my $lockf = collections_dir() . '/.Radicale.lock';
        my $lock;
        if (-f $lockf) { open $lock, '+<', $lockf or die "cannot open $lockf: $!\n"; flock($lock, LOCK_EX) or die "cannot lock $lockf: $!\n" }
        for my $d (collections_dir() . '/collection-root', $udir, $cdir) {
            next if -d $d;
            mkdir $d, 0750 or die "cannot create $d: $!\n";   # as Radicale makes them (its unit's UMask=0027); on a share the backup reads them as radicale (docs/backup.md)
            $own->($d);
        }
        if ($new) {
            my %props = (tag => $kind, 'D:displayname' => $name, ($kind eq 'VCALENDAR' ? ('C:supported-calendar-component-set' => 'VEVENT,VTODO,VJOURNAL') : ()));
            spew_atomic("$cdir/.Radicale.props", JSON::PP->new->canonical->utf8->encode(\%props), 0640);
            $own->("$cdir/.Radicale.props");
        }
        for my $it (@add) {
            my $text = $it->{text};
            utf8::encode($text) if utf8::is_utf8($text);
            my $path = "$cdir/" . Hearth::Calendar::Import::item_file($it->{uid}, $ext);
            spew_atomic($path, $text, 0640);
            $own->($path);
        }
        close $lock if $lock;
    }
    my $made = grep { $_->{made_uid} } @add;
    my $wrong = ($faults{wrong} // 0) + ($faults{cards} // 0);
    $self->say(sprintf('  %s %d item%s%s, %d already there%s%s%s%s', $dry ? 'would add' : 'added', scalar @add, @add == 1 ? '' : 's',
                       @add ? ' (' . join(', ', map { "$kinds{$_} " . $ITEM{$_}[ $kinds{$_} == 1 ? 0 : 1 ] } sort keys %kinds) . ')' : '',
                       $there // 0, $made ? "; $made had no UID and got one" : '',
                       $wrong ? "; $wrong skipped (not " . ($kind eq 'VADDRESSBOOK' ? 'a card' : 'an event, to-do or journal entry') . ')' : '',
                       $faults{other} ? "; $faults{other} other component" . ($faults{other} == 1 ? '' : 's') . ' skipped (VFREEBUSY and such)' : '',
                       $faults{bad} ? "; $faults{bad} BEGIN/END out of step: what was in between is lost" : ''));
    return ($wrong || $faults{other} || $faults{bad}) ? 1 : 0;
}

# ---- the page's import, in the background: the kind calendar.import (docs/fleet.md "Admin requests and facts") ------------
# The calendar's web view (Hearth::Calendar::App) queues an import too big for its request as a row of calendar.imports
# (the upload's bytes with it) and a fleet.requests row of this kind with { import_id, account_id }; the worker on any
# calendar node reads the bytes, writes the events over CalDAV to this node's Radicale as the account -- exactly as the
# page writes an event -- keeps the progress on the row and the result, and drops the bytes. No root, no vip: Radicale
# is the writer, as for the page.
sub imports ($self) { return $self->{imports} //= do { require Hearth::Calendar::Imports; Hearth::Calendar::Imports->new(dbh => $self->dbh) } }
sub dav ($self) { return $self->{dav} //= Hearth::Calendar::DAV->new(base => $self->listen) }
sub request_import ($self, $args = {}) {
    my $id = $args->{import_id};
    die "calendar.import: import_id is required (a row of calendar.imports)\n" unless defined $id && $id =~ /^\d+$/;
    my $store = $self->imports;
    my $row = $store->get_any($id) or die "calendar.import: no import #$id (purged, or never made)\n";
    return ("import #$id for $row->{email} is $row->{state} already") unless $row->{state} eq 'queued';
    my $host = eval { $self->cli->node->hostname } // Sys::Hostname::hostname();
    $store->start($id, $host) or return ("import #$id for $row->{email} was taken by another node");
    my $r = eval {
        my $bytes = $store->bytes($id) // die "the file of import #$id is gone\n";
        my $parsed = Hearth::Calendar::Import::parse(bytes => $bytes, name => $row->{file_name}, max_bytes => Hearth::Calendar::Import::max_mb($self->fcfg) * Hearth::Calendar::Import::MB);
        my $w = Hearth::Calendar::Import->new(dav => $self->dav, email => $row->{email}, progress => sub ($done, $total) { $store->progress($id, $done, $total) if $done % 25 == 0 || $done == $total });
        $w->write($parsed, target => $row->{target}, replace => $row->{replace});
    };
    if (my $e = $@) {
        my $why = errmsg($e);
        $store->finish($id, ok => 0, result => { error => $why });
        die "import #$id for $row->{email} ($row->{file_name}): $why\n";
    }
    $store->finish($id, ok => 1, result => $r);
    return ("import #$id for $row->{email} ($row->{file_name}): " . Hearth::Calendar::Import::summary($r), map { "  $_" } @{ $r->{errors} });
}

# ---- hearth account deprovision --purge, and the admin page's calendar.purge-account: the account's directory -----------
# collection-root/<email> holds every collection of the account -- its calendars, and the address books the contacts
# feature keeps there too (the same Radicale, the same directory): one purge takes both, and the contacts feature has no
# hook of its own. The directory is named by the address, so the identity row need not be there any more (%o{account_id}
# is accepted for the callers that have only that left). On a shared store root cannot read (radicale's 0750 directories
# under the 0770 root, root squashed by the server) the look and the removal go through the radicale user
# (Hearth::Storage::dir_exists / remove_dir). Only an address's own directory is ever removed: no slash, no leading dot.
sub user_dir ($self, $email) { return collections_dir() . '/collection-root/' . lc $email }
sub _account_dir ($self, $email) { return (lc($email) =~ m{^[^/.][^/]*\@[^/.][^/]*$}) ? $self->user_dir($email) : undef }
sub account_objects ($self, $email, %o) {
    my $dir = $self->_account_dir($email) or return ();
    return () unless Hearth::Storage::dir_exists($self, $self->service_user, $dir, %o);
    my ($u) = grep { $_->{email} eq lc $email } $self->users;
    return ({ what => 'calendars and address books', path => $dir,
              detail => $u ? sprintf('%d calendar%s, %d address book%s, %d item%s', $u->{calendars}, $u->{calendars} == 1 ? '' : 's', $u->{address_books}, $u->{address_books} == 1 ? '' : 's', $u->{items}, $u->{items} == 1 ? '' : 's') : $dir });
}
sub account_purge ($self, $email, %o) {
    my $dir = $self->_account_dir($email) or return ();
    return () unless Hearth::Storage::dir_exists($self, $self->service_user, $dir, %o);
    die "refusing to remove $dir: not an account's directory under " . collections_dir() . "/collection-root\n" unless $dir =~ m{^\Q${\ collections_dir()}\E/collection-root/[^/.][^/]*$};
    Hearth::Storage::remove_dir($self, $self->service_user, $dir, %o);
    return ("removed the calendars and address books $dir");
}
# the admin page (docs/login.md "Features"; the worker is hearth fleet requests, docs/fleet.md): calendar.purge-account { email, account_id }
sub admin_requests ($self) {
    return ('calendar.purge-account' => { summary => "remove a deleted account's calendars and address books from the store", code => 'request_purge_account' },
            'calendar.import' => { summary => "a person's calendar import (.ics, or a .zip of them) queued from the calendar page, the API or hearth-cli: written over CalDAV as the account", code => 'request_import' });
}
sub request_purge_account ($self, $args = {}) {
    my $email = $args->{email} // die "calendar.purge-account: no email given\n";
    die "calendar.purge-account: '$email' is not an email address\n" unless $self->_account_dir($email);
    my @gone = $self->account_purge($email, account_id => $args->{account_id});
    return @gone ? @gone : ("no calendars or address books for $email under " . collections_dir() . '/collection-root on this node');
}

# the backup feature archives the collections; forget keeps them unless --data
sub backup_paths ($self) { return (collections_dir()) }
sub data ($self) { return ({ what => 'the calendars and address books', path => collections_dir() }, { what => 'the calendar\'s AI consent and import queue (schema calendar)', db => 1 }) }
sub forget ($self) {
    my @changed = Hearth::Storage::requires_mounts($self, $self->unit, collections_dir(), 0);
    my $path = config_path();
    return @changed unless -f $path && slurp($path) =~ /^# Written by hearth/;
    unlink $path unless $self->dry_run;
    return (@changed, "removed $path (hearth's rendering; a reinstall of radicale brings the package's back)");
}

sub _run ($self, @cmd) {
    my ($rc, $out, $err) = $self->runner->(@cmd);
    die "$cmd[0] failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return 1;
}

1;
