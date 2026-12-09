package Hearth::Calendar;
use v5.36;
use parent 'Hearth::Module';
use HTTP::Tiny;
use JSON::PP ();
use File::Path qw(remove_tree make_path);
use Hearth::Util qw(run_cmd errmsg slurp spew_atomic table);

# Feature module `calendar`: calendars and contacts that phones and desktops
# sync -- CalDAV and CardDAV served by Radicale (a stock package, certified
# like nginx and Postfix) behind the web feature at calendar.<base_domain>.
# Who you are is the suite account: nginx asks the login service (auth basic:
# the session cookie, or email + password the HTTP way, which is what a phone
# sends), and hands Radicale the answer in X-Remote-User. Radicale itself
# listens on the loopback and never sees a password.
#
# One directory per account under /var/lib/radicale/collections/collection-root/
# holds their calendars and address books (plain .ics/.vcf files): the backup
# feature archives it, `hearth account deprovision --purge` removes it.
#
#   features:
#     calendar:
#       enabled: true
#       listen: http://127.0.0.1:5232   # where Radicale listens (loopback; nginx proxies to it)
#
#   hearth calendar status | url
#   hearth calendar accounts [--json]   who has calendars and address books, how many items -- never the content

sub init ($self, %o) { $self->{runner} = $o{runner}; $self->{http} = $o{http} }
sub runner ($self) { return $self->{runner} // \&run_cmd }
sub config_path     { return $ENV{HEARTH_RADICALE_CONF}  // '/etc/radicale/config' }
sub collections_dir { return $ENV{HEARTH_RADICALE_DIR}   // '/var/lib/radicale/collections' }
sub cache_dir       { return $ENV{HEARTH_RADICALE_CACHE} // '/var/cache/radicale' }
sub unit ($self) { return 'radicale.service' }
sub service_user ($self) { return 'radicale' }

sub verbs ($self) {
    return (
        { name => 'status', summary => 'is Radicale answering, where the calendars are served', code => 'cmd_status', root => 1 },
        { name => 'url', summary => 'the address to give a phone or a calendar program', code => 'cmd_url' },
        { name => 'accounts', args => '[--json]', summary => 'who has calendars and address books, how many items (never the content)', code => 'cmd_accounts', root => 1 },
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
# client probes go to the root, where Radicale answers the discovery
sub http_sites ($self) {
    return ({ name => 'calendar', host => 'calendar', proxy => $self->listen, auth => 'basic',
              extra => "    location = /.well-known/caldav { return 301 /; }\n    location = /.well-known/carddav { return 301 /; }\n    client_max_body_size 50m;" });
}
sub firewall_ports ($self) { return () }      # loopback; nginx fronts it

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

# Before the unit starts (and on every apply): Radicale's config, and its directories
# owned by its user (the package leaves them root's).
sub prepare ($self) {
    my @changed;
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
    return @changed;
}

sub reconcile ($self) {
    my @changed;
    if (delete $self->{restart}) {
        $self->_run('systemctl', '--no-ask-password', 'restart', '--', $self->unit) unless $self->dry_run;
        push @changed, 'restarted radicale (its config changed)';
    }
    unless ($self->dry_run) {
        my $h = $self->wait_up;
        die 'radicale is not answering on ' . $self->host_port . " ($h->{error}; journalctl -u radicale)\n" unless $h->{up};
    }
    return @changed;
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
    return { problems => \@problems, notes => \@notes };
}
sub status_text ($self) { return $self->health->{up} ? 'answering on ' . $self->host_port : 'not answering' }

sub cmd_status ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth calendar status [--json]\n" if @args;
    my $h = $self->health;
    my @u = $self->users;
    if ($self->opt('json')) { $self->json({ %$h, url => $self->url, accounts => scalar @u }); return $h->{up} ? 0 : 1 }
    $self->say($h->{up} ? 'calendar: Radicale answering on ' . $self->host_port : 'calendar: Radicale not answering on ' . $self->host_port . " ($h->{error})");
    $self->say('  ' . (@u ? sprintf('%d account%s with calendars or address books', scalar @u, @u == 1 ? '' : 's') : 'nothing stored yet'));
    $self->say('  phones and calendar programs: ' . $self->url . '/ with the account email and password');
    return $h->{up} ? 0 : 1;
}
sub cmd_url ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth calendar url\n" if @args;
    $self->say($self->url . '/');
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

# hearth account deprovision: the account's directory
sub user_dir ($self, $email) { return collections_dir() . '/collection-root/' . lc $email }
sub account_objects ($self, $email) {
    my $dir = $self->user_dir($email);
    return () unless -d $dir;
    my ($u) = grep { $_->{email} eq lc $email } $self->users;
    return ({ what => 'calendars and address books', path => $dir,
              detail => $u ? sprintf('%d calendar%s, %d address book%s, %d item%s', $u->{calendars}, $u->{calendars} == 1 ? '' : 's', $u->{address_books}, $u->{address_books} == 1 ? '' : 's', $u->{items}, $u->{items} == 1 ? '' : 's') : $dir });
}
sub account_purge ($self, $email) {
    my $dir = $self->user_dir($email);
    return () unless -d $dir;
    remove_tree($dir);
    die "could not remove $dir\n" if -d $dir;
    return ("removed the calendars and address books $dir");
}

# the backup feature archives the collections; forget keeps them unless --data
sub backup_paths ($self) { return (collections_dir()) }
sub data ($self) { return ({ what => 'the calendars and address books', path => collections_dir() }) }
sub forget ($self) {
    my $path = config_path();
    return () unless -f $path && slurp($path) =~ /^# Written by hearth/;
    unlink $path unless $self->dry_run;
    return ("removed $path (hearth's rendering; a reinstall of radicale brings the package's back)");
}

sub _run ($self, @cmd) {
    my ($rc, $out, $err) = $self->runner->(@cmd);
    die "$cmd[0] failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return 1;
}

1;
