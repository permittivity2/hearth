package Hearth::Daemon;
use v5.36;
use parent 'Hearth::Module';
use HTTP::Tiny;
use JSON::PP ();
use Hearth;
use Hearth::Util qw(run_cmd errmsg);

# The shared half of a feature that is a daemon of Hearth's own (the login
# service, notes): a Mojolicious application behind /usr/bin/hearth-<name>,
# run by hearth-<name>.service as the user hearth-<name> (group hearth),
# listening on the loopback and fronted by the web feature at <name>.<base_domain>.
#
# A subclass names itself through daemon() (default: the feature's name) and
# default_port(), and adds its own verbs, checks and reconcile work:
#
#   sub default_port { 8082 }
#   sub verbs ($self) { return ($self->SUPER::verbs, { name => 'purge', ... }) }
#   sub check ($self) { my $r = $self->SUPER::check; push @{ $r->{problems} }, ... if ...; return $r }
#   sub reconcile ($self) { return ($self->migrate, $self->SUPER::reconcile) }
#
# What every daemon gets from here:
#   prepare()     the hearth group, the hearth-<name> user, the database password
#                 readable by the group (the daemon connects as the suite role)
#   reconcile()   wait for the daemon to answer; restart one left over from an
#                 older hearthd, or one that lost its database
#   check()       listen must be http://host:port; a daemon that answers 503 is a problem
#   health()      GET /healthz -> { up, answers, hearthd, db, error }
#   http_sites()  the site <name>.<base_domain>, a reverse proxy to listen
#   status / url  the two verbs every daemon has
#
#   features:
#     <name>:
#       enabled: true
#       listen: http://127.0.0.1:<port>   # where the daemon listens (loopback; nginx proxies to it)

sub init ($self, %o) { $self->{runner} = $o{runner}; $self->{http} = $o{http} }
sub runner ($self) { return $self->{runner} // \&run_cmd }
sub secrets_dir { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }

sub daemon       ($self) { return $self->name }
sub unit         ($self) { return 'hearth-' . $self->daemon . '.service' }
sub service_user ($self) { return 'hearth-' . $self->daemon }
sub service_groups ($self) { return () }                # extra groups the user needs (drive: www-data, to share files with nginx)
sub site_host    ($self) { return $self->daemon }
sub site_auth    ($self) { return 0 }                   # 1: nginx asks the login service who the visitor is first
sub default_port ($self) { return 8080 }
sub url_label    ($self) { return 'at' }                # cmd_status: "  at https://notes.example.com/"

sub verbs ($self) {
    return (
        { name => 'status', summary => 'is the daemon answering, which version, is its database there', code => 'cmd_status', root => 1, read => 1 },
        { name => 'url', summary => 'where it is served', code => 'cmd_url', read => 1 },
    );
}

sub listen ($self) { return $self->fcfg->{listen} // 'http://127.0.0.1:' . $self->default_port }

# where people reach it: https once the web feature serves TLS
sub url ($self) {
    my $web = $self->web_module;
    my $bd = $self->config->load->{base_domain};
    my $host = $web && $web->can('host_for') ? $web->host_for($self->site_host) : $self->site_host . '.' . $bd;
    my $https = $web && $web->can('tls') && eval { $web->tls } ? 1 : 0;
    return ($https ? 'https' : 'http') . "://$host";
}
sub web_module ($self) {
    my $cli = $self->cli or return undef;
    return eval { $cli->config->is_enabled('web') && $cli->features->exists('web') } ? eval { $cli->module('web') } : undef;
}
# metrics: the daemon's /metrics (its own counters, Hearth::App::Metrics), which the web feature serves to the metrics
# node as /_hearth/metrics/<site>/ on the default server
sub http_sites ($self) { return ({ name => $self->daemon, host => $self->site_host, proxy => $self->listen, metrics => $self->listen, ($self->site_auth ? (auth => 1) : ()) }) }
sub firewall_ports ($self) { return () }      # listens on the loopback; nginx fronts it

sub health ($self) {
    my $url = $self->listen =~ s{/+$}{}r . '/healthz';
    my $res = $self->{http} ? $self->{http}->($url) : HTTP::Tiny->new(timeout => 3)->get($url);
    my $j = ($res->{content} // '') =~ /^\s*\{/ ? (eval { JSON::PP->new->decode($res->{content}) } // {}) : {};
    my $answers = ($res->{status} // 599) != 599 ? 1 : 0;     # something spoke HTTP: 200 healthy, 503 with its database down
    return { up => 0, answers => $answers, hearthd => $j->{hearthd}, db => $j->{db},
             error => "HTTP $res->{status} $res->{reason}" . ($res->{status} == 599 ? ": $res->{content}" : defined $j->{db} ? " (db $j->{db})" : '') } unless $res->{success};
    return { up => 1, answers => 1, hearthd => $j->{hearthd}, db => $j->{db} };
}

# Before the unit starts: the service account and its access to the secrets.
sub prepare ($self) {
    return ensure_service_user($self, user => $self->service_user, comment => 'Hearth ' . $self->daemon . ' service', groups => [ $self->service_groups ]);
}

# The service account for a daemon of Hearth's own (also the mail feature's milter): group hearth,
# a system user in it (and in `groups` when they exist), the secrets directory 0750 root:hearth and
# db.password 0640, so the daemon reads the database password and nothing else. $mod gives _run
# and dry_run (a Hearth::Module).
sub ensure_service_user ($mod, %o) {
    my @changed;
    my $user = $o{user};
    unless (getgrnam('hearth')) {
        $mod->_run('groupadd', '--system', 'hearth') unless $mod->dry_run;
        push @changed, 'created group hearth';
    }
    my @groups = grep { getgrnam($_) } @{ $o{groups} // [] };
    unless (getpwnam($user)) {
        $mod->_run('useradd', '--system', '--gid', 'hearth', (@groups ? ('--groups', join(',', @groups)) : ()), '--home-dir', '/nonexistent', '--no-create-home', '--shell', '/usr/sbin/nologin',
                   '--comment', $o{comment} // "Hearth $user", $user)
            unless $mod->dry_run;
        push @changed, "created user $user" . (@groups ? ' (in ' . join(', ', @groups) . ')' : '');
    }
    elsif (my @missing = grep { my $g = $_; !grep { $_ eq $user } split ' ', (getgrnam($g))[3] // '' } @groups) {
        $mod->_run('usermod', '--append', '--groups', join(',', @missing), $user) unless $mod->dry_run;
        push @changed, "added $user to " . join(', ', @missing);
    }
    my $gid = (getgrnam('hearth'))[2];
    my $dir = secrets_dir();
    if (defined $gid && -d $dir) {
        my @st = stat $dir;
        if (($st[2] & 07777) != 0750 || $st[5] != $gid) {
            unless ($mod->dry_run) { chown 0, $gid, $dir; chmod 0750, $dir }
            push @changed, "secrets directory readable by the hearth group ($dir 0750 root:hearth)";
        }
        my $pw = "$dir/db.password";
        if (-f $pw) {
            my @ps = stat $pw;
            if (($ps[2] & 07777) != 0640 || $ps[5] != $gid) {
                unless ($mod->dry_run) { chown 0, $gid, $pw; chmod 0640, $pw }
                push @changed, 'database password readable by the hearth group (0640 root:hearth)';
            }
        }
    }
    return @changed;
}

# After the unit runs: wait for the daemon to answer (it was just started), and
# restart one left over from an older hearthd -- then wait again, so the site
# works the moment `hearth apply` returns.
sub reconcile ($self) {
    my @changed;
    my $h = $self->wait_up;
    my $name = 'hearth-' . $self->daemon;
    die "$name is not answering on " . $self->listen . " ($h->{error}; journalctl -u " . $self->unit . ")\n" unless $h->{answers} || $self->dry_run;
    # an older hearthd's daemon, or one that lost its database: restart it
    my $why = (defined $h->{hearthd} && $h->{hearthd} ne $Hearth::VERSION) ? "ran $h->{hearthd}, now $Hearth::VERSION"
            : (!$h->{up} && ($h->{db} // '') ne 'ok') ? "its database connection was down ($h->{db})" : undef;
    if ($why) {
        $self->_run('systemctl', '--no-ask-password', 'restart', '--', $self->unit) unless $self->dry_run;
        my $h2 = $self->dry_run ? $h : $self->wait_up;
        push @changed, "restarted $name ($why" . ($h2->{up} ? ')' : '; not answering yet)');
    }
    return @changed;
}

# the daemon's health, giving it up to ~10 s to come up after a start or restart
sub wait_up ($self) {
    my $h;
    for my $i (1 .. ($self->{wait_tries} // 50)) {
        $h = $self->health;
        last if $h->{up} || $h->{answers};     # a 503 is an answer too: its database is down, waiting will not help
        select(undef, undef, undef, 0.2);
    }
    return $h;
}

sub check ($self) {
    my (@problems, @notes);
    my $cfg = eval { $self->config->load };
    push @notes, $self->name . ' needs the database (hearth enable db)' unless $cfg && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    push @problems, "listen must be http://host:port (got '" . $self->listen . "')" unless $self->listen =~ m{^http://[A-Za-z0-9.\[\]:_-]+:\d+/?$};
    my $h = $self->health;
    push @problems, 'the ' . $self->daemon . ' daemon answers but its database is ' . ($h->{db} // 'unknown') . ' (hearth apply restarts it)' if $h->{answers} && !$h->{up};
    return { problems => \@problems, notes => \@notes };
}

sub status_text ($self) {
    my $h = $self->health;
    return $h->{up} ? "answering on " . ($self->listen =~ s{^https?://}{}r) . (($h->{db} // 'ok') eq 'ok' ? '' : ", db $h->{db}") : 'not answering';
}

sub cmd_status ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth " . $self->command . " status [--json]\n" if @args;
    my $h = $self->health;
    if ($self->opt('json')) { $self->json($h); return $h->{up} ? 0 : 1 }
    my $n = $self->daemon;
    $self->say($h->{up} ? sprintf('%s: answering on %s (hearthd %s, db %s)', $n, $self->listen, $h->{hearthd} // '?', $h->{db} // '?')
                        : "$n: not answering on " . $self->listen . " ($h->{error})");
    $self->say('  ' . $self->url_label . ' ' . $self->url . '/');
    return $h->{up} ? 0 : 1;
}

sub cmd_url ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth " . $self->command . " url\n" if @args;
    $self->say($self->url . '/');
    return 0;
}

sub _run ($self, @cmd) {
    my ($rc, $out, $err) = $self->runner->(@cmd);
    die "$cmd[0] failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return 1;
}

1;
