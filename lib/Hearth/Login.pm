package Hearth::Login;
use v5.36;
use parent 'Hearth::Module';
use HTTP::Tiny;
use JSON::PP ();
use Hearth;
use Hearth::Util qw(run_cmd errmsg);

# Feature module `login` (CLI side; the daemon is Hearth::Login::App behind
# /usr/bin/hearth-login and hearth-login.service). Before the unit starts,
# prepare() creates the hearth group and the hearth-login user and makes the
# database password readable by the group. After it runs, reconcile() restarts
# a daemon that still runs an older hearthd. The web feature fronts it at
# login.<base_domain> through http_sites().
#
#   features:
#     login:
#       enabled: true
#       listen: http://127.0.0.1:8081   # where the daemon listens (loopback; nginx proxies to it)
#       session_days: 30
#       smtp: 127.0.0.1:25              # where reset and invitation mails go out (default: the mail feature
#                                       #  here, else mail.<base_domain>:25); mail_from: noreply@<base_domain>
#       reset_hours: 2                  # a reset link's life; invite_days: 7

sub init ($self, %o) { $self->{runner} = $o{runner}; $self->{http} = $o{http} }
sub runner ($self) { return $self->{runner} // \&run_cmd }
sub secrets_dir { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }

sub verbs ($self) {
    return (
        { name => 'status', summary => 'is the daemon answering, which version, how many live sessions', code => 'cmd_status', root => 1 },
        { name => 'url', summary => 'where to sign in', code => 'cmd_url' },
    );
}

sub listen ($self) { return $self->fcfg->{listen} // 'http://127.0.0.1:8081' }
# where people sign in: https once the web feature serves TLS
sub url ($self) {
    my $cli = $self->cli;
    my $web = $cli && eval { $cli->config->is_enabled('web') && $cli->features->exists('web') } ? eval { $cli->module('web') } : undef;
    return $web->login_url =~ s{/login$}{}r if $web && $web->can('login_url');
    return 'http://login.' . $self->config->load->{base_domain};
}
sub http_sites ($self) { return ({ name => 'login', host => 'login', proxy => $self->listen }) }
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
    my @changed;
    unless (getgrnam('hearth')) {
        $self->_run('groupadd', '--system', 'hearth') unless $self->dry_run;
        push @changed, 'created group hearth';
    }
    unless (getpwnam('hearth-login')) {
        $self->_run('useradd', '--system', '--gid', 'hearth', '--home-dir', '/nonexistent', '--no-create-home', '--shell', '/usr/sbin/nologin', '--comment', 'Hearth login service', 'hearth-login')
            unless $self->dry_run;
        push @changed, 'created user hearth-login';
    }
    my $gid = (getgrnam('hearth'))[2];
    my $dir = secrets_dir();
    if (defined $gid && -d $dir) {
        my @st = stat $dir;
        if (($st[2] & 07777) != 0750 || $st[5] != $gid) {
            unless ($self->dry_run) { chown 0, $gid, $dir; chmod 0750, $dir }
            push @changed, "secrets directory readable by the hearth group ($dir 0750 root:hearth)";
        }
        my $pw = "$dir/db.password";
        if (-f $pw) {
            my @ps = stat $pw;
            if (($ps[2] & 07777) != 0640 || $ps[5] != $gid) {
                unless ($self->dry_run) { chown 0, $gid, $pw; chmod 0640, $pw }
                push @changed, 'database password readable by the hearth group (0640 root:hearth)';
            }
        }
    }
    return @changed;
}

# After the unit runs: wait for the daemon to answer (it was just started), and
# restart one left over from an older hearthd -- then wait again, so the login
# site works the moment `hearth apply` returns.
sub reconcile ($self) {
    my @changed;
    my $h = $self->wait_up;
    return () unless $h->{answers};
    # an older hearthd's daemon, or one that lost its database: restart it
    my $why = (defined $h->{hearthd} && $h->{hearthd} ne $Hearth::VERSION) ? "ran $h->{hearthd}, now $Hearth::VERSION"
            : (!$h->{up} && ($h->{db} // '') ne 'ok') ? "its database connection was down ($h->{db})" : undef;
    if ($why) {
        $self->_run('systemctl', '--no-ask-password', 'restart', '--', 'hearth-login.service') unless $self->dry_run;
        my $h2 = $self->dry_run ? $h : $self->wait_up;
        push @changed, "restarted hearth-login ($why" . ($h2->{up} ? ')' : '; not answering yet)');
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
    push @notes, 'login needs the database (hearth enable db)' unless $cfg && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    push @problems, "listen must be http://host:port (got '" . $self->listen . "')" unless $self->listen =~ m{^http://[A-Za-z0-9.\[\]:_-]+:\d+/?$};
    push @problems, 'session_days must be a whole number of days' if defined $self->fcfg->{session_days} && $self->fcfg->{session_days} !~ /^\d+$/;
    push @problems, "$_ must be a whole number" for grep { defined $self->fcfg->{$_} && $self->fcfg->{$_} !~ /^\d+$/ } qw(reset_hours invite_days);
    push @problems, "smtp must be host:port (got '" . $self->fcfg->{smtp} . "')" if defined $self->fcfg->{smtp} && $self->fcfg->{smtp} !~ /^[A-Za-z0-9.\[\]:_-]+:\d+$/;
    my $h = $self->health;
    push @problems, 'the login daemon answers but its database is ' . ($h->{db} // 'unknown') . ' (hearth apply restarts it)' if $h->{answers} && !$h->{up};
    return { problems => \@problems, notes => \@notes };
}

sub status_text ($self) {
    my $h = $self->health;
    return $h->{up} ? "answering on " . ($self->listen =~ s{^https?://}{}r) . ($h->{db} eq 'ok' ? '' : ", db $h->{db}") : 'not answering';
}

sub cmd_status ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth login status [--json]\n" if @args;
    my $h = $self->health;
    if ($self->opt('json')) { $self->json($h); return $h->{up} ? 0 : 1 }
    $self->say($h->{up} ? sprintf('login: answering on %s (hearthd %s, db %s)', $self->listen, $h->{hearthd} // '?', $h->{db} // '?')
                        : "login: not answering on " . $self->listen . " ($h->{error})");
    $self->say('  sign in at ' . $self->url . '/');
    return $h->{up} ? 0 : 1;
}

sub cmd_url ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth login url\n" if @args;
    $self->say($self->url . '/');
    return 0;
}

sub _run ($self, @cmd) {
    my ($rc, $out, $err) = $self->runner->(@cmd);
    die "$cmd[0] failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return 1;
}

1;
