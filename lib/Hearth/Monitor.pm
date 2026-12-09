package Hearth::Monitor;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
use POSIX qw(strftime);
use YAML::XS ();
use Hearth::Util qw(run_cmd slurp spew_atomic errmsg bool);

use constant FIRST_RUN => '5min';      # OnActiveSec in systemd/hearth-monitor.timer: the first check after the timer starts

# Feature module `monitor`: `hearth doctor` on a timer, and a mail when the answer
# changes. Every run (hearth-monitor.timer, every 15 minutes) collects the
# problems -- this node's, or every node's through `hearth fleet doctor` when
# fleet.nodes is set -- compares them with the last run's and, when the set
# changed (something broke, something more broke, everything recovered), sends
# one mail to mail_to through the local sendmail (the mail feature's Postfix, or
# any other). No change, no mail; the state is /var/lib/hearth/monitor.yml and
# every run is a line in the journal.
#
#   features:
#     monitor:
#       enabled: true
#       mail_to: you@example.com        # default hostmaster@<base_domain>
#       mail_from: hearth@example.com   # default hearth@<hostname's domain or base_domain>
#       interval: 15min                 # the timer (systemd time span)
#       fleet: true                     # when fleet.nodes is set, watch every node (default true)

sub state_file  ($self) { return $self->{state_file} // $ENV{HEARTH_MONITOR_STATE} // '/var/lib/hearth/monitor.yml' }
sub systemd_etc ($self) { return $self->{systemd_etc} // $ENV{HEARTH_SYSTEMD_ETC} // '/etc/systemd/system' }
sub sendmail    ($self) { return $self->{sendmail} // $ENV{HEARTH_SENDMAIL} // '/usr/sbin/sendmail' }
sub runner      ($self) { return $self->{runner} // \&run_cmd }
sub now         ($self) { return $self->{now} ? $self->{now}->() : time }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner state_file systemd_etc sendmail now doctor fleet_doctor) }

sub verbs ($self) {
    return (
        { name => 'run',    summary => 'check now and mail if the problems changed -- what hearth-monitor.timer runs', code => 'cmd_run', root => 1 },
        { name => 'status', args => '[--json]', summary => 'the last check, the problems it found, the last alert', code => 'cmd_status' },
        { name => 'test',   summary => 'send a test mail to mail_to', code => 'cmd_test', root => 1 },
    );
}

# ---- config -----------------------------------------------------------------------------

sub base_domain ($self) { return lc $self->config->load->{base_domain} }
sub mail_to   ($self) { return $self->fcfg->{mail_to} // ('hostmaster@' . $self->base_domain) }
sub mail_from ($self) { return $self->fcfg->{mail_from} // ('hearth@' . $self->base_domain) }
sub interval  ($self) { return $self->fcfg->{interval} // '15min' }
sub interval_seconds ($self) {
    return undef unless $self->interval =~ /^(\d+)\s*(s|sec|m|min|h|hr|d)?$/;
    my %u = (s => 1, sec => 1, m => 60, min => 60, h => 3600, hr => 3600, d => 86400);
    return $1 * ($2 ? $u{$2} : 1);
}
sub watch_fleet ($self) { return bool($self->fcfg->{fleet} // 1) }
sub fleet_nodes ($self) {
    my $f = $self->config->load->{fleet};
    my $n = ref $f eq 'HASH' ? $f->{nodes} : undef;
    return ref $n eq 'ARRAY' ? @$n : defined $n ? ($n) : ();
}
sub hostname ($self) { return eval { $self->cli->node->hostname } // 'this node' }

sub check ($self) {
    my (@problems, @notes);
    push @problems, "mail_to '" . $self->mail_to . "' is not an address" unless $self->mail_to =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    push @problems, "mail_from '" . $self->mail_from . "' is not an address" unless $self->mail_from =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    push @problems, "interval '" . $self->interval . "' is not a time span like 15min, 1h or 300s" unless $self->interval =~ /^\d+\s*(s|sec|m|min|h|hr|d)?$/;
    push @notes, 'no sendmail at ' . $self->sendmail . ': alerts only reach the journal (enable mail, or install a sendmail)' unless -x $self->sendmail;
    my $st = $self->state;
    if (!$st->{last_run}) { push @notes, 'no check has run yet (hearth monitor run, or wait for the timer)' }
    else {
        my ($secs, $age) = ($self->interval_seconds, $self->now - ($st->{epoch} // 0));
        push @problems, 'the last check was ' . _ago($age) . ' -- hearth-monitor.timer is not running it (systemctl restart hearth-monitor.timer)'
            if defined $secs && $age > 2 * $secs + 300;
        push @notes, scalar(@{ $st->{problems} }) . ' problem' . (@{ $st->{problems} } == 1 ? '' : 's') . " open since $st->{since}" if @{ $st->{problems} // [] };
    }
    push @problems, 'hearth-monitor.timer is active but has no next run: it will never fire (systemctl restart hearth-monitor.timer)' if $self->timer_stuck;
    return { problems => \@problems, notes => \@notes };
}

# The timer as systemd sees it. SubState: `waiting` = has a next run, `running` = the check is
# going right now (systemd computes the next run when it ends, so there is none to read yet),
# `elapsed` = active with nothing left to fire: it never fires again (what the 0.28 interval
# drop-in did to it, see prepare). A stuck timer is a doctor problem, and apply restarts it.
sub timer_state ($self) {
    my ($rc, $out) = $self->runner->('systemctl', '--no-ask-password', 'show', '-p', 'ActiveState,SubState', '--', 'hearth-monitor.timer');
    my %p = map { /^([A-Za-z]+)=(.*)$/ ? ($1 => $2) : () } split /\n/, $out // '';
    return undef unless ($rc // 1) == 0 && defined $p{ActiveState};
    return { active => $p{ActiveState} eq 'active' ? 1 : 0, sub => $p{SubState} // '' };
}
sub timer_stuck ($self) { my $t = $self->timer_state; return ($t && $t->{active} && $t->{sub} eq 'elapsed') ? 1 : 0 }

# ---- state ------------------------------------------------------------------------------

sub state ($self) {
    my $f = $self->state_file;
    return {} unless -f $f;
    my $s = eval { local $YAML::XS::Boolean = 'JSON::PP'; YAML::XS::Load(slurp($f)) };
    return ref $s eq 'HASH' ? $s : {};
}
sub save_state ($self, %s) {
    my $f = $self->state_file;
    make_path((split m{/(?=[^/]+$)}, $f)[0]);
    local $YAML::XS::Boolean = 'JSON::PP';
    spew_atomic($f, "# Hearth monitor state -- written by `hearth monitor run`; not configuration.\n" . YAML::XS::Dump({ %{ $self->state }, %s }));
}
sub _stamp ($self) { return strftime('%Y-%m-%d %H:%M:%S', localtime $self->now) }

sub status_text ($self) {
    my $st = $self->state;
    return 'no check yet' unless $st->{last_run};
    my $when = _ago($self->now - ($st->{epoch} // 0));
    my $n = scalar @{ $st->{problems} // [] };
    return $n ? "$n problem" . ($n == 1 ? '' : 's') . " since $st->{since} (checked $when)" : "all ok (checked $when)";
}
sub _ago ($age) { return $age < 120 ? 'just now' : $age < 3600 ? int($age / 60) . ' min ago' : $age < 86400 ? int($age / 3600) . ' h ago' : int($age / 86400) . ' d ago' }

# ---- prepare: the timer's interval --------------------------------------------------------

sub prepare ($self) {
    my @changed;
    my $dir = $self->systemd_etc . '/hearth-monitor.timer.d';
    my $path = "$dir/interval.conf";       # not hearth.conf: that drop-in is hearth's tie (PartOf), written by apply
    # An empty assignment resets EVERY On*= trigger of the unit, not just this one, so the first-run
    # trigger is restated here -- or the timer can only fire "interval after the last run", and after
    # a reboot there is no last run (hearthd 0.28: the monitor never ran again after a reboot).
    my $text = "# Managed by hearth (monitor feature): features.monitor.interval\n# (an empty OnUnitActiveSec= clears every trigger, so the first run is restated)\n[Timer]\nOnUnitActiveSec=\nOnActiveSec=" . FIRST_RUN . "\nOnUnitActiveSec=" . $self->interval . "\n";
    if (!-f $path || slurp($path) ne $text) {
        unless ($self->dry_run) { make_path($dir); spew_atomic($path, $text, 0644); $self->runner->('systemctl', '--no-ask-password', 'daemon-reload') }
        push @changed, 'set the check interval to ' . $self->interval;
    }
    if ($self->timer_stuck) {              # active, no next run: it would never fire again (see timer_state)
        $self->runner->('systemctl', '--no-ask-password', 'restart', 'hearth-monitor.timer') unless $self->dry_run;
        push @changed, 'restarted hearth-monitor.timer (it was active with no next run)';
    }
    return @changed;
}

# ---- forget: the interval drop-in and the state go --------------------------------------------

sub forget ($self) {
    my @changed;
    my $dir = $self->systemd_etc . '/hearth-monitor.timer.d';
    if (-f "$dir/interval.conf") {
        unless ($self->dry_run) { unlink "$dir/interval.conf"; rmdir $dir; $self->runner->('systemctl', '--no-ask-password', 'daemon-reload') }
        push @changed, "removed $dir/interval.conf";
    }
    if (-f $self->state_file) {
        unlink $self->state_file unless $self->dry_run;
        push @changed, 'removed ' . $self->state_file;
    }
    return @changed;
}

# ---- the check --------------------------------------------------------------------------

# the problems right now: [ "host: problem", ... ] -- every node's when fleet.nodes is set
sub collect ($self) {
    my @nodes = $self->fleet_nodes;
    my ($p, $n);
    if ($self->watch_fleet && @nodes) {
        my @answers = $self->{fleet_doctor} ? $self->{fleet_doctor}->(@nodes) : do { require Hearth::Fleet; Hearth::Fleet->new(cli => $self->cli)->doctor(@nodes) };
        my @p;
        for my $a (@answers) {
            my $name = $a->{hostname} // $a->{node};
            if ($a->{error}) { push @p, "$name: unreachable: $a->{error}"; next }
            push @p, map { "$name: $_" } @{ $a->{problems} // [] };
        }
        ($p, $n) = (\@p, scalar @answers);
    }
    else {
        my $d = $self->{doctor} ? $self->{doctor}->() : $self->cli->doctor_data;
        ($p, $n) = ([ map { $self->hostname . ": $_" } @{ $d->{problems} // [] } ], 1);
    }
    # This run is the check: doctor's "the last check was N ago" about this very node is answered by
    # it running, not a problem to record (it would be mailed as broke-then-recovered after every gap).
    my $me = $self->hostname;
    return ([ grep { !/^\Q$me\E: monitor: the last check was / } @$p ], $n);
}

sub run_check ($self) {
    my ($problems, $nodes) = $self->collect;
    my $st = $self->state;
    my @old = @{ $st->{problems} // [] };
    my $changed = join("\n", sort @$problems) ne join("\n", sort @old);
    my $stamp = $self->_stamp;
    my %new = (last_run => $stamp, epoch => $self->now, problems => $problems, nodes => $nodes,
               since => (@$problems ? ((@old && $st->{since}) ? $st->{since} : $stamp) : undef));
    my $mailed;
    if ($changed && $st->{last_run}) {         # the first run only records; later runs alert on change
        my $subject = @$problems ? '[hearth] ' . scalar(@$problems) . ' problem' . (@$problems == 1 ? '' : 's') . ($nodes > 1 ? " across $nodes nodes" : ' on ' . $self->hostname)
                                 : '[hearth] all clear' . ($nodes > 1 ? " across $nodes nodes" : ' on ' . $self->hostname);
        my $body = (@$problems ? "Problems at $stamp:\n\n" . join('', map { "  - $_\n" } @$problems) : "Everything hearth watches is fine again ($stamp).\n")
                 . (@old && @$problems ? "\nBefore:\n" . join('', map { "  - $_\n" } @old) : '')
                 . "\n-- \nhearth monitor on " . $self->hostname . "; hearth doctor / hearth fleet doctor for the live picture.\n";
        $mailed = $self->send_mail($subject, $body);
        $new{last_alert} = $stamp; $new{last_alert_subject} = $subject; $new{last_alert_sent} = $mailed ? JSON::PP::true : JSON::PP::false;
    }
    $self->save_state(%new);
    return { problems => $problems, nodes => $nodes, changed => $changed, mailed => $mailed, first => !$st->{last_run} };
}

# one mail through the local sendmail; 1 when it was accepted, 0 when there is no mailer (the journal still has it)
sub send_mail ($self, $subject, $body) {
    my $sm = $self->sendmail;
    unless (-x $sm) { $self->say_err("monitor: no sendmail at $sm -- not mailed: $subject"); return 0 }
    my $msg = 'From: hearth monitor <' . $self->mail_from . ">\nTo: " . $self->mail_to . "\nSubject: $subject\nDate: " . strftime('%a, %d %b %Y %H:%M:%S %z', localtime $self->now)
            . "\nX-Hearth-Monitor: " . $self->hostname . "\nContent-Type: text/plain; charset=utf-8\n\n$body";
    my ($rc, $out, $err) = $self->runner->($sm, '-t', '-i', '-f', $self->mail_from, { stdin => $msg });
    if ($rc != 0) { $self->say_err("monitor: sendmail failed: " . errmsg($err || $out)); return 0 }
    return 1;
}

# ---- verbs ------------------------------------------------------------------------------

sub cmd_run ($self, @args) {
    die "usage: hearth monitor run\n" if @args;
    my $r = $self->run_check;
    my $n = scalar @{ $r->{problems} };
    $self->say(($n ? "$n problem" . ($n == 1 ? '' : 's') : 'all ok') . ($r->{nodes} > 1 ? " across $r->{nodes} nodes" : '')
               . ($r->{first} ? ' (first run: recorded, no mail)' : $r->{changed} ? ($r->{mailed} ? ' -- changed, mailed ' . $self->mail_to : ' -- changed, NOT mailed') : ' -- unchanged'));
    $self->say(map { "  - $_" } @{ $r->{problems} });
    return $n ? 1 : 0;
}

sub cmd_status ($self, @args) {
    die "usage: hearth monitor status [--json]\n" if grep { $_ ne '--json' } @args;
    my $st = $self->state;
    my $data = { mail_to => $self->mail_to, interval => $self->interval, watching => ($self->watch_fleet && $self->fleet_nodes ? [ $self->fleet_nodes ] : [ $self->hostname ]),
                 sendmail => (-x $self->sendmail ? $self->sendmail : undef), %$st };
    if ($self->opt('json') || grep { $_ eq '--json' } @args) { $self->json($data); return 0 }
    $self->say('monitor: every ' . $self->interval . ', alerts to ' . $self->mail_to . (-x $self->sendmail ? '' : ' (NO sendmail here: journal only)'),
               '  watching:   ' . join(' ', @{ $data->{watching} }), '  last check: ' . ($st->{last_run} // 'never'));
    $self->say('  problems:   ' . (@{ $st->{problems} // [] } ? scalar(@{ $st->{problems} }) . " since $st->{since}" : 'none'));
    $self->say(map { "    - $_" } @{ $st->{problems} // [] });
    $self->say('  last alert: ' . ($st->{last_alert} ? "$st->{last_alert}  $st->{last_alert_subject}" . ($st->{last_alert_sent} ? '' : '  (not sent)') : 'none'));
    return @{ $st->{problems} // [] } ? 1 : 0;
}

sub cmd_test ($self, @args) {
    die "usage: hearth monitor test\n" if @args;
    my $ok = $self->send_mail('[hearth] test from ' . $self->hostname, "This is hearth monitor on " . $self->hostname . " checking that alerts reach you.\n");
    $self->say($ok ? 'sent a test mail to ' . $self->mail_to : 'not sent');
    return $ok ? 0 : 1;
}

1;
