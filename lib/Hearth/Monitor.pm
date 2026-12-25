package Hearth::Monitor;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
use POSIX qw(strftime);
use YAML::XS ();
use Hearth::Util qw(run_cmd slurp spew_atomic errmsg bool);
use Hearth;
use Hearth::Exporters ();

use constant FIRST_RUN => '5min';      # OnActiveSec in systemd/hearth-monitor.timer: the first check after the timer starts

# Feature module `monitor`: `hearth doctor` on a timer, and a mail when the answer
# changes. Every run (hearth-monitor.timer, every 15 minutes) collects the
# problems -- this node's, or every node's through `hearth fleet doctor` when
# fleet.nodes is set -- compares them with the last run's and, when the set
# changed (something broke, something more broke, everything recovered), sends
# one mail to mail_to through the suite's mailer (the mail feature's Postfix, or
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
# the suite's mailer: SMTP to the local Postfix on a mail node, else to the mail host (features.login.smtp
# overrides) -- never sendmail(1), which on a node without the mail feature queues into nothing
sub mailer ($self) { return $self->{mailer} //= do { require Hearth::Mailer; Hearth::Mailer->for_suite($self->config->load, from => $self->mail_from) } }
sub mails_locally ($self) { return $self->config->is_enabled('mail') ? 1 : 0 }
sub runner      ($self) { return $self->{runner} // \&run_cmd }
sub now         ($self) { return $self->{now} ? $self->{now}->() : time }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner state_file systemd_etc mailer now doctor fleet_doctor) }

sub verbs ($self) {
    return (
        { name => 'run',    summary => 'check now and mail if the problems changed -- what hearth-monitor.timer runs', code => 'cmd_run', root => 1 },
        { name => 'status', args => '[--json]', summary => 'the last check, the problems it found, the last alert', code => 'cmd_status', read => 1 },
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
    push @notes, 'mail is not enabled here: alerts go to the mail server at ' . $self->mailer->where . ' (features.login.smtp names another)' unless $self->mails_locally;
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

# the problems right now: [ "host: problem", ... ] -- every node's when fleet.nodes is set; then how many nodes answered,
# and this node's own doctor numbers (the security updates waiting, the reboot flag) when its doctor ran here
sub collect ($self) {
    my @nodes = $self->fleet_nodes;
    my ($p, $n, $numbers);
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
        $numbers = $d->{numbers} if ref $d->{numbers} eq 'HASH';
    }
    # This run is the check: doctor's "the last check was N ago" about this very node is answered by
    # it running, not a problem to record (it would be mailed as broke-then-recovered after every gap).
    my $me = $self->hostname;
    return ([ grep { !/^\Q$me\E: monitor: the last check was / } @$p ], $n, $numbers);
}

sub run_check ($self) {
    my ($problems, $nodes, $numbers) = $self->collect;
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
    my $r = { problems => $problems, nodes => $nodes, changed => $changed, mailed => $mailed, first => !$st->{last_run}, ($numbers ? (numbers => $numbers) : ()) };
    $self->write_metrics($r);
    return $r;
}

# ---- hearth.prom: this node's state as numbers, for node_exporter's textfile collector --------------
#
# Written after every check into the textfile directory when it exists (the metrics feature's node exporter
# brings it), whole and renamed into place, so a scrape never reads half. The names the metrics server's
# rules use (docs/metrics-exposed.md): the doctor's problem count and when it last ran, the age of the last
# good backup, the certificate's days left, the hearthd version, every enabled feature, and -- when this node's
# own doctor ran for the check -- the OS's security updates waiting and the reboot flag. No label carries a
# host or domain name: the scrape adds the node.

sub metrics_file ($self) { return Hearth::Exporters::textfile_dir() . '/hearth.prom' }

sub metrics_text ($self, $r) {
    my $me = $self->hostname;
    my $now = $self->now;
    my $mine = grep { /^\Q$me\E: / } @{ $r->{problems} // [] };     # fleet mode lists every node's: this node's are the ones with its name
    my @l = ('# HELP hearth_doctor_problems Problems hearth doctor found on this node at the monitor\'s last run.', '# TYPE hearth_doctor_problems gauge', "hearth_doctor_problems $mine",
             '# HELP hearth_doctor_last_run_seconds When the monitor last ran the doctor (unix time).', '# TYPE hearth_doctor_last_run_seconds gauge', "hearth_doctor_last_run_seconds $now");
    if ($self->config->is_enabled('backup')) {
        my $st = eval { $self->cli->module('backup')->state } // {};
        my $good = $st->{good_epoch} // (($st->{status} // '') eq 'ok' ? $st->{epoch} : undef);
        push @l, '# HELP hearth_backup_age_seconds Seconds since the last good backup.', '# TYPE hearth_backup_age_seconds gauge', 'hearth_backup_age_seconds ' . ($now - $good) if defined $good;
    }
    if ($self->config->is_enabled('certificates')) {
        my $cert = eval { $self->cli->module('certificates') };
        my $left = $cert ? eval { $cert->days_left($cert->cert_info($cert->cert_file)) } : undef;
        push @l, '# HELP hearth_cert_days_left Days until the node certificate expires.', '# TYPE hearth_cert_days_left gauge', sprintf('hearth_cert_days_left{name="node"} %.2f', $left) if defined $left;
    }
    if (ref $r->{numbers} eq 'HASH') {
        my $nm = $r->{numbers};
        push @l, '# HELP hearth_security_updates_pending Security updates waiting on this node at the doctor\'s last count (hourly).', '# TYPE hearth_security_updates_pending gauge', "hearth_security_updates_pending $nm->{security_updates_pending}" if defined $nm->{security_updates_pending};
        push @l, '# HELP hearth_reboot_required Whether this node needs a reboot for an update it took (1) or not (0).', '# TYPE hearth_reboot_required gauge', 'hearth_reboot_required ' . ($nm->{reboot_required} ? 1 : 0) if defined $nm->{reboot_required};
    }
    push @l, '# HELP hearth_version_info The hearthd this node runs.', '# TYPE hearth_version_info gauge', "hearth_version_info{version=\"$Hearth::VERSION\"} 1";
    push @l, '# HELP hearth_feature_enabled The features enabled on this node.', '# TYPE hearth_feature_enabled gauge';
    push @l, map { "hearth_feature_enabled{feature=\"$_\"} 1" } grep { /^[a-z][a-z0-9-]*$/ } $self->config->enabled_features;
    return join("\n", @l) . "\n";
}

# into the textfile directory when it is there; nothing (and no complaint) when it is not
sub write_metrics ($self, $r) {
    my $f = $self->metrics_file;
    return 0 unless -d Hearth::Exporters::textfile_dir();
    spew_atomic($f, $self->metrics_text($r), 0644);
    if ($self->config->is_enabled('certificates')) { my $cert = eval { $self->cli->module('certificates') }; eval { $cert->write_metrics } if $cert }   # certificates.prom, written beside hearth.prom
    return 1;
}

# one mail through the suite's mailer; 1 when the mail server took it, 0 when not (the journal still has the alert)
sub send_mail ($self, $subject, $body) {
    my $ok = eval { $self->mailer->send(to => $self->mail_to, subject => $subject, body => $body, now => $self->now); 1 };
    unless ($ok) { $self->say_err("monitor: mail failed: " . errmsg($@) . " -- not mailed: $subject"); return 0 }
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
                 mail_via => $self->mailer->where, %$st };
    if ($self->opt('json') || grep { $_ eq '--json' } @args) { $self->json($data); return 0 }
    $self->say('monitor: every ' . $self->interval . ', alerts to ' . $self->mail_to . ' through ' . $self->mailer->where,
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
