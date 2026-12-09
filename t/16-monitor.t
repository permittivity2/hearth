# The monitor feature: doctor on a timer; the first run records, later runs mail
# when the problem set changes (broke, changed, recovered), through a fake
# sendmail; fleet mode watches every node; state, status, verbs.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Monitor;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/monitor.yml", slurp("$root/features/monitor.yml"));
spew_atomic("$d/config.d/monitor.yml", "features:\n  monitor:\n    enabled: true\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_MONITOR_STATE} = "$d/state/monitor.yml";

my (@cmds, @mails, $sendmail_rc, $timer_show);
$sendmail_rc = 0; $timer_show = '';
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, { argv => [@cmd], stdin => $opt->{stdin} };
    if ($cmd[0] =~ /sendmail$/) { push @mails, $opt->{stdin}; return ($sendmail_rc, '', $sendmail_rc ? 'sendmail: fatal: no transport' : '') }
    return (0, $timer_show, '') if "@cmd" =~ /show .* hearth-monitor\.timer$/;
    return (0, '', '');
};
spew_atomic("$d/sendmail", "#!/bin/sh\nexit 0\n", 0755);
require Hearth::CLI;
our $NOW = 1_796_600_000;
our @doctor_problems;
{ package FakeNode; sub hostname { 'ct' } }
sub cli ($cfg) { return bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg, node => bless({}, 'FakeNode') }, 'Hearth::CLI' }
sub mon (%o) {
    my %fcfg = %{ delete $o{fcfg} // {} };
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    return Hearth::Monitor->new(cli => cli($cfg), name => 'monitor', config => $cfg, fcfg => { enabled => 1, %fcfg }, runner => $runner, sendmail => "$d/sendmail", now => sub { $NOW },
                                doctor => sub { { problems => [@doctor_problems], ok => [], notes => [] } }, %o);
}

# ---- config
my $m = mon();
is $m->mail_to, 'hostmaster@home.test', 'default mail_to'; is $m->mail_from, 'hearth@home.test', 'default from'; is $m->interval, '15min', 'default interval'; ok $m->watch_fleet, 'fleet on by default';
is_deeply $m->check->{problems}, [], 'good config';
like join("\n", @{ mon(fcfg => { mail_to => 'nope', mail_from => 'x@y', interval => 'often' })->check->{problems} }), qr/mail_to 'nope'.*mail_from 'x\@y'.*interval 'often'/s, 'config problems';
like join("\n", @{ mon(sendmail => "$d/none")->check->{notes} }), qr/no sendmail at .*journal only|no sendmail at .*alerts only reach the journal/, 'no sendmail is noted';
like join("\n", @{ $m->check->{notes} }), qr/no check has run yet/, 'note before the first run';
is $m->status_text, 'no check yet', 'status before';
is mon(fcfg => { interval => '5min' })->interval_seconds, 300, 'interval in seconds'; is mon(fcfg => { interval => '2h' })->interval_seconds, 7200, 'hours';
is mon(fcfg => { interval => '90' })->interval_seconds, 90, 'bare seconds'; ok !defined mon(fcfg => { interval => 'often' })->interval_seconds, 'nonsense -> undef';

# ---- prepare: the interval drop-in
@cmds = ();
my @ch = mon(fcfg => { interval => '5min' })->prepare;
like "@ch", qr/set the check interval to 5min/, 'interval set';
is slurp("$d/etc/hearth-monitor.timer.d/interval.conf"), "# Managed by hearth (monitor feature): features.monitor.interval\n# (an empty OnUnitActiveSec= clears every trigger, so the first run is restated)\n[Timer]\nOnUnitActiveSec=\nOnActiveSec=5min\nOnUnitActiveSec=5min\n", 'drop-in (its own file: hearth.conf is the tie apply writes)';
# regression: an empty OnUnitActiveSec= resets every trigger of the unit, so the drop-in must restate the first run
like slurp("$d/etc/hearth-monitor.timer.d/interval.conf"), qr/^OnUnitActiveSec=\nOnActiveSec=\Q${\ Hearth::Monitor::FIRST_RUN}\E\nOnUnitActiveSec=5min$/m, 'first run restated after the reset';
like slurp("$root/systemd/hearth-monitor.timer"), qr/^OnActiveSec=\Q${\ Hearth::Monitor::FIRST_RUN}\E$/m, 'the unit and the drop-in agree on the first run';
unlike slurp("$root/systemd/hearth-monitor.timer"), qr/^OnBootSec=/m, 'no OnBootSec (OnActiveSec: 5 min after the timer starts, whenever that is)';
ok((grep { "@{ $_->{argv} }" eq 'systemctl --no-ask-password daemon-reload' } @cmds), 'daemon-reload');
is_deeply [ mon(fcfg => { interval => '5min' })->prepare ], [], 'second prepare: nothing';

# ---- the first run records, no mail
@doctor_problems = ('mail: postfix.service inactive'); @mails = ();
my $r = $m->run_check;
is_deeply $r->{problems}, ['ct: mail: postfix.service inactive'], 'problems prefixed with the host'; ok $r->{first}, 'first run'; ok !$r->{mailed}, 'no mail on the first run';
is_deeply \@mails, [], 'really none';
my $st = $m->state;
is $st->{since}, '2026-12-07 ' . POSIX::strftime('%H:%M:%S', localtime $NOW), 'since set' if 0;   # local time: just check it exists
ok $st->{since}, 'since recorded'; is $st->{nodes}, 1, 'one node'; like $m->status_text, qr/^1 problem since .* \(checked just now\)$/, 'status text';
like join("\n", @{ $m->check->{notes} }), qr/1 problem open since/, 'noted in check';

# ---- unchanged: nothing
$NOW += 900;
$r = $m->run_check;
ok !$r->{changed} && !$r->{mailed}, 'unchanged, no mail'; is scalar @mails, 0, 'none sent';
is $m->state->{since}, $st->{since}, 'since kept';
like $m->status_text, qr/\(checked just now\)/, 'status';

# ---- more problems: a mail, with before/after
$NOW += 900;
push @doctor_problems, 'disk: 512 MB free on /';
$r = $m->run_check;
ok $r->{changed} && $r->{mailed}, 'changed -> mailed';
is scalar @mails, 1, 'one mail';
like $mails[0], qr/^From: hearth monitor <hearth\@home\.test>\nTo: hostmaster\@home\.test\nSubject: \[hearth\] 2 problems on ct\nDate: .*\nX-Hearth-Monitor: ct\n/, 'headers' or diag $mails[0];
like $mails[0], qr/Problems at .*:\n\n  - ct: mail: postfix\.service inactive\n  - ct: disk: 512 MB free on \/\n\nBefore:\n  - ct: mail: postfix\.service inactive\n/, 'body with before/after';
my ($sm) = grep { $_->{argv}[0] =~ /sendmail$/ } @cmds; like "@{ $sm->{argv} }", qr/sendmail -t -i -f hearth\@home\.test$/, 'sendmail -t with the envelope sender';
is $m->state->{since}, $st->{since}, 'since is from the first problem'; is $m->state->{last_alert_subject}, '[hearth] 2 problems on ct', 'alert recorded'; ok $m->state->{last_alert_sent}, 'marked sent';

# ---- recovered: all clear
$NOW += 900; @doctor_problems = (); @mails = ();
$r = $m->run_check;
ok $r->{mailed}, 'recovery mailed'; like $mails[0], qr/Subject: \[hearth\] all clear on ct\n.*Everything hearth watches is fine again/s, 'all clear mail';
ok !defined $m->state->{since}, 'since cleared'; like $m->status_text, qr/^all ok \(checked just now\)$/, 'status all ok';
$r = $m->run_check; ok !$r->{changed}, 'stays quiet';

# ---- a stuck timer (active, no next run: what OnBootSec did in a container) is a problem; prepare restarts it
$timer_show = "ActiveState=active\nSubState=elapsed\n";
like join("\n", @{ $m->check->{problems} }), qr/^hearth-monitor\.timer is active but has no next run: it will never fire \(systemctl restart hearth-monitor\.timer\)$/m, 'stuck timer is a problem';
@cmds = (); @ch = mon(fcfg => { interval => '5min' })->prepare;
is_deeply \@ch, ['restarted hearth-monitor.timer (it was active with no next run)'], 'prepare restarts it (the interval drop-in was already right)';
ok((grep { "@{ $_->{argv} }" eq 'systemctl --no-ask-password restart hearth-monitor.timer' } @cmds), 'restart issued');
{ my $dm = mon(fcfg => { interval => '5min' }); $dm->{cli}{opt}{'dry-run'} = 1; @cmds = (); is_deeply [ $dm->prepare ], ['restarted hearth-monitor.timer (it was active with no next run)'], 'dry run says';
  ok(!(grep { "@{ $_->{argv} }" =~ /restart/ } @cmds), 'dry run does not restart') }
$timer_show = "ActiveState=active\nSubState=waiting\n";
is_deeply $m->check->{problems}, [], 'a timer with a next run is fine'; is_deeply [ mon(fcfg => { interval => '5min' })->prepare ], [], 'and nothing to restart';
$timer_show = "ActiveState=active\nSubState=running\n";
is_deeply $m->check->{problems}, [], 'the check running from the timer right now: not stuck (systemd computes the next run when it ends)';
$timer_show = "ActiveState=inactive\nSubState=dead\n";
is_deeply $m->check->{problems}, [], 'an inactive timer is the unit check\'s business, not a stuck one';
$timer_show = '';

# ---- the monitor's own staleness is not a problem for its own run (the run is the check)
@doctor_problems = ('monitor: the last check was 3 h ago -- hearth-monitor.timer is not running it (systemctl restart hearth-monitor.timer)');
is_deeply [ $m->collect ]->[0], [], 'own stale-check dropped from the run';
@doctor_problems = ('monitor: the last check was 3 h ago -- x', 'mail: down'); is_deeply [ $m->collect ]->[0], ['ct: mail: down'], 'other problems kept';
@doctor_problems = ();
{ spew_atomic("$d/config.d/fleet.yml", "fleet:\n  nodes: [10.0.0.5]\n");
  my $fm2 = mon(fleet_doctor => sub (@n) { ({ node => '10.0.0.5', hostname => 'ct', problems => ['monitor: the last check was 2 h ago -- x'] }, { node => '10.0.0.6', hostname => 'other', problems => ['monitor: the last check was 2 h ago -- x'] }) });
  is_deeply [ $fm2->collect ]->[0], ['other: monitor: the last check was 2 h ago -- x'], 'fleet mode: only this node\'s own staleness is dropped; another node\'s is real';
  unlink "$d/config.d/fleet.yml" }

# ---- a last check older than twice the interval (+5 min) is a problem
$NOW += 3 * 3600;
like join("\n", @{ $m->check->{problems} }), qr/^the last check was 3 h ago -- hearth-monitor\.timer is not running it \(systemctl restart hearth-monitor\.timer\)$/m, 'stale check is a problem';
is_deeply mon(fcfg => { interval => '2h' })->check->{problems}, [], 'not stale for a 2h interval (3 h < 2*2h+5min)';
$NOW -= 3 * 3600;
is_deeply $m->check->{problems}, [], 'fresh again';

# ---- sendmail failing / missing: recorded as not sent, run still succeeds
@doctor_problems = ('x: broken'); $sendmail_rc = 1;
{
    my ($out, $err) = ('', ''); open my $e, '>', \$err; $m->{cli}{err} = $e;
    $r = $m->run_check; close $e; $m->{cli}{err} = \*STDERR;
    ok $r->{changed} && !$r->{mailed}, 'changed but not mailed'; like $err, qr/monitor: sendmail failed: sendmail: fatal: no transport/, 'failure said'; ok !$m->state->{last_alert_sent}, 'marked not sent';
}
$sendmail_rc = 0;
{
    my $nm = mon(sendmail => "$d/none"); @doctor_problems = ('x: broken', 'y: worse');
    my ($out, $err) = ('', ''); open my $e, '>', \$err; $nm->{cli}{err} = $e;
    $r = $nm->run_check; close $e; $nm->{cli}{err} = \*STDERR;
    ok !$r->{mailed}, 'no sendmail: not mailed'; like $err, qr/monitor: no sendmail at .*not mailed: \[hearth\] 2 problems on ct/, 'the alert is in the journal instead';
}

# ---- fleet mode: every node, unreachable ones included
spew_atomic("$d/config.d/fleet.yml", "fleet:\n  nodes: [10.0.0.5, 10.0.0.6]\n");
my @fleet_answers = ({ node => '10.0.0.5', hostname => 'node5', healthy => 1, problems => [] }, { node => '10.0.0.6', hostname => 'node6', healthy => 0, problems => ['mail: postfix.service inactive', 'disk: 100 MB free on /'] }, { node => '10.0.0.7', error => 'Connection refused' });
my $fm = mon(fleet_doctor => sub (@nodes) { is_deeply [@nodes], ['10.0.0.5', '10.0.0.6'], 'asks the configured nodes'; return @fleet_answers });
unlink "$d/state/monitor.yml"; @mails = ();
$r = $fm->run_check;
is_deeply $r->{problems}, ['node6: mail: postfix.service inactive', 'node6: disk: 100 MB free on /', '10.0.0.7: unreachable: Connection refused'], 'fleet problems by host'; is $r->{nodes}, 3, 'nodes counted';
$NOW += 900; @fleet_answers = ({ node => '10.0.0.5', hostname => 'node5', healthy => 1, problems => [] });
$r = $fm->run_check;
like $mails[0], qr/Subject: \[hearth\] all clear across 1 nodes|Subject: \[hearth\] all clear on ct/, 'recovery subject (fleet)' or diag $mails[0];
is_deeply [ mon(fcfg => { fleet => 0 })->collect ]->[0], [ 'ct: x: broken', 'ct: y: worse' ], 'fleet: false -> this node only';
unlink "$d/config.d/fleet.yml";

# ---- verbs through the module
sub run_verb ($mm, @argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; $mm->{cli}{out} = $o; $mm->{cli}{err} = $e; my $rc = eval { $mm->run(@argv) }; my $x = $@; close $o; close $e; $mm->{cli}{out} = \*STDOUT; $mm->{cli}{err} = \*STDERR; return ($rc, $out, $err, $x) }
unlink "$d/state/monitor.yml"; @doctor_problems = ('mail: down'); @mails = ();
my ($rc, $out, $err, $x) = run_verb($m, 'run');
is $rc, 1, 'run exits 1 with problems'; like $out, qr/^1 problem \(first run: recorded, no mail\)\n  - ct: mail: down\n$/, 'run output (first)' or diag $out;
($rc, $out) = run_verb($m, 'run'); like $out, qr/^1 problem -- unchanged\n/, 'run output (unchanged)';
@doctor_problems = (); ($rc, $out) = run_verb($m, 'run'); is $rc, 0, 'ok exit'; like $out, qr/^all ok -- changed, mailed hostmaster\@home\.test\n$/, 'run output (recovered, mailed)';
($rc, $out) = run_verb($m, 'status');
like $out, qr/^monitor: every 15min, alerts to hostmaster\@home\.test\n  watching:   ct\n  last check: .*\n  problems:   none\n  last alert: .*  \[hearth\] all clear on ct\n$/, 'status text' or diag $out;
($rc, $out) = run_verb($m, 'status', '--json'); like $out, qr/"last_alert_subject" : "\[hearth\] all clear on ct"/, 'status json';
@mails = (); ($rc, $out) = run_verb($m, 'test');
is $rc, 0, 'test ok'; like $out, qr/sent a test mail to hostmaster\@home\.test/, 'test says'; like $mails[0], qr/Subject: \[hearth\] test from ct/, 'test mail';
($rc, $out, $err, $x) = run_verb($m, 'run', '--x'); like $x, qr/^usage: hearth monitor run/, 'usage';

# ---- forget: the interval drop-in and the state go
{
    mon(fcfg => { interval => '5min' })->prepare unless -f "$d/etc/hearth-monitor.timer.d/interval.conf";
    ok -f "$d/etc/hearth-monitor.timer.d/interval.conf" && -f "$d/state/monitor.yml", 'things to forget';
    @cmds = ();
    my @c = mon()->forget;
    is_deeply \@c, [ "removed $d/etc/hearth-monitor.timer.d/interval.conf", "removed $d/state/monitor.yml" ], 'both' or diag explain \@c;
    ok !-e "$d/etc/hearth-monitor.timer.d" && !-e "$d/state/monitor.yml", 'gone';
    ok((grep { "@{$_->{argv}}" eq 'systemctl --no-ask-password daemon-reload' } @cmds), 'systemd told');
    is_deeply [ mon()->forget ], [], 'idempotent';
    is_deeply [ mon()->data ], [], 'no data of its own';
}

done_testing;
