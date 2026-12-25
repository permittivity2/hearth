# The OS's own security updates (docs/deploying.md "Security updates"): the apt configuration hearthd ships and
# the packaging around it; Hearth::Node's reading of what unattended-upgrades leaves behind (the reboot flag,
# the stamp of the last run, the count kept beside the state for an hour); the doctor's problem and notes for
# each case, as root only; the numbers carried into the fleet overview's fleet.prom and the monitor's hearth.prom.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
use JSON::PP ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Systemd;
use Hearth::Node;
use Hearth::CLI;
use Hearth::Util qw(spew_atomic slurp run_cmd);

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
make_path("$d/$_") for qw(config.d features etc state vip root/run root/var/lib/apt/periodic textfile);

# ---- the shipped apt configuration ----------------------------------------------------------------------------
my $conf_path = "$root/etc/apt/apt.conf.d/52hearth-unattended-upgrades";
ok -f $conf_path, 'the conffile is in the tree';
my $conf = slurp($conf_path);

# a small reading of apt's configuration syntax: // comments, `Name "value";`, `Name { "a"; "b"; };`, `#clear Name;`
sub apt_conf ($text) {
    my (%v, @clear);
    $text =~ s{//[^\n]*}{}g;
    while ($text =~ /\G\s*(?:#clear\s+([\w:-]+)\s*;|([\w:-]+)\s+"([^"]*)"\s*;|([\w:-]+)\s*\{((?:\s*"[^"]*"\s*;)*)\s*\}\s*;)/gc) {
        if    (defined $1) { push @clear, $1 }
        elsif (defined $2) { $v{$2} = $3 }
        else               { my ($name, $items) = ($4, $5); $v{$name} = [ $items =~ /"([^"]*)"/g ] }   # copied first: the inner match resets $4
    }
    my $rest = substr($text, pos($text) // 0) =~ s/\s+//gr;
    return (\%v, \@clear, $rest);
}
my ($v, $clear, $rest) = apt_conf($conf);
is $rest, '', 'every statement is one apt knows: nothing left over' or diag $rest;
is $v->{'APT::Periodic::Update-Package-Lists'}, '1', 'the lists refreshed daily';
is $v->{'APT::Periodic::Unattended-Upgrade'}, '1', 'unattended-upgrades daily';
is $v->{'APT::Periodic::AutocleanInterval'}, '7', 'autoclean weekly';
is_deeply $v->{'Unattended-Upgrade::Allowed-Origins'},
    [ '${distro_id}:${distro_codename}-security', '${distro_id}ESMApps:${distro_codename}-apps-security', '${distro_id}ESM:${distro_codename}-infra-security' ],
    'the security pocket and the two ESM pockets, nothing else';
is_deeply $v->{'Unattended-Upgrade::Package-Blacklist'}, [], 'nothing held back';
is_deeply [ sort @$clear ], [ 'Unattended-Upgrade::Allowed-Origins', 'Unattended-Upgrade::Package-Blacklist' ], 'both lists are cleared first (a list named again in a later file is appended to)';
like $conf, qr/^#clear Unattended-Upgrade::Allowed-Origins;\nUnattended-Upgrade::Allowed-Origins \{/m, 'cleared right before it is set';
like $conf, qr/^#clear Unattended-Upgrade::Package-Blacklist;\nUnattended-Upgrade::Package-Blacklist \{/m, 'the other too';
is $v->{'Unattended-Upgrade::Automatic-Reboot'}, 'false', 'no automatic reboot';
is $v->{'Unattended-Upgrade::Remove-Unused-Dependencies'}, 'true', 'unused dependencies go';
is $v->{'Unattended-Upgrade::Remove-Unused-Kernel-Packages'}, 'true', 'old kernels go';
is $v->{'Unattended-Upgrade::Mail'}, '', 'no mail';
unlike $conf, qr/-updates"|-backports"|-proposed"/, 'no other pocket named';
like $conf, qr/hearthd itself/, 'says why hearthd is never touched by it';

SKIP: {   # the real parser, where apt is: the file as the only part of a configuration directory of its own
    skip 'no apt-config here', 4 unless -x '/usr/bin/apt-config';
    make_path("$d/apt/parts"); spew_atomic("$d/apt/parts/52hearth-unattended-upgrades", $conf);
    spew_atomic("$d/apt/main.conf", qq{Dir::Etc::parts "$d/apt/parts";\nDir::Etc::main "$d/apt/none";\n});
    local $ENV{APT_CONFIG} = "$d/apt/main.conf";
    my ($rc, $out, $err) = run_cmd('/usr/bin/apt-config', 'dump');
    is $rc, 0, 'apt-config reads it' or diag $err;
    like $out, qr/^APT::Periodic::Unattended-Upgrade "1";$/m, 'apt sees the daily run';
    is_deeply [ $out =~ /^Unattended-Upgrade::Allowed-Origins:: "([^"]*)";$/mg ],
        [ '${distro_id}:${distro_codename}-security', '${distro_id}ESMApps:${distro_codename}-apps-security', '${distro_id}ESM:${distro_codename}-infra-security' ],
        'and the three origins, as a list';
    like $out, qr/^Unattended-Upgrade::Automatic-Reboot "false";$/m, 'and no reboot';
}

# the packaging: the dependency, the file installed under /etc (a conffile), the postinst's timers
my ($depends) = slurp("$root/debian/control") =~ /^Depends:((?:[^\n]*\n)(?: [^\n]*\n)*)/m;
like $depends, qr/\bunattended-upgrades\b/, 'hearthd depends on unattended-upgrades';
like slurp("$root/debian/hearthd.install"), qr{^etc/apt/apt\.conf\.d/52hearth-unattended-upgrades etc/apt/apt\.conf\.d$}m, 'installed to /etc/apt/apt.conf.d';
unlike slurp("$root/debian/postinst"), qr/systemctl (?:enable|start) --now apt-daily/, 'the postinst does not start the apt timers (a fresh box would run its first unattended-upgrade at once and hold the dpkg lock)';
like slurp("$root/debian/postinst"), qr/apt's own two timers, which the apt package enables/, 'the postinst says why it leaves the timers alone';

# ---- Hearth::Node reads what the machinery leaves behind --------------------------------------------------------
my (@cmds, $apt_out); my $apt_rc = 0; my %pkg = ('unattended-upgrades' => '2.12ubuntu9');
my $runner = sub (@cmd) {
    push @cmds, [@cmd];
    return $pkg{ $cmd[-1] } ? (0, "installed $pkg{ $cmd[-1] }", '') : (1, '', 'no packages found') if $cmd[0] eq 'dpkg-query';
    return ($apt_rc, $apt_out // '', $apt_rc ? "E: could not say\n" : '') if $cmd[0] eq 'apt-get';
    return (0, "LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nFragmentPath=/x\n", '') if $cmd[0] eq 'systemctl' && grep { $_ eq 'show' } @cmd;
    return (0, '', '');
};
my $stamp = "$d/root/var/lib/apt/periodic/unattended-upgrades-stamp";
my $cache = "$d/state/security-updates.json";
sub node (%o) { return Hearth::Node->new(runner => $runner, proc => "$d/noproc", root => "$d/root/", security_updates_file => $cache, euid => 0, %o) }

is node()->euid, 0, 'euid as given'; is Hearth::Node->new(runner => $runner)->euid, $>, 'else the process\'s';
is node()->_path('run/reboot-required'), "$d/root/run/reboot-required", 'paths under root (a trailing slash is not doubled)';
{
    local $ENV{HEARTH_STATE} = "$d/s/state.yml";
    is Hearth::Node->new->security_updates_file, "$d/s/security-updates.json", 'the count lives beside the state file';
    delete local $ENV{HEARTH_STATE};
    is Hearth::Node->new->security_updates_file, '/var/lib/hearth/security-updates.json', 'by default under /var/lib/hearth';
}

# the reboot flag
is node()->reboot_required, undef, 'no flag: no reboot wanted';
spew_atomic("$d/root/run/reboot-required", "*** System restart required ***\n");
is_deeply node()->reboot_required, [], 'the flag without the list: a reboot, no package named';
spew_atomic("$d/root/run/reboot-required.pkgs", "linux-image-6.17.0-8-generic\nlibc6\nlinux-image-6.17.0-8-generic\n\n");
is_deeply node()->reboot_required, [ 'linux-image-6.17.0-8-generic', 'libc6' ], 'the packages that asked, once each';

# the stamp
is node()->unattended_upgrades_last_run, undef, 'no stamp: never ran';
spew_atomic($stamp, ''); my $five_days = time - 5 * 86400; utime $five_days, $five_days, $stamp;
is node()->unattended_upgrades_last_run, $five_days, 'the stamp\'s time';

# the count, once an hour
$apt_out = <<'EOT';
NOTE: This is only a simulation!
      apt-get needs root privileges for real execution.
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages will be upgraded:
  krb5-locales libk5crypto3 vim-common
3 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst krb5-locales [1.22.1-2ubuntu4.3] (1.22.1-2ubuntu4.4 Ubuntu:26.04/resolute-updates, Ubuntu:26.04/resolute-security [all])
Inst libk5crypto3 [1.22.1-2ubuntu4.3] (1.22.1-2ubuntu4.4 Ubuntu:26.04/resolute-updates, Ubuntu:26.04/resolute-security [amd64]) []
Inst vim-common [2:9.1.1230-1ubuntu1] (2:9.1.1230-1ubuntu1.1 Ubuntu:26.04/resolute-updates [all])
Conf krb5-locales (1.22.1-2ubuntu4.4 Ubuntu:26.04/resolute-updates, Ubuntu:26.04/resolute-security [all])
Conf libk5crypto3 (1.22.1-2ubuntu4.4 Ubuntu:26.04/resolute-updates, Ubuntu:26.04/resolute-security [amd64])
Conf vim-common (2:9.1.1230-1ubuntu1.1 Ubuntu:26.04/resolute-updates [all])
EOT
my $NOW = 1_798_000_000;
my $apt_calls = sub { scalar grep { $_->[0] eq 'apt-get' } @cmds };
@cmds = ();
my $su = node()->security_updates(now => $NOW);
is_deeply $su, { checked => $NOW, count => 2, packages => [ 'krb5-locales', 'libk5crypto3' ] }, 'the Inst lines from the security pocket; the -updates-only one is not counted' or diag explain $su;
is_deeply [ grep { $_->[0] eq 'apt-get' } @cmds ], [ [ 'apt-get', '-s', '-o', 'Debug::NoLocking=true', 'upgrade' ] ], 'a simulation that takes no lock';
ok -f $cache, 'kept beside the state'; is_deeply JSON::PP->new->decode(slurp($cache)), $su, 'as JSON';
@cmds = (); $apt_out = "Inst other [1] (2 Ubuntu:26.04/resolute-security [all])\n";
is_deeply node()->security_updates(now => $NOW + 3599), $su, 'within the hour: the kept answer'; is $apt_calls->(), 0, '... apt not asked';
my $again = node()->security_updates(now => $NOW + 3600);
is_deeply $again, { checked => $NOW + 3600, count => 1, packages => ['other'] }, 'an hour on: counted again'; is $apt_calls->(), 1, '... apt asked once';
@cmds = (); $apt_rc = 1;
is_deeply node()->security_updates(now => $NOW + 7300), $again, 'apt cannot say: the kept answer stands, old as it is';
unlink $cache;
is node()->security_updates(now => $NOW + 7300), undef, '... and with nothing kept: undef, no note';
$apt_rc = 0;
spew_atomic($cache, "not json\n");
is_deeply node()->security_updates(now => $NOW + 7300), { checked => $NOW + 7300, count => 1, packages => ['other'] }, 'a damaged file: counted again';
spew_atomic($cache, '{"checked":"soon","count":1,"packages":["x"]}');
is node()->security_updates(now => $NOW + 7300)->{checked}, $NOW + 7300, 'a file without a time: counted again';
is node()->security_updates(now => $NOW + 7000)->{checked}, $NOW + 7000, 'the clock went back: counted again';
is node(security_updates_file => "$d/root/run/reboot-required/x.json")->security_updates(now => $NOW)->{count}, 1, 'a file that cannot be written: the count still comes (and is counted again next time)';
is node()->security_updates(now => $NOW, max_age => 60)->{checked}, $NOW, 'max_age: the hour is a parameter';

# ---- the doctor -----------------------------------------------------------------------------------------------
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_NO_ROOT_CHECK} = 1; $ENV{HEARTH_VIP_DIR} = "$d/vip";
sub cli (%o) {
    my $cli = Hearth::CLI->new(opt => {});
    $cli->{config} = Hearth::Config->new(conf_path => "$d/hearth.conf");
    $cli->{systemd} = Hearth::Systemd->new(runner => $runner, etc_dir => "$d/etc");
    $cli->{node} = node(%o);
    return $cli;
}
sub doctor (%o) { return cli(%o)->doctor_data }
sub notes ($doc) { return join "\n", @{ $doc->{notes} } }
sub problems ($doc) { return join "\n", @{ $doc->{problems} } }
unlink $cache; $apt_out = "Inst a [1] (2 Ubuntu:26.04/resolute-security [all])\nInst b [1] (2 Ubuntu:26.04/resolute-security [all])\n";

# not root: nothing of it -- and the runner of every other test, which answers dpkg-query and apt-get its own way, is left alone
@cmds = ();
my $doc = doctor(euid => 1000);
ok !exists $doc->{numbers}, 'not root: no numbers';
unlike notes($doc) . problems($doc), qr/unattended|security update|reboot/, 'not root: not a word about it';
ok !(grep { $_->[0] eq 'apt-get' || ($_->[0] eq 'dpkg-query' && $_->[-1] eq 'unattended-upgrades') } @cmds), 'not root: apt and dpkg not asked';

# as root, the package missing: a problem (hearthd depends on it: a broken box)
delete $pkg{'unattended-upgrades'};
$doc = doctor();
like problems($doc), qr/^unattended-upgrades is not installed: no automatic security updates \(hearthd depends on it: sudo apt-get install -f\)$/m, 'the problem, with the fix';
unlike notes($doc), qr/automatic security updates (have not|last ran)/, 'no note about the stamp while it is not installed: the problem says it';
ok !$doc->{healthy}, 'not healthy';
$pkg{'unattended-upgrades'} = '2.12ubuntu9';
$doc = doctor();
unlike problems($doc), qr/unattended-upgrades/, 'installed: no problem';

# the reboot flag (raised above, with two packages)
like notes($doc), qr/^a reboot is needed: linux-image-6\.17\.0-8-generic, libc6 \(nothing reboots a node on its own: pick the moment\)$/m, 'the reboot note names the packages';
is $doc->{numbers}{reboot_required}, 1, 'and the number says so';
unlink "$d/root/run/reboot-required.pkgs";
like notes(doctor()), qr/^a reboot is needed \(no package says why\) \(nothing reboots/m, 'the flag alone';
unlink "$d/root/run/reboot-required";
$doc = doctor();
unlike notes($doc), qr/reboot/, 'no flag: no note'; is $doc->{numbers}{reboot_required}, 0, 'the number says 0';

# the stamp: five days old (from above)
like notes($doc), qr/^automatic security updates last ran 5 days ago \(apt-daily-upgrade\.timer runs them nightly\)$/m, 'five days without a run: a note';
my $t3 = time - 3 * 86400 - 3600; utime $t3, $t3, $stamp;
like notes(doctor()), qr/^automatic security updates last ran 3 days ago/m, 'three days and an hour: a note';
$t3 = time - 3 * 86400 + 3600; utime $t3, $t3, $stamp;
unlike notes(doctor()), qr/automatic security updates/, 'under three days: nothing';
unlink $stamp;
like notes(doctor()), qr/^automatic security updates have not run yet \(apt-daily-upgrade\.timer runs them nightly\)$/m, 'never ran: a note';
spew_atomic($stamp, '');
unlike notes(doctor()), qr/automatic security updates/, 'a fresh stamp: nothing';

# the count (the runner says two security updates; nothing kept yet)
unlink $cache; @cmds = ();
$doc = doctor();
like notes($doc), qr/^2 security updates wait \(automatic upgrades apply them nightly\)$/m, 'two wait: a note';
is $doc->{numbers}{security_updates_pending}, 2, 'the number'; is $apt_calls->(), 1, 'apt asked once';
@cmds = (); $doc = doctor();
is $doc->{numbers}{security_updates_pending}, 2, 'the next doctor reads the kept count'; is $apt_calls->(), 0, '... without asking apt';
spew_atomic($cache, JSON::PP->new->encode({ checked => time, count => 1, packages => ['a'] }));
like notes(doctor()), qr/^1 security update waits \(automatic upgrades apply them nightly\)$/m, 'one waits: singular';
spew_atomic($cache, JSON::PP->new->encode({ checked => time, count => 0, packages => [] }));
$doc = doctor();
unlike notes($doc), qr/security update/, 'none: no note'; is $doc->{numbers}{security_updates_pending}, 0, 'the number says 0';
is_deeply $doc->{numbers}, { reboot_required => 0, security_updates_pending => 0 }, 'the numbers, whole';
{   # --json carries them
    my $c = cli(); my $out = ''; open my $o, '>', \$out; $c->{out} = $o; $c->{opt}{json} = 1; $c->cmd_doctor; close $o;
    is_deeply JSON::PP->new->decode($out)->{numbers}, { reboot_required => 0, security_updates_pending => 0 }, 'hearth doctor --json has the numbers (the listener hands them to the masters)';
}

# ---- the fleet overview carries the numbers into fleet.prom -------------------------------------------------------
require Hearth::Fleet::Overview;
my $T = JSON::PP::true;
my $ov = Hearth::Fleet::Overview::build(features => ['web'], now => 1000, answers => [
    { node => '203.0.113.5', status => { node => '203.0.113.5', hostname => 'a', ok => $T, features => [], warnings => [] }, doctor => { healthy => $T, problems => [], numbers => { security_updates_pending => 4, reboot_required => 1 } }, pin => {} },
    { node => '203.0.113.6', status => { node => '203.0.113.6', hostname => 'b', ok => $T, features => [], warnings => [] }, doctor => { healthy => $T, problems => [] }, pin => {} },
    { node => '203.0.113.7', status => { node => '203.0.113.7', error => 'no listener' }, doctor => { error => 'no listener' }, pin => {} },
]);
is_deeply $ov->{nodes}[0]{numbers}, { security_updates_pending => 4, reboot_required => 1 }, 'the row carries the doctor\'s numbers';
ok !exists $ov->{nodes}[1]{numbers}, 'a node whose doctor did not count: no key'; ok !exists $ov->{nodes}[2]{numbers}, 'an unreachable node: none';
my $prom = Hearth::Fleet::Overview::prom_text($ov);
like $prom, qr/^# HELP hearth_fleet_node_security_updates .*\n# TYPE hearth_fleet_node_security_updates gauge\nhearth_fleet_node_security_updates\{fleet_node="203\.0\.113\.5",hostname="a"\} 4\n# HELP hearth_fleet_node_reboot_required .*\n# TYPE hearth_fleet_node_reboot_required gauge\nhearth_fleet_node_reboot_required\{fleet_node="203\.0\.113\.5",hostname="a"\} 1\n# HELP hearth_fleet_overview_seconds/m, 'one sample each, for the node that counted' or diag $prom;
unlike $prom, qr/_(security_updates|reboot_required)\{[^}]*hostname="b"/, 'no sample for the node that did not';

# ---- the monitor's hearth.prom, when the check ran this node's own doctor ------------------------------------------
{
    require Hearth::Monitor;
    { package FakeNode64; sub hostname { 'ct' } }
    { package FakeMailer64; sub new { bless {}, shift } sub where { 'x' } sub send { 1 } }
    local $ENV{HEARTH_TEXTFILE_DIR} = "$d/textfile";
    spew_atomic("$d/config.d/monitor.yml", "features:\n  monitor: { enabled: true }\n");
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $c = Hearth::CLI->new(opt => {}); $c->{config} = $cfg; $c->{node} = bless({}, 'FakeNode64');
    my $mon = sub (%o) { Hearth::Monitor->new(cli => $c, name => 'monitor', config => $cfg, fcfg => { enabled => 1 }, runner => sub { (0, '', '') }, mailer => FakeMailer64->new, now => sub { $NOW },
                                              state_file => "$d/state/monitor.yml", %o) };
    my $r = $mon->(doctor => sub { { problems => [], ok => [], notes => [], numbers => { security_updates_pending => 3, reboot_required => 0 } } })->run_check;
    is_deeply $r->{numbers}, { security_updates_pending => 3, reboot_required => 0 }, 'the run carries this node\'s numbers';
    my $p = slurp("$d/textfile/hearth.prom");
    like $p, qr/^# HELP hearth_security_updates_pending .*\n# TYPE hearth_security_updates_pending gauge\nhearth_security_updates_pending 3\n# HELP hearth_reboot_required .*\n# TYPE hearth_reboot_required gauge\nhearth_reboot_required 0\n/m, 'hearth.prom has them' or diag $p;
    $r = $mon->(doctor => sub { { problems => [], ok => [], notes => [] } })->run_check;
    ok !exists $r->{numbers}, 'a doctor that did not count: no numbers';
    unlike slurp("$d/textfile/hearth.prom"), qr/security_updates|reboot_required/, '... and no such line';
    $r = $mon->(fcfg => { enabled => 1, fleet => 1 }, fleet_doctor => sub (@n) { ({ node => '203.0.113.5', hostname => 'a', problems => [], numbers => { security_updates_pending => 9 } }) })->run_check if 0;   # fleet mode: the overview's business
    spew_atomic("$d/config.d/monitor.yml", "features:\n  monitor: { enabled: true }\nfleet:\n  nodes: [203.0.113.5]\n");
    my $fm = Hearth::Monitor->new(cli => $c, name => 'monitor', config => Hearth::Config->new(conf_path => "$d/hearth.conf"), fcfg => { enabled => 1 }, runner => sub { (0, '', '') }, mailer => FakeMailer64->new, now => sub { $NOW },
                                  state_file => "$d/state/monitor.yml", fleet_doctor => sub (@n) { ({ node => '203.0.113.5', hostname => 'a', problems => [], numbers => { security_updates_pending => 9 } }) });
    $r = $fm->run_check;
    ok !exists $r->{numbers}, 'fleet mode: no numbers of its own (fleet.prom carries every node\'s)';
}

done_testing;
