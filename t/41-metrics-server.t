# The metrics feature, server half: the roles and their config, the fleet's view and the target files
# written from it and the manifests, prometheus.yml, the rules, Alertmanager's config and template, the
# prober's modules and targets, the unit drop-ins, Grafana's environment and provisioning, the site behind
# the login with the admin role, prepare/reconcile/forget, the checks the doctor sees, the verbs -- all
# against fake systemctl, apt, HTTP and fleet answers. The shipped dashboards are checked too.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use JSON::PP;
use YAML::XS ();
use Time::HiRes ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Metrics;
use Hearth::Web;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state prom grafana tls ca nginx nginx/sites-available nginx/sites-enabled www proc proc/sys proc/sys/kernel);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.0.0.11, 10.0.0.12]\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(metrics web login certificates monitor);
# the other features' manifests as the exposing half writes them: how each is scraped
spew_atomic("$d/features/mail.yml", "name: mail\nsummary: mail\nmetrics:\n  - { job: postfix, port: 9154 }\n  - { job: dovecot, port: 9166 }\n");
spew_atomic("$d/features/db.yml", "name: db\nsummary: db\nmetrics:\n  - { job: postgres, port: 9187 }\n");
spew_atomic("$d/features/dns.yml", "name: dns\nsummary: dns\nmetrics:\n  - { job: pdns, port: 8081 }\n");
spew_atomic("$d/features/notes.yml", "name: notes\nsummary: notes\nmetrics:\n  - { job: hearth, via: web, site: notes }\n");
spew_atomic("$d/features/backup.yml", "name: backup\nsummary: backup\n");       # no exporter: nothing to scrape
spew_atomic("$d/config.d/$_.yml", "features:\n  $_:\n    enabled: true\n") for qw(web login notes certificates);
spew_atomic("$d/config.d/metrics.yml", "features:\n  metrics:\n    enabled: true\n");
spew_atomic("$d/proc/sys/kernel/hostname", "node-a\n");
spew_atomic("$d/proc/meminfo", "MemTotal:        2048000 kB\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1; $ENV{HEARTH_PROC} = "$d/proc";
$ENV{HEARTH_PROMETHEUS_DIR} = "$d/prom"; $ENV{HEARTH_GRAFANA_DIR} = "$d/grafana"; $ENV{HEARTH_METRICS_SHARE} = "$root/share/metrics";
$ENV{HEARTH_METRICS_STATE} = "$d/state/fleet.json"; $ENV{HEARTH_TEXTFILE_DIR} = "$d/textfile";
$ENV{HEARTH_TLS_DIR} = "$d/tls"; $ENV{HEARTH_CA_DIR} = "$d/ca"; $ENV{HEARTH_NGINX_DIR} = "$d/nginx"; $ENV{HEARTH_WWW_DIR} = "$d/www"; $ENV{HEARTH_LANDING_DIR} = "$d/landing";
$ENV{HEARTH_SYSTEM_CA} = "$d/system-ca.crt"; spew_atomic("$d/system-ca.crt", "-----BEGIN CERTIFICATE-----\nsystem-root-1\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nsystem-root-2\n-----END CERTIFICATE-----\n");

# ---- the manifest
require Hearth::Features;
my $m = Hearth::Features->new(dir => "$d/features")->get('metrics');
is $m->{module}, 'Hearth::Metrics', 'manifest names the module';
is_deeply $m->{packages}, ['prometheus-node-exporter'], 'the client installs the node exporter only';
is_deeply $m->{units}, ['prometheus-node-exporter.service'], 'and runs it';
is_deeply $m->{metrics}, [ { job => 'node', port => 9100, path => '/metrics' } ], 'the node exporter is declared the way every exporter is';

# ---- fakes: systemctl, apt, promtool, du; HTTP; the fleet
our (@cmds, %active, %age, %missing, $promtool_bad, %down, @targets, $rule_groups, $am_config, @alerts, @posted, %answers, $no_grafana, $fs_used, $tsdb_bytes, @up_recently, @flapping);
$rule_groups = 3; $am_config = "receivers:\n  - name: mail\n    email_configs:\n      - to: x\n";
my $mono = sub { Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) };
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, "@cmd";
    my $line = "@cmd";
    if ($line =~ /systemctl .*show -p ActiveState,ActiveEnterTimestampMonotonic -- (\S+)$/) {
        my $u = $1;
        return (0, "ActiveState=inactive\nActiveEnterTimestampMonotonic=0\n", '') unless $active{$u};
        return (0, "ActiveState=active\nActiveEnterTimestampMonotonic=" . int(($mono->() - ($age{$u} // 3600)) * 1e6) . "\n", '');
    }
    return (0, "LoadState=loaded\nActiveState=" . ($active{$1} ? 'active' : 'inactive') . "\n", '') if $line =~ /systemctl .*show -p .* -- (\S+)$/;
    return ($active{$1} ? (0, "active\n", '') : (3, "inactive\n", '')) if $line =~ /is-active -- (\S+)$/;
    return (1, '', '') if $line =~ /^dpkg-query .* -- (\S+)$/ && $missing{$1};
    return (0, 'installed 1.0', '') if $line =~ /^dpkg-query/;
    return (0, "grafana:\n  Installed: (none)\n  Candidate: " . ($no_grafana ? '(none)' : '13.3.1') . "\n  Version table:\n", '') if $line eq 'apt-cache policy grafana';
    return ($promtool_bad ? (1, '', "  FAILED: parsing YAML file: bad\n") : (0, 'SUCCESS\n', '')) if $line =~ /^promtool/;
    return (0, '', '') if $line =~ /^amtool/;
    return (0, "512\t/var/lib/prometheus/metrics2\n", '') if $line =~ /^du -sm/;
    return (0, ($tsdb_bytes // 536870912) . "\t$d/tsdb\n", '') if $line =~ /^du -s -B1/;
    return (0, "       1B-blocks        Used\n      8589934592 " . ($fs_used // 1073741824) . "\n", '') if $line =~ /^df -B1 --output=size,used/;
    return (0, '', '');
};
my $J = JSON::PP->new->canonical;
my $http = sub ($method, $url, $body = undef) {
    my $ok = sub ($data) { { success => 1, status => 200, content => $J->encode($data) } };
    my $no = { success => 0, status => 599, content => '' };
    return $no if $url =~ /:9090\// && $down{prometheus};
    return $no if $url =~ /:9093\// && $down{alertmanager};
    return $no if $url =~ /:9115\// && $down{blackbox};
    return $no if $url =~ /:3000\// && $down{grafana};
    return $no if $url =~ /:9100\// && $down{node};
    return $ok->({ status => 'success', data => { version => '2.53.5' } }) if $url =~ m{/prometheus/api/v1/status/buildinfo};
    return $ok->({ status => 'success', data => { activeTargets => [ map { { labels => { job => $_->[0], instance => $_->[1], host => $_->[2], ($_->[5] ? (app => $_->[5]) : ()) }, health => $_->[3], lastError => $_->[4] // '', scrapePool => $_->[0] } } @targets ] } }) if $url =~ m{/api/v1/targets};
    return $ok->({ status => 'success', data => { groups => [ map { { name => "g$_" } } 1 .. $rule_groups ] } }) if $url =~ m{/api/v1/rules};
    # the blip query (Hearth::Metrics::BLIP_QUERY: up at the two scrapes before the last, at most one miss in six; @up_recently:
    # [job, instance, app]) and the flapping one (FLAP_QUERY; @flapping: [job, instance, app, changes]); unset = Prometheus cannot answer
    my $vec = sub (@r) { return $ok->({ status => 'success', data => { resultType => 'vector', result => [ map { { metric => { job => $_->[0], instance => $_->[1], ($_->[2] ? (app => $_->[2]) : ()) }, value => [ 1767225600, ($_->[3] // '1') . '' ] } } @r ] } }) };
    my $enc = sub ($q) { return $q =~ s/([^A-Za-z0-9_.~-])/sprintf('%%%02X', ord $1)/ger };
    return $vec->(@up_recently) if $url =~ m{/api/v1/query\?query=\Q${\ $enc->(Hearth::Metrics::BLIP_QUERY()) }\E$} && @up_recently;
    return $vec->(@flapping) if $url =~ m{/api/v1/query\?query=\Q${\ $enc->(Hearth::Metrics::FLAP_QUERY()) }\E$} && @flapping;
    return $ok->({ cluster => { status => 'ready' }, versionInfo => { version => '0.28.1' }, config => { original => $am_config } }) if $url =~ m{/alertmanager/api/v2/status};
    if ($url =~ m{/alertmanager/api/v2/alerts} && $method eq 'POST') { push @posted, $J->decode($body); return $ok->([]) }
    return $ok->([ map { { labels => { alertname => $_->[0], severity => $_->[1], host => $_->[2] }, annotations => { summary => $_->[3] }, startsAt => '2026-12-12T10:00:00.000Z' } } @alerts ]) if $url =~ m{/alertmanager/api/v2/alerts};
    return $ok->({ database => 'ok', version => '13.3.1' }) if $url =~ m{:3000/api/health};
    return { success => 1, status => 200, content => "# metrics\n" } if $url =~ m{/metrics$};
    return $no;
};
package FakeFleet { sub new ($c, %o) { bless {%o}, $c } sub ask ($self, $node, $what) { my $a = $main::answers{$node}; return { node => $node, error => "ssh: connect to host $node port 22: No route to host" } unless $a; return { node => $node, %$a } } }
sub node_answer (%o) {
    return { hearth => '0.52.0', hostname => $o{hostname}, ok => JSON::PP::true,
             features => [ map { { name => $_, enabled => JSON::PP::true, ($_ eq 'web' ? (hosts => $o{hosts} // []) : ()) } } @{ $o{features} // [] } ] };
}
require Hearth::CLI;
require Hearth::Node;
require Hearth::Systemd;
my $err = '';
sub cli ($cfg) {
    open my $e, '>', \$err;
    my $cli = bless { out => \*STDOUT, err => $e, opt => {}, config => $cfg }, 'Hearth::CLI';
    $cli->{node} = Hearth::Node->new(runner => $runner, proc => "$d/proc");
    $cli->{systemd} = Hearth::Systemd->new(runner => $runner, etc_dir => "$d/etc");
    return $cli;
}
sub metrics (%o) {
    my %fcfg = %{ delete $o{fcfg} // {} };
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $f = $cfg->feature('metrics');
    my $cli = cli($cfg);
    my $mod = Hearth::Metrics->new(cli => $cli, name => 'metrics', config => $cfg, fcfg => { %$f, %fcfg }, runner => $runner, http => $http, fleet => FakeFleet->new,
                                   node_ips => ['10.0.0.11', '192.0.2.11'], now => sub { 1_800_000_000 }, getgr => sub ($g) { $main::groups{$g} }, stat => sub ($p) { +{ %main::dirstat } }, tsdb_dir => "$d/tsdb", grafana_data => "$d/grafana-data", %o);
    $cli->{module}{metrics} = $mod;        # the web feature asks the CLI for the metrics module: the same object, with its fakes
    return $mod;
}
our %groups = (grafana => 999);
our %dirstat = (gid => 998, mode => 02775);     # what stat says of the textfile directory (the real one is this user's)
sub run_verb ($mod, @argv) { my $out = ''; open my $o, '>', \$out; $mod->{cli}{out} = $o; my $rc = eval { $mod->run(@argv) }; my $x = $@; close $o; $mod->{cli}{out} = \*STDOUT; return ($rc, $out, $x) }
sub set_server ($on) { spew_atomic("$d/config.d/metrics.yml", "features:\n  metrics:\n    enabled: true\n" . ($on ? "    server: true\n" : '')) }

# ---- the client role
my $c = metrics();
ok !$c->server, 'a client by default';
is_deeply [ $c->units ], [], 'no units of its own on a client';
is $c->local_address, '10.0.0.11', 'this node is known by its fleet.nodes entry';
is $c->listen, '10.0.0.11', 'the node exporter listens there';
is metrics(fcfg => { listen => '10.0.0.99' })->listen, '10.0.0.99', 'or where the config says';
is $c->metrics_node, undef, 'no metrics node yet';
is $c->mail_to, 'hostmaster@home.test', 'alerts to the hostmaster by default';
is $c->mail_from, 'hearth@home.test', 'from hearth';
is $c->smtp, 'mail.home.test:25', "through the realm's mail host, as the monitor";
spew_atomic("$d/config.d/monitor.yml", "features:\n  monitor:\n    enabled: true\n    mail_to: ops\@home.test\n");
is metrics()->mail_to, 'ops@home.test', "the monitor's mail_to when it has one";
unlink "$d/config.d/monitor.yml";
like $c->render_dropin('node'), qr{^ExecStart=\nExecStart=/usr/bin/prometheus-node-exporter --web.listen-address=10\.0\.0\.11:9100 --collector\.textfile\.directory=\Q$d\E/textfile --collector\.systemd --collector\.systemd\.unit-include=\^\(hearth-\[a-z0-9-\]\+\[\.\]\(service\|timer\)\|[^\s]*prometheus-node-exporter\[\.\]service[^\s]*\)\n}m, 'the node exporter drop-in: the address, the textfile directory, the systemd collector for Hearth\'s units and the enabled features\' alone';
unlike $c->render_dropin('node'), qr/no-collector/, 'on a plain box every collector stays';
like $c->systemd_units_re, qr/^\^\(hearth-\[a-z0-9-\]\+\[\.\]\(service\|timer\)\|/, 'the unit filter: Hearth\'s units by pattern'; unlike $c->systemd_units_re, qr/[\$%\\]/, 'nothing systemd would expand in an ExecStart line';
{ local $ENV{HEARTH_CONTAINER} = 'lxc'; like metrics()->render_dropin('node'), qr/ --no-collector\.zfs --no-collector\.diskstats --no-collector\.mdadm --no-collector\.hwmon --no-collector\.thermal_zone --no-collector\.edac --no-collector\.nvme --no-collector\.rapl --no-collector\.cpufreq --no-collector\.dmi --no-collector\.btrfs --no-collector\.xfs\n/, 'in a container the collectors that read the hypervisor through /proc and /sys are off' }
{ local $ENV{HEARTH_CONTAINER} = ''; unlike metrics()->render_dropin('node'), qr/no-collector/, 'HEARTH_CONTAINER empty: not a container' }
$active{'prometheus-node-exporter.service'} = 1;
my $ck = $c->check;
is_deeply $ck->{problems}, [], 'client: no problems' or diag explain $ck;
like join("\n", @{ $ck->{notes} }), qr/fleet\.metrics is not set/, 'but a note: nobody scrapes it yet';
is $c->status_text, 'exporting on 10.0.0.11:9100 (fleet.metrics unset)', 'status text';
$down{node} = 1;
like join("\n", @{ metrics()->check->{problems} }), qr/node exporter is running but not answering on 10\.0\.0\.11:9100/, 'exporter running but silent: a problem';
$age{'prometheus-node-exporter.service'} = 5;
is_deeply metrics()->check->{problems}, [], 'not in its first minute though' or diag explain metrics()->check;
delete $age{'prometheus-node-exporter.service'}; delete $down{node};
like join("\n", @{ metrics(fcfg => { listen => 'eth0', retention => 'forever' })->check->{problems} }), qr/retention 'forever'.*\n.*listen 'eth0'/, 'bad retention and listen are problems';
my ($rc, $out) = run_verb($c, 'status');
is $rc, 0, 'metrics status on a client exits 0';
like $out, qr/^metrics: client -- exporting on 10\.0\.0\.11:9100 \(fleet\.metrics unset\)\n  textfile metrics: \Q$d\E\/textfile\n  metrics node:     not set/, 'and says the role';
($rc, $out) = run_verb($c, 'url');
like $out, qr/^this node is not the metrics server\n/, 'url on a client';
($rc, $out, my $x) = run_verb($c, 'alerts');
like $x, qr/not the metrics server/, 'alerts on a client says where to look';
# prepare on a client: the group, the directory, the drop-in
@cmds = ();
my @ch = $c->prepare;
like "@cmds", qr/groupadd --system hearth-metrics/, 'the hearth-metrics group is made';
ok -d "$d/textfile", 'the textfile directory exists';
ok -f "$d/etc/prometheus-node-exporter.service.d/hearth-metrics.conf", 'the node exporter drop-in is written';
like join("\n", @ch), qr/created group hearth-metrics\n.*made .*textfile.*\n.*wrote .*hearth-metrics\.conf/, 'and all three are reported';
like "@cmds", qr/daemon-reload/, 'systemd re-reads';
$groups{'hearth-metrics'} = 998;
is_deeply [ metrics()->prepare ], [], 'a second prepare changes nothing';
# a directory that was there before hearth (the package's, a template's) gets the group and the setgid bit
%dirstat = (gid => 0, mode => 0755);
is_deeply [ grep { !/hearth-metrics\.conf/ } metrics()->prepare ], ["opened $d/textfile to group hearth-metrics"], 'an existing textfile directory is opened to the group';
%dirstat = (gid => 998, mode => 02775);
is_deeply [ metrics()->prepare ], [], 'and left alone once it is';
%dirstat = (gid => 7, mode => 0775);
is_deeply [ metrics()->prepare ], [], 'a directory another feature opened to its own group (bad-ips) is left as it is';
$active{'prometheus-node-exporter.service'} = 1;
is_deeply [ $c->reconcile ], ['restarted prometheus-node-exporter.service'], 'the drop-in change restarts the exporter';
is_deeply [ $c->reconcile ], [], 'once';

# ---- the server role: config
set_server(1);
my $s = metrics();
ok $s->server, 'server: true';
is_deeply [ $s->units ], [qw(prometheus.service prometheus-alertmanager.service prometheus-blackbox-exporter.service grafana-server.service hearth-metrics-refresh.timer)], 'the server units come from the module';
is $s->retention, '30d', 'retention 30d by default';
is $s->retention_size, 'auto', 'retention_size auto by default'; is $s->retention_size_flag, '4096MB', 'auto: half of the data directory\'s filesystem (df) when the rest of it leaves that much room';
{   # auto leaves room for the rest of the filesystem: half the disk, or less when /usr, the logs and the others need it (gap 39)
    mkdir "$d/tsdb";    # du is asked for the data directory only when it exists
    local $fs_used = 5 * 1073741824; local $tsdb_bytes = 2 * 1073741824;   # an 8 GB root, 5 GB used, 2 GB of it samples: the others 3 GB, a fifth kept free -> 8 - 3 - 1.6 GB
    is metrics()->retention_size_flag, '3481MB', 'auto: what is left after the rest of the filesystem and a fifth kept free, when that is less than half';
    is_deeply metrics()->auto_retention, { mb => 3481, half_mb => 4096, others_mb => 3072, size_mb => 8192 }, 'and how it came about';
    like join("\n", @{ metrics()->check->{notes} }), qr/^retention_size auto is 3\.4 GB, not half the 8 GB filesystem: the rest of it uses 3 GB \(a fifth of the disk stays free\)$/m, 'the check says why';
    local $fs_used = 7.5 * 1073741824; local $tsdb_bytes = 0;
    is metrics()->retention_size_flag, '256MB', 'never under 256 MB';
    like join("\n", @{ metrics()->check->{notes} }), qr/^retention_size auto is 256 MB, not half the 8 GB filesystem: the rest of it uses 7\.5 GB/m, 'and says so';
    local $fs_used = 1073741824;
    unlike join("\n", @{ metrics()->check->{notes} }), qr/retention_size auto/, 'no note when half the disk is the cap';
}
is metrics(fcfg => { retention_size => '2GB' })->retention_size_flag, '2GB', 'a size as given'; ok !defined metrics(fcfg => { retention_size => 'none' })->retention_size_flag, 'none: no size flag';
like join("\n", @{ metrics(fcfg => { retention_size => 'lots' })->check->{problems} }), qr/retention_size 'lots' is not auto, none or a size like 4GB/, 'a bad retention_size is a problem';
is $s->site_scheme, 'http', 'no TLS yet: http';
is $s->url, 'http://metrics.home.test/', 'the site';
is_deeply [ $s->tls_names ], ['metrics.home.test'], 'the name joins the certificate';
$ck = $s->check;
like join("\n", @{ $ck->{problems} }), qr/^$/, 'server with web and login: no config problem' or diag explain $ck;
spew_atomic("$d/config.d/login.yml", "features:\n  login:\n    enabled: false\n");
like join("\n", @{ metrics()->check->{problems} }), qr/server: true needs the web and login features/, 'the server needs web and login';
spew_atomic("$d/config.d/login.yml", "features:\n  login:\n    enabled: true\n");
spew_atomic("$d/config.d/fleet-m.yml", "fleet:\n  metrics: 10.0.0.12\n");
like join("\n", @{ metrics()->check->{problems} }), qr/fleet\.metrics is 10\.0\.0\.12 but this node is the server \(10\.0\.0\.11\)/, 'fleet.metrics pointing elsewhere is a problem';
unlink "$d/config.d/fleet-m.yml";
like join("\n", @{ metrics(fcfg => { mail_to => 'nobody', smtp => 'mailhost' })->check->{problems} }), qr/mail_to 'nobody'.*\n.*smtp 'mailhost'/, 'mail_to and smtp are checked';
like join("\n", @{ metrics(fcfg => { smtp_user => 'alerts@home.test' })->check->{problems} }), qr/smtp_user is set but .*metrics-smtp\.password is missing/, 'a user needs its password file';

# ---- what to scrape: the manifests
my $jobs = $s->jobs;
is_deeply [ sort keys %$jobs ], [qw(dovecot hearth nginx node pdns postfix postgres)], 'every job the manifests declare (nginx from the real web manifest)';
is_deeply $jobs->{hearth}, [ { job => 'hearth', via => 'web', site => 'login', path => '/_hearth/metrics/login/', feature => 'login' }, { job => 'hearth', via => 'web', site => 'notes', path => '/_hearth/metrics/notes/', feature => 'notes' } ], 'the daemons reached through their sites, each with the path its name fixes';
is_deeply $jobs->{node}, [ { job => 'node', port => 9100, path => '/metrics', feature => 'metrics' } ], 'the node exporter, from this feature';

# ---- the fleet's view
my $lv = $s->local_view;
is $lv->{hostname}, 'node-a', 'this node: its hostname';
is_deeply $lv->{features}, [qw(certificates login metrics notes web)], 'its enabled features';
is_deeply $lv->{hosts}, [qw(account.home.test home.test login.home.test metrics.home.test www.home.test)], 'the sites its web feature serves (the metrics site among them)';
is $lv->{tls}, 0, 'no certificate yet';
%answers = ('10.0.0.12' => node_answer(hostname => 'node-b', features => [qw(metrics mail db certificates)]));
my @asked = $s->ask_nodes;
is_deeply \@asked, ['10.0.0.12'], 'the other node answered for the first time';
ok -f "$d/state/fleet.json", 'the answers are kept';
my $view = $s->view;
is_deeply [ sort keys %$view ], [qw(10.0.0.11 10.0.0.12)], 'the view: this node and the other';
is_deeply $view->{'10.0.0.12'}{features}, [qw(certificates db mail metrics)], 'what the other runs';
is $view->{'10.0.0.12'}{tls}, 1, 'it has certificates';
is_deeply [ metrics()->ask_nodes ], [], 'the same answer again is no change';
%answers = ();
is_deeply [ metrics()->ask_nodes ], [], 'a node that does not answer...';
my $s2 = metrics();
is $s2->view->{'10.0.0.12'}{hostname}, 'node-b', '...keeps its last answer';
like join("\n", @{ $s2->check->{notes} }), qr/10\.0\.0\.12 did not answer \(ssh: connect.*\); scraping what it said before/, 'and the doctor notes it';
%answers = ('10.0.0.12' => node_answer(hostname => 'node-b', features => [qw(metrics mail db certificates)]));
metrics()->ask_nodes;

# ---- the target files
my $g = $s->target_groups;
is_deeply [ sort keys %$g ], [qw(dovecot hearth nginx node pdns postfix postgres)], 'a file per job, empty or not';
is_deeply $g->{nginx}, [ { targets => ['10.0.0.11:9113'], labels => { host => 'node-a', node => '10.0.0.11', feature => 'web' } } ], 'nginx: the web node';
is_deeply $g->{node}, [ { targets => ['10.0.0.11:9100'], labels => { host => 'node-a', node => '10.0.0.11', feature => 'metrics' } },
                        { targets => ['10.0.0.12:9100'], labels => { host => 'node-b', node => '10.0.0.12', feature => 'metrics' } } ], 'node: both nodes, labelled host/node/feature';
is_deeply $g->{postfix}, [ { targets => ['10.0.0.12:9154'], labels => { host => 'node-b', node => '10.0.0.12', feature => 'mail' } } ], 'postfix: the mail node only';
is_deeply $g->{postgres}, [ { targets => ['10.0.0.12:9187'], labels => { host => 'node-b', node => '10.0.0.12', feature => 'db' } } ], 'postgres: the db node';
is_deeply $g->{pdns}, [], 'pdns: nobody runs dns';
is_deeply $g->{hearth}, [ { targets => ['10.0.0.11:80'], labels => { host => 'node-a', node => '10.0.0.11', feature => 'login', app => 'login', __metrics_path__ => '/_hearth/metrics/login/' } },
                        { targets => ['10.0.0.11:80'], labels => { host => 'node-a', node => '10.0.0.11', feature => 'notes', app => 'notes', __metrics_path__ => '/_hearth/metrics/notes/' } } ], 'a daemon via web: the node\'s address on :80, the path of its site, an app label -- no name, no scheme';
# the flaw this replaces: two nodes serving login were one target, login.<bd>:443, which resolves to one of them
my $two = { %$view, '10.0.0.12' => { hostname => 'node-b', features => [qw(login web metrics)], hosts => ['login.home.test'], tls => 1 } };
is_deeply [ map { "$_->{targets}[0] $_->{labels}{app} $_->{labels}{host}" } @{ $s->target_groups($two)->{hearth} } ], ['10.0.0.11:80 login node-a', '10.0.0.11:80 notes node-a', '10.0.0.12:80 login node-b'], 'two nodes serving the same site are two targets, told apart by address (and by host)';
my $x1 = metrics(fcfg => { targets_extra => [ { job => 'node', targets => ['198.51.100.5:9100'], labels => { host => 'nas' } }, { job => 'ups', targets => ['198.51.100.6:9199'] } ] });
my $gx = $x1->target_groups;
is_deeply $gx->{node}[2], { targets => ['198.51.100.5:9100'], labels => { host => 'nas', extra => 'config' } }, 'targets_extra adds to a job';
is_deeply $gx->{ups}, [ { targets => ['198.51.100.6:9199'], labels => { extra => 'config' } } ], 'or makes one';
like $x1->render_prometheus, qr/^  - job_name: ups\n    file_sd_configs:/m, 'and the job is scraped';
my $pg = $s->probe_groups;
is_deeply $pg, [ { targets => [ map { "http://$_/" } qw(account.home.test home.test login.home.test metrics.home.test www.home.test) ], labels => { host => 'node-a', node => '10.0.0.11', __param_module => 'http_site' } } ],
    'the probes: every site this node serves, http without TLS; the other node serves none';
is_deeply metrics(fcfg => { probes_extra => ['https://status.example.net/'] })->probe_groups->[-1], { targets => ['https://status.example.net/'], labels => { extra => 'config' } }, 'probes_extra';

# ---- with TLS: the Hearth CA is trusted, the scrapes and probes go https
spew_atomic("$d/tls/node-fullchain.crt", "crt\n"); spew_atomic("$d/tls/node.key", "key\n"); spew_atomic("$d/ca/ca.crt", "-----BEGIN CERTIFICATE-----\nfake\n");
$s = metrics();
is $s->site_scheme, 'https', 'TLS now';
is $s->ca_source, "$d/ca/ca.crt", 'the Hearth CA is known';
is_deeply $s->target_groups->{hearth}[1], { targets => ['10.0.0.11:80'], labels => { host => 'node-a', node => '10.0.0.11', feature => 'notes', app => 'notes', __metrics_path__ => '/_hearth/metrics/notes/' } }, 'TLS changes nothing for a daemon: plain http on :80 by address, no CA to trust';
is_deeply $s->probe_groups->[0]{targets}, [ map { "https://$_/" } qw(account.home.test home.test login.home.test metrics.home.test www.home.test) ], 'the probes over https';
is_deeply $s->probe_groups->[0]{labels}, { host => 'node-a', node => '10.0.0.11' }, 'with the default (TLS-requiring) module';

# ---- the rendered files
my @w = $s->write_server_files;
ok -f "$d/prom/prometheus.yml", 'prometheus.yml written';
my $p = slurp("$d/prom/prometheus.yml");
like $p, qr/^# Managed by hearth \(metrics feature\)/, 'marked as ours';
like $p, qr/^global:\n  scrape_interval: 15s\n  evaluation_interval: 15s\n  external_labels:\n    fleet: 'home\.test'\n/m, '15 s scrapes, the fleet label';
like $p, qr/^alerting:\n  alertmanagers:\n    - path_prefix: \/alertmanager\/\n      static_configs:\n        - targets: \['127\.0\.0\.1:9093'\]/m, 'Alertmanager under its prefix on the loopback';
like $p, qr/^rule_files:\n  - \Q$d\E\/prom\/rules\/\*\.yml\n/m, 'the rules directory';
like $p, qr/^  - job_name: $_(?:    # [a-z, ]+)?\n/m, "a scrape job: $_" for qw(prometheus alertmanager blackbox grafana node postfix dovecot postgres pdns hearth nginx blackbox-http);
like $p, qr/^  - job_name: postfix    # mail\n    file_sd_configs:\n      - files: \['\Q$d\E\/prom\/targets\/postfix\.json'\]\n        refresh_interval: 30s\n/m, 'a job reads its target file';
like $p, qr/^  - job_name: hearth    # login, notes\n    honor_labels: true    # the daemons' own app label stands; the target's names up\{\}\n    file_sd_configs:\n/m, 'the daemons job: honor_labels for the app label the daemons carry themselves, nothing per site';
unlike $p, qr/tls_config|ca_file/, 'no scrape trusts a CA: every exporter is plain http on the fleet plane';
like $p, qr/^  - job_name: pdns    # dns\n    file_sd_configs:.*\n.*\n.*\n    metric_relabel_configs:\n.*\n        regex: 'pdns_auth_\(backend_queries/m, 'PowerDNS counters get their _total';
like $p, qr/job_name: blackbox-http\n    metrics_path: \/probe\n    params:\n      module: \[https_site\]\n.*\n      - files: \['\Q$d\E\/prom\/targets\/blackbox-http\.json'\].*\n.*\n    relabel_configs:.*\n.*__address__\]\n        target_label: __param_target\n.*\n        target_label: instance\n      - target_label: __address__\n        replacement: 127\.0\.0\.1:9115\n/s, 'the probes go through the blackbox exporter';
unlike $p, qr/job_name: ups/, 'no extra job without targets_extra';
is_deeply JSON::PP->new->decode(slurp("$d/prom/targets/node.json")), $s->target_groups->{node}, 'targets/node.json holds the node job';
is_deeply JSON::PP->new->decode(slurp("$d/prom/targets/pdns.json")), [], 'an empty job file is an empty list';
is_deeply JSON::PP->new->decode(slurp("$d/prom/targets/blackbox-http.json")), $s->probe_groups, 'the probe list';
ok -f "$d/prom/rules/$_.yml", "rules/$_.yml copied" for qw(fleet sites hearth);
like slurp("$d/prom/rules/fleet.yml"), qr/^# Managed by hearth.*\n# The plain ones/, 'a copied rule file carries the mark and the original';
my $am = slurp("$d/prom/alertmanager.yml");
like $am, qr/^global:\n  resolve_timeout: 5m\n  smtp_smarthost: 'mail\.home\.test:25'\n  smtp_from: 'hearth\@home\.test'\n  smtp_hello: 'node-a'\n  smtp_require_tls: false/m, "Alertmanager mails through the realm's server, plain, as the monitor";
like $am, qr/^templates:\n  - '\Q$d\E\/prom\/alertmanager\.tmpl'/m, 'with the template';
like $am, qr/^route:\n  receiver: mail\n  group_by: \['alertname', 'host'\]\n  group_wait: 30s\n  group_interval: 5m\n  repeat_interval: 4h\n  routes:\n    - matchers: \['alertname="Watchdog"'\]\n      receiver: 'null'/m, 'group wait 30 s, repeat 4 h, the Watchdog to null';
like $am, qr/^receivers:\n  - name: 'null'\n  - name: mail\n    email_configs:\n      - to: 'hostmaster\@home\.test'\n        send_resolved: true\n        headers:\n          Subject: '\{\{ template "hearth\.subject" \. \}\}'\n        text: '\{\{ template "hearth\.text" \. \}\}'/m, 'one mail receiver, worded by the template';
like slurp("$d/prom/alertmanager.tmpl"), qr/define "hearth\.subject".*define "hearth\.text"/s, 'the template defines both';
spew_atomic("$d/state/metrics-smtp.password", "x\n");
my $ams = metrics(fcfg => { smtp => 'smtp.example.net:587', smtp_user => 'alerts@home.test', smtp_password_file => "$d/state/metrics-smtp.password" })->render_alertmanager;
like $ams, qr/smtp_smarthost: 'smtp\.example\.net:587'\n.*\n.*\n  smtp_auth_username: 'alerts\@home\.test'\n  smtp_auth_password_file: '\Q$d\E\/state\/metrics-smtp\.password'\n  smtp_require_tls: true\n/, 'a server with a password: the user, the file, TLS required';
unlike $ams, qr/^x$/m, 'the password itself is nowhere in the config';
my $bb = slurp("$d/prom/blackbox.yml");
like $bb, qr/^modules:\n  https_site:\n    prober: http\n    timeout: 10s\n    http:\n      method: GET\n      valid_status_codes: \[200, 204, 301, 302, 303, 307, 308, 401, 403, 404\]\n      follow_redirects: false\n      fail_if_not_ssl: true\n      preferred_ip_protocol: ip4\n      tls_config:\n        ca_file: \Q$d\E\/prom\/ca-bundle\.crt    # the system CAs and the Hearth CA/m, 'the https module: served over TLS is up, the bundle trusted';
like $bb, qr/^  http_site:\n    prober: http\n(?:.*\n){4}      follow_redirects: false\n      preferred_ip_protocol: ip4\n/m, 'and the plain one';
# the bundle: the system store first, then the Hearth CA -- a site on Let's Encrypt and one on the Hearth CA verify alike
my $bundle = slurp("$d/prom/ca-bundle.crt");
like $bundle, qr/^# Managed by hearth \(metrics feature\)/, 'the bundle is ours';
like $bundle, qr/system-root-1.*system-root-2.*\n-----BEGIN CERTIFICATE-----\nfake\n/s, 'the system CAs, then the Hearth CA' or diag $bundle;
is index($bundle, slurp("$d/system-ca.crt")), index($bundle, "# the system CA store") + length("# the system CA store ($d/system-ca.crt)\n"), 'the system store copied whole';
ok !-e "$d/prom/ca.crt", 'no copy of the Hearth CA alone';
{   # the old copy of the Hearth CA alone is removed when found; a Hearth CA on a Let's Encrypt node (imported) is in the bundle too
    spew_atomic("$d/prom/ca.crt", "old\n");
    like join("\n", metrics()->write_server_files), qr/^removed \Q$d\E\/prom\/ca\.crt$/m, 'the old ca.crt removed'; ok !-e "$d/prom/ca.crt", 'gone';
    spew_atomic("$d/config.d/certificates.yml", "features:\n  certificates:\n    enabled: true\n    manager: letsencrypt\n");
    is metrics()->ca_source, "$d/ca/ca.crt", 'the Hearth CA counts whatever the manager: the file is here';
    spew_atomic("$d/config.d/certificates.yml", "features:\n  certificates:\n    enabled: true\n");
    # no Hearth CA at all: the bundle is the system store alone, and the prober still has a ca_file
    rename "$d/ca/ca.crt", "$d/ca/ca.crt.away";
    my @c = metrics()->write_server_files;
    like "@c", qr/rewrote \Q$d\E\/prom\/ca-bundle\.crt/, 'the bundle rewritten without it';
    unlike slurp("$d/prom/ca-bundle.crt"), qr/fake/, 'the Hearth CA gone from it'; like slurp("$d/prom/ca-bundle.crt"), qr/system-root-2/, 'the system store stays';
    like slurp("$d/prom/blackbox.yml"), qr/ca_file: \Q$d\E\/prom\/ca-bundle\.crt/, 'the prober still points at the bundle';
    # no system store either: no bundle, no tls_config (the prober falls back to the system roots it finds itself)
    rename "$d/system-ca.crt", "$d/system-ca.crt.away";
    @c = metrics()->write_server_files;
    like "@c", qr/removed \Q$d\E\/prom\/ca-bundle\.crt/, 'no CA anywhere: the bundle goes'; unlike slurp("$d/prom/blackbox.yml"), qr/tls_config/, 'and the prober has no ca_file';
    rename "$d/system-ca.crt.away", "$d/system-ca.crt"; rename "$d/ca/ca.crt.away", "$d/ca/ca.crt";
    metrics()->write_server_files;
    is slurp("$d/prom/ca-bundle.crt"), $bundle, 'the bundle as before';
}
like slurp("$d/etc/prometheus.service.d/hearth-metrics.conf"), qr{^ExecStart=\nExecStart=/usr/bin/prometheus --config\.file=\Q$d\E/prom/prometheus\.yml --storage\.tsdb\.path=\Q$d\E/tsdb --storage\.tsdb\.retention\.time=30d --storage\.tsdb\.retention\.size=4096MB --web\.listen-address=127\.0\.0\.1:9090 --web\.external-url=https://metrics\.home\.test/prometheus/ --web\.route-prefix=/prometheus/\n}m, 'the Prometheus flags';
like slurp("$d/etc/prometheus-alertmanager.service.d/hearth-metrics.conf"), qr{--config\.file=\Q$d\E/prom/alertmanager\.yml .*--web\.listen-address=127\.0\.0\.1:9093 --web\.external-url=https://metrics\.home\.test/alertmanager/ --web\.route-prefix=/alertmanager/ --cluster\.listen-address=\n}m, 'the Alertmanager flags';
like slurp("$d/etc/prometheus-blackbox-exporter.service.d/hearth-metrics.conf"), qr{--config\.file=\Q$d\E/prom/blackbox\.yml --web\.listen-address=127\.0\.0\.1:9115 --log\.level=warn\n}m, 'the prober flags (quiet: the exporter logs every probe step at info)';
my $gf = slurp("$d/etc/grafana-server.service.d/hearth-metrics.conf");
like $gf, qr/^Environment=$_\n/m, "Grafana: $_" for ('GF_SERVER_HTTP_ADDR=127.0.0.1', 'GF_SERVER_ROOT_URL=https://metrics.home.test/', 'GF_AUTH_PROXY_ENABLED=true', 'GF_AUTH_PROXY_HEADER_NAME=X-Remote-User',
    'GF_AUTH_PROXY_WHITELIST=127.0.0.1', 'GF_AUTH_PROXY_AUTO_SIGN_UP=true', 'GF_AUTH_DISABLE_LOGIN_FORM=true', 'GF_AUTH_ANONYMOUS_ENABLED=false', 'GF_AUTH_BASIC_ENABLED=false', 'GF_USERS_AUTO_ASSIGN_ORG_ROLE=Admin',
    'GF_ANALYTICS_REPORTING_ENABLED=false', 'GF_ANALYTICS_CHECK_FOR_UPDATES=false', 'GF_SECURITY_COOKIE_SECURE=true', "GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH=$root/share/metrics/dashboards/fleet-overview.json");
like slurp("$d/grafana/provisioning/datasources/hearth.yaml"), qr/^datasources:\n  - name: Prometheus\n    uid: hearth-prometheus\n    type: prometheus\n    access: proxy\n    url: http:\/\/127\.0\.0\.1:9090\/prometheus\n    isDefault: true\n    editable: false/m, 'the data source the dashboards refer to';
like slurp("$d/grafana/provisioning/dashboards/hearth.yaml"), qr/^providers:\n  - name: hearth\n.*\n    folder: Hearth\n    type: file\n    disableDeletion: true\n.*\n    allowUiUpdates: false\n    options:\n      path: \Q$root\E\/share\/metrics\/dashboards\n/m, 'the dashboards folder, read-only';
like "@cmds", qr/promtool check config \Q$d\E\/prom\/prometheus\.yml/, 'promtool checked the result';
like "@cmds", qr/amtool check-config \Q$d\E\/prom\/alertmanager\.yml/, 'amtool too';
is_deeply [ metrics()->write_server_files ], [], 'written once';
# a rejected configuration is put back
$promtool_bad = 1;
my $before = slurp("$d/prom/prometheus.yml");
my $bad = metrics(fcfg => { retention => '60d', targets_extra => [ { job => 'ups', targets => ['198.51.100.6:9199'] } ] });
eval { $bad->write_server_files };
like $@, qr/promtool rejects the new configuration, the previous files were put back: .*bad/, 'promtool says no: an error';
is slurp("$d/prom/prometheus.yml"), $before, 'and the previous prometheus.yml is back';
$promtool_bad = 0;

# ---- the site
my ($site) = $s->http_sites;
is $site->{name}, 'metrics', 'the site is named metrics';
is $site->{host}, 'metrics', 'under base_domain';
is $site->{proxy}, 'http://127.0.0.1:3000', 'to Grafana';
is $site->{auth}, 1, 'behind the login: a stranger is sent to sign in, as on every app site';
is $site->{role}, 'admin', 'for admins';
like $site->{extra}, qr{location /prometheus/ \{\n        auth_request /_hearth/auth;\n        error_page 401 = \@hearth_signin;\n        proxy_pass http://127\.0\.0\.1:9090;}, 'Prometheus under /prometheus/, behind the same auth, strangers sent to sign in';
like $site->{extra}, qr{location /alertmanager/ \{\n        auth_request /_hearth/auth;\n        error_page 401 = \@hearth_signin;\n        proxy_pass http://127\.0\.0\.1:9093;}, 'Alertmanager under /alertmanager/';
like $site->{extra}, qr{location /api/live/ \{\n        auth_request /_hearth/auth;\n.*Upgrade \$http_upgrade;.*X-Remote-User \$hearth_email;}s, 'Grafana Live as a WebSocket, with the account';
my $web = $s->cli->module('web');
my ($sites, $problems) = $web->sites;
is_deeply $problems, [], 'the web feature takes the site' or diag explain $problems;
my ($ms) = grep { $_->{name} eq 'metrics' } @$sites;
is_deeply $ms->{hosts}, ['metrics.home.test'], 'metrics.home.test';
is $ms->{role}, 'admin', 'with its role';
my $nginx = $web->render($ms);
like $nginx, qr{location = /_hearth/auth \{\n        internal;\n        proxy_pass http://127\.0\.0\.1:8081/whoami\?role=admin;}, 'nginx asks the login for the admin role: 403 to everyone else';
like $nginx, qr{error_page 401 = \@hearth_signin;}, 'a stranger is sent to the sign-in page, not asked for HTTP Basic';
like $nginx, qr{server_name metrics\.home\.test;}, 'the server name';
like $nginx, qr{proxy_set_header X-Remote-User \$hearth_email;}, 'Grafana reads the account from X-Remote-User';
like $nginx, qr{location /prometheus/ \{}, 'the extra locations are in';
is_deeply [ grep { $_->{name} eq 'metrics' } @{ (metrics(fcfg => { server => 0 })->cli->module('web')->sites)[0] } ], [], 'a client brings no site';
# a role that is not a word is refused
{ package BadRole; our @ISA = ('Hearth::Metrics'); sub http_sites { return ({ name => 'metrics', host => 'metrics', proxy => 'http://127.0.0.1:3000', auth => 1, role => 'Admin Role' }) } }
my $br = metrics(); bless $br, 'BadRole';
like join("\n", @{ ($br->cli->module('web')->sites)[1] }), qr/site metrics: role must be a lower-case word/, 'the web feature checks the role name';

# ---- prepare on the server: install, fleet.metrics, the files; reconcile
set_server(1);
%missing = map { $_ => 1 } qw(prometheus prometheus-alertmanager prometheus-blackbox-exporter grafana);
@cmds = ();
$s = metrics();
@ch = $s->prepare;
like join("\n", @ch), qr/installed prometheus prometheus-alertmanager prometheus-blackbox-exporter grafana/, 'the server packages are installed by the module';
like "@cmds", qr/systemctl --no-ask-password mask --runtime -- prometheus\.service prometheus-alertmanager\.service prometheus-blackbox-exporter\.service grafana-server\.service .*apt-get -q -y --no-install-recommends .*install -- prometheus prometheus-alertmanager prometheus-blackbox-exporter grafana .*unmask --runtime -- prometheus\.service/, 'masked before the install so no postinst starts a stock daemon, unmasked after';
like join("\n", @ch), qr/set fleet\.metrics to 10\.0\.0\.11 \(the nodes let this node scrape them\)/, 'fleet.metrics is set to this node';
ok -f "$d/config.d/fleet.yml", 'in the fleet drop-in';
is Hearth::Config->new(conf_path => "$d/hearth.conf")->load->{fleet}{metrics}, '10.0.0.11', 'and the config says so';
is_deeply [ Hearth::Config->new(conf_path => "$d/hearth.conf")->load->{fleet}{nodes}->@* ], [qw(10.0.0.11 10.0.0.12)], 'fleet.nodes untouched';
%missing = ();
is_deeply [ grep { !/^(asked|wrote|rewrote|removed)/ } metrics()->prepare ], [], 'a second prepare installs and sets nothing' or diag explain [ metrics()->prepare ];
# a node without the fleet's apt source: Prometheus and the rest run, Grafana waits, and the doctor says so
$no_grafana = 1; $missing{grafana} = 1;
my $ng = metrics();
is_deeply [ metrics(fcfg => {})->units ], [qw(prometheus.service prometheus-alertmanager.service prometheus-blackbox-exporter.service hearth-metrics-refresh.timer)], 'not installed and not installable: grafana-server.service is not a unit here';
$no_grafana = 0;
is_deeply [ metrics()->units ], [qw(prometheus.service prometheus-alertmanager.service prometheus-blackbox-exporter.service grafana-server.service hearth-metrics-refresh.timer)], 'not installed but installable: the unit is wanted (apply installs and starts it in one run)';
$no_grafana = 1;
is_deeply [ $ng->install_server ], ['grafana is not available from any apt source here (the fleet\'s repository, docs/metrics.md): no dashboards until it is'], 'no candidate for grafana: a note, nothing installed';
unlike "@cmds", qr/apt-get .*install -- grafana/, 'and no apt-get for it';
is_deeply [ $ng->units ], [qw(prometheus.service prometheus-alertmanager.service prometheus-blackbox-exporter.service hearth-metrics-refresh.timer)], 'grafana-server.service is not among the units then';
like join("\n", @{ $ng->check->{notes} }), qr/Grafana is not installed \(it comes from the fleet's apt repository/, 'the doctor notes it';
$no_grafana = 0; %missing = ();
is_deeply metrics()->check->{notes}, [], 'no note about fleet.metrics any more' or diag explain metrics()->check;
$active{$_} = 1 for qw(prometheus.service prometheus-alertmanager.service prometheus-blackbox-exporter.service grafana-server.service);
@cmds = ();
$s = metrics(); $s->{touched} = { 'prometheus-unit' => 1, alertmanager => 1, grafana => 1, blackbox => 1 };
is_deeply [ $s->reconcile ], ['reloaded prometheus-alertmanager.service', 'reloaded prometheus-blackbox-exporter.service', 'restarted grafana-server.service', 'restarted prometheus.service'], 'a flag change restarts, a file change reloads, Grafana only restarts';
like "@cmds", qr/systemctl --no-ask-password reload -- prometheus-alertmanager\.service/, 'through systemctl';
$s = metrics(); $s->{touched} = { prometheus => 1 }; delete $active{'prometheus.service'};
is_deeply [ $s->reconcile ], [], 'a daemon that is not running is not reloaded';
$active{'prometheus.service'} = 1;

# ---- the checks the doctor sees, the status, the verbs (fake HTTP)
@targets = (['node', '10.0.0.11:9100', 'node-a', 'up'], ['node', '10.0.0.12:9100', 'node-b', 'up'], ['postfix', '10.0.0.12:9154', 'node-b', 'up'], ['blackbox-http', 'https://login.home.test/', 'node-a', 'up']);
@alerts = (['Watchdog', 'none', undef, 'Always firing']);
$s = metrics();
$ck = $s->check;
is_deeply $ck->{problems}, [], 'all up: no problem' or diag explain $ck;
is_deeply $ck->{notes}, [], 'and nothing firing';
is $s->status_text, 'server: 4/4 targets up, keeps 30d', 'status text';
is_deeply $s->status_extra, { role => 'server', alerts_firing => 0, url => 'https://metrics.home.test/' }, 'status extra for the fleet';
@targets[2] = ['postfix', '10.0.0.12:9154', 'node-b', 'down', 'connection refused'];
push @targets, ['dovecot', '10.0.0.12:9166', 'node-b', 'unknown'];        # new in the list: Prometheus has not scraped it yet
@alerts = (['Watchdog', 'none', undef, 'Always firing'], ['HostDown', 'critical', 'node-c', 'node-c is not answering (node exporter down for 10 minutes)']);
$s = metrics();
$ck = $s->check;
is_deeply $ck->{problems}, ['target down: postfix 10.0.0.12:9154 (node-b): connection refused'], 'a down target is a problem naming job and instance';
is_deeply $ck->{notes}, ['1 target waiting for the first scrape', '1 alert firing (hearth metrics alerts)'], 'the firing alert is a note (the Watchdog is not counted); so is a target not scraped yet';
is $s->status_text, 'server: 3/5 targets up, 1 alert firing, keeps 30d', 'status text with trouble';
$rule_groups = 0; $am_config = 'receivers: []';
like join("\n", @{ metrics()->check->{problems} }), qr/no alert rules are loaded.*\n.*Alertmanager has no mail receiver/, 'no rules, no receiver: problems';
$rule_groups = 3; $am_config = "email_configs:\n";
$down{grafana} = 1;
like join("\n", @{ metrics()->check->{problems} }), qr/grafana is running but not answering on 127\.0\.0\.1:3000/, 'Grafana silent: a problem';
$age{'grafana-server.service'} = 10;
like join("\n", @{ metrics()->check->{notes} }), qr/grafana is running but not answering on 127\.0\.0\.1:3000 \(started just now\)/, 'unless it just started: a note';
delete $age{'grafana-server.service'}; delete $down{grafana};
($rc, $out) = run_verb($s, 'status');
is $rc, 1, 'metrics status exits 1 with a target down';
like $out, qr/^metrics: server at https:\/\/metrics\.home\.test\/\n  prometheus:   answering \(2\.53\.5\)\n  alertmanager: answering \(0\.28\.1\)\n  blackbox:     answering\n  grafana:      answering \(13\.3\.1\)\n  retention:    30d, 512 MB on disk\n  alerts to:    hostmaster\@home\.test through mail\.home\.test:25\n  rules:        3 groups loaded, the Watchdog reaches Alertmanager\n  targets:\n    blackbox-http    1\/1 up\n    dovecot          0\/1 up\n    node             2\/2 up\n    postfix          0\/1 up\n    down: postfix 10\.0\.0\.12:9154 -- connection refused\n    1 waiting for the first scrape\n  alerts:       1 firing \(hearth metrics alerts\)\n/, 'the status page';
($rc, $out) = run_verb($s, 'alerts');
is $rc, 1, 'alerts exits 1 when one fires';
like $out, qr/^ALERT     SEVERITY  WHERE   SINCE             SUMMARY\nHostDown  critical  node-c  2026-12-12 10:00  node-c is not answering/, 'the alerts table, the Watchdog left out';
# two or more alerts: the sort block runs (it did not with one), and once died on a lexical $a hiding sort's own
@alerts = (['Watchdog', 'none', undef, 'Always firing'], ['RootDiskFilling', 'warning', 'node-b', 'root past 85 %'], ['HostDown', 'critical', 'node-c', 'node-c is not answering'], ['PublicVhostDown', 'critical', 'node-a', 'https://x.home.test/ has failed its https probe']);
($rc, $out) = run_verb(metrics(), 'alerts');
like $out, qr/\nHostDown\s.*\nPublicVhostDown\s.*\nRootDiskFilling\s/, 'three alerts firing: listed by name, none lost';
is_deeply [ grep { /alert/ } @{ metrics()->check->{notes} } ], ['3 alerts firing (hearth metrics alerts)'], 'and counted by the doctor';
@alerts = (['Watchdog', 'none', undef, 'Always firing']);
($rc, $out) = run_verb(metrics(), 'alerts');
is $rc, 0, 'nothing firing: exit 0';
like $out, qr/^no alerts firing \(the Watchdog is: the pipeline lives\)\n/, 'and says the pipeline lives';
@alerts = ();
like((run_verb(metrics(), 'alerts'))[1], qr/no Watchdog: Prometheus is not reaching Alertmanager/, 'no Watchdog either: says so');
push @targets, ['hearth', '10.0.0.11:80', 'node-a', 'up', '', 'login'], ['hearth', '10.0.0.11:80', 'node-a', 'down', 'server returned HTTP status 403 Forbidden', 'notes'];
($rc, $out) = run_verb(metrics(), 'targets');
is $rc, 1, 'targets exits 1 with one down';
like $out, qr/^JOB\s+TARGET\s+HOST\s+FEATURE\s+STATE\n/, 'the targets table';
like $out, qr/^hearth\s+10\.0\.0\.11:80\/_hearth\/metrics\/login\/\s+node-a\s+login\s+up\n/m, 'a daemon\'s row: the address and the path fetched there';
like $out, qr/^hearth\s+10\.0\.0\.11:80\/_hearth\/metrics\/notes\/\s+node-a\s+notes\s+DOWN: server returned HTTP status 403 Forbidden\n/m, 'another daemon of the same node, same instance: its own state (the app tells them apart)';
like join("\n", @{ metrics()->check->{problems} }), qr/^target down: hearth 10\.0\.0\.11:80 notes \(node-a\): server returned HTTP status 403 Forbidden$/m, 'the doctor names the app';
# a restart met by one scrape (CI run 53003126039: search's daemon, seconds after an apply): up at the scrape before, a note
@up_recently = (['hearth', '10.0.0.11:80', 'notes']);
$ck = metrics()->check;
unlike join("\n", @{ $ck->{problems} }), qr/notes/, 'down at the last scrape only (up the scrape before): no problem';
like join("\n", @{ $ck->{notes} }), qr/^target down at its last scrape only \(up at the one before; a restart\?\): hearth 10\.0\.0\.11:80 notes \(node-a\): server returned HTTP status 403 Forbidden$/m, 'but a note naming it';
like join("\n", @{ $ck->{problems} }), qr/^target down: postfix 10\.0\.0\.12:9154 \(node-b\): connection refused$/m, 'another target down at both scrapes stays a problem';
@up_recently = (['hearth', '10.0.0.11:80', 'login']);
like join("\n", @{ metrics()->check->{problems} }), qr/^target down: hearth 10\.0\.0\.11:80 notes \(node-a\)/m, 'the same instance up for another app does not excuse this one';
@up_recently = ();
# a flapping target (a crash loop, a port answering every other scrape) is a problem, never the blip note (the review of
# 2026-12-31, S6): the blip query asks for up at the two scrapes before AND at most one miss in six -- a target down every
# other scrape is not in its answer -- and a target up now that changed FLAP_CHANGES times in 15 minutes is a problem
like Hearth::Metrics::BLIP_QUERY(), qr/min_over_time\(up\[35s\] offset 15s\) == 1/, 'the blip: up at the two scrapes before the last';
like Hearth::Metrics::BLIP_QUERY(), qr/count_over_time\(up\[95s\]\) - sum_over_time\(up\[95s\]\)\) <= 1/, 'and at most one miss of the last six';
like join("\n", @{ metrics()->check->{problems} }), qr/^target down: hearth 10\.0\.0\.11:80 notes \(node-a\)/m, 'down now and not a blip (flapping: not in the blip answer): a problem';
@flapping = (['hearth', '10.0.0.11:80', 'login', 8]);
$ck = metrics()->check;
like join("\n", @{ $ck->{problems} }), qr/^target flapping: up and down 8 times in 15 minutes: hearth 10\.0\.0\.11:80 login \(node-a\)/m, 'up now but flapping: a problem';
@flapping = (['hearth', '10.0.0.11:80', 'login', 4]);
unlike join("\n", @{ metrics()->check->{problems} }), qr/flapping/, 'four changes (two restarts by an apply): not flapping';
@flapping = ();
my $jm = metrics(); $jm->{cli}{opt}{json} = 1; my ($jrc, $jout) = run_verb($jm, 'targets');
my ($jrow) = grep { $_->{job} eq 'hearth' && ($_->{app} // '') eq 'notes' } @{ JSON::PP->new->decode($jout)->{targets} };
is_deeply $jrow, { job => 'hearth', target => '10.0.0.11:80/_hearth/metrics/notes/', instance => '10.0.0.11:80', app => 'notes', path => '/_hearth/metrics/notes/', host => 'node-a', feature => 'notes', state => 'DOWN: server returned HTTP status 403 Forbidden' }, '--json: instance, app and path apart';
pop @targets; pop @targets;
($rc, $out) = run_verb($s, 'targets');
like $out, qr/^hearth\s+10\.0\.0\.11:80\/_hearth\/metrics\/notes\/\s+node-a\s+notes\s+not scraped yet\n/m, 'a target Prometheus has not seen yet';
like $out, qr/^node\s+10\.0\.0\.11:9100\s+node-a\s+metrics\s+up\n/m, 'one that is up';
like $out, qr/^postfix\s+10\.0\.0\.12:9154\s+node-b\s+mail\s+DOWN: connection refused\n/m, 'one that is down';
like $out, qr/^dovecot\s+10\.0\.0\.12:9166\s+node-b\s+mail\s+waiting for the first scrape\n/m, 'one Prometheus knows but has not scraped';
like $out, qr/^blackbox-http\s+https:\/\/login\.home\.test\/\s+node-a\s+probe\s+up\n/m, 'a probe';
%answers = ('10.0.0.12' => node_answer(hostname => 'node-b', features => [qw(metrics mail db dns certificates)]));
($rc, $out) = run_verb(metrics(), 'targets', '--refresh');
like $out, qr/^new answers from 10\.0\.0\.12\n  rewrote .*\/targets\/pdns\.json\n/, '--refresh asks the nodes and rewrites what changed';
is_deeply JSON::PP->new->decode(slurp("$d/prom/targets/pdns.json")), [ { targets => ['10.0.0.12:8081'], labels => { host => 'node-b', node => '10.0.0.12', feature => 'dns' } } ], 'dns enabled on node-b: a pdns target';
($rc, $out) = run_verb(metrics(), 'targets', '--refresh', '--quiet');
is $out, '', '--quiet with nothing changed says nothing';
($rc, $out) = run_verb($s, 'url');
is $out, "https://metrics.home.test/\nhttps://metrics.home.test/prometheus/\nhttps://metrics.home.test/alertmanager/\n", 'the URLs';
($rc, $out) = run_verb($s, 'test');
is $rc, 0, 'a test alert is sent';
is $posted[0][0]{labels}{alertname}, 'HearthTestAlert', 'to Alertmanager';
is $posted[0][0]{labels}{host}, 'node-a', 'naming this node';
like $out, qr/^sent HearthTestAlert to Alertmanager: a mail to hostmaster\@home\.test through mail\.home\.test:25 within a minute/, 'and says so';
@cmds = ();
($rc, $out) = run_verb(metrics(fcfg => { retention => '60d', targets_extra => [ { job => 'ups', targets => ['198.51.100.6:9199'] } ] }), 'reload');
like $out, qr/rewrote .*prom\/prometheus\.yml\n.*wrote .*targets\/ups\.json\n.*rewrote .*prometheus\.service\.d\/hearth-metrics\.conf\n.*reloaded prometheus\.service\n.*prometheus\.service needs a restart for its new flags \(hearth apply\)/s, 'reload rewrites what the config changed, reloads, and says what waits for apply';
unlike "@cmds", qr/restart/, 'reload never restarts';
($rc, $out) = run_verb(metrics(fcfg => { retention => '60d', targets_extra => [ { job => 'ups', targets => ['198.51.100.6:9199'] } ] }), 'reload');
like $out, qr/^nothing to change/, 'twice: nothing';
run_verb(metrics(), 'reload');
($rc, $out, $x) = run_verb($s, 'bogus');
like $x, qr/unknown verb 'bogus'/, 'an unknown verb';
ok((grep { $_->{read} } $s->verbs) == 4, 'four read-only verbs for the MCP side');

# ---- forget, data, backup
set_server(1);
mkdir "$d/tsdb"; mkdir "$d/grafana-data";
$s = metrics();
is_deeply [ $s->backup_paths ], ["$d/grafana-data"], "the backup takes Grafana's database, not the TSDB";
is_deeply [ map { $_->{path} } $s->data ], ["$d/tsdb", "$d/grafana-data", "$d/textfile"], 'the data forget keeps without --data';
my @gone = $s->forget;
ok !-e "$d/prom/prometheus.yml" && !-e "$d/prom/targets" && !-e "$d/prom/rules" && !-d "$d/prom", 'forget: the Prometheus directory is gone';
ok !-e "$d/etc/prometheus.service.d/hearth-metrics.conf" && !-e "$d/etc/grafana-server.service.d/hearth-metrics.conf" && !-e "$d/etc/prometheus-node-exporter.service.d/hearth-metrics.conf", 'the drop-ins are gone';
ok !-e "$d/grafana/provisioning/datasources/hearth.yaml", 'the provisioning too';
ok !-e "$d/state/fleet.json", 'and the nodes\' answers';
ok -d "$d/tsdb" && -d "$d/textfile", 'the data stays';
like join("\n", @gone), qr/removed .*prometheus\.yml/, 'reported';
is_deeply [ metrics()->forget ], [], 'nothing twice';

# ---- what ships: rules, template, dashboards
for my $f (qw(fleet sites hearth)) {
    my $y = YAML::XS::Load(slurp("$root/share/metrics/rules/$f.yml"));
    ok ref $y->{groups} eq 'ARRAY' && @{ $y->{groups} }, "rules/$f.yml parses with groups";
    for my $r (map { @{ $_->{rules} } } @{ $y->{groups} }) { ok defined $r->{alert} && defined $r->{expr} && ($r->{alert} eq 'Watchdog' || defined $r->{for}) && defined $r->{annotations}{summary}, "rule $r->{alert}: alert, expr, for, summary" }
}
my %alerts = map { $_->{alert} => 1 } map { @{ $_->{rules} } } map { @{ YAML::XS::Load(slurp("$root/share/metrics/rules/$_.yml"))->{groups} } } qw(fleet sites hearth);
is_deeply [ sort keys %alerts ], [qw(ApiSignInThrottles ApiTokenRefusals ChatCleanupStalled ChatLimitsBiting ChatLiveConnectionDown DNSDuplicateRecords DatabaseConnectionsNearLimit DatabaseDown DomainDelegationWrong DomainExpiresSoon DomainRegistrationNotInGoodStanding ExporterDown ExporterFlapping FleetFeatureNotWell FleetNodeUnreachable HearthBackupStale HearthCertBundleExpiring HearthCertDomainSetAside HearthCertNodeStale HearthDoctorUnhealthy HearthMailboxNearlyFull HearthMailboxOverQuota HearthMonitorSilent HearthVersionSkew HostDown MailQueueBacklog PublicCertExpiringSoon PublicProbeExporterDown PublicProbesMissing PublicVhostDown RootDiskFilling RootDiskFillsSoon RootDiskGrowingFast Watchdog)], 'the rule set';
opendir my $dh, "$root/share/metrics/dashboards" or die;
my @dash = sort grep { /\.json$/ } readdir $dh;
closedir $dh;
is_deeply \@dash, [qw(badips.json certificates.json daemons.json db-overview.json dns-overview.json fleet-host-health.json fleet-overview.json mail-flow.json web-nginx.json)], 'the nine dashboards';
for my $f (@dash) {
    my $text = slurp("$root/share/metrics/dashboards/$f");
    my $j = eval { JSON::PP->new->decode($text) };
    ok $j, "$f parses";
    is $j->{uid}, 'hearth-' . ($f =~ s/\.json$//r), "$f: its uid";
    ok !$j->{editable}, "$f: not editable";
    my (%types, %ds, $n);
    my $walk; $walk = sub ($ps) { for my $x (@$ps) { $types{ $x->{type} }++; $n++ unless $x->{type} eq 'row'; $ds{ $x->{datasource}{uid} // '?' }++ if ref $x->{datasource}; $ds{ $_->{datasource}{uid} // '?' }++ for grep { ref $_->{datasource} } @{ $x->{targets} // [] }; $walk->($x->{panels}) if $x->{panels} } };
    $walk->($j->{panels});
    ok $n >= 5, "$f: $n panels";
    is_deeply [ sort grep { $_ ne 'row' } keys %types ], [ grep { $types{$_} } qw(stat state-timeline table timeseries) ], "$f: only Grafana's built-in stat, timeseries, table and state-timeline panels";
    is_deeply [ keys %ds ], ['hearth-prometheus'], "$f: every query on the hearth-prometheus data source";
    unlike $text, qr/homelab|mailmasker|silverlinings|prod-|10\.50\.|forge\.name|\bservice\b/i, "$f: no literal of the old fleet";
}
like slurp("$root/share/metrics/dashboards/daemons.json"), qr/hearth_http_requests_total\{status_class=\\"5xx\\"\}/, 'the daemons dashboard uses the contract\'s metric names';
my $fo = JSON::PP->new->decode(slurp("$root/share/metrics/dashboards/fleet-overview.json"));
is $fo->{title}, 'Fleet overview', 'the fleet overview dashboard (the home dashboard)';
my ($matrix) = grep { $_->{type} eq 'table' } @{ $fo->{panels} };
is $matrix->{transformations}[0]{id}, 'groupingToMatrix', 'the grid: a node x feature matrix'; is $matrix->{transformations}[0]{options}{rowField}, 'fleet_feature'; is $matrix->{transformations}[0]{options}{columnField}, 'hostname';
like $matrix->{targets}[0]{expr}, qr/^max by \(hostname, fleet_feature\) \(hearth_fleet_feature_state\)$/, 'from hearth_fleet_feature_state (fleet.prom)';
is_deeply [ map { $matrix->{fieldConfig}{defaults}{mappings}[0]{options}{$_}{text} } 0 .. 3 ], [qw(off ok problem down)], 'the four states as words'; is $matrix->{fieldConfig}{defaults}{mappings}[0]{options}{1}{color}, 'green'; is $matrix->{fieldConfig}{defaults}{mappings}[0]{options}{3}{color}, 'dark-red';
ok((grep { $_->{type} eq 'state-timeline' && $_->{targets}[0]{expr} =~ /hearth_fleet_node_up/ } @{ $fo->{panels} }), 'nodes up over time, from hearth_fleet_node_up');
like slurp("$root/share/metrics/dashboards/dns-overview.json"), qr/pdns_auth_udp_queries_total/, 'the DNS dashboard uses the renamed PowerDNS counters';

done_testing;
