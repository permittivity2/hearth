# The db feature's Patroni manager (Hearth::DB::Cluster): the config's problems, what a member gets on disk
# (etcd's environment, Patroni's YAML in Debian's layout, the drop-ins, the masks, the secrets), the stock
# `main` cluster out of the way, leader-only provisioning, the REST views (status, doctor, the fleet
# screen's cluster), the vip hook, the firewall ports, forget -- all with a fake runner and a fake REST --
# and THE POOL-OF-ONE INVARIANT: manager systemd (the default) writes exactly what it wrote before any of
# this existed.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use JSON::PP ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Features;
use Hearth::Systemd;
use Hearth::Node;
use Hearth::State;
use Hearth::Apply;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::DB;
use Hearth::DB::Cluster;
use Hearth::VIP;

my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state secrets schema proc pgetc pglib pgdata patroni pgcommon default etcd-data);
chmod 0700, "$d/secrets";
mkdir "$d/proc/sys"; mkdir "$d/proc/sys/kernel"; spew_atomic("$d/proc/sys/kernel/hostname", "db1\n");
$ENV{HEARTH_SECRETS_DIR}  = "$d/secrets";
$ENV{HEARTH_SCHEMA_DIR}   = "$d/schema";
$ENV{HEARTH_PG_ETC}       = "$d/pgetc";
$ENV{HEARTH_PG_LIB}       = "$d/pglib";
$ENV{HEARTH_PG_DATA}      = "$d/pgdata";
$ENV{HEARTH_PATRONI_ETC}  = "$d/patroni";
$ENV{HEARTH_PGCOMMON_ETC} = "$d/pgcommon";
$ENV{HEARTH_ETCD_DEFAULT} = "$d/default/etcd";
$ENV{HEARTH_ETCD_DATA}    = "$d/etcd-data/hearth";
$ENV{HEARTH_SYSTEMD_ETC}  = "$d/etc";
$ENV{HEARTH_ETC}          = "$d/hearth-etc";
$ENV{HEARTH_VIP_DIR}      = "$d/vip";
$ENV{HEARTH_KEEPALIVED_CONF} = "$d/keepalived.conf";   # the vip feature renders for cluster.vip during the apply below
$ENV{HEARTH_TEXTFILE_DIR} = "$d/textfile";             # never made: the doctor's db.prom goes nowhere here
spew_atomic("$d/features/db.yml", slurp("$FindBin::Bin/../features/db.yml"));
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
mkdir "$d/schema/demo"; spew_atomic("$d/schema/demo/001_init.sql", "CREATE TABLE demo_things (id serial PRIMARY KEY);\n");

# ---- the fakes: commands, the REST API, a database handle
my (@cmds, %masked, %active, %have, @patronictl, %patronictl);
my %survey = (max => 200, rows => '');           # what this member's postgres answers the doctor's connection survey
my %ip = (out => "2: eth0    inet 198.51.100.11/22 brd 198.51.103.255 scope global eth0\\       valid_lft forever preferred_lft forever\n"
               . "3: eth1    inet 203.0.113.11/24 brd 203.0.113.255 scope global eth1\\       valid_lft forever preferred_lft forever\n");
my $lsclusters = '';
my ($active_since, $journal, $su_answers) = (0, '', 1);   # systemd's monotonic stamp of the patroni unit (us), Patroni's journal, does the superuser open the socket
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, { argv => [@cmd], stdin => $opt->{stdin}, pgpassword => $ENV{PGPASSWORD} };
    return (0, $ip{out}, '') if $cmd[0] eq 'ip';
    return (0, $lsclusters, '') if $cmd[0] eq 'pg_lsclusters';
    return (0, $journal, '') if $cmd[0] eq 'journalctl';
    return (0, "Package: postgresql\nDepends: postgresql-18, debconf (>= 0.5) | debconf-2.0\n", '') if $cmd[0] eq 'apt-cache';
    if ($cmd[0] eq 'systemctl') {
        if (grep { $_ eq 'ActiveEnterTimestampMonotonic' } @cmd) { return (0, "$active_since\n", '') }
        if (grep { $_ eq 'show' } @cmd) { my $u = $cmd[-1]; return (0, "LoadState=" . ($masked{$u} ? 'masked' : 'loaded') . "\nActiveState=" . ($active{$u} // 'inactive') . "\nSubState=dead\nUnitFileState=\nFragmentPath=/usr/lib/systemd/system/$u\n", '') }
        if (grep { $_ eq 'mask' } @cmd)   { $masked{$_} = 1 for grep { /\.service$/ } @cmd; return (0, '', '') }
        if (grep { $_ eq 'unmask' } @cmd) { delete $masked{$_} for grep { /\.service$/ } @cmd; return (0, '', '') }
        if (grep { $_ eq 'is-active' } @cmd) { return ((($active{ $cmd[-1] } // '') eq 'active' ? 0 : 3), '', '') }
        return (0, '', '');
    }
    return (0, '', '') if $cmd[0] eq 'pg_dropcluster';
    if ($cmd[0] eq 'patronictl') { push @patronictl, [@cmd]; return ($patronictl{rc} // 0, $patronictl{out} // '', $patronictl{err} // '') }
    if ($cmd[0] eq 'runuser') {
        my $q = $cmd[-1] // '';
        return (0, ($su_answers ? "1\n" : ''), '') if $q eq 'SELECT 1';
        return (0, "$survey{max}|3\n", '') if $q =~ /current_setting\('max_connections'\)/;
        return (0, $survey{rows}, '') if $q =~ /FROM pg_stat_activity/;
        return (0, "$have{role}|$have{db}|" . ($have{reads} // 0) . "\n", '') if $q =~ /SELECT \(SELECT count\(\*\) FROM pg_roles/;
        return (0, ($have{prometheus} ? "1\n" : "0\n"), '') if $q =~ /rolname = 'prometheus'/;
        $have{role} = 1 if ($opt->{stdin} // '') =~ /CREATE ROLE hearth/;
        $have{reads} = 1 if ($opt->{stdin} // '') =~ /GRANT pg_read_all_data TO hearth/;
        $have{db}   = 1 if ($opt->{stdin} // '') =~ /CREATE DATABASE hearth/;
        $have{prometheus} = 1 if ($opt->{stdin} // '') =~ /CREATE ROLE prometheus/;
        return (0, '', '');
    }
    return (1, '', 'no packages found') if $cmd[0] eq 'dpkg-query';
    return (0, '', '');
};
my %rest;                                        # "port path" -> { status, content } (a hash is encoded)
my $http = sub ($port, $path) {
    my $r = $rest{"$port $path"} // return { status => 599, content => '' };
    return { status => $r->{status} // 200, content => ref $r->{content} ? JSON::PP->new->encode($r->{content}) : ($r->{content} // '') };
};
sub rest_leader () {
    %rest = ('2379 /health' => { content => { health => 'true' } }, '8008 /leader' => { content => { role => 'primary' } },
             '8008 /config' => { content => { ttl => 30, loop_wait => 10, postgresql => { use_pg_rewind => JSON::PP::true, use_slots => JSON::PP::true, parameters => { max_connections => 200 } } } },   # a cluster Hearth bootstrapped
             '8008 /patroni' => { content => { state => 'running', role => 'primary', timeline => 2, patroni => { name => 'db1', scope => '18-main' } } },
             '8008 /cluster' => { content => { scope => '18-main', members => [ { name => 'db1', host => '203.0.113.11', port => 5432, role => 'leader', state => 'running', timeline => 2 },
                                                                                { name => 'db2', host => '203.0.113.12', port => 5432, role => 'replica', state => 'streaming', timeline => 2, lag => 0 },
                                                                                { name => 'db3', host => '203.0.113.13', port => 5432, role => 'replica', state => 'streaming', timeline => 2, lag => 1024 } ] } });
}
sub rest_replica ($lag = 0) {
    rest_leader();
    $rest{'8008 /leader'} = { status => 503, content => { role => 'replica' } };
    $rest{'8008 /patroni'} = { content => { state => 'running', role => 'replica', timeline => 2, patroni => { name => 'db1', scope => '18-main' } } };
    $rest{'8008 /cluster'}{content}{members} = [ { name => 'db2', host => '203.0.113.12', role => 'leader', state => 'running', timeline => 2 }, { name => 'db1', host => '203.0.113.11', role => 'replica', state => 'streaming', timeline => 2, lag => $lag } ];
}
{
    package FakeDBH;
    sub new { bless { rows => [], sql => [] }, shift }
    sub do ($self, $sql, $attr = undef, @bind) { push @{ $self->{sql} }, $sql; push @{ $self->{pending} }, { module => $bind[0], version => $bind[1], name => $bind[2] } if $sql =~ /^INSERT INTO schema_migrations/; 1 }
    sub selectall_arrayref ($self, $sql, $attr, @bind) { return [ grep { $_->{module} eq $bind[0] } @{ $self->{rows} } ] }
    sub selectrow_array ($self, $sql, $attr = undef, @bind) {
        return scalar(grep { $_->{module} eq $bind[0] && $_->{version} == $bind[1] } @{ $self->{rows} }) if $sql =~ /^SELECT count\(\*\) FROM schema_migrations/;   # the re-read under the migration lock
        return ('PostgreSQL 18.1 on x86_64');
    }
    sub begin_work ($self) { $self->{pending} = [] }
    sub commit ($self) { push @{ $self->{rows} }, @{ delete $self->{pending} // [] } }
    sub rollback ($self) { delete $self->{pending} }
}
my $fake = FakeDBH->new;
my @connects;
my $connect = sub ($cfg) { push @connects, $cfg->{database}; return $fake };

require Hearth::CLI;
my $out = '';
sub cli_stub ($cfg) {
    open my $fh, '>', \$out or die;
    return bless { out => $fh, err => \*STDERR, opt => {}, config => $cfg,
                   systemd => Hearth::Systemd->new(runner => $runner, etc_dir => "$d/etc"),
                   state => Hearth::State->new(path => "$d/state/state.yml"),
                   node => Hearth::Node->new(runner => $runner, proc => "$d/proc") }, 'Hearth::CLI';
}
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my %cluster = (name => 'main', vip => '203.0.113.30', members => [ '203.0.113.11', '203.0.113.12', '203.0.113.13' ]);
sub mod (%f) {
    my $c = Hearth::Config->new(conf_path => "$d/hearth.conf");
    return Hearth::DB->new(cli => cli_stub($c), name => 'db', config => $c, fcfg => { enabled => 1, manager => 'patroni', cluster => { %cluster }, %f }, runner => $runner, connect => $connect, http => $http);
}
sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }
sub problems ($m) { return join "\n", @{ $m->check->{problems} } }
sub notes    ($m) { return join "\n", @{ $m->check->{notes} } }

# ---- the config: check()
rest_leader();
{
    my $sys = Hearth::DB->new(cli => cli_stub($cfg), name => 'db', config => $cfg, fcfg => { enabled => 1, cluster => { %cluster } }, runner => $runner, http => $http);
    like problems($sys), qr/features\.db\.cluster is set but the manager is systemd/, 'a cluster block under manager systemd is a problem';
    like problems(mod(cluster => undef)), qr/manager patroni needs features\.db\.cluster/, 'patroni without a cluster block';
    like problems(mod(cluster => { %cluster, name => 'Main-DB' })), qr/cluster\.name 'Main-DB' must be a short lower-case word/, 'the name';
    like problems(mod(cluster => { %cluster, members => [ '203.0.113.11', 'nope' ] })), qr/'nope' is not an IPv4 address/, 'a member address';
    like problems(mod(cluster => { %cluster, members => [ ('203.0.113.11') x 2 ] })), qr/lists 203\.0\.113\.11 twice/, 'a member twice';
    like problems(mod(cluster => { %cluster, members => [ map { "203.0.113.$_" } 11 .. 18 ] })), qr/more than 7 members/, 'too many';
    like problems(mod(cluster => { %cluster, members => [ '203.0.113.12', '203.0.113.13' ] })), qr/none of this node's addresses \(198\.51\.100\.11, 203\.0\.113\.11\) is in cluster\.members/, 'this node must be a member';
    like problems(mod(cluster => { %cluster, vip => 'x' })), qr/cluster\.vip 'x' is not an IPv4 address/, 'the vip';
    like problems(mod(cluster => { %cluster, vip => '203.0.113.12' })), qr/cluster\.vip 203\.0\.113\.12 is a member's address/, 'the vip is not a member';
    like notes(mod(cluster => { %cluster, vip => undef })), qr/cluster\.vip is not set/, 'no vip: a note';
    like notes(mod(cluster => { %cluster, members => ['203.0.113.11'] })), qr/names one member: a cluster of one/, 'one member: a note';
    like notes(mod(cluster => { %cluster, members => [ '203.0.113.11', '203.0.113.12' ] })), qr/names two members: etcd needs both up/, 'two members: a note';
    is Hearth::VIP::of(mod()), '203.0.113.30', 'Hearth::VIP reads the db vip from the cluster block';
}

# ---- the units, the vip hook, the firewall
{
    my $m = mod();
    is_deeply [ $m->units ], [ 'etcd.service', 'patroni@18-main.service' ], 'the units: etcd and patroni@<ver>-<name> (no server installed: the version from apt, before the install)';
    ok((grep { "@{ $_->{argv} }" eq 'apt-cache show postgresql' } @cmds), 'apt was asked which postgresql it would bring');
    mkdir "$d/pglib/18"; mkdir "$d/pglib/18/bin"; spew_atomic("$d/pglib/18/bin/postgres", "#!/bin/sh\n", 0755);
    is Hearth::DB::Cluster::pg_version(mod()), 18, 'installed: the version from /usr/lib/postgresql';
    is_deeply [ mod()->units_nowait ], [ 'etcd.service', 'patroni@18-main.service' ], 'both are started without waiting (etcd needs the other members; patroni is ordered after it)';
    is_deeply mod()->vip_track, { script => '/usr/bin/curl -sf -o /dev/null http://127.0.0.1:8008/leader', interval => 2, fall => 2, rise => 2, weight => 0, preempt => 1 }, 'the vip track script: Patroni\'s /leader by absolute path (keepalived runs it as root); weight 0: only a leader is ever eligible for the vip';
    is_deeply [ mod()->firewall_ports ], [ { port => 5432, proto => 'tcp', from => ['203.0.113.0/24'] },
                                           map { { port => $_, proto => 'tcp', from => [ '203.0.113.11/32', '203.0.113.12/32', '203.0.113.13/32' ] } } 2379, 2380, 8008 ], 'the firewall: postgres from the fleet network, etcd and the REST API from the members';
    is_deeply [ mod(allow => ['198.51.100.0/22'])->firewall_ports ]->[0]{from}, [ '203.0.113.0/24', '198.51.100.0/22' ], 'plus the allow list';
    is Hearth::DB::Cluster::net_of('203.0.113.77', 22), '203.0.112.0/22', 'net_of';
}

# ---- pre_install: the postgresql package must not make a main cluster
{
    my $m = mod();
    is_deeply [ $m->pre_install('patroni', 'etcd-server') ], [], 'no postgresql among the missing: nothing';
    my @c = $m->pre_install('postgresql', 'patroni');
    like "@c", qr/told postgresql-common not to create a main cluster/, 'postgresql coming: the createcluster.d file';
    is slurp("$d/pgcommon/createcluster.d/hearth.conf"), "# Managed by hearth (db feature, manager patroni) -- do not edit.\n# Patroni creates the cluster; the postgresql package must not make a main cluster of its own.\ncreate_main_cluster = false\n", 'its content';
    is_deeply [ $m->pre_install('postgresql') ], [], 'again: nothing';
}

# ---- prepare: everything a member needs on disk
{
    @cmds = ();
    my $m = mod();
    my @c = $m->prepare;
    like "@c", qr/wrote \Q$d\E\/secrets\/db\.superuser\.password \(the superuser's; every member needs the same: hearth export \| hearth import\)/, 'the superuser secret';
    like "@c", qr/wrote \Q$d\E\/secrets\/db\.replication\.password/, 'the replication secret';
    for my $s (qw(db.superuser.password db.replication.password)) {
        is((stat "$d/secrets/$s")[2] & 0777, 0600, "$s is 0600");
        like slurp("$d/secrets/$s"), qr/^[A-Za-z0-9]{32}\n$/, "$s is 32 random characters";
    }
    like "@c", qr/made \Q$d\E\/etcd-data\/hearth \(etcd's data, owned by etcd\)/, 'etcd\'s data directory';
    like "@c", qr/wrote \Q$d\E\/default\/etcd \(etcd's configuration\)/, 'etcd\'s environment';
    my $env = slurp("$d/default/etcd");
    like $env, qr/^# Managed by hearth \(db feature, cluster main\)/, 'etcd env: the header';
    like $env, qr/^ETCD_NAME=203\.0\.113\.11$/m, 'etcd env: named by its address';
    like $env, qr/^ETCD_DATA_DIR=\Q$d\E\/etcd-data\/hearth$/m, 'etcd env: the data dir';
    like $env, qr/^ETCD_LISTEN_PEER_URLS=http:\/\/203\.0\.113\.11:2380$/m, 'etcd env: peers on the fleet address';
    like $env, qr/^ETCD_LISTEN_CLIENT_URLS=http:\/\/203\.0\.113\.11:2379,http:\/\/127\.0\.0\.1:2379$/m, 'etcd env: clients on the fleet address and the loopback';
    like $env, qr/^ETCD_ADVERTISE_CLIENT_URLS=http:\/\/203\.0\.113\.11:2379$/m, 'etcd env: advertises the fleet address';
    like $env, qr/^ETCD_INITIAL_CLUSTER=203\.0\.113\.11=http:\/\/203\.0\.113\.11:2380,203\.0\.113\.12=http:\/\/203\.0\.113\.12:2380,203\.0\.113\.13=http:\/\/203\.0\.113\.13:2380$/m, 'etcd env: the initial cluster from the members';
    like $env, qr/^ETCD_INITIAL_CLUSTER_STATE=new$/m, 'etcd env: a new cluster (no data yet)';
    like $env, qr/^ETCD_INITIAL_CLUSTER_TOKEN=hearth-main$/m, 'etcd env: the token';
    like $env, qr/^ETCD_ENABLE_V2=false$/m, 'etcd env: v3 only';
    like $env, qr/^ETCD_AUTO_COMPACTION_MODE=revision\nETCD_AUTO_COMPACTION_RETENTION=5000$/m, 'etcd env: compaction (prod\'s failover-storm lesson)';
    like "@c", qr/wrote \Q$d\E\/etc\/etcd\.service\.d\/hearth-cluster\.conf \(the etcd\.service drop-in\)/, 'the etcd drop-in';
    like slurp("$d/etc/etcd.service.d/hearth-cluster.conf"), qr/^\[Service\]\n.*\nTimeoutStartSec=300\nRestart=on-failure\nRestartSec=5\n$/m, 'etcd waits for quorum, restarts on failure';
    like "@c", qr/masked postgresql\@18-main\.service \(Patroni starts postgres here, nobody else\)/, 'the stock instance unit masked';
    ok((grep { "@{ $_->{argv} }" =~ /^systemctl .*mask -- postgresql\@18-main\.service$/ } @cmds), 'systemctl mask ran');
    ok $masked{'postgresql@18-main.service'}, 'and the unit is masked';
    like "@c", qr/wrote \Q$d\E\/patroni\/18-main\.yml \(Patroni's configuration\)/, 'Patroni\'s file';
    is((stat "$d/patroni/18-main.yml")[2] & 0777, 0640, 'Patroni\'s file is 0640 (root, the postgres group)');
    my $y = slurp("$d/patroni/18-main.yml");
    like $y, qr/^scope: 18-main\nnamespace: \/hearth\/\nname: db1\n/m, 'patroni: scope <ver>-<name> (Debian\'s helpers want it), this node\'s hostname';
    like $y, qr/^etcd3:\n  hosts:\n    - 203\.0\.113\.11:2379\n    - 203\.0\.113\.12:2379\n    - 203\.0\.113\.13:2379\n/m, 'patroni: etcd3 hosts = the members';
    like $y, qr/^restapi:\n  listen: 0\.0\.0\.0:8008\n  connect_address: 203\.0\.113\.11:8008\n/m, 'patroni: the REST API on every address, reached by the others on the fleet address';
    like $y, qr/^  method: pg_createcluster\n  pg_createcluster:\n    command: \/usr\/share\/patroni\/pg_createcluster_patroni\n/m, 'patroni: Debian\'s bootstrap helper';
    like $y, qr/^  post_init: \/usr\/libexec\/hearth\/hearth-db-post-init$/m, 'patroni: the post_init script';
    like $y, qr/^    ttl: 30\n    loop_wait: 10\n    retry_timeout: 10\n    maximum_lag_on_failover: 1048576\n/m, 'patroni: the dcs timings';
    like $y, qr/^      use_pg_rewind: true\n      use_slots: true\n/m, 'patroni: pg_rewind and slots';
    like $y, qr/^      use_slots: true\n      parameters:\n        max_connections: 200\n\npostgresql:\n/m, 'patroni: the dcs parameters Hearth owns, seeded at bootstrap -- max_connections, the default 200';
    like $y, qr/^# `patronictl -c \Q$d\E\/patroni\/18-main\.yml edit-config`, not here -- `hearth apply` on the leader does that\n# for the parameters Hearth owns \(max_connections, from features\.db\.max_connections\); a restart applies them\.\n/m, 'patroni: the header says how a change reaches a running cluster';
    like $y, qr/^  create_replica_method:\n    - pg_clonecluster\n  pg_clonecluster:\n    command: \/usr\/share\/patroni\/pg_clonecluster_patroni\n/m, 'patroni: Debian\'s clone helper';
    like $y, qr/^  listen: '\*:5432'\n  connect_address: 203\.0\.113\.11:5432\n  use_unix_socket: true\n/m, 'patroni: with a vip postgres binds every address (the vip arrives later)';
    like $y, qr/^  data_dir: \Q$d\E\/pgdata\/18\/main\n  bin_dir: \/usr\/lib\/postgresql\/18\/bin\n  config_dir: \Q$d\E\/pgetc\/18\/main\n  pgpass: \Q$d\E\/pgdata\/18-main\.pgpass\n/m, 'patroni: Debian\'s layout';
    my ($su, $rep) = map { slurp("$d/secrets/$_") =~ s/\s+$//r } qw(db.superuser.password db.replication.password);
    like $y, qr/^    superuser:\n      username: postgres\n      password: '\Q$su\E'\n    replication:\n      username: replicator\n      password: '\Q$rep\E'\n/m, 'patroni: the passwords from the secrets';
    like $y, qr/^    log_filename: postgresql-18-main\.log\n/m, 'patroni: Debian\'s log file';
    like $y, qr/^  pg_hba:\n    - local   all             all                                     peer\n    - host    all             all             127\.0\.0\.1\/32            scram-sha-256\n    - host    all             all             ::1\/128                 scram-sha-256\n    - host    all             all             203\.0\.113\.0\/24          scram-sha-256\n    - local   replication     all                                     peer\n    - host    replication     replicator      127\.0\.0\.1\/32            scram-sha-256\n    - host    replication     replicator      ::1\/128                 scram-sha-256\n    - host    replication     replicator      203\.0\.113\.11\/32         scram-sha-256\n    - host    replication     replicator      203\.0\.113\.12\/32         scram-sha-256\n    - host    replication     replicator      203\.0\.113\.13\/32         scram-sha-256\n$/m, 'patroni: pg_hba for the socket, the loopback, the fleet network and replication from the members' or diag $y;
    unlike $y, qr/\$|\@HOST/, 'nothing left unrendered';
    like "@c", qr/wrote \Q$d\E\/etc\/patroni\@18-main\.service\.d\/hearth-cluster\.conf/, 'the patroni drop-in';
    like slurp("$d/etc/patroni\@18-main.service.d/hearth-cluster.conf"), qr/^\[Unit\]\nAfter=etcd\.service\nWants=etcd\.service\n\n\[Service\]\n.*\nRestart=on-failure\nRestartSec=5\nTimeoutStopSec=240\n$/m, 'patroni after etcd, restarts on failure, time to stop postgres';
    ok((grep { "@{ $_->{argv} }" =~ /daemon-reload/ } @cmds), 'systemd re-read after the drop-ins');
    is_deeply [ mod()->prepare ], [], 'a second prepare changes nothing' or diag explain [ mod()->prepare ];
    # a member with data rejoins; the file says so
    mkdir "$d/etcd-data/hearth/member";
    like join("\n", mod()->prepare), qr/updated \Q$d\E\/default\/etcd/, 'once etcd has data its environment is re-rendered...';
    like slurp("$d/default/etcd"), qr/^ETCD_INITIAL_CLUSTER_STATE=existing$/m, '... as an existing member';
    # without a vip postgres binds its own address and the loopback
    like slurp(do { mod(cluster => { %cluster, vip => undef })->prepare; "$d/patroni/18-main.yml" }), qr/^  listen: '203\.0\.113\.11,127\.0\.0\.1:5432'$/m, 'no vip: listen on the fleet address and the loopback';
    # a change while Patroni runs is reloaded into it
    @cmds = (); $active{'patroni@18-main.service'} = 'active';
    like join("\n", mod()->prepare), qr/updated \Q$d\E\/patroni\/18-main\.yml.*\nreloaded patroni\@18-main\.service/, 'the vip back: updated and reloaded';
    ok((grep { "@{ $_->{argv} }" =~ /systemctl --no-ask-password reload -- patroni\@18-main\.service/ } @cmds), 'systemctl reload');
    delete $active{'patroni@18-main.service'};
    # allow nets join the fleet network in pg_hba
    like slurp(do { mod(allow => ['198.51.100.0/22'])->prepare; "$d/patroni/18-main.yml" }), qr/203\.0\.113\.0\/24          scram-sha-256\n    - host    all             all             198\.51\.100\.0\/22         scram-sha-256\n/, 'features.db.allow adds pg_hba lines';
    like slurp(do { mod(max_connections => 300)->prepare; "$d/patroni/18-main.yml" }), qr/^        max_connections: 300\n/m, 'features.db.max_connections in the dcs block';
    mod()->prepare;
    # dry run writes nothing
    unlink "$d/patroni/18-main.yml";
    my $dry = mod(); $dry->{cli}{opt}{'dry-run'} = 1;
    like join("\n", $dry->prepare), qr/wrote \Q$d\E\/patroni\/18-main\.yml/, 'dry run says what it would write';
    ok !-e "$d/patroni/18-main.yml", 'and writes nothing';
    mod()->prepare;
    # the config's problems stop prepare
    like exception(sub { mod(cluster => { %cluster, members => ['203.0.113.12'] })->prepare }), qr/features\.db\.cluster: none of this node's addresses/, 'a bad config stops prepare';
}

# ---- the stock main cluster: empty -> dropped; with data -> refused; Patroni's own -> left alone
{
    my $data = "$d/pgdata/18/main";
    sub make_cluster (@dbs) { File::Path::make_path("$data/base/$_") for @dbs; spew_atomic("$data/PG_VERSION", "18\n") }
    require File::Path;
    %rest = ();                                              # Patroni not running here: the directory is to be judged
    make_cluster(1, 4, 5);
    @cmds = ();
    like join("\n", mod()->prepare), qr/dropped the empty cluster 18\/main the postgresql package made/, 'an empty stock cluster is dropped';
    ok((grep { "@{ $_->{argv} }" eq 'pg_dropcluster --stop 18 main' } @cmds), 'with pg_dropcluster --stop');
    File::Path::remove_tree($data);
    make_cluster(1, 4, 5, 16384);
    like exception(sub { mod()->prepare }), qr/a PostgreSQL cluster 18\/main with databases of its own already exists here.*pg_dumpall.*pg_dropcluster --stop 18 main/s, 'a cluster with databases is refused with the way out';
    { local $rest{'8008 /patroni'} = { content => { state => 'creating replica', role => 'replica' } };
      is_deeply [ grep { /cluster/ } mod()->prepare ], [], 'while Patroni runs here the directory is its, whatever it holds (a clone in progress)' or diag explain [ mod()->prepare ] }
    spew_atomic("$data/patroni.dynamic.json", "{}\n");
    is_deeply [ grep { /cluster/ } mod()->prepare ], [], 'Patroni\'s own cluster is left alone';
    File::Path::remove_tree($data);
    File::Path::make_path("$d/pgetc/18/main"); spew_atomic("$d/pgetc/18/main/postgresql.conf", "\n");
    like exception(sub { mod()->prepare }), qr/a cluster configuration \Q$d\E\/pgetc\/18\/main exists without a data directory/, 'a stale config dir is refused';
    File::Path::remove_tree("$d/pgetc/18/main");
    rest_leader();
}

# ---- reconcile: every member writes database: for the vip; the leader alone provisions
{
    rest_replica();
    @cmds = (); @connects = (); %have = (role => 0, db => 0);
    unlink "$d/secrets/db.password";
    my @c = mod()->reconcile;
    like "@c", qr/wrote \Q$d\E\/secrets\/db\.password/, 'a replica makes the role password file too (export|import carries the real one)';
    like "@c", qr/database: block written \(config\.d\/database\.yml\): 203\.0\.113\.30/, 'a replica writes the database: block for the vip';
    is_deeply $cfg->load->{database}, { host => '203.0.113.30', port => 5432, name => 'hearth', user => 'hearth', password_file => "$d/secrets/db.password" }, 'the block: the vip, the suite\'s role';
    ok !(grep { $_->{argv}[0] eq 'runuser' } @cmds), 'no SQL on a replica';
    is scalar @connects, 0, 'no connection from a replica';
    is_deeply [ mod()->reconcile ], [], 'a second run on the replica changes nothing' or diag explain [ mod()->reconcile ];
    like join("\n", mod(cluster => { %cluster, vip => undef })->reconcile), qr/database: block written \(config\.d\/database\.yml\): 203\.0\.113\.11/, 'no vip: this member\'s own address';
    mod()->reconcile;
    # the leader
    rest_leader();
    @cmds = (); @connects = ();
    @c = mod()->reconcile;
    like "@c", qr/created role hearth/, 'the leader creates the role when post_init did not (a bootstrap elsewhere)';
    like "@c", qr/created database hearth/, 'and the database';
    like "@c", qr/migrated demo to 001/, 'and runs the migrations';
    my ($psql) = grep { $_->{argv}[0] eq 'runuser' && defined $_->{stdin} } @cmds;
    like $psql->{stdin}, qr/ALTER ROLE hearth WITH LOGIN PASSWORD '[A-Za-z0-9]{32}'/, 'the password on psql\'s stdin';
    unlike "@{ $psql->{argv} }", qr/PASSWORD/, 'never on the command line';
    is $connects[0]{host}, '127.0.0.1', 'the leader provisions over its own loopback, not the vip (which may not float yet)';
    @cmds = ();
    is_deeply [ mod()->reconcile ], [], 'a second run on the leader changes nothing' or diag explain [ mod()->reconcile ];
    # the parameters Hearth owns in the cluster's shared configuration (the DCS, GET /config): a running cluster whose
    # max_connections is not the config's gets it by patronictl edit-config -- the leader's apply, never a restart
    {
        my $pending = "PostgreSQL needs a restart for it -- pending restart; sudo hearth db restart applies it (the replicas first, the leader last, a few seconds each)";
        $rest{'8008 /config'} = { content => { ttl => 30, postgresql => { parameters => { max_connections => 100 } } } };
        @cmds = (); @patronictl = ();
        my @c = mod()->reconcile;
        is_deeply \@c, [ "set max_connections 200 in the cluster's shared configuration (was 100): $pending" ], 'the leader puts the config\'s value into the running cluster, and names the pending restart' or diag explain \@c;
        is_deeply \@patronictl, [ [ 'patronictl', '-c', "$d/patroni/18-main.yml", 'edit-config', '18-main', '--set', 'postgresql.parameters.max_connections=200', '--force' ] ], 'by patronictl edit-config --set ... --force' or diag explain \@patronictl;
        ok !(grep { "@{ $_->{argv} }" =~ /restart/ } @cmds), 'and nothing is restarted';
        $rest{'8008 /config'} = { content => { ttl => 30, postgresql => { use_slots => JSON::PP::true } } };
        @patronictl = ();
        like join("\n", mod()->reconcile), qr/^set max_connections 200 in the cluster's shared configuration \(was 100\): /m, 'a DCS that names no max_connections runs PostgreSQL\'s own 100';
        is scalar @patronictl, 1, 'edit-config again';
        $rest{'8008 /config'} = { content => { postgresql => { parameters => { max_connections => 200 } } } };
        @patronictl = ();
        like join("\n", mod(max_connections => 300)->reconcile), qr/^set max_connections 300 in the cluster's shared configuration \(was 200\): /m, 'features.db.max_connections 300 against a cluster at 200';
        is $patronictl[0][6], 'postgresql.parameters.max_connections=300', 'the configured value goes in';
        @patronictl = ();
        is_deeply [ mod()->reconcile ], [], 'equal: nothing to do' or diag explain [ mod()->reconcile ]; is_deeply \@patronictl, [], 'and no patronictl';
        # a replica leaves the DCS to the leader, whatever the cluster runs
        rest_replica(); $rest{'8008 /config'} = { content => { postgresql => { parameters => { max_connections => 100 } } } };
        is_deeply [ grep { /max_connections/ } mod()->reconcile ], [], 'a replica says nothing of it'; is_deeply \@patronictl, [], 'and runs no patronictl';
        rest_leader(); $rest{'8008 /config'} = { content => { postgresql => { parameters => { max_connections => 100 } } } };
        # a failing edit-config is the apply's error, in patronictl's words; a dry run says and does nothing
        { local $patronictl{rc} = 1; local $patronictl{err} = "Error: Cluster 18-main not found in the DCS\n";
          like exception(sub { mod()->reconcile }), qr/^patronictl edit-config failed: Error: Cluster 18-main not found in the DCS$/, 'edit-config failing stops the apply' }
        @patronictl = ();
        my $dry = mod(); $dry->{cli}{opt}{'dry-run'} = 1;
        like join("\n", $dry->reconcile), qr/set max_connections 200 in the cluster's shared configuration \(was 100\)/, 'dry run: says what it would set';
        is_deeply \@patronictl, [], 'and runs nothing';
        rest_leader();
    }
    # the exporter role on the leader, when metrics are wanted
    spew_atomic("$d/config.d/metrics.yml", "features:\n  metrics:\n    enabled: true\nfleet:\n  metrics: 203.0.113.50\n");
    @cmds = ();
    like join("\n", mod()->reconcile), qr/created database role prometheus/, 'the leader makes the exporter role good when it is missing';
    rest_replica(); @cmds = ();
    unlike join("\n", mod()->reconcile), qr/role prometheus/, 'a replica does not';
    unlink "$d/config.d/metrics.yml";
    rest_leader();
}

# ---- the verbs
{
    rest_replica(2048);
    like exception(sub { mod()->cmd_migrate }), qr/this node is not the cluster's leader: run the migrations on the leader/, 'migrate refuses on a replica';
    # superuser SQL from a replica reaches the leader as every other node of the suite does: through the vip, as postgres,
    # the cluster's superuser password in psql's environment (a feature on a replica member provisions its role that way)
    @cmds = (); delete $ENV{PGPASSWORD};
    mod()->superuser_sql('SELECT 1');
    my ($sucmd) = grep { $_->{argv}[0] eq 'psql' } @cmds;
    is_deeply $sucmd->{argv}, [ 'psql', '-X', '-q', '-v', 'ON_ERROR_STOP=1', '-h', '203.0.113.30', '-p', 5432, '-U', 'postgres', '-d', 'postgres', '-f', '-' ], 'superuser SQL on a replica goes through the vip as postgres' or diag explain \@cmds;
    is $sucmd->{pgpassword}, slurp("$d/secrets/db.superuser.password") =~ s/\s+$//r, 'the superuser password in that child\'s environment'; ok !exists $ENV{PGPASSWORD}, 'and not in ours afterwards';
    ok !(grep { $_->{argv}[0] eq 'runuser' } @cmds), 'nothing over the local socket (a replica is read-only)';
    like exception(sub { mod(cluster => { %cluster, vip => undef })->superuser_sql('SELECT 1') }), qr/this node is a replica of the Patroni cluster: run this on the leader/, 'without a vip a replica refuses superuser SQL (the leader has no fixed address)';
    $out = '';
    mod()->cmd_init;
    like $out, qr/this node is not the cluster's leader: the role's password and the migrations are the leader's/, 'init on a replica says so';
    $out = '';
    $lsclusters = "18  main    5432 online,recovery postgres $d/pgdata/18/main /var/log/postgresql/postgresql-18-main.log\n";
    mod()->cmd_status;
    like $out, qr/^manager: patroni\ncluster 18-main: this node is replica, the leader is db2\n/m, 'status: the cluster, this node\'s role, the leader';
    like $out, qr/MEMBER\s+ADDRESS\s+ROLE\s+STATE\s+TL\s+LAG\n.*db2\s+203\.0\.113\.12\s+leader\s+running\s+2\s+-\n.*db1\s+203\.0\.113\.11\s+replica\s+streaming\s+2\s+2 KB/s, 'status: the member table' or diag $out;
    like $out, qr/18\s+main\s+5432\s+online,recovery/, 'status: pg_lsclusters too';
    like $out, qr/database: hearth\@203\.0\.113\.30:5432\/hearth -- connected/, 'status: the probe through the vip';
    $out = '';
    my $j = mod(); $j->{cli}{opt}{json} = 1; $j->cmd_status;
    my $js = JSON::PP->new->decode($out);
    is $js->{cluster}{leader}, 'db2', 'status --json: the cluster';
    is $js->{cluster}{members}[1]{lag}, 2048, 'status --json: lag per member';
    is mod()->status_text, 'patroni 18-main: replica, 2 KB behind', 'status text on a replica';
    rest_leader();
    is mod()->status_text, 'patroni 18-main: primary', 'status text on the leader';
    is_deeply mod()->status_extra, { cluster => { scope => '18-main', leader => 'db1', role => 'primary', state => 'running', members => [
        { name => 'db1', address => '203.0.113.11', role => 'leader', state => 'running', lag => undef, timeline => 2 },
        { name => 'db2', address => '203.0.113.12', role => 'replica', state => 'streaming', lag => 0, timeline => 2 },
        { name => 'db3', address => '203.0.113.13', role => 'replica', state => 'streaming', lag => 1024, timeline => 2 } ] } }, 'status --json: the db row\'s cluster for the fleet screen';
    %rest = ();
    is mod()->status_text, 'patroni 18-main: not running', 'status text with Patroni down';
    $out = ''; mod()->cmd_status;
    like $out, qr/cluster: patroni is not answering on this node \(journalctl -u etcd\.service -u patroni\@18-main\.service\)/, 'status with Patroni down';
    rest_leader();
}

# ---- hearth db restart: patronictl for the replicas first, then for the leader (a replica must not run a smaller
#      max_connections than its leader); --pending passes the flag; every command goes to the journal
{
    rest_leader();
    my @journal;
    my $m = mod(); $m->{journal} = sub (@l) { push @journal, @l };
    @patronictl = (); %patronictl = (out => "Success: restart on member x\n");
    is $m->cmd_restart, 0, 'hearth db restart';
    is_deeply [ map { "@$_" } @patronictl ], [ "patronictl -c $d/patroni/18-main.yml restart 18-main db2 db3 --force", "patronictl -c $d/patroni/18-main.yml restart 18-main db1 --force" ], 'the replicas (db2, db3) first, the leader (db1) last' or diag explain \@patronictl;
    is $out, "restarting the replicas (db2, db3)\n  Success: restart on member x\nrestarting the leader (db1)\n  Success: restart on member x\n", 'what it says';
    is_deeply \@journal, [ "restart: patronictl -c $d/patroni/18-main.yml restart 18-main db2 db3 --force -> ok: Success: restart on member x",
                           "restart: patronictl -c $d/patroni/18-main.yml restart 18-main db1 --force -> ok: Success: restart on member x" ], 'both commands in the journal';
    ok !(grep { "@{ $_->{argv} }" =~ /^systemctl .*restart/ } @cmds), 'systemctl restarts nothing on a Patroni member';
    @patronictl = ();
    $m = mod(); $m->cmd_restart('--pending');
    is_deeply [ map { "@$_" } @patronictl ], [ "patronictl -c $d/patroni/18-main.yml restart 18-main db2 db3 --pending --force", "patronictl -c $d/patroni/18-main.yml restart 18-main db1 --pending --force" ], '--pending: only the members Patroni marked';
    like $out, qr/^restarting the replicas \(db2, db3\) where a restart is pending\n/, 'said so';
    { local $patronictl{rc} = 1; local $patronictl{err} = "Error: restart failed\n";
      like exception(sub { mod()->cmd_restart }), qr/^patronictl restart failed: Error: restart failed$/, 'a failing patronictl stops with its words' }
    like exception(sub { mod()->cmd_restart('--now') }), qr/usage: hearth db: unknown option '--now'/, 'a stray option is a usage error';
    %patronictl = (); %rest = ();
    like exception(sub { mod()->cmd_restart }), qr/^patroni is not answering on this node \(journalctl -u etcd\.service -u patroni\@18-main\.service\)/, 'patroni down: said';
    rest_leader();
}

# ---- the doctor on the connections (Hearth::DB::connection_lines, the survey over this member's own socket): the pending
#      restart in Patroni's words; the rest of it is t/06-db.t
{
    rest_leader();
    $survey{max} = 100; $survey{rows} = "hearth|203.0.113.30|40\n";
    is notes(mod()), 'max_connections 200 is set but PostgreSQL still runs with 100: `sudo hearth db restart` applies it (Patroni restarts the replicas first, the leader last, a few seconds each)', 'the configured limit not running yet: a note naming the verb and the order';
    is problems(mod()), '', 'no problem while there is room';
    $survey{rows} = "hearth|203.0.113.30|96\n";
    like problems(mod()), qr/^max_connections 200 is set but PostgreSQL still runs with 100: .*\ndatabase connections: 96 of 100 in use \(96 %; the last 3 are the superuser's\): hearth from 203\.0\.113\.30: 96 -- /, 'past 95 %: both are problems';
    %survey = (max => 200, rows => '');
    is notes(mod()), '', 'in step and quiet: nothing';
    ok !-e "$d/textfile", 'no textfile directory was made for db.prom';
}

# ---- the doctor
{
    is problems(mod()), '', 'a healthy leader: no problems' or diag problems(mod());
    is notes(mod()), '', 'and nothing to note' or diag notes(mod());
    delete $rest{'2379 /health'};
    like problems(mod()), qr/etcd is not healthy here \(GET http:\/\/127\.0\.0\.1:2379\/health\): journalctl -u etcd/, 'etcd down';
    rest_leader(); delete $rest{'8008 /patroni'}; delete $rest{'8008 /cluster'};
    like problems(mod()), qr/patroni is not answering on 127\.0\.0\.1:8008: journalctl -u patroni\@18-main\.service/, 'patroni down';
    rest_leader(); $rest{'8008 /cluster'}{content}{members}[0]{role} = 'replica';
    like problems(mod()), qr/the cluster has no leader/, 'no leader';
    rest_leader(); $rest{'8008 /patroni'}{content}{state} = 'stopped';
    like problems(mod()), qr/postgres is stopped under patroni/, 'postgres not running';
    rest_replica(64 * 1024 * 1024);
    like problems(mod()), qr/this replica is 64\.0 MB behind the leader/, 'a replica far behind';
    rest_replica('unknown');
    like problems(mod()), qr/this replica is unknown behind the leader/, 'lag unknown';
    rest_replica(1024);
    is problems(mod()), '', 'a replica a little behind: fine';
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 203.0.113.11\n  port: 5432\n  name: hearth\n  user: hearth\n  password_file: $d/secrets/db.password\n");
    like notes(mod()), qr/database\.host is 203\.0\.113\.11 and not the cluster's vip 203\.0\.113\.30: sudo hearth db init points it there/, 'database.host not the vip: a note';
    mod()->reconcile;
    rest_leader();
}

# ---- the doctor and the status on the race of a fresh trio: the role's password that is not the file's, a replica
#      that never finishes its clone (docs/db.md, "Reading the cluster")
{
    my $pwf = "$d/secrets/db.password";
    my $auth = sub ($cfg) { die "cannot connect to the database hearth on 203.0.113.30:5432 as hearth: FATAL: password authentication failed for user \"hearth\"\n" };
    my $fix = "the hearth role's password in the database is not the one in $pwf: hearth apply resets it (the members were enabled with secrets of their own? join them with hearth export | hearth import)";
    # the leader: the problem names the fix (the plain "cannot connect" would say nothing of it)
    rest_leader(); @cmds = ();
    my $m = mod(); $m->{connect} = $auth;
    is problems($m), $fix, 'leader, the role cannot authenticate while the superuser gets in: the password in the database is not the file\'s' or diag problems($m);
    is notes($m), '', 'and no note';
    ok((grep { "@{ $_->{argv} }" eq 'runuser -u postgres -- psql -X -At -p 5432 -d postgres -c SELECT 1' } @cmds), 'the superuser asked over the socket (root, no password)') or diag explain \@cmds;
    $out = ''; $m = mod(); $m->{connect} = $auth; $m->cmd_status;                 # a fresh module: its output handle opens on $out as it is now
    like $out, qr/database: hearth\@203\.0\.113\.30:5432\/hearth -- NOT CONNECTED: .*password authentication failed for user "hearth"\n  \Q$fix\E\n/, 'db status says it under the probe line' or diag $out;
    $out = ''; $m = mod(); $m->{connect} = $auth; $m->{cli}{opt}{json} = 1; $m->cmd_status;
    is JSON::PP->new->decode($out)->{role_password}, $fix, 'status --json carries it';
    # not when the superuser cannot get in either (the cluster is not answering), nor for another error
    $su_answers = 0; $m = mod(); $m->{connect} = $auth;
    like problems($m), qr/^cannot connect to the database as the suite role: cannot connect to the database hearth on 203\.0\.113\.30:5432 as hearth: FATAL: password authentication failed for user "hearth"$/, 'superuser out too: the plain problem';
    $su_answers = 1; $m = mod(); $m->{connect} = sub ($cfg) { die "cannot connect to the database hearth on 203.0.113.30:5432 as hearth: connection refused\n" };
    like problems($m), qr/^cannot connect to the database as the suite role: .*connection refused$/, 'another error: the plain problem';
    is notes($m), '', 'no note for it';
    # a replica cannot reset it: the plain problem, and a note pointing at the leader
    rest_replica(); $m = mod(); $m->{connect} = $auth;
    like problems($m), qr/^cannot connect to the database as the suite role: .*password authentication failed for user "hearth"$/, 'replica: the plain problem stays';
    is notes($m), "the hearth role's password in the database is not the one in $pwf: hearth apply on the leader (db2) resets it (the members were enabled with secrets of their own? join them with hearth export | hearth import)", 'replica: the note points at the leader';
    $out = ''; $m = mod(); $m->{connect} = $auth; $m->cmd_status;
    like $out, qr/NOT CONNECTED: .*\n  the hearth role's password in the database is not the one in \Q$pwf\E: hearth apply on the leader \(db2\) resets it/, 'db status on the replica says so too';
    rest_leader();

    # a replica stuck at "creating replica": the clone fails every loop (the leader refuses the replicator's password)
    my $clone_journal = "2026-12-19 10:33:01,001 INFO: trying to bootstrap from leader 'db2'\n"
                      . "2026-12-19 10:33:01,420 ERROR: Error creating replica using method pg_clonecluster: /usr/share/patroni/pg_clonecluster_patroni exited with code=1\n"
                      . "2026-12-19 10:33:01,421 ERROR: failed to bootstrap from leader 'db2'\n"
                      . "2026-12-19 10:33:01,422 INFO: Removing data directory: $d/pgdata/18/main\n";
    my $hint = "the replication password must be the leader's: hearth export from the leader | hearth import here, then hearth apply";
    sub stuck_replica ($state = 'creating replica') { rest_replica(); $rest{'8008 /patroni'}{content}{state} = $state; $rest{'8008 /cluster'}{content}{members}[1]{state} = $state }
    stuck_replica(); $journal = $clone_journal; $active_since = 0;              # systemd does not say since when: long enough
    @cmds = ();
    is problems(mod()), "postgres is creating replica under patroni (journalctl -u patroni\@18-main.service: 2026-12-19 10:33:01,421 ERROR: failed to bootstrap from leader 'db2') -- $hint",
        'stuck at creating replica: the last ERROR line of the journal and the fix' or diag problems(mod());
    ok((grep { "@{ $_->{argv} }" eq 'journalctl -u patroni@18-main.service -n 30 --no-pager -o cat' } @cmds), 'the journal read through the runner') or diag explain \@cmds;
    # the two minutes: a clone that started a moment ago is not stuck; one from 20 minutes ago is
    spew_atomic("$d/proc/uptime", "100000.00 200000.00\n");
    $active_since = 99_950 * 1_000_000; @cmds = ();
    is problems(mod()), 'postgres is creating replica under patroni', 'the unit active for 50 s: a clone takes a while, the journal is not read';
    ok !(grep { $_->{argv}[0] eq 'journalctl' } @cmds), 'journalctl not run';
    $active_since = 98_800 * 1_000_000;
    like problems(mod()), qr/^postgres is creating replica under patroni for 20 min \(journalctl -u patroni\@18-main\.service: .*ERROR: failed to bootstrap from leader 'db2'\) -- \Q$hint\E$/, 'active for 20 min: stuck, with the age';
    # hearth db status: after the member table
    $out = ''; mod()->cmd_status;
    like $out, qr/db1\s+203\.0\.113\.11\s+replica\s+creating replica\s+2\s+0 B\nthis node has been creating replica for 20 min: the last error in journalctl -u patroni\@18-main\.service\n  2026-12-19 10:33:01,421 ERROR: failed to bootstrap from leader 'db2'\n  \Q$hint\E\n/, 'status: the member row, then the last error and the fix' or diag $out;
    $out = ''; my $j = mod(); $j->{cli}{opt}{json} = 1; $j->cmd_status;
    my $js = JSON::PP->new->decode($out);
    is_deeply [ @{ $js->{stuck} }{qw(state clone error)} ], [ 'creating replica', 1, "2026-12-19 10:33:01,421 ERROR: failed to bootstrap from leader 'db2'" ], 'status --json: the diagnosis';
    # another error is shown without the replication hint; no ERROR line: said so; stopped and start failed count too, running does not
    $journal = "2026-12-19 10:40:00,000 INFO: no action. I am a secondary\n2026-12-19 10:40:10,000 ERROR: postmaster is not running: Permission denied: '$d/pgdata/18/main'\n";
    stuck_replica('start failed');
    is problems(mod()), "postgres is start failed under patroni for 20 min (journalctl -u patroni\@18-main.service: 2026-12-19 10:40:10,000 ERROR: postmaster is not running: Permission denied: '$d/pgdata/18/main')", 'start failed: the error, no replication hint';
    $journal = "2026-12-19 10:40:00,000 INFO: no action. I am a secondary\n";
    stuck_replica('stopped');
    is problems(mod()), 'postgres is stopped under patroni for 20 min (no ERROR line in journalctl -u patroni@18-main.service)', 'stopped with a quiet journal: said so';
    $out = ''; mod()->cmd_status;
    like $out, qr/\nthis node has been stopped for 20 min: no ERROR line in journalctl -u patroni\@18-main\.service\n/, 'status: the same';
    rest_replica(); $journal = $clone_journal;
    is problems(mod()), '', 'a running replica: the journal is nobody\'s business';
    $out = ''; mod()->cmd_status;
    unlike $out, qr/this node has been/, 'status: nothing of it';
    $active_since = 0; $journal = ''; unlink "$d/proc/uptime";
    rest_leader();
}

# ---- Apply: the module's units are gated, etcd is started without waiting, the masks hold
{
    my $m = mod();
    my @sys;
    my $sysrunner = sub (@cmd) { pop @cmd if ref $cmd[-1]; push @sys, join ' ', @cmd; return $runner->(@cmd) };
    spew_atomic("$d/config.d/db.yml", "features:\n  db:\n    enabled: true\n    manager: patroni\n    cluster:\n      name: main\n      vip: 203.0.113.30\n      members: [203.0.113.11, 203.0.113.12, 203.0.113.13]\n");
    my $c = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $apply = Hearth::Apply->new(config => $c, features => Hearth::Features->new(dir => "$d/features"),
        systemd => Hearth::Systemd->new(runner => $sysrunner, etc_dir => "$d/etc"), node => Hearth::Node->new(runner => $sysrunner, proc => "$d/proc"),
        state => Hearth::State->new(path => "$d/state/state.yml"), only => ['db'], modules => sub ($n) { $m });
    %masked = ();
    unlink "$d/pgcommon/createcluster.d/hearth.conf";          # made by the pre_install test above
    my $r = $apply->run;
    is_deeply $r->{errors}, [], 'apply: no errors' or diag explain $r;
    my $ch = join "\n", @{ $r->{changed} };
    like $ch, qr/masked postgresql\.service/, 'apply: the stock unit masked first';
    like $ch, qr/installed postgresql patroni etcd-server etcd-client python3-etcd/, 'apply: the manager\'s packages';
    like $ch, qr/told postgresql-common not to create a main cluster/, 'apply: pre_install ran before the install';
    like $ch, qr/tied etcd\.service to hearth\.target/, 'apply: etcd gated';
    like $ch, qr/started etcd\.service \(not waited for: it is ready once the other members are up\)/, 'apply: etcd started without waiting';
    like $ch, qr/tied patroni\@18-main\.service to hearth\.target.*started patroni\@18-main\.service \(not waited for/, 'apply: patroni gated and started without waiting';
    ok((grep { /^systemctl --no-ask-password start --no-block -- etcd\.service$/ } @sys), 'systemctl start --no-block for etcd');
    ok((grep { /^systemctl --no-ask-password start --no-block -- patroni\@18-main\.service$/ } @sys), 'and for patroni (ordered after etcd, it would wait for etcd\'s quorum too)');
    ok((grep { /^systemctl --no-ask-password mask --runtime -- etcd\.service patroni\@18-main\.service$|mask --runtime -- etcd\.service$/ } @sys), 'the units runtime-masked before the install') or diag explain \@sys;
    $active{'etcd.service'} = 'activating';
    @sys = ();
    $r = $apply->run;
    ok !(grep { /start.*etcd/ } @sys), 'etcd still activating (waiting for quorum): not started again';
    delete $active{'etcd.service'};
    unlink "$d/config.d/db.yml";
}

# ---- forget and the data
{
    my $m = mod();
    my @c = $m->forget;
    like "@c", qr/removed \Q$d\E\/patroni\/18-main\.yml/, 'forget: Patroni\'s file';
    like "@c", qr/removed \Q$d\E\/pgcommon\/createcluster\.d\/hearth\.conf/, 'forget: the createcluster.d file';
    like "@c", qr/removed \Q$d\E\/default\/etcd/, 'forget: etcd\'s environment';
    like "@c", qr/removed \Q$d\E\/etc\/etcd\.service\.d\/hearth-cluster\.conf.*removed \Q$d\E\/etc\/patroni\@18-main\.service\.d\/hearth-cluster\.conf/, 'forget: the drop-ins';
    like "@c", qr/unmasked postgresql\@18-main\.service/, 'forget: the instance unit unmasked';
    like "@c", qr/config\.d\/database\.yml still points at 203\.0\.113\.30/, 'forget: a word about database.yml';
    ok !$masked{'postgresql@18-main.service'}, 'unmasked indeed';
    my @data = $m->data;
    like join("\n", map { $_->{what} } @data), qr/this member's copy of the PostgreSQL cluster 18\/main \(the other members keep theirs\)\nthis member's etcd data.*\nthe cluster's superuser password\nthe cluster's replication password\nthe hearth role's password/, 'data: the copy, etcd\'s data, the three secrets' or diag explain \@data;
    @cmds = ();
    my @fd = $m->forget_data;
    like "@fd", qr/dropped cluster 18\/main.*removed this member's etcd data .*\(\Q$d\E\/etcd-data\/hearth\).*removed the cluster's superuser password.*removed the hearth role's password/, '--data: drops the copy, removes etcd\'s data and the secrets' or diag explain \@fd;
    ok((grep { "@{ $_->{argv} }" eq 'pg_dropcluster --stop 18 main' } @cmds), 'pg_dropcluster --stop');
    ok !-e "$d/etcd-data/hearth", 'etcd\'s data directory gone';
    ok !-e "$d/secrets/db.superuser.password", 'secrets gone';
}

# ---- hearth-db-post-init: idempotent SQL through psql, nothing secret
{
    my $script = "$FindBin::Bin/../bin/hearth-db-post-init";
    ok -x $script, 'the post_init script is executable';
    is system($^X, '-c', $script) >> 8, 0, 'it compiles';
    mkdir "$d/bin";
    spew_atomic("$d/bin/psql", "#!/bin/sh\nprintf '%s\\n' \"\$*\" > $d/psql.args\ncat > $d/psql.stdin\nexit \${FAKE_PSQL_EXIT:-0}\n", 0755);
    local $ENV{HEARTH_PSQL} = "$d/bin/psql";
    is system($^X, $script, 'dbname=postgres user=postgres host=/var/run/postgresql port=5432') >> 8, 0, 'runs';
    is slurp("$d/psql.args"), "-X -q -v ON_ERROR_STOP=1 -d dbname=postgres user=postgres host=/var/run/postgresql port=5432 -f -\n", 'psql with the connection string Patroni hands over, SQL on stdin';
    my $sql = slurp("$d/psql.stdin");
    like $sql, qr/^SELECT 'CREATE ROLE hearth LOGIN' WHERE NOT EXISTS \(SELECT 1 FROM pg_roles WHERE rolname = 'hearth'\) \\gexec\nGRANT pg_read_all_data TO hearth;$/m, 'the hearth role, if missing, and its read-all grant (a dump from another node reads every schema)';
    like $sql, qr/^SELECT 'CREATE ROLE prometheus LOGIN' WHERE NOT EXISTS .* \\gexec\nGRANT pg_monitor TO prometheus;$/m, 'the exporter role with pg_monitor';
    like $sql, qr/^SELECT 'CREATE DATABASE hearth OWNER hearth TEMPLATE template0 ENCODING ''UTF8'' LC_COLLATE ''C\.UTF-8'' LC_CTYPE ''C\.UTF-8''' WHERE NOT EXISTS \(SELECT 1 FROM pg_database WHERE datname = 'hearth'\) \\gexec$/m, 'the database, UTF-8 from template0, if missing';
    unlike $sql, qr/PASSWORD/i, 'no password anywhere: the leader sets it from the root-only secret';
    local $ENV{FAKE_PSQL_EXIT} = 3;
    isnt system($^X, $script, 'x') >> 8, 0, 'a failing psql fails the script';
    isnt system($^X, $script) >> 8, 0, 'no argument: usage';
}

# ---- THE POOL-OF-ONE INVARIANT: manager systemd writes what it always wrote, and nothing of the above -- with one
# addition since the features' roles are provisioned over the network (docs/db.md, "Roles of the features on a shared
# database"): the cluster's superuser password, kept in db.superuser.password as a Patroni member keeps it
{
    %rest = (); %have = (role => 0, db => 0); @cmds = ();
    $fake = FakeDBH->new;                                      # a fresh database: the migrations are pending again
    unlink "$d/secrets/db.password", "$d/secrets/db.superuser.password", "$d/config.d/database.yml";
    my $c = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $one = Hearth::DB->new(cli => cli_stub($c), name => 'db', config => $c, fcfg => { enabled => 1 }, runner => $runner, connect => $connect, http => sub { die "the systemd manager must never ask Patroni's REST API\n" });
    my $snapshot = sub { my %f; File::Find::find({ no_chdir => 1, wanted => sub { $f{$_} = -f $_ ? slurp($_) : 'dir' } }, $d); return \%f };
    require File::Find;
    my $before = $snapshot->();
    is_deeply [ $one->units ], [], 'systemd: no units from the module';
    is_deeply [ $one->units_nowait ], [], 'systemd: nothing started without waiting';
    is_deeply [ $one->pre_install('postgresql') ], [], 'systemd: pre_install does nothing';
    is_deeply [ $one->prepare ], [], 'systemd: prepare does nothing';
    is_deeply $one->status_extra, {}, 'systemd: no cluster in the status row';
    is_deeply [ $one->firewall_ports ], [], 'systemd: the firewall ports as before (none without an allow list)';
    is_deeply [ Hearth::DB->new(cli => cli_stub($c), name => 'db', config => $c, fcfg => { enabled => 1, allow => ['203.0.113.0/24'] }, runner => $runner)->firewall_ports ], [ { port => 5432, proto => 'tcp', from => ['203.0.113.0/24'] } ], 'systemd: 5432 from the allow list, as before';
    is_deeply $snapshot->(), $before, 'systemd: the hooks wrote nothing at all';
    $lsclusters = "18  main    5432 online postgres /var/lib/postgresql/18/main /var/log/postgresql/postgresql-18-main.log\n";
    my @c = $one->reconcile;
    my $pwf = "$d/secrets/db.password";
    my $suf = "$d/secrets/db.superuser.password";
    is_deeply \@c, [ "wrote $pwf", "wrote $suf (the cluster's superuser password: a node whose database: block points here provisions its roles with it; hearth export | hearth import carries it)",
                     'created role hearth', 'granted the role pg_read_all_data (dumps read every schema)', 'created database hearth', 'database: block written (config.d/database.yml)', 'migrated demo to 001' ],
              'systemd: reconcile reports exactly what it did before (plus the read-all grant since 0.62.1 and the superuser password since 0.64)';
    my ($supw) = grep { ($_->{stdin} // '') =~ /ALTER ROLE postgres/ } @cmds;
    is $supw->{stdin}, "BEGIN;\nSET LOCAL lock_timeout = '60s';\nSELECT pg_advisory_xact_lock(hashtext('hearth.catalog')) AS locked \\gset\nALTER ROLE postgres WITH PASSWORD '" . (slurp($suf) =~ s/\s+$//r) . "';\nCOMMIT;\n", 'systemd: the superuser password set over the socket, on stdin, under the catalog lock';
    is_deeply [ @{ $supw->{argv} }[0 .. 4] ], [ 'runuser', '-u', 'postgres', '--', 'psql' ], 'systemd: via runuser like everything else here';
    my @t = localtime; my $today = sprintf '%04d-%02d-%02d', $t[5] + 1900, $t[4] + 1, $t[3];
    is slurp("$d/config.d/database.yml"), "# $d/config.d/database.yml -- written by hearth on $today.\n"
      . "# The suite's database connection. `hearth db init` wrote it for the local cluster;\n# point it at a remote cluster or pgbouncer by hand if that is where the data lives.\n"
      . "# Comments in this file are not preserved.\n---\ndatabase:\n  host: 127.0.0.1\n  name: hearth\n  password_file: $pwf\n  port: 5432\n  user: hearth\n", 'systemd: database.yml byte for byte as before';
    is $connects[-1]{host}, '127.0.0.1', 'systemd: connects to the local cluster as before';
    my ($psql) = grep { $_->{argv}[0] eq 'runuser' && ($_->{stdin} // '') =~ /CREATE ROLE hearth/ } @cmds;
    is_deeply $psql->{argv}, [ 'runuser', '-u', 'postgres', '--', 'psql', '-X', '-q', '-v', 'ON_ERROR_STOP=1', '-p', 5432, '-d', 'postgres', '-f', '-' ], 'systemd: the superuser psql command as before';
like $psql->{stdin}, qr/^BEGIN;\nSET LOCAL lock_timeout = '60s';\nSELECT pg_advisory_xact_lock\(hashtext\('hearth\.catalog'\)\) AS locked \\gset\nCREATE ROLE hearth LOGIN;\nALTER ROLE hearth WITH LOGIN PASSWORD '[A-Za-z0-9]{32}';\nGRANT pg_read_all_data TO hearth;\nCOMMIT;\nCREATE DATABASE hearth OWNER hearth TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C\.UTF-8' LC_CTYPE 'C\.UTF-8';\n$/, 'systemd: the SQL as before under the catalog lock, plus the read-all grant; CREATE DATABASE after the COMMIT';
    my $after = $snapshot->();
    is_deeply [ sort grep { !exists $before->{$_} } keys %$after ], [ "$d/config.d/database.yml", $pwf, $suf ], 'systemd: reconcile made exactly the two files it always made, plus the superuser password';
    is_deeply [ $one->reconcile ], [], 'systemd: a second reconcile changes nothing';
    is $one->status_text, 'pg 18/main :5432 online', 'systemd: the status text as before';
    like notes(Hearth::DB->new(cli => cli_stub($c), name => 'db', config => $c, fcfg => { enabled => 1, cluster => { %cluster } }, runner => $runner, http => sub { die })), qr//, 'systemd with a stray cluster block: only the check speaks (a problem), nothing runs';
}

done_testing;
