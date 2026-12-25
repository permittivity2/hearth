package Hearth::DB::Cluster;
use v5.36;
use File::Path qw(make_path);
use File::Basename qw(dirname);
use JSON::PP ();
use Hearth::Util qw(slurp spew_atomic read_secret write_secret valid_ipv4 random_token errmsg http_get);
use Hearth::VIP ();

# The db feature's pool: `features.db.manager: patroni` (docs/db.md, "Managers"). Two to seven nodes
# run PostgreSQL under Patroni, which keeps its state in an etcd cluster of the same nodes; one is
# the leader (read-write), the others stream from it, and a leader that goes away is replaced
# within the DCS ttl. The leader holds the cluster's vip (keepalived, Hearth::VIP) so every client
# keeps one address. Every function here takes the Hearth::DB module.
#
#   features:
#     db:
#       enabled: true
#       manager: patroni
#       cluster:
#         name: main                                        # the Debian cluster name: /var/lib/postgresql/<ver>/main
#         vip: 203.0.113.30                                 # the leader's address (recommended)
#         members: [203.0.113.11, 203.0.113.12, 203.0.113.13]   # every member's fleet address, this node among them
#
# The member list is explicit -- the one pool in Hearth with a list rather than "the fleet nodes
# that run the feature": etcd must know its whole initial membership the moment it starts, before
# anything else runs, and every member must agree on it; asking the fleet listeners would make the
# database's bootstrap depend on the listeners, which depend on the database's config.
#
# What a member runs, and what Hearth writes for it:
#   etcd.service                  /etc/default/etcd (this member's name = its address, peer and client
#                                 URLs on the fleet address, the initial cluster from the members,
#                                 data in /var/lib/etcd/hearth) + a drop-in with time to wait for quorum
#   patroni@<ver>-<name>.service  /etc/patroni/<ver>-<name>.yml in Debian's layout (scope <ver>-<name>,
#                                 data_dir /var/lib/postgresql/<ver>/<name>, config_dir /etc/postgresql/
#                                 <ver>/<name>, the Debian pg_createcluster/pg_clonecluster helpers) with
#                                 etcd3 hosts = the members, the REST API on 0.0.0.0:8008 (the loopback
#                                 for the leader check, the fleet address for the other members), the
#                                 superuser and replication passwords from /etc/hearth/secrets (carried
#                                 by hearth export | hearth import), pg_hba for the members and the
#                                 fleet network, bootstrap.dcs with the settings every member shares
#                                 (max_connections from features.db.max_connections; "the DCS" below),
#                                 and bootstrap.post_init = hearth-db-post-init, which makes the hearth
#                                 role and database and the prometheus role
#   postgresql.service, postgresql@<ver>-<name>.service   MASKED: Patroni starts postgres, nobody else
# The stock postgresql package would make a `main` cluster of its own on install: Hearth tells
# postgresql-common not to (createcluster.d/hearth.conf, written before the install), and drops one
# it finds empty; one with databases of its own is left for the admin to dump and drop.

use constant SUPERUSER_SECRET   => 'db.superuser.password';
use constant REPLICATION_SECRET => 'db.replication.password';
use constant REST_PORT        => 8008;
use constant ETCD_CLIENT_PORT => 2379;
use constant ETCD_PEER_PORT   => 2380;
use constant PG_PORT          => 5432;
use constant LAG_LIMIT        => 16 * 1024 * 1024;        # bytes behind the leader before the doctor speaks
use constant POST_INIT        => '/usr/libexec/hearth/hearth-db-post-init';
use constant MAX_MEMBERS      => 7;
use constant STUCK_AFTER      => 120;                     # seconds at "creating replica"/"stopped" before the journal is read: a clone takes a while
use constant JOURNAL_LINES    => 30;                      # of Patroni's journal, for the last ERROR line
use constant CLONE_HINT       => "the replication password must be the leader's: hearth export from the leader | hearth import here, then hearth apply";

sub patroni_etc   { return $ENV{HEARTH_PATRONI_ETC} // '/etc/patroni' }
sub etcd_env_file { return $ENV{HEARTH_ETCD_DEFAULT} // '/etc/default/etcd' }
sub etcd_data_dir { return $ENV{HEARTH_ETCD_DATA} // '/var/lib/etcd/hearth' }
sub pg_lib        { return $ENV{HEARTH_PG_LIB} // '/usr/lib/postgresql' }
sub pg_data_base  { return $ENV{HEARTH_PG_DATA} // '/var/lib/postgresql' }
sub pg_etc        { return $ENV{HEARTH_PG_ETC} // '/etc/postgresql' }
sub pgcommon_etc  { return $ENV{HEARTH_PGCOMMON_ETC} // '/etc/postgresql-common' }
sub systemd_etc   { return $ENV{HEARTH_SYSTEMD_ETC} // '/etc/systemd/system' }
sub secrets_dir   { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }
sub createcluster_file { return pgcommon_etc() . '/createcluster.d/hearth.conf' }

# ---- the config ---------------------------------------------------------------------------------

sub cfg ($mod) { my $c = $mod->fcfg->{cluster}; return ref $c eq 'HASH' ? $c : {} }
sub name ($mod) { my $n = cfg($mod)->{name}; return defined $n && length $n ? "$n" : 'main' }
sub members ($mod) {
    my $m = cfg($mod)->{members};
    return map { s/^\s+|\s+$//gr } grep { defined && !ref } (ref $m eq 'ARRAY' ? @$m : defined $m ? ($m) : ());
}
sub vip ($mod) { return Hearth::VIP::of($mod) }

# this machine's IPv4 addresses with their prefix lengths, as `ip` lists them
sub addresses ($mod) {
    my ($rc, $out) = $mod->runner->('ip', '-4', '-o', 'addr', 'show', 'scope', 'global');
    return () unless $rc == 0;
    return map { m{inet (\d+\.\d+\.\d+\.\d+)/(\d+)} ? { address => $1, prefix => $2 + 0 } : () } split /\n/, $out // '';
}
# this node among the members: { address, prefix }, or undef
sub own ($mod) {
    my %m = map { $_ => 1 } members($mod);
    my ($own) = grep { $m{ $_->{address} } } addresses($mod);
    return $own;
}
sub own_address ($mod) { my $o = own($mod); return $o ? $o->{address} : undef }
# the network this node's fleet address is on: where the suite's role connects from
sub fleet_net ($mod) { my $o = own($mod) or return undef; return net_of($o->{address}, $o->{prefix}) }
sub net_of ($addr, $prefix) {
    my $n = unpack('N', pack('C4', split /\./, $addr));
    my $mask = $prefix <= 0 ? 0 : $prefix >= 32 ? 0xFFFFFFFF : (0xFFFFFFFF << (32 - $prefix)) & 0xFFFFFFFF;
    return join('.', unpack('C4', pack('N', $n & $mask))) . "/$prefix";
}

# the PostgreSQL major this node runs: the newest server installed, else the one apt's `postgresql`
# package would bring (so the unit's name is known before the first install); undef when neither
sub pg_version ($mod) {
    my @v = sort { $b <=> $a } map { m{/(\d+)$} ? $1 : () } grep { -x "$_/bin/postgres" } glob(pg_lib() . '/*');
    return $v[0] if @v;
    return $mod->{pg_version_apt} if exists $mod->{pg_version_apt};
    my ($rc, $out) = $mod->runner->('apt-cache', 'show', 'postgresql');
    return $mod->{pg_version_apt} = ($rc == 0 && ($out // '') =~ /^Depends:.*\bpostgresql-(\d+)\b/m) ? $1 : undef;
}

sub scope         ($mod, $ver) { return "$ver-" . name($mod) }
sub patroni_unit  ($mod, $ver) { return 'patroni@' . scope($mod, $ver) . '.service' }
sub instance_unit ($mod, $ver) { return "postgresql\@$ver-" . name($mod) . '.service' }
sub config_file   ($mod, $ver) { return patroni_etc() . '/' . scope($mod, $ver) . '.yml' }
sub data_dir      ($mod, $ver) { return pg_data_base() . "/$ver/" . name($mod) }
sub config_dir    ($mod, $ver) { return pg_etc() . "/$ver/" . name($mod) }

# the units the apply step gates for a Patroni node (Hearth::DB::units)
sub units ($mod) {
    my $ver = pg_version($mod);
    return ('etcd.service', (defined $ver ? patroni_unit($mod, $ver) : ()));
}

# the firewall feature: postgres from the fleet network and the allow list, etcd and the REST API from the members
sub firewall_ports ($mod) {
    my @members = map { "$_/32" } grep { valid_ipv4($_) } members($mod);
    my @nets = grep { defined } (fleet_net($mod), $mod->allow_nets);
    my $v = vip($mod);
    return (
        (@nets ? ({ port => PG_PORT, proto => 'tcp', from => \@nets }) : ()),
        (@members ? (map { { port => $_, proto => 'tcp', from => \@members } } ETCD_CLIENT_PORT, ETCD_PEER_PORT, REST_PORT) : ()),
    );
}

# the config's problems and notes, offline (Hearth::DB::check)
sub check ($mod) {
    my (@p, @n);
    my $c = $mod->fcfg->{cluster};
    if ($mod->manager ne 'patroni') {
        push @p, 'features.db.cluster is set but the manager is systemd: set manager: patroni, or remove the cluster block' if defined $c;
        return (\@p, \@n);
    }
    unless (ref $c eq 'HASH') { push @p, 'manager patroni needs features.db.cluster: { name: main, members: [<the members\' fleet addresses>], vip: <address> }'; return (\@p, \@n) }
    my $name = name($mod);
    push @p, "cluster.name '$name' must be a short lower-case word (letters and digits, like main)" unless $name =~ /^[a-z][a-z0-9]{0,15}$/;
    my @m = members($mod);
    if (!@m) { push @p, 'cluster.members must list every member\'s fleet address (this node among them; three is the usual number)' }
    else {
        push @p, "cluster.members: '$_' is not an IPv4 address" for grep { !valid_ipv4($_) } @m;
        push @p, 'cluster.members lists more than ' . MAX_MEMBERS . ' members' if @m > MAX_MEMBERS;
        my %seen; push @p, "cluster.members lists $_ twice" for grep { $seen{$_}++ == 1 } @m;
        if (!grep { !valid_ipv4($_) } @m) {
            my @mine = map { $_->{address} } addresses($mod);
            push @p, "none of this node's addresses (" . (join(', ', @mine) || 'none found') . ") is in cluster.members" unless own($mod);
        }
        push @n, 'cluster.members names one member: a cluster of one, no failover until more members join' if @m == 1;
        push @n, 'cluster.members names two members: etcd needs both up to work at all; three is the usual number' if @m == 2;
    }
    my $v = $c->{vip};
    if (defined $v) {
        push @p, "cluster.vip '$v' is not an IPv4 address" unless valid_ipv4($v);
        push @p, "cluster.vip $v is a member's address; it must be a free address the leader takes" if grep { $_ eq $v } @m;
    }
    else { push @n, 'cluster.vip is not set: clients name one member and lose it when the leader moves; set a free address of the fleet network' }
    return (\@p, \@n);
}

# ---- Patroni's REST API and etcd, on the loopback ---------------------------------------------------

sub http ($mod, $port, $path) {
    my $r = $mod->{http} ? $mod->{http}->($port, $path) : http_get(host => '127.0.0.1', port => $port, path => $path, timeout => 3);
    my $data = eval { JSON::PP->new->decode($r->{content} // '') };
    return { status => ($r->{status} // 599) + 0, data => (ref $data ? $data : undef), reason => $r->{reason} // '' };
}
# 200 on the leader only: what `hearth db init` and keepalived's track script both ask
sub is_leader ($mod) { return http($mod, REST_PORT, '/leader')->{status} == 200 ? 1 : 0 }
# this member as Patroni sees it: { state, role, timeline, patroni => { name, scope, version }, ... }, or undef
sub patroni_state ($mod) { my $r = http($mod, REST_PORT, '/patroni'); return ref $r->{data} eq 'HASH' ? $r->{data} : undef }
sub etcd_healthy ($mod) {
    my $r = http($mod, ETCD_CLIENT_PORT, '/health');
    return ($r->{status} == 200 && ref $r->{data} eq 'HASH' && ($r->{data}{health} // '') =~ /^(?:true|1)$/) ? 1 : 0;
}

# the whole cluster (cluster_state): { scope, leader, role, state, members => [ { name, address, role, state, lag, timeline } ] }, or undef
sub cluster_state ($mod) {
    my $r = http($mod, REST_PORT, '/cluster');
    my $d = ref $r->{data} eq 'HASH' ? $r->{data} : return undef;
    my @members = map { { name => $_->{name}, address => $_->{host}, role => $_->{role}, state => $_->{state}, lag => $_->{lag}, timeline => $_->{timeline} } }
                  grep { ref $_ eq 'HASH' } @{ ref $d->{members} eq 'ARRAY' ? $d->{members} : [] };
    my ($leader) = grep { ($_->{role} // '') =~ /leader/ } @members;
    my $me = patroni_state($mod);
    return { scope => $d->{scope}, leader => ($leader ? $leader->{name} : undef), role => ($me ? $me->{role} : undef), state => ($me ? $me->{state} : undef), members => \@members };
}

sub lag_text ($lag) { return !defined $lag ? 'an unknown amount' : $lag !~ /^\d+$/ ? "$lag" : $lag < 1024 ? "$lag B" : $lag < 1024 * 1024 ? sprintf('%.0f KB', $lag / 1024) : sprintf('%.1f MB', $lag / 1024 / 1024) }

sub status_text ($mod) {
    my $ver = pg_version($mod);
    my $head = 'patroni' . (defined $ver ? ' ' . scope($mod, $ver) : '');
    my $me = patroni_state($mod) or return "$head: not running";
    my $role = $me->{role} // '?';
    return "$head: $role" . (($me->{state} // '') eq 'running' ? '' : " ($me->{state})") . ($role =~ /replica|standby/ ? ', ' . lag_text(own_lag($mod, $me)) . ' behind' : '');
}
# this member's replication lag from the cluster view (the leader knows it), or undef
sub own_lag ($mod, $me = undef) {
    $me //= patroni_state($mod) or return undef;
    my $st = cluster_state($mod) or return undef;
    my ($mine) = grep { ($_->{name} // '') eq ($me->{patroni}{name} // '') } @{ $st->{members} };
    return $mine ? $mine->{lag} : undef;
}

# the doctor's live view (Hearth::DB::check, enabled Patroni nodes)
sub doctor ($mod) {
    my (@p, @n);
    my $ver = pg_version($mod);
    push @p, 'etcd is not healthy here (GET http://127.0.0.1:2379/health): journalctl -u etcd' unless etcd_healthy($mod);
    my $me = patroni_state($mod);
    unless ($me) { push @p, 'patroni is not answering on 127.0.0.1:8008: journalctl -u ' . (defined $ver ? patroni_unit($mod, $ver) : 'patroni@*'); return (\@p, \@n) }
    my $st = cluster_state($mod);
    push @p, 'the cluster has no leader' if $st && !defined $st->{leader};
    if (($me->{state} // '') ne 'running') {
        my $why = stuck_diagnosis($mod, $me, $ver);          # sitting there: what the journal says, and the fix when it is the clone
        push @p, 'postgres is ' . ($me->{state} // 'in an unknown state') . ' under patroni' . ($why ? stuck_text($why) : '');
    }
    elsif (($me->{role} // '') =~ /replica|standby/) {
        my $lag = own_lag($mod, $me);
        push @p, 'this replica is ' . lag_text($lag) . ' behind the leader' if !defined $lag || $lag !~ /^\d+$/ || $lag > LAG_LIMIT;
    }
    my $db = $mod->db_cfg;
    my $v = vip($mod);
    push @n, "database.host is " . ($db->{host} // '127.0.0.1') . " and not the cluster's vip $v: sudo hearth db init points it there" if defined $v && ref $db eq 'HASH' && ($db->{host} // '127.0.0.1') ne $v;
    return (\@p, \@n);
}

# A member whose Patroni state goes nowhere -- "creating replica" (a clone that fails every loop and is retried, as
# when the replication password here is not the leader's: the leader refuses the clone's connection), "stopped",
# "start failed" -- for longer than a bootstrap takes (STUCK_AFTER since the unit started; an unknown age counts as
# long): the last ERROR line of Patroni's journal says why. Returns { state, age, unit, error, clone } or undef;
# `error` undef when the journal has none, `clone` when it is a clone/bootstrap failure (CLONE_HINT is the fix).
# `hearth db status` prints it after the member table, the doctor appends it to its problem.
sub stuck_diagnosis ($mod, $me, $ver = pg_version($mod)) {
    my $state = $me->{state} // '';
    return undef unless defined $ver && $state =~ /^(?:creating replica|stopped|start failed|restart failed|crashed)$/;
    my $unit = patroni_unit($mod, $ver);
    my $age  = unit_age($mod, $unit);
    return undef if defined $age && $age < STUCK_AFTER;
    my ($rc, $out) = $mod->runner->('journalctl', '-u', $unit, '-n', JOURNAL_LINES, '--no-pager', '-o', 'cat');
    my ($err) = reverse grep { /\bERROR:/ } split /\n/, ($rc == 0 ? $out // '' : '');
    return { state => $state, age => $age, unit => $unit, error => $err,
             clone => (defined $err && $err =~ /creating replica|bootstrap|pg_clonecluster|pg_basebackup/i) ? 1 : 0 };
}
# how long the unit has been active, in seconds (systemd's monotonic stamp against /proc/uptime); undef when systemd does not say
sub unit_age ($mod, $unit) {
    my ($rc, $out) = $mod->runner->('systemctl', '--no-ask-password', 'show', '-p', 'ActiveEnterTimestampMonotonic', '--value', '--', $unit);
    return undef unless $rc == 0 && ($out // '') =~ /^\s*(\d+)\s*$/ && $1 > 0;
    my $since = $1 / 1_000_000;
    my $up = eval { $mod->cli->node->uptime_seconds } // return undef;
    return $up > $since ? $up - $since : 0;
}
sub age_text ($s) { return !defined $s ? 'a while' : $s < 120 ? int($s) . ' s' : $s < 7200 ? int($s / 60) . ' min' : sprintf('%.1f h', $s / 3600) }
# the doctor's tail for a stuck member
sub stuck_text ($why) {
    my $t = defined $why->{age} ? ' for ' . age_text($why->{age}) : '';
    $t .= defined $why->{error} ? " (journalctl -u $why->{unit}: $why->{error})" : " (no ERROR line in journalctl -u $why->{unit})";
    $t .= ' -- ' . CLONE_HINT if $why->{clone};
    return $t;
}

# ---- the cluster's shared configuration (the DCS) ---------------------------------------------------
#
# Patroni keeps the settings every member must agree on in etcd: the timings and the PostgreSQL parameters
# a replica must not run lower than its leader (max_connections among them). The bootstrap.dcs block of the
# file above seeds it once, when the cluster is first made; a cluster that exists reads nothing from that
# block any more, so a changed value reaches it through `patronictl edit-config` -- which is what `hearth
# apply` on the leader does for the parameters Hearth owns (sync_parameters). Every member then marks its
# restart as pending and keeps running with the old value: nobody restarts PostgreSQL by itself. `hearth db
# restart` does, the replicas first and the leader last (a replica with a smaller max_connections than its
# leader cannot follow it), and the doctor says so until then.

# the parameters Hearth owns in the DCS, from the config: what the bootstrap seeds and what apply keeps in step
sub dcs_parameters ($mod) { return (max_connections => $mod->max_connections) }
# PostgreSQL's own value where the DCS names none (Patroni sets the same)
use constant PG_DEFAULTS => { max_connections => 100 };

# the cluster's dynamic configuration as Patroni keeps it (GET /config): { ttl, loop_wait, ..., postgresql => { parameters => {...} } }, or undef
sub dynamic_config ($mod) { my $r = http($mod, REST_PORT, '/config'); return ref $r->{data} eq 'HASH' ? $r->{data} : undef }

# the parameters Hearth owns, into the running cluster when they differ (the leader's apply, once per change):
# `patronictl edit-config --set postgresql.parameters.<name>=<value> --force` through the runner. Never a
# restart. Returns @changed, each line naming the pending restart and the verb that does it.
sub sync_parameters ($mod) {
    my $ver = pg_version($mod) // return ();
    my $dc = dynamic_config($mod) // return ();
    my $have = ref $dc->{postgresql} eq 'HASH' && ref $dc->{postgresql}{parameters} eq 'HASH' ? $dc->{postgresql}{parameters} : {};
    my %want = dcs_parameters($mod);
    my @c;
    for my $k (sort keys %want) {
        my $running = $have->{$k} // PG_DEFAULTS->{$k};
        next if defined $running && "$running" eq "$want{$k}";
        unless ($mod->dry_run) {
            my ($rc, $out, $err) = $mod->runner->('patronictl', '-c', config_file($mod, $ver), 'edit-config', scope($mod, $ver), '--set', "postgresql.parameters.$k=$want{$k}", '--force');
            die "patronictl edit-config failed: " . errmsg($err || $out) . "\n" if $rc != 0;
        }
        push @c, "set $k $want{$k} in the cluster's shared configuration (was " . ($running // 'unset') . "): PostgreSQL needs a restart for it -- "
               . 'pending restart; sudo hearth db restart applies it (the replicas first, the leader last, a few seconds each)';
    }
    return @c;
}

# ---- what Hearth writes ----------------------------------------------------------------------------

sub etcd_env_text ($mod) {
    my $own = own_address($mod) // die "this node's address is not among cluster.members\n";
    my $name = name($mod);
    # the initial-cluster settings bootstrap a member and are ignored once it has data: the file says
    # which of the two this member is, so a wiped member rejoins the others instead of starting anew
    my $state = -d etcd_data_dir() . '/member' ? 'existing' : 'new';
    my $initial = join ',', map { "$_=http://$_:" . ETCD_PEER_PORT } members($mod);
    return "# Managed by hearth (db feature, cluster $name) -- do not edit; change features.db.cluster and run `hearth apply`.\n"
         . "# This node as a member of the etcd cluster Patroni keeps the database cluster's state in (docs/db.md,\n"
         . "# Managers). Members are named by their fleet address. A change of membership is not a matter of editing\n"
         . "# this file: etcdctl member add/remove first, then the config, then `systemctl restart etcd`.\n"
         . "ETCD_NAME=$own\n"
         . "ETCD_DATA_DIR=" . etcd_data_dir() . "\n"
         . "ETCD_LISTEN_PEER_URLS=http://$own:" . ETCD_PEER_PORT . "\n"
         . "ETCD_INITIAL_ADVERTISE_PEER_URLS=http://$own:" . ETCD_PEER_PORT . "\n"
         . "ETCD_LISTEN_CLIENT_URLS=http://$own:" . ETCD_CLIENT_PORT . ",http://127.0.0.1:" . ETCD_CLIENT_PORT . "\n"
         . "ETCD_ADVERTISE_CLIENT_URLS=http://$own:" . ETCD_CLIENT_PORT . "\n"
         . "ETCD_INITIAL_CLUSTER=$initial\n"
         . "ETCD_INITIAL_CLUSTER_STATE=$state\n"
         . "ETCD_INITIAL_CLUSTER_TOKEN=hearth-$name\n"
         . "ETCD_ENABLE_V2=false\n"
         . "# Patroni writes a key every loop: without compaction etcd keeps every revision, grows for ever and slows\n"
         . "# past Patroni's lock ttl, which is a failover storm. A bounded window of revisions, whatever the rate.\n"
         . "ETCD_AUTO_COMPACTION_MODE=revision\n"
         . "ETCD_AUTO_COMPACTION_RETENTION=5000\n";
}

sub etcd_dropin_text { return "[Service]\n# an etcd member cannot report ready before a majority of the members is up: the first one waits for the others\nTimeoutStartSec=300\nRestart=on-failure\nRestartSec=5\n" }
sub patroni_dropin_text { return "[Unit]\nAfter=etcd.service\nWants=etcd.service\n\n[Service]\n# the package says Restart=no, to let one inspect a crash; a database node of a pool comes back on its own\nRestart=on-failure\nRestartSec=5\nTimeoutStopSec=240\n" }

sub hba_line ($type, $db, $user, $addr, $method) { return sprintf('%-8s%-16s%-16s%-24s%s', $type, $db, $user, $addr, $method) =~ s/\s+$//r }

sub patroni_yaml ($mod, $ver) {
    my $name  = name($mod);
    my $scope = scope($mod, $ver);
    my $own   = own_address($mod) // die "this node's address is not among cluster.members\n";
    my $host  = eval { $mod->cli->node->hostname } // 'localhost';
    my @members = members($mod);
    my $vip = vip($mod);
    my ($su, $rep) = map { my $f = secrets_dir() . "/$_"; -f $f ? read_secret($f) : '<written on apply>' } SUPERUSER_SECRET, REPLICATION_SECRET;
    # with a vip postgres must bind an address that arrives later: every address, then; without one, its own
    my $listen = defined $vip ? '*:' . PG_PORT : "$own,127.0.0.1:" . PG_PORT;
    my %params = dcs_parameters($mod);
    my @nets = grep { defined } (fleet_net($mod), $mod->allow_nets);
    my @hba = (
        hba_line('local', 'all', 'all', '', 'peer'),
        hba_line('host', 'all', 'all', '127.0.0.1/32', 'scram-sha-256'),
        hba_line('host', 'all', 'all', '::1/128', 'scram-sha-256'),
        (map { hba_line('host', 'all', 'all', $_, 'scram-sha-256') } @nets),
        hba_line('local', 'replication', 'all', '', 'peer'),
        hba_line('host', 'replication', 'replicator', '127.0.0.1/32', 'scram-sha-256'),
        hba_line('host', 'replication', 'replicator', '::1/128', 'scram-sha-256'),
        (map { hba_line('host', 'replication', 'replicator', "$_/32", 'scram-sha-256') } @members),
    );
    my $y = "# Managed by hearth (db feature, cluster $name) -- do not edit; change features.db.cluster and run `hearth apply`.\n"
          . "# This node as a member of the Patroni cluster $scope (docs/db.md, Managers): Debian's layout and helpers\n"
          . "# (the scope is <version>-<cluster>, as pg_createcluster_patroni wants it), the etcd cluster of the same members,\n"
          . "# the REST API on every address (the leader check on the loopback, the other members on the fleet address).\n"
          . "# The dcs section is the cluster's shared configuration, written once at bootstrap: later changes are\n"
          . "# `patronictl -c " . config_file($mod, $ver) . " edit-config`, not here -- `hearth apply` on the leader does that\n"
          . "# for the parameters Hearth owns (max_connections, from features.db.max_connections); a restart applies them.\n"
          . "scope: $scope\n"
          . "namespace: /hearth/\n"
          . "name: $host\n"
          . "\n"
          . "etcd3:\n"
          . "  hosts:\n"
          . join('', map { "    - $_:" . ETCD_CLIENT_PORT . "\n" } @members)
          . "\n"
          . "restapi:\n"
          . "  listen: 0.0.0.0:" . REST_PORT . "\n"
          . "  connect_address: $own:" . REST_PORT . "\n"
          . "\n"
          . "bootstrap:\n"
          . "  method: pg_createcluster\n"
          . "  pg_createcluster:\n"
          . "    command: /usr/share/patroni/pg_createcluster_patroni\n"
          . "  # once, on the member that initialises the cluster: the hearth role and database, the prometheus role\n"
          . "  post_init: " . POST_INIT . "\n"
          . "  dcs:\n"
          . "    ttl: 30\n"
          . "    loop_wait: 10\n"
          . "    retry_timeout: 10\n"
          . "    maximum_lag_on_failover: 1048576\n"
          . "    check_timeline: true\n"
          . "    postgresql:\n"
          . "      use_pg_rewind: true\n"
          . "      use_slots: true\n"
          . "      parameters:\n"
          . join('', map { "        $_: $params{$_}\n" } sort keys %params)
          . "\n"
          . "postgresql:\n"
          . "  create_replica_method:\n"
          . "    - pg_clonecluster\n"
          . "  pg_clonecluster:\n"
          . "    command: /usr/share/patroni/pg_clonecluster_patroni\n"
          . "  listen: '$listen'\n"
          . "  connect_address: $own:" . PG_PORT . "\n"
          . "  use_unix_socket: true\n"
          . "  data_dir: " . data_dir($mod, $ver) . "\n"
          . "  bin_dir: /usr/lib/postgresql/$ver/bin\n"
          . "  config_dir: " . config_dir($mod, $ver) . "\n"
          . "  pgpass: " . pg_data_base() . "/$scope.pgpass\n"
          . "  authentication:\n"
          . "    superuser:\n"
          . "      username: postgres\n"
          . "      password: '$su'\n"
          . "    replication:\n"
          . "      username: replicator\n"
          . "      password: '$rep'\n"
          . "  parameters:\n"
          . "    unix_socket_directories: /var/run/postgresql/\n"
          . "    logging_collector: 'on'\n"
          . "    log_directory: /var/log/postgresql\n"
          . "    log_filename: postgresql-$scope.log\n"
          . "  pg_hba:\n"
          . join('', map { "    - $_\n" } @hba);
    return $y;
}

# ---- the apply hooks -------------------------------------------------------------------------------

# before the packages go on: postgresql-common must not make a `main` cluster of its own
sub pre_install ($mod, @missing) {
    return () unless grep { /^postgresql(?:-\d+)?$/ } @missing;
    my $f = createcluster_file();
    return () if -f $f;
    unless ($mod->dry_run) {
        make_path(dirname($f)) unless -d dirname($f);
        spew_atomic($f, "# Managed by hearth (db feature, manager patroni) -- do not edit.\n# Patroni creates the cluster; the postgresql package must not make a main cluster of its own.\ncreate_main_cluster = false\n", 0644);
    }
    return ("told postgresql-common not to create a main cluster (" . dirname($f) . "/hearth.conf; Patroni makes the cluster)");
}

# packages present, units not yet started: everything a member needs on disk
sub prepare ($mod) {
    my ($p) = check($mod);
    die "features.db.cluster: " . join('; ', @$p) . "\n" if @$p;
    my $ver = pg_version($mod) // die "no PostgreSQL server is installed here and apt knows no postgresql package\n";
    my @changed;
    push @changed, stock_cluster($mod, $ver);
    for my $s (SUPERUSER_SECRET, REPLICATION_SECRET) {
        my $f = secrets_dir() . "/$s";
        next if -f $f;
        write_secret($f, random_token(32, 'alnum')) unless $mod->dry_run;
        push @changed, "wrote $f" . ($s eq SUPERUSER_SECRET ? " (the superuser's; every member needs the same: hearth export | hearth import)" : '');
    }
    push @changed, etcd_files($mod);
    push @changed, mask_instance($mod, $ver);
    push @changed, patroni_files($mod, $ver);
    return @changed;
}

# the cluster the stock package may have made: dropped when empty, refused when not; Patroni's own is left
sub stock_cluster ($mod, $ver) {
    my $name = name($mod);
    my $data = data_dir($mod, $ver);
    return () if -f "$data/patroni.dynamic.json";                         # Patroni made this one
    return () if patroni_state($mod);                                     # Patroni runs here: the directory is its (a clone in progress looks like anything)
    if (-f "$data/PG_VERSION") {
        opendir my $dh, "$data/base" or die "cannot read $data/base: $!\n";
        my @db = grep { /^\d+$/ } readdir $dh;                            # template0, template1, postgres: three
        closedir $dh;
        die "a PostgreSQL cluster $ver/$name with databases of its own already exists here ($data); Patroni must create the cluster itself.\n"
          . "  Dump what you need (pg_dumpall), then: sudo pg_dropcluster --stop $ver $name; sudo hearth apply -- and restore on the leader afterwards (docs/db.md, Managers).\n" if @db > 3;
        unless ($mod->dry_run) {
            my ($rc, $out, $err) = $mod->runner->('pg_dropcluster', '--stop', $ver, $name);
            die "pg_dropcluster --stop $ver $name failed: " . errmsg($err || $out) . "\n" if $rc != 0;
        }
        return ("dropped the empty cluster $ver/$name the postgresql package made (Patroni creates the cluster itself)");
    }
    my $conf = config_dir($mod, $ver);
    die "a cluster configuration $conf exists without a data directory: sudo pg_dropcluster $ver $name, then sudo hearth apply\n" if -f "$conf/postgresql.conf";
    return ();
}

sub etcd_files ($mod) {
    my @c;
    my $dir = etcd_data_dir();
    unless (-d $dir) {
        unless ($mod->dry_run) {
            make_path($dir);
            chmod 0700, $dir;
            my ($u, $g) = ((getpwnam('etcd'))[2], (getgrnam('etcd'))[2]);
            chown $u, $g, $dir if defined $u && defined $g && $> == 0;
        }
        push @c, "made $dir (etcd's data, owned by etcd)";
    }
    push @c, _put($mod, etcd_env_file(), etcd_env_text($mod), 0644, "etcd's configuration");
    push @c, dropin($mod, 'etcd.service', etcd_dropin_text());
    return @c;
}

sub mask_instance ($mod, $ver) {
    my $u  = instance_unit($mod, $ver);
    my $sd = $mod->cli->systemd;
    return () if $sd->is_masked($u);
    $sd->mask($u);
    eval { $mod->cli->state->note_masked_for($mod->name, $u) } unless $mod->dry_run;
    return ("masked $u (Patroni starts postgres here, nobody else)");
}

sub patroni_files ($mod, $ver) {
    my @c;
    my $f    = config_file($mod, $ver);
    my $want = patroni_yaml($mod, $ver);
    my $have = -f $f ? slurp($f) : undef;
    if (($have // '') ne $want) {
        unless ($mod->dry_run) {
            make_path(dirname($f)) unless -d dirname($f);
            spew_atomic($f, $want, 0640);
            my $g = (getgrnam('postgres'))[2];
            chown 0, $g, $f if defined $g && $> == 0;
        }
        push @c, (defined $have ? 'updated' : 'wrote') . " $f (Patroni's configuration)";
        # a running Patroni re-reads its file on HUP (pg_hba, the members); a listen change it restarts postgres for itself
        if (defined $have && !$mod->dry_run) {
            my $u = patroni_unit($mod, $ver);
            my ($arc) = $mod->runner->('systemctl', '--no-ask-password', 'is-active', '--', $u);
            if ($arc == 0) { $mod->runner->('systemctl', '--no-ask-password', 'reload', '--', $u); push @c, "reloaded $u" }
        }
    }
    push @c, dropin($mod, patroni_unit($mod, $ver), patroni_dropin_text());
    return @c;
}

# `hearth forget db`: what Hearth wrote for the member leaves the host (the data stays unless --data)
sub forget ($mod) {
    my @c;
    my $ver = pg_version($mod);
    my @conf = defined $ver ? (config_file($mod, $ver)) : glob(patroni_etc() . '/*-' . name($mod) . '.yml');
    for my $f (grep { -f } @conf, createcluster_file()) { unlink $f unless $mod->dry_run; push @c, "removed $f" }
    if (-f etcd_env_file() && slurp(etcd_env_file()) =~ /^# Managed by hearth/) { unlink etcd_env_file() unless $mod->dry_run; push @c, 'removed ' . etcd_env_file() }
    push @c, remove_dropin($mod, 'etcd.service');
    if (defined $ver) {
        push @c, remove_dropin($mod, patroni_unit($mod, $ver));
        my $u = instance_unit($mod, $ver);
        my $sd = $mod->cli->systemd;
        if ($sd->is_masked($u)) { $sd->unmask($u); eval { $mod->cli->state->note_unmasked($u) } unless $mod->dry_run; push @c, "unmasked $u" }
    }
    return @c;
}

# what stays unless `hearth forget db --data` (Hearth::DB::data adds the postgres cluster itself)
sub data ($mod) {
    my @d;
    push @d, { what => "this member's etcd data (the other members keep the cluster's state)", path => etcd_data_dir() } if -d etcd_data_dir();
    for my $s (SUPERUSER_SECRET, REPLICATION_SECRET) { my $f = secrets_dir() . "/$s"; push @d, { what => "the cluster's " . ($s eq SUPERUSER_SECRET ? 'superuser' : 'replication') . ' password', path => $f } if -f $f }
    return @d;
}

# ---- files and drop-ins ----------------------------------------------------------------------------

sub dropin_path ($unit) { return systemd_etc() . "/$unit.d/hearth-cluster.conf" }
sub dropin ($mod, $unit, $text) {
    my @c = _put($mod, dropin_path($unit), "# Managed by hearth (db feature, manager patroni) -- do not edit; `hearth forget db` removes it.\n$text", 0644, "the $unit drop-in");
    $mod->runner->('systemctl', '--no-ask-password', 'daemon-reload') if @c && !$mod->dry_run;
    return @c;
}
sub remove_dropin ($mod, $unit) {
    my @c = _put($mod, dropin_path($unit), '', 0644, "the $unit drop-in");
    $mod->runner->('systemctl', '--no-ask-password', 'daemon-reload') if @c && !$mod->dry_run;
    return @c;
}
sub _put ($mod, $path, $text, $mode, $what) {
    my $have = -f $path ? slurp($path) : undef;
    return () if ($have // '') eq $text;
    my $verb = $text eq '' ? 'removed' : defined $have ? 'updated' : 'wrote';
    unless ($mod->dry_run) {
        if ($text eq '') { unlink $path or die "cannot remove $path: $!\n"; rmdir dirname($path) }
        else { make_path(dirname($path)) unless -d dirname($path); spew_atomic($path, $text, $mode) }
    }
    return ("$verb $path ($what)");
}

1;
