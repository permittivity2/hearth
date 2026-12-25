package Hearth::DB;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
use DBI ();
use Hearth::Util qw(run_cmd table read_secret write_secret errmsg bool slurp spew_atomic);
use Hearth::DB::Client;
use Hearth::DB::Schema;
use Hearth::Exporters ();
use Hearth::DB::Cluster ();

# Feature module `db`: PostgreSQL for the suite. The manifest gates the
# distribution's postgresql.service (manager systemd, the default: one node, the pool
# of one) or, with manager patroni, etcd and Patroni's unit on every member of a
# cluster (Hearth::DB::Cluster, docs/db.md "Managers"); the stock units stay masked there.
#
# What this module adds on top of the units:
#   reconcile (after `hearth enable db` / `hearth apply`):
#     create the `hearth` role and database on the local cluster, store the
#     role's password in /etc/hearth/secrets/db.password, write the top-level
#     `database:` block to /etc/hearth/config.d/database.yml, create the
#     schema_migrations table and apply every module's pending migrations.
#     On a Patroni node every member writes the database: block for the cluster's
#     vip; the role's password and the migrations are the leader's alone.
#   hearth db status   clusters on this machine (pg_lsclusters) + a live probe
#                      (+ the Patroni cluster's members, roles and lag)
#   hearth db psql     psql as the suite's role (or --superuser for postgres)
#   hearth db migrate  apply pending schema migrations
#   hearth db init     what reconcile does, by hand
#   hearth db restart  restart PostgreSQL for a setting that needs one (max_connections): a Patroni cluster's
#                      replicas first, its leader last; --pending only where a restart is pending
#
# The connection limit (docs/db.md, "Connections"): every Hearth daemon holds one idle connection to the suite's
# database, so a suite of thirty nodes with three daemons each sits at ninety before anyone signs in, and
# PostgreSQL's own default of 100 ran out in production (sign-ins and mail lookups refused with "remaining
# connection slots are reserved"). features.db.max_connections, default 200, goes into the single node's
# conf.d file and into the Patroni cluster's shared configuration; the doctor counts the connections in use
# by role and by client node and speaks at 80 % (a note) and 95 % (a problem); db.prom carries the numbers.
#
# The catalog lock (docs/db.md, "Two nodes applying at once"): every statement a node runs as the superuser --
# roles, grants, a feature's schema -- goes through superuser_sql, which runs it in one transaction that first
# takes pg_advisory_xact_lock(hashtext('hearth.catalog')), one key, so ten nodes applying at once queue for
# seconds instead of racing on a catalog row (the retry below stays, as the belt to the braces). An advisory lock
# lives in the database the session is connected to, which here is the database whose catalog the statements
# change: roles and their grants (the cluster's shared catalogs) run connected to postgres, a schema's grants and
# tables connected to the suite's database -- every node that changes the same rows waits at the same lock.
# The lock is the transaction's: COMMIT releases it, psql's exit on an error rolls it back, and PostgreSQL drops
# every advisory lock when the holder's connection ends, so a hearth that crashed or was killed holds nothing.
# No wait is open-ended: features.db.lock_wait_seconds (default 60, at least 5) is set on the transaction as
# lock_timeout, PostgreSQL itself cancels a longer wait, and the error says which lock and what to do.

sub secrets_dir { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }
sub password_file { return secrets_dir() . '/db.password' }

use constant MAX_CONNECTIONS_DEFAULT => 200;    # PostgreSQL's own is 100; about 3 per node of the suite plus the roles, with room (a few MB each)
use constant MAX_CONNECTIONS_MIN     => 10;     # below that nothing of the suite fits (the superuser keeps 3 of them)
use constant CONNECTIONS_NOTE_AT     => 0.80;   # in use / running limit: the doctor notes from here ...
use constant CONNECTIONS_PROBLEM_AT  => 0.95;   # ... and calls it a problem from here
use constant CONNECTIONS_TOP         => 5;      # how many holders ("hearth from 203.0.113.5: 5") the doctor names

sub init ($self, %o) {
    $self->{runner}  = $o{runner};      # injectable command runner (tests)
    $self->{connect} = $o{connect};     # injectable sub ($cfg) -> dbh (tests)
    $self->{http}    = $o{http};        # injectable sub ($port, $path) -> { status, content } (tests; Patroni's and etcd's REST)
    $self->{role_connect} = $o{role_connect};   # injectable sub ($role, $pw, $dbname) -> error text or undef (tests; role_connect_error)
    $self->{sleep}   = $o{sleep};       # injectable sub ($seconds) (tests; the wait between retries of superuser SQL)
    $self->{journal} = $o{journal};     # injectable sub (@lines) (tests; what hearth db restart writes to the journal)
}

sub verbs ($self) {
    return (
        { name => 'status',  summary => 'the clusters on this machine and a live connection probe', code => 'cmd_status', root => 1, read => 1 },
        { name => 'psql',    args => '[--superuser] [psql args]', summary => "a psql session as the suite's role (or as postgres)", code => 'cmd_psql', root => 1 },
        { name => 'init',    summary => 'create the role, database and schema bookkeeping (what enable does)', code => 'cmd_init', root => 1 },
        { name => 'migrate', args => '[<module>]', summary => 'apply pending schema migrations', code => 'cmd_migrate', root => 1 },
        { name => 'restart', args => '[--pending]', summary => 'restart PostgreSQL for a setting that needs it (a cluster: the replicas first, the leader last; --pending: only where one is pending)', code => 'cmd_restart', root => 1 },
    );
}

# ---- helpers ------------------------------------------------------------------

sub runner ($self) { return $self->{runner} // \&run_cmd }
sub manager ($self) { return $self->fcfg->{manager} // 'systemd' }
sub patroni ($self) { return $self->manager eq 'patroni' ? 1 : 0 }
sub db_cfg ($self) { return $self->config->load->{database} }
# features.db.max_connections, or the default; check() says when the value is not a number
sub max_connections ($self) { my $v = $self->fcfg->{max_connections}; return (defined $v && $v =~ /^\d+$/ && $v >= MAX_CONNECTIONS_MIN) ? $v + 0 : MAX_CONNECTIONS_DEFAULT }
# features.db.lock_wait_seconds: how long a node waits at a database lock another node's apply holds (Hearth::DB::Schema: default 60, at least 5)
sub lock_wait_seconds ($self) { return Hearth::DB::Schema::lock_wait_seconds({ features => { db => $self->fcfg } }) }
# one line into the journal (ident hearth, as the fleet's lines: journalctl -t hearth)
sub journal ($self, @l) {
    return $self->{journal}->(@l) if $self->{journal};
    require Sys::Syslog;
    Sys::Syslog::openlog('hearth', 'ndelay,pid', 'daemon') unless $self->{syslog}++;
    Sys::Syslog::syslog('info', '%s', "db $_") for @l;
}

# ---- the Patroni cluster's hooks (Hearth::DB::Cluster); every one a no-op under manager systemd ----

# the units whose names depend on the machine: etcd and patroni@<ver>-<name>
sub units ($self) { return $self->patroni ? Hearth::DB::Cluster::units($self) : () }
# started without waiting: an etcd member of a fresh cluster is not ready before the others are up, and
# Patroni's unit is ordered after it, so a blocking start of either would hang the first member's enable
sub units_nowait ($self) { return $self->patroni ? Hearth::DB::Cluster::units($self) : () }
sub pre_install ($self, @missing) { return $self->patroni ? Hearth::DB::Cluster::pre_install($self, @missing) : () }
sub prepare ($self) { return $self->patroni ? Hearth::DB::Cluster::prepare($self) : () }
# the vip feature's track script (Hearth::VIP): Patroni's /leader answers 200 on the leader only, so the
# leader holds the cluster's vip and a switchover moves it; the weight decides, the leader always wins
sub vip_track ($self) { return { script => '/usr/bin/curl -sf -o /dev/null http://127.0.0.1:8008/leader', interval => 2, fall => 2, rise => 2, weight => 0, preempt => 1 } }   # weight 0: a member that is not the leader is FAULT for the vip -- only a leader ever holds it; between leaders nobody does (a client waits, it never lands on a replica)
# the fleet screen: the cluster as this member sees it (hearth status --json, the db row's `cluster`)
sub status_extra ($self) { return $self->patroni ? { cluster => Hearth::DB::Cluster::cluster_state($self) } : {} }

# pg_lsclusters -> [ { version, cluster, port, status, owner, data_dir, log } ]
sub clusters ($self) {
    my ($rc, $out, $err) = $self->runner->('pg_lsclusters', '--no-header');
    return [] if $rc == 127;                        # postgresql-common not installed
    die "pg_lsclusters failed: " . ($err || $out) . "\n" if $rc != 0;
    my @c;
    for my $line (split /\n/, $out) {
        my @f = split ' ', $line;
        next unless @f >= 6;
        my ($ver, $name, $port, $status, $owner, $dir, @log) = @f;
        push @c, { version => $ver, cluster => $name, port => $port, status => $status, owner => $owner, data_dir => $dir, log => join(' ', @log) };
    }
    return \@c;
}

sub connect ($self) {
    my $cfg = $self->config->load;
    return $self->{connect} ? $self->{connect}->($cfg) : Hearth::DB::Client->connect($cfg);
}

sub status_text ($self) {
    my $c = eval { $self->clusters } // [];
    return Hearth::DB::Cluster::status_text($self) if $self->patroni;
    return 'no cluster yet' unless @$c;
    return join(', ', map { "pg $_->{version}/$_->{cluster} :$_->{port} $_->{status}" } @$c);
}

sub check ($self) {
    my (@problems, @notes);
    push @problems, "listen address '$_' is not an IPv4 address" for grep { !Hearth::Util::valid_ipv4($_) } $self->listen_addrs;
    push @problems, "allow network '$_' must be like 203.0.113.0/24" for grep { !/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/ } $self->allow_nets;
    push @problems, 'allow lists networks but listen names no address: nobody can reach the cluster from outside' if scalar($self->allow_nets) && !scalar($self->listen_addrs) && !$self->patroni;
    push @problems, 'max_connections must be a whole number of connections, at least ' . MAX_CONNECTIONS_MIN . ' (the default is ' . MAX_CONNECTIONS_DEFAULT . ': about three per node of the suite, plus the roles)'
        if defined $self->fcfg->{max_connections} && ($self->fcfg->{max_connections} !~ /^\d+$/ || $self->fcfg->{max_connections} < MAX_CONNECTIONS_MIN);
    push @problems, 'lock_wait_seconds must be a whole number of seconds, at least ' . Hearth::DB::Schema::LOCK_WAIT_MIN . ' (the default is ' . Hearth::DB::Schema::LOCK_WAIT_DEFAULT . ': how long an apply waits at a database lock that another node holds)'
        if defined $self->fcfg->{lock_wait_seconds} && ($self->fcfg->{lock_wait_seconds} !~ /^\d+$/ || $self->fcfg->{lock_wait_seconds} < Hearth::DB::Schema::LOCK_WAIT_MIN);
    my ($cp, $cn) = Hearth::DB::Cluster::check($self);
    push @problems, @$cp;
    push @notes, @$cn;
    my $cfg = eval { $self->config->load };
    my $db = $cfg ? $cfg->{database} : undef;
    if (defined $db) { push @problems, Hearth::DB::Client::validate($db) }
    elsif ($self->patroni) { push @notes, 'no database: block yet; `sudo hearth apply` (or hearth db init) writes it for the cluster' }
    else { push @notes, 'no database: block yet; `sudo hearth apply` (or hearth db init) provisions the hearth role and database once postgresql runs' }
    # a cluster that runs but cannot be used is a problem a unit check misses
    if ($self->manager eq 'systemd') {
        my ($arc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', 'postgresql.service');
        if ($arc == 0) {
            my $c = $self->clusters;
            push @problems, 'postgresql is running but no cluster is online (pg_lsclusters)' unless grep { $_->{status} =~ /online/ } @$c;
            if (defined $db && !@problems && Hearth::DB::Client::secret_readable($cfg)) { eval { $self->connect->selectrow_array('SELECT 1'); 1 } or push @problems, 'cannot connect to the database as the suite role: ' . errmsg($@) }
        }
    }
    elsif ($self->patroni && !@problems) {                # etcd, patroni, this member's role and lag, the vip in database.host
        my ($dp, $dn) = Hearth::DB::Cluster::doctor($self);
        push @problems, @$dp;
        push @notes, @$dn;
        if (defined $db && !@problems && Hearth::DB::Client::secret_readable($cfg)) {
            unless (eval { $self->connect->selectrow_array('SELECT 1'); 1 }) {
                my $err = errmsg($@);
                my ($p, $n) = $self->role_password_mismatch($err);        # the leader names the fix; a replica points at the leader
                push @problems, $p // "cannot connect to the database as the suite role: $err";
                push @notes, $n if defined $n;
            }
        }
    }
    # the connections: how full the limit is, by role and client node, and a configured limit postgres does not run yet --
    # this node's own postgres over the socket (a Patroni member's own copy: the leader's is where the clients are); the
    # numbers go to db.prom for the metrics server while here
    if (my $s = $self->connection_survey) {
        my ($sp, $sn) = $self->connection_lines($s);
        push @problems, @$sp;
        push @notes, @$sn;
        $self->write_metrics($s);
    }
    return Hearth::Exporters::merge_check($self, { problems => \@problems, notes => \@notes });
}

# ---- the connections: in use against the limit, by role and by client node ------------------------------
#
# PostgreSQL refuses the client past max_connections (the last superuser_reserved_connections of them, 3, are
# the superuser's: "remaining connection slots are reserved" is that), and every Hearth daemon keeps one idle
# connection open for its life: the login and the API on a login node, five on a search node, a pdns per dns
# node, bad-ips on every node. The count is taken from this node's own postgres over the socket as postgres --
# root; a plain user's `hearth status` gets nothing and says nothing -- in two queries: the running limit, then
# the client backends grouped by role and client address (the socket counts as "local").

use constant SURVEY_SQL => "SELECT usename, coalesce(host(client_addr), 'local'), count(*) FROM pg_stat_activity WHERE backend_type = 'client backend' GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2";

# { max, reserved, used, rows => [ { role, client, n }, ... ] } (rows by size), or undef when postgres does not answer here
sub connection_survey ($self) {
    my $port = $self->local_port // return undef;
    my @psql = ('runuser', '-u', 'postgres', '--', 'psql', '-X', '-At', '-p', $port, '-d', 'postgres', '-c');
    my ($rc, $out) = $self->runner->(@psql, "SELECT current_setting('max_connections'), current_setting('superuser_reserved_connections')");
    return undef unless $rc == 0 && ($out // '') =~ /^\s*(\d+)\|(\d+)\s*$/;
    my %s = (max => $1 + 0, reserved => $2 + 0, used => 0, rows => []);
    ($rc, $out) = $self->runner->(@psql, SURVEY_SQL);
    return undef unless $rc == 0;
    for my $line (split /\n/, $out // '') {
        my ($role, $client, $n) = split /\|/, $line, -1;
        next unless defined $n && $n =~ /^\d+$/;
        push @{ $s{rows} }, { role => $role, client => $client, n => $n + 0 };
        $s{used} += $n;
    }
    return \%s;
}

# the doctor's words (problems, notes): the configured limit postgres does not run yet -- a restart is pending, and
# only the verb does it --, and the limit filling up: a note from 80 %, a problem from 95 %, with the biggest holders
# by role and client node, so the fix is plain (which daemon, which node)
sub connection_lines ($self, $s) {
    my (@p, @n);
    return (\@p, \@n) unless $s && $s->{max};
    my $share = $s->{used} / $s->{max};
    if ($self->max_connections != $s->{max}) {
        my $how = $self->patroni ? 'Patroni restarts the replicas first, the leader last, a few seconds each' : 'postgresql restarts, a few seconds';
        push @{ $share > CONNECTIONS_NOTE_AT ? \@p : \@n }, 'max_connections ' . $self->max_connections . " is set but PostgreSQL still runs with $s->{max}: `sudo hearth db restart` applies it ($how)";
    }
    if ($share >= CONNECTIONS_NOTE_AT) {
        my @rows = @{ $s->{rows} };
        my @top = map { ($_->{client} eq 'local' ? "$_->{role} over the socket" : "$_->{role} from $_->{client}") . ": $_->{n}" } splice(@rows, 0, CONNECTIONS_TOP);
        my $more = 0; $more += $_->{n} for @rows;
        push @{ $share >= CONNECTIONS_PROBLEM_AT ? \@p : \@n },
            sprintf('database connections: %d of %d in use (%.0f %%; the last %d are the superuser\'s): %s%s -- features.db.max_connections raises the limit (about three per node of the suite, plus the roles)',
                    $s->{used}, $s->{max}, 100 * $share, $s->{reserved}, join(', ', @top), ($more ? " and $more more" : ''));
    }
    return (\@p, \@n);
}

# db.prom for the node exporter's textfile collector (docs/metrics-exposed.md): the running limit, the configured one (a
# difference is a pending restart), the connections in use, and one series per role and client address
sub metrics_file ($self) { return Hearth::Exporters::textfile_dir() . '/db.prom' }
sub metrics_text ($self, $s) {
    my $q = sub ($v) { return ($v // '') =~ s/(["\\])/\\$1/gr };
    my @l = ('# HELP hearth_db_max_connections The max_connections this node\'s PostgreSQL runs with.', '# TYPE hearth_db_max_connections gauge', "hearth_db_max_connections $s->{max}",
             '# HELP hearth_db_max_connections_configured features.db.max_connections as hearth apply set it; a difference from the running value is a pending restart.', '# TYPE hearth_db_max_connections_configured gauge', 'hearth_db_max_connections_configured ' . $self->max_connections,
             '# HELP hearth_db_connections_used Client connections open on this node\'s PostgreSQL (pg_stat_activity, client backends).', '# TYPE hearth_db_connections_used gauge', "hearth_db_connections_used $s->{used}",
             '# HELP hearth_db_connections Client connections by database role and by the client\'s address (local: over the socket).', '# TYPE hearth_db_connections gauge');
    push @l, map { sprintf('hearth_db_connections{role="%s",client="%s"} %d', $q->($_->{role}), $q->($_->{client}), $_->{n}) } @{ $s->{rows} };
    return join("\n", @l) . "\n";
}
# into the textfile directory when it is there (the metrics feature brought it); 1 when written. Never dies: the numbers are a courtesy
sub write_metrics ($self, $s) {
    return 0 unless -d Hearth::Exporters::textfile_dir();
    return eval { spew_atomic($self->metrics_file, $self->metrics_text($s), 0644); 1 } ? 1 : 0;
}

# The suite's role cannot authenticate while the superuser opens this node's postgres over the socket: the role's
# password in the database is not the file's. How it happens on a Patroni cluster: the members enabled with secrets
# of their own, one won the bootstrap and set the role's password from its file, the secrets aligned by export|import
# afterwards -- the role kept the first one; every node then says "password authentication failed for user hearth"
# and the login is down, and only the leader's apply (_migrate) puts it right. Returns (problem, note): the problem
# on the leader, the note on a replica (its problem stays the plain "cannot connect"), nothing when it is not this.
sub role_password_mismatch ($self, $err) {
    return () unless $self->patroni && ($err // '') =~ /password authentication failed/ && $self->_superuser_answers;
    my $what = "the hearth role's password in the database is not the one in " . password_file();
    my $why  = '(the members were enabled with secrets of their own? join them with hearth export | hearth import)';
    return ("$what: hearth apply resets it $why", undef) if Hearth::DB::Cluster::is_leader($self);
    my $st = Hearth::DB::Cluster::cluster_state($self);
    return (undef, "$what: hearth apply on the leader" . ($st && defined $st->{leader} ? " ($st->{leader})" : '') . " resets it $why");
}

# does the superuser open this node's postgres over the socket? Then the cluster is up and answering, and a role
# that cannot authenticate has the wrong password rather than a dead database
sub _superuser_answers ($self) {
    my $port = $self->local_port // return 0;
    my ($rc, $out) = $self->runner->('runuser', '-u', 'postgres', '--', 'psql', '-X', '-At', '-p', $port, '-d', 'postgres', '-c', 'SELECT 1');
    return ($rc == 0 && ($out // '') =~ /^\s*1\s*$/) ? 1 : 0;
}

# ---- the postgres exporter (docs/metrics-exposed.md) ------------------------------------------------
#
# prometheus-postgres-exporter runs as the OS user prometheus and connects over the cluster's unix
# socket, where pg_hba's `local all all peer` lets an OS user in as the role of the same name: a role
# named prometheus with pg_monitor (read-only statistics) and no password anywhere. The DSN goes in an
# environment file of hearth's that the unit reads after the distribution's (a later file wins).

sub exporter_unit { return 'prometheus-postgres-exporter.service' }
sub exporter_env_file { return ($ENV{HEARTH_ETC} // '/etc/hearth') . '/metrics/postgres-exporter.env' }
sub exporter_role { return 'prometheus' }
sub exporter_env_text ($self) {
    my $s = Hearth::DB::Client::settings($self->config->load);
    return "# Managed by hearth (db feature, metrics) -- do not edit. The postgres exporter's connection: the OS user prometheus\n"
         . "# over the cluster's socket (peer authentication), the suite's database. No password: pg_hba trusts the socket's user.\n"
         . "DATA_SOURCE_NAME=postgresql://" . exporter_role() . "\@/$s->{name}?host=/var/run/postgresql&sslmode=disable\n";
}
# the role on the local cluster (on a Patroni node: post_init made it; the leader makes it good if not) and the
# unit's environment; nothing on a remote cluster
sub exporter_setup ($self) {
    my @changed;
    my $on = Hearth::Exporters::on($self);
    if ($on && defined $self->local_port && (!$self->patroni || Hearth::DB::Cluster::is_leader($self)) && !$self->role_exists(exporter_role())) {
        $self->superuser_sql('CREATE ROLE ' . exporter_role() . " LOGIN;\nGRANT pg_monitor TO " . exporter_role() . ";\n") unless $self->dry_run;
        push @changed, 'created database role ' . exporter_role() . ' (pg_monitor, for the postgres exporter)';
    }
    my $f = exporter_env_file();
    my $want = $on ? $self->exporter_env_text : '';
    my $have = -f $f ? slurp($f) : '';
    if ($have ne $want) {
        unless ($self->dry_run) { if ($want eq '') { unlink $f } else { make_path((split m{/(?=[^/]+$)}, $f)[0]); spew_atomic($f, $want, 0644) } }
        push @changed, ($want eq '' ? 'removed' : $have eq '' ? 'wrote' : 'updated') . " $f (the postgres exporter's connection)";
    }
    push @changed, Hearth::Exporters::dropin($self, exporter_unit(), "[Service]\nEnvironmentFile=-$f\n");
    return @changed;
}

# ---- other nodes: who may reach this cluster ----------------------------------------------
#
#   features:
#     db:
#       listen: [203.0.113.9]       # addresses postgres binds besides localhost (default: none)
#       allow: [203.0.113.0/24]     # networks that may connect with a password (scram-sha-256)
#
# Written as the cluster's conf.d/hearth.conf (with max_connections, which postgres reads at start as well) and a
# pg_hba line; a change restarts postgres -- the pool of one has no replica to keep up, a restart is seconds.

sub listen_addrs ($self) { my $l = $self->fcfg->{listen} // []; return map { lc } (ref $l eq 'ARRAY' ? @$l : ($l)) }
sub allow_nets ($self) { my $a = $self->fcfg->{allow} // []; return (ref $a eq 'ARRAY' ? @$a : ($a)) }
# the firewall feature: 5432 only from the allow networks (nothing when there are none); a Patroni member
# adds the fleet network for postgres, and etcd and the REST API for the other members
sub firewall_ports ($self) {
    return Hearth::DB::Cluster::firewall_ports($self) if $self->patroni;
    my @n = $self->allow_nets; return @n ? ({ port => 5432, proto => 'tcp', from => [@n] }) : ();
}

sub pg_conf_dir ($self, $cluster) { return ($self->{pg_etc} // $ENV{HEARTH_PG_ETC} // '/etc/postgresql') . "/$cluster->{version}/$cluster->{cluster}" }

sub cluster_access_conf ($self) {
    my @l = ('localhost', $self->listen_addrs);
    return "# Managed by hearth (db feature) -- do not edit; change features.db.listen or features.db.max_connections and run `hearth apply`.\n"
         . "listen_addresses = '" . join(', ', @l) . "'\n"
         . "# every Hearth daemon holds one idle connection: about three per node of the suite, plus the roles (docs/db.md, Connections)\n"
         . 'max_connections = ' . $self->max_connections . "\n";
}

# the pg_hba lines hearth owns (between markers), replacing any earlier set
sub hba_block ($self) {
    my @nets = $self->allow_nets;
    return '' unless @nets;
    return join('', "# BEGIN hearth (features.db.allow) -- do not edit between the markers\n",
        (map { sprintf("host    all             all             %-23s scram-sha-256\n", $_) } @nets),
        "# END hearth\n");
}

# returns 1 when postgres must be restarted
sub apply_cluster_access ($self, $online) {
    my $changed = 0;
    my $dir = $self->pg_conf_dir($online);
    return 0 unless -d $dir;
    my $conf = "$dir/conf.d/hearth.conf";
    my $want = $self->cluster_access_conf;            # always there now: max_connections has a value whether or not listen is set
    if (!-f $conf || slurp($conf) ne $want) {
        unless ($self->dry_run) { make_path("$dir/conf.d"); spew_atomic($conf, $want, 0644); my ($u, $g) = ((getpwnam('postgres'))[2], (getgrnam('postgres'))[2]); chown $u, $g, $conf if defined $u && $> == 0 }
        $changed = 1;
    }
    my $hba = "$dir/pg_hba.conf";
    if (-f $hba) {
        my $text = slurp($hba);
        my $block = $self->hba_block;
        my $new = $text =~ s/# BEGIN hearth .*?# END hearth\n//sr;
        $new .= $block if length $block;
        if ($new ne $text) { spew_atomic($hba, $new, 0640) unless $self->dry_run; my ($u, $g) = ((getpwnam('postgres'))[2], (getgrnam('postgres'))[2]); chown $u, $g, $hba if defined $u && $> == 0 && !$self->dry_run; $changed = 1 }
    }
    return $changed;
}

# ---- forget: hearth's lines leave the cluster's config; the cluster itself is the data ----------

sub forget ($self) {
    my @changed;
    if (-f exporter_env_file()) { unlink exporter_env_file() unless $self->dry_run; push @changed, 'removed ' . exporter_env_file() }
    push @changed, Hearth::Exporters::remove_dropin($self, exporter_unit());
    if ($self->patroni) {
        push @changed, Hearth::DB::Cluster::forget($self);
        my $db = $self->db_cfg;
        push @changed, "config.d/database.yml still points at $db->{host} -- edit it if the suite's database lives elsewhere now" if ref $db eq 'HASH' && defined $db->{host};
        return @changed;
    }
    return @changed if $self->manager ne 'systemd';
    my $clusters = eval { $self->clusters } // [];               # pg_lsclusters may already be gone
    for my $c (@$clusters) {
        my $dir  = $self->pg_conf_dir($c);
        my $conf = "$dir/conf.d/hearth.conf";
        if (-f $conf) { unlink $conf unless $self->dry_run; push @changed, "removed $conf" }
        my $hba = "$dir/pg_hba.conf";
        if (-f $hba && (my $t = slurp($hba)) =~ /# BEGIN hearth /) {
            spew_atomic($hba, $t =~ s/# BEGIN hearth .*?# END hearth\n//sr, 0640) unless $self->dry_run;
            push @changed, "removed hearth's lines from $hba";
        }
    }
    my $db = $self->db_cfg;
    push @changed, "config.d/database.yml still points at $db->{host} -- edit it if the suite's database lives elsewhere now"
        if ref $db eq 'HASH' && ($db->{host} // '') =~ /^(127\.0\.0\.1|localhost)$/;
    return @changed;
}

# the cluster holds the suite's whole database: every feature's schema (a Patroni member's is one copy of it)
sub data ($self) {
    my @d;
    if ($self->manager eq 'systemd') {
        my $clusters = eval { $self->clusters } // [];
        push @d, { what => "the PostgreSQL cluster $_->{version}/$_->{cluster}: the suite's whole database, every feature's schema", path => $_->{data_dir}, cluster => $_ } for @$clusters;
    }
    elsif ($self->patroni) {
        my $clusters = eval { $self->clusters } // [];
        push @d, { what => "this member's copy of the PostgreSQL cluster $_->{version}/$_->{cluster} (the other members keep theirs)", path => $_->{data_dir}, cluster => $_ } for @$clusters;
        push @d, Hearth::DB::Cluster::data($self);
    }
    push @d, { what => "the hearth role's password", path => password_file() } if -f password_file();
    push @d, { what => "the cluster's superuser password", path => superuser_password_file() } if $self->manager eq 'systemd' && -f superuser_password_file();
    return @d;
}

sub forget_data ($self) {
    my @changed;
    for my $e ($self->data) {
        if (my $c = $e->{cluster}) {
            unless ($self->dry_run) {
                my ($rc, $out, $err) = $self->runner->('pg_dropcluster', '--stop', $c->{version}, $c->{cluster});
                die "pg_dropcluster $c->{version} $c->{cluster} failed: " . errmsg($err || $out) . "\n" if $rc != 0;
            }
            push @changed, "dropped cluster $c->{version}/$c->{cluster} ($c->{data_dir})";
        }
        elsif (defined $e->{path} && -e $e->{path}) {
            unless ($self->dry_run) { if (-d $e->{path}) { File::Path::remove_tree($e->{path}) } else { unlink $e->{path} } }
            push @changed, "removed $e->{what} ($e->{path})";
        }
    }
    return @changed;
}

# ---- reconcile: provision once the cluster runs ------------------------------------

sub reconcile ($self) {
    return $self->reconcile_patroni if $self->patroni;
    return $self->exporter_setup if $self->manager ne 'systemd';
    my @changed;
    my $c = $self->clusters;
    my ($online) = grep { $_->{status} =~ /online/ } @$c;
    unless ($online) {
        die "no online postgresql cluster yet (pg_lsclusters: " . (@$c ? join('; ', map { "$_->{version}/$_->{cluster} $_->{status}" } @$c) : 'none') . ")\n";
    }
    if ($self->apply_cluster_access($online)) {
        my @l = $self->listen_addrs;
        push @changed, 'postgres listens on ' . (@l ? join(', ', 'localhost', @l) : 'localhost only') . (scalar($self->allow_nets) ? ', allows ' . join(', ', $self->allow_nets) : '') . ', max_connections ' . $self->max_connections;
        unless ($self->dry_run) {
            my ($rc, $out, $err) = $self->runner->('systemctl', '--no-ask-password', 'restart', '--', 'postgresql.service');
            die "postgresql restart failed: " . errmsg($err || $out) . "\n" if $rc != 0;
            push @changed, 'restarted postgresql';
        }
    }
    my $pwf = password_file();
    my ($pw, $new_pw, @pwc) = $self->_ensure_password;
    push @changed, @pwc;
    push @changed, $self->_ensure_superuser_password($online->{port});
    my ($have_role, @rc) = $self->_ensure_role_and_db($online->{port}, $pw, $new_pw);
    push @changed, @rc;
    my $db = $self->db_cfg;
    my %want = (host => '127.0.0.1', port => $online->{port} + 0, name => 'hearth', user => 'hearth', password_file => $pwf);
    if (!$db || grep { ($db->{$_} // '') ne $want{$_} } keys %want) {
        $self->config->update_dropin('database', sub ($doc) { $doc->{database} = \%want },
            "# The suite's database connection. `hearth db init` wrote it for the local cluster;\n# point it at a remote cluster or pgbouncer by hand if that is where the data lives.\n")
            unless $self->dry_run;
        push @changed, 'database: block written (config.d/database.yml)';
    }
    push @changed, $self->_migrate($online->{port}, $pw, $new_pw, $have_role, sub { $self->connect }) unless $self->dry_run;
    push @changed, $self->exporter_setup;
    return @changed;
}

# A Patroni member: the database: block for the cluster (the vip, or this member's own address when there
# is none) on every member; then, on the leader alone, the role's password, what post_init should have made
# and the migrations -- over the leader's own loopback, so it needs no vip to be up to provision itself.
sub reconcile_patroni ($self) {
    my @changed;
    my $pwf = password_file();
    my ($pw, $new_pw, @pwc) = $self->_ensure_password;
    push @changed, @pwc;
    my $host = Hearth::DB::Cluster::vip($self) // Hearth::DB::Cluster::own_address($self) // die "this node's address is not among features.db.cluster.members\n";
    my $db = $self->db_cfg;
    my %want = (host => $host, port => Hearth::DB::Cluster::PG_PORT, name => 'hearth', user => 'hearth', password_file => $pwf);
    if (!$db || grep { ($db->{$_} // '') ne $want{$_} } keys %want) {
        $self->config->update_dropin('database', sub ($doc) { $doc->{database} = \%want },
            "# The suite's database connection. `hearth db init` wrote it for the Patroni cluster (features.db.cluster):\n# the cluster's vip, or this member's own address while there is none.\n")
            unless $self->dry_run;
        push @changed, "database: block written (config.d/database.yml): $host";
    }
    return (@changed, $self->exporter_setup) unless Hearth::DB::Cluster::is_leader($self);
    # the parameters Hearth owns in the cluster's shared configuration (max_connections): edit-config when the running
    # cluster has another value; never a restart (Hearth::DB::Cluster::sync_parameters says what applies it)
    push @changed, Hearth::DB::Cluster::sync_parameters($self);
    my $port = Hearth::DB::Cluster::PG_PORT;
    my ($have_role, @rc) = $self->_ensure_role_and_db($port, $pw, $new_pw);
    push @changed, @rc;
    push @changed, $self->_migrate($port, $pw, $new_pw, $have_role, sub { $self->connect_local }) unless $self->dry_run;
    push @changed, $self->exporter_setup;
    return @changed;
}

# the suite's connection settings, pointed at this node's own postgres (the leader provisioning itself)
sub connect_local ($self) {
    my $cfg = $self->config->load;
    my $local = { %$cfg, database => { %{ $cfg->{database} // {} }, host => '127.0.0.1' } };
    return $self->{connect} ? $self->{connect}->($local) : Hearth::DB::Client->connect($local);
}

# The cluster's superuser gets a password, kept in db.superuser.password, as a Patroni cluster has from its
# setup: a node of the suite whose database: block points here acts as the superuser with it over the network
# (the features' roles and schemas, "for other modules" below); hearth export | hearth import carries it. The
# socket keeps peer authentication, nothing on this node needs the password. Once: the file's presence says so.
sub _ensure_superuser_password ($self, $port) {
    my $f = superuser_password_file();
    return () if -f $f;
    my $pw = _random(32);
    unless ($self->dry_run) {
        $self->_superuser_sql($port, "ALTER ROLE postgres WITH PASSWORD '$pw';\n");
        write_secret($f, $pw);
    }
    return ("wrote $f (the cluster's superuser password: a node whose database: block points here provisions its roles with it; hearth export | hearth import carries it)");
}

# the hearth role's password: read, or made and written; returns ($pw, $new, @changed)
sub _ensure_password ($self) {
    my $pwf = password_file();
    return (read_secret($pwf), 0) if -f $pwf;
    my $pw = _random(32);
    write_secret($pwf, $pw) unless $self->dry_run;
    return ($pw, 1, "wrote $pwf");
}

# role + database on the local cluster, as the postgres superuser; the password travels on psql's
# stdin, never on a command line. Returns (role existed already?, @changed).
sub _ensure_role_and_db ($self, $port, $pw, $new_pw) {
    my @changed;
    my ($have_role, $have_db, $reads_all) = $self->_exists($port);
    my @sql;
    push @sql, "CREATE ROLE hearth LOGIN;" unless $have_role;
    push @sql, "ALTER ROLE hearth WITH LOGIN PASSWORD '$pw';" if !$have_role || $new_pw;
    # the suite's role reads every schema, the ones other roles own too (pdns, badips): a backup from another node
    # dumps as this role, and a dump that cannot LOCK a table it does not own fails as a whole
    push @sql, "GRANT pg_read_all_data TO hearth;" unless $reads_all;
    push @sql, "CREATE DATABASE hearth OWNER hearth TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C.UTF-8' LC_CTYPE 'C.UTF-8';" unless $have_db;
    $self->_superuser_sql($port, join("\n", @sql) . "\n") if @sql && !$self->dry_run;
    push @changed, 'created role hearth' unless $have_role;
    push @changed, 'set the role password' if $have_role && $new_pw;
    push @changed, 'granted the role pg_read_all_data (dumps read every schema)' unless $reads_all;
    push @changed, 'created database hearth' unless $have_db;
    return ($have_role, @changed);
}

# connect as the suite's role (through $connect), make the stored password fit the role if it no longer
# does, and apply every module's pending migrations. Returns @changed.
sub _migrate ($self, $port, $pw, $new_pw, $have_role, $connect) {
    my @changed;
    my $dbh = eval { $connect->() };
    if (!$dbh && $have_role && !$new_pw) {           # the stored password no longer fits the role: make it fit
        $self->_superuser_sql($port, "ALTER ROLE hearth WITH LOGIN PASSWORD '$pw';\n");
        push @changed, 'reset the role password from ' . password_file();
        $dbh = $connect->();
    }
    die $@ unless $dbh;
    my $schema = Hearth::DB::Schema->new(dbh => $dbh, cfg => $self->config->load);
    $schema->ensure;
    my $applied = $schema->apply_all;
    push @changed, map { "migrated $_ to " . sprintf('%03d', $applied->{$_}[-1]{version}) } sort keys %$applied;
    return @changed;
}

# ---- for other modules: the database's superuser, wherever the database is ----------------------
#
# A feature with a role of its own (pdns, badips, mail, roundcube) provisions it through here. The
# superuser is reached one of two ways (superuser_access):
#   local   an online cluster on this node (on a Patroni member: the leader): `runuser -u postgres psql`
#           over the socket, as always
#   remote  the configured database over the network as postgres, with the cluster's superuser password
#           from /etc/hearth/secrets/db.superuser.password -- which a Patroni member wrote at its setup, a
#           systemd-managed cluster writes on its first reconcile, and `hearth import` brings to every
#           other node of the suite. psql gets it in the environment of that one child: never on a
#           command line, never in a message.
# Neither possible: the reason says what brings it (docs/db.md, "Roles of the features on a shared database").

sub superuser_password_file { return secrets_dir() . '/' . Hearth::DB::Cluster::SUPERUSER_SECRET }

# the online local cluster's port, or undef (remote database, not up); on a Patroni member: postgres
# running under Patroni here (a replica answers reads; writes are the leader's, superuser_sql insists)
sub local_port ($self) {
    if ($self->patroni) {
        my $st = Hearth::DB::Cluster::patroni_state($self);
        return ($st && ($st->{state} // '') eq 'running') ? Hearth::DB::Cluster::PG_PORT : undef;
    }
    return undef if $self->manager ne 'systemd';
    my $c = eval { $self->clusters } // [];
    my ($online) = grep { $_->{status} =~ /online/ } @$c;
    return $online ? $online->{port} : undef;
}

sub _local_host ($h) { return ($h // '127.0.0.1') =~ /^(?:127\.|localhost$|::1$)/ ? 1 : 0 }

# How this node reaches the database as the superuser, in list context: ({ via => 'local', port }, undef),
# ({ via => 'remote', host, port, password_file }, undef), or (undef, the reason with the fix).
sub superuser_access ($self) {
    my $port = $self->local_port;
    if (defined $port) {
        return ({ via => 'local', port => $port }, undef) unless $self->patroni && !Hearth::DB::Cluster::is_leader($self);
        # a replica: the leader is behind the vip, reached like any other node of the suite reaches it
        return (undef, 'this node is a replica of the Patroni cluster: run this on the leader (hearth db status names it)') unless defined Hearth::DB::Cluster::vip($self);
    }
    my $cfg = eval { $self->config->load };
    my $db = $cfg ? $cfg->{database} : undef;
    return (undef, 'no database: block here (hearth enable db provisions a cluster; hearth import points this node at the suite\'s)') unless ref $db eq 'HASH' && %$db;
    my $s = Hearth::DB::Client::settings($cfg);
    return (undef, "no postgresql cluster is online here (database.host is $s->{host})") if _local_host($s->{host}) && !defined $port;
    my $f = superuser_password_file();
    return (undef, "no password for the superuser of the database on $s->{host} here: hearth import from a node of the suite brings $f") unless -f $f;
    return ({ via => 'remote', host => $s->{host}, port => $s->{port}, password_file => $f }, undef);
}

# psql as the superuser, local or remote: @$pre before the connection, @$post after it (-f -, -c ...)
sub _psql ($self, $su, $pre, $db, $post, $opt = {}) {
    return $self->runner->('runuser', '-u', 'postgres', '--', 'psql', '-X', @$pre, '-p', $su->{port}, '-d', $db, @$post, $opt) if $su->{via} eq 'local';
    local $ENV{PGPASSWORD} = read_secret($su->{password_file});      # this child's environment only
    my ($rc, $out, $err) = $self->runner->('psql', '-X', @$pre, '-h', $su->{host}, '-p', $su->{port}, '-U', 'postgres', '-d', $db, @$post, $opt);
    $err = 'psql is not installed here: apt install postgresql-client (hearth apply installs it with the feature)' if $rc == 127;
    return ($rc, $out, $err);
}

# a password in an error message (CREATE ROLE ... PASSWORD '...' echoed back by psql) is never shown
sub _no_passwords ($text) { return ($text // '') =~ s/(PASSWORD\s+)'[^']*'/$1'...'/gr }

# Two nodes applying at once (a pool's members, `hearth fleet apply`) run GRANT and role statements on the one shared
# database at the same moment, and PostgreSQL refuses the loser of a race on a catalog row with "tuple concurrently
# updated" (seen on two mail nodes: a re-apply fixed it). Such a statement is not wrong, only early: it is run again
# after a short wait, a few times, before it is an error. Nothing else is retried -- a syntax error or a missing
# database fails the first time, as before.
use constant SQL_RETRIES => 4;
sub _sql_racy ($err) { return ($err // '') =~ /tuple concurrently (?:updated|deleted)|could not serialize access|deadlock detected/ ? 1 : 0 }
sub _sleep ($self, $s) { return $self->{sleep} ? $self->{sleep}->($s) : select(undef, undef, undef, $s) }
# $run->() -> ($rc, $out, $err): run until it succeeds, or fails for a reason that is not a race, or the tries are up
sub _retry_sql ($self, $run) {
    my @r;
    for my $try (1 .. SQL_RETRIES + 1) {
        @r = $run->();
        last unless $r[0] != 0 && _sql_racy($r[2] || $r[1]) && $try <= SQL_RETRIES;
        $self->_sleep(0.5 * $try);
    }
    return @r;
}

# The catalog lock around the SQL (the header above; docs/db.md "Two nodes applying at once"): one transaction that
# sets the deadline, takes pg_advisory_xact_lock(hashtext('hearth.catalog')) and runs the statements; COMMIT
# releases the lock. psql keeps the lock's row instead of printing it (\gset), so the SQL's own output stays the
# output; ON_ERROR_STOP ends psql at the first error and the open transaction rolls back with its connection.
# CREATE DATABASE and DROP DATABASE cannot run inside a transaction block (PostgreSQL's rule): such a line -- one
# line, as the callers write it -- goes after the COMMIT, unlocked. A database is made once, by one node, and the
# role that owns it was made in the locked part before it.
use constant CATALOG_LOCK_SQL => "SELECT pg_advisory_xact_lock(hashtext('hearth.catalog')) AS locked \\gset\n";
sub _under_catalog_lock ($sql, $wait) {
    my (@tx, @after);
    push @{ /^\s*(?:CREATE|DROP)\s+DATABASE\b/i ? \@after : \@tx }, $_ for split /^/m, $sql;
    my $tx = join '', @tx;
    return join('', @after) unless $tx =~ /\S/;
    $tx .= "\n" unless $tx =~ /\n\z/;
    return "BEGIN;\nSET LOCAL lock_timeout = '${wait}s';\n" . CATALOG_LOCK_SQL . $tx . "COMMIT;\n" . join('', @after);
}
sub _lock_wait_error ($wait) { return Hearth::DB::Schema::lock_wait_error($wait, 'the roles and grants') }

# run SQL as the postgres superuser (SQL on stdin, never argv), under the catalog lock; dies with the reason when the
# superuser is out of reach, and with the plain lock error when the wait for another node's apply ran out
sub superuser_sql ($self, $sql, $db = 'postgres') {
    my ($su, $why) = $self->superuser_access;
    die "cannot run SQL as the database superuser: $why\n" unless $su;
    my $wait = $self->lock_wait_seconds;
    my ($rc, $out, $err) = $self->_retry_sql(sub { $self->_psql($su, [ '-q', '-v', 'ON_ERROR_STOP=1' ], $db, [ '-f', '-' ], { stdin => _under_catalog_lock($sql, $wait) }) });
    die _lock_wait_error($wait) . "\n" if $rc != 0 && Hearth::DB::Schema::lock_timed_out($err || $out);
    die "superuser SQL failed: " . _no_passwords(errmsg($err || $out)) . ( _sql_racy($err || $out) ? ' (another node was changing the same catalog row at the same moment, ' . SQL_RETRIES . ' retries; run hearth apply again)' : '') . "\n" if $rc != 0;
    return $out;
}

# one value from a superuser query (-At), or undef when the superuser is out of reach
sub superuser_value ($self, $query, $db = 'postgres') {
    my ($su) = $self->superuser_access;
    return undef unless $su;
    my ($rc, $out, $err) = $self->_psql($su, ['-At'], $db, [ '-c', $query ]);
    die "superuser query failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return $out =~ s/\s+\z//r;
}

sub role_exists ($self, $role) { return ($self->superuser_value("SELECT count(*) FROM pg_roles WHERE rolname = '$role'") // 0) + 0 }

# can $role open the configured database (or $dbname) from here with $pw? undef when it can, else the error
sub role_connect_error ($self, $role, $pw, $dbname = undef) {
    return $self->{role_connect}->($role, $pw, $dbname) if $self->{role_connect};
    my $s = Hearth::DB::Client::settings($self->config->load);
    my $dbh = eval { DBI->connect(Hearth::DB::Client::dsn({ %$s, name => $dbname // $s->{name} }), $role, $pw, { RaiseError => 1, PrintError => 0, AutoCommit => 1, AutoInactiveDestroy => 1 }) };
    return undef if $dbh;
    return Hearth::DB::Client::clean_error($@ || $DBI::errstr // 'unknown error');
}

# A feature's own role on the suite's database (docs/db.md, "Roles of the features on a shared database"):
#   $db->ensure_role('pdns', password => $pw, new => $new_pw, file => $pwf, sql => "ALTER ROLE pdns SET search_path = pdns;\n")
# Made with this node's password when it is missing, wherever the database is. When it exists already, the
# rule: the node that hosts the cluster sets passwords; every other node carries the same secret file
# (hearth export | hearth import). So on a local cluster a password file just made here is set on the role
# (the other nodes import from here, as before); on a database elsewhere the role's password is never
# changed -- the nodes that use the role have it, this one must get it the same way -- the file is tried
# against the role instead, and a file that does not open it is the error, with the fix. Without the
# superuser (no cluster here, no superuser password) the role must exist and open with the file.
# Returns @changed; dies with the fix.
sub ensure_role ($self, $role, %o) {
    my $pw = $o{password} // die "ensure_role: no password\n";
    my $file = $o{file} // 'this node\'s secret file';
    my ($su, $why) = $self->superuser_access;
    my $s = Hearth::DB::Client::settings($self->config->load);
    unless ($su) {
        my $err = $self->role_connect_error($role, $pw, $o{database}) // return ();
        die "the $role role cannot connect to the database on $s->{host}:$s->{port} ($err); this node cannot make or fix it: $why\n";
    }
    unless ($self->role_exists($role)) {
        $self->superuser_sql("CREATE ROLE $role LOGIN PASSWORD '$pw';\n" . ($o{sql} // '')) unless $self->dry_run;
        return ("created database role $role" . ($su->{via} eq 'remote' ? " on $s->{host}" : ''));
    }
    if ($su->{via} eq 'local') {
        return () unless $o{new};
        $self->superuser_sql("ALTER ROLE $role WITH LOGIN PASSWORD '$pw';\n") unless $self->dry_run;
        return ("set the $role role password");
    }
    my $err = $self->role_connect_error($role, $pw, $o{database}) // return ();
    die "the $role role exists on $s->{host} with another password than $file has: hearth import from a node that has it (every node that uses the role carries the same password, docs/db.md)\n"
        if $err =~ /password authentication failed/;
    die "the $role role exists on $s->{host} but cannot connect from here: $err\n";
}

# the feature's doctor line for its role on a database this node does not host: does the role open it with the
# file? Nothing on the node of the cluster (the db feature's doctor speaks there) or when the secret is not readable.
sub role_doctor ($self, $role, %o) {
    my $file = $o{file} // return ();
    return () unless -r $file;
    my $cfg = eval { $self->config->load } or return ();
    return () unless ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    my $s = Hearth::DB::Client::settings($cfg);
    return () if _local_host($s->{host}) || defined $self->local_port;
    my $pw = eval { read_secret($file) } // return ();
    my $err = $self->role_connect_error($role, $pw, $o{database}) // return ();
    my $line = "the $role role cannot connect to the database on $s->{host}:$s->{port} ($err)";
    return ($line) unless $err =~ /password authentication failed/;
    my ($su, $why) = $self->superuser_access;
    return ($line . ($su ? ': sudo hearth apply makes the role, or says that it exists with another password' : "; this node cannot make it: $why, then sudo hearth apply"));
}

# (role exists?, database exists?) on the local cluster
sub _exists ($self, $port) {
    my ($rc, $out, $err) = $self->runner->('runuser', '-u', 'postgres', '--', 'psql', '-X', '-At', '-p', $port, '-d', 'postgres', '-c',
        "SELECT (SELECT count(*) FROM pg_roles WHERE rolname = 'hearth'), (SELECT count(*) FROM pg_database WHERE datname = 'hearth'), (SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member JOIN pg_roles g ON g.oid = m.roleid WHERE r.rolname = 'hearth' AND g.rolname = 'pg_read_all_data')");
    die "asking postgres about the hearth role/database failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    my @v = map { /^\d+$/ ? 0 + $_ : 0 } split /\|/, ($out =~ s/\s+//gr), -1;
    return ($v[0] // 0, $v[1] // 0, $v[2] // 0);   # (role exists, database exists, role is in pg_read_all_data)
}

# the local cluster's superuser over the socket (provisioning the suite's own role and database): the same catalog lock
sub _superuser_sql ($self, $port, $sql) {
    my $wait = $self->lock_wait_seconds;
    my ($rc, $out, $err) = $self->_retry_sql(sub { $self->runner->('runuser', '-u', 'postgres', '--', 'psql', '-X', '-q', '-v', 'ON_ERROR_STOP=1', '-p', $port, '-d', 'postgres', '-f', '-', { stdin => _under_catalog_lock($sql, $wait) }) });
    die _lock_wait_error($wait) . "\n" if $rc != 0 && Hearth::DB::Schema::lock_timed_out($err || $out);
    die "superuser SQL on the local cluster failed: " . _no_passwords(errmsg($err || $out)) . "\n" if $rc != 0;
    return 1;
}

sub _random ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9);
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

# ---- verbs ---------------------------------------------------------------------

sub cmd_status ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth db status [--json]\n" if @args;
    my $c = $self->clusters;
    my $db = $self->db_cfg;
    my ($probe, $perr);
    if ($db) {
        my $dbh = eval { $self->connect };
        if ($dbh) {
            $probe = eval { my ($v) = $dbh->selectrow_array('SELECT version()'); $v } // 'connected';
            $probe =~ s/^(PostgreSQL \S+).*/$1/;
        }
        else { $perr = errmsg($@) }
    }
    my $cluster = $self->patroni ? Hearth::DB::Cluster::cluster_state($self) : undef;
    # this member sitting at "creating replica"/"stopped": what Patroni's journal says about it (Hearth::DB::Cluster)
    my $stuck = $cluster ? Hearth::DB::Cluster::stuck_diagnosis($self, { state => $cluster->{state} }) : undef;
    # the probe failed to authenticate while the superuser gets in: the role's password is not the file's
    my ($mismatch, $mismatch_note) = $perr ? $self->role_password_mismatch($perr) : ();
    if ($self->opt('json')) {
        $self->json({ manager => $self->manager, clusters => $c, database => $db, probe => $probe, probe_error => $perr,
                      ($self->patroni ? (cluster => $cluster, stuck => $stuck, role_password => $mismatch // $mismatch_note) : ()) });
        return $perr ? 1 : 0;
    }
    $self->say("manager: " . $self->manager);
    if ($self->patroni) {                           # what `patronictl list` shows, from the REST API on this member
        if ($cluster) {
            $self->say("cluster $cluster->{scope}: this node is " . ($cluster->{role} // 'unknown') . ($cluster->{leader} ? ", the leader is $cluster->{leader}" : ', there is no leader'));
            $self->say(table([ 'MEMBER', 'ADDRESS', 'ROLE', 'STATE', 'TL', 'LAG' ],
                map { [ $_->{name} // '?', $_->{address} // '?', $_->{role} // '?', $_->{state} // '?', $_->{timeline} // '-', defined $_->{lag} ? Hearth::DB::Cluster::lag_text($_->{lag}) : '-' ] } @{ $cluster->{members} }));
            if ($stuck) {
                $self->say("this node has been $stuck->{state}" . (defined $stuck->{age} ? ' for ' . Hearth::DB::Cluster::age_text($stuck->{age}) : '') . ': '
                         . (defined $stuck->{error} ? "the last error in journalctl -u $stuck->{unit}" : "no ERROR line in journalctl -u $stuck->{unit}"));
                $self->say("  $stuck->{error}") if defined $stuck->{error};
                $self->say('  ' . Hearth::DB::Cluster::CLONE_HINT) if $stuck->{clone};
            }
        }
        else { $self->say('cluster: patroni is not answering on this node (journalctl -u ' . join(' -u ', Hearth::DB::Cluster::units($self)) . ')') }
    }
    $self->say(@$c ? table([ 'VERSION', 'CLUSTER', 'PORT', 'STATUS', 'OWNER', 'DATA' ], map { [ $_->{version}, $_->{cluster}, $_->{port}, $_->{status}, $_->{owner}, $_->{data_dir} ] } @$c)
                   : 'no postgresql cluster on this machine');
    if ($db) {
        $self->say(sprintf 'database: %s@%s:%s/%s -- %s', $db->{user} // 'hearth', $db->{host} // '127.0.0.1', $db->{port} // 5432, $db->{name} // 'hearth',
            $probe ? "connected ($probe)" : "NOT CONNECTED: $perr");
        $self->say("  $_") for grep { defined } $mismatch, $mismatch_note;
    }
    else { $self->say('database: not configured yet (sudo hearth apply provisions it once a cluster is online)') }
    return $perr ? 1 : 0;
}

sub cmd_psql ($self, @args) {
    my %o;
    if (@args && $args[0] eq '--superuser') { shift @args; $o{superuser} = 1 }
    if ($o{superuser}) {                          # the local cluster over the socket, or the configured database as postgres
        my ($su, $why) = $self->superuser_access;
        die "$why\n" unless $su;
        exec 'runuser', '-u', 'postgres', '--', 'psql', '-p', $su->{port}, @args or die "cannot run runuser/psql: $!\n" if $su->{via} eq 'local';
        $ENV{PGPASSWORD} = read_secret($su->{password_file});
        exec 'psql', '-h', $su->{host}, '-p', $su->{port}, '-U', 'postgres', '-d', 'postgres', @args or die "cannot run psql: $!\n";
    }
    my $s = Hearth::DB::Client::settings($self->config->load);
    local $ENV{PGPASSWORD} = defined $s->{password_file} ? read_secret($s->{password_file}) : undef;
    exec 'psql', '-h', $s->{host}, '-p', $s->{port}, '-U', $s->{user}, '-d', $s->{name}, @args or die "cannot run psql: $!\n";
}

sub cmd_init ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth db init\n" if @args;
    my @changed = $self->reconcile;
    $self->say(@changed ? map { "  $_" } @changed : 'nothing to do');
    $self->say("this node is not the cluster's leader: the role's password and the migrations are the leader's to do (hearth db status names it)")
        if $self->patroni && !Hearth::DB::Cluster::is_leader($self);
    return 0;
}

# A restart for a setting PostgreSQL reads at start (max_connections). On a Patroni cluster: `patronictl restart
# <scope> <members> --force` for the replicas first, then for the leader -- a replica must never run a smaller
# max_connections than its leader, so the order matters, and patronictl's own order is the members' names --,
# each a few seconds; with --pending patronictl restarts only the members Patroni marked (the others answer that
# the conditions are not met, which is fine). On a single node: postgresql.service, with --pending only when
# pg_settings says a setting waits. Every command goes to the journal.
sub cmd_restart ($self, @args) {
    my $o = $self->getopts(\@args, 'pending');
    die "usage: hearth db restart [--pending]\n" if @args;
    my @flag = ($o->{pending} ? ('--pending') : ());
    if ($self->patroni) {
        my $ver = Hearth::DB::Cluster::pg_version($self) // die "no PostgreSQL server is installed here\n";
        my $st = Hearth::DB::Cluster::cluster_state($self) // die 'patroni is not answering on this node (journalctl -u ' . join(' -u ', Hearth::DB::Cluster::units($self)) . ")\n";
        my @members = grep { defined $_->{name} } @{ $st->{members} };
        my @leader   = map { $_->{name} } grep { ($_->{role} // '') =~ /leader|primary|master/ } @members;
        my @replicas = map { $_->{name} } grep { ($_->{role} // '') !~ /leader|primary|master/ } @members;
        die "the cluster has no members Patroni knows of\n" unless @members;
        for my $set ([ 'the replicas', @replicas ], [ 'the leader', @leader ]) {
            my ($what, @names) = @$set;
            next unless @names;
            my @cmd = ('patronictl', '-c', Hearth::DB::Cluster::config_file($self, $ver), 'restart', Hearth::DB::Cluster::scope($self, $ver), @names, @flag, '--force');
            $self->say("restarting $what (" . join(', ', @names) . ')' . ($o->{pending} ? ' where a restart is pending' : ''));
            my ($rc, $out, $err) = $self->runner->(@cmd);
            $self->journal("restart: @cmd -> " . ($rc == 0 ? 'ok' : "failed ($rc)") . (length($out // '') ? ': ' . join(' / ', grep { length } split /\n/, $out) : ''));
            die "patronictl restart failed: " . errmsg($err || $out) . "\n" if $rc != 0;
            $self->say(map { "  $_" } grep { length } split /\n/, $out // '');
        }
        return 0;
    }
    my $port = $self->local_port // die "no postgresql cluster is online here\n";
    if ($o->{pending}) {
        my ($rc, $out) = $self->runner->('runuser', '-u', 'postgres', '--', 'psql', '-X', '-At', '-p', $port, '-d', 'postgres', '-c', 'SELECT count(*) FROM pg_settings WHERE pending_restart');
        if ($rc == 0 && ($out // '') =~ /^\s*0\s*$/) { $self->say('no setting waits for a restart'); return 0 }
    }
    my ($rc, $out, $err) = $self->runner->('systemctl', '--no-ask-password', 'restart', '--', 'postgresql.service');
    $self->journal('restart: systemctl restart postgresql.service -> ' . ($rc == 0 ? 'ok' : "failed ($rc)"));
    die "postgresql restart failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    $self->say('restarted postgresql.service');
    return 0;
}

sub cmd_migrate ($self, @args) {
    $self->getopts(\@args);
    my ($module) = @args;
    die "usage: hearth db migrate [<module>]\n" if @args > 1;
    die "this node is not the cluster's leader: run the migrations on the leader (hearth db status names it)\n" if $self->patroni && !Hearth::DB::Cluster::is_leader($self);
    my $schema = Hearth::DB::Schema->new(dbh => $self->connect, cfg => $self->config->load);
    $schema->ensure;
    my $applied = defined $module ? { $module => [ $schema->apply($module) ] } : $schema->apply_all;
    my @lines = map { my $m = $_; map { sprintf '  %s: %03d_%s', $m, $_->{version}, $_->{name} } @{ $applied->{$m} } } sort keys %$applied;
    $self->say(@lines ? ('applied:', @lines) : 'schema up to date');
    return 0;
}

1;
