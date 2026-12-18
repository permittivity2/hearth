package Hearth::DB;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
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

sub secrets_dir { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }
sub password_file { return secrets_dir() . '/db.password' }

sub init ($self, %o) {
    $self->{runner}  = $o{runner};      # injectable command runner (tests)
    $self->{connect} = $o{connect};     # injectable sub ($cfg) -> dbh (tests)
    $self->{http}    = $o{http};        # injectable sub ($port, $path) -> { status, content } (tests; Patroni's and etcd's REST)
}

sub verbs ($self) {
    return (
        { name => 'status',  summary => 'the clusters on this machine and a live connection probe', code => 'cmd_status', root => 1, read => 1 },
        { name => 'psql',    args => '[--superuser] [psql args]', summary => "a psql session as the suite's role (or as postgres)", code => 'cmd_psql', root => 1 },
        { name => 'init',    summary => 'create the role, database and schema bookkeeping (what enable does)', code => 'cmd_init', root => 1 },
        { name => 'migrate', args => '[<module>]', summary => 'apply pending schema migrations', code => 'cmd_migrate', root => 1 },
    );
}

# ---- helpers ------------------------------------------------------------------

sub runner ($self) { return $self->{runner} // \&run_cmd }
sub manager ($self) { return $self->fcfg->{manager} // 'systemd' }
sub patroni ($self) { return $self->manager eq 'patroni' ? 1 : 0 }
sub db_cfg ($self) { return $self->config->load->{database} }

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
        if (defined $db && !@problems && Hearth::DB::Client::secret_readable($cfg)) { eval { $self->connect->selectrow_array('SELECT 1'); 1 } or push @problems, 'cannot connect to the database as the suite role: ' . errmsg($@) }
    }
    return Hearth::Exporters::merge_check($self, { problems => \@problems, notes => \@notes });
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
# Written as the cluster's conf.d/hearth.conf and a pg_hba line; a change restarts postgres.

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
    return "# Managed by hearth (db feature) -- do not edit; change features.db.listen and run `hearth apply`.\nlisten_addresses = '" . join(', ', @l) . "'\n";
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
    my $want = $self->cluster_access_conf;
    if ($self->listen_addrs || -f $conf) {
        if (!$self->listen_addrs) { if (-f $conf) { unlink $conf unless $self->dry_run; $changed = 1 } }
        elsif (!-f $conf || slurp($conf) ne $want) {
            unless ($self->dry_run) { make_path("$dir/conf.d"); spew_atomic($conf, $want, 0644); my ($u, $g) = ((getpwnam('postgres'))[2], (getgrnam('postgres'))[2]); chown $u, $g, $conf if defined $u && $> == 0 }
            $changed = 1;
        }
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
        push @changed, 'postgres listens on ' . (@l ? join(', ', 'localhost', @l) : 'localhost only') . (scalar($self->allow_nets) ? ', allows ' . join(', ', $self->allow_nets) : '');
        unless ($self->dry_run) {
            my ($rc, $out, $err) = $self->runner->('systemctl', '--no-ask-password', 'restart', '--', 'postgresql.service');
            die "postgresql restart failed: " . errmsg($err || $out) . "\n" if $rc != 0;
            push @changed, 'restarted postgresql';
        }
    }
    my $pwf = password_file();
    my ($pw, $new_pw, @pwc) = $self->_ensure_password;
    push @changed, @pwc;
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
    my $schema = Hearth::DB::Schema->new(dbh => $dbh);
    $schema->ensure;
    my $applied = $schema->apply_all;
    push @changed, map { "migrated $_ to " . sprintf('%03d', $applied->{$_}[-1]{version}) } sort keys %$applied;
    return @changed;
}

# ---- for other modules: the local cluster's superuser, when there is one ------------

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

# run SQL as the postgres superuser on the local cluster (SQL on stdin, never argv)
sub superuser_sql ($self, $sql, $db = 'postgres') {
    my $port = $self->local_port // die "no local postgresql cluster to run superuser SQL on (remote database: do this by hand)\n";
    die "this node is a replica of the Patroni cluster: run this on the leader (hearth db status names it)\n" if $self->patroni && !Hearth::DB::Cluster::is_leader($self);
    my ($rc, $out, $err) = $self->runner->('runuser', '-u', 'postgres', '--', 'psql', '-X', '-q', '-v', 'ON_ERROR_STOP=1', '-p', $port, '-d', $db, '-f', '-', { stdin => $sql });
    die "superuser SQL failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return $out;
}

# one value from a superuser query (-At), or undef
sub superuser_value ($self, $query, $db = 'postgres') {
    my $port = $self->local_port // return undef;
    my ($rc, $out, $err) = $self->runner->('runuser', '-u', 'postgres', '--', 'psql', '-X', '-At', '-p', $port, '-d', $db, '-c', $query);
    die "superuser query failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return $out =~ s/\s+\z//r;
}

sub role_exists ($self, $role) { return ($self->superuser_value("SELECT count(*) FROM pg_roles WHERE rolname = '$role'") // 0) + 0 }

# (role exists?, database exists?) on the local cluster
sub _exists ($self, $port) {
    my ($rc, $out, $err) = $self->runner->('runuser', '-u', 'postgres', '--', 'psql', '-X', '-At', '-p', $port, '-d', 'postgres', '-c',
        "SELECT (SELECT count(*) FROM pg_roles WHERE rolname = 'hearth'), (SELECT count(*) FROM pg_database WHERE datname = 'hearth'), (SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member JOIN pg_roles g ON g.oid = m.roleid WHERE r.rolname = 'hearth' AND g.rolname = 'pg_read_all_data')");
    die "asking postgres about the hearth role/database failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    my @v = map { /^\d+$/ ? 0 + $_ : 0 } split /\|/, ($out =~ s/\s+//gr), -1;
    return ($v[0] // 0, $v[1] // 0, $v[2] // 0);   # (role exists, database exists, role is in pg_read_all_data)
}

sub _superuser_sql ($self, $port, $sql) {
    my ($rc, $out, $err) = $self->runner->('runuser', '-u', 'postgres', '--', 'psql', '-X', '-q', '-v', 'ON_ERROR_STOP=1', '-p', $port, '-d', 'postgres', '-f', '-', { stdin => $sql });
    die "creating the hearth role/database failed: " . errmsg($err || $out) . "\n" if $rc != 0;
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
    if ($self->opt('json')) {
        $self->json({ manager => $self->manager, clusters => $c, database => $db, probe => $probe, probe_error => $perr, ($self->patroni ? (cluster => $cluster) : ()) });
        return $perr ? 1 : 0;
    }
    $self->say("manager: " . $self->manager);
    if ($self->patroni) {                           # what `patronictl list` shows, from the REST API on this member
        if ($cluster) {
            $self->say("cluster $cluster->{scope}: this node is " . ($cluster->{role} // 'unknown') . ($cluster->{leader} ? ", the leader is $cluster->{leader}" : ', there is no leader'));
            $self->say(table([ 'MEMBER', 'ADDRESS', 'ROLE', 'STATE', 'TL', 'LAG' ],
                map { [ $_->{name} // '?', $_->{address} // '?', $_->{role} // '?', $_->{state} // '?', $_->{timeline} // '-', defined $_->{lag} ? Hearth::DB::Cluster::lag_text($_->{lag}) : '-' ] } @{ $cluster->{members} }));
        }
        else { $self->say('cluster: patroni is not answering on this node (journalctl -u ' . join(' -u ', Hearth::DB::Cluster::units($self)) . ')') }
    }
    $self->say(@$c ? table([ 'VERSION', 'CLUSTER', 'PORT', 'STATUS', 'OWNER', 'DATA' ], map { [ $_->{version}, $_->{cluster}, $_->{port}, $_->{status}, $_->{owner}, $_->{data_dir} ] } @$c)
                   : 'no postgresql cluster on this machine');
    if ($db) {
        $self->say(sprintf 'database: %s@%s:%s/%s -- %s', $db->{user} // 'hearth', $db->{host} // '127.0.0.1', $db->{port} // 5432, $db->{name} // 'hearth',
            $probe ? "connected ($probe)" : "NOT CONNECTED: $perr");
    }
    else { $self->say('database: not configured yet (sudo hearth apply provisions it once a cluster is online)') }
    return $perr ? 1 : 0;
}

sub cmd_psql ($self, @args) {
    my %o;
    if (@args && $args[0] eq '--superuser') { shift @args; $o{superuser} = 1 }
    if ($o{superuser}) {
        my $c = $self->clusters;
        my ($online) = grep { $_->{status} =~ /online/ } @$c;
        die "no online postgresql cluster on this machine\n" unless $online;
        exec 'runuser', '-u', 'postgres', '--', 'psql', '-p', $online->{port}, @args or die "cannot run runuser/psql: $!\n";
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

sub cmd_migrate ($self, @args) {
    $self->getopts(\@args);
    my ($module) = @args;
    die "usage: hearth db migrate [<module>]\n" if @args > 1;
    die "this node is not the cluster's leader: run the migrations on the leader (hearth db status names it)\n" if $self->patroni && !Hearth::DB::Cluster::is_leader($self);
    my $schema = Hearth::DB::Schema->new(dbh => $self->connect);
    $schema->ensure;
    my $applied = defined $module ? { $module => [ $schema->apply($module) ] } : $schema->apply_all;
    my @lines = map { my $m = $_; map { sprintf '  %s: %03d_%s', $m, $_->{version}, $_->{name} } @{ $applied->{$m} } } sort keys %$applied;
    $self->say(@lines ? ('applied:', @lines) : 'schema up to date');
    return 0;
}

1;
