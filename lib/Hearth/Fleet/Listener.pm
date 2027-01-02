package Hearth::Fleet::Listener;
use v5.36;
use parent 'Hearth::Daemon';
use File::Path qw(make_path);
use JSON::PP ();
use POSIX ();
use Hearth;
use Hearth::Exporters ();
use Hearth::Fleet::Sign ();
use Hearth::Fleet::Client;
use Hearth::Fleet::Overview ();
use Hearth::DB::Client ();
use Hearth::Util qw(slurp valid_ipv4 node_label cert_covers);

# Feature module `fleet` (docs/fleet.md): the fleet listener, hearth-fleet.service --
# Hearth::Fleet::App behind /usr/bin/hearth-fleet, answering the fleet's masters over
# HTTPS on this node's fleet address, port 8470, with the node certificate the
# certificates feature issues. The verbs a person runs (`hearth fleet key|allow|deny|
# nodes|ask|run|forget`) are the top-level fleet command's (Hearth::Fleet); this module
# is the listener's lifecycle: the directories, the certificate name, the firewall rule,
# the restart on a new certificate, the health check.
#
# Unlike the other Hearth daemons it listens on the fleet address, not the loopback, has
# no nginx site, and runs as root: it runs `hearth status --json` as root and starts
# systemd jobs (hearth apply, the upgrade). Hearth::Daemon's reconcile is kept: wait
# for the daemon, restart one left from an older hearthd.
#
#   features:
#     fleet:
#       enabled: true
#       address: 203.0.113.9     # where to listen (default: the fleet address -- the fleet.nodes entry
#                                #  that is this node's, else the address on the metrics node's network,
#                                #  else the first global IPv4)
#       port: 8470
#       cache_seconds: 30        # a status/doctor answer is served to every master asking within this window (0: never)
#       canary: 203.0.113.9      # hearth fleet upgrade|apply: the node upgraded first, alone (default: the first plain pool member)
#       parallel: 10             # ... and how many nodes at most in one wave after it (docs/fleet.md "Upgrading the fleet")
#       overview: true           # refresh the fleet overview here (default: where the login feature or the metrics
#                                #  server is; a master key alone does not make a node ask the fleet every minute)
#   fleet:
#     masters:                   # who may ask (hearth fleet allow writes this file: config.d/fleet-masters.yml)
#       - key: hearth-key ed25519 <base64> node1
#         from: [203.0.113.9]
#     dns: 203.0.113.9           # a node without the dns feature: the dns node whose listener publishes its
#                                #  DNS-01 proofs (docs/fleet.md, "DNS-01 through the listener"); noted by the doctor

sub daemon       ($self) { return 'fleet' }
sub default_port ($self) { return 8470 }
sub verbs        ($self) { return () }        # the verbs are `hearth fleet ...`, the top-level command
sub http_sites   ($self) { return () }        # no site: the masters speak to the listener itself

# the overview timer (hearth fleet overview --write every minute, docs/fleet.md "The fleet screen") runs on a
# node that asks the fleet -- a master key here and fleet.nodes set -- AND reads the overview: this node is the
# metrics server (fleet.prom) or the login feature runs here (the admin page), or features.fleet.overview: true
# (false turns it off even there). What it writes goes into the realm's database as well as a file here, so a
# login node that is not a master anyway reads the masters' overview from the database and needs no key and no
# timer of its own. Elsewhere the unit is not the feature's, and reconcile() stops one left from an earlier rule:
# a node that holds a key only to prove DNS-01 through the dns node must not ask the whole fleet every minute.
use constant REFRESH_TIMER => 'hearth-fleet-refresh.timer';
use constant REQUESTS_TIMER => 'hearth-fleet-requests.timer';
sub units ($self) { return (($self->refreshes_overview ? (REFRESH_TIMER) : ()), ($self->runs_requests ? (REQUESTS_TIMER) : ())) }
# the admin requests worker (hearth fleet requests run every minute, docs/fleet.md "Admin requests and facts") runs on every
# node that can reach the realm's database -- a database block here; an edge or the backup server has none and runs nothing
sub runs_requests ($self) { return $self->has_database }
sub is_master ($self) { my $f = $self->config->load->{fleet}; return (-f $self->master_key_file && ref $f eq 'HASH' && ref $f->{nodes} eq 'ARRAY' && @{ $f->{nodes} }) ? 1 : 0 }
# ($yes, $why): is the overview read on this node (Hearth::Fleet::Overview::consumed_here, the feature's own config first)
sub overview_consumed ($self) {
    my $cfg = $self->config->load;
    my %c = %$cfg; $c{features} = { %{ $cfg->{features} // {} }, fleet => { %{ $cfg->{features}{fleet} // {} }, %{ $self->fcfg // {} } } };
    return Hearth::Fleet::Overview::consumed_here(\%c);
}
sub refreshes_overview ($self) { return ($self->is_master && ($self->overview_consumed)[0]) ? 1 : 0 }
sub overview_file ($self) { return Hearth::Fleet::Overview::file() }
# does this node have a database block (the realm's database carries the overview; an edge or the backup server has none)
sub has_database ($self) { my $cfg = $self->config->load; return (ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} }) ? 1 : 0 }

# the fleet schema (fleet.overview, schema/fleet/) where this node has a database block: its pending migrations are
# applied on every apply, like the other modules' (docs/db.md) -- so the table is there before the first refresh,
# on the db node (whose own apply migrates every module) and on a node pointed at a remote cluster alike. No
# database block: nothing to do. A database that cannot be reached is not this feature's error: nothing is said
# here, the doctor says so when it matters (a refreshing master). In tests, `migrate => sub` stands in.
sub migrate ($self) {
    return $self->{migrate}->($self) if $self->{migrate};
    return () unless $self->has_database;
    my @out = eval {
        require Hearth::DB::Schema;
        my $cfg = $self->config->load;
        my $schema = Hearth::DB::Schema->new(dbh => Hearth::DB::Client->connect($cfg), cfg => $cfg);
        if ($self->dry_run) { my @p = $schema->pending('fleet'); return @p ? ('would migrate fleet to ' . sprintf('%03d', $p[-1]{version})) : () }
        $schema->ensure;
        my @d = $schema->apply('fleet');
        @d ? ('migrated fleet to ' . sprintf('%03d', $d[-1]{version})) : ();
    };
    return @out;
}
sub cache_seconds ($self) { return $self->fcfg->{cache_seconds} }    # how long the listener serves a kept status/doctor answer (App.pm; default 30, 0 off)

sub fleet_dir { return $ENV{HEARTH_FLEET_DIR} // '/etc/hearth/fleet' }
sub state_dir { return $ENV{HEARTH_FLEET_STATE} // '/var/lib/hearth/fleet' }
sub tls_dir   { return $ENV{HEARTH_TLS_DIR} // '/etc/hearth/tls' }      # the certificates feature's files
sub cert_file ($self) { return tls_dir() . '/node-fullchain.crt' }
sub key_file  ($self) { return tls_dir() . '/node.key' }
sub master_key_file ($self) { return fleet_dir() . '/master.key' }
sub seen_file ($self) { return $ENV{HEARTH_FLEET_SEEN} // (state_dir() . '/seen.json') }

sub init ($self, %o) { $self->SUPER::init(%o); $self->{node_ips} = $o{node_ips}; $self->{probe} = $o{probe}; $self->{node_probe} = $o{node_probe}; $self->{migrate} = $o{migrate} }

# ---- where it listens ----------------------------------------------------------------------

sub node_ips ($self) { return @{ $self->{node_ips} } if $self->{node_ips}; my $cli = $self->cli or return (); return $cli->node->ipv4_addresses }
sub address  ($self) { return $self->fcfg->{address} // Hearth::Exporters::own_address($self, $self->node_ips) // '127.0.0.1' }
sub port     ($self) { return $self->fcfg->{port} // $self->default_port }
sub listen   ($self) { return 'https://' . $self->address . ':' . $self->port }
sub listen_url ($self) { return $self->listen . '?cert=' . $self->cert_file . '&key=' . $self->key_file }   # what hearth-fleet daemon binds
sub url      ($self) { return $self->listen }

# this node's name in the certificate: <first label of the hostname>.<base_domain>
sub node_name ($self) {
    my $cli = $self->cli;
    return node_label($cli ? $cli->node->hostname : '') . '.' . lc($self->config->load->{base_domain});
}
sub tls_names ($self) { return ($self->node_name) }

# a new certificate: the daemon reads its files at start, so it restarts
sub tls_changed ($self) {
    return ('would restart hearth-fleet (new certificate)') if $self->dry_run;
    $self->_run('systemctl', '--no-ask-password', 'restart', '--', $self->unit);
    return ('restarted hearth-fleet (new certificate)');
}

# the listener re-reads the configuration when it changes on disk (hearth fleet allow takes effect at once): no
# restart for a config change (Hearth::Daemon::config_changed), which would cut off a master mid-ask
sub config_restarts ($self) { return 0 }

# the refresh timer tied here under an earlier rule (a master key alone) or a feature since turned off (login
# disabled, the metrics server moved): stopped and untied -- the apply step only knows the units a module lists
sub reconcile ($self) { return ($self->_refresh_timer_off, $self->_requests_timer_off, $self->SUPER::reconcile) }
sub _refresh_timer_off ($self) {
    return () if $self->refreshes_overview;
    my $cli = $self->cli;
    my $sd = $cli && $cli->can('systemd') ? eval { $cli->systemd } : undef;
    my ($arc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', REFRESH_TIMER);
    my $tied = $sd && ($sd->has_want(REFRESH_TIMER) || -e $sd->dropin_path(REFRESH_TIMER));
    return () unless $arc == 0 || $tied;
    my (undef, $why) = $self->is_master ? $self->overview_consumed : (undef, -f $self->master_key_file ? 'fleet.nodes is not set' : 'no master key here');
    return ('would stop ' . REFRESH_TIMER . " (the fleet overview is not refreshed here: $why)") if $self->dry_run;
    $self->_run('systemctl', '--no-ask-password', 'stop', '--', REFRESH_TIMER) if $arc == 0;
    if ($sd) { $sd->remove_want(REFRESH_TIMER); $sd->remove_dropin(REFRESH_TIMER) }     # the apply step reloads systemd at its end
    return ('stopped ' . REFRESH_TIMER . " (the fleet overview is not refreshed here: $why)");
}
# the requests timer where the database block went (a node re-pointed, an edge that had one): stopped and untied the same way
sub _requests_timer_off ($self) {
    return () if $self->runs_requests;
    my $cli = $self->cli;
    my $sd = $cli && $cli->can('systemd') ? eval { $cli->systemd } : undef;
    my ($arc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', REQUESTS_TIMER);
    my $tied = $sd && ($sd->has_want(REQUESTS_TIMER) || -e $sd->dropin_path(REQUESTS_TIMER));
    return () unless $arc == 0 || $tied;
    my $why = 'admin requests live in the realm\'s database, and this node has no database block';
    return ('would stop ' . REQUESTS_TIMER . " ($why)") if $self->dry_run;
    $self->_run('systemctl', '--no-ask-password', 'stop', '--', REQUESTS_TIMER) if $arc == 0;
    if ($sd) { $sd->remove_want(REQUESTS_TIMER); $sd->remove_dropin(REQUESTS_TIMER) }
    return ('stopped ' . REQUESTS_TIMER . " ($why)");
}

# ---- the admin page: facts, and the fleet.upgrade request (docs/fleet.md "Admin requests and facts") ---------------

# hearthd here, the version apt would install, and how many nodes this node asks (a master; null elsewhere)
sub admin_facts ($self) {
    require Hearth::Fleet;
    my $f = $self->config->load->{fleet};
    my $n = ref $f eq 'HASH' ? $f->{nodes} : undef;
    my $master = $self->is_master;
    return { hearthd => $Hearth::VERSION, candidate => Hearth::Fleet::apt_candidate_of($self->runner), master => ($master ? JSON::PP::true : JSON::PP::false),
             nodes => ($master ? scalar(ref $n eq 'ARRAY' ? @$n : defined $n ? 1 : 0) : undef) };
}
sub admin_requests ($self) { return ('fleet.upgrade' => { summary => 'upgrade hearthd on every node of the fleet -- one node first, then waves of one node per pool (what hearth fleet upgrade does, started as a unit of its own on a master)', code => 'request_upgrade' }) }
sub serves_requests ($self) { return $self->is_master }
sub not_master_why ($self) { return -f $self->master_key_file ? 'fleet.nodes is not set in the config' : 'no master key here (sudo hearth fleet key makes one)' }
# the roll-out as a transient unit, so it outlives this worker's run (half an hour over 33 nodes) and the page gets its answer at
# once; its rows go to the journal (hearth fleet upgrade writes them, ident hearth) and to a log file of its own. One roll-out at a time.
sub request_upgrade ($self, $args) {
    die "fleet.upgrade: this node asks no nodes (" . $self->not_master_why . ")\n" unless $self->is_master;
    my ($rc, $out) = $self->runner->('systemctl', 'list-units', '--plain', '--no-legend', '--state=active,activating', 'hearth-upgrade-*');
    my ($busy) = ($out // '') =~ /^\s*(hearth-upgrade-\S+?)(?:\.service)?\s/m;
    die "a roll-out is already running as $busy (journalctl -t hearth follows it; its log is /var/log/hearth-fleet-upgrade-*.log)\n" if $busy;
    my $stamp = POSIX::strftime('%Y%m%d-%H%M%S', localtime);
    my ($unit, $log) = ("hearth-upgrade-$stamp", "/var/log/hearth-fleet-upgrade-$stamp.log");
    $self->_run('systemd-run', '--unit', $unit, '--collect', '-p', "StandardOutput=append:$log", '-p', "StandardError=append:$log", '--', ($ENV{HEARTH_BIN} // '/usr/bin/hearth'), 'fleet', 'upgrade');
    my $host = eval { $self->cli->node->hostname } // 'this node';
    return ("started as $unit on $host; each node's line goes to the journal (journalctl -t hearth) and to $log");
}

# ---- who may ask -----------------------------------------------------------------------------

sub masters ($self) { return Hearth::Fleet::Sign::parse_masters($self->config->load->{fleet}) }   # (\@good, \@bad)
sub seen ($self) {
    my $f = $self->seen_file;
    my $s = -f $f ? eval { JSON::PP->new->decode(slurp($f)) } : undef;
    return ref $s eq 'HASH' ? $s : {};
}

# the firewall feature: 8470 only from the masters' addresses, never from everyone; no masters, no hole
sub firewall_ports ($self) {
    my ($good) = $self->masters;
    my %seen;
    my @from = grep { !$seen{$_}++ } map { m{/} ? $_ : "$_/32" } map { @{ $_->{from} } } @$good;
    return @from ? ({ port => $self->port, proto => 'tcp', from => \@from }) : ();
}

# ---- lifecycle -------------------------------------------------------------------------------

# root-only directories: the key's, the state's (pinned names, job logs, who asked); and the fleet schema in the
# realm's database where this node has one (migrate, above)
sub prepare ($self) {
    my @changed;
    for my $d (fleet_dir(), state_dir(), state_dir() . '/jobs') {
        next if -d $d;
        unless ($self->dry_run) { make_path($d, { mode => 0700 }); chmod 0700, $d }
        push @changed, "made $d (root only)";
    }
    push @changed, $self->migrate;
    return @changed;
}

# the listener's health: an unsigned /healthz over TLS without verifying the chain (the probe asks whether
# it answers; whether the certificate is right is check()'s question, answered from the certificate file).
# Inside the listener itself -- it runs `hearth status` for a master, and that status checks this feature
# -- the probe would wait on the one process that is busy running us: being asked is the proof it answers.
sub health ($self) {
    return { up => 1, answers => 1, hearthd => $Hearth::VERSION, inside => 1 } if $ENV{HEARTH_FLEET_INSIDE};
    return $self->{probe}->($self) if $self->{probe};
    my $h = Hearth::Fleet::Client->probe($self->address, port => $self->port, timeout => 3);
    unless ($h->{answers}) { sleep 1; $h = Hearth::Fleet::Client->probe($self->address, port => $self->port, timeout => 3) }   # busy with a master's status?
    return $h;
}

# fleet.dns: the dns node(s) this one asks to publish its DNS-01 proofs (a node without the dns feature), in order
sub fleet_dns_nodes ($self) { return Hearth::Util::fleet_dns_nodes($self->config->load) }
# ... and whether one's listener answers: { answers, node, hearthd, error } -- never this node's own listener (it
# would be the one process asking), that case is judged from the config alone
sub fleet_dns_health ($self, $node) {
    return $self->{node_probe}->($node) if $self->{node_probe};
    return Hearth::Fleet::Client->probe($node, port => $self->port, timeout => 3);
}

# the names in the node certificate, read from the file (the certificates feature's reader); undef when unknown
sub cert_names ($self) {
    my $cli = $self->cli or return undef;
    my $c = eval { $cli->module('certificates') } or return undef;
    my $info = eval { $c->cert_info($c->cert_file) } or return undef;
    return ref $info->{names} eq 'ARRAY' ? $info->{names} : undef;
}

sub check ($self) {
    my (@problems, @notes);
    push @problems, "address must be an IPv4 address (got '" . $self->address . "')" unless valid_ipv4($self->address);
    push @problems, "port must be a number (got '" . $self->port . "')" unless $self->port =~ /^\d+$/;
    push @problems, "cache_seconds must be a whole number of seconds (got '" . $self->cache_seconds . "'; the listener uses 30)" if defined $self->cache_seconds && (ref $self->cache_seconds || $self->cache_seconds !~ /^\d+$/);
    # the roll-out in waves (Hearth::Fleet::plan_waves; docs/fleet.md "Upgrading the fleet"): how many nodes at most in one wave, and the node upgraded first
    push @problems, "parallel must be a whole number of nodes, at least 1 (got '" . (ref $self->fcfg->{parallel} ? 'a list' : $self->fcfg->{parallel}) . "'; hearth fleet upgrade uses 10)" if defined $self->fcfg->{parallel} && (ref $self->fcfg->{parallel} || $self->fcfg->{parallel} !~ /^[1-9]\d*$/);
    push @problems, "canary must name one node (an address of fleet.nodes, or a node's name)" if defined $self->fcfg->{canary} && (ref $self->fcfg->{canary} || $self->fcfg->{canary} !~ /\S/);
    my $name = $self->node_name;
    if (!-f $self->cert_file || !-f $self->key_file) { push @notes, 'no certificate yet (hearth apply issues one)' }
    else {
        my $h = $self->health;
        push @problems, 'hearth-fleet is not answering on ' . $self->listen . " ($h->{error}; journalctl -u " . $self->unit . ')' unless $h->{answers};
        my $names = $self->cert_names // ($h->{answers} ? $h->{names} : undef);
        push @problems, "the certificate does not carry this node's name $name (hearth cert renew)" if ref $names eq 'ARRAY' && !cert_covers($names, $name);
    }
    my ($good, $bad) = $self->masters;
    push @problems, "fleet.masters: $_" for @$bad;
    if (@$good) {
        my $seen = $self->seen;
        push @notes, "$_->{label} has never asked this node" for grep { !$seen->{ $_->{key} } } @$good;
        push @notes, 'no master key on this node (hearth fleet key) -- only needed to ask other nodes' unless -f $self->master_key_file;
    }
    else { push @notes, 'no master may ask this node yet: on the master, hearth fleet key; here, hearth fleet allow "<that line>" --from <its address>' }
    if (my @dns = $self->fleet_dns_nodes) {
        my $cli = $self->cli;
        my $dns_here = $cli && eval { $cli->config->is_enabled('dns') };
        my @mine = grep { my $d = $_; $d eq $self->address || grep { $_ eq $d } $self->node_ips } @dns;
        my @others = grep { my $d = $_; !grep { $_ eq $d } @mine } @dns;
        if ($dns_here) { push @notes, 'fleet.dns ' . join(', ', @others) . " is not used here: the dns feature answers this node's own DNS-01 proofs" if @others }
        else {
            push @problems, "fleet.dns names this node ($_), but the dns feature is not enabled here -- the DNS-01 proofs of the nodes that ask it cannot be published" for @mine;
            for my $dns (@others) {
                my $h = $self->fleet_dns_health($dns);
                push @notes, "fleet.dns $dns: " . ($h->{answers} ? 'listener answering' . ($h->{node} ? " ($h->{node})" : '') : "listener not answering ($h->{error})") . ' -- the DNS-01 proofs of this node go through it';
            }
        }
    }
    if ($self->refreshes_overview) {
        # the overview this master keeps every minute (the realm's database and the file here): none yet is a note;
        # old means the timer is not running it; with a database block, the database not taking it is a problem --
        # the login nodes that are not masters would show nothing (or something old) while the file here looks fine
        my ($ov, $info) = Hearth::Fleet::Overview::load(cfg => $self->config->load, path => $self->overview_file);
        if (!$ov) { push @notes, 'no fleet overview yet (hearth-fleet-refresh.timer writes it within a minute; sudo hearth fleet overview --write now)' }
        elsif ((my $age = Hearth::Fleet::Overview::age($ov)) > Hearth::Fleet::Overview::OLD_AFTER) { push @problems, 'the fleet overview is ' . Hearth::Fleet::Overview::ago($age) . ' old -- hearth-fleet-refresh.timer is not refreshing it (journalctl -u hearth-fleet-refresh)' }
        if ($ov && ref $ov->{nodes} eq 'ARRAY') {
            # every node of the realm should call it the same (realm_name, docs/vault.md): the ones that differ are named
            my %by;
            push @{ $by{ $_->{realm_name} } }, ($_->{hostname} // $_->{name} // '?') for grep { ref $_ eq 'HASH' && $_->{reachable} && defined $_->{realm_name} && length $_->{realm_name} } @{ $ov->{nodes} };
            if (keys %by > 1) {
                my ($main) = sort { @{ $by{$b} } <=> @{ $by{$a} } || $a cmp $b } keys %by;
                push @notes, "realm_name differs between nodes: most say '$main', but " . join('; ', map { "'$_': " . join(', ', sort @{ $by{$_} }) } grep { $_ ne $main } sort keys %by) . ' (set realm_name the same everywhere; hearth export | hearth import carries it to a joining node)';
            }
        }
        if ($info->{db_error}) { push @problems, "the fleet overview does not reach the realm's database: $info->{db_error}" }
        elsif ($info->{database} && $info->{file} && (!$info->{db_row} || $info->{file_at} - ($info->{db_at} // 0) > Hearth::Fleet::Overview::OLD_AFTER)) {
            push @problems, 'the fleet overview is in the file here but ' . ($info->{db_row} ? 'the realm\'s database has one ' . Hearth::Fleet::Overview::ago($info->{file_at} - $info->{db_at}) =~ s/ ago$//r . ' older' : 'not in the realm\'s database')
                          . ' -- the refresh is not writing it there (journalctl -u hearth-fleet-refresh); the other login nodes read the database';
        }
    }
    return { problems => \@problems, notes => \@notes };
}

sub status_text ($self) {
    my $h = $self->health;
    my ($good) = $self->masters;
    my $n = scalar @$good;
    return $h->{answers} ? 'answering on ' . $self->address . ':' . $self->port . ", $n master" . ($n == 1 ? '' : 's') : 'not answering';
}

sub data ($self) {
    return ((-d state_dir() ? { what => 'the pinned node names, the job logs and who asked', path => state_dir() } : ()),
            (-f $self->overview_file ? { what => 'the fleet overview the admin page shows', path => $self->overview_file } : ()),
            ($self->has_database ? { what => 'the fleet overview in the realm\'s database (schema fleet)', db => 1 } : ()));
}

1;
