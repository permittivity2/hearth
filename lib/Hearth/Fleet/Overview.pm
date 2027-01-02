package Hearth::Fleet::Overview;
use v5.36;
use JSON::PP ();
use POSIX qw(strftime);
use Hearth;
use Hearth::DB::Client ();
use Hearth::Util qw(slurp spew_atomic);

# The fleet overview (docs/fleet.md, "The fleet screen"): one structure that says, node by node,
# what each runs and whether it works -- built from every node's `hearth --json status` and
# `hearth --json doctor` as the fleet listeners answer them (Hearth::Fleet->gather_overview asks;
# this module only merges, renders and stores). The same structure feeds the terminal grid
# (`hearth fleet overview`), the admin page of the login (login.<bd>/admin/fleet), the metrics textfile
# (fleet.prom, the Grafana dashboard) and `--json`.
#
# Where it is kept (store/load, below): the overview is realm state, so a master's refresh writes it into
# the realm's database -- the one row fleet.overview (Hearth::Fleet::Store) that every login node shares --
# AND into the file /var/lib/hearth/fleet-overview.json on the master. A reader takes the database row
# while it is fresh (not older than STALE_AFTER, three refreshes), else the fresher of the row and the
# file; a node without a database block (an edge, the backup server) has the file alone. So a login node
# behind an edge's round robin needs no master key and no file of its own.
#
#   my $ov = Hearth::Fleet::Overview::build(answers => [ { node, status => $a, doctor => $d, pin => $p }, ... ],
#                                            features => [ every manifest name here ], now => time,
#                                            from => { hostname => ..., address => ... });
#   $ov->{features}              the columns: every feature any node enables (or runs while off), manifest order
#   $ov->{nodes}[$i]             one row per node asked, in fleet.nodes order:
#     node address, hostname, name (the certificate name pinned), hearthd, reachable (bool), error (one line when not),
#     ok, healthy, ram_mb, ram_avail_mb, disk_avail_mb, uptime_seconds, last_contact, base_domain,
#     vips => [ { feature, address, held } ] (the floating addresses the node reports; docs/redundancy.md),
#     features => { <name> => { state => off|ok|problem|down, problems => [...], notes => [...] } },
#     warnings (node-level, from status), problems (node-level, from the doctor), counts => { ok, problem, down }
#   $ov->{summary}               nodes, reachable, unreachable, features, problems (cells in problem or down), nodes_with_problems
#   $ov->{generated_at}, $ov->{hearth}, $ov->{from}
#   $ov->{written_by}, $ov->{written_at}   set by store(): the master's hostname and when ("from node-a, 40 s ago")
#   $ov->{source}                          set by load(), not kept: 'database' or 'file'
#
# A cell's state: `off` -- not enabled there; `down` -- enabled and one of the units it wants is not running
# (status says so, unit by unit; a unit the feature masks on purpose is not one); `problem` -- running, but status flags it or the doctor names it
# (the words ride along); `ok`. A node without an answer is one row, reachable => false, the error
# the one line the client gives (what to do there), its cells absent.

use constant STATE_VALUE => { off => 0, ok => 1, problem => 2, down => 3 };     # hearth_fleet_feature_state
use constant STALE_AFTER => 180;                                                # seconds: three refreshes (the timer runs every minute)
use constant OLD_AFTER   => 300;                                                # seconds: the doctor's word -- nobody is refreshing it

sub file { return $ENV{HEARTH_FLEET_OVERVIEW} // '/var/lib/hearth/fleet-overview.json' }

# Does hearth-fleet-refresh.timer belong on this node (given that it is a master: a key and fleet.nodes)? Where
# the overview is read: features.fleet.overview: true|false says so by hand; else this node is the metrics
# server (fleet.prom is written here), else the login feature runs here (its admin page shows the grid -- and
# the database carries what this master writes to every other login node, so a login node that is NOT a master
# anyway needs no key for the fleet screen). A master key alone -- a node that only proves DNS-01 through the
# dns node -- does not make a node ask the whole fleet every minute. ($yes, $why)
sub consumed_here ($cfg) {
    my $f = ref $cfg eq 'HASH' && ref $cfg->{features} eq 'HASH' ? $cfg->{features} : {};
    my $fleet = ref $f->{fleet} eq 'HASH' ? $f->{fleet} : {};
    if (defined $fleet->{overview}) {      # a YAML false may load as '' -- bool() reads it as false either way
        return Hearth::Util::bool($fleet->{overview}) ? (1, 'features.fleet.overview: true') : (0, 'features.fleet.overview: false');
    }
    return (1, 'this node is the metrics server: fleet.prom') if ref $f->{metrics} eq 'HASH' && Hearth::Util::bool($f->{metrics}{enabled}) && Hearth::Util::bool($f->{metrics}{server});
    return (1, 'the login feature is enabled here: the admin page shows the grid, and the realm\'s database carries it to every login node') if ref $f->{login} eq 'HASH' && Hearth::Util::bool($f->{login}{enabled});
    return (0, 'nothing here reads it: no login feature, not the metrics server');
}

# ---- the merge ---------------------------------------------------------------------------------

sub build (%o) {
    my $now = $o{now} // time;
    my @names = @{ $o{features} // [] };
    my (%col, @nodes);
    for my $a (@{ $o{answers} // [] }) {
        my $row = _node_row($a, $now);
        push @nodes, $row;
        # the columns: what any node enables (a feature off with a unit still running counts: something is wrong there)
        $col{$_}++ for grep { $row->{features}{$_}{state} ne 'off' } keys %{ $row->{features} };
    }
    my %known = map { $_ => 1 } @names;
    my @features = ((grep { $col{$_} } @names), sort grep { !$known{$_} } keys %col);     # manifest order, then a feature only a newer node knows
    # the cells of the chosen columns only; `off` cells are kept so a reader needs no default
    for my $n (@nodes) {
        next unless $n->{reachable};
        my $f = $n->{features};
        $n->{features} = { map { $_ => ($f->{$_} // { state => 'off', problems => [], notes => [] }) } @features };
        my %c = (ok => 0, problem => 0, down => 0);
        $c{ $_->{state} }++ for grep { $_->{state} ne 'off' } values %{ $n->{features} };
        $n->{counts} = \%c;
    }
    my $reach = grep { $_->{reachable} } @nodes;
    my $cells = 0; $cells += ($_->{counts}{problem} + $_->{counts}{down}) for grep { $_->{reachable} } @nodes;
    my $bad_nodes = grep { !$_->{reachable} || $_->{counts}{problem} || $_->{counts}{down} || @{ $_->{problems} // [] } } @nodes;
    return {
        generated_at => $now, hearth => $Hearth::VERSION, from => $o{from} // {},
        features => \@features, nodes => \@nodes,
        summary => { nodes => scalar @nodes, reachable => $reach, unreachable => @nodes - $reach, features => scalar @features,
                     problems => $cells, nodes_with_problems => $bad_nodes },
    };
}

sub _bool ($v) { return $v ? JSON::PP::true : JSON::PP::false }

# one node's row from its two answers and its pin
sub _node_row ($a, $now) {
    my ($node, $s, $d, $pin) = ($a->{node}, $a->{status} // {}, $a->{doctor} // {}, $a->{pin} // {});
    my $host = ($node // '') =~ s/^[^@]+@//r;
    my %row = (node => $host, name => $pin->{name}, last_contact => $pin->{last_contact});
    if ($s->{error}) {
        # nothing came back: the row says so and what to do; the pin still tells who it was
        my $label = $pin->{name} ? ($pin->{name} =~ s/\..*//r) : undef;
        return { %row, hostname => $label, hearthd => $pin->{hearthd}, reachable => _bool(0), error => $s->{error}, features => {}, warnings => [], problems => [],
                 counts => { ok => 0, problem => 0, down => 0 } };
    }
    # the doctor's problems: "<feature>: ..." lines belong to that feature, the rest to the node
    my (%dp, @node_problems);
    for my $p (@{ $d->{problems} // [] }) {
        if ($p =~ /^([a-z][a-z0-9-]*): (.*)$/s && grep { $_->{name} eq $1 } @{ $s->{features} // [] }) { push @{ $dp{$1} }, $2 } else { push @node_problems, $p }
    }
    my %cells;
    for my $f (@{ $s->{features} // [] }) {
        my $name = $f->{name} // next;
        my @w = map { s/^\Q$name\E: //r } @{ $f->{warnings} // [] };
        my @units = grep { $_->{unit} !~ /^\(/ } @{ $f->{units} // [] };
        # the units the feature wants running (status says so since 0.57: wanted); a unit the feature masks on purpose
        # (certbot.timer under the certificates feature, postgresql.service under patroni) is listed too and is not down.
        # An older node without the flag: a masked unit is taken as one of those
        my @stopped = grep { (defined $_->{wanted} ? $_->{wanted} : $_->{status} ne 'masked') && $_->{status} ne 'active' } @units;
        my ($state, @problems, @notes);
        if (!$f->{enabled}) {
            # off is asserted: a unit still running while the feature is off is the doctor's problem, so it shows
            $state = ($f->{problem} || $dp{$name}) ? 'problem' : 'off';
            push @problems, (map { "$_->{unit} $_->{status} (the feature is off)" } grep { $_->{status} eq 'active' } @units), @{ $dp{$name} // [] } if $state eq 'problem';
        }
        elsif (@stopped && $f->{problem}) {
            $state = 'down';
            push @problems, (map { "$_->{unit} $_->{status}" } @stopped), @w, grep { my $p = $_; !grep { index($p, $_->{unit}) == 0 } @stopped } @{ $dp{$name} // [] };
        }
        elsif ($f->{problem} || $dp{$name}) { $state = 'problem'; push @problems, @w, @{ $dp{$name} // [] } }
        else { $state = 'ok'; @notes = @w }
        my %seen;
        $cells{$name} = { state => $state, problems => [ grep { !$seen{$_}++ } @problems ], notes => [ grep { !$seen{$_}++ } @notes ] };
        # a clustered feature says what this member is (the database: leader or replica, docs/db.md)
        if (ref $f->{cluster} eq 'HASH' && defined $f->{cluster}{role} && length $f->{cluster}{role}) {
            my $role = lc $f->{cluster}{role}; $role = 'leader' if $role =~ /^(primary|master)$/;
            $cells{$name}{role} = $role;
        }
    }
    # status's warnings: a feature's own ("mail: ...") are in its cell already; the rest are the node's
    my %feat = map { $_ => 1 } keys %cells;
    my @warn = grep { !(/^([a-z][a-z0-9-]*): / && $feat{$1}) } @{ $s->{warnings} // [] };
    my $healthy = $d->{error} ? undef : $d->{healthy} ? 1 : 0;
    push @warn, "doctor: $d->{error}" if $d->{error};
    return { %row, hostname => $s->{hostname}, hearthd => $s->{hearth} // $pin->{hearthd}, base_domain => $s->{base_domain}, realm => $s->{realm} // $s->{base_domain},
             (defined $s->{realm_name} ? (realm_name => $s->{realm_name}) : ()),     # what the node calls the realm (docs/vault.md): the masters' doctor notes a node that differs
             reachable => _bool(1), error => undef, ok => _bool($s->{ok}), healthy => (defined $healthy ? _bool($healthy) : undef),
             (map { $_ => $s->{$_} } grep { defined $s->{$_} } qw(ram_mb ram_avail_mb disk_avail_mb uptime_seconds)),
             vips => (ref $s->{vips} eq 'ARRAY' ? $s->{vips} : []),      # the floating addresses the node reports: { feature, address, held } (docs/redundancy.md)
             (ref $d->{numbers} eq 'HASH' ? (numbers => $d->{numbers}) : ()),     # what the doctor counted: security_updates_pending, reboot_required (fleet.prom)
             features => \%cells, warnings => \@warn, problems => \@node_problems };
}

# ---- what is wrong, in words ----------------------------------------------------------------------

# "node: feature: words" lines for everything that is not ok, node by node (the terminal and the page list them)
sub problem_lines ($ov) {
    my @l;
    for my $n (@{ $ov->{nodes} }) {
        my $who = $n->{hostname} // $n->{node};
        if (!$n->{reachable}) { push @l, "$who: UNREACHABLE: $n->{error}"; next }
        for my $f (@{ $ov->{features} }) {
            my $c = $n->{features}{$f} or next;
            next if $c->{state} eq 'ok' || $c->{state} eq 'off';
            push @l, "$who: $f: " . ($c->{state} eq 'down' ? 'DOWN -- ' : '') . (join('; ', @{ $c->{problems} }) || 'not as it should be');
        }
        push @l, "$who: $_" for @{ $n->{problems} // [] };
        push @l, "$who: warning: $_" for @{ $n->{warnings} // [] };
    }
    return @l;
}
# is anything wrong at all (the verb's exit code)
sub trouble ($ov) { my $s = $ov->{summary}; return ($s->{unreachable} || $s->{problems} || grep { @{ $_->{problems} // [] } } @{ $ov->{nodes} }) ? 1 : 0 }

# ---- the terminal grid --------------------------------------------------------------------------

sub text ($ov, %o) {
    my $now = $o{now} // time;
    my @f = @{ $ov->{features} };
    my @head = ('NODE', 'HEARTHD', @f);
    my @rows;
    for my $n (@{ $ov->{nodes} }) {
        my $who = ($n->{hostname} // $n->{node}) . ($n->{hostname} && $n->{hostname} ne $n->{node} ? " ($n->{node})" : '');
        if (!$n->{reachable}) { push @rows, { who => $who, error => $n->{error} }; next }
        push @rows, { who => $who, cells => [ $n->{hearthd} // '?', map { my $c = $n->{features}{$_}; my $s = $c->{state}; ($s eq 'off' ? '-' : $s eq 'problem' ? 'PROBLEM' : $s eq 'down' ? 'DOWN' : 'ok') . ($c->{role} ? " ($c->{role})" : '') } @f ] };
    }
    # widths from the header and the reachable rows; an unreachable row is one line of its own, so its words widen nothing
    my @w = map { length } @head;
    for my $r (grep { $_->{cells} } @rows) { my @c = ($r->{who}, @{ $r->{cells} }); for my $i (0 .. $#c) { $w[$i] = length $c[$i] if length $c[$i] > $w[$i] } }
    my $line = sub (@c) { join('  ', map { sprintf "%-$w[$_]s", $c[$_] // '' } 0 .. $#c) =~ s/\s+$//r };
    # a kept overview (--cached, or a node that asks no nodes) says first whose it is and where it came from
    my @out = (($o{cached} ? (source_line($ov, $now), '') : ()), $line->(@head));
    push @out, $_->{cells} ? $line->($_->{who}, @{ $_->{cells} }) : sprintf("%-$w[0]s  UNREACHABLE: %s", $_->{who}, $_->{error}) for @rows;
    my @p = grep { !/: UNREACHABLE: / } problem_lines($ov);
    push @out, '', map { "  $_" } @p if @p;
    my @v = vip_lines($ov);
    push @out, '', map { "  $_" } @v if @v;
    my $s = $ov->{summary};
    my $age = $now - ($ov->{generated_at} // $now);
    push @out, '', sprintf('%d node%s, %d reachable, %d feature%s with problems%s', $s->{nodes}, $s->{nodes} == 1 ? '' : 's', $s->{reachable}, $s->{problems}, $s->{problems} == 1 ? '' : 's',
                           $o{cached} ? ' (asked ' . ago($age) . ', ' . strftime('%Y-%m-%d %H:%M:%S', localtime($ov->{generated_at} // $now)) . ($age > STALE_AFTER ? ' -- STALE: is hearth-fleet-refresh.timer running on the masters?' : '') . ')' : '');
    return @out;
}
# one line on a kept overview: whose it is, how old, where it was read from ("fleet overview from node-a, 40 s ago
# (the realm's database)") -- the first line of the terminal grid, the login page's words
sub source_line ($ov, $now = time) {
    my $age = age($ov, $now);
    return 'fleet overview from ' . (length($ov->{written_by} // '') ? $ov->{written_by} : $ov->{from}{hostname} // 'an unknown node') . (defined $age ? ', ' . ago($age) : '')
         . ' (' . (($ov->{source} // 'file') eq 'database' ? "the realm's database" : 'the file ' . file()) . ')';
}
# what a reader says when nothing is kept anywhere -- $info is load()'s second value
sub nothing_line ($info = {}) {
    return "no fleet overview yet: no master of this realm has refreshed it (hearth-fleet-refresh.timer on a master writes it every minute; sudo hearth fleet overview --write there asks now)"
         . ($info->{db_error} ? " -- the realm's database: $info->{db_error}" : $info->{database} ? '' : ' -- no database block here: the file ' . file() . ' alone');
}
# the floating addresses the nodes report (docs/redundancy.md): one line per vip -- who holds it, who is in the
# pool; nobody or two holders is said in capitals, since that is the one thing a human must see
sub vips ($ov) {
    my %vip;
    for my $n (@{ $ov->{nodes} }) {
        for my $v (@{ $n->{vips} // [] }) {
            next unless ref $v eq 'HASH' && defined $v->{feature};
            my $e = $vip{ $v->{feature} } //= { feature => $v->{feature}, address => $v->{address}, holders => [], members => [] };
            my $who = $n->{hostname} // $n->{node};
            push @{ $e->{members} }, $who;
            push @{ $e->{holders} }, $who if $v->{held};
        }
    }
    return map { $vip{$_} } sort keys %vip;
}
sub vip_lines ($ov) {
    return map {
        my @h = @{ $_->{holders} };
        "vip $_->{feature} $_->{address}: " . (@h == 1 ? "held by $h[0]" : !@h ? 'held by NOBODY' : 'held by ' . join(' AND ', @h) . ' (SPLIT)')
            . ' (pool: ' . join(', ', @{ $_->{members} }) . ')'
    } vips($ov);
}
sub ago ($d) { return $d < 90 ? "$d s ago" : $d < 5400 ? int($d / 60) . ' min ago' : $d < 172800 ? int($d / 3600) . ' h ago' : int($d / 86400) . ' days ago' }

# ---- fleet.prom: the grid as numbers for the node exporter's textfile collector --------------------

# hearth_fleet_node_up{node,hostname,hearthd} 0|1 and hearth_fleet_feature_state{node,hostname,feature} 0..3
# (off, ok, problem, down), plus when the grid was made -- the metrics server scrapes them off the master's
# The labels are fleet_node and fleet_feature, not node and feature: the scrape job attaches its own node and
# feature labels to every series it collects (exported_* would hide them otherwise).
# node exporter; the Fleet overview dashboard draws them (docs/metrics.md)
sub prom_text ($ov) {
    my @l = ('# HELP hearth_fleet_node_up Whether the node answered its fleet listener at the last overview (1) or not (0).', '# TYPE hearth_fleet_node_up gauge');
    my $q = sub ($s) { ($s // '') =~ s/\\/\\\\/gr =~ s/"/\\"/gr =~ s/\n/ /gr };
    for my $n (@{ $ov->{nodes} }) {
        push @l, sprintf('hearth_fleet_node_up{fleet_node="%s",hostname="%s",hearthd="%s"} %d', $q->($n->{node}), $q->($n->{hostname} // $n->{node}), $q->($n->{hearthd} // ''), $n->{reachable} ? 1 : 0);
    }
    push @l, '# HELP hearth_fleet_feature_state A feature on a node at the last overview: 0 off, 1 ok, 2 problem, 3 down (its unit is not running).', '# TYPE hearth_fleet_feature_state gauge';
    for my $n (grep { $_->{reachable} } @{ $ov->{nodes} }) {
        for my $f (@{ $ov->{features} }) {
            push @l, sprintf('hearth_fleet_feature_state{fleet_node="%s",hostname="%s",fleet_feature="%s"} %d', $q->($n->{node}), $q->($n->{hostname} // $n->{node}), $f, STATE_VALUE->{ $n->{features}{$f}{state} } // 0);
        }
    }
    # the doctor's numbers a node reports (the OS's security updates waiting, counted hourly; the reboot flag): a sample per
    # node that counted -- an older hearthd, or a doctor that did not run as root, reports none and has no sample
    my @counted = grep { $_->{reachable} && ref $_->{numbers} eq 'HASH' } @{ $ov->{nodes} };
    push @l, '# HELP hearth_fleet_node_security_updates Security updates waiting on the node at its doctor\'s last count.', '# TYPE hearth_fleet_node_security_updates gauge';
    push @l, map { sprintf('hearth_fleet_node_security_updates{fleet_node="%s",hostname="%s"} %d', $q->($_->{node}), $q->($_->{hostname} // $_->{node}), $_->{numbers}{security_updates_pending}) } grep { defined $_->{numbers}{security_updates_pending} } @counted;
    push @l, '# HELP hearth_fleet_node_reboot_required Whether the node needs a reboot for an update it took (1) or not (0).', '# TYPE hearth_fleet_node_reboot_required gauge';
    push @l, map { sprintf('hearth_fleet_node_reboot_required{fleet_node="%s",hostname="%s"} %d', $q->($_->{node}), $q->($_->{hostname} // $_->{node}), $_->{numbers}{reboot_required} ? 1 : 0) } grep { defined $_->{numbers}{reboot_required} } @counted;
    push @l, '# HELP hearth_fleet_overview_seconds When the fleet overview was last made (unix time).', '# TYPE hearth_fleet_overview_seconds gauge', "hearth_fleet_overview_seconds $ov->{generated_at}";
    return join("\n", @l) . "\n";
}

# ---- the file -----------------------------------------------------------------------------------

sub encode ($ov) { return JSON::PP->new->canonical->pretty->encode($ov) }

# written whole and renamed into place, 0640 root:hearth -- the login daemon (user hearth-login, group hearth)
# reads it for the admin page; nobody else needs to. The group is set when it exists and we are root.
sub write ($ov, $path = undef, %o) {
    $path //= file();
    spew_atomic($path, encode($ov), 0640);
    my $gid = $o{gid} // (getgrnam($o{group} // 'hearth'))[2];
    chown 0, $gid, $path if defined $gid && $> == 0;
    return $path;
}

# the structure as last written, or undef (no file, or not ours)
sub read ($path = undef) {
    $path //= file();
    return undef unless -f $path;
    return _valid(eval { JSON::PP->new->decode(slurp($path)) });
}
sub _valid ($ov) { return (ref $ov eq 'HASH' && ref $ov->{nodes} eq 'ARRAY' && ref $ov->{features} eq 'ARRAY') ? $ov : undef }
sub age ($ov, $now = time) { return defined $ov->{generated_at} ? $now - $ov->{generated_at} : undef }
sub stale ($ov, $now = time) { my $a = age($ov, $now); return defined $a && $a > STALE_AFTER ? 1 : 0 }

# ---- the realm's database and the file: store and load ----------------------------------------------
#
# The store: `store => $obj` is a Hearth::Fleet::Store to use (a fake in tests), `store => undef` none; without the
# key, one is made from `cfg => $config` when it has a database block (Hearth::Fleet::Store->for_config), and a
# config without one (an edge, the backup server) means the file alone.
sub _store_of (%o) {
    return ($o{store}, undef) if exists $o{store};
    my $st = eval { require Hearth::Fleet::Store; Hearth::Fleet::Store->for_config($o{cfg}) };
    return ($st, $@ ? Hearth::Util::errmsg($@) : undef);
}

# A master's refresh keeps the overview where every reader of the realm finds it: the row fleet.overview in the
# realm's database (when this node has a database block) AND the file here. The structure gets written_by (the
# master's hostname, from => hostname unless `by`) and written_at first, so a reader can say whose it is.
# Returns { file => $path, database => 0|1, error => why the database did not take it (undef when it did, or
# when there is none to take it) }. The file's write dies as before; the database never makes the timer's run fail.
sub store ($ov, %o) {
    my $now = $o{now} // time;
    $ov->{written_at} = $now;
    $ov->{written_by} = $o{by} // $ov->{from}{hostname} // '';
    delete $ov->{source};
    my %r = (file => Hearth::Fleet::Overview::write($ov, $o{path}, %{ $o{write} // {} }), database => 0, error => undef);
    my ($st, $err) = _store_of(%o);
    if (!$st) { $r{error} = $err; return \%r }
    if (eval { $st->save(JSON::PP->new->canonical->encode($ov), $ov->{written_by}, $now); 1 }) { $r{database} = 1 }
    else { $r{error} = _db_error($@) }
    return \%r;
}
# a database error in one line, with what to do when the table is not there yet
sub _db_error ($e) {
    my $m = Hearth::Util::errmsg(Hearth::DB::Client::clean_error($e)) =~ s/^DBD::Pg::\w+ \w+ failed: //r;     # the driver's prefix says nothing a person needs
    $m .= ' -- the fleet schema is not in the realm\'s database yet: sudo hearth apply (or hearth db migrate fleet) on a node with a database block' if $m =~ /relation "fleet\.overview" does not exist|schema "fleet" does not exist/;
    return $m;
}

# What a reader shows: the database row while it is fresh (not older than STALE_AFTER -- three refreshes), else the
# fresher of the row and the file, else undef. The structure returned carries source => 'database' | 'file'. In
# list context the second value says what was found: { database => 0|1 (a store was there), db_error, db_row => 0|1,
# db_at, file => 0|1, file_at } -- for the doctor's words and nothing_line().
sub load (%o) {
    my $now = $o{now} // time;
    my ($st, $err) = _store_of(%o);
    my %info = (database => ($st ? 1 : 0), db_error => $err, db_row => 0, file => 0);
    my $db;
    if ($st) {
        my $row = eval { $st->row };
        if ($@) { $info{db_error} = _db_error($@) }
        elsif ($row) {
            $db = _valid(eval { JSON::PP->new->decode($row->{json} // '') });
            if ($db) {
                $db->{source} = 'database';
                $db->{written_by} //= $row->{by_host}; $db->{written_at} //= $row->{written_at};
                $info{db_row} = 1; $info{db_at} = _stamp($db);
            }
            else { $info{db_error} = 'the row fleet.overview is not an overview' }
        }
    }
    my $file = Hearth::Fleet::Overview::read($o{path});
    if ($file) { $file->{source} = 'file'; $info{file} = 1; $info{file_at} = _stamp($file) }
    my $ov = ($db && $now - _stamp($db) <= STALE_AFTER) ? $db
           : ($db && $file) ? (_stamp($file) > _stamp($db) ? $file : $db)
           : ($db // $file);
    return wantarray ? ($ov, \%info) : $ov;
}
sub _stamp ($ov) { return $ov->{written_at} // $ov->{generated_at} // 0 }

1;
