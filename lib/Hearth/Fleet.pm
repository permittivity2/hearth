package Hearth::Fleet;
use v5.36;
use parent 'Hearth::Module';
use JSON::PP ();
use Hearth::Exporters ();
use Hearth::Fleet::Sign ();
use Hearth::Fleet::Client;
use Hearth::Fleet::Overview ();
use Hearth::Fleet::Requests ();
use Hearth ();
use POSIX ();
use Fcntl qw(LOCK_EX LOCK_NB);
use File::Path ();
use IO::Select ();

use constant PARALLEL => 10;    # nodes asked (or upgraded, in one wave) at once: a dead node costs its timeout once, not once per node
use Hearth::Util qw(table slurp errmsg valid_ipv4 valid_hostname node_label);

# `hearth fleet ...`: the fleet-wide half of "off is asserted" -- every node's enabled set,
# what is running, what is wrong, asked of every Hearth node in one go (docs/fleet.md).
# Every node is reached through its fleet listener (Hearth::Fleet::App on every node, port
# 8470, HTTPS with the node certificate), each request signed with this node's master key
# -- Hearth::Fleet::Client, Hearth::Fleet::Sign. Hearth never uses ssh between nodes. The
# nodes come from the config:
#
#   fleet:
#     nodes: [203.0.113.9, 203.0.113.10]   # the nodes' fleet addresses; this one may be among them
#     edges: [203.0.113.2]                  # the edge nodes in front of the fleet (their fleet addresses):
#                                           # web and mail then also listen for them with the PROXY protocol
#     masters:                              # who may ask THIS node (hearth fleet allow writes config.d/fleet-masters.yml)
#       - key: hearth-key ed25519 <base64> node1
#         from: [203.0.113.9]
#
#   status|doctor|upgrade|apply   every node in fleet.nodes: `hearth --json status|doctor` through its listener;
#                                 apply and the hearthd upgrade as jobs there, followed to their end
#   overview                      the fleet grid -- every node, every feature, ok/PROBLEM/down -- from both answers
#                                 of every node at once (Hearth::Fleet::Overview); --write is what
#                                 hearth-fleet-refresh.timer runs every minute on a master: it keeps the overview
#                                 in the realm's database (fleet.overview) and in a file here, for the admin page
#                                 of every login node; a node that asks no nodes reads what the masters kept
#   security                      every node's `hearth --json security facts` (Hearth::Security, docs/security.md) through
#                                 its listener, ten at a time: the counts per node, or every document with --json
#   nodes|ask|run|job             one node: its listener, a verb, a job
#   exec                          any other verb on one node, through its listener (POST /verb); the same path a
#                                 `hearth <feature> <verb>` takes by itself on a node where <feature> is not enabled
#                                 (docs/fleet.md "One hearth")
#   key|allow|deny                this node's master key; who may ask this node
#   trust|forget                  the certificate name pinned for a node: asserted by hand (a node of another
#                                 realm), or cleared (a rebuilt node)
#   dns-challenge                 a DNS-01 proof published on (or removed from) a dns node through its listener --
#                                 the explicit form of what the certbot hook does on a node without the dns
#                                 feature (fleet.dns; docs/fleet.md "DNS-01 through the listener")
#   requests                      the admin requests queue in the realm's database (docs/fleet.md "Admin requests and facts"):
#                                 list|add|cancel, and `run` -- the worker hearth-fleet-requests.timer runs every minute on a
#                                 node with a database block: the facts of every enabled feature, then the queued requests
#                                 of the kinds the features here serve (Hearth::Fleet::Requests)
#
# The edge, the metrics server and the monitor use ->ask and ->doctor; a `runner` passed by
# them is used for nothing but the requests worker's `apt-cache policy` (the ssh days are over).

sub init ($self, %o) { $self->{client} = $o{client}; $self->{sleep} = $o{sleep}; $self->{parallel} = $o{parallel}; $self->{inline_refresh} = $o{inline_refresh}; $self->{runner} = $o{runner}; $self->{requests} = $o{requests} if exists $o{requests} }
sub new ($class, %o) {
    my $cli = $o{cli};
    return Hearth::Module::new($class, cli => $cli, name => 'fleet', config => ($cli ? $cli->config : undef), client => $o{client}, sleep => $o{sleep}, parallel => $o{parallel}, inline_refresh => $o{inline_refresh}, runner => $o{runner}, (exists $o{requests} ? (requests => $o{requests}) : ()));
}

sub verbs ($self) {
    return (
        { name => 'status', args => '[<node>...]', summary => 'every node in fleet.nodes through its listener: version, enabled set, state, in one table', read => 1 },
        { name => 'doctor', args => '[<node>...]', summary => 'hearth doctor on every node, through its listener', read => 1 },
        { name => 'security', args => '[--json] [<node>...]', summary => 'every node\'s `hearth security facts` through its listener, ten nodes at a time: one line of counts per node (unexpected listeners, foreign units, unowned setuid, world-writable, uid 0, keys ...); --json every node\'s document as { node, ok, facts | error }; exit 1 when a node did not answer', root => 1, read => 1 },
        { name => 'overview', args => '[--json] [--cached|--write]', summary => 'the fleet grid: every node, every feature, ok/PROBLEM/DOWN/- (status and doctor of every node in one pass; --cached: what the masters last kept -- the realm\'s database, else the file here; --write: ask and keep it, what hearth-fleet-refresh.timer runs)', read => 1 },
        { name => 'upgrade', args => '[--serial] [--parallel <n>] [--canary <node>] [<node>...]', summary => 'the hearthd upgrade on every node as a job: a canary first, then waves of one node per pool at once, the masters after, this node last (a node that cannot be reached is skipped; stops at a failed upgrade; --serial: one after the other in fleet.nodes order)', root => 1 },
        { name => 'apply', args => '[--serial] [--parallel <n>] [--canary <node>] [<node>...]', summary => 'hearth apply on every node as a job, in the same waves (--serial: one after the other)', root => 1 },
        { name => 'key', args => '[--json|--line]', summary => 'this node\'s master key (made once, root only); prints the line the nodes allow (--line: that line alone, for scripts)', root => 1 },
        { name => 'allow', args => '"<hearth-key line>" --from <addr>[,<addr>...]', summary => 'let that master ask this node from those addresses (and open the firewall to them)', root => 1 },
        { name => 'allow', args => '[--json]', summary => 'the masters this node answers to, and when each last asked', read => 1 },
        { name => 'deny', args => '<label|key>', summary => 'stop answering a master', root => 1 },
        { name => 'nodes', args => '[--json]', summary => 'every node in fleet.nodes, and every other node asked from here: is its listener answering, its certificate name, hearthd version, last contact', root => 1, read => 1 },
        { name => 'ask', args => '<node> status|doctor|features|security', summary => 'the node\'s `hearth --json <verb>` through its listener; the exit code is the node\'s', root => 1, read => 1 },
        { name => 'run', args => '<node> apply|upgrade [--no-wait]', summary => 'start hearth apply or the hearthd upgrade on the node as a job and follow it to the end', root => 1 },
        { name => 'job', args => '<node> <id>', summary => 'a job\'s state and log', root => 1, read => 1 },
        { name => 'exec', args => '<node> <verb> [<arg>...]', summary => 'run `hearth <verb> <arg>...` on that node through its listener (root there, no stdin; its output and exit code come back as they were); what a feature\'s verb does by itself when the feature is not enabled here', root => 1 },
        { name => 'trust', args => '<node> <certificate name>', summary => 'pin the node\'s certificate name by hand: a node of another realm this one asks (an edge in front of two realms)', root => 1 },
        { name => 'forget', args => '<node>', summary => 'clear the certificate name pinned for the node (a rebuilt node, or one trusted by hand)', root => 1 },
        { name => 'dns-challenge', args => '<node> set <name> <value> | <node> clear <name>', summary => 'publish or remove a DNS-01 proof (_acme-challenge TXT) on a dns node through its listener -- what the certbot hook does on a node without the dns feature (fleet.dns)', code => 'cmd_dns_challenge', root => 1 },
        { name => 'requests', args => 'list [--json] [--state <s>] [--kind <k>] [--limit <n>] | add <kind> [<json>] [--target <host>] | run [--quiet] | cancel <id>', summary => 'the admin requests in the realm\'s database (docs/fleet.md "Admin requests and facts"): list them (a * marks a kind no feature here serves), queue one, cancel a queued one; run is the worker hearth-fleet-requests.timer runs every minute -- every enabled feature\'s facts, then the queued requests of the kinds the features here serve', code => 'cmd_requests', root => 1 },
    );
}

sub nodes ($self) {
    my $f = $self->{cli}->config->load->{fleet};
    my $n = ref $f eq 'HASH' ? $f->{nodes} : undef;
    return ref $n eq 'ARRAY' ? @$n : defined $n ? ($n) : ();
}
# fleet.dns: the dns node(s) a node without the dns feature asks for its DNS-01 proofs, in order; none when unset
sub fleet_dns_nodes ($self) { return Hearth::Util::fleet_dns_nodes($self->{cli}->config->load) }

# ---- every node (status|doctor|upgrade|apply), through the listeners ---------------------------------

sub fleet_dir { return $ENV{HEARTH_FLEET_DIR} // '/etc/hearth/fleet' }

# one node's answer to `hearth <what> --json`, parsed: { node, exit, %json }, or { node, error } -- the
# error one line that says what to do (no listener there, refused, a certificate of another realm)
sub ask ($self, $node, $what) { return $self->client->ask($node, $what) }

# the same, but a listener that is away for a moment (it restarts when hearthd upgrades itself) is given time
sub _ask_again ($self, $node, $what, $tries = 15) {
    my $a;
    for (1 .. $tries) {
        $a = $self->ask($node, $what);
        last unless $a->{error} && $a->{error} =~ /no listener|no answer|cannot connect|did not answer|cannot send/;
        $self->{sleep} ? $self->{sleep}->(2) : sleep 2;
    }
    return $a;
}

# `hearth fleet upgrade`: the hearthd upgrade on every node as a job -- a canary first, then waves of one node per pool
# (plan_waves below; docs/fleet.md "Upgrading the fleet"), or one node after the other in fleet.nodes order with
# $self->{serial} (--serial). Each node: its version before and after, what its apply changed. A node that cannot be
# reached -- before, or when its job is to start (the row says why) -- is reported and the roll-out goes on; it stops
# at a node whose upgrade itself FAILED (do not roll a broken upgrade across the fleet): the wave in flight ends, nothing
# after it is started, and $self->{left} names what was left untouched for the summary. The upgrade applies itself on
# the node (the postinst, then the job's full hearth apply, which installs what a feature newly needs); the apply lines
# are read from the job log. Every row is handed to $self->{on_row} the moment it is made (the CLI prints it and writes
# it to the journal then, not at the end: a roll-out of 33 nodes ran half an hour serially, and the one of 2026-12-23
# died with its ssh session after 24 nodes having said nothing -- gap 37).
sub upgrade ($self, @nodes) { return $self->_rollout('upgrade', @nodes) }

# `hearth fleet apply`: hearth apply on every node as a job (after a config change pushed around), in the same waves;
# serially (--serial) a failed apply is reported and the walk goes on, as it always did
sub apply_all ($self, @nodes) { return $self->_rollout('apply', @nodes) }

# a row of upgrade/apply_all, handed to on_row as it is made
sub _row ($self, $r) { $self->{on_row}->($r) if ref $self->{on_row} eq 'CODE'; return $r }
# the last lines of a job log, for an error line
sub _tail ($log) { my @l = grep { /\S/ } split /\n/, $log // ''; splice @l, 0, @l - 3 if @l > 3; return @l ? ': ' . join(' | ', map { s/^\s+//r } @l) : '' }

# one node's upgrade, as a row: { node, hostname, was, now, ok, job, changed } -- or { node, error, unreachable } when the
# node could not be asked or its job not started, or { node, error, job } when the job ran and FAILED
sub _upgrade_node ($self, $node) {
    my $host = Hearth::Fleet::Client::host_of($node);
    my $before = $self->ask($node, 'status');
    return { node => $host, error => $before->{error}, unreachable => 1 } if $before->{error};
    my $j = $self->client->run($node, 'upgrade', $self->{sleep} ? (sleep => $self->{sleep}) : ());
    # the job never started: the listener went away between the two asks
    return { node => $host, hostname => $before->{hostname}, was => $before->{hearth}, error => "the upgrade was not started: $j->{error}", unreachable => 1 } if $j->{error} && !$j->{job};
    return { node => $host, hostname => $before->{hostname}, was => $before->{hearth}, job => $j->{job},
             error => 'upgrade failed: ' . ($j->{error} // ("exit " . ($j->{rc} // '?') . ($j->{note} ? " -- $j->{note}" : '') . _tail($j->{log}))) }
        if $j->{error} || ($j->{state} // '') ne 'done';
    # the node's daemons were just restarted by the postinst: give them a moment before judging "ok afterwards"
    my $after;
    for my $try (1 .. 8) {
        $after = $self->_ask_again($node, 'status');
        last if $after->{ok} && !$after->{error};
        $self->{sleep} ? $self->{sleep}->(2) : sleep 2;
    }
    return { node => $host, hostname => $before->{hostname}, was => $before->{hearth}, now => $after->{hearth}, ok => ($after->{ok} && !$after->{error} ? 1 : 0), job => $j->{job},
             changed => [ grep { /^  [a-z][a-z0-9-]*: / } split /\n/, $j->{log} // '' ] };   # the postinst's apply lines ("  login: restarted ..."), not apt's own indented package list
}

# one node's apply, as a row: { node, hostname, ok, out, job, error? } -- { node, error, unreachable } when it could not be asked
sub _apply_node ($self, $node) {
    my $host = Hearth::Fleet::Client::host_of($node);
    my $before = $self->ask($node, 'status');
    return { node => $host, error => $before->{error}, unreachable => 1 } if $before->{error};
    my $j = $self->client->run($node, 'apply', $self->{sleep} ? (sleep => $self->{sleep}) : ());
    my $ok = !$j->{error} && ($j->{state} // '') eq 'done';
    return { node => $host, hostname => $before->{hostname}, ok => ($ok ? 1 : 0), out => $j->{log}, job => $j->{job}, ($j->{error} && !$j->{job} ? (unreachable => 1) : ()),
             error => ($ok ? undef : $j->{error} // ('hearth apply exited ' . ($j->{rc} // '?') . ($j->{note} ? " -- $j->{note}" : ''))) };
}
sub _one_node ($self, $what, $node) { return $what eq 'upgrade' ? $self->_upgrade_node($node) : $self->_apply_node($node) }
# a row that says the job ran and failed (not one skipped because the node could not be reached)
sub _failed ($r) { return $r->{error} && !$r->{unreachable} ? 1 : 0 }

# ---- the roll-out in waves: a canary, then one node of every pool at a time ------------------------------

# The pooled features: a pool is the nodes that share one of these, and no wave of a roll-out restarts two of them
# (docs/fleet.md "Upgrading the fleet"). login, identity, web, fleet, firewall, certificates, backup, badips and the
# metrics client are on too many nodes to be pool keys; the metrics SERVER is one (metrics-server).
use constant POOLED => qw(db dns edge mail webmail calendar drive notes search backupserver metrics-server monitor);

# what the planner reads from a node's status answer -- hearth --json status carries these (Hearth::CLI::cmd_status):
#   pools       the pooled features enabled on the node (metrics-server when features.metrics.server is on)
#   vip_holder  1 when the node holds a floating address right now (features.<f>.vip, docs/redundancy.md)
#   db_leader   1 when the node leads the database cluster (Patroni's role for this member)
#   master      1 when the node asks the fleet (a master key here and fleet.nodes in its config)
# $rows are cmd_status's feature rows, $vips its Hearth::VIP::status list.
sub node_roles ($cfg, $rows, $vips) {
    my %on = map { $_->{name} => $_ } grep { ref $_ eq 'HASH' && defined $_->{name} && Hearth::Util::bool($_->{enabled}) } @$rows;
    my $m = ref $cfg->{features} eq 'HASH' && ref $cfg->{features}{metrics} eq 'HASH' ? $cfg->{features}{metrics} : {};
    my @pools = grep { $_ eq 'metrics-server' ? ($on{metrics} && Hearth::Util::bool($m->{server})) : $on{$_} } POOLED;
    my $db = $on{db};
    my $leader = ($db && ref $db->{cluster} eq 'HASH' && ($db->{cluster}{role} // '') =~ /^(?:leader|primary|master)$/i) ? 1 : 0;
    my $f = $cfg->{fleet};
    my $nodes = ref $f eq 'HASH' ? $f->{nodes} : undef;
    my $named = ref $nodes eq 'ARRAY' ? scalar(@$nodes) : defined $nodes ? 1 : 0;
    return { pools => \@pools, vip_holder => ((grep { ref $_ eq 'HASH' && $_->{held} } @$vips) ? 1 : 0), db_leader => $leader,
             master => ((-f (fleet_dir() . '/master.key') && $named) ? 1 : 0) };
}

# The plan of a roll-out, from the status answers of every node (the node_roles fields in each; an answer with `error`
# is a node whose status could not be read):
#   { canary => $node | undef, waves => [ [ $node, ... ], ... ], unknown => [ $node, ... ], masters => [ [ $node, ... ], ... ], self => $node | undef,
#     names => { $node => its hostname, or its host } }
# The canary is $opt{canary} (as it stands in the list, or its host), else the first node in the order given that is
# a plain member -- its status read, no floating address held, not the database leader, no edge (the front door is no
# place to try an upgrade), not a master -- and not the node running the command; failing that the same without the
# master rule (a realm whose every node asks the fleet: the first quiet one, not the first edge); failing that the first
# node whose status was read, failing that the first node. The other
# members are dealt, in the order given, into waves so that no wave holds two nodes of one pool: each goes into the
# first wave that holds none of its pools and has room ($opt{parallel} nodes at most, PARALLEL by default); a node
# that holds a floating address or leads the database goes into the first such wave AFTER every wave with a member
# of one of its pools -- the last wave of its pool, so the pool's others are already up on the new version when it
# moves. A node whose status could not be read is kept apart (unknown): the runner gives each a wave of its own after
# the waves, never beside another. The masters come after that, dealt into waves by the same rule (the edges and the
# dns nodes of a realm are masters too: three edges must not restart together); the node running the command, when it
# is in the list, is last of all. Deterministic given the inputs: the nodes keep the order they were given in.
sub plan_waves ($rows, %opt) {
    my $cap = (defined $opt{parallel} && $opt{parallel} =~ /^\d+$/ && $opt{parallel} > 0) ? $opt{parallel} : PARALLEL;
    my $same = sub ($a, $b) { return (defined $a && defined $b && ($a eq $b || Hearth::Fleet::Client::host_of($a) eq Hearth::Fleet::Client::host_of($b))) ? 1 : 0 };
    my @all = map { $_->{node} } grep { ref $_ eq 'HASH' && defined $_->{node} } @$rows;
    my %row = map { $_->{node} => $_ } grep { ref $_ eq 'HASH' && defined $_->{node} } @$rows;
    my ($self_node) = grep { $same->($_, $opt{self}) } @all;
    my ($canary) = grep { $same->($_, $opt{canary}) } @all;
    my @others = grep { !defined $self_node || $_ ne $self_node } @all;
    unless (defined $canary) {
        my $quiet = sub ($n) { my $r = $row{$n}; return !$r->{error} && !$r->{vip_holder} && !$r->{db_leader} && !grep { $_ eq 'edge' } @{ ref $r->{pools} eq 'ARRAY' ? $r->{pools} : [] } };
        ($canary) = grep { $quiet->($_) && !$row{$_}{master} } @others;
        ($canary) = grep { $quiet->($_) } @others unless defined $canary;       # every node a master: a quiet one still beats an edge or a holder
        ($canary) = grep { !$row{$_}{error} } @others unless defined $canary;
        ($canary) = @others unless defined $canary;
        $canary = $self_node unless defined $canary;      # a fleet of one node: it is the canary
    }
    undef $self_node if defined $self_node && defined $canary && $self_node eq $canary;
    my %taken = map { $_ => 1 } grep { defined } ($canary, $self_node);
    my @rest = grep { !$taken{$_} } @all;
    return { canary => $canary, self => $self_node, names => { map { $_->{node} => ($_->{hostname} // Hearth::Fleet::Client::host_of($_->{node})) } grep { ref $_ eq 'HASH' && defined $_->{node} } @$rows },
             unknown => [ grep { $row{$_}{error} } @rest ],
             waves   => [ _deal(\%row, $cap, grep { !$row{$_}{error} && !$row{$_}{master} } @rest) ],
             masters => [ _deal(\%row, $cap, grep { !$row{$_}{error} && $row{$_}{master} } @rest) ] };
}
# the nodes into waves (plan_waves' rule), as a list of [ nodes ]
sub _deal ($row, $cap, @nodes) {
    my @waves;    # { nodes => [...], pools => { pool => 1 } }
    my $late = sub ($n) { return ($row->{$n}{vip_holder} || $row->{$n}{db_leader}) ? 1 : 0 };
    for my $pass (0, 1) {
        for my $n (grep { $late->($_) == $pass } @nodes) {
            my @pools = ref $row->{$n}{pools} eq 'ARRAY' ? @{ $row->{$n}{pools} } : ();
            my $i = 0;
            if ($pass) { for my $w (0 .. $#waves) { $i = $w + 1 if grep { $waves[$w]{pools}{$_} } @pools } }
            $i++ while $i <= $#waves && (@{ $waves[$i]{nodes} } >= $cap || grep { $waves[$i]{pools}{$_} } @pools);
            $waves[$i] //= { nodes => [], pools => {} };
            push @{ $waves[$i]{nodes} }, $n;
            $waves[$i]{pools}{$_} = 1 for @pools;
        }
    }
    return map { $_->{nodes} } @waves;
}
# the plan as the runner walks it: [ $label, \@nodes, $why ] in order -- canary, then the waves numbered 1, 2, ... straight
# through: the members' waves, an unknown node's own wave ($why 'unknown'), the masters' waves ($why 'masters'), then self.
# One numbering, since a wave is a wave: the plan lines say which are the masters'.
sub wave_list ($plan) {
    my @l;
    push @l, [ 'canary', [ $plan->{canary} ] ] if defined $plan->{canary};
    my $n = 0;
    push @l, [ ++$n, $_ ] for @{ $plan->{waves} // [] };
    push @l, [ ++$n, [ $_ ], 'unknown' ] for @{ $plan->{unknown} // [] };
    push @l, [ ++$n, $_, 'masters' ] for @{ $plan->{masters} // [] };
    push @l, [ 'self', [ $plan->{self} ] ] if defined $plan->{self};
    return @l;
}
# a wave's label in words: "wave 2", "canary", "self"
sub wave_word ($label) { return ($label // '') =~ /^\d+$/ ? "wave $label" : ($label // '') }

# the fleet feature's own settings (features.fleet: canary, parallel)
sub _fleet_settings ($self) { my $c = eval { $self->{cli}->config->load } // {}; my $f = ref $c->{features} eq 'HASH' ? $c->{features}{fleet} : undef; return ref $f eq 'HASH' ? $f : {} }

# upgrade and apply_all: the serial walk with $self->{serial}, else the plan and the waves. The rows in the order they
# were made, each with its wave (none when serial); $self->{left} the hosts never started when the run stopped,
# $self->{plan} the plan. $self->{canary} and $self->{cap} (--canary, --parallel) outrank features.fleet's canary and parallel.
sub _rollout ($self, $what, @nodes) {
    @nodes = $self->nodes unless @nodes;
    die "fleet: no nodes listed (fleet.nodes in the config, or hearth fleet $what <node>...)\n" unless @nodes;
    $self->{left} = [];
    return $self->_walk($what, @nodes) if $self->{serial};
    my $fc = $self->_fleet_settings;
    my $plan = plan_waves([ $self->ask_all('status', @nodes) ], canary => $self->{canary} // $fc->{canary}, parallel => $self->{cap} // $fc->{parallel}, self => $self->own_address);
    my @order = wave_list($plan);
    $self->{plan} = $plan;
    $self->{on_plan}->($plan, [ @order ]) if ref $self->{on_plan} eq 'CODE';     # a copy: the walk below eats @order
    my @rows;
    while (my $w = shift @order) {
        my ($label, $members) = @$w;
        my @r = $self->_wave($what, $label, @$members);
        push @rows, @r;
        # a job that FAILED stops the run once its wave is in (the others were in flight); the canary stops it unless it
        # came out ok -- it is there to prove the upgrade before anything else is touched
        next unless grep { _failed($_) } @r or ($label eq 'canary' && grep { $_->{error} || !$_->{ok} } @r);
        $self->{left} = [ map { Hearth::Fleet::Client::host_of($_) } map { @{ $_->[1] } } @order ];
        $self->{stopped} = $label;
        last;
    }
    # a node not ok right after its upgrade (a daemon slow to come back) is asked once more at the end; the row is
    # mended in place and handed on again, marked, so the terminal and the journal say it recovered
    if ($what eq 'upgrade') {
        for my $r (grep { !$_->{error} && !$_->{ok} } @rows) {
            my $a = $self->_ask_again($r->{node}, 'status');
            next unless $a->{ok} && !$a->{error};
            @$r{qw(ok now recovered)} = (1, $a->{hearth}, 1);
            $self->_row({ %$r, recheck => 1 });
        }
    }
    return @rows;
}
# today's walk: one node after the other, in the order given; an upgrade that FAILED stops it, a failed apply does not
sub _walk ($self, $what, @nodes) {
    my @rows;
    for my $i (0 .. $#nodes) {
        my $r = $self->_row($self->_one_node($what, $nodes[$i]));
        push @rows, $r;
        next unless $what eq 'upgrade' && _failed($r);
        $self->{left} = [ map { Hearth::Fleet::Client::host_of($_) } @nodes[ $i + 1 .. $#nodes ] ];
        last;
    }
    return @rows;
}
# one wave: the node routine on every member at once -- a forked child each (as ask_both), which runs the routine and
# writes its row back as one JSON document over its pipe; the parent collects the rows as the children end, in that order,
# handing each to on_row the moment it arrives (printed and journaled then), and reaps the children. In this process, one
# node after the other, when parallel is off (the tests' in-process fake client) or the wave is one node. A child that
# dies without a row is a FAILED row (the node's state is not known: the run stops, as a die in the walk always did).
sub _wave ($self, $what, $label, @nodes) {
    my $par = $self->{parallel} // 1;
    return map { $self->_row({ %{ $self->_one_node($what, $_) }, wave => $label }) } @nodes unless $par && @nodes > 1;
    my (%kid, @rows);
    my $sel = IO::Select->new;
    for my $node (@nodes) {
        my $host = Hearth::Fleet::Client::host_of($node);
        pipe(my $r, my $w) or die "pipe: $!\n";
        my $pid = fork;
        die "fork: $!\n" unless defined $pid;
        if (!$pid) {
            close $r;
            my $row = eval { $self->_one_node($what, $node) } // { node => $host, error => "$host: the $what of this node died here before it had a row: " . errmsg($@) };
            print {$w} JSON::PP->new->encode($row);
            close $w;
            POSIX::_exit(0);     # not exit: no END blocks, no destructors of the parent's objects
        }
        close $w;
        $kid{ fileno $r } = { node => $node, host => $host, pid => $pid, fh => $r, buf => '' };
        $sel->add($r);
    }
    while ($sel->count) {
        for my $fh ($sel->can_read) {
            my $k = $kid{ fileno $fh };
            my $n = sysread $fh, $k->{buf}, 65536, length $k->{buf};
            next if $n || (!defined $n && $!{EINTR});
            $sel->remove($fh); close $fh; waitpid $k->{pid}, 0;
            my $row = eval { JSON::PP->new->decode($k->{buf}) };
            $row = { node => $k->{host}, error => "$k->{host}: the $what of this node ended without a row (its child died)" } unless ref $row eq 'HASH';
            push @rows, $self->_row({ %$row, wave => $label });
        }
    }
    return @rows;
}

sub status ($self, @nodes) {
    @nodes = $self->nodes unless @nodes;
    die "fleet: no nodes listed (fleet.nodes in the config, or hearth fleet status <node>...)\n" unless @nodes;
    return map { $self->ask($_, 'status') } @nodes;
}

sub doctor ($self, @nodes) {
    @nodes = $self->nodes unless @nodes;
    die "fleet: no nodes listed (fleet.nodes in the config, or hearth fleet doctor <node>...)\n" unless @nodes;
    return map { $self->ask($_, 'doctor') } @nodes;
}
# every node's `hearth --json security facts` (GET /security on its listener; docs/security.md), PARALLEL nodes at a time --
# a cold node takes up to two minutes, and 33 one after the other would be an hour. One answer per node, in the order given:
# { node, exit, age, %document } or { node, error }
sub security ($self, @nodes) {
    @nodes = $self->nodes unless @nodes;
    die "fleet: no nodes listed (fleet.nodes in the config, or hearth fleet security <node>...)\n" unless @nodes;
    local $self->{parallel} = $self->{parallel} // 1;      # in parallel unless the caller said otherwise (the tests: in-process)
    local $self->{batch} = $self->{batch} // 4;            # four at a time, not ten: a cold run's finds and dpkg -V on ten nodes of one shared storage at once stalled them past the clock
    return $self->ask_all('security', @nodes);
}
# `hearth fleet security [--json] [<node>...]`: one line of counts per node (Hearth::Security::counts), or every document;
# exit 1 when a node did not answer
sub cmd_security ($self, @args) {
    my $o = $self->getopts(\@args, 'json');
    $self->{cli}->need_root('fleet security');
    my @nodes = map { $self->resolve_node($_) } @args;
    require Hearth::Security;
    my @a = $self->security(@nodes);
    my $bad = grep { $_->{error} } @a;
    if ($self->opt('json') || $o->{json}) {
        $self->json([ map { my $a = $_; $a->{error} ? { node => $a->{node}, ok => JSON::PP::false, error => $a->{error} }
                                                   : { node => $a->{node}, hostname => $a->{hostname}, ok => JSON::PP::true, (defined $a->{age} ? (age => $a->{age}) : ()), facts => (eval { JSON::PP->new->decode($a->{text}) } // { map { $_ => $a->{$_} } grep { !/^(?:node|exit|text|age)$/ } keys %$a }) } } @a ]);
        return $bad ? 1 : 0;
    }
    for my $a (@a) {
        my $name = ($a->{hostname} // Hearth::Fleet::Client::host_of($a->{node})) . ($a->{hostname} ? ' (' . Hearth::Fleet::Client::host_of($a->{node}) . ')' : '');
        if ($a->{error}) { $self->say("$name: UNREACHABLE: $a->{error}"); next }
        my $c = Hearth::Security::counts($a);
        $self->say("$name: " . Hearth::Security::counts_line($c) . sprintf('  (%s ms%s)', $a->{took_ms} // '?', ($a->{age} ? ", the node's answer of $a->{age} s ago" : '')));
        $self->say("  missing: $_->{section}: $_->{why}") for @{ $a->{missing} // [] };
    }
    $self->say($bad ? "$bad of " . scalar(@a) . ' node' . (@a == 1 ? '' : 's') . ' did not answer' : scalar(@a) . ' node' . (@a == 1 ? '' : 's') . ' answered');
    return $bad ? 1 : 0;
}

# ---- the overview: both answers of every node, in one pass ----------------------------------------

sub overview_file ($self) { return Hearth::Fleet::Overview::file() }
# this node asks the fleet: it has a master key and fleet.nodes names whom
sub is_master ($self) { return (-f $self->master_key_file && $self->nodes) ? 1 : 0 }

# status and doctor of every node: [ { node, status => {...}, doctor => {...} }, ... ] in the order given. The
# nodes are asked in parallel (forked children, PARALLEL at a time; each child asks one node twice and hands
# both answers back as JSON over a pipe), so the whole pass takes about one node's time -- a node that does not
# answer costs its timeout once. A test's fake client runs in-process (parallel => 0).
sub ask_both ($self, @nodes) {
    my $par = $self->{parallel} // 1;
    return map { { node => $_, status => $self->ask($_, 'status'), doctor => $self->ask($_, 'doctor') } } @nodes unless $par && @nodes > 1;
    my @out;
    while (my @batch = splice @nodes, 0, PARALLEL) {
        my @kids;
        for my $node (@batch) {
            pipe(my $r, my $w) or die "pipe: $!\n";
            my $pid = fork;
            die "fork: $!\n" unless defined $pid;
            if (!$pid) {
                close $r;
                my $a = eval { { status => $self->ask($node, 'status'), doctor => $self->ask($node, 'doctor') } } // { status => { node => $node, error => Hearth::Fleet::Client::host_of($node) . ': asking failed: ' . errmsg($@) } };
                print {$w} JSON::PP->new->encode($a);
                close $w;
                POSIX::_exit(0);     # not exit: no END blocks, no destructors of the parent's objects
            }
            close $w;
            push @kids, [ $node, $pid, $r ];
        }
        for my $k (@kids) {
            my ($node, $pid, $r) = @$k;
            my $txt = do { local $/; <$r> };
            close $r;
            waitpid $pid, 0;
            my $a = eval { JSON::PP->new->decode($txt // '') };
            $a = { status => { node => $node, error => Hearth::Fleet::Client::host_of($node) . ': the ask of this node died without an answer' } } unless ref $a eq 'HASH';
            push @out, { node => $node, %$a };
        }
    }
    return @out;
}

# the overview structure (Hearth::Fleet::Overview::build) from a fresh ask of every node in fleet.nodes
sub gather_overview ($self, %o) {
    my @nodes = $self->nodes;
    die "fleet: no nodes listed (fleet.nodes in the config)\n" unless @nodes;
    my $c = $self->client;
    $c->key;    # no master key: say so before forking anything
    local $c->{timeout} = $o{timeout} // 6;     # a dead node: its connect timeout, once; a status takes a node a few seconds
    my @answers = $self->ask_both(@nodes);
    $_->{pin} = $c->pin(Hearth::Fleet::Client::host_of($_->{node})) for @answers;
    my $cli = $self->{cli};
    return Hearth::Fleet::Overview::build(answers => \@answers, features => [ $cli->features->names ], now => time,
                                          from => { hostname => (eval { $cli->node->hostname } // ''), address => $self->own_address, hearth => $Hearth::VERSION });
}

# the overview kept where its readers are (Hearth::Fleet::Overview::store): the row in the realm's database when this
# node has a database block, and the file for the admin page (0640 root:hearth); plus fleet.prom when this node is
# the metrics SERVER (features.metrics.server) and the node exporter's textfile directory exists -- the server
# scrapes its own textfile; a client that also asked the fleet (an edge) must not write one, or the server would
# scrape the same nodes twice. A fleet.prom left by an earlier version on a node that is not the server goes.
# Returns (\@written -- the paths and "the realm's database", $error -- why the database did not take it, or undef)
sub write_overview ($self, $ov) {
    my $cfg = eval { $self->{cli}->config->load } // {};
    my $r = Hearth::Fleet::Overview::store($ov, cfg => $cfg);
    my @w = ($r->{file}, ($r->{database} ? ("the realm's database (fleet.overview)") : ()));
    my $m = ref $cfg->{features} eq 'HASH' && ref $cfg->{features}{metrics} eq 'HASH' ? $cfg->{features}{metrics} : {};
    my $server = Hearth::Util::bool($m->{enabled}) && Hearth::Util::bool($m->{server});
    my $dir = Hearth::Exporters::textfile_dir();
    my $f = "$dir/fleet.prom";
    if ($server && -d $dir) {
        Hearth::Util::spew_atomic($f, Hearth::Fleet::Overview::prom_text($ov), 0644);
        push @w, $f;
    }
    elsif (-f $f) { unlink $f; $self->say("removed $f (not the metrics server)") unless $self->opt('quiet') }
    return (\@w, $r->{error});
}

# the overview as last kept -- the realm's database first, the file here second (Hearth::Fleet::Overview::load);
# ($ov, $info) as load gives them
sub load_overview ($self) {
    my $cfg = eval { $self->{cli}->config->load } // {};
    return Hearth::Fleet::Overview::load(cfg => $cfg, path => $self->overview_file);
}

# `hearth fleet overview [--json] [--cached | --write [--quiet]]`
sub cmd_overview ($self, @args) {
    my $o = $self->getopts(\@args, 'cached', 'write', 'quiet');
    die "usage: hearth fleet overview [--json] [--cached | --write [--quiet]]\n" if @args || ($o->{cached} && $o->{write});
    my ($ov, $kept);
    if ($o->{write}) {
        $self->{cli}->need_root('fleet overview');
        unless ($self->is_master) {
            # the timer's unit runs this on every node with the fleet feature: where nothing is to be asked, one line and exit 0
            $self->say('this node asks no nodes: ' . $self->not_master_why . ' -- the fleet overview is made on a node that does');
            return 0;
        }
        $ov = $self->gather_overview;
        my ($w, $err) = $self->write_overview($ov);
        if ($self->opt('json')) { $self->json({ written => $w, summary => $ov->{summary}, (defined $err ? (error => $err) : ()) }); return 0 }
        unless ($o->{quiet}) {
            $self->say("wrote $_") for @$w;
            $self->say(sprintf('  %d node%s, %d reachable, %d feature%s with problems', $ov->{summary}{nodes}, $ov->{summary}{nodes} == 1 ? '' : 's', $ov->{summary}{reachable}, $ov->{summary}{problems}, $ov->{summary}{problems} == 1 ? '' : 's'));
        }
        $self->say_err("warning: the fleet overview did not reach the realm's database: $err") if defined $err;     # --quiet too: the journal must say
        return 0;     # the timer's run is not a doctor: what is wrong is on the page, not in a failed unit
    }
    if (!$o->{cached} && $self->is_master) {
        $self->{cli}->need_root('fleet overview');
        $ov = $self->gather_overview;
    }
    else {
        # --cached, or a node that asks no nodes (a login node behind the edge): what the masters kept -- the realm's
        # database first, the file here second; as root, since both are root's (the hearth group's) to read
        my $info;
        ($ov, $info) = $self->load_overview;
        $kept = 1;
        unless ($ov) {
            my $line = Hearth::Fleet::Overview::nothing_line($info);
            $line .= ($o->{cached} ? '' : '; this node asks no nodes itself: ' . $self->not_master_why) . ($> ? ' -- run it as root: the database password and the file are root\'s' : '');
            die "$line\n";
        }
    }
    if ($self->opt('json')) { $self->json($ov); return Hearth::Fleet::Overview::trouble($ov) }
    $self->say(Hearth::Fleet::Overview::text($ov, cached => $kept));
    return Hearth::Fleet::Overview::trouble($ov);
}
sub not_master_why ($self) { return -f $self->master_key_file ? 'fleet.nodes is not set in the config' : 'no master key here (sudo hearth fleet key makes one)' }

# rows for the status table: node, hearth version, enabled features, problems
sub status_rows ($self, @answers) {
    my @rows;
    for my $a (@answers) {
        if ($a->{error}) { push @rows, [ $a->{node}, '-', '-', "UNREACHABLE: $a->{error}" ]; next }
        my @enabled = sort map { $_->{name} } grep { $_->{enabled} } @{ $a->{features} // [] };
        my @bad = map { $_->{name} } grep { $_->{problem} } @{ $a->{features} // [] };
        my @w = @{ $a->{warnings} // [] };
        push @rows, [ ($a->{hostname} // $a->{node}) . ($a->{hostname} && $a->{hostname} ne $a->{node} ? " ($a->{node})" : ''), $a->{hearth} // '?',
                      join(' ', @enabled) || '-', (@bad ? 'PROBLEM: ' . join(', ', @bad) : $a->{ok} ? 'ok' : 'not ok') . (@w ? ' (' . scalar(@w) . ' warning' . (@w == 1 ? '' : 's') . ')' : '') ];
    }
    return @rows;
}

# ---- the master key and the trust (key|allow|deny) ---------------------------------------------------

sub master_key_file ($self) { return fleet_dir() . '/master.key' }
sub label ($self) { return node_label(eval { $self->{cli}->node->hostname } // '') }
# the address the nodes see this master ask from: the fleet address (Hearth::Exporters::own_address)
sub own_address ($self) { return Hearth::Exporters::own_address($self, eval { $self->{cli}->node->ipv4_addresses }) }
sub client ($self) { return $self->{client} //= Hearth::Fleet::Client->for_cli($self->{cli}) }
sub masters ($self) { return Hearth::Fleet::Sign::parse_masters($self->{cli}->config->load->{fleet}) }   # (\@good, \@bad)
sub seen_file ($self) { return $ENV{HEARTH_FLEET_SEEN} // (($ENV{HEARTH_FLEET_STATE} // '/var/lib/hearth/fleet') . '/seen.json') }
sub seen ($self) {
    my $f = $self->seen_file;
    my $s = -f $f ? eval { JSON::PP->new->decode(slurp($f)) } : undef;
    return ref $s eq 'HASH' ? $s : {};
}

sub cmd_key ($self, @args) {
    my $o = $self->getopts(\@args, 'line');
    die "usage: hearth fleet key [--json|--line]\n" if @args;
    $self->{cli}->need_root('fleet key');
    my $file = $self->master_key_file;
    my ($line, $made) = (undef, 0);
    if (-f $file) { $line = Hearth::Fleet::Sign::public_line($file, $self->label) }
    elsif ($self->dry_run) { $self->say("would make the master key $file (root only)"); return 0 }
    else { $line = Hearth::Fleet::Sign::keygen($file, $self->label); $made = 1 }
    my $addr = $self->own_address // '<this node\'s fleet address>';
    my @changed = $made ? $self->_apply_fleet : ();     # a master now: the overview timer follows (when fleet.nodes is set)
    push @changed, $self->allow_self($line);            # a master in its own fleet.nodes asks itself too: allowed here
    # --line: the allow line alone, for a script (`hearth fleet allow "$(ssh master sudo hearth fleet key --line)" --from ...`);
    # what was changed here goes to stderr, so stdout is the line and nothing else
    if ($o->{line}) { $self->say_err("  $_") for @changed; print { $self->{cli}{out} } "$line\n"; return 0 }
    if ($self->opt('json')) { $self->json({ key => $line, file => $file, created => ($made ? JSON::PP::true : JSON::PP::false), from => $addr, changed => \@changed }); return 0 }
    $self->say(($made ? 'made the master key ' : 'the master key is ') . "$file (root only); its public line:", '', "  $line", '',
               'On every node this one is to ask (fleet.nodes), as root:', '', "  hearth fleet allow \"$line\" --from $addr", '',
               'Then, here: hearth fleet ask <node> status; hearth fleet nodes; hearth fleet overview (the admin page shows the same grid).');
    $self->say(map { "  $_" } @changed);
    $self->say($self->overview_hint);
    return 0;
}
# one line on whether hearth-fleet-refresh.timer runs here (docs/fleet.md, "The fleet screen"): a master refreshes
# the overview every minute only where it is read -- the login feature or the metrics server, or overview: true
sub overview_hint ($self) {
    return 'fleet.nodes is not set: this node asks no nodes yet (set it, then hearth apply).' unless $self->nodes;
    my ($yes, $why) = Hearth::Fleet::Overview::consumed_here($self->{cli}->config->load);
    return $yes ? "The fleet overview is refreshed here every minute by hearth-fleet-refresh.timer ($why)."
                : "The fleet overview is not refreshed here ($why); hearth fleet overview asks by hand, features.fleet.overview: true ties the timer here too.";
}
# the fleet feature applied here, when it is on: hearth-fleet-refresh.timer is tied on a node with a key and fleet.nodes
# that reads the overview (the login feature, the metrics server, features.fleet.overview: true), untied elsewhere
sub _apply_fleet ($self) {
    my $cli = $self->{cli};
    return () unless eval { $cli->config->is_enabled('fleet') && $cli->features->exists('fleet') } && $cli->can('apply_obj');
    my $r = $cli->apply_obj(only => ['fleet'])->run;
    $self->say_err("warning: $_") for @{ $r->{warnings} };
    $self->say_err("error: $_") for @{ $r->{errors} };
    return @{ $r->{changed} };
}

sub cmd_allow ($self, @args) {
    my $o = $self->getopts(\@args, 'from=s@');
    return $self->list_masters if !@args && !$o->{from};
    die "usage: hearth fleet allow \"<hearth-key line>\" --from <addr>[,<addr>...]   |   hearth fleet allow [--json]  (list)\n" unless @args == 1 && $o->{from};
    my $line = $args[0] =~ s/^\s+|\s+$//gr;
    my $p = Hearth::Fleet::Sign::parse_line($line) or die "that is not a fleet key line; `hearth fleet key` on the master prints one (hearth-key ed25519 <base64> <label>)\n";
    my @from = map { split /,/ } @{ $o->{from} };
    for (@from) { die "--from: '$_' is not an IPv4 address or network (a.b.c.d or a.b.c.d/bits)\n" unless /^(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?$/ && valid_ipv4($1) && (!defined $2 || $2 <= 32) }
    $self->{cli}->need_root('fleet allow');
    if ($self->dry_run) { $self->say("would allow $p->{label} from @from"); return 0 }
    my @changed = $self->allow_master($line, \@from);
    if ($self->opt('json')) { $self->json({ allowed => { label => $p->{label}, key => $p->{key}, from => \@from }, changed => \@changed }); return 0 }
    $self->say(map { "  $_" } @changed);
    return 0;
}

# A master is usually a node of its own fleet: its fleet address is in fleet.nodes, so `hearth fleet status`
# asks this node too -- and got `UNREACHABLE: unknown key` until someone ran the allow line here by hand
# (seen live). `hearth fleet key` therefore allows the key it made (or printed) here from that address when
# the address is in fleet.nodes. Idempotent: nothing when the key may already ask from it; an entry with other
# addresses is widened, not replaced. hearth export carries fleet.masters, so a joining node trusts it as well.
sub allow_self ($self, $line) {
    my $addr = $self->own_address // return ();
    return () unless grep { ($_ =~ s/^[^@]+@//r) eq $addr } $self->nodes;
    my $p = Hearth::Fleet::Sign::parse_line($line) or return ();
    my ($good) = $self->masters;
    my ($have) = grep { $_->{key} eq $p->{key} } @$good;
    return () if $have && Hearth::Fleet::Sign::address_allowed($addr, $have->{from});
    return ("would allow here from $addr (this node is in fleet.nodes)") if $self->dry_run;
    return $self->allow_master($line, [ ($have ? @{ $have->{from} } : ()), $addr ], "allowed here from $addr (this node is in fleet.nodes, so it asks itself too)");
}

# the trust written: the master's line and its addresses into config.d/fleet-masters.yml (an entry for the
# same key is replaced), the firewall following at once; the changed lines (the first worded as $said when
# given). `hearth import` uses it too.
sub allow_master ($self, $line, $from, $said = undef) {
    my $p = Hearth::Fleet::Sign::parse_line($line) or die "that is not a fleet key line; `hearth fleet key` on the master prints one (hearth-key ed25519 <base64> <label>)\n";
    my @from = @$from;
    my $path = $self->{cli}->config->update_dropin('fleet-masters', sub ($doc) {
        $doc->{fleet} = {} unless ref $doc->{fleet} eq 'HASH';
        my $m = $doc->{fleet}{masters};
        $m = [] unless ref $m eq 'ARRAY';
        @$m = grep { !(ref $_ eq 'HASH' && ((Hearth::Fleet::Sign::parse_line($_->{key}) // {})->{key} // '') eq $p->{key}) } @$m;
        push @$m, { key => $line, from => \@from };
        $doc->{fleet}{masters} = $m;
    }, "# The masters this node answers to (hearth fleet allow / deny): each one's public key line and the\n# address(es) it asks from. The listener re-reads this when it changes; the firewall opens 8470 to them.\n");
    delete $self->{cli}{config};
    return (($said // "allowed $p->{label} from @from") . " ($path)", $self->_apply_firewall);
}
# is this master already allowed from exactly these addresses (hearth import: nothing to change)
sub allows ($self, $line, $from) {
    my $p = Hearth::Fleet::Sign::parse_line($line) or return 0;
    my ($good) = $self->masters;
    my ($have) = grep { $_->{key} eq $p->{key} } @$good;
    return $have && join(',', sort @{ $have->{from} }) eq join(',', sort @$from) ? 1 : 0;
}

sub cmd_deny ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth fleet deny <label|key>\n" unless @args == 1;
    my $what = $args[0];
    my ($good) = $self->masters;
    my @hit = grep { $_->{label} eq $what || $_->{key} eq $what || "hearth-key ed25519 $_->{key} $_->{label}" eq $what } @$good;
    die "no master named $what here (hearth fleet allow lists them)\n" unless @hit;
    $self->{cli}->need_root('fleet deny');
    if ($self->dry_run) { $self->say("would deny $_->{label}") for @hit; return 0 }
    my %gone = map { $_->{key} => 1 } @hit;
    $self->{cli}->config->update_dropin('fleet-masters', sub ($doc) {
        return unless ref $doc->{fleet} eq 'HASH' && ref $doc->{fleet}{masters} eq 'ARRAY';
        @{ $doc->{fleet}{masters} } = grep { !(ref $_ eq 'HASH' && $gone{ (Hearth::Fleet::Sign::parse_line($_->{key}) // {})->{key} // '' }) } @{ $doc->{fleet}{masters} };
    });
    delete $self->{cli}{config};
    my @changed = ((map { "denied $_->{label}" } @hit), $self->_apply_firewall);
    if ($self->opt('json')) { $self->json({ denied => [ map { $_->{label} } @hit ], changed => \@changed }); return 0 }
    $self->say(map { "  $_" } @changed);
    return 0;
}

sub list_masters ($self) {
    my ($good, $bad) = $self->masters;
    my $seen = $self->seen;
    my @rows = map { my $s = $seen->{ $_->{key} }; { label => $_->{label}, key => $_->{key}, from => $_->{from}, last_asked => ($s ? $s->{at} : undef), last_from => ($s ? $s->{from} : undef) } } @$good;
    if ($self->opt('json')) { $self->json({ masters => \@rows, problems => $bad }); return @$bad ? 1 : 0 }
    $self->say(@rows ? table([ 'MASTER', 'FROM', 'LAST ASKED', 'KEY' ], map { [ $_->{label}, join(',', @{ $_->{from} }), _ago($_->{last_asked}), $_->{key} ] } @rows)
                     : 'no master may ask this node yet: on the master, hearth fleet key; here, hearth fleet allow "<that line>" --from <its address>');
    $self->say("problem: fleet.masters: $_") for @$bad;
    return @$bad ? 1 : 0;
}
sub _ago ($t) {
    return 'never' unless defined $t;
    my $d = time - $t;
    return $d < 90 ? "$d s ago" : $d < 5400 ? int($d / 60) . ' min ago' : $d < 172800 ? int($d / 3600) . ' h ago' : int($d / 86400) . ' days ago';
}

# the firewall feature, when it is on here: 8470 follows the masters' addresses at once
sub _apply_firewall ($self) {
    my $cli = $self->{cli};
    return () unless eval { $cli->config->is_enabled('firewall') && $cli->features->exists('firewall') } && $cli->can('apply_obj');
    my $r = $cli->apply_obj(only => ['firewall'])->run;
    $self->say_err("warning: $_") for @{ $r->{warnings} };
    $self->say_err("error: $_") for @{ $r->{errors} };
    return @{ $r->{changed} } ? @{ $r->{changed} } : ('firewall: already as it should be');
}

# ---- over the listener (nodes|ask|run|job|forget) -------------------------------------------------------

# every node in fleet.nodes, the dns nodes fleet.dns names, and every other node pinned here (the edge's
# features.edge.nodes, a node trusted by hand)
sub cmd_nodes ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth fleet nodes [--json]\n" if @args;
    $self->{cli}->need_root('fleet nodes');
    my $c = $self->client;
    my %seen;
    my @nodes = grep { !$seen{ Hearth::Fleet::Client::host_of($_) }++ } ($self->nodes, $self->fleet_dns_nodes, sort keys %{ $c->pins->{nodes} });
    die "fleet: no nodes listed (fleet.nodes in the config) and none asked from here yet\n" unless @nodes;
    my (@rows, $bad);
    for my $n (@nodes) {
        my $host = Hearth::Fleet::Client::host_of($n);
        my $h = $c->healthz($n);
        my $p = $c->pin($host) // {};
        $bad++ if $h->{error};
        push @rows, { node => $host, answering => ($h->{error} ? JSON::PP::false : JSON::PP::true), error => $h->{error}, name => $h->{name} // $p->{name},
                      by_hand => ($p->{by_hand} ? JSON::PP::true : JSON::PP::false), hearthd => $h->{hearthd} // $p->{hearthd}, last_contact => $p->{last_contact}, first_seen => $p->{first_seen} };
    }
    if ($self->opt('json')) { $self->json(\@rows); return $bad ? 1 : 0 }
    $self->say(table([ 'NODE', 'LISTENER', 'NAME', 'HEARTHD', 'LAST CONTACT' ],
        map { [ $_->{node}, $_->{error} ? "NO: $_->{error}" : 'answering', ($_->{name} // '-') . ($_->{by_hand} ? ' (by hand)' : ''), $_->{hearthd} // '-', _ago($_->{last_contact}) ] } @rows));
    return $bad ? 1 : 0;
}

sub cmd_ask ($self, @args) {
    $self->getopts(\@args);
    my ($node, $what) = @args;
    die "usage: hearth fleet ask <node> status|doctor|features|security\n" unless @args == 2 && $what =~ /^(status|doctor|features|security)$/;
    $self->{cli}->need_root('fleet ask');
    $node = $self->resolve_node($node);
    my $a = $self->client->ask($node, $what);
    die "$a->{error}\n" if $a->{error};
    print { $self->{cli}{out} } $a->{text} =~ s/\n?\z/\n/r;    # the node's JSON as hearth printed it there
    return $a->{exit} // 0;
}

sub cmd_run ($self, @args) {
    my $o = $self->getopts(\@args, 'no-wait');
    my ($node, $what) = @args;
    die "usage: hearth fleet run <node> apply|upgrade [--no-wait]\n" unless @args == 2 && $what =~ /^(apply|upgrade)$/;
    $self->{cli}->need_root('fleet run');
    $node = $self->resolve_node($node);
    my $host = Hearth::Fleet::Client::host_of($node);
    if ($self->dry_run) { $self->say("would start $what on $host"); return 0 }
    my $c = $self->client;
    my $j = $c->start_job($node, $what);
    die "$j->{error}\n" if $j->{error};
    if ($o->{'no-wait'}) {
        if ($self->opt('json')) { $self->json({ node => $host, job => $j->{job}, what => $what, state => 'running' }); return 0 }
        $self->say("$host: $what started as job $j->{job} (hearth fleet job $host $j->{job} follows it)");
        return 0;
    }
    $self->say("$host: $what started (job $j->{job})") unless $self->opt('json');
    my $s = $c->follow($node, $j->{job}, on_log => sub ($t) { print { $self->{cli}{out} } $t unless $self->opt('json') });
    die "$s->{error}\n" if $s->{error};
    if ($self->opt('json')) { $self->json({ map { $_ => $s->{$_} } grep { defined $s->{$_} } qw(node job what state rc note log) }) }
    else { $self->say("$host: $what " . ($s->{state} eq 'done' ? 'done' : 'FAILED (exit ' . ($s->{rc} // '?') . ')') . ($s->{note} ? " -- $s->{note}" : '')) }
    return $s->{state} eq 'done' ? 0 : ($s->{rc} || 1);
}

# ---- one hearth: a verb on the node that runs the feature (docs/fleet.md "One hearth") -------------------

use constant FEATURES_TTL  => 60;        # seconds the node -> enabled features map is used as it is
use constant FEATURES_KEEP => 86400;     # ... and for how long an older one still serves the command, a fresh one fetched behind it
sub features_file { return $ENV{HEARTH_FLEET_FEATURES} // '/var/lib/hearth/fleet-features.json' }

# the global options the command line carried, to give the verb on the other node the same ones (they sit after its first word:
# an option may not come first, and a `--` in the arguments must not turn them into arguments)
sub forwarded_opts ($self) {
    my $o = $self->{cli}{opt};
    return map { $o->{$_} ? "--$_" : () } qw(json force dry-run verbose quiet data);
}

# `hearth <argv...>` on a node, its stdout and stderr to ours, its exit code returned. Dies with the reason when it could not be
# run there (unreachable, key refused, verb refused).
sub run_on ($self, $node, @argv) {
    $self->{cli}->need_root('fleet exec');
    my ($first, @rest) = @argv;
    my $a = $self->client->verb($node, [ $first, $self->forwarded_opts, @rest ]);
    print { $self->{cli}{out} } $a->{out} if length $a->{out};
    print { $self->{cli}{err} } $a->{err} if length $a->{err};
    return $a->{rc};
}

# `hearth fleet exec <node> <verb> [<arg>...]`
sub cmd_exec ($self, @args) {
    die "usage: hearth fleet exec <node> <verb> [<arg>...]\n" unless @args >= 2 && $args[0] !~ /^-/;
    my ($node, @argv) = @args;
    $node = $self->resolve_node($node);      # the fleet screen's name does too
    if ($self->dry_run) { $self->say('would run on ' . Hearth::Fleet::Client::host_of($node) . ": hearth @argv"); return 0 }
    return $self->run_on($node, @argv);
}

# status of every node in fleet.nodes, asked at once like ask_both: [ answers ] in the order given
sub ask_all ($self, $what, @nodes) {
    my $par = $self->{parallel} // 1;
    return map { $self->ask($_, $what) } @nodes unless $par && @nodes > 1;
    my @out;
    my $size = (($self->{batch} // '') =~ /^\d+$/ && $self->{batch} > 0) ? $self->{batch} : PARALLEL;   # security asks four at a time
    while (my @batch = splice @nodes, 0, $size) {
        my @kids;
        for my $node (@batch) {
            pipe(my $r, my $w) or die "pipe: $!\n";
            my $pid = fork;
            die "fork: $!\n" unless defined $pid;
            if (!$pid) {
                close $r;
                my $a = eval { $self->ask($node, $what) } // { node => $node, error => Hearth::Fleet::Client::host_of($node) . ': asking failed: ' . errmsg($@) };
                print {$w} JSON::PP->new->encode($a);
                close $w;
                POSIX::_exit(0);
            }
            close $w;
            push @kids, [ $node, $pid, $r ];
        }
        for my $k (@kids) {
            my ($node, $pid, $r) = @$k;
            my $txt = do { local $/; <$r> };
            close $r;
            waitpid $pid, 0;
            my $a = eval { JSON::PP->new->decode($txt // '') };
            push @out, ref $a eq 'HASH' ? $a : { node => $node, error => Hearth::Fleet::Client::host_of($node) . ': the ask of this node died without an answer' };
        }
    }
    return @out;
}

# what every node of fleet.nodes enables, kept FEATURES_TTL seconds in features_file: { at, nodes => [ { node, name, features => [enabled],
# vips => [ { feature, held } ] } ], errors => [ "..." ] } -- only nodes that answered. $o{fresh}: ask again whatever the file says.
sub features_map ($self, %o) {
    my @nodes = $self->nodes;
    my $key = join ',', @nodes;
    my $f = features_file();
    my $now = time;
    if (!$o{fresh} && -f $f) {
        my $c = eval { JSON::PP->new->decode(slurp($f)) };
        if (ref $c eq 'HASH' && ($c->{key} // '') eq $key && ref $c->{nodes} eq 'ARRAY' && ($c->{at} // 0) <= $now) {
            my $age = $now - $c->{at};
            return $c if $age < FEATURES_TTL;
            # older: asking 30 nodes takes seconds, and features move rarely -- the command runs on what the map says
            # and a fresh map is fetched behind it (a wrong guess is caught: run_elsewhere asks again when the node
            # cannot run the verb); a map with no node in it, or one older than a day, is not worth that
            if ($age < FEATURES_KEEP && @{ $c->{nodes} }) { $self->refresh_behind; return $c }
        }
    }
    my (@rows, @errors);
    for my $a ($self->ask_all('status', @nodes)) {
        if ($a->{error}) { push @errors, $a->{error}; next }
        push @rows, { node => $a->{node}, name => ($a->{hostname} // Hearth::Fleet::Client::host_of($a->{node})),
                      features => [ map { $_->{name} } grep { ref $_ eq 'HASH' && Hearth::Util::bool($_->{enabled}) } @{ $a->{features} // [] } ],
                      vips => [ map { { feature => $_->{feature}, held => ($_->{held} ? 1 : 0) } } grep { ref $_ eq 'HASH' && defined $_->{feature} } @{ $a->{vips} // [] } ] };
    }
    my $m = { at => $now, key => $key, nodes => \@rows, errors => \@errors };
    eval {
        my $dir = $f =~ s{/[^/]+$}{}r;
        File::Path::make_path($dir) unless -d $dir;
        Hearth::Util::spew_atomic($f, JSON::PP->new->canonical->encode($m), 0600);
        1;
    } or warn 'cannot keep ' . $f . ': ' . errmsg($@) . "\n";
    return $m;
}
# the map fetched again by a child that outlives the command (every node asked: seconds the operator does not wait for);
# one fetch at a time -- a second command meanwhile goes by the map as it is. Tests set inline_refresh and get it at once.
sub refresh_behind ($self) {
    if ($self->{inline_refresh}) { $self->features_map(fresh => 1); return 1 }
    open my $lk, '>>', features_file() . '.lock' or return 0;
    return 0 unless flock $lk, LOCK_EX | LOCK_NB;       # the child keeps the lock (the same open file) until it is done
    my $pid = fork;
    return 0 unless defined $pid;
    if ($pid) { close $lk; return 1 }
    # the child: its own session, and none of the command's descriptors but the lock -- a pipe the command's output went
    # through, or the ssh session it ran in, would otherwise stay open until this fetch ends (the operator's shell waited
    # 14 s for an answer that had been printed at once)
    POSIX::setsid();
    my $keep = fileno($lk);
    my $null = POSIX::open('/dev/null', POSIX::O_RDWR());
    POSIX::dup2($null, $_) for 0 .. 2;
    my @open = (3 .. 1023);
    if (opendir(my $dh, '/proc/self/fd')) { my $own = fileno($dh); @open = grep { /^\d+$/ && $_ != $own } readdir $dh; closedir $dh }
    POSIX::close($_) for grep { $_ > 2 && $_ != $keep && $_ != $null } @open;
    eval { $self->features_map(fresh => 1) };
    POSIX::_exit(0);
}
# a node as the operator names it -> the entry to ask: an address or host as it stands in fleet.nodes, or the hostname a node
# gave in its status (the fleet screen's name, with or without the domain) -> that node's address; anything else as given
# (a node of another realm, trusted by hand, is named by its address or a name this node resolves)
sub resolve_node ($self, $given) {
    return $given if !defined $given || valid_ipv4($given);
    my @nodes = $self->nodes;
    return $given if grep { $_ eq $given || Hearth::Fleet::Client::host_of($_) eq $given } @nodes;
    return $given unless @nodes;
    my $short = lc($given =~ s/\..*//r);
    my $m = eval { $self->features_map } // {};
    my ($row) = grep { my $n = lc($_->{name} // ''); $n eq lc $given || ($n =~ s/\..*//r) eq $short } @{ $m->{nodes} // [] };
    return $row ? $row->{node} : $given;
}

# the node that runs $feature: the one that holds the feature's vip when it has one, else the first that has it enabled.
# A cached answer without such a node is asked again once (the feature may have been enabled a moment ago).
# ($row) or (undef, $map)
sub node_for ($self, $feature) {
    my $m = $self->features_map;
    for my $pass (1, 2) {
        my @have = grep { grep { $_ eq $feature } @{ $_->{features} } } @{ $m->{nodes} };
        if (@have) {
            my ($holder) = grep { my $r = $_; grep { $_->{feature} eq $feature && $_->{held} } @{ $r->{vips} } } @have;
            return $holder // $have[0];
        }
        last if $pass == 2 || time - $m->{at} < 5;
        $m = $self->features_map(fresh => 1);
    }
    return (undef, $m);
}

# `hearth <word> <args>` for a feature this node does not run: on the node that does. The exit code is that node's; 2 when no node
# runs the feature. Called by the CLI (Hearth::CLI::run_module) with fleet.nodes set.
sub run_elsewhere ($self, $feature, $word, @args) {
    $self->{cli}->need_root("$word " . join(' ', @args));      # the master key is root's
    my ($row, $m) = $self->node_for($feature);
    unless ($row) {
        my @bad = @{ $m->{errors} // [] };
        if (!@{ $m->{nodes} } && @bad) { die "no node of the fleet answered, so none can run $feature: $bad[0]" . (@bad > 1 ? ' (and ' . (@bad - 1) . ' more)' : '') . "\n" }
        $self->say_err("hearth: no node in the fleet runs $feature" . (@bad ? ' (' . scalar(@bad) . ' node' . (@bad == 1 ? '' : 's') . ' did not answer: hearth fleet status)' : ''));
        return 2;
    }
    $self->say_err("hearth: $feature is not enabled here; running on $row->{name}");
    my $rc = eval { $self->run_on($row->{node}, $word, @args) };
    return $rc if defined $rc;
    my $why = $@;
    # the map was wrong about that node -- it is away, or the feature left it (a map is used up to a day old): the fleet is
    # asked afresh and the verb runs on the node it names now, when that is another one
    if ($why =~ /no listener|no answer|cannot connect|did not answer|cannot send|no route|is not enabled on/) {
        my ($again) = do { $self->features_map(fresh => 1); $self->node_for($feature) };
        if ($again && $again->{node} ne $row->{node}) {
            $self->say_err("hearth: $row->{name} could not run it (" . ($why =~ s/\s+\z//r) . "); running on $again->{name}");
            return $self->run_on($again->{node}, $word, @args);
        }
    }
    unlink features_file();      # the map may be what is wrong (the node left); the next command asks again
    die $why;
}

sub cmd_job ($self, @args) {
    $self->getopts(\@args);
    my ($node, $id) = @args;
    die "usage: hearth fleet job <node> <id>\n" unless @args == 2;
    $self->{cli}->need_root('fleet job');
    $node = $self->resolve_node($node);
    my $s = $self->client->job($node, $id);
    die "$s->{error}\n" if $s->{error};
    if ($self->opt('json')) { $self->json({ map { $_ => $s->{$_} } grep { defined $s->{$_} } qw(node job what state rc started finished note log) }); return 0 }
    print { $self->{cli}{out} } $s->{log} if length($s->{log} // '');
    $self->say(Hearth::Fleet::Client::host_of($node) . ": job $id ($s->{what}) " . ($s->{state} eq 'running' ? 'running' : $s->{state} eq 'done' ? 'done' : 'FAILED (exit ' . ($s->{rc} // '?') . ')') . ($s->{note} ? " -- $s->{note}" : ''));
    return $s->{state} eq 'failed' ? ($s->{rc} || 1) : 0;
}

# `hearth fleet trust <node> <name>`: the operator asserts the certificate name of a node this one asks --
# a node of another realm (its name is not under this base_domain), whose certificate this node must still
# trust (the system store, or that realm's CA imported here). The pin is written at once; the node is then
# asked whether its listener shows that name, as information.
sub cmd_trust ($self, @args) {
    $self->getopts(\@args);
    my ($node, $name) = @args;
    die "usage: hearth fleet trust <node> <certificate name>\n" unless @args == 2;
    my $host = Hearth::Fleet::Client::host_of($node);
    $name = lc $name;
    die "'$name' is not a DNS name (the node's name in its certificate: <hostname>.<its base_domain>)\n"
        unless $name =~ /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;
    $self->{cli}->need_root('fleet trust');
    if ($self->dry_run) { $self->say("would trust $host as $name (by hand)"); return 0 }
    my $c = $self->client;
    $c->trust($host, $name);
    my $h = $c->healthz($host);
    if ($self->opt('json')) { $self->json({ node => $host, name => $name, by_hand => JSON::PP::true, answering => ($h->{error} ? JSON::PP::false : JSON::PP::true), error => $h->{error}, hearthd => $h->{hearthd} }); return 0 }
    $self->say("trusted $host as $name (by hand; hearth fleet forget $host clears it)");
    if ($h->{error}) { $self->say_err("note: $h->{error}") }
    else { $self->say("  its listener answers with that name" . ($h->{hearthd} ? ", hearthd $h->{hearthd}" : '')) }
    return 0;
}

sub cmd_forget ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth fleet forget <node>\n" unless @args == 1;
    $self->{cli}->need_root('fleet forget');
    my $host = Hearth::Fleet::Client::host_of($args[0]);
    if ($self->dry_run) { $self->say("would forget the certificate name pinned for $host"); return 0 }
    my $was = $self->client->pin($host);
    my $gone = $self->client->forget($host);
    if ($self->opt('json')) { $self->json({ node => $host, forgotten => ($gone ? JSON::PP::true : JSON::PP::false) }); return 0 }
    my $bd = lc($self->{cli}->config->load->{base_domain} // 'example.com');
    $self->say($gone ? "forgot the certificate name pinned for $host" . ($was->{by_hand} ? " ($was->{name}, trusted by hand)" : '') . " (the next contact pins the name it shows, if it is under .$bd)" : "nothing was pinned for $host");
    return 0;
}

# `hearth fleet dns-challenge <node> set <name> <value> | <node> clear <name>`: the DNS-01 proof published on the
# dns node (or removed), through its listener -- the explicit form of what the certbot hook's `hearth dns
# challenge` does on a node without the dns feature; for an admin to try the path by hand
sub cmd_dns_challenge ($self, @args) {
    $self->getopts(\@args);
    my ($node, $what, $name, $value) = @args;
    die "usage: hearth fleet dns-challenge <node> set <name> <value> | <node> clear <name>\n"
        unless defined $what && (($what eq 'set' && @args == 4 && length $value) || ($what eq 'clear' && @args == 3));
    my $host = Hearth::Fleet::Client::host_of($node);
    $name = lc($name =~ s/\.$//r);
    die "dns-challenge: '$name' is not a DNS name\n" unless valid_hostname($name);
    die "dns-challenge: the value must be 1 to 128 characters of A-Z a-z 0-9 - _ (what Let's Encrypt hands certbot)\n" if $what eq 'set' && $value !~ /^[A-Za-z0-9_-]{1,128}$/;
    $self->{cli}->need_root('fleet dns-challenge');
    if ($self->dry_run) { $self->say("would ask $host to " . ($what eq 'set' ? "publish _acme-challenge.$name TXT \"$value\"" : "remove the _acme-challenge.$name records")); return 0 }
    my $r = $self->client->dns_challenge($node, $what, $name, $value);
    die "$r->{error}\n" if $r->{error};
    if ($self->opt('json')) { $self->json({ map { $_ => $r->{$_} } grep { defined $r->{$_} } qw(node node_name what name record value output) }); return 0 }
    my $who = $r->{node_name} ? "$host ($r->{node_name})" : $host;
    $self->say($what eq 'set' ? "$who published _acme-challenge.$name TXT \"$value\"" : "$who removed the _acme-challenge.$name records", map { "  $_" } @{ $r->{output} // [] });
    return 0;
}

# ---- admin requests: the worker (docs/fleet.md "Admin requests and facts") ---------------------------------

# The login daemon asks nothing of any node, so a button on the admin page that needs one -- renew a certificate
# bundle, back a node up, upgrade the fleet, purge a deleted account's mailbox -- writes a row into fleet.requests
# (Hearth::Fleet::Requests) and this worker, run by hearth-fleet-requests.timer every minute on every node with a
# database block, takes the rows its enabled features serve: a feature module declares its kinds with
# admin_requests() (kind => { summary, code }), says with serves_requests() whether THIS node is one that runs them
# (certificates: only where it orders the realm's bundles; fleet: only a master), and gets the row's args; what it
# returns is the result, what it dies with the failure. The same run writes every feature's admin_facts() -- the
# small hash the admin page shows for the feature on this node -- and hearthd's own under the feature 'node'. A
# kind that a feature here declares but does not serve is left in the queue for a node that does; one nobody
# takes within an hour is failed with that reason, so the page never shows it queued for ever.
use constant REQUESTS_PER_RUN => 10;      # claims per run: a slow request (a certificate order) must not hold the minute's facts
use constant EXPIRE_MINUTES   => 60;
use constant PURGE_DAYS       => 30;
our $JOURNAL;     # tests: 1|0 instead of "root writes to the journal"

# the store, or undef where this node has no database block; dies when the database cannot be reached
sub requests_store ($self) {
    return $self->{requests} if exists $self->{requests};
    return $self->{requests} = Hearth::Fleet::Requests->for_config($self->{cli}->config->load);
}
# why the verbs cannot work here, one line; undef when the store is there and migrated
sub requests_why_not ($self) {
    my $rq = eval { $self->requests_store };
    return 'the realm\'s database cannot be reached: ' . errmsg($@) if $@;
    return 'admin requests live in the realm\'s database, and this node has no database block (an edge, the backup server): hearth fleet requests runs on a node that has one' unless $rq;
    return 'the fleet schema is not in the realm\'s database yet: sudo hearth apply, or hearth db migrate fleet' unless $rq->table_ok;
    return undef;
}

# every enabled feature with a module here: [ name, module ], in manifest order
sub admin_modules ($self) {
    my $cli = $self->{cli};
    my @m;
    for my $n ($cli->features->names) {
        next unless eval { $cli->config->is_enabled($n) };
        my $mod = $cli->module_if_any($n) or next;
        push @m, [ $n, $mod ];
    }
    return @m;
}
# the kinds the features here declare: (\%served -- kind => [ name, module, spec ] where serves_requests says yes,
# \@left -- the kinds declared here but left to another node)
sub request_kinds ($self) {
    my (%served, @left);
    for my $e ($self->admin_modules) {
        my ($name, $mod) = @$e;
        next unless $mod->can('admin_requests');
        my %k = eval { $mod->admin_requests } or next;
        my $serves = $mod->can('serves_requests') ? (eval { $mod->serves_requests } ? 1 : 0) : 1;
        for my $kind (sort keys %k) {
            # a kind may say for itself whether this node serves it (`serves` => a method of the module: the domains feature's
            # registrar writes only where the registrar account is configured); otherwise the module's answer
            my $ok = $serves;
            if (ref $k{$kind} eq 'HASH' && defined $k{$kind}{serves}) { my $m = $k{$kind}{serves}; $ok = (eval { $mod->$m } ? 1 : 0) }
            if ($ok) { $served{$kind} = [ $name, $mod, $k{$kind} ] } else { push @left, $kind }
        }
    }
    return (\%served, \@left);
}

# hearthd's own facts: the version here, the one apt would install (the repo moved on: the page offers the upgrade),
# the hostname, seconds since boot
sub node_facts ($self) {
    my $node = $self->{cli}->node;
    return { hearthd => $Hearth::VERSION, candidate => apt_candidate_of($self->{runner} // \&Hearth::Util::run_cmd), hostname => $node->hostname, uptime => $node->uptime_seconds };
}
# the version apt would install for hearthd (`apt-cache policy hearthd`), or undef when the cache knows none
sub apt_candidate_of ($runner) {
    my ($rc, $out) = eval { $runner->('apt-cache', 'policy', 'hearthd') };
    return undef unless defined $rc && $rc == 0;
    my ($c) = ($out // '') =~ /^\s*Candidate:\s*(\S+)/m;
    return defined $c && $c ne '(none)' ? $c : undef;
}

# one run of the worker: the facts, the expiry, up to REQUESTS_PER_RUN claims, the purge. Returns what it did:
# { node, facts => [features], served => [kinds], left => [kinds], expired, purged, requests => [ rows as finished ] }
sub requests_run ($self) {
    my $rq = $self->requests_store;
    my $host = $self->{cli}->node->hostname;
    my @mods = $self->admin_modules;
    my @facts;
    for my $e (@mods) {
        my ($name, $mod) = @$e;
        next unless $mod->can('admin_facts');
        my $f = eval { $mod->admin_facts };
        $f = { error => ($@ ? errmsg($@) : "$name: admin_facts returned no hash") } unless !$@ && ref $f eq 'HASH';
        $rq->set_facts(feature => $name, node => $host, facts => $f);
        push @facts, $name;
    }
    $rq->set_facts(feature => 'node', node => $host, facts => $self->node_facts);
    $rq->drop_facts(node => $host, keep => [ 'node', @facts ]);
    # the features that follow the realm's domains table (docs/domains.md "The table is the source"): a mail node renders its
    # files again when its mail domains changed, the domains feature makes the registrar writes that wait -- once a minute
    my @followed;
    for my $e (@mods) {
        my ($name, $mod) = @$e;
        next unless $mod->can('follow_domains');
        my @l = eval { $mod->follow_domains };
        push @followed, $@ ? "$name: could not follow the domains table: " . errmsg($@) : map { "$name: $_" } @l;
    }
    $self->journal("follow: $_") for @followed;
    # the features' own minute jobs (the login's security notices: Hearth::Login::every_minute) -- no timer of their own
    my @minute;
    for my $e (@mods) {
        my ($name, $mod) = @$e;
        next unless $mod->can('every_minute');
        my @l = eval { $mod->every_minute };
        my @j = $@ ? ("$name: " . errmsg($@)) : map { "$name: $_" } @l;
        push @minute, @j;
        $self->journal("minute: $_") for @j;
    }
    # ...and a feature's own housekeeping once a minute, the second hook (identity: the expired notifications, docs/notifications.md): lines for the journal
    for my $e (@mods) {
        my ($name, $mod) = @$e;
        next unless $mod->can('minutely');
        my @l = eval { $mod->minutely };
        my @j = $@ ? ("$name: its minute's housekeeping failed: " . errmsg($@)) : map { "$name: $_" } @l;
        push @minute, @j;
        $self->journal(@j);
    }
    my $expired = $rq->expire(minutes => EXPIRE_MINUTES);
    my ($served, $left) = $self->request_kinds;
    my @done;
    for (1 .. REQUESTS_PER_RUN) {
        last unless %$served;
        my $row = $rq->claim(node => $host, kinds => [ sort keys %$served ]) or last;
        my (undef, $mod, $spec) = @{ $served->{ $row->{kind} } };
        my $code = $spec->{code};
        # a purge of an address that is still a live account is refused here, whoever queued it (Requests::live_account)
        my $refused;
        if ($row->{kind} =~ /\.purge-account$/ && $rq->can('live_account')) {
            my $email = ref $row->{args} eq 'HASH' ? $row->{args}{email} : undef;
            my $st = $rq->live_account($email);
            $refused = 'refused: ' . ($email // 'no address') . " is still an account (status $st): nothing removed\n" if defined $st;
        }
        my @lines = $refused ? () : eval { $mod->$code($row->{args}) };
        my $err = $refused // $@;
        my $result = $err ? errmsg($err) : join("\n", grep { defined && length } @lines);
        $rq->finish($row->{request_id}, ok => ($err ? 0 : 1), result => $result);
        push @done, { %$row, state => ($err ? 'failed' : 'done'), result => $result };
        $self->journal("requests: #$row->{request_id} $row->{kind} (asked by $row->{asked_by}) " . ($err ? 'FAILED' : 'done') . ': ' . ((split /\n/, $result)[0] // ''));
    }
    my $purged = $rq->purge(days => PURGE_DAYS);
    return { node => $host, facts => [ 'node', @facts ], served => [ sort keys %$served ], left => $left, expired => $expired, purged => $purged, requests => \@done, followed => \@followed, minute => \@minute };
}
# one line per request into the journal (ident hearth, like the roll-out's lines: journalctl -t hearth), as root
sub journal ($self, @l) {
    return unless $JOURNAL // ($> == 0 ? 1 : 0);
    require Sys::Syslog;
    Sys::Syslog::openlog('hearth', 'ndelay,pid', 'daemon') unless $self->{syslog}++;
    Sys::Syslog::syslog('info', '%s', "fleet $_") for @l;
}

use constant REQUESTS_USAGE => "usage: hearth fleet requests [list [--json] [--state <s>] [--kind <k>] [--limit <n>] | add <kind> [<json>] [--target <host>] | run [--quiet] | cancel <id>]\n";
sub _when ($t) { return defined $t ? POSIX::strftime('%Y-%m-%d %H:%M', localtime $t) : '-' }
sub _first ($s) { return defined $s && length $s ? (split /\n/, $s)[0] : '' }

# `hearth fleet requests [list|add|run|cancel]`
sub cmd_requests ($self, @args) {
    my $what = @args && $args[0] !~ /^-/ ? shift @args : 'list';
    die REQUESTS_USAGE unless $what =~ /^(?:list|add|run|cancel)$/;
    $self->{cli}->need_root("fleet requests $what");      # the database password is root's
    if (my $why = $self->requests_why_not) {
        die "$why\n" unless $what eq 'list';
        if ($self->opt('json')) { $self->json({ requests => [], facts => [], note => $why }) } else { $self->say($why) }
        return 0;
    }
    my $rq = $self->requests_store;
    my ($served, $left) = $self->request_kinds;
    if ($what eq 'list') {
        my $o = $self->getopts(\@args, 'state=s', 'kind=s', 'limit=i');
        die REQUESTS_USAGE if @args;
        die "fleet requests list: --state is one of " . join(', ', Hearth::Fleet::Requests::STATES()) . "\n" if defined $o->{state} && !grep { $_ eq $o->{state} } Hearth::Fleet::Requests::STATES();
        my @rows = $rq->list(limit => $o->{limit} // 50, state => $o->{state}, kind => $o->{kind});
        if ($self->opt('json')) { $self->json({ requests => \@rows, in_flight => $rq->in_flight, served_here => [ sort keys %$served ], left_to_others => $left, facts => [ $rq->facts ] }); return 0 }
        my @facts = $rq->facts;
        unless (@rows) {
            $self->say('no admin requests' . (defined $o->{state} ? " in state $o->{state}" : '') . (defined $o->{kind} ? " of kind $o->{kind}" : '') . ' (hearth fleet requests add <kind> [<json>] queues one; the admin page does the same)');
        }
        else {
            $self->say(table([ 'ID', 'KIND', 'STATE', 'ASKED', 'BY', 'TARGET', 'NODE', 'RESULT' ],
                map { [ $_->{request_id}, $_->{kind}, $_->{state} . ($_->{state} eq 'queued' && !$served->{ $_->{kind} } ? '*' : ''), _when($_->{asked_at}), $_->{asked_by}, $_->{target} // '-', $_->{node} // '-', _first($_->{result}) ] } @rows));
            $self->say('  * no feature enabled here serves this kind: another node of the realm takes it, or it expires after an hour') if grep { $_->{state} eq 'queued' && !$served->{ $_->{kind} } } @rows;
        }
        $self->say('kinds served here: ' . (%$served ? join(', ', sort keys %$served) : 'none') . (@$left ? '; declared here but left to other nodes: ' . join(', ', @$left) : ''));
        $self->say('facts: ' . join(', ', map { "$_->{feature}\@$_->{node}" } @facts)) if @facts;
        return 0;
    }
    if ($what eq 'add') {
        my $o = $self->getopts(\@args, 'target=s');
        my ($kind, $json) = @args;
        die REQUESTS_USAGE unless defined $kind && @args <= 2;
        my $a = defined $json ? eval { JSON::PP->new->decode($json) } : {};
        die "fleet requests add: the arguments are one JSON object, like '{\"bundle\":\"suite\",\"force\":true}'\n" unless ref $a eq 'HASH';
        die "fleet requests add: a kind is '<feature>.<verb>' (certificates.renew, backup.run, fleet.upgrade); got '$kind'\n" unless $kind =~ Hearth::Fleet::Requests::KIND_RE();
        my $where = $served->{$kind} ? 'served here: hearth fleet requests run takes it now, the timer within a minute'
                  : (grep { $_ eq $kind } @$left) ? 'declared here but not served on this node: a node that serves it takes it within a minute, or it expires after an hour'
                  : 'no feature enabled here serves it: a node that does takes it within a minute, or it expires after an hour';
        if ($self->dry_run) { $self->say("would queue a request: $kind " . JSON::PP->new->canonical->encode($a) . ($o->{target} ? " for $o->{target}" : '') . " ($where)"); return 0 }
        my $id = $rq->add(kind => $kind, args => $a, target => $o->{target}, asked_by => 'cli');
        if ($self->opt('json')) { $self->json({ request_id => $id, kind => $kind, args => $a, target => $o->{target}, served_here => ($served->{$kind} ? JSON::PP::true : JSON::PP::false) }); return 0 }
        $self->say("queued request #$id: $kind" . ($o->{target} ? " for $o->{target}" : '') . " ($where)");
        return 0;
    }
    if ($what eq 'cancel') {
        $self->getopts(\@args);
        die REQUESTS_USAGE unless @args == 1 && $args[0] =~ /^\d+$/;
        my $row = $rq->get($args[0]) or die "no request #$args[0]\n";
        die "request #$args[0] is $row->{state}, not queued: only a queued request can be cancelled\n" unless $row->{state} eq 'queued';
        if ($self->dry_run) { $self->say("would cancel request #$args[0] ($row->{kind})"); return 0 }
        $rq->cancel($args[0]) or die "request #$args[0] was taken by a node meanwhile\n";
        if ($self->opt('json')) { $self->json({ request_id => $args[0] + 0, state => 'cancelled' }); return 0 }
        $self->say("cancelled request #$args[0] ($row->{kind})");
        return 0;
    }
    my $o = $self->getopts(\@args, 'quiet');
    die REQUESTS_USAGE if @args;
    if ($self->dry_run) {
        my @f = ('node', map { $_->[0] } grep { $_->[1]->can('admin_facts') } $self->admin_modules);
        $self->say('would write the facts of ' . join(', ', @f) . ', expire requests queued over an hour, take the queued requests of the kinds served here (' . (%$served ? join(', ', sort keys %$served) : 'none') . ') and purge finished ones older than 30 days');
        return 0;
    }
    my $r = $self->requests_run;
    if ($self->opt('json')) { $self->json($r); return 0 }
    return 0 if $o->{quiet};
    $self->say("facts of " . join(', ', @{ $r->{facts} }) . " written for $r->{node}",
               'kinds served here: ' . (@{ $r->{served} } ? join(', ', @{ $r->{served} }) : 'none') . (@{ $r->{left} } ? '; declared here but left to other nodes: ' . join(', ', @{ $r->{left} }) : ''));
    $self->say(map { "followed the domains table: $_" } @{ $r->{followed} // [] });
    $self->say("#$_->{request_id} $_->{kind} (asked by $_->{asked_by}): " . ($_->{state} eq 'done' ? 'done' : 'FAILED') . ($_->{result} =~ /\S/ ? "\n" . join("\n", map { "  $_" } split /\n/, $_->{result}) : '')) for @{ $r->{requests} };
    $self->say("expired $r->{expired} request" . ($r->{expired} == 1 ? '' : 's') . ' nobody took within an hour') if $r->{expired};
    $self->say("purged $r->{purged} finished request" . ($r->{purged} == 1 ? '' : 's') . ' older than 30 days') if $r->{purged};
    $self->say('no request taken') unless @{ $r->{requests} };
    return 0;
}

# ---- the ssh days ------------------------------------------------------------------------------------

# the ssh key hearth made until 0.54 (/etc/hearth/fleet/id_ed25519, its .pub, hearth's known_hosts): gone
# at the next `hearth apply`. The hearth-fleet@<host> lines it put into people's ~/.ssh/authorized_keys on
# the nodes are theirs to remove (Hearth never touches a person's authorized_keys; docs/fleet.md).
sub ssh_leftovers ($self) { return grep { -e } map { fleet_dir() . "/$_" } qw(id_ed25519 id_ed25519.pub known_hosts) }
sub remove_ssh_key ($self) {
    my @f = $self->ssh_leftovers or return ();
    return ('would remove the old ssh fleet key (Hearth no longer uses ssh between nodes)') if $self->dry_run;
    unlink @f;
    return ('removed the old ssh fleet key (Hearth no longer uses ssh between nodes)');
}
# fleet.user / fleet.ssh in the config: nothing reads them any more
sub config_warnings ($cfg) {
    my $f = ref $cfg eq 'HASH' ? $cfg->{fleet} : undef;
    return () unless ref $f eq 'HASH' && grep { exists $f->{$_} } qw(user ssh);
    return ('fleet.user/fleet.ssh are no longer used: Hearth does not ssh between nodes (docs/fleet.md)');
}

# The fleet PLANE -- fleet.nodes, edges, dns, metrics, ai -- belongs in config.d/fleet-plane.yml (where hearth import
# writes it since 0.87.0); config.d/fleet.yml is the fleet FEATURE's drop-in (features.fleet.enabled, what hearth
# enable fleet writes). The natural name misled: an administrator who wrote the plane into fleet.yml turned the
# feature off on the next apply (the build of 2026-12-20: every listener off for an hour), and because the drop-ins
# merge in name order a plane in fleet.yml outranks fleet-plane.yml -- a node that had both read the stale list and
# left itself out of its own upgrade. The doctor and hearth apply say so: a PROBLEM when fleet.yml's plane differs from
# fleet-plane.yml's (that one is being ignored), a note when they agree or there is no fleet-plane.yml yet (the trap
# is set, nothing is wrong today). Takes the Hearth::Config; returns ({ problems => [...], notes => [...] }).
use constant PLANE_KEYS => qw(nodes edges dns metrics ai);
sub plane_misplaced ($config) {
    my $doc = eval { $config->dropin('fleet') };
    my $f = ref $doc eq 'HASH' && ref $doc->{fleet} eq 'HASH' ? $doc->{fleet} : undef;
    my @keys = $f ? grep { exists $f->{$_} } PLANE_KEYS : ();
    return { problems => [], notes => [] } unless @keys;
    my $dir = $config->conf_d;
    my $plane = eval { $config->dropin('fleet-plane') };
    my $p = ref $plane eq 'HASH' && ref $plane->{fleet} eq 'HASH' ? $plane->{fleet} : undef;
    my $enc = JSON::PP->new->canonical;
    my @differ = $p ? grep { $enc->encode([ $f->{$_} ]) ne $enc->encode([ $p->{$_} // undef ]) } @keys : ();
    my $what = 'fleet.' . join(', fleet.', @keys) . " in $dir/fleet.yml: the fleet plane belongs in $dir/fleet-plane.yml (fleet.yml is the fleet feature's drop-in, features.fleet.enabled; drop-ins merge in name order, so fleet.yml outranks fleet-plane.yml)";
    return { problems => [ "$what -- and it does: fleet." . join(', fleet.', @differ) . " in fleet-plane.yml " . (@differ == 1 ? 'is' : 'are') . ' ignored. Move the block to fleet-plane.yml and run hearth apply (docs/fleet.md)' ], notes => [] } if @differ;
    return { problems => [], notes => [ "$what; " . ($p ? 'both say the same today' : 'there is no fleet-plane.yml yet') . ' -- move the block before the next hearth import writes one it would outrank (docs/fleet.md)' ] };
}

1;
