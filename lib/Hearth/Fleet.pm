package Hearth::Fleet;
use v5.36;
use parent 'Hearth::Module';
use JSON::PP ();
use Hearth::Exporters ();
use Hearth::Fleet::Sign ();
use Hearth::Fleet::Client;
use Hearth::Fleet::Overview ();
use POSIX ();
use Fcntl qw(LOCK_EX LOCK_NB);
use File::Path ();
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
#                                 in the suite's database (fleet.overview) and in a file here, for the admin page
#                                 of every login node; a node that asks no nodes reads what the masters kept
#   nodes|ask|run|job             one node: its listener, a verb, a job
#   exec                          any other verb on one node, through its listener (POST /verb); the same path a
#                                 `hearth <feature> <verb>` takes by itself on a node where <feature> is not enabled
#                                 (docs/fleet.md "One hearth")
#   key|allow|deny                this node's master key; who may ask this node
#   trust|forget                  the certificate name pinned for a node: asserted by hand (a node of another
#                                 suite), or cleared (a rebuilt node)
#   dns-challenge                 a DNS-01 proof published on (or removed from) a dns node through its listener --
#                                 the explicit form of what the certbot hook does on a node without the dns
#                                 feature (fleet.dns; docs/fleet.md "DNS-01 through the listener")
#
# The edge, the metrics server and the monitor use ->ask and ->doctor; a `runner` passed by
# them is accepted and ignored (the ssh days).

sub init ($self, %o) { $self->{client} = $o{client}; $self->{sleep} = $o{sleep}; $self->{parallel} = $o{parallel}; $self->{inline_refresh} = $o{inline_refresh} }
sub new ($class, %o) {
    my $cli = $o{cli};
    return Hearth::Module::new($class, cli => $cli, name => 'fleet', config => ($cli ? $cli->config : undef), client => $o{client}, sleep => $o{sleep}, parallel => $o{parallel}, inline_refresh => $o{inline_refresh});
}

sub verbs ($self) {
    return (
        { name => 'status', args => '[<node>...]', summary => 'every node in fleet.nodes through its listener: version, enabled set, state, in one table', read => 1 },
        { name => 'doctor', args => '[<node>...]', summary => 'hearth doctor on every node, through its listener', read => 1 },
        { name => 'overview', args => '[--json] [--cached|--write]', summary => 'the fleet grid: every node, every feature, ok/PROBLEM/DOWN/- (status and doctor of every node in one pass; --cached: what the masters last kept -- the suite\'s database, else the file here; --write: ask and keep it, what hearth-fleet-refresh.timer runs)', read => 1 },
        { name => 'upgrade', args => '[<node>...]', summary => 'the hearthd upgrade on every node as a job, one after the other (a node that cannot be reached is skipped; stops at a failed upgrade)', root => 1 },
        { name => 'apply', args => '[<node>...]', summary => 'hearth apply on every node as a job', root => 1 },
        { name => 'key', args => '[--json|--line]', summary => 'this node\'s master key (made once, root only); prints the line the nodes allow (--line: that line alone, for scripts)', root => 1 },
        { name => 'allow', args => '"<hearth-key line>" --from <addr>[,<addr>...]', summary => 'let that master ask this node from those addresses (and open the firewall to them)', root => 1 },
        { name => 'allow', args => '[--json]', summary => 'the masters this node answers to, and when each last asked', read => 1 },
        { name => 'deny', args => '<label|key>', summary => 'stop answering a master', root => 1 },
        { name => 'nodes', args => '[--json]', summary => 'every node in fleet.nodes, and every other node asked from here: is its listener answering, its certificate name, hearthd version, last contact', root => 1, read => 1 },
        { name => 'ask', args => '<node> status|doctor|features', summary => 'the node\'s `hearth --json <verb>` through its listener; the exit code is the node\'s', root => 1, read => 1 },
        { name => 'run', args => '<node> apply|upgrade [--no-wait]', summary => 'start hearth apply or the hearthd upgrade on the node as a job and follow it to the end', root => 1 },
        { name => 'job', args => '<node> <id>', summary => 'a job\'s state and log', root => 1, read => 1 },
        { name => 'exec', args => '<node> <verb> [<arg>...]', summary => 'run `hearth <verb> <arg>...` on that node through its listener (root there, no stdin; its output and exit code come back as they were); what a feature\'s verb does by itself when the feature is not enabled here', root => 1 },
        { name => 'trust', args => '<node> <certificate name>', summary => 'pin the node\'s certificate name by hand: a node of another suite this one asks (an edge in front of two suites)', root => 1 },
        { name => 'forget', args => '<node>', summary => 'clear the certificate name pinned for the node (a rebuilt node, or one trusted by hand)', root => 1 },
        { name => 'dns-challenge', args => '<node> set <name> <value> | <node> clear <name>', summary => 'publish or remove a DNS-01 proof (_acme-challenge TXT) on a dns node through its listener -- what the certbot hook does on a node without the dns feature (fleet.dns)', code => 'cmd_dns_challenge', root => 1 },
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
# error one line that says what to do (no listener there, refused, a certificate of another suite)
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

# `hearth fleet upgrade`: the hearthd upgrade on every node as a job, one after the other, each node's
# version before and after. A node that cannot be reached -- before, or when its job is to start (the row
# says why) -- is reported and the next one is upgraded; the roll-out stops at the first node whose upgrade
# itself FAILED (do not roll a broken upgrade across the fleet), and the summary says what was left untouched.
# The upgrade applies itself on the node (the postinst, then the job's full hearth apply, which installs what a
# feature newly needs); the apply lines are read from the job log. Every row is handed to $self->{on_row} the moment
# it is made (the CLI prints it and writes it to the journal then, not at the end: a roll-out of 33 nodes runs half an
# hour, and the one of 2026-12-23 died with its ssh session after 24 nodes having said nothing -- gap 37).
sub upgrade ($self, @nodes) {
    @nodes = $self->nodes unless @nodes;
    die "fleet: no nodes listed (fleet.nodes in the config, or hearth fleet upgrade <node>...)\n" unless @nodes;
    my @rows;
    for my $node (@nodes) {
        my $host = Hearth::Fleet::Client::host_of($node);
        my $before = $self->ask($node, 'status');
        if ($before->{error}) { push @rows, $self->_row({ node => $host, error => $before->{error}, unreachable => 1 }); next }
        my $j = $self->client->run($node, 'upgrade', $self->{sleep} ? (sleep => $self->{sleep}) : ());
        if ($j->{error} && !$j->{job}) {      # the job never started: the listener went away between the two asks
            push @rows, $self->_row({ node => $host, hostname => $before->{hostname}, was => $before->{hearth}, error => "the upgrade was not started: $j->{error}", unreachable => 1 });
            next;
        }
        if ($j->{error} || ($j->{state} // '') ne 'done') {
            push @rows, $self->_row({ node => $host, hostname => $before->{hostname}, was => $before->{hearth}, job => $j->{job},
                                      error => 'upgrade failed: ' . ($j->{error} // ("exit " . ($j->{rc} // '?') . ($j->{note} ? " -- $j->{note}" : '') . _tail($j->{log}))) });
            last;
        }
        # the node's daemons were just restarted by the postinst: give them a moment before judging "ok afterwards"
        my $after;
        for my $try (1 .. 8) {
            $after = $self->_ask_again($node, 'status');
            last if $after->{ok} && !$after->{error};
            $self->{sleep} ? $self->{sleep}->(2) : sleep 2;
        }
        push @rows, $self->_row({ node => $host, hostname => $before->{hostname}, was => $before->{hearth}, now => $after->{hearth}, ok => ($after->{ok} && !$after->{error} ? 1 : 0), job => $j->{job},
                                  changed => [ grep { /^  [a-z][a-z0-9-]*: / } split /\n/, $j->{log} // '' ] });   # the postinst's apply lines ("  login: restarted ..."), not apt's own indented package list
    }
    return @rows;
}
# a row of upgrade/apply_all, handed to on_row as it is made
sub _row ($self, $r) { $self->{on_row}->($r) if ref $self->{on_row} eq 'CODE'; return $r }
# the last lines of a job log, for an error line
sub _tail ($log) { my @l = grep { /\S/ } split /\n/, $log // ''; splice @l, 0, @l - 3 if @l > 3; return @l ? ': ' . join(' | ', map { s/^\s+//r } @l) : '' }

# `hearth fleet apply`: hearth apply on every node as a job (after a config change pushed around)
sub apply_all ($self, @nodes) {
    @nodes = $self->nodes unless @nodes;
    die "fleet: no nodes listed (fleet.nodes in the config, or hearth fleet apply <node>...)\n" unless @nodes;
    my @rows;
    for my $node (@nodes) {
        my $host = Hearth::Fleet::Client::host_of($node);
        my $before = $self->ask($node, 'status');
        if ($before->{error}) { push @rows, $self->_row({ node => $host, error => $before->{error}, unreachable => 1 }); next }
        my $j = $self->client->run($node, 'apply', $self->{sleep} ? (sleep => $self->{sleep}) : ());
        my $ok = !$j->{error} && ($j->{state} // '') eq 'done';
        push @rows, $self->_row({ node => $host, hostname => $before->{hostname}, ok => ($ok ? 1 : 0), out => $j->{log}, job => $j->{job}, ($j->{error} && !$j->{job} ? (unreachable => 1) : ()),
                                  error => ($ok ? undef : $j->{error} // ('hearth apply exited ' . ($j->{rc} // '?') . ($j->{note} ? " -- $j->{note}" : ''))) });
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

# ---- the overview: both answers of every node, in one pass ----------------------------------------

use constant PARALLEL => 10;    # nodes asked at once: a dead node costs its timeout once, not once per node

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

# the overview kept where its readers are (Hearth::Fleet::Overview::store): the row in the suite's database when this
# node has a database block, and the file for the admin page (0640 root:hearth); plus fleet.prom when this node is
# the metrics SERVER (features.metrics.server) and the node exporter's textfile directory exists -- the server
# scrapes its own textfile; a client that also asked the fleet (an edge) must not write one, or the server would
# scrape the same nodes twice. A fleet.prom left by an earlier version on a node that is not the server goes.
# Returns (\@written -- the paths and "the suite's database", $error -- why the database did not take it, or undef)
sub write_overview ($self, $ov) {
    my $cfg = eval { $self->{cli}->config->load } // {};
    my $r = Hearth::Fleet::Overview::store($ov, cfg => $cfg);
    my @w = ($r->{file}, ($r->{database} ? ("the suite's database (fleet.overview)") : ()));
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

# the overview as last kept -- the suite's database first, the file here second (Hearth::Fleet::Overview::load);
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
        $self->say_err("warning: the fleet overview did not reach the suite's database: $err") if defined $err;     # --quiet too: the journal must say
        return 0;     # the timer's run is not a doctor: what is wrong is on the page, not in a failed unit
    }
    if (!$o->{cached} && $self->is_master) {
        $self->{cli}->need_root('fleet overview');
        $ov = $self->gather_overview;
    }
    else {
        # --cached, or a node that asks no nodes (a login node behind the edge): what the masters kept -- the suite's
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
    die "usage: hearth fleet ask <node> status|doctor|features\n" unless @args == 2 && $what =~ /^(status|doctor|features)$/;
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
    while (my @batch = splice @nodes, 0, PARALLEL) {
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
# (a node of another suite, trusted by hand, is named by its address or a name this node resolves)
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
# a node of another suite (its name is not under this base_domain), whose certificate this node must still
# trust (the system store, or that suite's CA imported here). The pin is written at once; the node is then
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
