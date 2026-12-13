package Hearth::Fleet;
use v5.36;
use parent 'Hearth::Module';
use JSON::PP ();
use Hearth::Exporters ();
use Hearth::Fleet::Sign ();
use Hearth::Fleet::Client;
use Hearth::Util qw(run_cmd table slurp errmsg valid_ipv4 node_label);

# `hearth fleet ...`: the fleet-wide half of "off is asserted" -- every node's enabled set,
# what is running, what is wrong, asked of every Hearth node in one go (docs/fleet.md).
# The nodes come from the config:
#
#   fleet:
#     nodes: [203.0.113.9, 203.0.113.10]   # the nodes' fleet addresses; this one may be among them
#     edges: [203.0.113.2]                  # the edge nodes in front of the fleet (their fleet addresses):
#                                           # web and mail then also listen for them with the PROXY protocol
#     masters:                              # who may ask THIS node (hearth fleet allow writes config.d/fleet-masters.yml)
#       - key: hearth-key ed25519 <base64> node1
#         from: [203.0.113.9]
#
# Two ways to reach a node live here side by side for now:
#
#   status|doctor|upgrade|apply   over ssh with /etc/hearth/fleet/id_ed25519 (fleet.user, fleet.ssh);
#                                 each node runs `hearth status --json` as root (sudo -n unless the
#                                 ssh user is root). Kept as it was; goes when the callers below switch.
#   ask|run|job|nodes             over the fleet listener (Hearth::Fleet::App on every node, port 8470,
#                                 HTTPS with the node certificate), each request signed with this
#                                 node's master key -- Hearth::Fleet::Client, Hearth::Fleet::Sign.
#   key|allow|deny|forget         the keys and the trust: `hearth fleet key` makes this node's master
#                                 key and prints the line to `hearth fleet allow` on the nodes it asks.
#
# The ssh key hearth made until now is not made any more (`hearth fleet key` makes the master key);
# one that exists keeps being used by the ssh verbs until they go.

sub init ($self, %o) { $self->{runner} = $o{runner} // \&run_cmd; $self->{client} = $o{client} }
sub new ($class, %o) {
    my $cli = $o{cli};
    return Hearth::Module::new($class, cli => $cli, name => 'fleet', config => ($cli ? $cli->config : undef), runner => $o{runner}, client => $o{client});
}

sub verbs ($self) {
    return (
        { name => 'status', args => '[<node>...]', summary => 'every node in fleet.nodes over ssh: version, enabled set, state, in one table', read => 1 },
        { name => 'doctor', args => '[<node>...]', summary => 'hearth doctor on every node, over ssh', read => 1 },
        { name => 'upgrade', args => '[<node>...]', summary => 'apt-get install hearthd on every node, one after the other (stops at a failure), over ssh', root => 1 },
        { name => 'apply', args => '[<node>...]', summary => 'hearth apply on every node, over ssh', root => 1 },
        { name => 'key', args => '[--json]', summary => 'this node\'s master key (made once, root only); prints the line the nodes allow', root => 1 },
        { name => 'allow', args => '"<hearth-key line>" --from <addr>[,<addr>...]', summary => 'let that master ask this node from those addresses (and open the firewall to them)', root => 1 },
        { name => 'allow', args => '[--json]', summary => 'the masters this node answers to, and when each last asked', read => 1 },
        { name => 'deny', args => '<label|key>', summary => 'stop answering a master', root => 1 },
        { name => 'nodes', args => '[--json]', summary => 'every node in fleet.nodes: is its listener answering, its certificate name, hearthd version, last contact', root => 1, read => 1 },
        { name => 'ask', args => '<node> status|doctor|features', summary => 'the node\'s `hearth --json <verb>` through its listener; the exit code is the node\'s', root => 1, read => 1 },
        { name => 'run', args => '<node> apply|upgrade [--no-wait]', summary => 'start hearth apply or the hearthd upgrade on the node as a job and follow it to the end', root => 1 },
        { name => 'job', args => '<node> <id>', summary => 'a job\'s state and log', root => 1, read => 1 },
        { name => 'forget', args => '<node>', summary => 'clear the certificate name pinned for the node (a rebuilt node)', root => 1 },
    );
}

sub nodes ($self) {
    my $f = $self->{cli}->config->load->{fleet};
    my $n = ref $f eq 'HASH' ? $f->{nodes} : undef;
    return ref $n eq 'ARRAY' ? @$n : defined $n ? ($n) : ();
}

# ---- the ssh path (status|doctor|upgrade|apply), as it was -------------------------------------------

sub fleet_dir   { return $ENV{HEARTH_FLEET_DIR} // '/etc/hearth/fleet' }
sub key_file    ($self) { return fleet_dir() . '/id_ed25519' }
sub known_hosts ($self) { return fleet_dir() . '/known_hosts' }
sub user ($self) {
    my $f = $self->{cli}->config->load->{fleet};
    return ref $f eq 'HASH' ? $f->{user} : undef;
}
# the ssh target for a node: user@host from the config entry, else fleet.user@host, else host
sub target ($self, $node) {
    return $node if $node =~ /@/;
    my $u = $self->user;
    return defined $u && length $u ? "$u\@$node" : $node;
}
sub ssh_opts ($self) {
    my $f = $self->{cli}->config->load->{fleet};
    my $o = ref $f eq 'HASH' ? $f->{ssh} : undef;
    my @key = -r $self->key_file ? ('-i', $self->key_file, '-o', 'IdentitiesOnly=yes', '-o', 'UserKnownHostsFile=' . $self->known_hosts, '-o', 'StrictHostKeyChecking=accept-new') : ();
    return ('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8', @key, (ref $o eq 'ARRAY' ? @$o : ()));
}

# one node's answer to `hearth <what> --json`, parsed; errors become { error }
sub ask ($self, $node, $what) {
    my $target = $self->target($node);
    my $user = $target =~ /^([^@]+)@/ ? $1 : undef;
    my @cmd = ('ssh', $self->ssh_opts, $target, (defined $user && $user eq 'root' ? () : ('sudo', '-n')), 'hearth', '--json', $what);
    my ($rc, $out, $err) = $self->{runner}->(@cmd);
    return { node => $node, error => errmsg($err || $out || "ssh exit $rc") } if $rc != 0 && $rc != 1;   # 1 = hearth says something is wrong, still json
    my $j = eval { JSON::PP->new->decode($out) };
    return { node => $node, error => 'no JSON from hearth: ' . errmsg($err || $out) } unless ref $j eq 'HASH';
    return { node => $node, %$j };
}

# one shell command on a node, through sudo -n unless we go in as root; the command is one
# string the node's shell parses (ssh joins separate words with spaces and loses the quoting)
sub run_on ($self, $node, $command) {
    my $target = $self->target($node);
    my $user = $target =~ /^([^@]+)@/ ? $1 : undef;
    my $sudo = (defined $user && $user eq 'root') ? '' : 'sudo -n ';
    return $self->{runner}->('ssh', $self->ssh_opts, $target, "$sudo$command");
}

# `hearth fleet upgrade`: apt-get install hearthd on every node, one after the other, each
# node's version before and after; stops at the first node whose apt fails (do not roll a
# broken upgrade across the fleet). The upgrade applies itself on the node (postinst).
sub upgrade ($self, @nodes) {
    @nodes = $self->nodes unless @nodes;
    die "fleet: no nodes listed (fleet.nodes in the config, or hearth fleet upgrade <node>...)\n" unless @nodes;
    my @rows;
    for my $node (@nodes) {
        my $before = $self->ask($node, 'status');
        if ($before->{error}) { push @rows, { node => $node, error => $before->{error} }; next }
        my ($rc, $out, $err) = $self->run_on($node, "env DEBIAN_FRONTEND=noninteractive sh -c 'apt-get -q update >/dev/null && apt-get -q -y install hearthd'");
        if ($rc != 0) { push @rows, { node => $node, hostname => $before->{hostname}, was => $before->{hearth}, error => 'apt failed: ' . errmsg($err || $out) }; last }
        my $after = $self->ask($node, 'status');
        push @rows, { node => $node, hostname => $before->{hostname}, was => $before->{hearth}, now => $after->{hearth}, ok => ($after->{ok} ? 1 : 0),
                      changed => [ grep { /^  [a-z][a-z0-9-]*: / } split /\n/, $out ] };   # the postinst's apply lines ("  login: restarted ..."), not apt's own indented package list
    }
    return @rows;
}

# `hearth fleet apply`: hearth apply on every node (after a config change pushed around)
sub apply_all ($self, @nodes) {
    @nodes = $self->nodes unless @nodes;
    die "fleet: no nodes listed (fleet.nodes in the config, or hearth fleet apply <node>...)\n" unless @nodes;
    my @rows;
    for my $node (@nodes) {
        my $before = $self->ask($node, 'status');
        if ($before->{error}) { push @rows, { node => $node, error => $before->{error} }; next }
        my ($rc, $out, $err) = $self->run_on($node, 'hearth apply');
        push @rows, { node => $node, hostname => $before->{hostname}, ok => ($rc == 0 ? 1 : 0), out => $out, error => ($rc == 0 ? undef : errmsg($err || $out)) };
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
    $self->getopts(\@args);
    die "usage: hearth fleet key [--json]\n" if @args;
    $self->{cli}->need_root('fleet key');
    my $file = $self->master_key_file;
    my ($line, $made) = (undef, 0);
    if (-f $file) { $line = Hearth::Fleet::Sign::public_line($file, $self->label) }
    elsif ($self->dry_run) { $self->say("would make the master key $file (root only)"); return 0 }
    else { $line = Hearth::Fleet::Sign::keygen($file, $self->label); $made = 1 }
    my $addr = $self->own_address // '<this node\'s fleet address>';
    if ($self->opt('json')) { $self->json({ key => $line, file => $file, created => ($made ? JSON::PP::true : JSON::PP::false), from => $addr }); return 0 }
    $self->say(($made ? 'made the master key ' : 'the master key is ') . "$file (root only); its public line:", '', "  $line", '',
               'On every node this one is to ask (fleet.nodes), as root:', '', "  hearth fleet allow \"$line\" --from $addr", '',
               'Then, here: hearth fleet ask <node> status; hearth fleet nodes.');
    return 0;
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
    my $path = $self->{cli}->config->update_dropin('fleet-masters', sub ($doc) {
        $doc->{fleet} = {} unless ref $doc->{fleet} eq 'HASH';
        my $m = $doc->{fleet}{masters};
        $m = [] unless ref $m eq 'ARRAY';
        @$m = grep { !(ref $_ eq 'HASH' && ((Hearth::Fleet::Sign::parse_line($_->{key}) // {})->{key} // '') eq $p->{key}) } @$m;
        push @$m, { key => $line, from => \@from };
        $doc->{fleet}{masters} = $m;
    }, "# The masters this node answers to (hearth fleet allow / deny): each one's public key line and the\n# address(es) it asks from. The listener re-reads this when it changes; the firewall opens 8470 to them.\n");
    delete $self->{cli}{config};
    my @changed = ("allowed $p->{label} from @from ($path)", $self->_apply_firewall);
    if ($self->opt('json')) { $self->json({ allowed => { label => $p->{label}, key => $p->{key}, from => \@from }, changed => \@changed }); return 0 }
    $self->say(map { "  $_" } @changed);
    return 0;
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

sub cmd_nodes ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth fleet nodes [--json]\n" if @args;
    my @nodes = $self->nodes;
    die "fleet: no nodes listed (fleet.nodes in the config)\n" unless @nodes;
    $self->{cli}->need_root('fleet nodes');
    my $c = $self->client;
    my (@rows, $bad);
    for my $n (@nodes) {
        my $host = Hearth::Fleet::Client::host_of($n);
        my $h = $c->healthz($n);
        my $p = $c->pin($host) // {};
        $bad++ if $h->{error};
        push @rows, { node => $host, answering => ($h->{error} ? JSON::PP::false : JSON::PP::true), error => $h->{error}, name => $h->{name} // $p->{name},
                      hearthd => $h->{hearthd} // $p->{hearthd}, last_contact => $p->{last_contact}, first_seen => $p->{first_seen} };
    }
    if ($self->opt('json')) { $self->json(\@rows); return $bad ? 1 : 0 }
    $self->say(table([ 'NODE', 'LISTENER', 'NAME', 'HEARTHD', 'LAST CONTACT' ],
        map { [ $_->{node}, $_->{error} ? "NO: $_->{error}" : 'answering', $_->{name} // '-', $_->{hearthd} // '-', _ago($_->{last_contact}) ] } @rows));
    return $bad ? 1 : 0;
}

sub cmd_ask ($self, @args) {
    $self->getopts(\@args);
    my ($node, $what) = @args;
    die "usage: hearth fleet ask <node> status|doctor|features\n" unless @args == 2 && $what =~ /^(status|doctor|features)$/;
    $self->{cli}->need_root('fleet ask');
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

sub cmd_job ($self, @args) {
    $self->getopts(\@args);
    my ($node, $id) = @args;
    die "usage: hearth fleet job <node> <id>\n" unless @args == 2;
    $self->{cli}->need_root('fleet job');
    my $s = $self->client->job($node, $id);
    die "$s->{error}\n" if $s->{error};
    if ($self->opt('json')) { $self->json({ map { $_ => $s->{$_} } grep { defined $s->{$_} } qw(node job what state rc started finished note log) }); return 0 }
    print { $self->{cli}{out} } $s->{log} if length($s->{log} // '');
    $self->say(Hearth::Fleet::Client::host_of($node) . ": job $id ($s->{what}) " . ($s->{state} eq 'running' ? 'running' : $s->{state} eq 'done' ? 'done' : 'FAILED (exit ' . ($s->{rc} // '?') . ')') . ($s->{note} ? " -- $s->{note}" : ''));
    return $s->{state} eq 'failed' ? ($s->{rc} || 1) : 0;
}

sub cmd_forget ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth fleet forget <node>\n" unless @args == 1;
    $self->{cli}->need_root('fleet forget');
    my $host = Hearth::Fleet::Client::host_of($args[0]);
    if ($self->dry_run) { $self->say("would forget the certificate name pinned for $host"); return 0 }
    my $gone = $self->client->forget($host);
    if ($self->opt('json')) { $self->json({ node => $host, forgotten => ($gone ? JSON::PP::true : JSON::PP::false) }); return 0 }
    $self->say($gone ? "forgot the certificate name pinned for $host (the next contact pins the name it shows)" : "nothing was pinned for $host");
    return 0;
}

1;
