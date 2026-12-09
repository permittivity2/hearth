package Hearth::Fleet;
use v5.36;
use JSON::PP ();
use File::Path qw(make_path);
use Hearth::Util qw(run_cmd table slurp errmsg);

# `hearth fleet status|doctor`: the same questions, asked of every Hearth node
# over ssh, answered in one table. The nodes come from the config:
#
#   fleet:
#     nodes: [203.0.113.9, 203.0.113.10]   # ssh targets (host or user@host); this one may be among them
#     ssh: [-o, BatchMode=yes]              # extra ssh options (optional)
#     edges: [203.0.113.2]                  # the edge nodes in front of the fleet (their fleet addresses):
#                                           # web and mail then also listen for them with the PROXY protocol
#
# Each node runs `hearth status --json` (or `hearth doctor --json`) as root
# (sudo -n when the ssh user is not root). This is the fleet-wide half of
# "off is asserted": every node's enabled set, what is running, what is wrong.

sub new ($class, %o) { return bless { cli => $o{cli}, runner => $o{runner} // \&run_cmd }, $class }

sub nodes ($self) {
    my $f = $self->{cli}->config->load->{fleet};
    my $n = ref $f eq 'HASH' ? $f->{nodes} : undef;
    return ref $n eq 'ARRAY' ? @$n : defined $n ? ($n) : ();
}
# The fleet key: /etc/hearth/fleet/id_ed25519 (root-only), made by `hearth fleet
# key`, authorized on every node for fleet.user. Whoever can read it (root: the
# monitor's timer, sudo hearth fleet ...) uses it, with hearth's own known_hosts
# (first contact pins a node's host key; a changed key is refused). Anyone else
# uses their own ssh setup.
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

# make the fleet key once; returns the public key line
sub ensure_key ($self) {
    my $key = $self->key_file;
    unless (-f $key) {
        my $dir = fleet_dir();
        make_path($dir) unless -d $dir;
        chmod 0700, $dir;
        my $host = eval { $self->{cli}->node->hostname } // 'hearth';
        my ($rc, $out, $err) = $self->{runner}->('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', "hearth-fleet\@$host", '-f', $key);
        die "ssh-keygen failed: " . errmsg($err || $out) . "\n" if $rc != 0;
        chmod 0600, $key;
    }
    my $pub = slurp("$key.pub");
    $pub =~ s/\s+$//;
    return $pub;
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

1;
