package Hearth::Firewall;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
use File::Temp qw(tempfile);
use File::Copy qw(copy);
use Hearth::Util qw(run_cmd slurp spew_atomic errmsg bool);
use Hearth::VIP ();

# Feature module `firewall`: this node's nftables ruleset, derived from the
# enabled features. Input is closed by default; what the enabled features listen
# on is open (web 80/443, mail 25/587/143/993, dns 53, the db feature's 5432
# only from its `allow` networks), ssh only from admin_nets, everything from
# trusted_nets, more ports from `open`. Output and the established side of every
# connection are always allowed. Nothing is forwarded unless an enabled
# feature's module asks for it (firewall_forward(): the edge as the fleet's
# gateway forwards the data network out of the public interface, masqueraded
# to this node's public address). The rules live in their own table (`inet
# hearth`), so a reload never touches another table: bad-ips keeps its sets
# under /etc/nftables.d/, which this ruleset includes.
#
#   features:
#     firewall:
#       enabled: true
#       admin_nets: [203.0.113.0/24]     # ssh (22) only from here; unset = from anywhere (status notes it)
#       trusted_nets: [198.51.100.0/24]  # everything accepted from here (the fleet's planes)
#       open:                            # more ports
#         - port: 8443                   # a port or a range: 6000-6100
#           proto: tcp                   # default tcp
#           from: [203.0.113.0/24]       # default anywhere
#       icmp: true                       # answer ping (default true)
#       public: false                    # behind edges (fleet.edges): true opens the routed ports to everyone again (below)
#
# Behind the edges (fleet.edges set, docs/edge.md): the internet reaches a node through them alone, so the ports an
# edge routes to a node (Hearth::Edge::routed_ports: 80, 443, 25, 587, 143, 993, 53 tcp and udp) are opened on the
# node from the edges, trusted_nets and admin_nets only, not from anywhere -- a feature port of that set without a
# `from` of its own. features.firewall.public: true keeps them open to everyone; a port a module marks public => 1
# (the edge feature's own: it is the front door) is never limited. Nothing changes without fleet.edges.
#
# /etc/nftables.conf is hearth's once the feature is enabled (the file it replaces
# is kept as /etc/nftables.conf.before-hearth); nftables.service loads it at boot,
# `hearth apply` loads it when it changes. `hearth disable firewall` deletes the
# table and puts the kept file back.

sub conf_file   ($self) { return $self->{conf_file} // $ENV{HEARTH_NFTABLES_CONF} // '/etc/nftables.conf' }
sub include_dir ($self) { return $self->{include_dir} // $ENV{HEARTH_NFTABLES_D} // '/etc/nftables.d' }
sub saved_file  ($self) { return $self->conf_file . '.before-hearth' }
sub runner      ($self) { return $self->{runner} // \&run_cmd }
sub ssh_client  ($self) { return $self->{ssh_client} // (split ' ', $ENV{SSH_CLIENT} // $ENV{SSH_CONNECTION} // '')[0] }
sub is_root     ($self) { return $self->{is_root} // ($> == 0) }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner conf_file include_dir ssh_client ports is_root ifaces forwards) }
# the ruleset derives from every enabled feature, so a partial apply (hearth enable mail, a vip set on web)
# re-derives it too: idempotent, nft runs only when the text changed
sub reconcile_after_others { 1 }

sub verbs ($self) {
    return (
        { name => 'status', args => '[--json]', summary => 'what is loaded, and what the enabled features open', code => 'cmd_status', read => 1 },
        { name => 'rules',  summary => 'the ruleset hearth derives from the config and the enabled features', code => 'cmd_rules', read => 1 },
        { name => 'test',   summary => 'check that ruleset with nft -c', code => 'cmd_test', root => 1, read => 1 },
        { name => 'live',   summary => 'the table as the kernel has it (nft list table inet hearth)', code => 'cmd_live', root => 1, read => 1 },
    );
}

# ---- config -----------------------------------------------------------------------------

sub _list ($v) { return ref $v eq 'ARRAY' ? @$v : (defined $v && length $v) ? ($v) : () }
sub admin_nets   ($self) { return map { lc } _list($self->fcfg->{admin_nets}) }
sub trusted_nets ($self) { return map { lc } _list($self->fcfg->{trusted_nets}) }
sub icmp         ($self) { return bool($self->fcfg->{icmp} // 1) }
sub open_entries ($self) {
    my @o;
    for my $e (_list($self->fcfg->{open})) {
        next unless ref $e eq 'HASH';
        push @o, { port => "$e->{port}", proto => lc($e->{proto} // 'tcp'), from => [ map { lc } _list($e->{from}) ], feature => 'open' };
        delete $o[-1]{from} unless @{ $o[-1]{from} };
    }
    return @o;
}

sub _family ($net) { return $net =~ /:/ ? 'ipv6' : 'ipv4' }
sub _valid_net ($n) {
    return 0 unless defined $n && length $n;
    if ($n =~ /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/) {
        return 0 if grep { $_ > 255 } $1, $2, $3, $4;
        return !defined $5 || $5 <= 32;
    }
    return 0 unless $n =~ /:/ && $n =~ /^[0-9a-f:]+(?:\/(\d{1,3}))?$/i;
    my $bits = $1;
    return (!defined $bits || $bits <= 128) ? 1 : 0;
}
sub _valid_port ($p) {
    return 0 unless defined $p && $p =~ /^(\d+)(?:-(\d+))?$/;
    return $1 >= 1 && $1 <= 65535 && (!defined $2 || ($2 > $1 && $2 <= 65535));
}
# is this IPv4 address inside one of the networks? (an IPv6 address counts as inside: no false alarms)
sub _in_nets ($ip, @nets) {
    return 1 if $ip =~ /:/;
    return 0 unless $ip =~ /^\d+\.\d+\.\d+\.\d+$/;
    my $a = unpack('N', pack('C4', split /\./, $ip));
    for my $n (@nets) {
        next if $n =~ /:/;
        my ($net, $bits) = split m{/}, $n; $bits //= 32;
        my $mask = $bits == 0 ? 0 : (0xFFFFFFFF << (32 - $bits)) & 0xFFFFFFFF;
        return 1 if (unpack('N', pack('C4', split /\./, $net)) & $mask) == ($a & $mask);
    }
    return 0;
}

# ---- what the enabled features open -----------------------------------------------------
# each: { port => '443' | '6000-6100', proto => 'tcp'|'udp', from => [nets] (absent = anywhere), feature => name }
# A module with firewall_ports() decides for itself (the db feature: 5432 only from its allow
# networks; a loopback daemon: nothing); otherwise the manifest's ports, tcp, from anywhere.
sub feature_ports ($self) {
    return @{ $self->{ports} } if $self->{ports};
    my $cli = $self->cli or return ();
    my @p;
    for my $n (grep { $_ ne $self->name } $cli->features->names) {
        next unless $cli->config->is_enabled($n);
        my $m = eval { $cli->features->get($n) } or next;
        my $mod = $m->{module} ? eval { $cli->module($n) } : undef;
        if ($mod && $mod->can('firewall_ports')) {
            push @p, map { { proto => 'tcp', %$_, feature => $n } } $mod->firewall_ports;
        }
        else {
            push @p, map { { port => "$_", proto => 'tcp', feature => $n } } @{ $m->{ports} // [] };
        }
    }
    return @p;
}
sub all_ports ($self) { return ($self->limit_to_edges($self->feature_ports), $self->metrics_ports, $self->open_entries) }

# ---- behind the edges ------------------------------------------------------------------------
# the edges as networks (an address is a /32), whether the routed ports are limited to them here, and the limiting
# itself: an entry of the routed set without a `from` and not marked public gets from => the edges, trusted_nets and
# admin_nets, and limited => 1 (the render groups them, the summary and the doctor name them)
sub edges  ($self) { return map { m{/} ? $_ : "$_/32" } $self->config->edges }
sub public ($self) { return bool($self->fcfg->{public} // 0) }
sub behind_edges ($self) { return ($self->edges && !$self->public) ? 1 : 0 }
sub _routed ($self) { return $self->{routed} //= do { require Hearth::Edge; +{ map { ("$_->{port}/$_->{proto}" => 1) } Hearth::Edge::routed_ports() } } }
sub limit_to_edges ($self, @ports) {
    return @ports unless $self->behind_edges;
    my %seen; my @from = grep { !$seen{$_}++ } ($self->edges, $self->trusted_nets, $self->admin_nets);
    my $routed = $self->_routed;
    return map { ($_->{from} && @{ $_->{from} }) || $_->{public} || !$routed->{"$_->{port}/$_->{proto}"} ? $_ : { %$_, from => [@from], limited => 1 } } @ports;
}
sub limited_ports ($self) { return grep { $_->{limited} } $self->all_ports }
sub _port_text ($p) { return "$p->{port}" . ($p->{proto} eq 'udp' ? '/udp' : '') }
sub _limited_from_text ($self) {
    return 'the edges (' . join(', ', $self->config->edges) . ')' . (($self->trusted_nets || $self->admin_nets) ? ' and the trusted/admin networks' : '');
}

# The exporters (docs/metrics-exposed.md): every enabled feature's manifest `metrics` ports, and the node
# exporter's 9100, open to the metrics node alone -- one source, the manifests, no list here. Nothing at
# all until fleet.metrics names that node: a port nobody may reach is not opened.
use constant NODE_EXPORTER_PORT => 9100;
sub metrics_ports ($self) {
    my $cli = $self->cli or return ();
    return () unless $cli->config->metrics_on;
    my $node = $cli->config->metrics_node // return ();
    my $from = [ $node =~ m{/} ? $node : "$node/32" ];
    my (@p, %seen);
    for my $n (grep { $_ ne $self->name && $cli->config->is_enabled($_) } $cli->features->names) {
        for my $j (grep { !$_->{via} } eval { $cli->features->metrics_jobs($n) }) {
            next if $seen{ $j->{port} }++;
            push @p, { port => "$j->{port}", proto => 'tcp', from => $from, feature => "$n ($j->{job} metrics)" };
        }
    }
    push @p, { port => '' . NODE_EXPORTER_PORT, proto => 'tcp', from => $from, feature => 'node exporter (metrics)' } unless $seen{ NODE_EXPORTER_PORT() };
    return @p;
}

# The floating addresses (Hearth::VIP, docs/redundancy.md): VRRP adverts for a vip come in on the interface
# that carries the vip's network, from that network, to the VRRP multicast group -- that and nothing else is
# accepted; IGMP on that interface too, so a switch that snoops multicast keeps forwarding the group to this
# node. One entry per interface and network: { iface, net, features }. Nothing without a vip: the pool of one.
sub vip_rules ($self) {
    my $cli = $self->cli or return ();
    my $cfg = eval { $cli->config->load } // return ();
    return () unless Hearth::VIP::wanted($cfg);
    my $ifaces = $self->{ifaces} // [ $cli->node->ipv4_interfaces ];
    my (@r, %at);
    for my $i (grep { !$_->{problem} } Hearth::VIP::instances($cfg, $ifaces)) {
        my $net = Hearth::VIP::network($i->{address}, $i->{prefix});
        my $k = "$i->{iface} $net";
        push @r, ($at{$k} = { iface => $i->{iface}, net => $net, features => [] }) unless $at{$k};
        push @{ $at{$k}{features} }, "$i->{feature} $i->{address}";
    }
    return @r;
}

# What the enabled features forward (a module's firewall_forward(), docs/modules.md): each
# { in => <interface>, out => <interface>, net => <source network>, masquerade => 0|1, feature, what, comment,
# nat_comment }. Packets from `net` coming in on `in` may leave through `out`; with masquerade they leave as
# this node's address on `out`. The edge's gateway is the one asker (docs/edge.md). Nothing without one: the
# forward chain stays a drop with no rules, as it always was.
sub forward_rules ($self) {
    return @{ $self->{forwards} } if $self->{forwards};
    my $cli = $self->cli or return ();
    my @f;
    for my $n (grep { $_ ne $self->name } $cli->features->names) {
        next unless $cli->config->is_enabled($n);
        my $m = eval { $cli->features->get($n) } or next;
        next unless $m->{module};
        my $mod = eval { $cli->module($n) } or next;
        next unless $mod->can('firewall_forward');
        push @f, map { { masquerade => 0, %$_, feature => $n } }
                 grep { ref $_ eq 'HASH' && $_->{in} && $_->{out} && $_->{net} } eval { $mod->firewall_forward };
    }
    return @f;
}
sub _forward_text ($f) { return ($f->{what} // $f->{feature}) . " for $f->{net} in $f->{in} out $f->{out}" . ($f->{masquerade} ? ' (nat)' : '') }

sub _port_num ($p) { return ($p =~ /^(\d+)/)[0] // 0 }
sub _nft_set ($list) { return '{ ' . join(', ', @$list) . ' }' }

# the ruleset, as /etc/nftables.conf gets it
sub render ($self) {
    my @admin = $self->admin_nets;
    my @trusted = $self->trusted_nets;
    my $inc = $self->include_dir;
    my @l = ('#!/usr/sbin/nft -f',
             '# Managed by hearth (firewall feature) -- do not edit: change features.firewall in',
             '# /etc/hearth/config.d/firewall.yml and run `hearth apply`. nftables.service loads this at boot.',
             "# Hearth keeps to its own table; other tables (bad-ips, ...) live in $inc/ and are included below.",
             '', 'table inet hearth {}', 'flush table inet hearth', 'table inet hearth {');
    for my $s ([ admin => \@admin ], [ trusted => \@trusted ]) {
        my ($name, $nets) = @$s;
        for my $fam (qw(ipv4 ipv6)) {
            my @n = grep { _family($_) eq $fam } @$nets;
            next unless @n;
            push @l, sprintf('    set %s_%s { type %s_addr; flags interval; elements = %s }', $name, $fam eq 'ipv4' ? 'v4' : 'v6', $fam, _nft_set(\@n));
        }
    }
    push @l, '    chain input {', '        type filter hook input priority filter; policy drop;',
             '        ct state established,related accept', '        ct state invalid drop', '        iifname "lo" accept';
    push @l, '        icmp type echo-request accept', '        icmpv6 type echo-request accept' if $self->icmp;
    push @l, '        icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect, destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept';
    push @l, '        udp dport 68 accept    # DHCP client';
    for my $fam ([ ipv4 => 'ip', 'v4' ], [ ipv6 => 'ip6', 'v6' ]) {
        my ($f, $kw, $sfx) = @$fam;
        push @l, "        $kw saddr \@trusted_$sfx accept" if grep { _family($_) eq $f } @trusted;
    }
    if (@admin) {
        for my $fam ([ ipv4 => 'ip', 'v4' ], [ ipv6 => 'ip6', 'v6' ]) {
            my ($f, $kw, $sfx) = @$fam;
            push @l, "        $kw saddr \@admin_$sfx tcp dport 22 accept" if grep { _family($_) eq $f } @admin;
        }
    }
    else { push @l, '        tcp dport 22 accept    # admin_nets not set: ssh from anywhere' }
    # ports from anywhere: one set per protocol; the ports limited to the edges: one set per protocol from their
    # networks; restricted ports: one line per entry
    my (%any, %who, @restricted, %lim, %lim_who, @lim_from);
    for my $p ($self->all_ports) {
        if ($p->{limited}) { $lim{$p->{proto}}{$p->{port}} = 1; $lim_who{$p->{proto}}{$p->{feature}} = 1; @lim_from = @{ $p->{from} }; next }
        if ($p->{from} && @{ $p->{from} }) { push @restricted, $p; next }
        $any{$p->{proto}}{$p->{port}} = 1;
        $who{$p->{proto}}{$p->{feature}} = 1;
    }
    for my $proto (sort keys %any) {
        my @ports = sort { _port_num($a) <=> _port_num($b) } keys %{ $any{$proto} };
        push @l, sprintf('        %s dport %s accept    # %s', $proto, @ports == 1 ? $ports[0] : _nft_set(\@ports), join(', ', sort keys %{ $who{$proto} }));
    }
    for my $proto (sort keys %lim) {
        my @ports = sort { _port_num($a) <=> _port_num($b) } keys %{ $lim{$proto} };
        for my $fam ([ ipv4 => 'ip' ], [ ipv6 => 'ip6' ]) {
            my ($f, $kw) = @$fam;
            my @n = grep { _family($_) eq $f } @lim_from;
            next unless @n;
            push @l, sprintf('        %s saddr %s %s dport %s accept    # behind the edges: %s', $kw, _nft_set(\@n), $proto, @ports == 1 ? $ports[0] : _nft_set(\@ports), join(', ', sort keys %{ $lim_who{$proto} }));
        }
    }
    for my $p (sort { _port_num($a->{port}) <=> _port_num($b->{port}) || $a->{proto} cmp $b->{proto} } @restricted) {
        for my $fam ([ ipv4 => 'ip' ], [ ipv6 => 'ip6' ]) {
            my ($f, $kw) = @$fam;
            my @n = grep { _family($_) eq $f } @{ $p->{from} };
            next unless @n;
            push @l, sprintf('        %s saddr %s %s dport %s accept    # %s', $kw, _nft_set(\@n), $p->{proto}, $p->{port}, $p->{feature});
        }
    }
    for my $v ($self->vip_rules) {
        push @l, sprintf('        iifname "%s" ip saddr %s ip daddr 224.0.0.18 ip protocol 112 accept    # vrrp: %s', $v->{iface}, $v->{net}, join(', ', @{ $v->{features} }));
        push @l, sprintf('        iifname "%s" ip protocol igmp accept    # multicast membership (vrrp)', $v->{iface});
    }
    push @l, '    }';
    # forwarding: only what a module asked for (the edge's gateway); the replies to it come back established
    if (my @fwd = $self->forward_rules) {
        push @l, '    chain forward {', '        type filter hook forward priority filter; policy drop;',
                 '        ct state invalid drop', '        ct state established,related accept';
        push @l, sprintf('        iifname "%s" oifname "%s" ip saddr %s accept    # %s', $_->{in}, $_->{out}, $_->{net}, $_->{comment} // $_->{feature}) for @fwd;
        push @l, '    }';
        if (my @nat = grep { $_->{masquerade} } @fwd) {
            push @l, '    chain postrouting {', '        type nat hook postrouting priority srcnat; policy accept;';
            push @l, sprintf('        oifname "%s" ip saddr %s masquerade    # %s', $_->{out}, $_->{net}, $_->{nat_comment} // $_->{feature}) for @nat;
            push @l, '    }';
        }
    }
    else { push @l, '    chain forward { type filter hook forward priority filter; policy drop; }' }
    push @l, '    chain output { type filter hook output priority filter; policy accept; }',
             '}', '', "include \"$inc/*\"", '';
    return join "\n", @l;
}

# one line: ssh from where, what is open
sub summary ($self) {
    my @admin = $self->admin_nets;
    my (%any, %lim, @restricted);
    for my $p ($self->all_ports) {
        if ($p->{limited}) { $lim{ _port_text($p) } = 1; next }
        if ($p->{from} && @{ $p->{from} }) { push @restricted, $p; next }
        $any{ _port_text($p) } = 1;
    }
    my $sorted = sub (@k) { return sort { _port_num($a) <=> _port_num($b) || $a cmp $b } @k };
    my @open = $sorted->(keys %any);
    my @lim = $sorted->(keys %lim);
    return join('; ', 'ssh from ' . (@admin ? join(', ', @admin) : 'anywhere'),
                      (@open ? 'open ' . join(', ', @open) : @lim ? () : 'nothing else open'),
                      (@lim ? 'open to the edges only: ' . join(', ', @lim) : ()),
                      (map { _port_text($_) . ' from ' . join(', ', @{ $_->{from} }) } @restricted),
                      (map { "vrrp on $_->{iface} from $_->{net}" } $self->vip_rules),
                      (map { _forward_text($_) } $self->forward_rules));
}

# ---- nft --------------------------------------------------------------------------------

sub _ours ($text) { return ($text // '') =~ /^# Managed by hearth \(firewall feature\)/m ? 1 : 0 }
sub table_loaded ($self) { my ($rc) = $self->runner->('nft', 'list', 'table', 'inet', 'hearth'); return $rc == 0 ? 1 : 0 }
sub boot_enabled ($self) { my ($rc, $out) = $self->runner->('systemctl', '--no-ask-password', 'is-enabled', 'nftables.service'); return ($out // '') =~ /^enabled/ ? 1 : 0 }

# nft -c on the text: dies with nft's words when it does not parse
sub test_rules ($self, $text = undef) {
    $text //= $self->render;
    my ($fh, $tmp) = tempfile('hearth-nft-XXXXXX', TMPDIR => 1, SUFFIX => '.nft', UNLINK => 1);
    print {$fh} $text; close $fh;
    my ($rc, $out, $err) = $self->runner->('nft', '-c', '-f', $tmp);
    die 'the derived ruleset does not parse: ' . errmsg($err || $out) . "\n" if $rc != 0;
    return 1;
}

# ---- check / status ---------------------------------------------------------------------

sub check ($self) {
    my (@problems, @notes);
    for my $k (qw(admin_nets trusted_nets)) {
        push @problems, "$k: '$_' is not a network (203.0.113.0/24, 2001:db8::/32)" for grep { !_valid_net($_) } _list($self->fcfg->{$k});
    }
    for my $e (_list($self->fcfg->{open})) {
        if (ref $e ne 'HASH') { push @problems, 'open: every entry is a map with a port (and proto, from)'; next }
        push @problems, "open: port '" . ($e->{port} // '') . "' is not a port or a range" unless _valid_port($e->{port});
        push @problems, "open: proto '$e->{proto}' is not tcp or udp" if defined $e->{proto} && lc($e->{proto}) !~ /^(tcp|udp)$/;
        push @problems, "open: from '$_' is not a network" for grep { !_valid_net($_) } _list($e->{from});
    }
    push @notes, 'ssh is open to the world: set features.firewall.admin_nets' unless $self->admin_nets;
    if (!@problems && (my @lim = $self->limited_ports)) {
        my %seen; my @ports = sort { _port_num($a) <=> _port_num($b) || $a cmp $b } grep { !$seen{$_}++ } map { _port_text($_) } @lim;
        push @notes, 'behind the edges (fleet.edges): ' . join(', ', @ports) . ' open only to ' . $self->_limited_from_text . ' -- features.firewall.public: true opens them to everyone';
    }
    if (!@problems && $self->is_root) {
        push @problems, 'the ruleset is not loaded (hearth apply)' unless $self->table_loaded;
        my $f = $self->conf_file;
        push @notes, "the rules changed with the config or the features: hearth apply writes $f" if !-f $f || slurp($f) ne $self->render;
    }
    return { problems => \@problems, notes => \@notes };
}

# A node without the firewall feature keeps whatever ruleset its OS came with, and Hearth knows nothing of
# what it lets through (a fleet template's rules once kept a metrics node from reaching new nodes). The
# doctor's note on such a node, from `nft list ruleset`: nothing for an empty ruleset, for tables that only
# hold sets (bad-ips's), or for Hearth's own table.
sub foreign_ruleset_note ($ruleset) {
    return () unless defined $ruleset && $ruleset =~ /\btype\s+filter\s+hook\s+(?:input|output|forward)\b/;
    return () if $ruleset =~ /^table\s+inet\s+hearth\s*\{/m;
    my @tables = $ruleset =~ /^table\s+(\S+\s+\S+)\s*\{/mg;
    return ('this node runs a firewall Hearth did not write (nftables: ' . join(', ', @tables) . '; the firewall feature is off): Hearth does not know what it lets through -- `hearth enable firewall` takes it over and keeps the old rules as /etc/nftables.conf.before-hearth');
}

sub status_text ($self) {
    return $self->summary unless $self->is_root;
    return $self->table_loaded ? 'loaded: ' . $self->summary : 'not loaded (hearth apply): ' . $self->summary;
}

# ---- reconcile: the file, the kernel, the boot ------------------------------------------

sub reconcile ($self) {
    my @changed;
    my $file = $self->conf_file;
    my $want = $self->render;
    my $have = -f $file ? slurp($file) : '';
    my $ours = _ours($have);
    my $loaded = $self->table_loaded;
    return () if $have eq $want && $loaded && $self->boot_enabled;
    my $takeover = $have ne '' && !$ours;
    if ($have ne $want) {
        $self->test_rules($want);
        if ($self->dry_run) { push @changed, ($ours ? 'would update ' : 'would write ') . "$file (" . $self->summary . ')' }
        else {
            make_path($self->include_dir) unless -d $self->include_dir;
            if ($takeover && !-e $self->saved_file) {
                copy($file, $self->saved_file) or die "cannot keep $file as " . $self->saved_file . ": $!\n";
                push @changed, "kept the previous $file as " . $self->saved_file;
            }
            spew_atomic($file, $want, 0644);
            push @changed, ($ours ? 'updated ' : 'wrote ') . "$file (" . $self->summary . ')';
        }
    }
    unless ($self->dry_run) {
        if ($takeover) {        # the previous ruleset (another table, another policy) must not stay underneath ours
            my ($rc, $out, $err) = $self->runner->('nft', 'flush', 'ruleset');
            die 'nft flush ruleset failed: ' . errmsg($err || $out) . "\n" if $rc != 0;
        }
        my ($rc, $out, $err) = $self->runner->('nft', '-f', $file);
        die "nft -f $file failed: " . errmsg($err || $out) . "\n" if $rc != 0;
        push @changed, 'loaded the ruleset' . ($takeover ? ' (flushed the previous one first)' : '');
        unless ($self->boot_enabled) {
            my ($erc, $eout, $eerr) = $self->runner->('systemctl', '--no-ask-password', 'enable', 'nftables.service');
            die 'systemctl enable nftables.service failed: ' . errmsg($eerr || $eout) . "\n" if $erc != 0;
            push @changed, 'enabled nftables.service (loads the ruleset at boot)';
        }
    }
    my $c = $self->ssh_client;
    my @admin = $self->admin_nets;
    $self->say_err("warning: firewall: your ssh client $c is outside admin_nets -- this session keeps working, the next one from there will be refused")
        if $c && @admin && !_in_nets($c, @admin);
    return @changed;
}

# `hearth disable firewall` (any apply with the feature off): the table goes, the file hearth
# replaced comes back -- or a file with no rules of its own, so the include directory still loads at boot
sub disabled ($self) {
    my @changed;
    my $file = $self->conf_file;
    my $ours = -f $file && _ours(slurp($file));
    my $loaded = $self->table_loaded;
    return () unless $ours || $loaded;
    if ($self->dry_run) { push @changed, 'would delete table inet hearth' . ($ours ? " and put back $file" : ''); return @changed }
    if ($loaded) {
        my ($rc, $out, $err) = $self->runner->('nft', 'delete', 'table', 'inet', 'hearth');
        die 'nft delete table inet hearth failed: ' . errmsg($err || $out) . "\n" if $rc != 0;
        push @changed, 'deleted table inet hearth (input is open again)';
    }
    if ($ours) {
        if (-f $self->saved_file) {
            copy($self->saved_file, $file) or die "cannot put back $file: $!\n";
            unlink $self->saved_file;
            push @changed, "put back the $file from before hearth";
        }
        else {
            spew_atomic($file, "#!/usr/sbin/nft -f\n# Written by hearth when its firewall feature was disabled: no rules of its own.\ninclude \"" . $self->include_dir . "/*\"\n", 0644);
            push @changed, "left $file with no rules of its own";
        }
    }
    return @changed;
}

# ---- verbs ------------------------------------------------------------------------------

sub cmd_status ($self, @args) {
    my $o = @args ? $self->getopts(\@args, 'json') : {};     # --json may already have been taken by the global parser
    die "usage: hearth firewall status [--json]\n" if @args;
    my $root = $self->is_root;
    my $loaded = $root ? $self->table_loaded : undef;
    my @admin = $self->admin_nets;
    my @ports = $self->all_ports;
    my @fwd = $self->forward_rules;
    if ($self->opt('json') || $o->{json}) {
        $self->json({ loaded => $loaded, file => $self->conf_file, ssh_from => (@admin ? \@admin : 'anywhere'), trusted => [ $self->trusted_nets ], icmp => ($self->icmp ? 1 : 0), ports => \@ports,
                      forwards => [ map { { in => $_->{in}, out => $_->{out}, net => $_->{net}, masquerade => ($_->{masquerade} ? 1 : 0), feature => $_->{feature} } } @fwd ] });
        return $loaded // 1 ? 0 : 1;
    }
    $self->say('firewall: ' . (defined $loaded ? ($loaded ? 'loaded' : 'NOT loaded (hearth apply)') : 'table state needs root') . ' -- ' . $self->conf_file);
    $self->say('  ssh:      from ' . (@admin ? join(', ', @admin) : 'anywhere (set features.firewall.admin_nets)'));
    $self->say('  trusted:  ' . join(', ', $self->trusted_nets)) if $self->trusted_nets;
    $self->say('  ping:     ' . ($self->icmp ? 'answered' : 'dropped'));
    for my $p (sort { _port_num($a->{port}) <=> _port_num($b->{port}) || $a->{proto} cmp $b->{proto} } @ports) {
        $self->say(sprintf('  %-9s %s/%s from %s', $p->{feature} . ':', $p->{port}, $p->{proto}, $p->{limited} ? $self->_limited_from_text : ($p->{from} && @{ $p->{from} }) ? join(', ', @{ $p->{from} }) : 'anywhere'));
    }
    $self->say('  (nothing opened by the enabled features)') unless @ports;
    $self->say(sprintf('  forward:  %s in %s -> out %s%s (%s%s)', $_->{net}, $_->{in}, $_->{out}, ($_->{masquerade} ? ', nat to this node\'s address there' : ''), $_->{feature}, ($_->{what} ? " $_->{what}" : ''))) for @fwd;
    return (defined $loaded && !$loaded) ? 1 : 0;
}

sub cmd_rules ($self, @args) { die "usage: hearth firewall rules\n" if @args; $self->say($self->render); return 0 }

sub cmd_test ($self, @args) {
    die "usage: hearth firewall test\n" if @args;
    my $text = $self->render;
    $self->test_rules($text);
    $self->say('ok: the derived ruleset parses (' . scalar(split /\n/, $text) . ' lines; ' . $self->summary . ')');
    return 0;
}

sub cmd_live ($self, @args) {
    die "usage: hearth firewall live\n" if @args;
    my ($rc, $out, $err) = $self->runner->('nft', 'list', 'table', 'inet', 'hearth');
    die 'table inet hearth is not loaded (hearth apply)' . ($err ? ': ' . errmsg($err) : '') . "\n" if $rc != 0;
    $self->say($out =~ s/\s+$//r);
    return 0;
}

1;
