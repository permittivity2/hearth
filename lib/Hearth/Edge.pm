package Hearth::Edge;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
use IO::Socket::IP;
use JSON::PP;
use Hearth::Util qw(run_cmd slurp spew_atomic errmsg bool table valid_hostname valid_ipv4);
use Hearth::Exporters ();
use Hearth::Node ();
use Hearth::VIP ();

# Feature module `edge`: the fleet's front door. An edge is the machine with the
# public address; the features live on other nodes. It passes traffic on without
# opening it: 443 by name (TLS SNI, the certificate stays on the node that serves
# the site), 80 by Host (the node answers with its redirect to https), the mail
# ports and DNS by port. No certificate, no login, no data here -- an edge can be
# rebuilt from its config in a minute, and there can be several (one public
# address each, several A records).
#
# Where things are comes from the nodes themselves: `hearth status --json` on
# every node (fleet.nodes, or features.edge.nodes) says which sites, whether it
# serves mail and DNS, and which floating addresses (vips) it knows. Asked at
# every apply; the last answers are kept, so a node that is down keeps its
# routes. Routes written by hand in the config win.
#
# Every route is a pool (docs/redundancy.md: pool shape always, pool machinery on
# demand): an nginx `upstream` even with one server in it, so a second node that
# serves a name joins the pool without the config changing shape. A site's pool is
# every node that serves the name, round robin -- unless the nodes report the name
# under a floating address (`vips[].hosts`: calendar and contacts, one writer at a
# time behind the calendar vip), when the pool is that one address; 25 and 587 round
# robin over every mail node; 143 and 993 go to the mail pool's floating address when
# the mail nodes report one (the mailbox side is active/passive behind it), else to
# the first mail node with the rest as backups; DNS is spread over the dns nodes.
# Every server has max_fails=2 fail_timeout=10s -- nginx ignores both in a pool of
# one, so one node behaves exactly as a direct address did.
#
#   features:
#     edge:
#       enabled: true
#       nodes: [198.51.100.11, 198.51.100.12]     # the nodes to ask (default: fleet.nodes)
#       discover: true                      # ask them at every apply (default true)
#       listen: [203.0.113.2]               # the addresses to answer on (default: every global IPv4 here)
#       routes:                             # by hand, on top of what the nodes said
#         sites:
#           drive.example.com: 198.51.100.12   # 443 by name and 80 by Host go here (a list: the pool)
#         mail: 198.51.100.11                  # 25, 587, 143, 993 (a list: the mail pool)
#         dns: [198.51.100.11, 198.51.100.12]     # 53 tcp and udp, spread over them
#       balance:                            # how a site's pool is shared, by hand (wins over what the nodes say):
#         chat.example.com: hash             #   hash (sticky: one client address, one node), least_conn, round_robin
#       gateway: 198.51.100.254             # the fleet's default route: floats between the edges (a vip, Hearth::VIP);
#                                           # the holder forwards the data network out of its public interface, NATed
#
# The gateway (docs/edge.md, "Gateway"): the nodes have no public address and reach the internet through
# the edges. `gateway` is the edge feature's floating address -- keepalived floats it between the edges that
# set it, exactly like features.mail.vip for the mail pool -- and every edge that sets it is ready to forward:
# net.ipv4.ip_forward = 1 (a file in /etc/sysctl.d, set live at apply) and, through the firewall feature's
# forward and postrouting chains (firewall_forward() below), the data network accepted from its interface out
# of the interface that carries this node's default route, masqueraded to this node's address there. Only the
# holder has the address, so only it gets the traffic. The nodes set their default route to the gateway and
# their outbound leaves as the holder's public address.
#
# nginx: the stream half (443, mail, dns) is a top-level block, so it lives where
# Debian's nginx.conf includes top-level files: modules-enabled/70-hearth-edge.conf;
# the 80 half is conf.d/hearth-edge.conf. Both say "Managed by hearth". An edge
# does not run the web feature (both would want :443); mail or dns on the edge
# itself are fine, those ports are then simply not passed on.

my $MARK = '# Managed by hearth (edge feature) -- do not edit; `hearth edge routes` shows where this comes from.';
my @MAIL_PORTS = (25, 587, 143, 993);
my %MAILBOX_PORT = (143 => 1, 993 => 1);            # the mailbox side: one node at a time (a vip, or active/passive)
my $POOL = 'max_fails=2 fail_timeout=10s';          # a member that fails twice is left out for 10 s (ignored by nginx in a pool of one)

# How a site's pool of several nodes is shared (docs/edge.md "Balance"): round robin unless the nodes report another
# mode for the name (status --json, the web feature's `balance`: a feature asks for it -- chat: hash) or
# features.edge.balance names one by hand. hash: `hash $remote_addr consistent` -- one client address always reaches
# the same node while the pool stays the same, and a node that leaves moves only its own clients (long connections,
# a session's state kept in one place); least_conn: to the member with the fewest open connections. The nginx
# directive is the same in the stream half (443) and the http half (80). Every edge hashes alike (the consistent
# ring is built from the members' addresses), so a client is sent to the same node by whichever edge it reaches.
our %BALANCE = (round_robin => undef, hash => 'hash $remote_addr consistent', least_conn => 'least_conn');
my %BALANCE_WORDS = (round_robin => 'round robin', hash => 'sticky: hash of the client address', least_conn => 'least connections');
sub balance_mode ($v) {
    return undef unless defined $v && !ref $v;
    my $m = lc("$v") =~ s/[\s-]+/_/gr;
    $m = 'round_robin' if $m eq 'roundrobin' || $m eq 'rr';
    $m = 'least_conn' if $m eq 'least_connections' || $m eq 'leastconn';
    return exists $BALANCE{$m} ? $m : undef;
}
sub balance_words ($m) { return $BALANCE_WORDS{ $m // 'round_robin' } // 'round robin' }
# a node's report: { host => mode } with the default (round robin) and anything malformed left out
sub _balance_map ($b) {
    return {} unless ref $b eq 'HASH';
    my %o;
    for my $h (keys %$b) { my $m = balance_mode($b->{$h}); next unless defined $m && $m ne 'round_robin' && valid_hostname(lc $h); $o{ lc $h } = $m }
    return \%o;
}

sub nginx_dir  ($self) { return $self->{nginx_dir} // $ENV{HEARTH_NGINX_DIR} // '/etc/nginx' }
sub state_file ($self) { return $self->{state_file} // $ENV{HEARTH_EDGE_STATE} // '/var/lib/hearth/edge/routes.json' }
sub stream_file ($self) { return $self->nginx_dir . '/modules-enabled/70-hearth-edge.conf' }
sub http_file   ($self) { return $self->nginx_dir . '/conf.d/hearth-edge.conf' }
sub runner     ($self) { return $self->{runner} // \&run_cmd }
sub log_dir    ($self) { return $self->{log_dir} // '/var/log/nginx' }
sub sysctl_file ($self) { return $self->{sysctl_file} // ($ENV{HEARTH_SYSCTL_D} // '/etc/sysctl.d') . '/90-hearth-edge-gateway.conf' }
sub node       ($self) { return $self->{node} //= Hearth::Node->new(runner => $self->runner) }     # this machine's interfaces and routes
sub is_root    ($self) { return $self->{is_root} // ($> == 0) }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner nginx_dir state_file fleet connect log_dir node_ips node is_root sysctl_file firewall) }

# where to listen: features.edge.listen, else every global IPv4 address of this machine -- never the
# wildcard, which would collide with systemd-resolved's stub on 127.0.0.53:53 and a local MTA on 127.0.0.1:25
sub node_ips ($self) {
    return @{ $self->{node_ips} } if $self->{node_ips};
    my ($rc, $out) = $self->runner->('ip', '-4', '-o', 'addr', 'show', 'scope', 'global');
    return () if $rc != 0;
    return map { m{inet (\d+\.\d+\.\d+\.\d+)/} ? $1 : () } split /\n/, $out;
}
sub listen_addrs ($self) {
    my @l = _list($self->fcfg->{listen});
    return @l ? @l : $self->node_ips;
}
sub _listen ($self, $port, $udp = 0) {
    my $u = $udp ? ' udp' : '';
    return join '', map { "        listen $_:$port$u;\n" } $self->listen_addrs;
}

sub verbs ($self) {
    return (
        { name => 'status',  args => '[--json]', summary => 'the routes in force and when the nodes were last asked', code => 'cmd_status', read => 1 },
        { name => 'routes',  args => '[--json]', summary => 'every route: what goes where (the pool and how it is used), and who said so', code => 'cmd_routes', read => 1 },
        { name => 'refresh', args => '[--quiet]', summary => 'ask the nodes now and apply what they say (--quiet: say nothing unless something changed; what the timer runs)', code => 'cmd_refresh', root => 1 },
        { name => 'test',    summary => 'nginx -t', code => 'cmd_test', root => 1, read => 1 },
    );
}

# ---- config ------------------------------------------------------------------------------

sub _list ($v) { return ref $v eq 'ARRAY' ? @$v : (defined $v && length $v) ? ($v) : () }
sub discover ($self) { return bool($self->fcfg->{discover} // 1) }
sub nodes ($self) {
    my @n = _list($self->fcfg->{nodes});
    return @n if @n;
    my $f = $self->config->load->{fleet};
    return _list(ref $f eq 'HASH' ? $f->{nodes} : undef);
}
sub hand_routes ($self) { my $r = $self->fcfg->{routes}; return ref $r eq 'HASH' ? $r : {} }
# the gateway: features.edge.gateway as set (whatever it is), and as an address (undef when not set or not one)
sub gateway_raw ($self) { my $g = $self->fcfg->{gateway}; return defined $g && !ref $g && length $g ? "$g" : undef }
sub gateway     ($self) { return Hearth::VIP::of($self) }

sub check ($self) {
    my (@problems, @notes);
    my $r = $self->fcfg->{routes};
    push @problems, 'routes must be a mapping: sites, mail, dns' if defined $r && ref $r ne 'HASH';
    if (ref $r eq 'HASH') {
        my $s = $r->{sites};
        push @problems, 'routes.sites must be a mapping: host name -> node address (or a list of them)' if defined $s && ref $s ne 'HASH';
        for my $h (sort keys %{ ref $s eq 'HASH' ? $s : {} }) {
            push @problems, "routes.sites: '$h' is not a host name" unless valid_hostname(lc $h);
            my @v = _list($s->{$h});
            push @problems, "routes.sites: $h names no node" unless @v;
            push @problems, "routes.sites: $h -> '" . (ref $_ ? ref $_ : $_ // '') . "' is not an IPv4 address" for grep { !_addr_ok($_) } @v;
        }
        for my $k (qw(mail dns)) {
            push @problems, "routes.$k: '$_' is not an IPv4 address" for grep { !_addr_ok($_) } _list($r->{$k});
        }
        push @problems, "routes: unknown key '$_'" for grep { !/^(sites|mail|dns)$/ } sort keys %$r;
    }
    my $hb = $self->fcfg->{balance};
    push @problems, 'balance must be a mapping: host name -> round_robin, hash or least_conn' if defined $hb && ref $hb ne 'HASH';
    for my $h (sort keys %{ ref $hb eq 'HASH' ? $hb : {} }) {
        push @problems, "balance: '$h' is not a host name" unless valid_hostname(lc $h);
        push @problems, "balance: $h -> '" . ($hb->{$h} // '') . "' is not round_robin, hash or least_conn" unless defined balance_mode($hb->{$h});
    }
    push @problems, "edge.nodes: '$_' is not an address or host" for grep { my $h = s/^[^@]+@//r; !(valid_ipv4($h) || valid_hostname($h)) } _list($self->fcfg->{nodes});
    push @problems, "listen address '$_' is not an IPv4 address" for grep { !valid_ipv4($_) } _list($self->fcfg->{listen});
    push @problems, "listen: the loopback ($_) is systemd-resolved's and a local MTA's" for grep { /^127\./ } $self->listen_addrs;
    push @problems, 'no address to listen on: set features.edge.listen' unless $self->listen_addrs;
    push @problems, 'the web feature is enabled on this machine too: both want :443 (an edge is its own machine)'
        if $self->config->is_enabled('web');
    push @problems, $self->gateway_problems;
    my $routes = $self->routes;
    push @notes, 'no routes yet: nothing to pass on (set fleet.nodes or features.edge.routes)' unless $routes->{sites} && %{ $routes->{sites} } || @{ $routes->{mail} } || @{ $routes->{dns} };
    push @notes, "$_" for @{ $routes->{notes} };
    # no TCP probes here: check runs at every status/doctor/apply, and a node that is down would cost
    # seconds per port; `hearth edge status` probes, the node's own doctor reports it
    return Hearth::Exporters::merge_check($self, { problems => \@problems, notes => \@notes });
}
sub _addr_ok ($a) { return defined $a && !ref $a && valid_ipv4($a) }

# ---- the gateway: the fleet's default route, floated between the edges ----------------------
#
# features.edge.gateway is this feature's vip (Hearth::VIP reads it under that key): the nodes of the fleet
# route their outbound through it, so the holder forwards their traffic to the internet and masquerades it
# to its own public address. Where it sits here: the interface carrying this node's address on the gateway's
# network (the data plane, as Hearth::VIP::place finds it) in, the interface carrying this node's IPv4 default
# route (the public side) out. Every edge that sets the key renders the same; only the holder has the address.

# { address, iface, net, own, public_iface, public_address, held } when the gateway can be forwarded from this
# node, else undef (the vip checks and gateway_problems say why); computed once per command
sub gateway_info ($self) {
    return $self->{gateway_info} if exists $self->{gateway_info};
    my $gw = $self->gateway // return ($self->{gateway_info} = undef);
    my @ifaces = $self->node->ipv4_interfaces;
    my %vips = map { $_->{address} => 1 } Hearth::VIP::wanted(eval { $self->config->load } // {});
    my $p = Hearth::VIP::place($gw, \@ifaces, { %vips, $gw => 1 }) or return ($self->{gateway_info} = undef);
    my $route = $self->public_route or return ($self->{gateway_info} = undef);
    my ($pub) = map { $_->{address} } grep { $_->{iface} eq $route->{iface} && !$_->{secondary} && !$vips{ $_->{address} } } @ifaces;
    return $self->{gateway_info} = { address => $gw, iface => $p->{iface}, net => Hearth::VIP::network($p->{address}, $p->{prefix}), own => $p->{address},
                                     public_iface => $route->{iface}, public_address => $pub, held => (Hearth::VIP::held($self) ? 1 : 0) };
}

# what the firewall feature forwards for the edge (Hearth::Firewall::forward_rules, docs/firewall.md): the data
# network, in on its interface and out of the public one, masqueraded; nothing without a gateway, nothing else
sub firewall_forward ($self) {
    my $g = $self->gateway_info or return ();
    return ({ in => $g->{iface}, out => $g->{public_iface}, net => $g->{net}, masquerade => 1, what => 'gateway',
              comment => "gateway: the fleet's outbound", nat_comment => "gateway: leaves as this edge's public address" });
}

# the default route the fleet's outbound leaves by: the one on the interface that carries a public address this edge
# listens on (features.edge.listen) when there are several -- an edge with a second default route into the data
# plane must not NAT out of that one (it did, once: the holder black-holed the fleet's egress for twenty minutes) --
# else the kernel's first. undef without one.
sub public_route ($self) {
    my @routes = $self->node->ipv4_default_routes or return undef;
    return $routes[0] if @routes == 1;
    my %listen = map { $_ => 1 } $self->listen_addrs;
    my %iface_of = map { $_->{address} => $_->{iface} } $self->node->ipv4_interfaces;
    my %public = map { $iface_of{$_} => 1 } grep { $iface_of{$_} } keys %listen;
    my ($r) = grep { $public{ $_->{iface} } } @routes;
    return $r // $routes[0];
}

# the config problems only the edge knows (the vip work says when the address is not one, or on none of this
# node's networks), then -- when the gateway can be rendered here -- what the machine does with it: forwarding
# on, the firewall's nat chain live, one default route to send it out of
sub gateway_problems ($self) {
    return () unless defined $self->gateway_raw;
    my @p;
    push @p, 'edge.gateway needs the firewall feature: its forward chain carries the NAT rules' unless $self->config->is_enabled('firewall');
    return @p unless defined $self->gateway && !@p;
    my @routes = $self->node->ipv4_default_routes;
    push @p, "gateway: this node has no IPv4 default route (ip -4 route show default): nothing to send the fleet's outbound out of" unless @routes;
    push @p, 'gateway: this node has ' . scalar(@routes) . ' IPv4 default routes (' . join(', ', map { 'via ' . ($_->{via} // '?') . " dev $_->{iface}" } @routes)
           . "): an edge keeps one, on its public interface -- a default route into the data plane sends the fleet's outbound back where it came from (drop it from the node's network configuration)" if @routes > 1;
    my $fwd = $self->node->sysctl('net.ipv4.ip_forward') // '';
    push @p, "gateway: net.ipv4.ip_forward is " . (length $fwd ? $fwd : 'unreadable') . ' (hearth apply)' unless $fwd eq '1';
    if ($self->is_root && $self->gateway_info) {
        my ($rc) = $self->runner->('nft', 'list', 'chain', 'inet', 'hearth', 'postrouting');
        push @p, 'gateway: the live firewall has no nat chain for it (nft list chain inet hearth postrouting): hearth apply' if $rc != 0;
    }
    return @p;
}

# ip_forward: the file in /etc/sysctl.d for the next boot, `sysctl -w` for now (systemd-sysctl reads the directory
# at boot; both work in an unprivileged container, where the setting is the container's own). Without a gateway
# -- the key gone, or the feature off (disabled, forget: $want 0 whatever the drop-in still says) -- a file of
# ours goes and forwarding is switched off again; no file, no gateway: not a command.
sub _sysctl_text { return "# Managed by hearth (edge feature) -- do not edit; remove features.edge.gateway and run `hearth apply`.\n"
                        . "# This edge is a gateway for the fleet (docs/edge.md): it forwards the nodes' outbound traffic to the internet.\n"
                        . "net.ipv4.ip_forward = 1\n" }
sub _sysctl_ours ($text) { return ($text // '') =~ /^# Managed by hearth \(edge feature\)/m ? 1 : 0 }
sub gateway_sysctl ($self, $want = defined $self->gateway) {
    my @changed;
    my $f = $self->sysctl_file;
    my $have = -f $f ? slurp($f) : undef;
    return () unless $want || defined $have;                  # the common case: no gateway, no file -- nothing read, nothing run
    my $live = $self->node->sysctl('net.ipv4.ip_forward') // '';
    if ($want) {
        if (!defined $have || $have ne _sysctl_text()) {
            die "$f exists and is not hearth's (edit it away first)\n" if defined $have && !_sysctl_ours($have);
            unless ($self->dry_run) { make_path($f =~ s{/[^/]+$}{}r); spew_atomic($f, _sysctl_text(), 0644) }
            push @changed, (defined $have ? 'rewrote' : 'wrote') . " $f (net.ipv4.ip_forward = 1)";
        }
        if ($live ne '1') { $self->_sysctl_set(1); push @changed, 'set net.ipv4.ip_forward=1 (the gateway forwards)' }
    }
    elsif (defined $have && _sysctl_ours($have)) {
        unlink $f or die "cannot remove $f: $!\n" unless $self->dry_run;
        push @changed, "removed $f (no gateway here)";
        if ($live eq '1') { $self->_sysctl_set(0); push @changed, 'set net.ipv4.ip_forward=0' }
    }
    return @changed;
}
sub _sysctl_set ($self, $v) {
    return if $self->dry_run;
    my ($rc, $out, $err) = $self->runner->('sysctl', '-q', '-w', "net.ipv4.ip_forward=$v");
    die "sysctl -w net.ipv4.ip_forward=$v failed: " . errmsg($err || $out) . "\n" if $rc != 0;
}

# ---- discovery -----------------------------------------------------------------------------

sub fleet ($self) {
    return $self->{fleet} //= do { require Hearth::Fleet; Hearth::Fleet->new(cli => $self->cli, runner => $self->runner) };
}
sub state ($self) {
    return $self->{state} //= do {
        my $f = $self->state_file;
        my $j = -f $f ? eval { JSON::PP->new->decode(slurp($f)) } : undef;
        ref $j eq 'HASH' ? $j : { nodes => {} };
    };
}
sub _write_state ($self) {
    return if $self->dry_run;
    my $f = $self->state_file;
    make_path($f =~ s{/[^/]+$}{}r);
    spew_atomic($f, JSON::PP->new->canonical->pretty->encode($self->state), 0644);
}

# the floating addresses a node's status names (top-level `vips`, from the vip work; absent on an older
# hearthd): { feature, address, held, hosts } each -- hosts the site names the node serves at the vip
# (lower-cased, sorted; [] from a hearthd that did not report them), anything malformed dropped
sub _vips ($v) {
    return [] unless ref $v eq 'ARRAY';
    return [ map { { feature => $_->{feature}, address => $_->{address}, held => ($_->{held} ? 1 : 0), hosts => _hosts($_->{hosts}) } }
             grep { ref $_ eq 'HASH' && defined $_->{feature} && !ref $_->{feature} && $_->{feature} =~ /^[a-z][a-z0-9_-]*$/ && _addr_ok($_->{address}) } @$v ];
}
sub _hosts ($h) { return [] unless ref $h eq 'ARRAY'; my %s; return [ sort grep { !$s{$_}++ } map { lc } grep { defined && !ref && valid_hostname(lc) } @$h ] }

# ask every node what it serves; a node that does not answer keeps its last answer
sub ask_nodes ($self) {
    my @nodes = $self->nodes or return ();
    my $st = $self->state;
    my @changed;
    for my $node (@nodes) {
        my $ans = $self->fleet->ask($node, 'status');
        my $old = $st->{nodes}{$node};
        if ($ans->{error}) {
            $st->{nodes}{$node} = { %{ $old // {} }, error => $ans->{error}, failed_at => time };
            next;
        }
        my %seen = map { $_->{name} => $_ } @{ $ans->{features} // [] };
        my $web = $seen{web};
        my $new = {
            hearth   => $ans->{hearth},
            hostname => $ans->{hostname},
            base_domain => (defined $ans->{base_domain} && !ref $ans->{base_domain}) ? lc $ans->{base_domain} : undef,
            hosts    => [ sort { $a cmp $b } @{ ($web && $web->{enabled} ? $web->{hosts} : undef) // [] } ],
            edge_port => ($web && $web->{enabled} && ($web->{edge_port} // '') =~ /^\d+$/) ? $web->{edge_port} + 0 : undef,
            balance  => ($web && $web->{enabled} ? _balance_map($web->{balance}) : {}),
            mail     => ($seen{mail} && $seen{mail}{enabled}) ? 1 : 0,
            mail_edge_ports => ($seen{mail} && $seen{mail}{enabled} && ref $seen{mail}{edge_ports} eq 'HASH')
                ? { map { $_ => $seen{mail}{edge_ports}{$_} + 0 } grep { ($seen{mail}{edge_ports}{$_} // '') =~ /^\d+$/ } keys %{ $seen{mail}{edge_ports} } } : undef,
            dns      => ($seen{dns}  && $seen{dns}{enabled})  ? 1 : 0,
            vips     => _vips($ans->{vips}),
            asked_at => time,
        };
        push @changed, $node if !$old || _sig($new) ne _sig($old);
        $st->{nodes}{$node} = $new;
    }
    delete $st->{nodes}{$_} for grep { my $n = $_; !grep { $_ eq $n } @nodes } keys %{ $st->{nodes} };
    $st->{asked_at} = time;
    $self->_write_state;
    delete $self->{routes};
    return @changed;
}

# what counts as a changed answer: the routes it brings (who holds a vip changes at every failover and
# changes no route, so it is not in here)
sub _sig ($n) {
    return JSON::PP->new->canonical->encode({ hosts => $n->{hosts} // [], balance => $n->{balance} // {}, mail => $n->{mail} ? 1 : 0, dns => $n->{dns} ? 1 : 0, edge_port => $n->{edge_port}, mail_edge_ports => $n->{mail_edge_ports},
                                               base_domain => $n->{base_domain}, vips => [ sort map { "$_->{feature}=$_->{address} " . join(',', @{ $_->{hosts} // [] }) } @{ $n->{vips} // [] } ] });
}

# the routes in force: what the nodes said, then the config's own on top. sites: host -> [the nodes that
# serve it] (its pool); site_vip: host -> { address, feature, members, port } for a site the nodes report
# under a floating address (the pool is then that address; sites{host} is its members); mail and dns: the
# nodes; mail_vip: the mail pool's floating address when its nodes report one (143 and 993 go there); the
# PROXY-protocol decisions per port.
sub routes ($self) {
    return $self->{routes} //= do {
        my (%sites, @mail, @dns, @notes, %srcs, %edge_port, %mail_edge, %suite, %vip_of, %site_vip);
        my $st = $self->state;
        for my $node (sort keys %{ $st->{nodes} }) {
            my $n = $st->{nodes}{$node};
            $edge_port{$node} = $n->{edge_port} if $n->{edge_port};
            $mail_edge{$node} = $n->{mail_edge_ports} if ref $n->{mail_edge_ports} eq 'HASH' && %{ $n->{mail_edge_ports} };
            $suite{$node} = $n->{base_domain} if defined $n->{base_domain} && length $n->{base_domain};
            $vip_of{$node} = { map { $_->{feature} => $_ } @{ $n->{vips} // [] } };
            push @notes, "$node did not answer (" . ($n->{error} =~ s/\s+/ /gr) . '); using what it said before' if $n->{error} && $n->{asked_at};
            push @notes, "$node has never answered (" . ($n->{error} =~ s/\s+/ /gr) . ')' if $n->{error} && !$n->{asked_at};
            for my $h (@{ $n->{hosts} // [] }) {
                push @{ $sites{$h} }, $node unless grep { $_ eq $node } @{ $sites{$h} // [] };
                push @{ $srcs{"site:$h"} }, $n->{hostname} // $node;
            }
            if ($n->{mail}) { push @mail, $node; $srcs{"mail:$node"} = [ $n->{hostname} // $node ] }
            if ($n->{dns})  { push @dns,  $node; $srcs{"dns:$node"}  = [ $n->{hostname} // $node ] }
        }
        # a site the nodes report under a floating address (vips[].hosts: calendar and contacts, one writer at a
        # time behind the calendar vip) goes to the vip instead of round robin: the pool is the one address, its
        # members the nodes that said so (a node serving the name without the vip is left out, noted); two vips
        # for one name is a disagreement -- noted, the name pooled over the nodes as before
        my %claims;
        for my $node (sort keys %{ $st->{nodes} }) {
            for my $v (@{ $st->{nodes}{$node}{vips} // [] }) {
                for my $h (@{ $v->{hosts} // [] }) { $claims{$h}{ $v->{address} }{$node} = $v->{feature} if grep { $_ eq $node } @{ $sites{$h} // [] } }
            }
        }
        for my $h (sort keys %claims) {
            my @addr = sort keys %{ $claims{$h} };
            if (@addr > 1) { push @notes, "the nodes disagree on the vip for $h (" . join(', ', map { my $a = $_; "$a from " . join('/', sort keys %{ $claims{$h}{$a} }) } @addr) . '): pooled over the nodes, round robin'; next }
            my @members = sort keys %{ $claims{$h}{ $addr[0] } };
            my @left = grep { my $n = $_; !grep { $_ eq $n } @members } @{ $sites{$h} };
            my ($feature) = sort values %{ $claims{$h}{ $addr[0] } };
            $site_vip{$h} = { address => $addr[0], feature => $feature, members => \@members };
            $sites{$h} = \@members;
            $srcs{"site:$h"} = [ map { $st->{nodes}{$_}{hostname} // $_ } @members ];
            push @notes, "$h goes to the $feature vip $addr[0] (said by " . join(', ', @members) . ')'
                . (@left ? '; ' . join(', ', @left) . (@left == 1 ? ' serves' : ' serve') . ' it without the vip and ' . (@left == 1 ? 'is' : 'are') . ' left out' : '');
        }
        # how each site's pool is shared: what its nodes report (they must agree: else round robin, noted), then the config's own
        my (%balance, %bal_src);
        for my $h (sort keys %sites) {
            next if $site_vip{$h};
            my %said; $said{ ($st->{nodes}{$_}{balance} // {})->{$h} // 'round_robin' }{$_} = 1 for @{ $sites{$h} };
            my @m = sort keys %said;
            if (@m > 1) { push @notes, "the nodes disagree on how to share $h (" . join(', ', map { my $m = $_; balance_words($m) . ' from ' . join('/', sort keys %{ $said{$m} }) } @m) . '): round robin'; next }
            ($balance{$h}, $bal_src{$h}) = ($m[0], 'nodes') if $m[0] ne 'round_robin';
        }
        my $hb = $self->fcfg->{balance};
        if (ref $hb eq 'HASH') {
            for my $h (sort keys %$hb) { my $m = balance_mode($hb->{$h}) // next; if ($m eq 'round_robin') { delete $balance{ lc $h } } else { $balance{ lc $h } = $m } $bal_src{ lc $h } = 'config' }
        }
        push @notes, "$_ is pooled over " . join(', ', @{ $sites{$_} }) . ' (' . balance_words($balance{$_}) . ($bal_src{$_} && $balance{$_} ? ($bal_src{$_} eq 'config' ? ', features.edge.balance' : ', as its nodes ask') : '') . ')' for grep { @{ $sites{$_} } > 1 && !$site_vip{$_} } sort keys %sites;
        my $hand = $self->hand_routes;
        if (ref $hand->{sites} eq 'HASH') {
            for my $h (sort keys %{ $hand->{sites} }) {
                my @m = grep { _addr_ok($_) } _list($hand->{sites}{$h}) or next;
                $sites{ lc $h } = \@m; $srcs{"site:" . lc $h} = ['config']; delete $site_vip{ lc $h };
            }
        }
        if (my @m = grep { _addr_ok($_) } _list($hand->{mail})) { @mail = @m; $srcs{"mail:$_"} = ['config'] for @m }
        if (my @d = grep { _addr_ok($_) } _list($hand->{dns}))  { @dns  = @d; $srcs{"dns:$_"}  = ['config'] for @d }
        if (@mail && $self->config->is_enabled('mail')) { push @notes, 'mail is enabled on this machine: its ports are not passed on'; @mail = () }
        if (@dns  && $self->config->is_enabled('dns'))  { push @notes, 'dns is enabled on this machine: port 53 is not passed on';     @dns  = () }
        # one 443 listener for every site: the client's address can ride along (PROXY protocol, to the
        # nodes' edge listener) only when every member of every site's pool takes it
        my %targets = map { $_ => 1 } map { @$_ } values %sites;
        my @plain = sort grep { !$edge_port{$_} } keys %targets;
        my $pp = %targets && !@plain ? 1 : 0;
        push @notes, 'client addresses are not passed on for https: ' . join(', ', @plain) . (@plain == 1 ? ' does' : ' do') . ' not listen for the edge (fleet.edges on the nodes)' if %targets && @plain && grep { $edge_port{$_} } keys %targets;
        push @notes, 'client addresses are not passed on for https (fleet.edges on the nodes gives them an edge listener)' if %targets && @plain && !grep { $edge_port{$_} } keys %targets;
        # a vip's port for https: the same rule as for a node, read off the pool's members
        for my $h (sort keys %site_vip) {
            my %seen; my @ports = grep { !$seen{$_}++ } map { $edge_port{$_} } grep { $edge_port{$_} } @{ $site_vip{$h}{members} };
            $site_vip{$h}{port} = $pp && @ports ? $ports[0] : 443;
            push @notes, "the nodes disagree on the edge port for $h (" . join(', ', @ports) . "); using $ports[0] at the vip" if $pp && @ports > 1;
        }
        # the same per mail port: every mail node must take the PROXY protocol on that port
        my %mail_pp;
        for my $p (@MAIL_PORTS) { $mail_pp{$p} = (@mail && !grep { !($mail_edge{$_} && $mail_edge{$_}{$p}) } @mail) ? 1 : 0 }
        my ($mail_vip, %vip_port);
        if (@mail) {
            my @plain_mail = sort grep { !$mail_edge{$_} } @mail;
            push @notes, 'client addresses are not passed on for mail: ' . join(', ', @plain_mail) . (@plain_mail == 1 ? ' does' : ' do') . ' not listen for the edge (fleet.edges on the nodes)' if @plain_mail && grep { $mail_edge{$_} } @mail;
            push @notes, 'client addresses are not passed on for mail (fleet.edges on the nodes gives them edge listeners)' if @plain_mail && !grep { $mail_edge{$_} } @mail;
            # a mail pool is one realm's: 25 goes to every member, so members of two realms would get each other's mail
            my %suites; push @{ $suites{ $suite{$_} } }, $_ for grep { $suite{$_} } @mail;
            push @notes, 'the mail nodes belong to different realms (' . join('; ', map { "$_: " . join(', ', @{ $suites{$_} }) } sort keys %suites) . ') -- pin routes.mail to one realm\'s nodes' if keys %suites > 1;
            # the mailbox side (143, 993): the mail pool's floating address when its members report one
            my %vips; for my $node (@mail) { my $v = $vip_of{$node}{mail} or next; $vips{ $v->{address} }{$node} = 1 }
            my @v = sort keys %vips;
            if (@v == 1) {
                $mail_vip = $v[0];
                for my $p (grep { $MAILBOX_PORT{$_} } @MAIL_PORTS) {
                    my %seen; my @ports = grep { !$seen{$_}++ } map { $mail_edge{$_}{$p} } grep { $mail_edge{$_} && $mail_edge{$_}{$p} } @mail;
                    $vip_port{$p} = $mail_pp{$p} ? $ports[0] : $p;
                    push @notes, "the mail nodes disagree on the edge port for $p (" . join(', ', @ports) . "); using $ports[0] at the mail vip" if $mail_pp{$p} && @ports > 1;
                }
            }
            elsif (@v > 1) { push @notes, 'the mail nodes report different mail vips (' . join(', ', map { "$_ from " . join('/', sort keys %{ $vips{$_} }) } @v) . '): 143 and 993 go to the nodes, active/passive' }
        }
        my %src = map { $_ => join(', ', @{ $srcs{$_} }) } keys %srcs;
        delete $balance{$_} for grep { !$sites{$_} || $site_vip{$_} } keys %balance;
        { sites => \%sites, site_vip => \%site_vip, balance => \%balance, mail => \@mail, dns => \@dns, notes => \@notes, source => \%src, edge_port => \%edge_port, proxy_protocol => $pp,
          mail_edge => \%mail_edge, mail_pp => \%mail_pp, mail_vip => $mail_vip, vip_port => \%vip_port, suites => \%suite };
    };
}

# ---- the pools: who is in each, and how it is used -----------------------------------------

sub _tls_port ($r, $node) { return $r->{proxy_protocol} && $r->{edge_port}{$node} ? $r->{edge_port}{$node} : 443 }
sub _mail_port ($r, $node, $p) { return $r->{mail_pp}{$p} ? $r->{mail_edge}{$node}{$p} : $p }
# an nginx upstream's name for a site (dots to underscores: a host name has no underscore, so two names never meet)
sub _upstream ($kind, $host) { return "hearth_edge_${kind}_" . ($host =~ tr/./_/r) }

# the members of a site's pool as address:port, for https (the edge port when the client address rides along) or http
# -- the one floating address, on the port its members use, for a site the nodes report under a vip
sub site_members ($r, $host, $kind = 'tls') {
    if (my $v = $r->{site_vip}{$host}) { return ($kind eq 'tls' ? "$v->{address}:" . ($v->{port} // 443) : "$v->{address}:80") }
    return map { $kind eq 'tls' ? "$_:" . _tls_port($r, $_) : "$_:80" } @{ $r->{sites}{$host} // [] };
}
sub site_mode ($r, $host) { return $r->{site_vip}{$host} ? 'vip' : @{ $r->{sites}{$host} // [] } > 1 ? balance_words(site_balance($r, $host)) : 'one node' }
# the balance mode of a site's pool (round_robin, hash, least_conn): only a pool of several nodes has one
sub site_balance ($r, $host) { return 'round_robin' if $r->{site_vip}{$host} || @{ $r->{sites}{$host} // [] } < 2; return ($r->{balance} // {})->{$host} // 'round_robin' }
# the directive line inside a site's upstream for its balance mode ('' for round robin)
sub _balance_line ($r, $host, $indent) { my $d = $BALANCE{ site_balance($r, $host) }; return defined $d ? "$indent$d;\n" : '' }

# a mail port's pool: { address, port, backup } each, and how the pool is used
sub mail_members ($r, $p) {
    my @m = @{ $r->{mail} } or return ();
    return ({ address => $r->{mail_vip}, port => $r->{vip_port}{$p} // $p, backup => 0 }) if $MAILBOX_PORT{$p} && $r->{mail_vip};
    return map { { address => $m[$_], port => _mail_port($r, $m[$_], $p), backup => ($MAILBOX_PORT{$p} && $_ > 0) ? 1 : 0 } } 0 .. $#m;
}
sub mail_mode ($r, $p) {
    return 'vip' if $MAILBOX_PORT{$p} && $r->{mail_vip};
    return 'one node' if @{ $r->{mail} } == 1;
    return $MAILBOX_PORT{$p} ? 'active-passive' : 'round robin';
}
sub dns_mode ($r) { return @{ $r->{dns} } > 1 ? 'round robin' : 'one node' }

# every backend address:port the routes point at
sub backends ($self, $r = undef) {
    $r //= $self->routes;
    my %b;
    for my $h (keys %{ $r->{sites} }) { $b{$_} = 1 for site_members($r, $h, 'tls'), site_members($r, $h, 'http') }
    for my $p (@MAIL_PORTS) { $b{"$_->{address}:$_->{port}"} = 1 for mail_members($r, $p) }
    for my $node (@{ $r->{dns} })  { $b{"$node:53"} = 1 }
    return sort keys %b;
}
sub _connect ($self, $hostport) {
    return $self->{connect}->($hostport) if $self->{connect};
    my ($h, $p) = $hostport =~ /^(.*):(\d+)$/;
    my $s = IO::Socket::IP->new(PeerHost => $h, PeerPort => $p, Timeout => 2) or return 0;
    close $s;
    return 1;
}
sub down_backends ($self, $r = undef) { return grep { !$self->_connect($_) } $self->backends($r) }

# ---- rendering -----------------------------------------------------------------------------

sub _upstream_block ($name, @servers) { my $pre = @servers && ref $servers[0] eq 'SCALAR' ? ${ shift @servers } : ''; return "    upstream $name {\n" . $pre . join('', map { "        server $_;\n" } @servers) . "    }\n" }

sub render_stream ($self, $r = undef) {
    $r //= $self->routes;
    my $log = $self->log_dir;
    my $t = "$MARK\n# The fleet's front door, stream half: 443 by name (TLS is not opened here), mail and DNS by port.\n# Every route is a pool (an upstream), even of one node: $POOL leaves a failing member out for a while.\n";
    $t .= "stream {\n";
    $t .= "    log_format hearth_edge '\$remote_addr \$protocol :\$server_port \$ssl_preread_server_name -> \$upstream_addr \$status \$bytes_sent/\$bytes_received \$session_time';\n";
    $t .= "    access_log $log/hearth-edge.log hearth_edge;\n";
    $t .= "    proxy_connect_timeout 5s;\n";
    if (%{ $r->{sites} }) {
        $t .= "\n    # https: the name the client asks for decides the pool; no name, or an unknown one: nothing answers\n";
        $t .= "    # $_: the $r->{site_vip}{$_}{feature} vip $r->{site_vip}{$_}{address} (one writer at a time behind it; said by " . join(', ', @{ $r->{site_vip}{$_}{members} }) . ")\n" for sort keys %{ $r->{site_vip} };
        $t .= _upstream_block(_upstream('tls', $_), \_balance_line($r, $_, '        '), map { "$_ $POOL" } site_members($r, $_, 'tls')) for sort keys %{ $r->{sites} };
        $t .= "    map \$ssl_preread_server_name \$hearth_edge_tls {\n        hostnames;\n        default 127.0.0.1:1;\n";
        my $w = 0; $w = length > $w ? length : $w for keys %{ $r->{sites} };
        $t .= sprintf("        %-*s %s;\n", $w, $_, _upstream('tls', $_)) for sort keys %{ $r->{sites} };
        $t .= "    }\n    server {\n" . $self->_listen(443) . "        ssl_preread on;\n        proxy_pass \$hearth_edge_tls;\n"
            . ($r->{proxy_protocol} ? "        proxy_protocol on;    # the client's address rides in front of the bytes; the nodes listen for it on their edge port\n" : '') . "    }\n";
    }
    if (@{ $r->{mail} }) {
        $t .= "\n    # mail: " . join(', ', @{ $r->{mail} }) . ' -- 25 and 587 round robin over every node; 143 and 993 '
            . ($r->{mail_vip} ? "to the mail pool's floating address $r->{mail_vip} (the mailbox side is active/passive behind it)"
             : @{ $r->{mail} } > 1 ? 'to the first node that answers, the rest backups (one mailbox server at a time)' : 'to the one node') . "\n";
        for my $p (@MAIL_PORTS) {
            $t .= _upstream_block("hearth_edge_mail_$p", map { "$_->{address}:$_->{port} $POOL" . ($_->{backup} ? ' backup' : '') } mail_members($r, $p));
            $t .= "    server {\n" . $self->_listen($p) . "        proxy_pass hearth_edge_mail_$p;\n        proxy_timeout 10m;\n"
                . ($r->{mail_pp}{$p} ? "        proxy_protocol on;\n" : '') . "    }\n";
        }
    }
    if (@{ $r->{dns} }) {
        $t .= "\n    # dns: " . join(', ', @{ $r->{dns} }) . (@{ $r->{dns} } > 1 ? ' (round robin)' : '') . "\n";
        $t .= _upstream_block('hearth_edge_dns', map { "$_:53 $POOL" } @{ $r->{dns} });
        $t .= "    server {\n" . $self->_listen(53) . "        proxy_pass hearth_edge_dns;\n        proxy_timeout 10s;\n    }\n";
        $t .= "    server {\n" . $self->_listen(53, 1) . "        proxy_pass hearth_edge_dns;\n        proxy_responses 1;\n        proxy_timeout 5s;\n    }\n";
    }
    $t .= "}\n";
    return $t;
}

sub render_http ($self, $r = undef) {
    $r //= $self->routes;
    my $t = "$MARK\n# The fleet's front door, http half: 80 by Host, to the pool that serves the site (the node answers with its redirect to https).\n";
    $t .= "upstream " . _upstream('http', $_) . " {\n" . _balance_line($r, $_, '    ') . join('', map { "    server $_ $POOL;\n" } site_members($r, $_, 'http')) . "}\n" for sort keys %{ $r->{sites} };
    $t .= "map \$host \$hearth_edge_http {\n    hostnames;\n    default \"\";\n";
    my $w = 0; $w = length > $w ? length : $w for keys %{ $r->{sites} };
    $t .= sprintf("    %-*s %s;\n", $w, $_, _upstream('http', $_)) for sort keys %{ $r->{sites} };
    $t .= "}\n";
    my $log = $self->log_dir;
    $t .= <<"EOT";
log_format hearth_edge_http '\$remote_addr \$host "\$request" \$status -> \$upstream_addr \$body_bytes_sent \$request_time';
server {
${\ join('', map { "    listen $_:80 default_server;\n" } $self->listen_addrs) }    server_name _;
    access_log $log/hearth-edge-http.log hearth_edge_http;
    location / {
        if (\$hearth_edge_http = "") { return 444; }
        proxy_pass http://\$hearth_edge_http;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto http;
        proxy_connect_timeout 5s;
    }
}
EOT
    return $t;
}

# ---- the files ------------------------------------------------------------------------------

sub _ours ($text) { return ($text // '') =~ /^# Managed by hearth \(edge feature\)/m ? 1 : 0 }

sub nginx_test ($self) {
    my ($rc, $out, $err) = $self->runner->('nginx', '-t');
    return ($rc == 0 ? 1 : 0, errmsg($err || $out));
}

# write both files when they changed; nginx -t; on failure put the old ones back
sub write_files ($self) {
    my @changed;
    my %want = ($self->stream_file => $self->render_stream, $self->http_file => $self->render_http);
    my %had;
    for my $f (sort keys %want) {
        my $old = -f $f ? slurp($f) : undef;
        next if defined $old && $old eq $want{$f};
        die "$f exists and is not hearth's (edit it away first)\n" if defined $old && !_ours($old);
        $had{$f} = $old;
        unless ($self->dry_run) { make_path($f =~ s{/[^/]+$}{}r); spew_atomic($f, $want{$f}, 0644) }
        push @changed, (defined $old ? "rewrote" : "wrote") . " $f";
    }
    my $enabled = $self->nginx_dir . '/sites-enabled/default';
    if (-l $enabled || -e $enabled) {
        unlink $enabled unless $self->dry_run;
        push @changed, "disabled nginx's stock default site (the edge answers on :80 now)";
    }
    push @changed, Hearth::Exporters::stub_status($self);        # nginx's counters for the nginx exporter, while metrics are wanted
    if (@changed && !$self->dry_run) {
        my ($ok, $msg) = $self->nginx_test;
        unless ($ok) {
            for my $f (keys %had) { defined $had{$f} ? spew_atomic($f, $had{$f}, 0644) : unlink $f }
            die "nginx -t rejects the edge's configuration, previous files put back: $msg\n";
        }
    }
    return @changed;
}

sub prepare ($self) {
    my @changed;
    push @changed, map { "asked $_: new answers" } $self->ask_nodes if $self->discover && $self->nodes;
    my @w = $self->write_files;
    $self->{files_changed} = 1 if @w;
    $self->firewall_follow(record_only => 1);        # the firewall feature renders after the edge in this same apply
    return (@changed, @w, Hearth::Exporters::nginx_exporter_dropin($self), $self->gateway_sysctl);
}

sub reconcile ($self) {
    my @changed;
    if ($self->{files_changed}) {
        my ($arc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', 'nginx.service');
        if ($arc == 0 && !$self->dry_run) {
            my ($rc, $out, $err) = $self->runner->('systemctl', '--no-ask-password', 'reload', '--', 'nginx.service');
            die "nginx reload failed: " . errmsg($err || $out) . "\n" if $rc != 0;
            push @changed, 'reloaded nginx';
        }
    }
    return @changed;
}

sub _remove_files ($self) {
    my @changed;
    for my $f ($self->stream_file, $self->http_file) {
        next unless -f $f;
        next unless _ours(slurp($f));
        unlink $f unless $self->dry_run;
        push @changed, "removed $f";
    }
    my ($avail, $enabled) = map { $self->nginx_dir . "/sites-$_/default" } qw(available enabled);
    if (@changed && -f $avail && !-e $enabled && !-l $enabled) {
        symlink $avail, $enabled unless $self->dry_run;
        push @changed, "re-enabled nginx's stock default site";
    }
    push @changed, Hearth::Exporters::remove_nginx_bits($self);
    if (@changed && !$self->dry_run) {
        my ($arc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', 'nginx.service');
        if ($arc == 0) { my ($ok, $msg) = $self->nginx_test; $self->runner->('systemctl', '--no-ask-password', 'reload', '--', 'nginx.service') if $ok }
    }
    return @changed;
}
sub disabled ($self) { return ($self->_remove_files, $self->gateway_sysctl(0)) }     # the feature off: no gateway here either
sub forget ($self) {
    my @c = ($self->_remove_files, $self->gateway_sysctl(0));
    if (-f $self->state_file) { unlink $self->state_file unless $self->dry_run; push @c, 'removed ' . $self->state_file }
    return @c;
}

# ---- the firewall, status ------------------------------------------------------------------

# Every port an edge can route to a node: 80 and 443, the mail ports, 53 tcp and udp. The firewall feature on a
# node behind edges (fleet.edges) opens exactly these to the edges, the trusted and the admin networks alone
# (Hearth::Firewall, docs/firewall.md "Behind the edges") -- one list, read from here.
sub routed_ports () { return ((map { { port => $_, proto => 'tcp' } } 80, 443, @MAIL_PORTS), { port => 53, proto => 'tcp' }, { port => 53, proto => 'udp' }) }
# the firewall feature here: the ports that have a route, public (public => 1) -- the edge is the front door, so the
# firewall never limits them to the edges even when fleet.edges names this node among them
sub firewall_ports ($self) {
    my $r = $self->routes;
    my @p;
    push @p, map { { port => $_, proto => 'tcp', public => 1 } } (80, 443) if %{ $r->{sites} };
    push @p, map { { port => $_, proto => 'tcp', public => 1 } } @MAIL_PORTS if @{ $r->{mail} };
    push @p, { port => 53, proto => 'tcp', public => 1 }, { port => 53, proto => 'udp', public => 1 } if @{ $r->{dns} };
    return @p;
}

# The firewall opens on an edge exactly the ports that have a route (firewall_ports, above) -- and the refresh
# timer learns routes nobody applied: a mail pool appearing brings 25/587/143/993, a dns node 53. Rules derived
# at the last apply leave the new ports closed from the internet until someone re-applies, so the edge keeps
# the port set its routes implied when the firewall last rendered (`firewall_ports` in routes.json: an apply
# records it, the firewall feature renders right after the edge in the same run) and a refresh whose routes
# change the set re-renders and loads the firewall itself -- through the firewall module's own reconcile (its
# text, nft -c, nft -f: nothing of nftables lives here). No record yet (a state from before this) counts as
# changed: the reconcile is idempotent. Without the firewall feature here only the record is kept.
sub firewall ($self) {
    return $self->{firewall} if exists $self->{firewall};
    my $cli = $self->cli or return undef;
    return undef unless eval { $cli->config->is_enabled('firewall') && $cli->features->exists('firewall') };
    return eval { $cli->module('firewall') };
}
sub _port_key ($p) { return "$p->{port}/$p->{proto}" }
sub _port_num ($k) { return ($k =~ /^(\d+)/)[0] // 0 }
sub _ports_text (@k) { return join ', ', sort { _port_num($a) <=> _port_num($b) || $a cmp $b } @k }
sub firewall_follow ($self, %o) {
    my %now = map { (_port_key($_) => 1) } $self->firewall_ports;
    my $st = $self->state;
    my $had = ref $st->{firewall_ports} eq 'ARRAY' ? $st->{firewall_ports} : undef;
    my %had = map { $_ => 1 } @{ $had // [] };
    my @added = grep { !$had{$_} } keys %now;
    my @gone  = grep { !$now{$_} } keys %had;
    return () if $had && !@added && !@gone;
    my @changed;
    if (!$o{record_only} && (my $fw = $self->firewall)) {
        my @fw = $fw->reconcile;
        push @changed, 'the routes changed the ports the firewall opens (' . join('; ', (@added ? 'added ' . _ports_text(@added) : ()), (@gone ? 'removed ' . _ports_text(@gone) : ()), (!$had && !@added && !@gone ? 'checked' : ())) . '): '
                     . (@fw ? 'firewall ' . join(', ', @fw) : 'the firewall is already as it should be');
    }
    $st->{firewall_ports} = [ sort { _port_num($a) <=> _port_num($b) || $a cmp $b } keys %now ];
    $self->_write_state;
    return @changed;
}

sub _ago ($t) {
    return 'never' unless $t;
    my $s = time - $t;
    return $s < 90 ? "$s s ago" : $s < 5400 ? int($s / 60) . ' min ago' : $s < 172800 ? int($s / 3600) . ' h ago' : int($s / 86400) . ' days ago';
}

sub status_text ($self) {
    my $r = $self->routes;
    my @p;
    my $n = keys %{ $r->{sites} };
    my $k = keys %{ $r->{site_vip} // {} };
    my %bm; $bm{ site_balance($r, $_) }++ for keys %{ $r->{sites} };
    my @how = (($k ? "$k at a vip" : ()), ($bm{hash} ? "$bm{hash} sticky" : ()), ($bm{least_conn} ? "$bm{least_conn} least connections" : ()));
    push @p, "$n site" . ($n == 1 ? '' : 's') . ' by name' . (@how ? ' (' . join(', ', @how) . ')' : '') if $n;
    push @p, 'mail -> ' . join('/', @{ $r->{mail} }) . ($r->{mail_vip} ? " (143/993 at the vip $r->{mail_vip})" : '') if @{ $r->{mail} };
    push @p, 'dns -> ' . join('/', @{ $r->{dns} }) if @{ $r->{dns} };
    push @p, 'gateway ' . $self->gateway . (Hearth::VIP::held($self) ? ' held here' : ' held elsewhere') if defined $self->gateway;
    my $text = @p ? join(', ', @p) : 'no routes';
    my $st = $self->state;
    $text .= '; nodes asked ' . _ago($st->{asked_at}) if $self->nodes;
    return $text;
}

# one row per route: kind, what it matches, the pool's members (address:port), how the pool is used, who said so
sub route_rows ($self) {
    my $r = $self->routes;
    my @rows;
    for my $h (sort keys %{ $r->{sites} }) {
        push @rows, { kind => 'https', match => $h, members => [ site_members($r, $h, 'tls') ], mode => site_mode($r, $h), from => $r->{source}{"site:$h"}, client_address => $r->{proxy_protocol} },
                    { kind => 'http',  match => $h, members => [ site_members($r, $h, 'http') ], mode => site_mode($r, $h), from => $r->{source}{"site:$h"}, client_address => 0 };
    }
    for my $p (grep { @{ $r->{mail} } } @MAIL_PORTS) {
        my @m = mail_members($r, $p);
        push @rows, { kind => 'mail', match => ":$p", members => [ map { "$_->{address}:$_->{port}" . ($_->{backup} ? ' backup' : '') } @m ], mode => mail_mode($r, $p),
                      from => join(', ', map { $r->{source}{"mail:$_"} // $_ } @{ $r->{mail} }), client_address => $r->{mail_pp}{$p} };
    }
    push @rows, { kind => 'dns', match => ':53 tcp+udp', members => [ map { "$_:53" } @{ $r->{dns} } ], mode => dns_mode($r), from => join(', ', map { $r->{source}{"dns:$_"} // $_ } @{ $r->{dns} }), client_address => 0 } if @{ $r->{dns} };
    $_->{to} = join(', ', @{ $_->{members} }) . ($_->{client_address} ? ' +client address' : '') for @rows;
    return @rows;
}

sub cmd_status ($self, @args) {
    my $o = $self->getopts(\@args, 'json');
    die "usage: hearth edge status [--json]\n" if @args;
    my $r = $self->routes;
    my $st = $self->state;
    my @down = $self->down_backends($r);
    my $g = defined $self->gateway ? ($self->gateway_info // { address => $self->gateway, held => (Hearth::VIP::held($self) ? 1 : 0) }) : undef;
    if ($o->{json}) {
        $self->json({ routes => { sites => $r->{sites}, site_vip => { map { $_ => $r->{site_vip}{$_}{address} } keys %{ $r->{site_vip} } }, balance => { map { $_ => site_balance($r, $_) } grep { site_balance($r, $_) ne 'round_robin' } keys %{ $r->{sites} } }, mail => $r->{mail}, mail_vip => $r->{mail_vip}, dns => $r->{dns} }, notes => $r->{notes}, asked_at => $st->{asked_at},
                      nodes => $st->{nodes}, down => \@down, files => { stream => $self->stream_file, http => $self->http_file }, gateway => $g });
        return 0;
    }
    $self->say('edge: ' . $self->status_text);
    if ($g) {
        $self->say("  gateway $g->{address} " . ($g->{held} ? 'held here: the fleet\'s outbound leaves as ' . ($g->{public_address} // 'this node\'s address') . ($g->{public_iface} ? " ($g->{public_iface})" : '')
                                                              : 'held elsewhere' . ($g->{public_iface} ? " (this edge would send it out of $g->{public_iface}" . ($g->{public_address} ? " as $g->{public_address}" : '') . ')' : '')));
    }
    for my $node (sort keys %{ $st->{nodes} }) {
        my $n = $st->{nodes}{$node};
        my %vip = map { $_->{feature} => $_ } @{ $n->{vips} // [] };
        $self->say(sprintf '  %s%s: %s', $node, ($n->{hostname} ? " ($n->{hostname})" : ''),
            $n->{error} ? "not answering: " . ($n->{error} =~ s/\s+/ /gr) . ($n->{asked_at} ? '; routes kept from ' . _ago($n->{asked_at}) : '')
                        : join(', ', (map { "$_" . (($n->{balance} // {})->{$_} ? " ($n->{balance}{$_})" : '') } @{ $n->{hosts} // [] }),
                                     (map { "vip $_->{feature} $_->{address}" . (@{ $_->{hosts} // [] } ? ' for ' . join('/', @{ $_->{hosts} }) : '') . ($_->{held} ? ', held here' : '') } grep { $_->{feature} ne 'mail' } @{ $n->{vips} // [] }),
                                     ($n->{mail} ? 'mail' . ($vip{mail} ? " (vip $vip{mail}{address}" . ($vip{mail}{held} ? ', held here' : '') . ')' : '') : ()), ($n->{dns} ? 'dns' : ())) || 'nothing to pass on');
    }
    $self->say("  note: $_") for @{ $r->{notes} };
    $self->say("  $_ is not answering") for @down;
    $self->say('  files: ' . $self->stream_file . ', ' . $self->http_file . (-f $self->stream_file ? '' : ' (not written yet: hearth apply)'));
    return @down ? 1 : 0;
}

sub cmd_routes ($self, @args) {
    my $o = $self->getopts(\@args, 'json');
    die "usage: hearth edge routes [--json]\n" if @args;
    my @rows = $self->route_rows;
    if ($o->{json}) { $self->json([ map { { kind => $_->{kind}, match => $_->{match}, to => $_->{to}, members => $_->{members}, mode => $_->{mode}, from => $_->{from} } } @rows ]); return 0 }
    if (!@rows) { $self->say('no routes (set fleet.nodes or features.edge.routes, then hearth apply)'); return 0 }
    $self->say(table([ 'KIND', 'MATCH', 'TO', 'HOW', 'SAID BY' ], map { [ $_->{kind}, $_->{match}, $_->{to}, $_->{mode}, $_->{from} ] } @rows));
    return 0;
}

# --quiet is the timer's form (hearth-edge-refresh.timer, every few minutes): a node that gained or
# lost a site is routed without anyone running this by hand, and the journal stays empty while
# nothing changes
sub cmd_refresh ($self, @args) {
    my $quiet = grep { $_ eq '--quiet' } @args;
    die "usage: hearth edge refresh [--quiet]\n" if grep { $_ ne '--quiet' } @args;
    my @changed = $self->ask_nodes;
    my @w = $self->write_files;
    $self->{files_changed} = 1 if @w;
    push @w, $self->reconcile, $self->firewall_follow;      # new ports from new routes: the firewall follows now, not at the next apply
    return 0 if $quiet && !@w;
    $self->say(@changed ? 'new answers from ' . join(', ', @changed) : 'the nodes say what they said before');
    $self->say("  $_") for @w;
    $self->say('edge: ' . $self->status_text);
    return 0;
}

sub cmd_test ($self, @args) {
    die "usage: hearth edge test\n" if @args;
    my ($ok, $msg) = $self->nginx_test;
    $self->say($msg || ($ok ? 'nginx: configuration ok' : 'nginx -t failed'));
    return $ok ? 0 : 1;
}

1;
