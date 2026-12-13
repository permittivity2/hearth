package Hearth::Edge;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
use IO::Socket::IP;
use JSON::PP;
use Hearth::Util qw(run_cmd slurp spew_atomic errmsg bool table valid_hostname valid_ipv4);
use Hearth::Exporters ();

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
# serves mail and DNS. Asked at every apply; the last answers are kept, so a
# node that is down keeps its routes. Routes written by hand in the config win.
#
#   features:
#     edge:
#       enabled: true
#       nodes: [198.51.100.11, 198.51.100.12]     # the nodes to ask (default: fleet.nodes)
#       discover: true                      # ask them at every apply (default true)
#       listen: [203.0.113.2]               # the addresses to answer on (default: every global IPv4 here)
#       routes:                             # by hand, on top of what the nodes said
#         sites:
#           drive.example.com: 198.51.100.12   # 443 by name and 80 by Host go here
#         mail: 198.51.100.11                  # 25, 587, 143, 993 (a list: the first that answers)
#         dns: [198.51.100.11, 198.51.100.12]     # 53 tcp and udp, spread over them
#
# nginx: the stream half (443, mail, dns) is a top-level block, so it lives where
# Debian's nginx.conf includes top-level files: modules-enabled/70-hearth-edge.conf;
# the 80 half is conf.d/hearth-edge.conf. Both say "Managed by hearth". An edge
# does not run the web feature (both would want :443); mail or dns on the edge
# itself are fine, those ports are then simply not passed on.

my $MARK = '# Managed by hearth (edge feature) -- do not edit; `hearth edge routes` shows where this comes from.';
my @MAIL_PORTS = (25, 587, 143, 993);

sub nginx_dir  ($self) { return $self->{nginx_dir} // $ENV{HEARTH_NGINX_DIR} // '/etc/nginx' }
sub state_file ($self) { return $self->{state_file} // $ENV{HEARTH_EDGE_STATE} // '/var/lib/hearth/edge/routes.json' }
sub stream_file ($self) { return $self->nginx_dir . '/modules-enabled/70-hearth-edge.conf' }
sub http_file   ($self) { return $self->nginx_dir . '/conf.d/hearth-edge.conf' }
sub runner     ($self) { return $self->{runner} // \&run_cmd }
sub log_dir    ($self) { return $self->{log_dir} // '/var/log/nginx' }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner nginx_dir state_file fleet connect log_dir node_ips) }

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
        { name => 'routes',  args => '[--json]', summary => 'every route: what goes where, and who said so', code => 'cmd_routes', read => 1 },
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

sub check ($self) {
    my (@problems, @notes);
    my $r = $self->fcfg->{routes};
    push @problems, 'routes must be a mapping: sites, mail, dns' if defined $r && ref $r ne 'HASH';
    if (ref $r eq 'HASH') {
        my $s = $r->{sites};
        push @problems, 'routes.sites must be a mapping: host name -> node address' if defined $s && ref $s ne 'HASH';
        for my $h (sort keys %{ ref $s eq 'HASH' ? $s : {} }) {
            push @problems, "routes.sites: '$h' is not a host name" unless valid_hostname(lc $h);
            push @problems, "routes.sites: $h -> '$s->{$h}' is not an IPv4 address" unless _addr_ok($s->{$h});
        }
        for my $k (qw(mail dns)) {
            push @problems, "routes.$k: '$_' is not an IPv4 address" for grep { !_addr_ok($_) } _list($r->{$k});
        }
        push @problems, "routes: unknown key '$_'" for grep { !/^(sites|mail|dns)$/ } sort keys %$r;
    }
    push @problems, "edge.nodes: '$_' is not an address or host" for grep { my $h = s/^[^@]+@//r; !(valid_ipv4($h) || valid_hostname($h)) } _list($self->fcfg->{nodes});
    push @problems, "listen address '$_' is not an IPv4 address" for grep { !valid_ipv4($_) } _list($self->fcfg->{listen});
    push @problems, "listen: the loopback ($_) is systemd-resolved's and a local MTA's" for grep { /^127\./ } $self->listen_addrs;
    push @problems, 'no address to listen on: set features.edge.listen' unless $self->listen_addrs;
    push @problems, 'the web feature is enabled on this machine too: both want :443 (an edge is its own machine)'
        if $self->config->is_enabled('web');
    my $routes = $self->routes;
    push @notes, 'no routes yet: nothing to pass on (set fleet.nodes or features.edge.routes)' unless $routes->{sites} && %{ $routes->{sites} } || @{ $routes->{mail} } || @{ $routes->{dns} };
    push @notes, "$_" for @{ $routes->{notes} };
    # no TCP probes here: check runs at every status/doctor/apply, and a node that is down would cost
    # seconds per port; `hearth edge status` probes, the node's own doctor reports it
    return Hearth::Exporters::merge_check($self, { problems => \@problems, notes => \@notes });
}
sub _addr_ok ($a) { return defined $a && !ref $a && valid_ipv4($a) }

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
            hosts    => [ sort { $a cmp $b } @{ ($web && $web->{enabled} ? $web->{hosts} : undef) // [] } ],
            edge_port => ($web && $web->{enabled} && ($web->{edge_port} // '') =~ /^\d+$/) ? $web->{edge_port} + 0 : undef,
            mail     => ($seen{mail} && $seen{mail}{enabled}) ? 1 : 0,
            mail_edge_ports => ($seen{mail} && $seen{mail}{enabled} && ref $seen{mail}{edge_ports} eq 'HASH')
                ? { map { $_ => $seen{mail}{edge_ports}{$_} + 0 } grep { ($seen{mail}{edge_ports}{$_} // '') =~ /^\d+$/ } keys %{ $seen{mail}{edge_ports} } } : undef,
            dns      => ($seen{dns}  && $seen{dns}{enabled})  ? 1 : 0,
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

sub _sig ($n) { return JSON::PP->new->canonical->encode({ hosts => $n->{hosts} // [], mail => $n->{mail} ? 1 : 0, dns => $n->{dns} ? 1 : 0, edge_port => $n->{edge_port}, mail_edge_ports => $n->{mail_edge_ports} }) }

# the routes in force: what the nodes said, then the config's own on top
sub routes ($self) {
    return $self->{routes} //= do {
        my (%sites, @mail, @dns, @notes, %src, %edge_port, %mail_edge);
        my $st = $self->state;
        for my $node (sort keys %{ $st->{nodes} }) {
            my $n = $st->{nodes}{$node};
            $edge_port{$node} = $n->{edge_port} if $n->{edge_port};
            $mail_edge{$node} = $n->{mail_edge_ports} if ref $n->{mail_edge_ports} eq 'HASH' && %{ $n->{mail_edge_ports} };
            push @notes, "$node did not answer (" . ($n->{error} =~ s/\s+/ /gr) . '); using what it said before' if $n->{error} && $n->{asked_at};
            push @notes, "$node has never answered (" . ($n->{error} =~ s/\s+/ /gr) . ')' if $n->{error} && !$n->{asked_at};
            for my $h (@{ $n->{hosts} // [] }) {
                if (defined $sites{$h} && $sites{$h} ne $node) { push @notes, "$h is served by $sites{$h} and $node; passing it to $sites{$h}"; next }
                $sites{$h} = $node; $src{"site:$h"} = $n->{hostname} // $node;
            }
            if ($n->{mail}) { push @mail, $node; $src{"mail:$node"} = $n->{hostname} // $node }
            if ($n->{dns})  { push @dns,  $node; $src{"dns:$node"}  = $n->{hostname} // $node }
        }
        my $hand = $self->hand_routes;
        if (ref $hand->{sites} eq 'HASH') {
            for my $h (sort keys %{ $hand->{sites} }) { next unless _addr_ok($hand->{sites}{$h}); $sites{ lc $h } = $hand->{sites}{$h}; $src{"site:" . lc $h} = 'config' }
        }
        if (my @m = grep { _addr_ok($_) } _list($hand->{mail})) { @mail = @m; $src{"mail:$_"} = 'config' for @m }
        if (my @d = grep { _addr_ok($_) } _list($hand->{dns}))  { @dns  = @d; $src{"dns:$_"}  = 'config' for @d }
        if (@mail && $self->config->is_enabled('mail')) { push @notes, 'mail is enabled on this machine: its ports are not passed on'; @mail = () }
        if (@dns  && $self->config->is_enabled('dns'))  { push @notes, 'dns is enabled on this machine: port 53 is not passed on';     @dns  = () }
        # one 443 listener for every site: the client's address can ride along (PROXY protocol, to the
        # nodes' edge listener) only when every node the sites point at takes it
        my %targets = map { $_ => 1 } values %sites;
        my @plain = sort grep { !$edge_port{$_} } keys %targets;
        my $pp = %targets && !@plain ? 1 : 0;
        push @notes, 'client addresses are not passed on for https: ' . join(', ', @plain) . (@plain == 1 ? ' does' : ' do') . ' not listen for the edge (fleet.edges on the nodes)' if %targets && @plain && grep { $edge_port{$_} } keys %targets;
        push @notes, 'client addresses are not passed on for https (fleet.edges on the nodes gives them an edge listener)' if %targets && @plain && !grep { $edge_port{$_} } keys %targets;
        # the same per mail port: every mail node must take the PROXY protocol on that port
        my %mail_pp;
        for my $p (@MAIL_PORTS) { $mail_pp{$p} = (@mail && !grep { !($mail_edge{$_} && $mail_edge{$_}{$p}) } @mail) ? 1 : 0 }
        if (@mail) {
            my @plain_mail = sort grep { !$mail_edge{$_} } @mail;
            push @notes, 'client addresses are not passed on for mail: ' . join(', ', @plain_mail) . (@plain_mail == 1 ? ' does' : ' do') . ' not listen for the edge (fleet.edges on the nodes)' if @plain_mail && grep { $mail_edge{$_} } @mail;
            push @notes, 'client addresses are not passed on for mail (fleet.edges on the nodes gives them edge listeners)' if @plain_mail && !grep { $mail_edge{$_} } @mail;
        }
        { sites => \%sites, mail => \@mail, dns => \@dns, notes => \@notes, source => \%src, edge_port => \%edge_port, proxy_protocol => $pp, mail_edge => \%mail_edge, mail_pp => \%mail_pp };
    };
}

# every backend address:port the routes point at
sub backends ($self, $r = undef) {
    $r //= $self->routes;
    my %b;
    for my $node (values %{ $r->{sites} }) { $b{"$node:" . _tls_port($r, $node)} = 1; $b{"$node:80"} = 1 }
    for my $node (@{ $r->{mail} }) { $b{"$node:" . _mail_port($r, $node, $_)} = 1 for @MAIL_PORTS }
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
sub _tls_port ($r, $node) { return $r->{proxy_protocol} && $r->{edge_port}{$node} ? $r->{edge_port}{$node} : 443 }
sub _mail_port ($r, $node, $p) { return $r->{mail_pp}{$p} ? $r->{mail_edge}{$node}{$p} : $p }

# ---- rendering -----------------------------------------------------------------------------

sub render_stream ($self, $r = undef) {
    $r //= $self->routes;
    my $log = $self->log_dir;
    my $t = "$MARK\n# The fleet's front door, stream half: 443 by name (TLS is not opened here), mail and DNS by port.\n";
    $t .= "stream {\n";
    $t .= "    log_format hearth_edge '\$remote_addr \$protocol :\$server_port \$ssl_preread_server_name -> \$upstream_addr \$status \$bytes_sent/\$bytes_received \$session_time';\n";
    $t .= "    access_log $log/hearth-edge.log hearth_edge;\n";
    $t .= "    proxy_connect_timeout 5s;\n";
    if (%{ $r->{sites} }) {
        $t .= "\n    # https: the name the client asks for decides the node; no name, or an unknown one: nothing answers\n";
        $t .= "    map \$ssl_preread_server_name \$hearth_edge_tls {\n        hostnames;\n        default 127.0.0.1:1;\n";
        my $w = 0; $w = length > $w ? length : $w for keys %{ $r->{sites} };
        $t .= sprintf("        %-*s %s:%d;\n", $w, $_, $r->{sites}{$_}, _tls_port($r, $r->{sites}{$_})) for sort keys %{ $r->{sites} };
        $t .= "    }\n    server {\n" . $self->_listen(443) . "        ssl_preread on;\n        proxy_pass \$hearth_edge_tls;\n"
            . ($r->{proxy_protocol} ? "        proxy_protocol on;    # the client's address rides in front of the bytes; the nodes listen for it on their edge port\n" : '') . "    }\n";
    }
    if (@{ $r->{mail} }) {
        $t .= "\n    # mail: " . join(', ', @{ $r->{mail} }) . (@{ $r->{mail} } > 1 ? ' (the first that answers)' : '') . "\n";
        for my $p (@MAIL_PORTS) {
            $t .= "    upstream hearth_edge_mail_$p {\n" . join('', map { "        server $_:" . _mail_port($r, $_, $p) . ($_ eq $r->{mail}[0] ? '' : ' backup') . ";\n" } @{ $r->{mail} }) . "    }\n";
            $t .= "    server {\n" . $self->_listen($p) . "        proxy_pass hearth_edge_mail_$p;\n        proxy_timeout 10m;\n"
                . ($r->{mail_pp}{$p} ? "        proxy_protocol on;\n" : '') . "    }\n";
        }
    }
    if (@{ $r->{dns} }) {
        $t .= "\n    # dns: " . join(', ', @{ $r->{dns} }) . "\n";
        $t .= "    upstream hearth_edge_dns {\n" . join('', map { "        server $_:53;\n" } @{ $r->{dns} }) . "    }\n";
        $t .= "    server {\n" . $self->_listen(53) . "        proxy_pass hearth_edge_dns;\n        proxy_timeout 10s;\n    }\n";
        $t .= "    server {\n" . $self->_listen(53, 1) . "        proxy_pass hearth_edge_dns;\n        proxy_responses 1;\n        proxy_timeout 5s;\n    }\n";
    }
    $t .= "}\n";
    return $t;
}

sub render_http ($self, $r = undef) {
    $r //= $self->routes;
    my $t = "$MARK\n# The fleet's front door, http half: 80 by Host, to the node that serves the site (it answers with its redirect to https).\n";
    $t .= "map \$host \$hearth_edge_http {\n    hostnames;\n    default \"\";\n";
    my $w = 0; $w = length > $w ? length : $w for keys %{ $r->{sites} };
    $t .= sprintf("    %-*s %s;\n", $w, $_, $r->{sites}{$_}) for sort keys %{ $r->{sites} };
    $t .= "}\n";
    my $log = $self->log_dir;
    $t .= <<"EOT";
server {
${\ join('', map { "    listen $_:80 default_server;\n" } $self->listen_addrs) }    server_name _;
    access_log $log/hearth-edge-http.log;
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
    return (@changed, @w, Hearth::Exporters::nginx_exporter_dropin($self));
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
sub disabled ($self) { return $self->_remove_files }
sub forget ($self) {
    my @c = $self->_remove_files;
    if (-f $self->state_file) { unlink $self->state_file unless $self->dry_run; push @c, 'removed ' . $self->state_file }
    return @c;
}

# ---- the firewall, status ------------------------------------------------------------------

sub firewall_ports ($self) {
    my $r = $self->routes;
    my @p;
    push @p, map { { port => $_, proto => 'tcp' } } (80, 443) if %{ $r->{sites} };
    push @p, map { { port => $_, proto => 'tcp' } } @MAIL_PORTS if @{ $r->{mail} };
    push @p, { port => 53, proto => 'tcp' }, { port => 53, proto => 'udp' } if @{ $r->{dns} };
    return @p;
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
    push @p, "$n site" . ($n == 1 ? '' : 's') . ' by name' if $n;
    push @p, 'mail -> ' . join('/', @{ $r->{mail} }) if @{ $r->{mail} };
    push @p, 'dns -> ' . join('/', @{ $r->{dns} }) if @{ $r->{dns} };
    my $text = @p ? join(', ', @p) : 'no routes';
    my $st = $self->state;
    $text .= '; nodes asked ' . _ago($st->{asked_at}) if $self->nodes;
    return $text;
}

sub route_rows ($self) {
    my $r = $self->routes;
    my @rows;
    push @rows, [ 'https', $_, "$r->{sites}{$_}:" . _tls_port($r, $r->{sites}{$_}) . ($r->{proxy_protocol} ? ' +client address' : ''), $r->{source}{"site:$_"} ], [ 'http', $_, "$r->{sites}{$_}:80", $r->{source}{"site:$_"} ] for sort keys %{ $r->{sites} };
    for my $node (@{ $r->{mail} }) { push @rows, map { [ 'mail', ":$_", "$node:" . _mail_port($r, $node, $_) . ($r->{mail_pp}{$_} ? ' +client address' : ''), $r->{source}{"mail:$node"} ] } @MAIL_PORTS }
    for my $node (@{ $r->{dns} })  { push @rows, [ 'dns', ':53 tcp+udp', "$node:53", $r->{source}{"dns:$node"} ] }
    return @rows;
}

sub cmd_status ($self, @args) {
    my $o = $self->getopts(\@args, 'json');
    die "usage: hearth edge status [--json]\n" if @args;
    my $r = $self->routes;
    my $st = $self->state;
    my @down = $self->down_backends($r);
    if ($o->{json}) {
        $self->json({ routes => { sites => $r->{sites}, mail => $r->{mail}, dns => $r->{dns} }, notes => $r->{notes}, asked_at => $st->{asked_at},
                      nodes => $st->{nodes}, down => \@down, files => { stream => $self->stream_file, http => $self->http_file } });
        return 0;
    }
    $self->say('edge: ' . $self->status_text);
    for my $node (sort keys %{ $st->{nodes} }) {
        my $n = $st->{nodes}{$node};
        $self->say(sprintf '  %s%s: %s', $node, ($n->{hostname} ? " ($n->{hostname})" : ''),
            $n->{error} ? "not answering: " . ($n->{error} =~ s/\s+/ /gr) . ($n->{asked_at} ? '; routes kept from ' . _ago($n->{asked_at}) : '')
                        : join(', ', (map { "$_" } @{ $n->{hosts} // [] }), ($n->{mail} ? 'mail' : ()), ($n->{dns} ? 'dns' : ())) || 'nothing to pass on');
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
    if ($o->{json}) { $self->json([ map { { kind => $_->[0], match => $_->[1], to => $_->[2], from => $_->[3] } } @rows ]); return 0 }
    if (!@rows) { $self->say('no routes (set fleet.nodes or features.edge.routes, then hearth apply)'); return 0 }
    $self->say(table([ 'KIND', 'MATCH', 'TO', 'SAID BY' ], @rows));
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
    push @w, $self->reconcile;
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
