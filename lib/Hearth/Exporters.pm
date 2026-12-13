package Hearth::Exporters;
use v5.36;
use File::Path qw(make_path);
use File::Basename qw(dirname);
use Hearth::Util qw(slurp spew_atomic http_get errmsg);

# What a feature module needs to expose its numbers to the fleet's metrics node (docs/metrics-exposed.md).
# A feature owns its exporter: its manifest names the job, the port, the exporter's package and unit under
# `metrics:`; its module writes whatever the exporter needs through the helpers here, and its check()
# appends check()'s view. Everything hangs on one switch, Hearth::Config::metrics_on, and one address,
# fleet.metrics (Hearth::Util::metrics_node): the node that scrapes. Every function takes the module.

sub on   ($mod) { return $mod->config->metrics_on }
sub node ($mod) { return $mod->config->metrics_node }
sub firewall_on ($mod) { my $cli = $mod->cli or return 0; return eval { $cli->config->is_enabled('firewall') } ? 1 : 0 }
sub systemd_etc  { return $ENV{HEARTH_SYSTEMD_ETC} // '/etc/systemd/system' }
# node_exporter's textfile collector reads *.prom here (the stock package's directory): the monitor's
# hearth.prom and bad-ips's badips.prom
sub textfile_dir { return $ENV{HEARTH_TEXTFILE_DIR} // '/var/lib/prometheus/node-exporter' }
sub stub_status_port { return 8099 }     # nginx's stub_status on the loopback, for the nginx exporter

# Where a Hearth daemon's own counters are read through nginx: /_hearth/metrics/<site>/ on the node's plain-http
# default server, whatever Host the scraper sends. The path is fixed by the site's name so the metrics server
# can address a daemon by the node's fleet address alone -- Prometheus cannot send a Host header of its own, and
# two nodes serving the same site must be two targets, not one name that resolves to one of them. The web
# feature renders the location from this; Hearth::Features fills the manifests' path from it: one definition.
sub web_path ($site) { return "/_hearth/metrics/$site/" }

# the module's metrics entries, as its manifest declares them (validated by Hearth::Features)
sub jobs ($mod) { my $cli = $mod->cli or return (); return eval { $cli->features->metrics_jobs($mod->name) } }
sub port_jobs ($mod) { return grep { !$_->{via} } jobs($mod) }

# This node's own fleet address among the candidates: the one listed in fleet.nodes; else the one on
# the metrics node's network (an edge lists the nodes it fronts, not itself, and its first address is
# the management plane, which carries no metrics); else the first. For a daemon that binds its
# metrics listener to one address (pdns's webserver, the node exporter).
sub own_address ($mod, @candidates) {
    return undef unless @candidates;
    my $cfg = eval { $mod->config->load } // {};
    my $f = $cfg->{fleet};
    my %fleet = map { $_ => 1 } (ref $f eq 'HASH' && ref $f->{nodes} eq 'ARRAY') ? @{ $f->{nodes} } : ();
    my ($own) = grep { $fleet{$_} } @candidates;
    return $own if defined $own;
    if (my $m = Hearth::Util::metrics_node($cfg)) {
        for my $bits (24, 16) { my ($near) = grep { same_net($_, $m, $bits) } @candidates; return $near if defined $near }
    }
    return $candidates[0];
}
# two IPv4 addresses in one /$bits network (anything else: no)
sub same_net ($a, $b, $bits) {
    my @x = map { /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/ ? pack('C4', $1, $2, $3, $4) : undef } $a, $b;
    return 0 if grep { !defined } @x;
    my $mask = pack('B32', ('1' x $bits) . ('0' x (32 - $bits)));
    return (($x[0] &. $mask) eq ($x[1] &. $mask)) ? 1 : 0;   # the string AND: under use v5.36 a bare & is numeric
}

# A drop-in on a stock exporter's unit: /etc/systemd/system/<unit>.d/hearth-metrics.conf (hearth.conf
# there is apply's tie to hearth.target). Written while metrics are wanted, removed otherwise; systemd
# re-reads on a change and a running exporter is restarted, so the caller's reconcile has nothing left to
# do. $text is the [Service] part. Returns the change, or nothing.
sub dropin ($mod, $unit, $text) {
    my $path = dropin_path($unit);
    my $want = on($mod) ? "# Managed by hearth (" . $mod->name . " feature, metrics) -- do not edit; it goes when metrics are not wanted here.\n$text" : '';
    return _put($mod, $path, $want, sub {
        $mod->runner->('systemctl', '--no-ask-password', 'daemon-reload');
        my ($arc) = $mod->runner->('systemctl', '--no-ask-password', 'is-active', '--', $unit);
        $mod->runner->('systemctl', '--no-ask-password', 'restart', '--', $unit) if $arc == 0;
    }, "the $unit drop-in");
}
sub dropin_path ($unit) { return systemd_etc() . "/$unit.d/hearth-metrics.conf" }
sub remove_dropin ($mod, $unit) { return _put($mod, dropin_path($unit), '', sub { $mod->runner->('systemctl', '--no-ask-password', 'daemon-reload') }, "the $unit drop-in") }

# nginx's stub_status on the loopback, the one thing the nginx exporter reads; web and edge write the same
# file (/etc/nginx/conf.d/hearth-stub-status.conf), so the two never disagree. The caller tests and reloads
# nginx as it does for its own files. Returns the change, or nothing.
sub stub_status_file ($mod) { return $mod->nginx_dir . '/conf.d/hearth-stub-status.conf' }
sub stub_status_text ($mod) {
    my $port = stub_status_port();
    return "# Managed by hearth (" . $mod->name . " feature, metrics) -- do not edit; it goes when metrics are not wanted here.\n"
         . "# nginx's own counters for the nginx exporter, on the loopback only.\n"
         . "server {\n    listen 127.0.0.1:$port;\n    server_name _;\n    access_log off;\n    location = /stub_status {\n        stub_status;\n        allow 127.0.0.1;\n        deny all;\n    }\n}\n";
}
sub stub_status ($mod) { return _put($mod, stub_status_file($mod), on($mod) ? stub_status_text($mod) : '', undef, 'the stub_status server') }
sub nginx_exporter_dropin ($mod) {
    return dropin($mod, 'prometheus-nginx-exporter.service',
        "[Service]\nExecStart=\nExecStart=/usr/bin/prometheus-nginx-exporter --nginx.scrape-uri=http://127.0.0.1:" . stub_status_port() . "/stub_status \$ARGS\n");
}
sub remove_nginx_bits ($mod) { return (_put($mod, stub_status_file($mod), '', undef, 'the stub_status server'), remove_dropin($mod, 'prometheus-nginx-exporter.service')) }

# write $text to $path (remove it when $text is ''), say what changed, run $after when something did
sub _put ($mod, $path, $text, $after, $what) {
    my $have = -f $path ? slurp($path) : undef;
    return () if ($have // '') eq $text;
    my $verb = $text eq '' ? 'removed' : defined $have ? 'updated' : 'wrote';
    unless ($mod->dry_run) {
        if ($text eq '') { unlink $path or die "cannot remove $path: $!\n"; rmdir dirname($path) }
        else { make_path(dirname($path)) unless -d dirname($path); spew_atomic($path, $text, 0644) }
        $after->() if $after;
    }
    return ("$verb $path ($what)");
}

# The doctor's view of the module's exporters. Metrics wanted: every port exporter must answer its
# path on this machine -- a problem when it does not. fleet.metrics unset: a note (the firewall opens
# nothing, nginx denies everyone). The firewall feature off: a note per open port, it answers anyone.
# %o: address => { job => addr } for an exporter bound to one address; nothing to say when metrics are off.
sub check ($mod, %o) {
    my (@problems, @notes);
    my @jobs = jobs($mod);
    return { problems => \@problems, notes => \@notes } unless @jobs && on($mod);
    my $node = node($mod);
    my @ports = grep { !$_->{via} } @jobs;
    for my $j (@ports) {
        my $addr = $o{address}{ $j->{job} } // '127.0.0.1';
        my $r = probe($mod, $addr, $j->{port}, $j->{path});
        push @problems, "the $j->{job} exporter is not answering on $addr:$j->{port}$j->{path}" . ($r->{status} == 599 ? '' : " (HTTP $r->{status})")
            . (@{ $j->{units} // [] } ? " -- journalctl -u $j->{units}[0]" : '') unless $r->{success};
    }
    unless (defined $node) {
        push @notes, 'fleet.metrics is not set: ' . (@ports ? 'the ' . join(', ', map { $_->{job} } @ports) . ' exporter' . (@ports == 1 ? '' : 's') . ' answer' . (@ports == 1 ? 's' : '') . ' nobody yet' : "the daemons' metrics paths are denied to everyone")
                   . ' (it names the node that scrapes the fleet)';
    }
    elsif (!firewall_on($mod)) {
        push @notes, "the firewall feature is off: the $_->{job} exporter on port $_->{port} answers anyone who reaches it (hearth enable firewall opens it to $node alone)" for @ports;
    }
    return { problems => \@problems, notes => \@notes };
}

# GET http://$addr:$port$path, 2 s: { success, status, content }; a test sets $mod->{exporter_probe}
sub probe ($mod, $addr, $port, $path) {
    return $mod->{exporter_probe}->($addr, $port, $path) if $mod->{exporter_probe};
    return http_get(host => $addr, path => $path, peer => $addr, port => $port, timeout => 2, max => 2_000_000);
}

# a module's check() appends the exporters' view to its own
sub merge_check ($mod, $r, %o) {
    my $x = check($mod, %o);
    push @{ $r->{problems} }, @{ $x->{problems} };
    push @{ $r->{notes} }, @{ $x->{notes} };
    return $r;
}

1;
