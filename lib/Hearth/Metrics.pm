package Hearth::Metrics;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
use JSON::PP ();
use POSIX qw(strftime);
use Time::HiRes ();
use Hearth;
use Hearth::Exporters ();
use Hearth::Util qw(run_cmd slurp spew_atomic errmsg bool table valid_ipv4 valid_hostname);

# Feature module `metrics`: Prometheus and Grafana for the fleet, in two roles.
#
# Every node with the feature enabled is a CLIENT: it runs the node exporter on its fleet
# address (:9100) with the textfile collector reading /var/lib/prometheus/node-exporter/,
# where the monitor drops hearth's own numbers (hearth_doctor_problems, hearth_backup_age_seconds,
# hearth_cert_days_left, hearth_version_info, hearth_feature_enabled) and other features theirs.
# The features that own an exporter (mail, db, dns, antispam, web, edge, badips, the daemons'
# /metrics) say so in their manifests (`metrics:`) and turn the exporter on when this feature is;
# the firewall feature opens the exporter ports to the metrics node, fleet.metrics, and nothing else.
#
# One node has features.metrics.server: true, the SERVER: stock Prometheus scraping every node for
# every exporter its features declare (file_sd target files written from `hearth fleet`'s view of
# the nodes, re-asked every ten minutes), Alertmanager mailing the realm's hostmaster through the
# realm's own mail path the way the monitor does, the blackbox prober checking every site the
# fleet serves over https (and the certificate's days left), and Grafana with the shipped
# dashboards -- all on the loopback, behind nginx at metrics.<base_domain> for the realm's admins
# (the login's cookie or HTTP Basic, the admin role required). Prometheus alerts on trends the
# doctor cannot see; the doctor stays the "broken or not" alarm.
#
#   features:
#     metrics:
#       enabled: true
#       server: true                    # this node runs Prometheus, Alertmanager, the prober and Grafana
#       retention: 30d                  # how long Prometheus keeps samples (server; 15 s scrapes)
#       retention_size: auto            # and at most this much disk: auto = half the data directory's filesystem; none; or 4GB
#       listen: 198.51.100.11           # the node exporter's address (default: this node's fleet address)
#       mail_to: you@example.com        # alerts go here (default: the monitor's mail_to, else hostmaster@<base_domain>)
#       mail_from: hearth@example.com   # (default: the monitor's mail_from, else hearth@<base_domain>)
#       smtp: 198.51.100.12:25          # the mail server (default: the realm's own, as the monitor mails: no password)
#       smtp_user: alerts@example.com   # a server that wants a password: the user, and the password in
#       smtp_password_file: /etc/hearth/secrets/metrics-smtp.password     # a 0600 file (never in the config)
#       targets_extra:                  # scrape targets outside the fleet (a NAS with a node exporter)
#         - { job: node, targets: ['198.51.100.5:9100'], labels: { host: nas } }
#       probes_extra: [https://status.example.net/]   # more sites for the prober
#   fleet:
#     metrics: 198.51.100.11            # the metrics node's fleet address (set by the server when it is enabled)
#
# Files on the server: /etc/prometheus/hearth/{prometheus.yml,alertmanager.yml,alertmanager.tmpl,
# blackbox.yml,targets/<job>.json,rules/*.yml,ca-bundle.crt}, Grafana's provisioning
# (/etc/grafana/provisioning/{datasources,dashboards}/hearth.yaml, the dashboards from
# /usr/share/hearth/metrics/dashboards/), a hearth-metrics.conf drop-in on each daemon's unit (the
# flags; the packages' /etc/default files stay stock conffiles) and the nodes' last answers in
# /var/lib/hearth/metrics/fleet.json. Its data: Prometheus's /var/lib/prometheus/metrics2 (backed
# up by nobody: history is history) and Grafana's /var/lib/grafana (small; the backup feature takes it).

my $MARK = '# Managed by hearth (metrics feature) -- do not edit; `hearth metrics reload` rewrites it from the config.';
my @SERVER_PACKAGES = qw(prometheus prometheus-alertmanager prometheus-blackbox-exporter grafana);
my @SERVER_UNITS    = qw(prometheus.service prometheus-alertmanager.service prometheus-blackbox-exporter.service grafana-server.service);
my $REFRESH_TIMER   = 'hearth-metrics-refresh.timer';
my $NODE_UNIT       = 'prometheus-node-exporter.service';
# the systemd unit of each role, for status and the systemd collector's filter
my %UNIT_OF = (node => 'prometheus-node-exporter.service', prometheus => 'prometheus.service', alertmanager => 'prometheus-alertmanager.service', blackbox => 'prometheus-blackbox-exporter.service', grafana => 'grafana-server.service');
my %PORT = (prometheus => 9090, alertmanager => 9093, blackbox => 9115, grafana => 3000, node => 9100);

# ---- where things are (every path injectable for the tests) ---------------------------------

sub prom_dir     ($self) { return $self->{prom_dir} // $ENV{HEARTH_PROMETHEUS_DIR} // '/etc/prometheus/hearth' }
sub targets_dir  ($self) { return $self->prom_dir . '/targets' }
sub rules_dir    ($self) { return $self->prom_dir . '/rules' }
sub ca_copy      ($self) { return $self->prom_dir . '/ca.crt' }               # until 0.68: the Hearth CA alone (removed when the bundle is written)
sub ca_bundle    ($self) { return $self->prom_dir . '/ca-bundle.crt' }         # the system CAs plus the Hearth CA: a site on either chain verifies
sub system_ca    ($self) { return $self->{system_ca} // $ENV{HEARTH_SYSTEM_CA} // '/etc/ssl/certs/ca-certificates.crt' }
sub grafana_etc  ($self) { return $self->{grafana_etc} // $ENV{HEARTH_GRAFANA_DIR} // '/etc/grafana' }
sub share_dir    ($self) { return $self->{share_dir} // $ENV{HEARTH_METRICS_SHARE} // '/usr/share/hearth/metrics' }
sub systemd_etc  ($self) { return $self->{systemd_etc} // $ENV{HEARTH_SYSTEMD_ETC} // '/etc/systemd/system' }
sub state_file   ($self) { return $self->{state_file} // $ENV{HEARTH_METRICS_STATE} // '/var/lib/hearth/metrics/fleet.json' }
sub textfile_dir ($self) { return $self->{textfile_dir} // Hearth::Exporters::textfile_dir() }   # the one directory every feature's numbers go to
sub tsdb_dir     ($self) { return $self->{tsdb_dir} // '/var/lib/prometheus/metrics2' }
sub grafana_data ($self) { return $self->{grafana_data} // '/var/lib/grafana' }
sub secrets_dir  ($self) { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }
sub runner       ($self) { return $self->{runner} // \&run_cmd }
sub now          ($self) { return $self->{now} ? $self->{now}->() : time }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner http prom_dir grafana_etc share_dir systemd_etc state_file textfile_dir tsdb_dir grafana_data fleet now node_ips getgr stat system_ca) }

# hearth enable|disable metrics applies every feature, not this one alone: the exporters of the
# other features come and go with this switch (Hearth::Config::metrics_on)
sub applies_to_all { 1 }
# the firewall: the exporters' ports (9100 among them) are its metrics_ports, open to the metrics node alone;
# without this the manifest's `ports: [9100]` would open the node exporter to everyone
sub firewall_ports ($self) { return () }

sub verbs ($self) {
    return (
        { name => 'status',  args => '[--json]', summary => 'the role here; the server: targets up and down per job, alerts firing, versions, retention, disk', code => 'cmd_status', read => 1 },
        { name => 'targets', args => '[--refresh] [--json]', summary => 'what the server scrapes and whether each target answers (--refresh: ask the nodes first; what the timer runs)', code => 'cmd_targets', read => 1 },
        { name => 'alerts',  args => '[--json]', summary => 'the alerts firing now (exit 1 when any is)', code => 'cmd_alerts', read => 1 },
        { name => 'reload',  summary => 'rewrite the configuration from the config and tell Prometheus, Alertmanager and the prober (apply does this too)', code => 'cmd_reload', root => 1 },
        { name => 'test',    summary => 'send a test alert through Alertmanager: a mail to mail_to within a minute', code => 'cmd_test', root => 1 },
        { name => 'url',     summary => 'where the dashboards are', code => 'cmd_url', read => 1 },
    );
}

# ---- config ----------------------------------------------------------------------------------

sub _list ($v) { return ref $v eq 'ARRAY' ? @$v : (defined $v && length $v) ? ($v) : () }
sub base_domain ($self) { return lc $self->config->load->{base_domain} }
sub server      ($self) { return bool($self->fcfg->{server}) }
sub retention   ($self) { return $self->fcfg->{retention} // '30d' }
# features.metrics.retention_size: the most disk Prometheus may use for samples, whichever of the two retentions bites first.
# `auto` (the default): half of the filesystem the data directory is on -- or less, when the rest of that filesystem
# (/usr, the logs, Grafana: everything but the data directory) leaves less room once a fifth of the disk is kept free;
# recomputed by every apply, so a metrics node on a small root never fills it (30 days of a fleet's samples do not fit
# an 8 GB root, and half of 8 GB beside 3 GB of other files does not either: gap 39). `none` leaves only the time
# retention; else a size like 4GB.
sub retention_size ($self) { my $v = $self->fcfg->{retention_size}; return (defined $v && !ref $v && length $v) ? lc($v =~ s/\s+//gr) : 'auto' }
sub retention_size_flag ($self) {
    my $v = $self->retention_size;
    return undef if $v eq 'none';
    return uc $v if $v ne 'auto';
    my $a = $self->auto_retention or return undef;
    return $a->{mb} . 'MB';
}
# the auto cap and how it came about: { mb, half_mb, others_mb, size_mb } -- half the filesystem, or what is left for the
# samples after the rest of the filesystem has its room (size - the others' use - a fifth of the size kept free), whichever
# is smaller, never under 256 MB; undef when df says nothing. The others' use is df's used bytes less the TSDB's bytes ON
# DISK (du -B1, not its apparent size): a compressing filesystem holds the TSDB in less than its file sizes add up to, and
# subtracting the apparent size made the rest of the disk look smaller than it is -- the cap stayed at half (the metrics
# node that motivated the rule kept 4096MB where 3547MB was right).
sub auto_retention ($self) {
    my $dir = -d $self->tsdb_dir ? $self->tsdb_dir : (-d '/var/lib/prometheus' ? '/var/lib/prometheus' : '/var/lib');
    my ($rc, $out) = $self->runner->('df', '-B1', '--output=size,used', '--', $dir);
    my ($size, $used) = ($rc == 0 && defined $out) ? ($out =~ /^\s*(\d+)\s+(\d+)\s*$/m) : ();
    return undef unless defined $size && $size >= 1e7;
    my $tsdb = 0;
    if (-d $self->tsdb_dir) { my ($drc, $dout) = $self->runner->('du', '-s', '-B1', '--', $self->tsdb_dir); $tsdb = $1 if $drc == 0 && defined $dout && $dout =~ /^(\d+)/ }
    my $others = $used - $tsdb; $others = 0 if $others < 0;
    my $half = int($size / 2 / 1048576);
    my $room = int(($size - $others - $size * 0.2) / 1048576);
    my $mb = $room < $half ? $room : $half; $mb = 256 if $mb < 256;
    return { mb => $mb, half_mb => $half, others_mb => int($others / 1048576), size_mb => int($size / 1048576) };
}
sub in_container ($self) { return Hearth::Util::in_container() ? 1 : 0 }
# the systemd collector's unit filter (RE2, no $ or % or backslash: systemd's ExecStart would read those): Hearth's own
# units and the units of the features enabled here, the metrics feature's exporters among them
sub systemd_units_re ($self) {
    my %u = map { $_ => 1 } values %UNIT_OF;
    if (my $cli = $self->cli) {
        for my $n (eval { $cli->features->names }) {
            next unless eval { $cli->config->is_enabled($n) };
            my $m = eval { $cli->features->get($n) } or next;
            $u{$_} = 1 for grep { /^[A-Za-z0-9\@:_.-]+$/ } @{ ref $m->{units} eq 'ARRAY' ? $m->{units} : [] };
        }
    }
    return '^(hearth-[a-z0-9-]+[.](service|timer)|' . join('|', map { s/\./[.]/gr } sort grep { !/^hearth-/ } keys %u) . ')';
}
# fleet.metrics: the node every other node lets scrape (one reader for every feature: Hearth::Util::metrics_node)
sub metrics_node ($self) { return Hearth::Util::metrics_node($self->config->load) }
sub fleet_nodes  ($self) { my $f = $self->config->load->{fleet}; return _list(ref $f eq 'HASH' ? $f->{nodes} : undef) }
sub monitor_cfg  ($self) { my $m = $self->config->load->{features}{monitor}; return ref $m eq 'HASH' ? $m : {} }
sub mail_to   ($self) { return $self->fcfg->{mail_to}   // $self->monitor_cfg->{mail_to}   // ('hostmaster@' . $self->base_domain) }
sub mail_from ($self) { return $self->fcfg->{mail_from} // $self->monitor_cfg->{mail_from} // ('hearth@' . $self->base_domain) }
# the mail server: the realm's own, found the way the monitor finds it (the local Postfix on a mail node, else the mail host)
sub smtp ($self) {
    return $self->fcfg->{smtp} if defined $self->fcfg->{smtp};
    require Hearth::Mailer;
    return Hearth::Mailer->for_suite($self->config->load)->where;
}
sub smtp_user ($self) { return $self->fcfg->{smtp_user} }
sub smtp_password_file ($self) { return $self->fcfg->{smtp_password_file} // ($self->secrets_dir . '/metrics-smtp.password') }
sub targets_extra ($self) { return grep { ref $_ eq 'HASH' && defined $_->{job} && ref $_->{targets} eq 'ARRAY' } _list($self->fcfg->{targets_extra}) }
sub probes_extra  ($self) { return grep { !ref && m{^https?://} } _list($self->fcfg->{probes_extra}) }
sub hostname ($self) { my $h = eval { $self->cli->node->hostname } // 'hearth'; return $h =~ /^[A-Za-z0-9.-]+$/ ? $h : 'hearth' }

# the web feature's view of this node: TLS or not, which decides the site's and the probes' scheme
sub web ($self) { my $cli = $self->cli or return undef; return $cli->config->is_enabled('web') ? eval { $cli->module('web') } : undef }
sub site_scheme ($self) { my $w = $self->web; return ($w && $w->tls) ? 'https' : 'http' }
sub site_host   ($self) { return 'metrics.' . $self->base_domain }
sub url ($self) { return $self->site_scheme . '://' . $self->site_host . '/' }
# The Hearth CA, when this node has one (the certificates feature's ca.crt: its own when it signs with it, the
# realm's by import on a node that is itself on Let's Encrypt). The prober and Alertmanager (a TLS mail server) get
# it in a bundle with the system CAs (ca_bundle, below): in a mixed fleet -- or during a roll-over from the
# Hearth CA to Let's Encrypt -- half the sites are on one chain and half on the other, and a prober trusting one
# alone failed the other half. The scrapes themselves never need it: every exporter is read over plain http on
# the fleet plane, the daemons through nginx's /_hearth/metrics/<site>/ on :80.
sub ca_source ($self) {
    my $cli = $self->cli or return undef;
    return undef unless $cli->config->is_enabled('certificates');
    my $c = eval { $cli->module('certificates') } or return undef;
    return -f $c->ca_cert ? $c->ca_cert : undef;
}
# the bundle's text: the system store, then the Hearth CA when there is one; undef when neither is here
sub render_ca_bundle ($self) {
    my @parts;
    push @parts, "# the system CA store (" . $self->system_ca . ")\n" . slurp($self->system_ca) if -f $self->system_ca;
    if (my $ca = $self->ca_source) { push @parts, "# the Hearth CA ($ca): the certificates feature signs the fleet's sites with it\n" . slurp($ca) }
    return undef unless @parts;
    return "$MARK\n# The CAs the prober and Alertmanager trust: a site on the public chain or on the Hearth CA verifies alike.\n" . join('', map { /\n\z/ ? $_ : "$_\n" } @parts);
}

# this node's addresses, and the one the fleet knows it by: the fleet.nodes entry that is ours, else
# fleet.metrics when that is ours, else the first global IPv4 (the loopback only on a box with none)
sub node_ips ($self) {
    return @{ $self->{node_ips} } if $self->{node_ips};
    my ($rc, $out) = $self->runner->('ip', '-4', '-o', 'addr', 'show', 'scope', 'global');
    return () if $rc != 0;
    return map { m{inet (\d+\.\d+\.\d+\.\d+)/} ? $1 : () } split /\n/, $out;
}
sub is_local ($self, $addr) { my $h = $addr =~ s/^[^@]+@//r; return (grep { $_ eq $h } $self->node_ips) ? 1 : 0 }
sub local_address ($self) {
    my ($mine) = grep { $self->is_local($_) } $self->fleet_nodes;
    return $mine =~ s/^[^@]+@//r if defined $mine;
    my $m = $self->metrics_node;
    return $m if defined $m && $self->is_local($m);
    # not listed in fleet.nodes and not the server: the address on the metrics node's network, else the first
    return Hearth::Exporters::own_address($self, $self->node_ips) // '127.0.0.1';
}
sub listen ($self) { return $self->fcfg->{listen} // $self->local_address }

sub check ($self) {
    my (@problems, @notes);
    my $f = $self->fcfg;
    push @problems, "retention '" . $self->retention . "' is not a time span like 30d, 12w or 1y" unless $self->retention =~ /^\d+[smhdwy]$/;
    push @problems, "retention_size '" . $self->retention_size . "' is not auto, none or a size like 4GB" unless $self->retention_size =~ /^(auto|none|\d+(b|kb|mb|gb|tb))$/;
    push @problems, "listen '" . $self->listen . "' is not an IPv4 address" unless valid_ipv4($self->listen);
    push @problems, "targets_extra must be a list of { job, targets: [host:port, ...], labels: {} }" if defined $f->{targets_extra} && grep { !(ref $_ eq 'HASH' && defined $_->{job} && $_->{job} =~ /^[a-z][a-z0-9_-]*$/ && ref $_->{targets} eq 'ARRAY') } _list($f->{targets_extra});
    push @problems, "probes_extra: '$_' is not an http(s) URL" for grep { ref || !m{^https?://} } _list($f->{probes_extra});
    push @notes, 'fleet.metrics is not set: no node scrapes this one yet (enable the server role on one node, or set it)' unless defined $self->metrics_node && length $self->metrics_node;
    if ($self->server) {
        push @problems, "mail_to '" . $self->mail_to . "' is not an address" unless $self->mail_to =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        push @problems, "mail_from '" . $self->mail_from . "' is not an address" unless $self->mail_from =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        push @problems, "smtp '" . $self->smtp . "' is not host:port" unless $self->smtp =~ /^[A-Za-z0-9.-]+:\d+$/;
        push @problems, 'smtp_user is set but ' . $self->smtp_password_file . ' is missing (the password, 0600)' if defined $self->smtp_user && !-f $self->smtp_password_file;
        push @problems, 'server: true needs the web and login features here: the dashboards live at ' . $self->site_host . ' behind the login'
            unless $self->cli && $self->cli->config->is_enabled('web') && $self->cli->config->is_enabled('login');
        push @notes, 'the server role needs about 450 MB RAM for Prometheus, Alertmanager and Grafana on top of the manifests\' numbers' if ($self->cli && $self->cli->node->mem_total_mb // 1e9) < 1024;
        # the auto cap under half the disk: the rest of the filesystem is why (a word, so nobody wonders where the samples went)
        my $auto = $self->retention_size eq 'auto' ? $self->auto_retention : undef;
        push @notes, sprintf('retention_size auto is %s, not half the %s filesystem: the rest of it uses %s (a fifth of the disk stays free)',
                             Hearth::Util::size_text($auto->{mb}), Hearth::Util::size_text($auto->{size_mb}), Hearth::Util::size_text($auto->{others_mb}))
            if $auto && $auto->{mb} < $auto->{half_mb};
        push @problems, "fleet.metrics is " . $self->metrics_node . " but this node is the server (" . $self->local_address . ')' if defined $self->metrics_node && length $self->metrics_node && !$self->is_local($self->metrics_node);
        my @nodes = $self->fleet_nodes;
        push @notes, 'fleet.nodes is not set: only this node is scraped (targets_extra adds others)' unless @nodes;
        my $h = $self->health;
        push @notes, 'Grafana is not installed (it comes from the fleet\'s apt repository, docs/metrics.md): no dashboards' unless $self->grafana_installed;
        for my $svc (qw(prometheus alertmanager blackbox grafana)) {
            next if $svc eq 'grafana' && !$self->grafana_installed;
            next unless $h->{$svc}{active};
            next if $h->{$svc}{up};
            # a daemon that was started seconds ago is still reading its data (Grafana migrates its database on its
            # first start): not yet a problem
            push @{ $h->{$svc}{age} < 90 ? \@notes : \@problems }, "$svc is running but not answering on 127.0.0.1:$PORT{$svc}" . ($h->{$svc}{age} < 90 ? ' (started just now)' : '');
        }
        if ($h->{prometheus}{up}) {
            # a target Prometheus has not scraped yet (health unknown: new in the list) is not down, it is new
            # a target down at its last scrape ONLY is a note: a daemon `hearth apply` restarted answers 502 to the one
            # scrape that met the restart and is up at the next (CI run 53003126039 met it on search's daemon seconds
            # after an apply) -- a blip, when it was up at the two scrapes before and down at no more than one of the last
            # six (blips_live); down at two scrapes in a row, flapping, or never seen up, it is a problem (the review of
            # 2026-12-31, S6); and a target up now that went up and down FLAP_CHANGES times in 15 minutes is a problem too
            my $blips = $self->blips_live;
            for my $t (grep { $_->{health} eq 'down' } $self->targets_live) {
                my $blip = $blips->{ join '|', map { $_ // '' } @$t{qw(job instance app)} };
                push @{ $blip ? \@notes : \@problems }, ($blip ? 'target down at its last scrape only (up at the one before; a restart?): ' : 'target down: ')
                    . "$t->{job} $t->{instance}" . ($t->{app} ? " $t->{app}" : '') . ($t->{host} ? " ($t->{host})" : '') . ($t->{error} ? ": $t->{error}" : '');
            }
            my $flapping = $self->flapping_live;
            for my $t (grep { $_->{health} eq 'up' } $self->targets_live) {
                my $n = $flapping->{ join '|', map { $_ // '' } @$t{qw(job instance app)} } or next;
                push @problems, "target flapping: up and down $n times in 15 minutes: $t->{job} $t->{instance}" . ($t->{app} ? " $t->{app}" : '') . ($t->{host} ? " ($t->{host})" : '') . ' (a crash loop, or a port that answers every other scrape: hearth logs there)';
            }
            my $new = grep { $_->{health} ne 'up' && $_->{health} ne 'down' } $self->targets_live;
            push @notes, "$new target" . ($new == 1 ? '' : 's') . ' waiting for the first scrape' if $new;
            push @problems, 'no alert rules are loaded (hearth metrics reload)' unless $h->{rules};
        }
        push @problems, 'Alertmanager has no mail receiver (hearth metrics reload)' if $h->{alertmanager}{up} && !$h->{receiver};
        my @firing = $self->alerts_live;
        push @notes, scalar(@firing) . ' alert' . (@firing == 1 ? '' : 's') . ' firing (hearth metrics alerts)' if @firing;
        my $st = $self->state;
        for my $node (sort keys %{ $st->{nodes} // {} }) {
            my $n = $st->{nodes}{$node};
            push @notes, "$node did not answer (" . ($n->{error} =~ s/\s+/ /gr) . '); scraping what it said before' if $n->{error} && $n->{asked_at};
            push @notes, "$node has never answered (" . ($n->{error} =~ s/\s+/ /gr) . '): nothing of it is scraped yet' if $n->{error} && !$n->{asked_at};
        }
    }
    else {
        my $h = $self->health;
        push @{ $h->{node}{age} < 60 ? \@notes : \@problems }, 'the node exporter is running but not answering on ' . $self->listen . ":$PORT{node}" if $h->{node}{active} && !$h->{node}{up};
    }
    return { problems => \@problems, notes => \@notes };
}

# ---- what runs here ------------------------------------------------------------------------------

sub server_units ($self) { return @SERVER_UNITS }
sub server_packages ($self) { return @SERVER_PACKAGES }
# the manifest lists the client's unit; the server's are only known from the config. Grafana's only once the package
# is here: it comes from the fleet's own apt repository, and a node without that source runs the rest.
sub units ($self) { return () unless $self->server; return ((grep { $_ ne 'grafana-server.service' || $self->grafana_wanted } @SERVER_UNITS), $REFRESH_TIMER) }
sub grafana_installed ($self) { return $self->{_grafana} //= ($self->cli && $self->cli->node->pkg_installed('grafana')) ? 1 : 0 }
# is grafana installable here? (apt knows a candidate)
sub grafana_available ($self) {
    return $self->{_grafana_avail} //= do { my ($rc, $out) = $self->runner->('apt-cache', 'policy', 'grafana'); ($rc == 0 && $out =~ /^\s*Candidate:\s*(?!\(none\))\S/m) ? 1 : 0 };
}
# installed, or about to be: apply lists the units before prepare() installs the packages, so the unit is wanted as
# soon as apt can provide the package and apply starts it in the same run
sub grafana_wanted ($self) { return ($self->grafana_installed || $self->grafana_available) ? 1 : 0 }

# HTTP on the loopback (HTTP::Tiny; `http` injectable): { success, status, content }
sub http ($self, $method, $url, $body = undef, %o) {
    return $self->{http}->($method, $url, $body) if $self->{http};
    require HTTP::Tiny;
    my $res = HTTP::Tiny->new(timeout => $o{timeout} // 5)->request($method, $url, { (defined $body ? (content => $body, headers => { 'Content-Type' => 'application/json' }) : ()) });
    return { success => ($res->{success} ? 1 : 0), status => $res->{status}, content => $res->{content} // '' };
}
sub _json ($text) { my $j = eval { JSON::PP->new->decode($text // '') }; return ref $j ? $j : undef }
sub prom_api ($self, $path) {
    return $self->{_api}{"prom:$path"} //= do {
        my $r = $self->http('GET', "http://127.0.0.1:$PORT{prometheus}/prometheus/api/v1/$path");
        my $j = $r->{success} ? _json($r->{content}) : undef;
        [ (ref $j eq 'HASH' && ($j->{status} // '') eq 'success') ? $j->{data} : undef ];
    }->[0];
}
sub am_api ($self, $path) {
    return $self->{_api}{"am:$path"} //= do {
        my $r = $self->http('GET', "http://127.0.0.1:$PORT{alertmanager}/alertmanager/api/v2/$path");
        [ $r->{success} ? _json($r->{content}) : undef ];
    }->[0];
}
sub grafana_api ($self, $path) {
    return $self->{_api}{"gf:$path"} //= do {
        my $r = $self->http('GET', "http://127.0.0.1:$PORT{grafana}/$path");
        [ $r->{success} ? _json($r->{content}) : undef ];
    }->[0];
}

# a unit's state and how long it has been active (seconds; a huge number when it is not or unknown)
sub unit_state ($self, $unit) {
    my ($rc, $out) = $self->runner->('systemctl', '--no-ask-password', 'show', '-p', 'ActiveState,ActiveEnterTimestampMonotonic', '--', $unit);
    my %p = map { /^([A-Za-z]+)=(.*)$/ ? ($1 => $2) : () } split /\n/, $out // '';
    my $active = (($rc // 1) == 0 && ($p{ActiveState} // '') eq 'active') ? 1 : 0;
    my $age = 1e9;
    if ($active && ($p{ActiveEnterTimestampMonotonic} // '') =~ /^\d+$/ && $p{ActiveEnterTimestampMonotonic} > 0) {
        my $mono = eval { Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) };
        $age = $mono - $p{ActiveEnterTimestampMonotonic} / 1e6 if defined $mono;
    }
    return { active => $active, age => $age };
}

# the daemons here: running, answering, versions, rules loaded, a receiver configured
sub health ($self) {
    return $self->{_health} //= do {
        my %h;
        if ($self->server) {
            my %unit = (prometheus => 'prometheus.service', alertmanager => 'prometheus-alertmanager.service', blackbox => 'prometheus-blackbox-exporter.service', grafana => 'grafana-server.service');
            for my $svc (sort keys %unit) { $h{$svc} = $self->unit_state($unit{$svc}) }
            my $bi = $self->prom_api('status/buildinfo');
            $h{prometheus}{up} = $bi ? 1 : 0; $h{prometheus}{version} = $bi->{version} if $bi;
            my $st = $self->am_api('status');
            $h{alertmanager}{up} = (ref $st eq 'HASH' && $st->{cluster}) ? 1 : 0;
            $h{alertmanager}{version} = $st->{versionInfo}{version} if ref $st eq 'HASH' && ref $st->{versionInfo} eq 'HASH';
            $h{receiver} = (ref $st eq 'HASH' && ($st->{config}{original} // '') =~ /email_configs/) ? 1 : 0;
            my $bb = $self->http('GET', "http://127.0.0.1:$PORT{blackbox}/metrics");
            $h{blackbox}{up} = $bb->{success} ? 1 : 0;
            my $gf = $self->grafana_api('api/health');
            $h{grafana}{up} = (ref $gf eq 'HASH' && ($gf->{database} // '') eq 'ok') ? 1 : 0;
            $h{grafana}{version} = $gf->{version} if ref $gf eq 'HASH';
            my $rules = $self->prom_api('rules');
            $h{rules} = ref $rules eq 'HASH' ? scalar @{ $rules->{groups} // [] } : 0;
        }
        else {
            $h{node} = $self->unit_state($NODE_UNIT);
            $h{node}{up} = $self->http('GET', 'http://' . $self->listen . ":$PORT{node}/metrics")->{success} ? 1 : 0;
        }
        \%h;
    };
}

# every target Prometheus has, as { job, instance, app, host, feature, health, error }; `app` is a daemon's site name
# (several share one instance, <node>:80: the app tells them apart)
sub targets_live ($self) {
    my $d = $self->prom_api('targets') or return ();
    return map { { job => $_->{labels}{job} // $_->{scrapePool} // '?', instance => $_->{labels}{instance} // '?', app => $_->{labels}{app}, host => $_->{labels}{host}, feature => $_->{labels}{feature},
                   health => $_->{health} // 'unknown', error => ($_->{lastError} // '') =~ s/\s+$//r, last => $_->{lastScrape} } }
           sort { ($a->{labels}{job} // '') cmp ($b->{labels}{job} // '') || ($a->{labels}{instance} // '') cmp ($b->{labels}{instance} // '') } @{ $d->{activeTargets} // [] };
}
# The targets whose last scrape is the only miss: up at the two scrapes before it (every sample in the 35 s that ended 15 s
# ago is 1: scrape_interval 15s with a margin) AND down at no more than one of the last six (95 s: the misses are the
# samples less the ups). Keyed job|instance|app; empty when Prometheus cannot be asked -- every down target is then a
# problem, the safe direction. A crash loop or a port that answers every other scrape never fits: two misses in six, or a
# miss among the two before, and it is a problem (the review of 2026-12-31, S6).
use constant BLIP_QUERY => '(min_over_time(up[35s] offset 15s) == 1) and ((count_over_time(up[95s]) - sum_over_time(up[95s])) <= 1)';
# a target that went up and down this many times in 15 minutes while up now: a problem (two restarts by `hearth apply` are
# four changes and pass; a daemon crash-looping does not)
use constant FLAP_CHANGES => 6;
use constant FLAP_QUERY => 'changes(up[15m]) >= ' . FLAP_CHANGES;
sub _vector ($self, $query) {
    my $q = $query =~ s/([^A-Za-z0-9_.~-])/sprintf('%%%02X', ord $1)/ger;
    my $d = $self->prom_api("query?query=$q");
    my %v;
    for my $r (ref $d eq 'HASH' && ref $d->{result} eq 'ARRAY' ? @{ $d->{result} } : ()) {
        my $l = ref $r->{metric} eq 'HASH' ? $r->{metric} : {};
        $v{ join '|', map { $_ // '' } @$l{qw(job instance app)} } = $r->{value}[1] + 0 if ref $r->{value} eq 'ARRAY' && defined $r->{value}[1] && $r->{value}[1] =~ /^-?\d+(?:\.\d+)?$/;
    }
    return \%v;
}
sub blips_live ($self) { return $self->{_blips} //= do { my $v = $self->_vector(BLIP_QUERY); +{ map { $_ => 1 } grep { $v->{$_} >= 1 } keys %$v } } }
sub flapping_live ($self) { return $self->{_flapping} //= do { my $v = $self->_vector(FLAP_QUERY); +{ map { $_ => $v->{$_} } grep { $v->{$_} >= FLAP_CHANGES } keys %$v } } }
# (the name the 0.142.1 doctor used: the same answer -- the blips)
sub up_recently ($self) { return $self->blips_live }
# the alerts firing now, the Watchdog left out (it fires forever on purpose: its presence means the pipeline lives)
# (not `my $a`: a lexical of that name hides sort's own $a, and the sort block -- run only with two or more alerts to
# order -- then dereferenced the whole list and died, so the doctor and status broke the moment a second alert fired)
sub alerts_live ($self) {
    my $list = $self->am_api('alerts?active=true&silenced=false&inhibited=false');
    return () unless ref $list eq 'ARRAY';
    return map { { name => $_->{labels}{alertname} // '?', severity => $_->{labels}{severity} // '', host => $_->{labels}{host}, instance => $_->{labels}{instance},
                   summary => $_->{annotations}{summary} // '', since => $_->{startsAt} // '' } }
           sort { ($a->{labels}{alertname} // '') cmp ($b->{labels}{alertname} // '') } grep { ($_->{labels}{alertname} // '') ne 'Watchdog' } @$list;
}
sub watchdog_alive ($self) { my $list = $self->am_api('alerts?active=true'); return (ref $list eq 'ARRAY' && grep { ($_->{labels}{alertname} // '') eq 'Watchdog' } @$list) ? 1 : 0 }

# ---- the fleet's view: which node runs what --------------------------------------------------------

sub fleet ($self) { return $self->{fleet} //= do { require Hearth::Fleet; Hearth::Fleet->new(cli => $self->cli, runner => $self->runner) } }
sub state ($self) {
    return $self->{state} //= do {
        my $f = $self->state_file;
        my $j = -f $f ? _json(slurp($f)) : undef;
        ref $j eq 'HASH' ? $j : { nodes => {} };
    };
}
sub _write_state ($self) {
    return if $self->dry_run;
    spew_atomic($self->state_file, JSON::PP->new->canonical->pretty->encode($self->state), 0644);
}

# what this node runs, read here rather than asked through its listener
sub local_view ($self) {
    my $cli = $self->cli;
    my @on = grep { $cli->features->exists($_) } $cli->config->enabled_features;
    my $web = $self->web;
    my %hosts;
    if ($web) { my ($sites) = eval { $web->sites }; $hosts{$_} = 1 for map { @{ $_->{hosts} // [] } } @{ $sites // [] } }
    return { hostname => $self->hostname, hearth => $Hearth::VERSION, features => \@on, hosts => [ sort keys %hosts ], tls => ($web && $web->tls ? 1 : 0), local => 1, asked_at => $self->now };
}
# one node's `hearth status --json`, reduced to what the targets need
sub _reduce ($ans) {
    my %seen = map { $_->{name} => $_ } @{ $ans->{features} // [] };
    my $web = $seen{web};
    return { hostname => $ans->{hostname}, hearth => $ans->{hearth}, features => [ sort map { $_->{name} } grep { $_->{enabled} } @{ $ans->{features} // [] } ],
             hosts => [ sort @{ ($web && $web->{enabled} ? $web->{hosts} : undef) // [] } ], tls => ($seen{certificates} && $seen{certificates}{enabled}) ? 1 : 0 };
}
sub _sig ($n) { return JSON::PP->new->canonical->encode({ features => $n->{features} // [], hosts => $n->{hosts} // [], tls => $n->{tls} ? 1 : 0 }) }

# ask every other node of the fleet; a node that does not answer keeps its last answer. Returns the nodes whose answer changed.
sub ask_nodes ($self) {
    my $st = $self->state;
    my @nodes = grep { !$self->is_local($_) } $self->fleet_nodes;
    my @changed;
    for my $node (@nodes) {
        my $ans = $self->fleet->ask($node, 'status');
        my $old = $st->{nodes}{$node};
        if ($ans->{error}) { $st->{nodes}{$node} = { %{ $old // {} }, error => $ans->{error}, failed_at => $self->now }; next }
        my $new = { %{ _reduce($ans) }, asked_at => $self->now };
        push @changed, $node if !$old || _sig($new) ne _sig($old);
        $st->{nodes}{$node} = $new;
    }
    delete $st->{nodes}{$_} for grep { my $n = $_; !grep { $_ eq $n } @nodes } keys %{ $st->{nodes} };
    $st->{asked_at} = $self->now;
    $self->_write_state;
    return @changed;
}
# every node: this one (fresh) and the others' last answers (an answer that never came has no features: nothing is scraped there yet)
sub view ($self) {
    my %v = ($self->local_address => $self->local_view);
    my $st = $self->state;
    for my $node (keys %{ $st->{nodes} }) { my $n = $st->{nodes}{$node}; $v{ $node =~ s/^[^@]+@//r } = $n if $n->{asked_at} }
    return \%v;
}

# ---- what to scrape: the manifests say how each feature is scraped ---------------------------------
# { job => [ { feature, path, port | via => 'web', site }, ... ] } from every manifest's `metrics:` block
sub jobs ($self) {
    my $f = $self->cli->features;
    my %jobs;
    for my $n ($f->names) {
        my @e = eval { $f->metrics_jobs($n) };          # validated with the manifest: job, path, and port or via web + site
        push @{ $jobs{ $_->{job} } }, { %$_, feature => $n } for @e;
    }
    return \%jobs;
}
sub job_names ($self) { my %j = (%{ $self->jobs }, map { $_->{job} => 1 } $self->targets_extra); return sort keys %j }

# the file_sd groups per job: for every node, every exporter of a feature enabled there, always by the node's
# fleet address. A daemon reached through the web feature (via: web) is <address>:80 with the path nginx serves
# for that site (__metrics_path__, /_hearth/metrics/<site>/) and an `app` label naming it: no name to resolve,
# no TLS to trust, and two nodes serving the same site are two targets (by a name they would be one address).
sub target_groups ($self, $view = undef) {
    $view //= $self->view;
    my $jobs = $self->jobs;
    my %by_job = map { $_ => [] } $self->job_names;
    for my $addr (sort keys %$view) {
        my $n = $view->{$addr};
        my %on = map { $_ => 1 } @{ $n->{features} // [] };
        for my $job (sort keys %$jobs) {
            for my $e (@{ $jobs->{$job} }) {
                next unless $on{ $e->{feature} };
                my %labels = (host => $n->{hostname} // $addr, node => $addr, feature => $e->{feature});
                my $path = $e->{path} // '/metrics';
                my $t;
                if (($e->{via} // '') eq 'web') { $t = "$addr:80"; $labels{app} = $e->{site} }
                else { $t = "$addr:$e->{port}" }
                $labels{__metrics_path__} = $path if $path ne '/metrics';
                push @{ $by_job{$job} }, { targets => [$t], labels => \%labels };
            }
        }
    }
    for my $x ($self->targets_extra) { push @{ $by_job{ $x->{job} } }, { targets => [ map { "$_" } @{ $x->{targets} } ], labels => { extra => 'config', %{ ref $x->{labels} eq 'HASH' ? $x->{labels} : {} } } } }
    return \%by_job;
}
# the prober's list: every site each node serves, over https when the node has TLS, plus probes_extra
sub probe_groups ($self, $view = undef) {
    $view //= $self->view;
    # a removed domain's sites are probed no more (docs/domains.md "Removing"): a node still reporting one -- a hearthd from
    # before, or the minute before it follows -- must not page anybody with PublicVhostDown
    require Hearth::Domains::Source;
    my @gone = Hearth::Domains::Source::gone($self);
    my $kept = sub (@n) { return @gone ? grep { !defined Hearth::Domains::Source::under_any($_, @gone) } @n : @n };
    my @g;
    for my $addr (sort keys %$view) {
        my $n = $view->{$addr};
        my @h = $kept->(@{ $n->{hosts} // [] }) or next;
        my $scheme = $n->{tls} ? 'https' : 'http';
        push @g, { targets => [ map { "$scheme://$_/" } @h ], labels => { host => $n->{hostname} // $addr, node => $addr, ($n->{tls} ? () : (__param_module => 'http_site')) } };
    }
    my @extra = grep { my ($h) = m{^https?://([^/:]+)}; !$h || $kept->($h) } $self->probes_extra;
    push @g, { targets => \@extra, labels => { extra => 'config' } } if @extra;
    return \@g;
}
sub _target_json ($groups) { return JSON::PP->new->canonical->pretty->encode($groups) }

# ---- rendering -----------------------------------------------------------------------------------

sub render_prometheus ($self) {
    my ($dir, $t, $bd) = ($self->prom_dir, $self->targets_dir, $self->base_domain);
    my $jobs = $self->jobs;
    my $y = "$MARK\n# Prometheus for the fleet: 15 s scrapes of every exporter the features declare, the targets from\n# $t/<job>.json (hearth metrics targets), the rules from $dir/rules/.\n";
    $y .= "global:\n  scrape_interval: 15s\n  evaluation_interval: 15s\n  external_labels:\n    fleet: '$bd'\n";
    $y .= "alerting:\n  alertmanagers:\n    - path_prefix: /alertmanager/\n      static_configs:\n        - targets: ['127.0.0.1:$PORT{alertmanager}']\n";
    $y .= "rule_files:\n  - $dir/rules/*.yml\n";
    $y .= "scrape_configs:\n";
    $y .= "  # the server's own daemons\n";
    $y .= "  - job_name: prometheus\n    metrics_path: /prometheus/metrics\n    static_configs: [{ targets: ['127.0.0.1:$PORT{prometheus}'] }]\n";
    $y .= "  - job_name: alertmanager\n    metrics_path: /alertmanager/metrics\n    static_configs: [{ targets: ['127.0.0.1:$PORT{alertmanager}'] }]\n";
    $y .= "  - job_name: blackbox\n    static_configs: [{ targets: ['127.0.0.1:$PORT{blackbox}'] }]\n";
    $y .= "  - job_name: grafana\n    static_configs: [{ targets: ['127.0.0.1:$PORT{grafana}'] }]\n";
    $y .= "  # the fleet: one job per exporter kind, its targets written by hearth\n";
    for my $job ($self->job_names) {
        my @f = sort keys %{ { map { $_->{feature} => 1 } @{ $jobs->{$job} // [] } } };
        my $web = grep { ($_->{via} // '') eq 'web' } @{ $jobs->{$job} // [] };
        $y .= "  - job_name: $job" . (@f ? "    # " . join(', ', @f) : '') . "\n";
        # a daemon's target carries app=<site> so up{} can name it; the daemon labels its own metrics app=<name> too,
        # and without honor_labels Prometheus would keep both as app and exported_app on every sample
        $y .= "    honor_labels: true    # the daemons' own app label stands; the target's names up{}\n" if $web;
        $y .= "    file_sd_configs:\n      - files: ['$t/$job.json']\n        refresh_interval: 30s\n";
        # PowerDNS counts without the _total a counter carries, and Prometheus warns on every rate() over such a name (the
        # dashboards would show the warning): the few the shipped dashboards use get the suffix here
        $y .= "    metric_relabel_configs:\n      - source_labels: [__name__]\n        regex: 'pdns_auth_(backend_queries|udp_queries|tcp_queries|servfail_packets|nxdomain_packets|noerror_packets|packetcache_hit|packetcache_miss|query_cache_hit|query_cache_miss)'\n        target_label: __name__\n        replacement: 'pdns_auth_\${1}_total'\n" if $job eq 'pdns';
    }
    $y .= <<"EOT";
  # every site the fleet serves, probed over https by the blackbox exporter here: up, and the certificate's days left
  - job_name: blackbox-http
    metrics_path: /probe
    params:
      module: [https_site]
    file_sd_configs:
      - files: ['$t/blackbox-http.json']
        refresh_interval: 60s
    relabel_configs:
      - source_labels: [__address__]
        target_label: __param_target
      - source_labels: [__param_target]
        target_label: instance
      - target_label: __address__
        replacement: 127.0.0.1:$PORT{blackbox}
EOT
    return $y;
}

# one receiver, the mail: the realm's own path, the monitor's addresses and wording; the Watchdog goes nowhere
sub render_alertmanager ($self) {
    my ($to, $from, $smtp, $hello) = ($self->mail_to, $self->mail_from, $self->smtp, $self->hostname);
    my $user = $self->smtp_user;
    my $ca = -f $self->ca_bundle ? $self->ca_bundle : undef;
    my $auth = defined $user ? "  smtp_auth_username: '$user'\n  smtp_auth_password_file: '" . $self->smtp_password_file . "'\n  smtp_require_tls: true\n" . ($ca ? "  smtp_tls_config:\n    ca_file: $ca\n" : '')
                             : "  smtp_require_tls: false    # the realm's own mail server on the fleet plane, as the monitor mails: no password, no TLS\n";
    my $tmpl = $self->prom_dir . '/alertmanager.tmpl';
    return <<"EOT";
$MARK
# One receiver: a mail to $to from $from through $smtp, worded like the monitor's
# (the template beside this file). Critical alerts go at once (30 s to collect siblings) and repeat every
# 4 h while they stay; warnings wait 5 min, batch for 10 min, repeat daily. A critical on a host silences
# that host's warnings. The Watchdog fires forever on purpose and goes nowhere: `hearth metrics alerts`
# seeing it is the proof that Prometheus reaches Alertmanager.
global:
  resolve_timeout: 5m
  smtp_smarthost: '$smtp'
  smtp_from: '$from'
  smtp_hello: '$hello'
$auth
templates:
  - '$tmpl'

route:
  receiver: mail
  group_by: ['alertname', 'host']
  group_wait: 30s
  group_interval: 5m
  repeat_interval: 4h
  routes:
    - matchers: ['alertname="Watchdog"']
      receiver: 'null'
    - matchers: ['severity="warning"']
      group_wait: 5m
      group_interval: 10m
      repeat_interval: 24h

inhibit_rules:
  - source_matchers: ['severity="critical"']
    target_matchers: ['severity="warning"']
    equal: ['host']

receivers:
  - name: 'null'
  - name: mail
    email_configs:
      - to: '$to'
        send_resolved: true
        headers:
          Subject: '{{ template "hearth.subject" . }}'
        text: '{{ template "hearth.text" . }}'
        html: ''
EOT
}

# the prober: a site is up when nginx serves the name over TLS -- 2xx, a redirect (to the login), a 401/403
# (behind the login) or a 404 all prove that; no TLS, a bad certificate, a timeout or a 5xx fail the probe.
# http_site is the same for a node without TLS yet (probes_extra over http use it too).
sub render_blackbox ($self) {
    my $ca = -f $self->ca_bundle ? "      tls_config:\n        ca_file: " . $self->ca_bundle . "    # the system CAs and the Hearth CA: a site on either chain verifies\n" : '';
    return <<"EOT";
$MARK
modules:
  https_site:
    prober: http
    timeout: 10s
    http:
      method: GET
      valid_status_codes: [200, 204, 301, 302, 303, 307, 308, 401, 403, 404]
      follow_redirects: false
      fail_if_not_ssl: true
      preferred_ip_protocol: ip4
$ca  http_site:
    prober: http
    timeout: 10s
    http:
      method: GET
      valid_status_codes: [200, 204, 301, 302, 303, 307, 308, 401, 403, 404]
      follow_redirects: false
      preferred_ip_protocol: ip4
EOT
}

# the daemons' flags as unit drop-ins (the packages' /etc/default files stay stock): everything on the loopback,
# the external URLs under the site, the data where the packages keep it
sub render_dropin ($self, $which) {
    my $url = $self->url;
    my $head = "# Managed by hearth (metrics feature) -- do not edit; hearth apply rewrites it. The daemon's flags: the\n# package's /etc/default file is left as it is, this one wins.\n[Service]\n";
    if ($which eq 'node') {
        my @flags = ('--web.listen-address=' . $self->listen . ":$PORT{node}", '--collector.textfile.directory=' . $self->textfile_dir);
        # the systemd collector for Hearth's own units and the enabled features' alone: every unit on the box is five
        # series, and a stock box has hundreds of units nobody here reads
        push @flags, '--collector.systemd', '--collector.systemd.unit-include=' . $self->systemd_units_re;
        # inside a container these collectors read the HYPERVISOR's kernel state through the shared /proc and /sys:
        # every pool, dataset and zvol of the host, its sensors, its RAID -- meaningless for this node and, times
        # the fleet, most of the server's series (a production trio layout: 243k series, 190k of them these)
        push @flags, map { "--no-collector.$_" } qw(zfs diskstats mdadm hwmon thermal_zone edac nvme rapl cpufreq dmi btrfs xfs) if $self->in_container;
        return $head . "ExecStart=\nExecStart=/usr/bin/prometheus-node-exporter @flags\n";
    }
    if ($which eq 'prometheus') {
        my $rs = $self->retention_size_flag;
        return $head . "ExecStart=\nExecStart=/usr/bin/prometheus --config.file=" . $self->prom_dir . "/prometheus.yml --storage.tsdb.path=" . $self->tsdb_dir
             . " --storage.tsdb.retention.time=" . $self->retention . (defined $rs ? " --storage.tsdb.retention.size=$rs" : '')
             . " --web.listen-address=127.0.0.1:$PORT{prometheus} --web.external-url=${url}prometheus/ --web.route-prefix=/prometheus/\n";
    }
    if ($which eq 'alertmanager') {
        return $head . "ExecStart=\nExecStart=/usr/bin/prometheus-alertmanager --config.file=" . $self->prom_dir . "/alertmanager.yml --storage.path=/var/lib/prometheus/alertmanager"
             . " --web.listen-address=127.0.0.1:$PORT{alertmanager} --web.external-url=${url}alertmanager/ --web.route-prefix=/alertmanager/ --cluster.listen-address=\n";
    }
    if ($which eq 'blackbox') {
        # --log.level=warn: the exporter logs every probe step at info (Resolved target address, Making HTTP request, ...) --
        # 128 https names every 15 s was 200k lines an hour on the production metrics node, and rsyslog's copy of the journal
        # rotates weekly, uncapped (gap 38); its own warnings and errors still come through
        return $head . "ExecStart=\nExecStart=/usr/bin/prometheus-blackbox-exporter --config.file=" . $self->prom_dir . "/blackbox.yml --web.listen-address=127.0.0.1:$PORT{blackbox} --log.level=warn\n";
    }
    if ($which eq 'grafana') {
        my $secure = $self->site_scheme eq 'https' ? 'true' : 'false';
        my $dash = $self->share_dir . '/dashboards';
        return <<"EOT";
# Managed by hearth (metrics feature) -- do not edit; hearth apply rewrites it. Grafana's settings as GF_*
# variables (/etc/grafana/grafana.ini stays the stock conffile): the loopback behind nginx at $url
# the signed-in account of the realm from the X-Remote-User header the login's auth_request sets (trusted from
# this box only), everyone who gets that far is a realm admin and so a Grafana admin, no login form of its
# own, nothing phoning home.
[Service]
Environment=GF_SERVER_HTTP_ADDR=127.0.0.1
Environment=GF_SERVER_HTTP_PORT=$PORT{grafana}
Environment=GF_SERVER_ROOT_URL=$url
Environment=GF_SERVER_ENABLE_GZIP=true
Environment=GF_AUTH_PROXY_ENABLED=true
Environment=GF_AUTH_PROXY_HEADER_NAME=X-Remote-User
Environment=GF_AUTH_PROXY_HEADER_PROPERTY=email
Environment=GF_AUTH_PROXY_AUTO_SIGN_UP=true
Environment=GF_AUTH_PROXY_WHITELIST=127.0.0.1
Environment=GF_AUTH_PROXY_SYNC_TTL=60
Environment=GF_AUTH_DISABLE_LOGIN_FORM=true
Environment=GF_AUTH_DISABLE_SIGNOUT_MENU=true
Environment=GF_AUTH_BASIC_ENABLED=false
Environment=GF_AUTH_ANONYMOUS_ENABLED=false
Environment=GF_SECURITY_DISABLE_INITIAL_ADMIN_CREATION=true
Environment=GF_SECURITY_COOKIE_SECURE=$secure
Environment=GF_USERS_AUTO_ASSIGN_ORG_ROLE=Admin
Environment=GF_USERS_ALLOW_SIGN_UP=false
Environment=GF_USERS_ALLOW_ORG_CREATE=false
Environment=GF_ANALYTICS_REPORTING_ENABLED=false
Environment=GF_ANALYTICS_CHECK_FOR_UPDATES=false
Environment=GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES=false
Environment=GF_NEWS_NEWS_FEED_ENABLED=false
Environment=GF_SNAPSHOTS_EXTERNAL_ENABLED=false
Environment=GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH=$dash/fleet-overview.json
Environment=GF_DATABASE_WAL=true
Environment=GF_LOG_MODE=console
EOT
    }
    die "no drop-in '$which'\n";
}

# Grafana's provisioning: the Prometheus data source (its uid is what every shipped dashboard refers to) and
# the dashboards folder, read from the package's directory so an upgrade brings the new ones
sub render_datasource ($self) {
    return <<"EOT";
$MARK
apiVersion: 1
datasources:
  - name: Prometheus
    uid: hearth-prometheus
    type: prometheus
    access: proxy
    url: http://127.0.0.1:$PORT{prometheus}/prometheus
    isDefault: true
    editable: false
    jsonData:
      timeInterval: 15s
      httpMethod: POST
EOT
}
sub render_dashboards_provider ($self) {
    my $dir = $self->share_dir . '/dashboards';
    return <<"EOT";
$MARK
apiVersion: 1
providers:
  - name: hearth
    orgId: 1
    folder: Hearth
    type: file
    disableDeletion: true
    updateIntervalSeconds: 60
    allowUiUpdates: false
    options:
      path: $dir
      foldersFromFilesStructure: false
EOT
}

# the site: Grafana at /, Prometheus and Alertmanager under their prefixes, every path behind the login with
# the admin role (the web feature's auth_request answers 403 to anyone else)
sub http_sites ($self) {
    return () unless $self->server && $self->cli && $self->cli->config->is_enabled('web');
    my $extra = '';
    for my $svc (qw(prometheus alertmanager)) {
        $extra .= <<"EOT";
    location /$svc/ {
        auth_request /_hearth/auth;
        error_page 401 = \@hearth_signin;
        proxy_pass http://127.0.0.1:$PORT{$svc};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
EOT
    }
    # Grafana Live is a WebSocket: the upgrade headers, and the same signed-in account
    $extra .= <<"EOT";
    location /api/live/ {
        auth_request /_hearth/auth;
        error_page 401 = \@hearth_signin;
        auth_request_set \$hearth_email \$upstream_http_x_hearth_email;
        proxy_pass http://127.0.0.1:$PORT{grafana};
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Remote-User \$hearth_email;
        proxy_read_timeout 1h;
    }
EOT
    return ({ name => 'metrics', host => 'metrics', proxy => "http://127.0.0.1:$PORT{grafana}", auth => 1, role => 'admin', extra => $extra });
}
sub tls_names ($self) { return $self->server ? ($self->site_host) : () }

# ---- the files on disk ---------------------------------------------------------------------------

sub dropin_path ($self, $unit) { return $self->systemd_etc . "/$unit.d/hearth-metrics.conf" }

# write a file when it differs; returns 'wrote'/'rewrote' or nothing
sub _put ($self, $path, $text, $mode = 0644, $group = undef) {
    my $old = -f $path ? slurp($path) : undef;
    return () if defined $old && $old eq $text;
    unless ($self->dry_run) {
        make_path($path =~ s{/[^/]+$}{}r);
        spew_atomic($path, $text, $mode);
        if (defined $group && $> == 0) { my $gid = $self->{getgr} ? $self->{getgr}->($group) : (getgrnam($group))[2]; chown 0, $gid, $path if defined $gid }
    }
    return (defined $old ? 'rewrote' : 'wrote') . " $path";
}
sub _rm ($self, $path) {
    return () unless -e $path;
    unlink $path unless $self->dry_run;
    return "removed $path";
}

# the rules shipped with hearthd, copied into place (yours may sit beside them); ours that are no longer shipped go
sub write_rules ($self) {
    my ($src, $dst) = ($self->share_dir . '/rules', $self->rules_dir);
    my @changed;
    my %ours;
    if (opendir my $dh, $src) {
        for my $f (sort grep { /^[a-z][a-z0-9-]*\.yml$/ } readdir $dh) {
            $ours{$f} = 1;
            push @changed, $self->_put("$dst/$f", "$MARK\n" . slurp("$src/$f"));
        }
        closedir $dh;
    }
    if (opendir my $dh, $dst) {
        for my $f (grep { /\.yml$/ && !$ours{$_} } readdir $dh) {
            next unless (eval { slurp("$dst/$f") } // '') =~ /^\Q$MARK\E/;
            push @changed, $self->_rm("$dst/$f");
        }
        closedir $dh;
    }
    return @changed;
}

sub write_targets ($self, $view = undef) {
    $view //= $self->view;
    my @changed;
    my $groups = $self->target_groups($view);
    push @changed, $self->_put($self->targets_dir . "/$_.json", _target_json($groups->{$_})) for sort keys %$groups;
    push @changed, $self->_put($self->targets_dir . '/blackbox-http.json', _target_json($self->probe_groups($view)));
    if (opendir my $dh, $self->targets_dir) {    # a job no manifest declares any more
        my %keep = map { ("$_.json" => 1) } (keys %$groups, 'blackbox-http');
        push @changed, $self->_rm($self->targets_dir . "/$_") for grep { /\.json$/ && !$keep{$_} } readdir $dh;
        closedir $dh;
    }
    return @changed;
}

# every configuration file of the server: what changed, and which daemons must hear about it
sub write_server_files ($self) {
    my (@changed, %touched);
    my $dir = $self->prom_dir;
    # the CA bundle the prober and Alertmanager trust: the system store plus the Hearth CA (ca_source); the old copy of
    # the Hearth CA alone goes
    if (my $bundle = $self->render_ca_bundle) { if (my $c = $self->_put($self->ca_bundle, $bundle)) { push @changed, $c; $touched{blackbox} = $touched{alertmanager} = 1 } }
    elsif (my $c = $self->_rm($self->ca_bundle)) { push @changed, $c; $touched{blackbox} = $touched{alertmanager} = 1 }
    if (my $c = $self->_rm($self->ca_copy)) { push @changed, $c; $touched{blackbox} = $touched{alertmanager} = 1 }
    my %had;
    my $write = sub ($svc, $path, $text, $mode = 0644, $group = undef) {
        $had{$path} = -f $path ? slurp($path) : undef;
        my @c = $self->_put($path, $text, $mode, $group);
        $touched{$svc} = 1 if @c;
        push @changed, @c;
    };
    $write->('prometheus', "$dir/prometheus.yml", $self->render_prometheus);
    my @r = $self->write_rules; $touched{prometheus} = 1 if @r; push @changed, @r;
    push @changed, $self->write_targets;             # file_sd: Prometheus notices by itself
    $write->('alertmanager', "$dir/alertmanager.yml", $self->render_alertmanager);
    $write->('alertmanager', "$dir/alertmanager.tmpl", "{{/* $MARK */}}\n" . slurp($self->share_dir . '/alertmanager.tmpl')) if -f $self->share_dir . '/alertmanager.tmpl';
    $write->('blackbox', "$dir/blackbox.yml", $self->render_blackbox);
    for my $svc (qw(prometheus alertmanager blackbox), ($self->grafana_installed ? 'grafana' : ())) {
        my @c = $self->_put($self->dropin_path($UNIT_OF{$svc}), $self->render_dropin($svc));
        if (@c) { push @changed, @c; $touched{"$svc-unit"} = 1 }
    }
    if ($self->grafana_installed) {        # its files once the package is here (the group grafana exists then)
        $write->('grafana', $self->grafana_etc . '/provisioning/datasources/hearth.yaml', $self->render_datasource, 0640, 'grafana');
        $write->('grafana', $self->grafana_etc . '/provisioning/dashboards/hearth.yaml', $self->render_dashboards_provider, 0640, 'grafana');
    }
    # the checkers the packages ship, when they are here: a rejected file is put back as it was
    if (@changed && !$self->dry_run) {
        for my $chk ([ 'promtool', 'check', 'config', "$dir/prometheus.yml" ], [ 'amtool', 'check-config', "$dir/alertmanager.yml" ]) {
            my ($rc, $out, $err) = $self->runner->(@$chk);
            next if $rc == 0 || $rc == 127;              # 127: not installed (yet)
            for my $p (keys %had) { defined $had{$p} ? spew_atomic($p, $had{$p}, 0644) : unlink $p }
            die "$chk->[0] rejects the new configuration, the previous files were put back: " . errmsg($err || $out) . "\n";
        }
    }
    $self->{touched} = { %{ $self->{touched} // {} }, %touched };
    return @changed;
}

# the server's packages, installed by the module (a manifest lists packages for every role alike)
sub install_server ($self) {
    my ($node, $sd) = ($self->cli->node, $self->cli->systemd);
    my @missing = $node->missing_packages(@SERVER_PACKAGES) or return ();
    return ("the server's packages are missing: @missing (hearth apply installs them)") if $self->opt('no-install');
    my @notes;
    # Grafana comes from the fleet's apt repository (docs/metrics.md), not Debian's: without that source the rest runs and says so
    if ((grep { $_ eq 'grafana' } @missing) && !$self->grafana_available) {
        @missing = grep { $_ ne 'grafana' } @missing;
        push @notes, 'grafana is not available from any apt source here (the fleet\'s repository, docs/metrics.md): no dashboards until it is';
        return @notes unless @missing;
    }
    return (@notes, "would install @missing") if $self->dry_run;
    # the postinst must not start a daemon with its stock config (Prometheus on 0.0.0.0:9090): a runtime mask until
    # hearth's files are in place; apply's unit loop lifts it and starts them afterwards
    my @rt = grep { !$sd->is_masked($_) } @SERVER_UNITS;
    $sd->mask_runtime(@rt) if @rt;
    $node->apt_install(@missing);
    $sd->daemon_reload;
    $sd->unmask_runtime(@rt) if @rt;
    delete $self->{_grafana};
    return (@notes, "installed @missing");
}

sub prepare ($self) {
    my @changed;
    # the textfile directory: the node exporter (user prometheus) reads it, the monitor and the features that
    # drop numbers there write it as members of hearth-metrics (root writes anyway)
    my $dir = $self->textfile_dir;
    unless ($self->{getgr} ? $self->{getgr}->('hearth-metrics') : getgrnam('hearth-metrics')) {
        unless ($self->dry_run) { my ($rc, $out, $err) = $self->runner->('groupadd', '--system', 'hearth-metrics'); die 'groupadd hearth-metrics failed: ' . errmsg($err || $out) . "\n" if $rc != 0 }
        push @changed, 'created group hearth-metrics';
    }
    my $gid = $self->{getgr} ? $self->{getgr}->('hearth-metrics') : (getgrnam('hearth-metrics'))[2];
    unless (-d $dir) {
        unless ($self->dry_run) { make_path($dir); if (defined $gid && $> == 0) { chown 0, $gid, $dir; chmod 02775, $dir } }
        push @changed, "made $dir (group hearth-metrics may write)";
    }
    elsif (defined $gid) {
        # the directory was there before hearth (the node exporter's package, a template): opened to the group now. One that
        # another feature already opened to its own writer's group (bad-ips: root:badips) is left as it is -- root writes the
        # monitor's file anyway, and two features taking turns at the group would change it at every apply
        my $st = $self->{stat} ? $self->{stat}->($dir) : do { my @st = stat $dir; { gid => $st[5], mode => $st[2] & 07777 } };
        if (!($st->{mode} & 0020)) {
            if (!$self->dry_run && $> == 0) { chown 0, $gid, $dir; chmod 02775, $dir }
            push @changed, "opened $dir to group hearth-metrics";
        }
    }
    if (my @c = $self->_put($self->dropin_path($UNIT_OF{node}), $self->render_dropin('node'))) { push @changed, @c; $self->{touched}{'node-unit'} = 1 }
    if ($self->server) {
        push @changed, $self->install_server;
        # the nodes learn whom to let in from fleet.metrics: the server names itself there once
        my ($mn, $ip) = ($self->metrics_node, $self->local_address);
        if (!(defined $mn && length $mn) && valid_ipv4($ip) && $ip !~ /^127\./) {
            $self->config->update_dropin('fleet', sub ($doc) { $doc->{fleet} = {} unless ref $doc->{fleet} eq 'HASH'; $doc->{fleet}{metrics} = $ip }, "# The fleet: hearth fleet status|doctor, the monitor; fleet.metrics is the node that scrapes the others.\n") unless $self->dry_run;
            push @changed, "set fleet.metrics to $ip (the nodes let this node scrape them)";
        }
        push @changed, map { "asked $_: new answers" } $self->ask_nodes if $self->fleet_nodes;
        push @changed, $self->write_server_files;
    }
    if (grep { /-unit$/ } keys %{ $self->{touched} // {} }) { $self->runner->('systemctl', '--no-ask-password', 'daemon-reload') unless $self->dry_run }
    return @changed;
}

# the daemons run: a changed drop-in restarts one, a changed file reloads it (Grafana only knows restart)
sub reconcile ($self) {
    my @changed;
    my $t = delete $self->{touched} // {};
    my %plan;
    for my $svc (qw(node prometheus alertmanager blackbox grafana)) {
        $plan{$svc} = 'restart' if $t->{"$svc-unit"} || ($svc eq 'grafana' && $t->{grafana});
        $plan{$svc} //= 'reload' if $t->{$svc};
    }
    for my $svc (sort keys %plan) {
        my $unit = $UNIT_OF{$svc};
        my ($arc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', $unit);
        next unless $arc == 0;
        unless ($self->dry_run) {
            my ($rc, $out, $err) = $self->runner->('systemctl', '--no-ask-password', $plan{$svc}, '--', $unit);
            die "$plan{$svc} of $unit failed: " . errmsg($err || $out) . "\n" if $rc != 0;
        }
        push @changed, ($plan{$svc} eq 'restart' ? 'restarted' : 'reloaded') . " $unit";
    }
    return @changed;
}

# `hearth forget metrics`: the files hearth wrote; the data stays unless --data
sub forget ($self) {
    my @changed;
    push @changed, $self->_rm($self->dropin_path($_)) for values %UNIT_OF;
    for my $f (qw(prometheus.yml alertmanager.yml alertmanager.tmpl blackbox.yml ca.crt ca-bundle.crt)) { push @changed, $self->_rm($self->prom_dir . "/$f") }
    for my $d ($self->targets_dir, $self->rules_dir) {
        next unless -d $d;
        if (opendir my $dh, $d) { for my $f (grep { !/^\./ } readdir $dh) { push @changed, $self->_rm("$d/$f") if $f =~ /\.json$/ || (eval { slurp("$d/$f") } // '') =~ /^\Q$MARK\E/ } closedir $dh }
        rmdir $d unless $self->dry_run;
    }
    rmdir $self->prom_dir unless $self->dry_run;
    push @changed, $self->_rm($self->grafana_etc . "/provisioning/$_/hearth.yaml") for qw(datasources dashboards);
    push @changed, $self->_rm($self->state_file);
    $self->runner->('systemctl', '--no-ask-password', 'daemon-reload') if @changed && !$self->dry_run;
    return @changed;
}
sub data ($self) {
    return (
        (-d $self->tsdb_dir ? { what => "Prometheus's history (the TSDB)", path => $self->tsdb_dir } : ()),
        (-d $self->grafana_data ? { what => "Grafana's database (users, preferences)", path => $self->grafana_data } : ()),
        (-d $self->textfile_dir ? { what => 'the textfile metrics other features dropped', path => $self->textfile_dir } : ()),
    );
}
# the backup feature: Grafana's sqlite (small); the TSDB is left out on purpose, history is not worth the archive
sub backup_paths ($self) { return $self->server ? ($self->grafana_data) : () }

# ---- status ----------------------------------------------------------------------------------------

sub status_text ($self) {
    if (!$self->server) {
        my $h = $self->health;
        my $mn = $self->metrics_node;
        return ($h->{node}{up} ? 'exporting on ' . $self->listen . ":$PORT{node}" : $h->{node}{active} ? 'node exporter not answering' : 'node exporter not running')
             . (defined $mn && length $mn ? " to $mn" : ' (fleet.metrics unset)');
    }
    my $h = $self->health;
    return 'server: Prometheus not answering' unless $h->{prometheus}{up};
    my @t = $self->targets_live;
    my $up = grep { $_->{health} eq 'up' } @t;
    my @f = $self->alerts_live;
    return sprintf('server: %d/%d targets up%s, keeps %s', $up, scalar @t, (@f ? ', ' . scalar(@f) . ' alert' . (@f == 1 ? '' : 's') . ' firing' : ''), $self->retention);
}
# for `hearth status --json` (the fleet's view): the role, and what fires
sub status_extra ($self) {
    return { role => ($self->server ? 'server' : 'client'), ($self->server ? (alerts_firing => scalar(() = $self->alerts_live), url => $self->url) : ()) };
}
sub tsdb_mb ($self) {
    my ($rc, $out) = $self->runner->('du', '-sm', '--', $self->tsdb_dir);
    return ($rc == 0 && $out =~ /^(\d+)/) ? $1 + 0 : undef;
}

sub cmd_status ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth metrics status [--json]\n" if @args;
    my $h = $self->health;
    my $mn = $self->metrics_node;
    if (!$self->server) {
        my $data = { role => 'client', listen => $self->listen . ":$PORT{node}", up => $h->{node}{up}, metrics_node => $mn, textfile_dir => $self->textfile_dir };
        if ($self->opt('json')) { $self->json($data); return $h->{node}{up} ? 0 : 1 }
        $self->say('metrics: client -- ' . $self->status_text, '  textfile metrics: ' . $self->textfile_dir, '  metrics node:     ' . (defined $mn && length $mn ? $mn : 'not set (fleet.metrics)'));
        return $h->{node}{up} ? 0 : 1;
    }
    my @t = $self->targets_live;
    my @alerts = $self->alerts_live;
    my %job;
    for (@t) { $job{ $_->{job} }{total}++; $job{ $_->{job} }{up}++ if $_->{health} eq 'up' }
    my $data = { role => 'server', url => $self->url, retention => $self->retention, tsdb_mb => $self->tsdb_mb, services => $h, rules => $h->{rules}, receiver => $h->{receiver},
                 watchdog => $self->watchdog_alive, jobs => \%job, targets => \@t, alerts => \@alerts, mail_to => $self->mail_to, smtp => $self->smtp, nodes_asked_at => $self->state->{asked_at} };
    my $bad = (grep { $_->{health} eq 'down' } @t) || grep { !$h->{$_}{up} } (qw(prometheus alertmanager blackbox), ($self->grafana_installed ? 'grafana' : ()));
    if ($self->opt('json')) { $self->json($data); return $bad ? 1 : 0 }
    $self->say('metrics: server at ' . $self->url);
    for my $svc (qw(prometheus alertmanager blackbox grafana)) {
        $self->say(sprintf('  %-13s %s', "$svc:", $h->{$svc}{up} ? 'answering' . ($h->{$svc}{version} ? " ($h->{$svc}{version})" : '') : $h->{$svc}{active} ? 'running, not answering' : ($svc eq 'grafana' && !$self->grafana_installed) ? 'not installed (the fleet\'s apt repository has it)' : 'not running'));
    }
    $self->say('  retention:    ' . $self->retention . (defined $data->{tsdb_mb} ? ", $data->{tsdb_mb} MB on disk" : ''));
    $self->say('  alerts to:    ' . $self->mail_to . ' through ' . $self->smtp . ($h->{receiver} ? '' : ' (NOT configured in Alertmanager)'));
    $self->say('  rules:        ' . ($h->{rules} ? "$h->{rules} groups loaded" : 'none loaded') . ($data->{watchdog} ? ', the Watchdog reaches Alertmanager' : ', no Watchdog seen at Alertmanager'));
    if (%job) {
        $self->say('  targets:');
        $self->say(sprintf('    %-16s %d/%d up', $_, $job{$_}{up} // 0, $job{$_}{total})) for sort keys %job;
        $self->say("    down: $_->{job} $_->{instance}" . ($_->{app} ? " $_->{app}" : '') . ($_->{error} ? " -- $_->{error}" : '')) for grep { $_->{health} eq 'down' } @t;
        my $new = grep { $_->{health} ne 'up' && $_->{health} ne 'down' } @t;
        $self->say("    $new waiting for the first scrape") if $new;
    }
    else { $self->say('  targets:      none yet' . ($h->{prometheus}{up} ? '' : ' (Prometheus is not answering)')) }
    $self->say('  alerts:       ' . (@alerts ? scalar(@alerts) . ' firing (hearth metrics alerts)' : 'none firing'));
    return $bad ? 1 : 0;
}

# --refresh asks the nodes and rewrites the target files (what the timer runs with --quiet)
sub cmd_targets ($self, @args) {
    my $o = $self->getopts(\@args, 'refresh', 'quiet');
    die "usage: hearth metrics targets [--refresh] [--json]\n" if @args;
    if ($o->{refresh}) {
        $self->cli->need_root('metrics targets --refresh');
        die "this node is not the metrics server (features.metrics.server)\n" unless $self->server;
        my @asked = $self->fleet_nodes ? $self->ask_nodes : ();
        my @w = $self->write_targets;
        return 0 if $o->{quiet} && !@w;
        $self->say(@asked ? 'new answers from ' . join(', ', @asked) : $self->fleet_nodes ? 'the nodes say what they said before' : 'no fleet.nodes: this node only');
        my $st = $self->state;
        $self->say("  $_ did not answer: " . ($st->{nodes}{$_}{error} =~ s/\s+/ /gr) . ($st->{nodes}{$_}{asked_at} ? ' (scraping what it said before)' : ' (nothing of it is scraped yet)')) for grep { $st->{nodes}{$_}{error} } sort keys %{ $st->{nodes} };
        $self->say("  $_") for @w;
    }
    my $groups = $self->target_groups;
    my %live = map { (_tkey($_->{job}, $_->{instance}, $_->{app}) => $_) } $self->targets_live;
    my @rows;
    for my $job (sort keys %$groups) {
        for my $g (@{ $groups->{$job} }) {
            my ($app, $path) = @{ $g->{labels} }{qw(app __metrics_path__)};
            for my $t (@{ $g->{targets} }) {
                my $l = $live{ _tkey($job, $t, $app) };
                # shown as what is fetched: the address, and the path when it is not the plain /metrics
                push @rows, { job => $job, target => $t . ($path // ''), instance => $t, (defined $app ? (app => $app) : ()), (defined $path ? (path => $path) : ()),
                              host => $g->{labels}{host} // '', feature => $g->{labels}{feature} // ($g->{labels}{extra} ? 'config' : ''),
                              state => !$self->server ? '' : $l ? _state($l) : 'not scraped yet' };
            }
        }
    }
    for my $g (@{ $self->probe_groups }) { push @rows, map { my $l = $live{ _tkey('blackbox-http', $_) }; +{ job => 'blackbox-http', target => $_, instance => $_, host => $g->{labels}{host} // '', feature => 'probe', state => !$self->server ? '' : $l ? _state($l) : 'not scraped yet' } } @{ $g->{targets} } }
    if ($self->opt('json')) { $self->json({ targets => \@rows, files => $self->targets_dir, asked_at => $self->state->{asked_at} }); return 0 }
    return $self->say('no targets: no node of the fleet has a feature with an exporter yet') // 0 unless @rows;
    $self->say(table([ 'JOB', 'TARGET', 'HOST', 'FEATURE', 'STATE' ], map { [ @$_{qw(job target host feature state)} ] } @rows));
    $self->say('files: ' . $self->targets_dir . '/<job>.json' . ($self->server ? '' : ' (this node is not the server: what the server would write for the fleet it sees)'));
    return (grep { $_->{state} =~ /^DOWN/ } @rows) ? 1 : 0;
}

# what tells one target from another: job and instance -- and the app, since the daemons of one node share an instance (<node>:80)
sub _tkey ($job, $instance, $app = undef) { return "$job $instance " . ($app // '') }
# a target's state for people: up, DOWN with Prometheus's reason, or new in the list and not scraped yet (health unknown)
sub _state ($l) { return $l->{health} eq 'up' ? 'up' : $l->{health} eq 'down' ? 'DOWN' . ($l->{error} ? ": $l->{error}" : '') : 'waiting for the first scrape' }

sub cmd_alerts ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth metrics alerts [--json]\n" if @args;
    die "this node is not the metrics server (features.metrics.server); the alerts are at " . ($self->metrics_node // 'the metrics node') . "\n" unless $self->server;
    my @a = $self->alerts_live;
    my $h = $self->health;
    if ($self->opt('json')) { $self->json({ alerts => \@a, alertmanager_up => $h->{alertmanager}{up}, watchdog => $self->watchdog_alive }); return @a ? 1 : 0 }
    return $self->say('Alertmanager is not answering on 127.0.0.1:' . $PORT{alertmanager}) // 1 unless $h->{alertmanager}{up};
    if (!@a) { $self->say('no alerts firing' . ($self->watchdog_alive ? ' (the Watchdog is: the pipeline lives)' : '; and no Watchdog: Prometheus is not reaching Alertmanager')); return 0 }
    $self->say(table([ 'ALERT', 'SEVERITY', 'WHERE', 'SINCE', 'SUMMARY' ], map { [ $_->{name}, $_->{severity}, $_->{host} // $_->{instance} // '', substr($_->{since}, 0, 16) =~ s/T/ /r, $_->{summary} ] } @a));
    return 1;
}

sub cmd_reload ($self, @args) {
    die "usage: hearth metrics reload\n" if @args;
    die "this node is not the metrics server (features.metrics.server)\n" unless $self->server;
    my @w = $self->write_server_files;
    # a flag change is apply's (a restart); reload only has the daemons re-read their files
    my @flags = map { $UNIT_OF{$_} } sort grep { delete $self->{touched}{"$_-unit"} } keys %UNIT_OF;
    push @w, $self->reconcile, map { "$_ needs a restart for its new flags (hearth apply)" } @flags;
    $self->say(@w ? @w : 'nothing to change; Prometheus, Alertmanager and the prober have the current configuration');
    return 0;
}

# a test alert into Alertmanager: the mail receiver gets it after group_wait, and "resolved" five minutes later
sub cmd_test ($self, @args) {
    die "usage: hearth metrics test\n" if @args;
    die "this node is not the metrics server (features.metrics.server)\n" unless $self->server;
    my $host = $self->hostname;
    my $ends = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($self->now + 300));
    my $body = JSON::PP->new->canonical->encode([ { labels => { alertname => 'HearthTestAlert', severity => 'info', host => $host },
                                                    annotations => { summary => "a test alert from hearth metrics test on $host", description => 'Alerts reach you. It resolves itself in five minutes.' },
                                                    endsAt => $ends } ]);
    my $r = $self->http('POST', "http://127.0.0.1:$PORT{alertmanager}/alertmanager/api/v2/alerts", $body);
    die "Alertmanager did not take the alert (HTTP $r->{status}): " . errmsg($r->{content}) . "\n" unless $r->{success};
    $self->say('sent HearthTestAlert to Alertmanager: a mail to ' . $self->mail_to . ' through ' . $self->smtp . ' within a minute, "resolved" five minutes later');
    return 0;
}

sub cmd_url ($self, @args) {
    die "usage: hearth metrics url\n" if @args;
    my $mn = $self->metrics_node;
    return $self->say('this node is not the metrics server' . (defined $mn && length $mn ? "; the dashboards are on $mn (metrics." . $self->base_domain . ')' : '')) // 0 unless $self->server;
    $self->say($self->url, $self->url . 'prometheus/', $self->url . 'alertmanager/');
    return 0;
}

1;
