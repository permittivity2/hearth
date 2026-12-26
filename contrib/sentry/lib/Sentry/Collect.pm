package Sentry::Collect;
# One collection of one suite: the fixed command table run over ssh (BatchMode, never interactive), every answer
# written as JSON into the run directory, errors recorded instead of thrown. The only variable parts of any
# command are ssh targets validated by Sentry::Suites and the constant PromQL list below -- nothing a node
# answered is ever interpolated into a later command.
use v5.36;
use JSON::PP ();
use File::Path qw(make_path);
use File::Temp qw(tempfile);
use Time::HiRes ();
use POSIX qw(strftime);

my $JSON = JSON::PP->new->utf8->canonical->pretty;

# the read verbs the collector may run, by name; `hearth --json` puts the flag before the verb
our %VERB = (
    fleet_security => 'sudo hearth --json fleet security',
    fleet_doctor   => 'sudo hearth --json fleet doctor',
    fleet_overview => 'sudo hearth --json fleet overview',
    fleet_nodes    => 'sudo hearth --json fleet nodes',
    node_facts     => 'sudo hearth --json security facts',
    alerts         => 'sudo hearth --json metrics alerts',
    audit          => 'sudo hearth --json account audit --since 30h --last 5000',   # a day and a bit, exactly (hearthd 0.109.0+)
    accounts       => 'sudo hearth --json account list --all',
    badips_status  => 'sudo hearth --json badips status',
    badips_list    => 'sudo hearth badips list',
    zones          => 'sudo hearth --json dns zones',
);
# verbs whose exit 1 carries a meaning, not a failure (alerts firing; a node that did not answer)
my %EXIT1_OK = map { $_ => 1 } qw(fleet_security fleet_doctor alerts);

# the PromQL list, asked of the metrics node's own Prometheus; `diff` marks the queries whose rows should be none
# (a row is a finding and is diffed by its labels); the others are counts for the summary only. No single quotes:
# the query travels inside them.
our @PROM = (
    { name => 'targets_down',        diff => 1, q => 'up == 0' },
    { name => 'doctor_problems',     diff => 1, q => 'hearth_doctor_problems > 0' },
    { name => 'security_updates',    diff => 0, q => 'hearth_fleet_node_security_updates > 0' },
    { name => 'reboot_required',     diff => 1, q => 'hearth_fleet_node_reboot_required > 0' },
    { name => 'fleet_node_down',     diff => 1, q => 'hearth_fleet_node_up == 0' },
    { name => 'api_refused_24h',     diff => 0, q => 'sum by (instance) (increase(hearth_api_refused_total[24h])) > 0' },
    { name => 'api_throttled_24h',   diff => 0, q => 'sum by (instance) (increase(hearth_api_signin_throttled_total[24h])) > 0' },
    { name => 'http_errors_24h',     diff => 0, q => 'sum by (app, status) (increase(hearth_http_requests_total{status=~"4..|5.."}[24h])) > 0' },
    { name => 'cert_days_lt_21',     diff => 1, q => 'hearth_cert_days_left < 21' },
    { name => 'backup_age_gt_36h',   diff => 1, q => 'hearth_backup_age_seconds > 129600' },
    { name => 'probe_failed',        diff => 1, q => 'probe_success == 0' },
    { name => 'probe_cert_lt_21d',   diff => 1, q => '(probe_ssl_earliest_cert_expiry - time()) / 86400 < 21' },
    { name => 'badips_blocked',      diff => 0, q => 'badips_blocked_addresses' },
    { name => 'badips_detections_24h', diff => 0, q => 'sum by (instance, rule) (increase(badips_detections_by_rule_total[24h])) > 0' },
    { name => 'badips_db_down',      diff => 1, q => 'badips_database_up == 0' },
);

sub new ($class, %o) {
    my $self = bless {
        cfg => $o{cfg}, suite => $o{suite}, run_dir => $o{run_dir},
        transport  => $o{transport} // $o{suite}{transport},
        fake_facts => $o{fake_facts},
        no_fleet   => $o{no_fleet} // 0,
        timeout    => $o{timeout} // 150,
        log        => $o{log} // sub ($m) { say STDERR strftime('%H:%M:%S', localtime) . " $m" },
        runner     => $o{runner},          # tests: sub (\@argv, $timeout) -> {out, err, exit}
        errors => [], timings => {},
    }, $class;
    make_path("$self->{run_dir}/nodes", { mode => 0700 });
    return $self;
}

sub errors ($self) { return @{ $self->{errors} } }
sub error ($self, $step, $why, %more) {
    push @{ $self->{errors} }, { step => $step, why => $why, %more };
    $self->{log}->("ERROR $step: $why");
    return;
}

# ---- running things ----------------------------------------------------------------------------
sub ssh_argv ($target, $remote) { return ('ssh', '-n', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '--', $target, $remote) }

# $stdin: text handed to the command on its standard input (the outside-in scripts travel this way, `ssh host sh -s`);
# without it the child reads /dev/null
sub run_argv ($self, $argv, $timeout = undef, $stdin = undef) {
    $timeout //= $self->{timeout};
    return $self->{runner}->($argv, $timeout, $stdin) if $self->{runner};
    my ($efh, undef) = tempfile(UNLINK => 1);
    my $ifh;
    if (defined $stdin) { ($ifh, undef) = tempfile(UNLINK => 1); print {$ifh} $stdin; seek $ifh, 0, 0 }
    my $t0 = Time::HiRes::time();
    my $pid = open(my $ofh, '-|') // die "fork: $!\n";
    if (!$pid) {
        open STDERR, '>&', $efh or exit 126;
        if ($ifh) { open STDIN, '<&', $ifh or exit 126 } else { open STDIN, '<', '/dev/null' or exit 126 }
        exec 'timeout', '--kill-after=10', $timeout, @$argv;
        exit 127;
    }
    my $out = do { local $/; <$ofh> } // '';
    close $ofh;
    my $exit = $? >> 8;
    seek $efh, 0, 0;
    my $err = do { local $/; <$efh> } // '';
    return { out => $out, err => $err, exit => $exit, timed_out => $exit == 124 ? 1 : 0, seconds => sprintf('%.1f', Time::HiRes::time() - $t0) };
}

# a verb on a node: the JSON parsed, the raw kept beside it when it is not JSON
sub verb ($self, $target, $verb, $file, %o) {
    my $cmd = $VERB{$verb} or die "sentry: no such verb '$verb'\n";
    my $r = $self->run_argv([ ssh_argv($target, $cmd) ], $o{timeout});
    $self->{timings}{$file} = $r->{seconds};
    if ($r->{timed_out}) { return $self->error($file, "timed out after " . ($o{timeout} // $self->{timeout}) . " s running '$cmd' on $target") }
    if ($r->{exit} && !($r->{exit} == 1 && $EXIT1_OK{$verb})) {
        return $self->error($file, "'$cmd' on $target exited $r->{exit}", stderr => _head($r->{err}));
    }
    return $r->{out} unless $o{json} // 1;
    my $data = eval { JSON::PP->new->utf8->decode($r->{out}) };
    if (!defined $data) {
        $self->write_raw("$file.raw", $r->{out});
        return $self->error($file, "'$cmd' on $target did not answer JSON (exit $r->{exit})", stderr => _head($r->{err}));
    }
    $self->error($file, "'$cmd' on $target exited 1 (" . ($verb eq 'alerts' ? 'alerts are firing' : 'a node did not answer') . ")", severity => 'note') if $r->{exit} == 1 && $verb ne 'alerts';
    return $data;
}
sub _head ($s) { return join "\n", grep { length } (split /\n/, $s // '')[0 .. 4] }

# ---- files -------------------------------------------------------------------------------------
sub write_json ($self, $name, $data) {
    my $path = "$self->{run_dir}/$name";
    open my $fh, '>', "$path.tmp" or die "$path: $!\n";
    print {$fh} $JSON->encode($data);
    close $fh;
    chmod 0600, "$path.tmp";
    rename "$path.tmp", $path or die "$path: $!\n";
    return $path;
}
sub write_raw ($self, $name, $text) {
    my $path = "$self->{run_dir}/$name";
    open my $fh, '>', $path or die "$path: $!\n";
    print {$fh} $text;
    close $fh;
    chmod 0600, $path;
    return $path;
}
sub read_json ($path) {
    open my $fh, '<', $path or return undef;
    my $t = do { local $/; <$fh> };
    return eval { JSON::PP->new->utf8->decode($t) };
}

# ---- the fleet half: every node's security facts -----------------------------------------------
# normalised to nodes/<hostname>.json whatever the transport answered: the fleet verb's list (one entry per node,
# the facts inline or under `facts`, `error` for a node that did not answer), a hash keyed by address, or the
# facts document itself (ssh-each, the fixtures)
sub facts_entries ($doc) {
    my @e;
    if (ref $doc eq 'ARRAY') { @e = @$doc }
    elsif (ref $doc eq 'HASH' && ref $doc->{nodes} eq 'ARRAY') { @e = @{ $doc->{nodes} } }
    elsif (ref $doc eq 'HASH' && ref $doc->{nodes} eq 'HASH') { @e = map { { node => $_, %{ ref $doc->{nodes}{$_} eq 'HASH' ? $doc->{nodes}{$_} : { error => 'not a document' } } } } sort keys %{ $doc->{nodes} } }
    elsif (ref $doc eq 'HASH') { @e = ($doc) }
    my @out;
    for my $e (@e) {
        next unless ref $e eq 'HASH';
        my $facts = ref $e->{facts} eq 'HASH' ? { %{ $e->{facts} } } : { %$e };
        $facts->{address} //= $e->{node} if ref $e->{facts} eq "HASH" && defined $e->{node};   # the fleet entry names the address; the document's node is a name
        $facts->{node}     //= $e->{node} // $e->{address};
        $facts->{hostname} //= $e->{hostname} // ($e->{name} // '') =~ s/\..*//r || undef;
        $facts->{error}    //= $e->{error} if defined $e->{error};
        push @out, $facts;
    }
    return @out;
}
sub host_of ($facts, $fallback) {
    my $h = $facts->{hostname} // $facts->{node} // $fallback // 'unknown';
    $h =~ s/^[^@]*@//;                      # an ssh target as the fallback: the user part goes
    $h =~ s/[^A-Za-z0-9._-]/_/g;
    return $h;
}

sub collect_fleet ($self) {
    my ($s, $t) = ($self->{suite}, $self->{transport});
    my %nodes;
    if (my $dir = $self->{fake_facts}) {
        for my $f (sort glob("$dir/*.json")) {
            my ($base) = $f =~ m{([^/]+)\.json$};
            if ($base =~ /^fleet-(doctor|overview|nodes)$/) { my $d = read_json($f); $self->write_json("fleet-$1.json", $d) if $d; next }
            my $d = read_json($f) or do { $self->error("nodes/$base", "fixture $f is not JSON"); next };
            for my $facts (facts_entries($d)) { $nodes{ host_of($facts, $base) } = $facts }
        }
        $self->write_json('fleet-security.json', { transport => 'fake-facts', from => $dir, nodes => [ map { { hostname => $_, node => $nodes{$_}{node} } } sort keys %nodes ] });
    }
    elsif ($t eq 'fleet' && !$self->{no_fleet}) {
        my $doc = $self->verb($s->{master}, 'fleet_security', 'fleet-security.json', timeout => 300);
        if ($doc) {
            $self->write_json('fleet-security.json', $doc);
            for my $facts (facts_entries($doc)) {
                my $h = host_of($facts, undef);
                $self->error("nodes/$h", "did not answer: $facts->{error}") if defined $facts->{error} && length $facts->{error};
                $nodes{$h} = $facts;
            }
        }
    }
    elsif ($t eq 'ssh-each') {
        for my $target (@{ $s->{nodes} }) {
            my $h = host_of({}, $target);
            my $d = $self->verb($target, 'node_facts', "nodes/$h", timeout => 180) or next;
            my ($facts) = facts_entries($d);
            $nodes{ host_of($facts, $target) } = $facts;
        }
        $self->write_json('fleet-security.json', { transport => 'ssh-each', nodes => [ map { { hostname => $_, node => $nodes{$_}{node} } } sort keys %nodes ] });
    }
    $self->write_json("nodes/$_.json", $nodes{$_}) for sort keys %nodes;
    $self->{nodes} = \%nodes;
    # the fleet's own view, from the master (or none without one); --no-fleet skips the security verb above only
    if ($s->{master} && !$self->{fake_facts}) {
        for my $v (qw(fleet_doctor fleet_overview fleet_nodes)) {
            my $d = $self->verb($s->{master}, $v, ($v =~ s/_/-/r) . '.json', timeout => 180) or next;
            $self->write_json(($v =~ s/_/-/r) . '.json', $d);
        }
    }
    return \%nodes;
}

# ---- the other sources -------------------------------------------------------------------------
sub collect_metrics ($self) {
    my $s = $self->{suite};
    my $target = $s->{metrics_node} or return;
    if (my $d = $self->verb($target, 'alerts', 'alerts.json')) { $self->write_json('alerts.json', $d) }
    my %prom;
    for my $p (@PROM) {
        die "sentry: PromQL '$p->{name}' holds a quote" if $p->{q} =~ /'/;
        my $cmd = "curl -sG --max-time 20 http://127.0.0.1:9090/prometheus/api/v1/query --data-urlencode 'query=$p->{q}'";
        my $r = $self->run_argv([ ssh_argv($target, $cmd) ], 60);
        my $d = $r->{exit} ? undef : eval { JSON::PP->new->utf8->decode($r->{out}) };
        if (!$d || ($d->{status} // '') ne 'success') { $self->error("prom.$p->{name}", "Prometheus on $target did not answer (" . ($d ? $d->{error} // $d->{status} : "exit $r->{exit}") . ")"); next }
        $prom{ $p->{name} } = { query => $p->{q}, diff => $p->{diff}, rows => [ map { { labels => $_->{metric}, value => $_->{value}[1] } } @{ $d->{data}{result} // [] } ] };
    }
    $self->write_json('prom.json', \%prom);
}
sub collect_identity ($self) {
    my $s = $self->{suite};
    my $target = $s->{identity_node} or return;
    if (my $d = $self->verb($target, 'audit', 'audit.json')) { $self->write_json('audit.json', $d) }
    if (my $d = $self->verb($target, 'accounts', 'accounts.json')) { $self->write_json('accounts.json', $d) }
}
sub collect_badips ($self) {
    my $s = $self->{suite};
    my $target = $s->{badips_node} or return;
    my $status = $self->verb($target, 'badips_status', 'badips.json');
    my $text = $self->verb($target, 'badips_list', 'badips.txt', json => 0);
    $self->write_raw('badips.txt', $text) if defined $text;
    my @bans = defined $text ? parse_badips_list($text) : ();
    $self->write_json('badips.json', { status => $status, bans => \@bans, bans_count => scalar @bans }) if $status || defined $text;
}
# `hearth badips list`: ADDRESS  LAST SEEN  BANNED UNTIL  REPORTED BY / RULE
sub parse_badips_list ($text) {
    my @rows;
    for my $l (split /\n/, $text) {
        next if $l =~ /^\s*ADDRESS\b/ || $l !~ /\S/;
        my ($addr, $seen, $until, $rest) = $l =~ /^(\S+)\s+(\S+ \S+)\s+(\S+ \S+)\s+(.*)$/ or next;
        my ($by, $rule) = split m{\s*/\s*}, $rest, 2;
        push @rows, { address => $addr, last_seen => $seen, until => $until, reported_by => [ split /,/, $by // '' ], rule => $rule // '' };
    }
    return @rows;
}
sub collect_dns ($self) {
    my $s = $self->{suite};
    my $target = $s->{dns_node} or return;
    if (my $d = $self->verb($target, 'zones', 'zones.json')) { $self->write_json('zones.json', $d) }
}

# ---- what the analyst needs to know about the suite --------------------------------------------
sub suite_json ($self) {
    my ($s, $cfg) = ($self->{suite}, $self->{cfg});
    my $overview = read_json("$self->{run_dir}/fleet-overview.json");
    my $fnodes   = read_json("$self->{run_dir}/fleet-nodes.json");
    my $accounts = read_json("$self->{run_dir}/accounts.json");
    my %roster;
    for my $n (@{ ref $overview eq 'HASH' ? $overview->{nodes} // [] : [] }) {
        next unless ref $n eq 'HASH';
        my $h = host_of({ hostname => $n->{hostname} }, $n->{node});
        $roster{$h} = { hostname => $h, node => $n->{node}, hearthd => $n->{hearthd}, reachable => $n->{reachable},
            features => [ sort grep { ($n->{features}{$_}{state} // 'off') ne 'off' } keys %{ $n->{features} // {} } ],
            vips => [ map { "$_->{feature}:$_->{address}" . ($_->{held} ? ' (held)' : '') } @{ $n->{vips} // [] } ] };
    }
    for my $n (@{ ref $fnodes eq 'ARRAY' ? $fnodes : [] }) {
        my $h = host_of({ hostname => ($n->{name} // '') =~ s/\..*//r || undef }, $n->{node});
        $roster{$h} //= { hostname => $h, node => $n->{node}, hearthd => $n->{hearthd} };
        $roster{$h}{answering} = $n->{answering};
    }
    for my $h (sort keys %{ $self->{nodes} // {} }) {
        $roster{$h} //= { hostname => $h, node => $self->{nodes}{$h}{address} // $self->{nodes}{$h}{node} };
        $roster{$h}{facts} = 1;
        $roster{$h}{hearthd} //= $self->{nodes}{$h}{hearthd};
    }
    my %planes;
    for my $r (values %roster) { next unless ($r->{node} // '') =~ /^(\d+\.\d+\.\d+)\.\d+$/; $planes{"$1.0/24"}++ }
    my @admins = map { $_->{email} } grep { ref $_ eq 'HASH' && ($_->{roles} // '') =~ /\badmin\b/ } @{ ref $accounts eq 'ARRAY' ? $accounts : [] };
    return {
        suite => $s->{name}, base_domain => $s->{base_domain}, collected_at => strftime('%Y-%m-%dT%H:%M:%S%z', localtime),
        transport => $self->{transport}, nodes_expected => $s->{nodes_expected}, nodes_collected => scalar keys %{ $self->{nodes} // {} },
        edges => $s->{edges}, sites => [ Sentry::Suites::site_fqdns($s) ], zones => $s->{zones},
        expected_public_tcp => $s->{expected_public_tcp}, expected_public_udp => $s->{expected_public_udp},
        filtered_expected => $s->{filtered_expected}, extra_probe_ports => $s->{extra_probe_ports},
        asked => { map { $_ => ($s->{$_} // undef) =~ s/^[^@]*@//r } grep { $s->{$_} } qw(master metrics_node identity_node dns_node badips_node) },
        roster => [ map { $roster{$_} } sort keys %roster ],
        data_planes => [ sort keys %planes ],
        admins => \@admins,
        notes => [
            'The operator signs in to every node as one sudo user over ssh from the admin network; that user, its key and its sudo membership are expected on every node.',
            'Masters (the operator box, the edges, the dns nodes) hold fleet keys the nodes allow; their labels appear in every node\'s fleet audit as askers.',
            'hearthd release days change the package set hash fleet-wide and restart Hearth\'s units; Hearth runs transient hearth-job-*/hearth-verb-* units.',
            'The edges NAT the data plane out of the public addresses; the gateway floats between them by keepalived.',
            'PowerDNS serves the zones with DNSSEC off and AXFR refused; recursion is refused.',
            'Admin accounts must have a second factor; bad-ips bans churn daily; relay denied from the internet on port 25 is required.',
        ],
    };
}

# ---- the summary: counts the analyst and the mail start from ------------------------------------
sub summary ($self) {
    my $rd = $self->{run_dir};
    my $nodes = $self->{nodes} // {};
    my $alerts = read_json("$rd/alerts.json");
    my $accounts = read_json("$rd/accounts.json");
    my $audit = read_json("$rd/audit.json");
    my $badips = read_json("$rd/badips.json");
    my $zones = read_json("$rd/zones.json");
    my $prom = read_json("$rd/prom.json");
    my $outside = read_json("$rd/outside.json");
    my $overview = read_json("$rd/fleet-overview.json");
    my (%missing, $sec_updates, @reboot, @not_ok);
    for my $h (sort keys %$nodes) {
        my $f = $nodes->{$h};
        $missing{$h} = scalar @{ $f->{missing} } if ref $f->{missing} eq 'ARRAY' && @{ $f->{missing} };
        my $sec = ref $f->{sections} eq "HASH" ? $f->{sections} : $f;       # the frame's sections (docs/security.md)
        if (ref $sec->{packages} eq "HASH") { my $su = $sec->{packages}{security_updates}; $sec_updates += (ref $su eq "HASH" ? $su->{count} : $su) // 0 }
        if (ref $sec->{os} eq "HASH") { my $rr = $sec->{os}{reboot_required}; push @reboot, $h if ref $rr eq "HASH" ? $rr->{required} : $rr }
    }
    for my $n (@{ ref $overview eq 'HASH' ? $overview->{nodes} // [] : [] }) { push @not_ok, $n->{hostname} // $n->{node} if ref $n eq 'HASH' && !$n->{ok} }
    my %audit_by;
    $audit_by{ $_->{event} // '?' }++ for @{ ref $audit eq 'ARRAY' ? $audit : [] };
    my @acc = @{ ref $accounts eq 'ARRAY' ? $accounts : [] };
    my @admins = grep { ($_->{roles} // '') =~ /\badmin\b/ } @acc;
    my %prom_rows = map { $_ => scalar @{ $prom->{$_}{rows} // [] } } keys %{ ref $prom eq 'HASH' ? $prom : {} };
    my $expected = $self->{suite}{nodes_expected};
    my @expected_missing;
    if (ref $overview eq 'HASH') {
        my %have = map { ($_->{hostname} // '') => 1 } values %$nodes;
        @expected_missing = sort grep { !$have{$_} } map { $_->{hostname} // () } @{ $overview->{nodes} // [] };
    }
    return {
        suite => $self->{suite}{name}, date => $self->{date}, run_dir => $rd,
        nodes => { expected => $expected, collected => scalar keys %$nodes, facts_missing_sections => \%missing, on_fleet_screen_but_no_facts => \@expected_missing, not_ok_on_fleet_screen => \@not_ok },
        alerts => { firing => [ map { $_->{labels}{alertname} // $_->{alertname} // '?' } @{ ref $alerts eq 'HASH' ? $alerts->{alerts} // [] : [] } ], alertmanager_up => ref $alerts eq 'HASH' ? $alerts->{alertmanager_up} : undef },
        hygiene => { security_updates_pending => $sec_updates // 0, reboot_required => \@reboot },
        accounts => { total => scalar @acc, admins => scalar @admins, admins_without_second_factor => [ map { $_->{email} } grep { !$_->{second_factor_kinds} } @admins ],
            not_active => [ map { "$_->{email} ($_->{status})" } grep { ($_->{status} // 'active') ne 'active' } @acc ] },
        audit_events_by_kind => \%audit_by,
        badips => { active_bans => ref $badips eq 'HASH' ? $badips->{bans_count} // $badips->{status}{bans}{active} : undef, role => ref $badips eq 'HASH' ? $badips->{status}{role} : undef },
        zones => scalar @{ ref $zones eq 'ARRAY' ? $zones : [] },
        prom_rows => \%prom_rows,
        outside => ref $outside eq 'HASH' ? $outside->{summary} : undef,
        errors => scalar @{ $self->{errors} },
        timings_seconds => $self->{timings},
    };
}

1;
