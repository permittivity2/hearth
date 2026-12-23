package Hearth::VIP;
use v5.36;
use File::Path qw(make_path);
use File::Copy qw(copy);
use File::Temp qw(tempfile);
use Hearth::Util qw(valid_ipv4 bool slurp spew_atomic errmsg);

# A floating address for a pool (docs/redundancy.md). A feature whose clients need one
# address names it in its own config as `vip: <IPv4>` (features.mail.vip; two exceptions: features.db.cluster.vip,
# read by Hearth::DB, and features.edge.gateway -- the fleet's default route, which the edges float between
# them, docs/edge.md); keepalived (VRRP) floats it among the nodes of the
# fleet that run the feature. A single node is a pool of one: no vip, everything stays local,
# and every "do I hold it" question answers yes -- so a timer that must run on one node only
# asks held() and needs no other case.
#
# The interface the feature modules code against:
#   of($mod)            the feature's vip address, or undef when none is set
#   held($mod)          true when this node holds the feature's vip, or when there is no vip
#   holder_file($name)  the flag keepalived's notify script writes while this node is MASTER for
#                       the feature's vip and removes otherwise (/run/hearth/vip/<feature>: under
#                       /run on purpose, so a reboot starts with no flag until keepalived says MASTER)
#   wanted($cfg)        every { feature, address } with a vip in a loaded config, sorted by feature:
#                       what keepalived.conf is rendered from
#
# The rest is the machinery, all in this module: the config checks (check), where a vip sits on
# this node (place, instances), the rendering of /etc/keepalived/keepalived.conf (render), the apply
# step Hearth::Apply runs after the features (apply: install keepalived, write the file, gate the
# unit under hearth.target -- or take it all down when no vip is wanted), and what `hearth status`
# and the doctor say (status, doctor). The firewall's VRRP rule reads instances() too.
#
# The rules every member agrees on without talking to each other:
#   virtual_router_id  = the vip's last octet (1..254; 0 and 255 are a check problem)
#   interface          = the one carrying this node's address on the vip's network
#   priority           = 100 + (last octet of this node's address on that network) mod 50, so 100..149:
#                        a module's track weight of 50 or more would outrank every base priority; the
#                        default weight 0 makes a failing track FAULT (the database: only a leader is
#                        eligible); equal priorities are broken by the higher address
#   adverts            = multicast (keepalived's default), no peer list: a member joins by rendering this
#   state BACKUP, nopreempt (the holder keeps the address until it fails) unless the module's vip_track
#                        says preempt, advert_int 1, no VRRP authentication (the firewall limits VRRP
#                        to the vip's network on its interface; see docs/redundancy.md for why)

use constant UNIT    => 'keepalived.service';
use constant PACKAGE => 'keepalived';
use constant NOTIFY  => '/usr/libexec/hearth/hearth-vip-notify';
use constant MARK    => '# Managed by hearth (vip) -- do not edit; set or remove features.<feature>.vip and run `hearth apply`.';
my $MARK_RE = qr/^# Managed by hearth \(vip\)/m;

sub dir { return $ENV{HEARTH_VIP_DIR} // '/run/hearth/vip' }
sub holder_file ($name) { return dir() . "/$name" }
sub state_file  ($name) { return dir() . "/$name.state" }          # the last state keepalived reported (MASTER|BACKUP|FAULT|STOP), for the eye
sub conf_file { return $ENV{HEARTH_KEEPALIVED_CONF} // '/etc/keepalived/keepalived.conf' }
sub saved_file { return conf_file() . '.before-hearth' }

# the configured value, whatever it is (check() says when it is not an address): the db feature's is cluster.vip,
# the edge's is `gateway` (the address the fleet's nodes route through: it floats like any vip and is one)
sub raw_vip ($name, $c) {
    return undef unless ref $c eq 'HASH';
    return $name eq 'db'   ? (ref $c->{cluster} eq 'HASH' ? $c->{cluster}{vip} : undef)
         : $name eq 'edge' ? $c->{gateway}
         : $c->{vip};
}
# the word the feature's config uses for it, for the messages about it
sub key ($name) { return $name eq 'edge' ? 'gateway' : 'vip' }

sub of ($mod) {
    my $v = raw_vip($mod->name, $mod->fcfg);
    return (defined $v && !ref $v && valid_ipv4($v)) ? $v : undef;
}

sub held ($mod) {
    my $v = of($mod);
    return 1 unless defined $v;                 # the pool of one holds everything
    return 0 unless -e holder_file($mod->name);
    # the flag alone is not the truth: keepalived's notify writes it on MASTER and removes it on BACKUP, but a
    # transition keepalived never reported (the address gone from the interface, keepalived killed) leaves it
    # behind -- and two nodes each believing itself the holder both run the once-per-pool jobs. The address on
    # an interface here settles it, when there is a node to ask (a bare module in a test has none: the flag decides).
    my $node = eval { $mod->can('node')            ? $mod->node
                     : ref $mod->{runner} eq 'CODE' ? do { require Hearth::Node; Hearth::Node->new(runner => $mod->{runner}) }   # the module's own runner (a test's fake, or the real one)
                     : $mod->cli                      ? $mod->cli->node : undef };
    return 1 unless $node;
    my @ifaces = eval { $node->ipv4_interfaces };
    return 1 if $@ || !@ifaces;
    return (grep { $_->{address} eq $v } @ifaces) ? 1 : 0;
}

sub wanted ($cfg) { return grep { valid_ipv4($_->{address}) } _configured($cfg) }

# every enabled feature with a vip key set, valid or not
sub _configured ($cfg) {
    my $f = ref $cfg eq 'HASH' && ref $cfg->{features} eq 'HASH' ? $cfg->{features} : {};
    my @w;
    for my $name (sort keys %$f) {
        my $c = $f->{$name};
        next unless ref $c eq 'HASH' && bool($c->{enabled});
        my $v = raw_vip($name, $c);
        push @w, { feature => $name, address => (ref $v ? '' : "$v") } if defined $v;
    }
    return @w;
}

# ---- where a vip sits on this node ----------------------------------------------------------

sub _n ($ip) { return unpack('N', pack('C4', split /\./, $ip)) }
sub _mask ($bits) { return $bits == 0 ? 0 : (0xFFFFFFFF << (32 - $bits)) & 0xFFFFFFFF }
sub same_net ($a, $b, $bits) { return ((_n($a) ^ _n($b)) & _mask($bits)) == 0 ? 1 : 0 }
sub network ($ip, $bits) { return join('.', unpack('C4', pack('N', _n($ip) & _mask($bits)))) . "/$bits" }
sub router_id ($vip) { return (split /\./, $vip)[3] + 0 }
sub priority ($own) { return 100 + ((split /\./, $own)[3] % 50) }

# the interface entry (Hearth::Node::ipv4_interfaces) whose network holds the vip, or undef. The vips
# themselves are not this node's addresses: keepalived adds the one it holds as a secondary, and that
# must never be the address the priority is read from.
sub place ($vip, $ifaces, $vips = {}) {
    my @own = grep { !$vips->{ $_->{address} } && $_->{address} ne $vip } @$ifaces;
    for my $i ((grep { !$_->{secondary} } @own), (grep { $_->{secondary} } @own)) {
        return { %$i } if same_net($vip, $i->{address}, $i->{prefix});
    }
    return undef;
}

# Everything keepalived.conf is rendered from: one entry per wanted vip, sorted by feature:
#   { feature, address, iface, prefix, own, router_id, priority, track, problem }
# problem is set (and the rest absent) when the vip cannot be floated here; track is the module's
# vip_track() normalised, asked through $track_for->($feature) when given, else undef (no script).
sub instances ($cfg, $ifaces, $track_for = undef) {
    my @w = wanted($cfg);
    my %vips = map { $_->{address} => 1 } @w;
    my %by_id;
    push @{ $by_id{ router_id($_->{address}) } }, $_->{feature} for @w;
    my @out;
    for my $w (@w) {
        my ($name, $vip) = @$w{qw(feature address)};
        my $id = router_id($vip);
        my $k  = key($name);
        my %e = (feature => $name, address => $vip);
        if ($id == 0 || $id == 255) { push @out, { %e, problem => "$name: $k $vip: the last octet is the VRRP router id and must be 1..254" }; next }
        if (@{ $by_id{$id} } > 1) { push @out, { %e, problem => "$name: $k $vip shares its last octet (the VRRP router id $id) with the " . join(' and ', grep { $_ ne $name } @{ $by_id{$id} }) . ' vip' }; next }
        if (grep { $_->{address} eq $vip && !$_->{secondary} } @$ifaces) { push @out, { %e, problem => "$name: $k $vip is this node's own address; a floating address is one no node owns" }; next }
        my $p = place($vip, $ifaces, \%vips);
        unless ($p) {
            my @nets = map { network($_->{address}, $_->{prefix}) } grep { !$vips{ $_->{address} } } @$ifaces;
            push @out, { %e, problem => "$name: $k $vip is on none of this node's networks (" . (join(', ', @nets) || 'no IPv4 address found') . ') -- it cannot be floated here' };
            next;
        }
        my $t = $track_for ? normalise_track($track_for->($name), $name) : undef;
        push @out, { %e, iface => $p->{iface}, prefix => $p->{prefix}, own => $p->{address}, router_id => $id, priority => priority($p->{address}), track => $t };
    }
    return @out;
}

# The config problems, for `hearth status` and the doctor ("<feature>: vip ..." lines, so the fleet screen
# files them under the feature). $ifaces is the list or a code ref giving it -- asked only when a vip is
# configured, so a node without one never runs `ip` for this.
sub check ($cfg, $ifaces) {
    my @c = _configured($cfg) or return ();
    my @p = map { "$_->{feature}: " . key($_->{feature}) . " '$_->{address}' is not an IPv4 address" } grep { !valid_ipv4($_->{address}) } @c;
    my @i = ref $ifaces eq 'CODE' ? @{ $ifaces->() // [] } : @{ $ifaces // [] };
    push @p, map { $_->{problem} } grep { $_->{problem} } instances($cfg, \@i);
    return @p;
}

# ---- what keepalived tracks ------------------------------------------------------------------

# the default: the feature's first unit, asked of systemd
sub default_track ($units) {
    my $u = $units->[0] // return undef;
    return { script => "/usr/bin/systemctl is-active --quiet $u", interval => 2, fall => 2, rise => 2, weight => 0 };
}

# a module's vip_track() as rendered: the five keys and preempt, checked
sub normalise_track ($t, $feature) {
    return undef unless ref $t eq 'HASH' && defined $t->{script} && $t->{script} =~ /\S/;
    my %n = (script => $t->{script} =~ s/^\s+|\s+$//gr, interval => $t->{interval} // 2, fall => $t->{fall} // 2, rise => $t->{rise} // 2,
             weight => $t->{weight} // 0, preempt => bool($t->{preempt} // 0) ? 1 : 0);
    die "$feature: vip_track script must not contain quotes or newlines\n" if $n{script} =~ /["\n]/;
    for my $k (qw(interval fall rise)) { die "$feature: vip_track $k must be a positive whole number\n" unless $n{$k} =~ /^\d+$/ && $n{$k} > 0 }
    die "$feature: vip_track weight must be a whole number between -253 and 253\n" unless $n{weight} =~ /^-?\d+$/ && abs($n{weight}) <= 253;
    if (my @odd = grep { !/^(?:script|interval|fall|rise|weight|preempt)$/ } sort keys %$t) { die "$feature: vip_track: unknown key" . (@odd == 1 ? '' : 's') . " @odd\n" }
    return \%n;
}

# ---- the file -------------------------------------------------------------------------------

sub render (@inst) {
    @inst = grep { !$_->{problem} } @inst;
    return '' unless @inst;
    my @l = (MARK,
             '# One VRRP instance per floating address (docs/redundancy.md): the router id is the address\'s last octet,',
             '# the priority 100 + this node\'s last octet mod 50, adverts by multicast, no peer list -- every member',
             '# renders this from its own config. The notify script keeps ' . dir() . '/<feature> while this node is MASTER.',
             '', 'global_defs {', '    enable_script_security', '    script_user root', '}');
    for my $i (@inst) {
        my $t = $i->{track};
        if ($t) {
            push @l, '', "vrrp_script hearth_$i->{feature} {", qq(    script "$t->{script}"), "    interval $t->{interval}", "    fall $t->{fall}", "    rise $t->{rise}", "    weight $t->{weight}", '}';
        }
        push @l, '', "vrrp_instance hearth_$i->{feature} {", '    state BACKUP', "    interface $i->{iface}", "    virtual_router_id $i->{router_id}",
                 "    priority $i->{priority}", '    advert_int 1', ($t && $t->{preempt} ? () : ('    nopreempt')),
                 '    garp_master_delay 1', '    garp_master_refresh 60',
                 '    virtual_ipaddress {', "        $i->{address}/$i->{prefix} dev $i->{iface}", '    }',
                 ($t ? ('    track_script {', "        hearth_$i->{feature}", '    }') : ()),
                 (map { sprintf('    notify_%-6s "%s %s %s"', lc $_, NOTIFY, $i->{feature}, $_) } qw(MASTER BACKUP FAULT STOP)),
                 '}';
    }
    return join("\n", @l) . "\n";
}

sub _ours ($text) { return ($text // '') =~ $MARK_RE ? 1 : 0 }
sub summary (@inst) { return join(', ', map { "$_->{feature} $_->{address} on $_->{iface}" } grep { !$_->{problem} } @inst) }

# ---- the apply step (Hearth::Apply->run, after the features) --------------------------------

# Returns nothing; what changed goes to $r->{changed} as "vip: ...", trouble to warnings/errors.
# With no vip configured and nothing ever set up here, not a single command runs: the pool of one.
sub apply ($apply, $cfg, $r) {
    my ($sd, $node) = @$apply{qw(systemd node)};
    my $dry  = $sd->dry_run;
    my $file = conf_file();
    my $have = -f $file ? slurp($file) : '';
    my $ours = _ours($have);
    my @changed;
    my @inst;
    if (wanted($cfg)) {
        my @ifaces = $node->ipv4_interfaces;
        my $track_for = sub ($name) {
            my $mod = $apply->{modules} ? eval { $apply->{modules}->($name) } : undef;
            return $mod && $mod->can('vip_track') ? $mod->vip_track : default_track(($apply->{features}->units_for($name, $cfg->{features}{$name} // {}, $mod))[0]);
        };
        @inst = instances($cfg, \@ifaces, $track_for);
        push @{ $r->{errors} }, map { "vip: $_->{problem}" } grep { $_->{problem} } @inst;
        push @{ $r->{errors} }, map { "vip: $_->{feature}: " . key($_->{feature}) . " '$_->{address}' is not an IPv4 address" } grep { !valid_ipv4($_->{address}) } _configured($cfg);
        @inst = grep { !$_->{problem} } @inst;
    }
    # a flag of a feature that has no vip instance here any more (disabled, its vip removed, the pool moved to other
    # nodes): keepalived never says BACKUP for an instance it no longer has, so the flag would say "held here" forever
    if (@inst) {   # (with no instance at all the teardown below clears every flag)
        my %live = map { $_->{feature} => 1 } @inst;
        for my $f (grep { -f } glob(dir() . '/*')) {
        my ($name) = $f =~ m{/([a-z][a-z0-9_-]*?)(?:\.state)?$} or next;
        next if $live{$name};
        if ($dry) { push @changed, "would remove the stale flag $f" } else { unlink $f and push @changed, "removed the stale flag $f (no vip of $name here)" }
        }
    }
    unless (@inst) {
        return unless $ours || $sd->has_want(UNIT);          # nothing wanted, nothing of ours here: nothing to do
        if ($ours) {
            if ($dry) { push @changed, "would remove $file" }
            else {
                unlink $file or die "cannot remove $file: $!\n";
                if (-f saved_file()) { copy(saved_file(), $file) and unlink saved_file(); push @changed, "put back the $file from before hearth" }
                else { push @changed, "removed $file (no vip is wanted here)" }
            }
        }
        my $st = $sd->show(UNIT);
        if ($st->{ActiveState} =~ /^(?:active|activating|reloading)$/) { $sd->stop(UNIT); push @changed, 'stopped ' . UNIT }
        push @changed, 'untied ' . UNIT if $sd->remove_want(UNIT) | $sd->remove_dropin(UNIT);
        unless ($dry) { unlink $_ for grep { -f } glob(dir() . '/*') }   # the flags: notify_stop removes them, a killed keepalived would not
        push @{ $r->{changed} }, 'vip: ' . join(', ', @changed) if @changed;
        return;
    }

    # the package, masked first so its postinst cannot start it with no (or someone else's) config
    if ($node->missing_packages(PACKAGE)) {
        if (!$apply->{install}) { push @{ $r->{warnings} }, 'vip: keepalived is not installed; run `hearth apply` to install it'; return }
        my $masked = $sd->is_masked(UNIT);
        $sd->mask_runtime(UNIT) unless $masked;
        $node->apt_install(PACKAGE);
        push @changed, 'installed keepalived';
        $sd->daemon_reload;
        $sd->unmask_runtime(UNIT) unless $masked;
    }

    my $want = render(@inst);
    my $sum  = summary(@inst);
    my $changed_file = $have ne $want;
    if ($changed_file) {
        config_test($node, $want) unless $dry;
        if ($dry) { push @changed, ($ours ? 'would update ' : 'would write ') . "$file ($sum)" }
        else {
            if ($have ne '' && !$ours && !-e saved_file()) { copy($file, saved_file()) or die "cannot keep $file as " . saved_file() . ": $!\n"; push @changed, "kept the previous $file as " . saved_file() }
            spew_atomic($file, $want, 0644);
            push @changed, ($ours ? 'updated ' : 'wrote ') . "$file ($sum)";
        }
    }
    make_path(dir(), { mode => 0755 }) unless $dry || -d dir();

    my $st = $sd->show(UNIT);
    for (1 .. 2) {
        last unless $st->{LoadState} eq 'masked';
        if ($sd->mask_kind(UNIT) eq 'runtime') { $sd->unmask_runtime(UNIT) } else { $sd->unmask(UNIT); $apply->{state}->note_unmasked(UNIT) }
        push @changed, 'unmasked ' . UNIT unless grep { $_ eq 'unmasked ' . UNIT } @changed;
        $st = $sd->show(UNIT);
    }
    if ($st->{LoadState} eq 'not-found') { $sd->daemon_reload; $st = $sd->show(UNIT) }
    if ($st->{LoadState} eq 'not-found') { push @{ $r->{errors} }, 'vip: unit ' . UNIT . ' not found (package keepalived)'; push @{ $r->{changed} }, 'vip: ' . join(', ', @changed) if @changed; return }
    push @changed, 'tied ' . UNIT . ' to hearth.target' if $sd->add_dropin(UNIT) | $sd->add_want(UNIT);
    if ($sd->disable_stock(UNIT)) { $sd->add_want(UNIT); push @changed, 'took over ' . UNIT . ' from its own boot wiring' }
    if ($st->{ActiveState} ne 'active') {
        $sd->reset_failed(UNIT) if $st->{ActiveState} eq 'failed';
        $sd->start(UNIT);
        push @changed, ($sd->no_block ? 'queued start of ' : 'started ') . UNIT;
    }
    elsif ($changed_file) { $sd->reload(UNIT); push @changed, 'reloaded ' . UNIT }
    push @{ $r->{changed} }, 'vip: ' . join(', ', @changed) if @changed;
    return;
}

# keepalived -t on the text before it is written: dies with keepalived's words when it does not parse
sub config_test ($node, $text) {
    return 1 unless -x '/usr/sbin/keepalived';
    my ($fh, $tmp) = tempfile('hearth-keepalived-XXXXXX', TMPDIR => 1, SUFFIX => '.conf', UNLINK => 1);
    print {$fh} $text; close $fh;
    my ($rc, $out, $err) = $node->run('/usr/sbin/keepalived', '-t', '-f', $tmp);
    die 'the keepalived.conf hearth derived does not pass keepalived -t: ' . errmsg($err || $out || "exit $rc") . "\n" if $rc != 0;
    return 1;
}

# ---- status and the doctor ------------------------------------------------------------------

# one entry per vip that floats here (a vip with a config problem is a warning, not a row): { feature,
# address, held (0|1), hosts (the site names reached at the vip: the module's vip_hosts(), lower-cased, sorted,
# asked through $o{hosts_for}->($feature) when given, else []), active (keepalived runs), on (the address is on an
# interface here), state (keepalived's last word, or undef), text (for people) }
sub status ($cfg, %o) {
    my @w = wanted($cfg) or return ();
    my $active = $o{systemd}->is_active(UNIT) ? 1 : 0;
    my @ifaces = $o{node}->ipv4_interfaces;
    my @out;
    for my $w (grep { !$_->{problem} } instances($cfg, \@ifaces)) {
        my $held  = -e holder_file($w->{feature}) ? 1 : 0;
        my %seen; my @hosts = sort grep { !$seen{$_}++ } map { lc } grep { defined && !ref && /\S/ } @{ $o{hosts_for} ? ($o{hosts_for}->($w->{feature}) // []) : [] };
        my $on    = (grep { $_->{address} eq $w->{address} } @ifaces) ? 1 : 0;
        my $state = -f state_file($w->{feature}) ? (slurp(state_file($w->{feature})) =~ /^(\S+)/ ? uc $1 : undef) : undef;
        my $text = !$active        ? 'keepalived.service is not running (hearth apply)'
                 : $held && $on    ? 'held here (MASTER)'
                 : $held           ? 'the flag says MASTER but the address is not on this node'
                 : $on             ? 'the address is on this node but no flag says MASTER (hearth-vip-notify did not run)'
                 : ($state // '') eq 'FAULT' ? 'not held here: FAULT (the tracked service is down here)'
                 : 'held elsewhere' . ($state ? " ($state here)" : '');
        push @out, { feature => $w->{feature}, address => $w->{address}, held => $held, hosts => \@hosts, active => $active, on => $on, state => $state, text => $text };
    }
    return @out;
}

# (ok => [...], problems => [...]) for Hearth::CLI::doctor_data
sub doctor ($cfg, %o) {
    my (@ok, @bad);
    for my $v (status($cfg, %o)) {
        my $who = "$v->{feature}: " . key($v->{feature}) . " $v->{address}";
        if (!$v->{active}) { push @bad, "$who: keepalived.service is not running (hearth apply)" }
        elsif ($v->{held} != $v->{on}) { push @bad, "$who: the holder flag and the interface disagree (flag: " . ($v->{held} ? 'MASTER' : 'none') . ', address on this node: ' . ($v->{on} ? 'yes' : 'no') . ') -- systemctl restart keepalived' }
        else { push @ok, "$who " . ($v->{held} ? 'held here' : 'held elsewhere') }
    }
    return (ok => \@ok, problems => \@bad);
}

1;
