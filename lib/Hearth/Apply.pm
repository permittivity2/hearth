package Hearth::Apply;
use v5.36;
use Carp qw(croak);
use File::Basename qw(dirname);
use Hearth::Util qw(bool errmsg);

# The reconcile step. For every feature hearth knows (every manifest):
#   enabled in config      -> packages installed (unless install => 0), units
#                             unmasked, tied to hearth.target, running
#   configured off, or     -> units stopped + masked + untied: "off" is asserted,
#   managed by hearth once    not merely unconfigured
#   neither                -> left alone; a running unit is reported, not touched
# Runs from `hearth enable|disable|apply` and, with install => 0, from
# hearth-apply.service before hearth.target at boot. Idempotent.

sub new ($class, %opt) {
    my $self = bless {
        config   => $opt{config}   // croak('config required'),
        features => $opt{features} // croak('features required'),
        systemd  => $opt{systemd}  // croak('systemd required'),
        node     => $opt{node}     // croak('node required'),
        state    => $opt{state}    // croak('state required'),
        install  => $opt{install}  // 1,
        reconcile => $opt{reconcile} // $opt{install} // 1,   # run the module hooks (prepare, reconcile); every apply but --boot
        only     => $opt{only},                  # arrayref of feature names, or undef = all
        catchup  => $opt{catchup} // 1,          # with only: let the modules that collect from others (web, dns, certificates) catch up at the
                                                 #  end; 0 for every feature but the last of `hearth enable a b c`, so they catch up once
        modules  => $opt{modules},               # sub ($name) -> the feature's module object, or undef
        log      => $opt{log}      // sub { },
    }, $class;
    return $self;
}

# Returns { changed => [...], warnings => [...], errors => [...] }
sub run ($self) {
    my $cfg = $self->{config}->load;
    my %r = (changed => [], warnings => [], errors => []);
    my @names = $self->{only} ? @{ $self->{only} } : $self->{features}->names;
    # features that collect from others (web: sites, dns: records) go last, so a
    # full apply sees what the others just set up (a new DKIM key, a new site)
    if (!$self->{only} && $self->{reconcile} && $self->{modules}) {
        my (@first, @last);
        for my $name (@names) {
            my $m = eval { $self->{features}->get($name) };
            my $mod = $m && $m->{module} && $cfg->{features}{$name} && bool($cfg->{features}{$name}{enabled}) ? eval { $self->{modules}->($name) } : undef;
            push @{ $mod && $mod->can('reconcile_after_others') ? \@last : \@first }, $name;
        }
        @names = (@first, @last);
    }
    # every module this run will reconcile is told so up front: one that is asked for something
    # while another module prepares (the certificates feature telling web the certificate changed)
    # can then leave it for its own turn instead of doing it twice -- two nginx reloads a second
    # apart left :443 unbound on a slow box (bind: address in use, from the first reload's cycle)
    if ($self->{reconcile} && $self->{modules}) {
        my %later = map { $_ => 1 } @names;
        if ($self->{only} && $self->{catchup}) {
            for my $name ($self->{features}->names) {
                my $m = eval { $self->{features}->get($name) } or next;
                next unless $m->{module} && $cfg->{features}{$name} && bool($cfg->{features}{$name}{enabled});
                my $mod = eval { $self->{modules}->($name) } or next;
                $later{$name} = 1 if $mod->can('reconcile_after_others');
            }
        }
        for my $name (keys %later) {
            my $m = eval { $self->{features}->get($name) } or next;
            next unless $m->{module} && $cfg->{features}{$name} && bool($cfg->{features}{$name}{enabled});
            my $mod = eval { $self->{modules}->($name) } or next;
            $mod->{reconcile_ahead} = 1 if ref $mod;
        }
    }
    for my $name (@names) {
        eval { $self->_feature($name, $cfg, \%r); 1 }
            or push @{ $r{errors} }, "$name: " . ($@ =~ s/\s+$//r);
    }
    # a partial apply (hearth enable X) still lets the modules that collect from
    # others (the web feature and its sites) catch up -- once, at the end, for several
    # features on one line (catchup => 0 until the last: `hearth enable a b c` reissued the
    # certificate three times, one name at a time, and restarted every consumer each time)
    if ($self->{only} && $self->{catchup} && $self->{reconcile} && $self->{modules}) {
        my %done = map { $_ => 1 } @names;
        for my $name (grep { !$done{$_} } $self->{features}->names) {
            my $m = eval { $self->{features}->get($name) } or next;
            next unless $m->{module} && $cfg->{features}{$name} && bool($cfg->{features}{$name}{enabled});
            my $mod = eval { $self->{modules}->($name) } or next;
            next unless $mod->can('reconcile_after_others');
            $self->_reconcile_module($name, $m, \%r);
            $done{$name} = 1;
        }
        # ... and the daemons here that read what this switch changed (Hearth::Daemon::config_view: every feature's enabled
        # flag, a feature's block some daemon reads -- the API daemon takes billing's and answers chat where it runs): a
        # daemon whose view differs from the one it was started with is reconciled now, which restarts it, so `hearth
        # enable billing` on a node whose API daemon runs is answered by billing at once, not after the next full apply
        for my $name (grep { !$done{$_} } $self->{features}->names) {
            my $m = eval { $self->{features}->get($name) } or next;
            next unless $m->{module} && $cfg->{features}{$name} && bool($cfg->{features}{$name}{enabled});
            my $mod = eval { $self->{modules}->($name) } or next;
            next unless $mod->can('config_changed') && $mod->can('config_restarts') && $mod->config_restarts;
            my ($keys) = eval { $mod->config_changed };
            next unless ref $keys eq 'ARRAY' && @$keys;
            $self->_reconcile_module($name, $m, \%r);
        }
    }
    # the floating addresses: keepalived rendered from every enabled feature's `vip` (Hearth::VIP), after the
    # features so one switched on or off this run is seen; not at --boot (hearth.target starts keepalived like
    # the rest). A node with no vip configured and nothing of this set up runs no command here: the pool of one.
    if ($self->{reconcile}) {
        require Hearth::VIP;
        eval { Hearth::VIP::apply($self, $cfg, \%r); 1 } or push @{ $r{errors} }, 'vip: ' . errmsg($@);
    }
    eval { $self->{systemd}->reload_if_needed; 1 } or push @{ $r{errors} }, $@ =~ s/\s+$//r;
    # the apt cache, when this apply may install (an upgrade's --no-install runs inside apt: not then)
    if ($self->{install} && !$self->{only}) { eval { push @{ $r{changed} }, $self->{node}->apt_clean; 1 } or push @{ $r{warnings} }, 'apt clean: ' . errmsg($@) }
    $self->{state}->save;
    $self->stamp_applied;
    return \%r;
}

# the stamp every apply touches at its end (/run/hearth/applied, made by systemd-tmpfiles at boot): the fleet
# listener serves a kept status or doctor answer only while the stamp is as it was when the answer was made, so
# an apply here -- by hand, by a fleet job, by the postinst of an upgrade -- is seen by the next asker. Nothing
# depends on it: a box without the directory (the tests, a build box) simply has no stamp. Not in a dry run.
sub applied_stamp { return $ENV{HEARTH_APPLIED_STAMP} // '/run/hearth/applied' }
sub stamp_applied ($self) {
    return 0 if $self->{systemd}->dry_run;
    my $f = applied_stamp();
    return 0 unless -d dirname($f) && -w dirname($f);
    return eval { open(my $fh, '>', $f) or die; close $fh; 1 } ? 1 : 0;
}

# `hearth forget <feature>`: a feature that is off is taken off the machine. Its
# packages go (and what only they pulled in), with its module's config files; hearth's
# masks and ties come off; the state forgets it (the CLI then takes features.<name>
# out of the drop-in). Its data -- mailboxes, a repository, keys, the database --
# stays unless data => 1. Returns { changed, warnings, errors, kept, kept_packages } -- kept_packages
# the packages left installed with the reason each ({ package, reason }); after an error nothing
# is forgotten, so the command can simply be run again.
sub forget ($self, $name, %o) {
    my $cfg  = $self->{config}->load;
    my %r    = (changed => [], warnings => [], errors => [], kept => [], kept_packages => []);
    my $m    = $self->{features}->get($name);
    my $fcfg = $cfg->{features}{$name};
    die "$name is enabled; `sudo hearth disable $name` first\n" if $fcfg && bool($fcfg->{enabled});
    my @enabled = grep { $_ ne $name && $self->{features}->exists($_) && bool($cfg->{features}{$_}{enabled}) } sort keys %{ $cfg->{features} };
    if (my @need = grep { grep { $_ eq $name } @{ $self->{features}->get($_)->{requires} } } @enabled) {
        push @{ $r{warnings} }, "$name: " . join(' and ', @need) . " still require" . (@need == 1 ? 's' : '') . " $name and " . (@need == 1 ? 'is' : 'are') . ' enabled';
    }
    my $mod = $self->_module($name, $m);
    my ($units, $mask) = $self->{features}->units_for($name, $fcfg // {}, $mod);

    # 1. off, asserted (disable did this; a unit started by hand since is stopped again)
    $self->_ensure_off($name, $units, $mask, \%r);

    # 2. the module: what it undoes when off, then its files, then (--data) its data
    if ($mod) {
        for my $hook ('disabled', 'forget', ($o{data} ? 'forget_data' : ())) {
            next unless $mod->can($hook);
            my @c = eval { $mod->$hook };
            if ($@) { push @{ $r{errors} }, "$name: " . errmsg($@); return \%r }
            push @{ $r{changed} }, "$name: " . join(', ', @c) if @c;
        }
        push @{ $r{kept} }, grep { !$o{data} || $_->{db} } $mod->data;   # with --data only the database's things are left
    }

    # 3. packages: the feature's, minus any another enabled feature names, minus the system's own (openssl,
    #    ca-certificates, anything Essential or of a system priority, hearthd's Depends: Hearth::Node::removal_plan
    #    keeps those, and whatever apt would take them along with), plus what only they pulled in
    my %keep   = map { $_ => 'another enabled feature uses it' } map { $self->{features}->packages_for($_, $cfg->{features}{$_}) } @enabled;
    my @all    = $self->{features}->packages_for($name, $fcfg // {});
    my @shared = grep { $keep{$_} } @all;
    push @{ $r{warnings} }, "$name: kept " . join(', ', @shared) . ' (another enabled feature uses ' . (@shared == 1 ? 'it' : 'them') . ')' if @shared;
    if (my @pkgs = grep { !$keep{$_} && $self->{node}->pkg_installed($_) } @all) {
        my $plan = eval { $self->{node}->removal_plan(packages => \@pkgs, keep => \%keep, purge => $o{data}) };
        if ($@) { push @{ $r{errors} }, "$name: " . errmsg($@); return \%r }
        push @{ $r{kept_packages} }, @{ $plan->{kept} };
        if (my @go = @{ $plan->{remove} }) {
            my @gone = eval { $self->{node}->apt_remove(packages => \@go, purge => $o{data}) };
            if ($@) { push @{ $r{errors} }, "$name: " . errmsg($@); return \%r }
            push @{ $r{changed} }, "$name: " . ($o{data} ? 'purged' : 'removed') . " @gone";
            $self->{systemd}->daemon_reload;               # their unit files are gone
        }
    }

    # 4. hearth's masks come off: a mask outlives its unit file, and the admin may run the daemon themselves one day.
    #    The units the module lists now and the manager's mask list -- and every unit the state records as masked
    #    for this feature: a module lists some units only under a condition (the fleet's refresh timer while a
    #    key exists), disable masked them while it held, and without the record forget would leave them masked
    my %ours = map { $_ => 1 } $self->{state}->masked_units;
    my @recorded = $self->{state}->masked_units_for($name);
    my %seen;
    for my $u (grep { !$seen{$_}++ } @$units, @$mask, @recorded) {
        my $kind = $self->{systemd}->mask_kind($u);
        unless ($kind) { $self->{state}->note_unmasked($u) if grep { $_ eq $u } @recorded; next }   # unmasked by hand since: the record goes with the feature
        if    ($kind eq 'runtime') { $self->{systemd}->unmask_runtime($u) }
        elsif ($ours{$u})          { $self->{systemd}->unmask($u); $self->{state}->note_unmasked($u) }
        else                       { next }                # masked by someone else: theirs
        push @{ $r{changed} }, "$name: unmasked $u";
    }

    # 5. hearth forgets it
    $self->{state}->forget($name);
    eval { $self->{systemd}->reload_if_needed; 1 } or push @{ $r{errors} }, $@ =~ s/\s+$//r;
    # the apt cache, when this apply may install (an upgrade's --no-install runs inside apt: not then)
    if ($self->{install} && !$self->{only}) { eval { push @{ $r{changed} }, $self->{node}->apt_clean; 1 } or push @{ $r{warnings} }, 'apt clean: ' . errmsg($@) }
    $self->{state}->save;
    return \%r;
}

# the feature's module object when it has one and the CLI gave us a loader
sub _module ($self, $name, $m) {
    return undef unless $m->{module} && $self->{modules};
    return eval { $self->{modules}->($name) };
}

sub _feature ($self, $name, $cfg, $r) {
    my $m    = $self->{features}->get($name);
    my $fcfg = $cfg->{features}{$name};
    my ($units, $mask, $manager) = $self->{features}->units_for($name, $fcfg // {}, $self->_module($name, $m));
    my $enabled    = $fcfg && bool($fcfg->{enabled});
    my $configured = defined $fcfg;
    my $managed    = $self->{state}->managed($name);

    if ($enabled) {
        my @pkgs = $self->{features}->packages_for($name, $fcfg // {});
        my $errs = @{ $r->{errors} };
        $self->_ensure_on($name, $m, \@pkgs, $units, $mask, $manager, $r);
        $self->{state}->manage($name);
        $self->_exporters_off($name, $cfg, $r) unless $self->{features}->metrics_on;
        $self->_reconcile_module($name, $m, $r) if $self->{reconcile} && @{ $r->{errors} } == $errs;
    }
    elsif ($configured || $managed) {
        my $claimed = $self->_claimed_units($cfg);
        $self->_ensure_off($name, [ grep { !$claimed->{$_} } @$units ], [ grep { !$claimed->{$_} } @$mask ], $r);
        $self->{state}->manage($name) if $configured;
        $self->_disabled_module($name, $m, $r) if $self->{reconcile};
    }
    else {
        my $claimed = $self->_claimed_units($cfg);
        for my $u (grep { !$claimed->{$_} } @$units) {
            push @{ $r->{warnings} }, "$name: $u is running but the feature is not enabled in hearth"
                . " (not touched; `hearth enable $name` adopts it, `hearth disable $name` asserts it off)"
                if $self->{systemd}->is_active($u);
        }
    }
}

# The feature's exporters (its manifest's metrics units) when metrics are no longer wanted here: a unit
# hearth tied to hearth.target is hearth's and is asserted off like a disabled feature's; one hearth
# never touched (the admin's own exporter, metrics never configured) is left alone, as the rule is.
sub _exporters_off ($self, $name, $cfg, $r) {
    my @u = grep { $self->{systemd}->has_want($_) || defined $cfg->{features}{metrics} } $self->{features}->metrics_units($name);
    return unless @u;
    my $claimed = $self->_claimed_units($cfg);
    $self->_ensure_off($name, [ grep { !$claimed->{$_} } @u ], [], $r);
}

# units an enabled feature runs: two features may share one (web and edge both run nginx), and
# the one that is off must neither stop it nor complain that it runs
sub _claimed_units ($self, $cfg) {
    return $self->{claimed} //= do {
        my %c;
        for my $n ($self->{features}->names) {
            my $fcfg = $cfg->{features}{$n};
            next unless $fcfg && bool($fcfg->{enabled});
            my $m = eval { $self->{features}->get($n) } or next;
            my ($units) = eval { $self->{features}->units_for($n, $fcfg, $self->_module($n, $m)) };
            $c{$_} = $n for @{ $units // [] };
        }
        \%c;
    };
}

# Before a feature's units start, its module may prepare the ground (a service
# account, file permissions): prepare(), interactive applies only.
sub _prepare_module ($self, $name, $m, $r) {
    return () unless $m->{module} && $self->{modules};
    my $mod = eval { $self->{modules}->($name) }
        or do { push @{ $r->{errors} }, "$name: module failed to load: " . errmsg($@); return () };
    return () unless $mod->can('prepare');
    my @changed = eval { $mod->prepare };
    if ($@) { push @{ $r->{errors} }, "$name: " . errmsg($@); return () }
    return @changed;
}

# A feature module may undo what only it knows about when its feature is off (the
# firewall's table and file): disabled(), idempotent, interactive applies only.
sub _disabled_module ($self, $name, $m, $r) {
    return unless $m->{module} && $self->{modules};
    my $mod = eval { $self->{modules}->($name) } or return;
    return unless $mod->can('disabled');
    my @changed = eval { $mod->disabled };
    if ($@) { push @{ $r->{errors} }, "$name: " . errmsg($@); return }
    push @{ $r->{changed} }, "$name: " . join(', ', @changed) if @changed;
    return;
}

# A feature module may finish its own setup once its units run (create the
# database role, ...). Idempotent; interactive applies only, never --boot.
# reconcile() takes no arguments and returns the list of things it changed.
sub _reconcile_module ($self, $name, $m, $r) {
    return unless $m->{module} && $self->{modules};
    my $mod = eval { $self->{modules}->($name) }
        or do { push @{ $r->{errors} }, "$name: module failed to load: " . errmsg($@); return };
    return unless $mod->can('reconcile');
    my @changed = eval { $mod->reconcile };
    if ($@) { push @{ $r->{errors} }, "$name: " . errmsg($@); return }
    push @{ $r->{changed} }, "$name: " . join(', ', @changed) if @changed;
    return;
}

sub _ensure_on ($self, $name, $m, $pkgs, $units, $mask, $manager, $r) {
    my $sd = $self->{systemd};
    my @changed;

    for my $u (@$mask) {                                # e.g. the Debian postgresql unit under Patroni:
        next if $sd->is_masked($u);                     # held masked, before any install so no postinst starts it
        $sd->mask($u);
        $self->{state}->note_masked_for($name, $u);
        push @changed, "masked $u";
    }

    my @missing = $self->{node}->missing_packages(@$pkgs);
    # before the packages: a module may preseed debconf or prepare the ground for a postinst
    if (@missing && $self->{install} && $self->{modules}) {
        my $mod = $self->_module($name, $m);
        if ($mod && $mod->can('pre_install')) {
            my @c = eval { $mod->pre_install(@missing) };
            if ($@) { push @{ $r->{errors} }, "$name: " . errmsg($@); return }
            push @changed, @c;
        }
    }
    if (@missing) {
        if (!$self->{install}) {
            push @{ $r->{warnings} }, "$name: packages not installed (@missing); run `hearth apply` or `hearth enable $name` to install them";
            return;
        }
        # Mask first so the packages' postinst cannot start a daemon hearth has
        # not configured yet; unmasked below once everything is in place. A
        # runtime mask (under /run): a package that ships its unit under /etc
        # would otherwise find hearth's symlink in its way.
        my @rt;
        for my $u (@$units) {
            next if $sd->is_masked($u);
            $sd->mask_runtime($u);
            push @rt, $u;
        }
        $self->{node}->apt_install(@missing);
        push @changed, "installed @missing";
        # a package that drops its unit under /etc/systemd/system (or over the mask symlink)
        # is not known to systemd until it re-reads: do it now, not at the end of the apply
        $sd->daemon_reload;
        # the runtime mask comes off whatever systemd now says: a unit file under /etc outranks
        # a mask under /run, so for such a unit the mask never bit and would stay behind
        if (@rt) { $sd->unmask_runtime(@rt); push @changed, map { "unmasked $_" } @rt }
    }

    # the module prepares the ground now that its packages are here and before
    # any unit starts: a service account, a database role, config files
    if ($self->{reconcile}) {
        my $errs = @{ $r->{errors} };
        push @changed, $self->_prepare_module($name, $m, $r);
        if (@{ $r->{errors} } > $errs) {
            push @{ $r->{changed} }, "$name: " . join(', ', @changed) if @changed;
            return;
        }
    }

    # a unit a module says not to wait for: its readiness depends on other nodes (an etcd member of a
    # fresh cluster is not ready before a majority of the members is up), so a blocking start would
    # hang this apply until the admin has run it on the others
    my $nowait_mod = $self->_module($name, $m);
    my %nowait = map { $_ => 1 } ($nowait_mod && $nowait_mod->can('units_nowait') ? $nowait_mod->units_nowait : ());

    for my $u (@$units) {
        my $st = $sd->show($u);
        for (1 .. 2) {                                  # the pre-install mask (runtime), an "off" mask (persistent), or both
            last unless $st->{LoadState} eq 'masked';
            if ($sd->mask_kind($u) eq 'runtime') { $sd->unmask_runtime($u) }
            else { $sd->unmask($u); $self->{state}->note_unmasked($u) }
            push @changed, "unmasked $u" unless grep { $_ eq "unmasked $u" } @changed;
            $st = $sd->show($u);
        }
        if ($st->{LoadState} eq 'not-found') {        # once more after a re-read: a unit file may have just appeared
            $sd->daemon_reload;
            $st = $sd->show($u);
        }
        if ($st->{LoadState} eq 'not-found') {
            push @{ $r->{errors} }, "$name: unit $u not found" . (@$pkgs ? " (packages: @$pkgs)" : '');
            next;
        }
        push @changed, "tied $u to hearth.target" if $sd->add_dropin($u) | $sd->add_want($u);
        if ($sd->disable_stock($u)) {                   # removes every symlink incl. ours
            $sd->add_want($u);
            push @changed, "took over $u from its own boot wiring";
        }
        if ($nowait{$u}) {
            next if $st->{ActiveState} =~ /^(active|activating)$/;     # starting already: it waits for its peers, not for us
            $sd->reset_failed($u) if $st->{ActiveState} eq 'failed';
            $sd->start_nowait($u);
            push @changed, "started $u (not waited for: it is ready once the other members are up)";
        }
        elsif ($st->{ActiveState} ne 'active') {
            $sd->reset_failed($u) if $st->{ActiveState} eq 'failed';
            $sd->start($u);
            push @changed, $sd->no_block ? "queued start of $u" : "started $u";
        }
    }
    push @changed, "manager: $manager" if $manager && !@$units && !@changed;
    push @{ $r->{changed} }, "$name: " . join(', ', @changed) if @changed;
}

sub _ensure_off ($self, $name, $units, $mask, $r) {
    my $sd = $self->{systemd};
    my @changed;
    for my $u (@$units, @$mask) {
        my $st = $sd->show($u);
        if ($st->{ActiveState} =~ /^(active|activating|reloading)$/) {
            $sd->stop($u);
            push @changed, $sd->no_block ? "queued stop of $u" : "stopped $u";
        }
        if ($st->{LoadState} ne 'masked' && $st->{LoadState} ne 'not-found') {
            $sd->mask($u);
            $self->{state}->note_masked_for($name, $u);
            push @changed, "masked $u";
        }
        push @changed, "untied $u" if $sd->remove_want($u) | $sd->remove_dropin($u);
    }
    push @{ $r->{changed} }, "$name: " . join(', ', @changed) if @changed;
}

1;
