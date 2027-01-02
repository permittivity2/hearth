package Hearth::CLI;
use v5.36;
use Getopt::Long qw(GetOptionsFromArray :config bundling no_ignore_case pass_through);
use JSON::PP ();
use YAML::XS ();
use Hearth;
use Hearth::Config;
use Hearth::Realm ();
use Hearth::Features;
use Hearth::Systemd;
use Hearth::Node;
use Hearth::State;
use Hearth::Apply;
our $JOURNAL;    # fleet upgrade|apply: write each node's line to the journal -- unset: when root; the tests set it
use Hearth::Util qw(bool lock_file table errmsg redact);

use constant LOCK => '/run/lock/hearth.lock';
use constant MCP_IDENT => 'hearth-mcp';          # the syslog identifier of the MCP server's audit lines (Hearth::MCP)

my %COMMANDS = (
    enable   => \&cmd_enable,   disable  => \&cmd_disable,  forget => \&cmd_forget,
    start    => \&cmd_start,    stop     => \&cmd_stop,    restart => \&cmd_restart,
    status   => \&cmd_status,   apply    => \&cmd_apply,
    features => \&cmd_features, config   => \&cmd_config,
    logs     => \&cmd_logs,     doctor   => \&cmd_doctor,  fleet => \&cmd_fleet,
    export   => \&cmd_export,   import   => \&cmd_import,  mcp => \&cmd_mcp,
    security => \&cmd_security,
    version  => \&cmd_version,  help     => \&cmd_help,
);

# exit codes: 0 ok · 1 something is wrong on the box (status) or an action
# failed · 2 usage/config error · 3 needs root
#
# `hearth <feature> <verb> ...` goes to the feature's module (manifest key
# `module:`); unknown options pass through the global parser so a module can
# take its own (--type, --provider, ...). Built-in commands reject leftovers.
sub run ($class, @argv) {
    my $self = $class->new;
    my $opt = $self->{opt};
    GetOptionsFromArray(\@argv, $opt,
        'force|f', 'no-install', 'boot', 'dry-run|n', 'json', 'verbose|v', 'quiet|q', 'data',
        'for=s',       # hearth account vault grant --for <length>: named here so that Getopt::Long does not take `--for` for an abbreviation of --force

        'help|h' => sub { $self->cmd_help; exit 0 },
        'version|V' => sub { $self->cmd_version; exit 0 },
    ) or return $self->usage(2);
    my $cmd = shift @argv // 'status';
    # `hearth notifications ...` is `hearth account notifications ...` (docs/notifications.md)
    ($cmd, @argv) = ('account', 'notifications', @argv) if $cmd eq 'notifications';
    my $fn = $COMMANDS{$cmd};
    my $rc = eval {
        if ($fn) {
            if ($cmd !~ /^(?:logs|mcp|fleet|security)$/ && (my ($bad) = grep { /^--?[^-]/ } @argv)) { die "usage: unknown option '$bad'\n" }   # logs takes journalctl's own (-f, --lines, --since); mcp takes --list; fleet's and security's verbs parse their own
            return $self->$fn(@argv);
        }
        return $self->run_module($cmd, @argv);
    };
    if ($@) {
        my $e = errmsg($@);                            # no Carp location suffix for users
        if ($e =~ /^usage:/) { $self->say_err($e); return 2 }
        if ($e =~ s/^root: //) { $self->say_err($e); return 3 }
        $self->say_err("hearth: $e");
        return $e =~ /^config error|^unknown feature|^feature .*: unknown manager|^unknown command/ ? 2 : 1;
    }
    return $rc // 0;
}

# The object behind one command line: where it prints (out, err), the global options, and (for
# import) where it reads. The MCP server makes one per tool call, with the output pointed at a
# capture and the options a verb takes already set.
sub new ($class, %o) {
    return bless { out => $o{out} // \*STDOUT, err => $o{err} // \*STDERR, in => $o{in}, opt => { %{ $o{opt} // {} } } }, $class;
}

# ---- wiring ----------------------------------------------------------------

sub config   ($self) { $self->{config}   //= Hearth::Config->new }
sub features ($self) { $self->{features} //= Hearth::Features->new(metrics => sub { $self->config->metrics_on }) }   # the exporters follow the config's switch
sub node     ($self) { $self->{node}     //= Hearth::Node->new(dry_run => $self->{opt}{'dry-run'}, log => $self->logger) }
sub state    ($self) { $self->{state}    //= Hearth::State->new(dry_run => $self->{opt}{'dry-run'}) }
sub systemd  ($self) { $self->{systemd}  //= Hearth::Systemd->new(dry_run => $self->{opt}{'dry-run'}, no_block => ($self->{opt}{boot} ? 1 : 0), log => $self->logger) }
sub logger   ($self) { return sub ($msg) { $self->say_err(($self->{opt}{'dry-run'} ? 'would: ' : '  ') . $msg) if $self->{opt}{verbose} || $self->{opt}{'dry-run'} } }

sub say     ($self, @l) { print {$self->{out}} map { "$_\n" } @l unless $self->{opt}{quiet} && !$self->{opt}{json} }
sub say_err ($self, @l) { print {$self->{err}} map { "$_\n" } @l }

# `hearth <feature> <verb> ...` for a feature whose manifest names a module.
sub run_module ($self, $word, @args) {
    my $name = $self->features->by_command($word) // die "unknown command '$word' (hearth help lists them)\n";
    my $class = $self->features->get($name)->{module}
        or die "usage: $name has no commands of its own (hearth status $name, hearth enable $name)\n";
    return $self->run_elsewhere($word, $name, @args) if $self->runs_elsewhere($name, @args);
    return $self->module($name)->run(@args);
}

# `hearth <feature> <verb> ...` on a node where the feature is off, with fleet.nodes in the config: the verb goes to a node that
# runs it (Hearth::Fleet::run_elsewhere, docs/fleet.md "One hearth"). Not for help, and not on a node that is itself running a
# verb for a master (HEARTH_FLEET_INSIDE: it must not be sent on again); without fleet.nodes the old message stands.
sub runs_elsewhere ($self, $name, $verb = undef, @) {
    return 0 if $ENV{HEARTH_FLEET_INSIDE} || $self->config->is_enabled($name);
    return 0 if !defined $verb || $verb =~ /^(?:help|--help|-h)$/;
    my $f = $self->config->load->{fleet};
    my $n = ref $f eq 'HASH' ? $f->{nodes} : undef;
    return (ref $n eq 'ARRAY' ? scalar @$n : defined $n ? 1 : 0) ? 1 : 0;
}
sub run_elsewhere ($self, $word, $name, @args) {
    require Hearth::Fleet;
    my $fleet = $self->{fleet} // Hearth::Fleet->new(cli => $self);
    return $fleet->run_elsewhere($name, $word, @args);
}

# what an enable or disable applies: the feature alone (plus the modules that go after the others),
# unless its module says the switch reaches every feature -- metrics does: the exporters of every
# enabled feature come and go with it, and an apply of metrics alone would leave them as they were
sub apply_scope ($self, $name) {
    my $mod = eval { $self->module($name) };
    return $mod && $mod->can('applies_to_all') && $mod->applies_to_all ? undef : [$name];
}

sub module ($self, $name) {
    return $self->{module}{$name} //= do {
        my $class = $self->features->get($name)->{module} or die "$name has no module\n";
        (my $file = "$class.pm") =~ s{::}{/}g;
        require $file;
        $class->new(cli => $self, name => $name, command => $self->features->get($name)->{command} // $name,
                    config => $self->config, fcfg => $self->config->feature($name));
    };
}

# the module object for a feature that has one, else undef (never dies here)
sub module_if_any ($self, $name) {
    my $m = eval { $self->features->get($name) } or return undef;
    return undef unless $m->{module};
    return eval { $self->module($name) };
}

sub ensure_enabled ($self, $name) {
    die "$name is not enabled (sudo hearth enable $name)\n" unless $self->config->is_enabled($name);
    return 1;
}

# Not root: an exception run() turns into exit 3 -- a die rather than an exit so that a server
# running verbs in-process (hearth mcp) answers the one request instead of going away.
sub need_root ($self, $what) {
    return 1 if $> == 0 || $self->{opt}{'dry-run'} || $ENV{HEARTH_NO_ROOT_CHECK};
    die "root: hearth $what needs root: sudo hearth $what\n";
}

# the config as the files now say, after enable|disable|forget wrote a drop-in -- and the feature modules
# with it: each was built with the config of its time and its fcfg copied from it, and one remembers what
# it did this run (certificates: prepared => nothing more to issue), which is wrong for the next feature
# of `hearth enable a b c` -- its names were not on the certificate issued for a (docs/certificates.md)
sub reread_config ($self) { delete $self->{config}; delete $self->{module}; return }

sub apply_obj ($self, %o) {
    return Hearth::Apply->new(
        config => $self->config, features => $self->features, systemd => $self->systemd,
        node => $self->node, state => $self->state, log => $self->logger,
        install => !($self->{opt}{'no-install'} || $self->{opt}{boot}),
        reconcile => !$self->{opt}{boot},                # --no-install still renders and reconciles (an upgrade's postinst)
        modules => sub ($n) { $self->module($n) }, %o,
    );
}

sub report ($self, $r) {
    $self->say("  $_") for @{ $r->{changed} };
    $self->say_err("warning: $_") for @{ $r->{warnings} };
    $self->say_err("error: $_") for @{ $r->{errors} };
    return @{ $r->{errors} } ? 1 : 0;
}

# several features on one line (`hearth enable identity login web`): every name checked first,
# then one after the other in the order given, each with its own lock and report. The modules that
# collect from the others (web: the sites; certificates: the names; dns: the records) catch up ONCE,
# after the last feature -- not after each, which issued a certificate per feature (docs/certificates.md)
sub _each_feature ($self, $cmd, @names) {
    $self->feature_arg($cmd, $_) for @names;
    @names = $self->features->in_dependency_order(@names);
    @names = reverse @names if $cmd eq 'disable';
    my $rc = 0;
    my $m = "cmd_$cmd";
    for my $i (0 .. $#names) {
        local $self->{no_catchup} = $i < $#names ? 1 : 0;
        my $r = $self->$m($names[$i]) // 0; $rc = $r if $r > $rc;
    }
    return $rc;
}

sub feature_arg ($self, $cmd, $name) {
    die "usage: hearth $cmd <feature>   (hearth features lists them)\n" unless defined $name;
    $self->features->get($name);   # dies with the unknown-feature message
    return $name;
}

# ---- commands --------------------------------------------------------------

sub cmd_enable ($self, $name = undef, @rest) {
    return $self->_each_feature('enable', $name, @rest) if @rest;
    $name = $self->feature_arg('enable', $name);
    $self->need_root("enable $name");
    my $lock = $self->lock;

    if (my @off = grep { !$self->config->is_enabled($_) } @{ $self->features->get($name)->{requires} }) {
        die "$name needs " . join(' and ', @off) . " enabled first (sudo hearth enable " . join(' ; sudo hearth enable ', @off) . ")\n";
    }
    my $fp = $self->footprint_check($name);
    if ($fp->{over_ram}) {
        my $msg = "$name needs $fp->{need_ram} MB RAM with what is already enabled; this machine has $fp->{total_ram} MB";
        die "$msg -- use --force to enable anyway\n" unless $self->{opt}{force};
        $self->say_err("warning: $msg (forced)");
    }
    $self->say_err("warning: $name needs about $fp->{need_disk} MB of disk; / has $fp->{avail_disk} MB free")
        if $fp->{over_disk};

    my $was = $self->config->is_enabled($name);
    my $path = $self->config->set_feature($name, enabled => 1) unless $self->{opt}{'dry-run'};
    my $scope = $self->apply_scope($name);
    $self->say(($self->{opt}{'dry-run'} ? "$name: would enable" : $was ? "$name: already enabled; re-applying" : "$name: enabled ($path)") . ($scope ? '' : '; every feature is applied: they follow this switch'));
    $self->reread_config;                                # the new drop-in, and modules built on the old one
    my $rc = $self->report($self->apply_obj(only => $scope, catchup => !$self->{no_catchup})->run);
    $self->say($self->feature_line($name));
    return $rc;
}

sub cmd_disable ($self, $name = undef, @rest) {
    return $self->_each_feature('disable', $name, @rest) if @rest;
    $name = $self->feature_arg('disable', $name);
    $self->need_root("disable $name");
    my $lock = $self->lock;
    my $path = $self->config->set_feature($name, enabled => 0) unless $self->{opt}{'dry-run'};
    my $scope = $self->apply_scope($name);
    $self->say(($self->{opt}{'dry-run'} ? "$name: would disable" : "$name: disabled ($path)") . ($scope ? '' : '; every feature is applied: they follow this switch'));
    $self->reread_config;
    my $rc = $self->report($self->apply_obj(only => $scope, catchup => !$self->{no_catchup})->run);
    $self->say($self->feature_line($name));
    return $rc;
}

sub cmd_forget ($self, $name = undef, @rest) {
    $name = $self->feature_arg('forget', $name);
    die "usage: hearth forget <feature> [--data]\n" if @rest;
    $self->need_root("forget $name");
    my $lock = $self->lock;
    my $dry  = $self->{opt}{'dry-run'};
    my $data = $self->{opt}{data};
    my $r = $self->apply_obj(only => [$name])->forget($name, data => $data);
    if (!$dry && !@{ $r->{errors} }) {
        if (my $gone = $self->config->forget_feature($name)) { push @{ $r->{changed} }, "$name: removed $gone" }
        $self->reread_config;
        push @{ $r->{warnings} }, "$name: features.$name is also set in $_ -- hearth keeps asserting it off until that goes" for $self->config->where_set($name);
    }
    $self->say(@{ $r->{errors} } ? "$name: not forgotten" : $dry ? "$name: would forget" . ($data ? ' (with its data)' : '') : "$name: forgotten" . ($data ? ' (with its data)' : ''));
    my $rc = $self->report($r);
    $self->say("  kept $_->{package}: $_->{reason}") for @{ $r->{kept_packages} // [] };   # the system's packages the feature listed (never removed)
    my @paths = grep { defined $_->{path} } @{ $r->{kept} };
    my @other = grep { !defined $_->{path} } @{ $r->{kept} };
    if (@paths) {
        $self->say("  kept: $_->{what} ($_->{path})") for @paths;
        $self->say("  (sudo hearth forget $name --data removes " . (@paths == 1 ? 'it' : 'them') . ')');
    }
    for my $k (@other) {
        $self->say($k->{db} ? "  left in the database: $k->{what} -- the database is the db feature's; `hearth forget db --data` drops the whole of it" : "  kept: $k->{what}");
    }
    return $rc;
}

sub cmd_apply ($self, @rest) {
    die "usage: hearth apply [--no-install|--boot] [--dry-run]\n" if @rest;
    $self->need_root('apply');
    my $lock = $self->lock;
    my $r = $self->apply_obj->run;
    require Hearth::Fleet;
    push @{ $r->{changed} }, Hearth::Fleet->new(cli => $self)->remove_ssh_key;        # the ssh key hearth made until 0.54
    push @{ $r->{warnings} }, Hearth::Fleet::config_warnings($self->config->load);
    my $plane = Hearth::Fleet::plane_misplaced($self->config);                        # the fleet plane in the feature's drop-in (docs/fleet.md)
    push @{ $r->{warnings} }, @{ $plane->{problems} }, @{ $plane->{notes} };
    $self->say("nothing to change") unless @{ $r->{changed} } || @{ $r->{errors} };
    my $rc = $self->report($r);
    return $self->{opt}{boot} ? 0 : $rc;   # at boot, a warning must not fail the unit
}

sub cmd_start   ($self, @a) { $self->unit_verb('start',   @a) }
sub cmd_stop    ($self, @a) { $self->unit_verb('stop',    @a) }
sub cmd_restart ($self, @a) { $self->unit_verb('restart', @a) }

sub unit_verb ($self, $verb, $name = undef, @rest) {
    die "usage: hearth $verb [<feature>]\n" if @rest;
    $self->need_root($verb);
    my @units;
    if (defined $name) {
        $self->feature_arg($verb, $name);
        die "$name is not enabled (hearth enable $name)\n" unless $self->config->is_enabled($name);
        (my $u) = $self->features->units_for($name, $self->config->feature($name), $self->module_if_any($name));
        die "$name has no units hearth manages here\n" unless @$u;
        @units = @$u;
    }
    else { @units = (Hearth::Systemd::TARGET) }
    $self->systemd->$verb(@units);
    $self->say(defined $name ? $self->feature_line($name) : "hearth: $verb " . join(', ', @units));
    return 0;
}

sub cmd_status ($self, $name = undef, @rest) {
    die "usage: hearth status [<feature>] [--json]\n" if @rest;
    $self->feature_arg('status', $name) if defined $name;
    my $cfg = $self->config->load;
    my @names = defined $name ? ($name) : $self->features->names;
    my @rows = map { $self->feature_row($_, $cfg) } @names;
    my @enabled = $self->config->enabled_features;
    my $fp = $self->features->footprint(grep { $self->features->exists($_) } @enabled);
    my $mem = $self->node->mem_total_mb;
    my $disk = $self->node->disk_avail_mb;
    my @warn;
    push @warn, "RAM oversubscribed: enabled features need $fp->{ram_mb} MB, this machine has $mem MB"
        if defined $mem && $fp->{ram_mb} > $mem;
    for my $r (@rows) { push @warn, @{ $r->{warnings} } }
    for my $n (@enabled) { push @warn, "$n is enabled in the config but there is no such feature" unless $self->features->exists($n) }
    my $bad = grep { $_->{problem} } @rows;
    $bad++ if defined $mem && $fp->{ram_mb} > $mem;
    # the floating addresses (Hearth::VIP): one line per vip, its config problems, keepalived not running
    require Hearth::DNS::Records;
    require Hearth::VIP;
    my @vips = Hearth::VIP::status($cfg, systemd => $self->systemd, node => $self->node,
                                   hosts_for => sub ($n) { my $m = $self->module_if_any($n); return [ $m && $m->can('vip_hosts') ? eval { $m->vip_hosts } : () ] });
    my @vip_problems = Hearth::VIP::check($cfg, sub { [ $self->node->ipv4_interfaces ] });
    push @warn, @vip_problems, map { "$_->{feature}: vip $_->{address}: $_->{text}" } grep { !$_->{active} } @vips;
    $bad++ if @vip_problems || grep { !$_->{active} } @vips;

    if ($self->{opt}{json}) {
        require Hearth::Fleet;
        print {$self->{out}} JSON::PP->new->canonical->pretty->encode({
            hearth => $Hearth::VERSION, hostname => $self->node->hostname, base_domain => $cfg->{base_domain}, realm => $cfg->{base_domain}, realm_name => Hearth::Realm::name($cfg),    # realm: the same name (docs/glossary.md)
            %{ Hearth::Fleet::node_roles($cfg, \@rows, \@vips) },    # pools, vip_holder, db_leader, master: what a roll-out in waves plans by (docs/fleet.md "Upgrading the fleet")
            ram_mb => $mem, ram_needed_mb => $fp->{ram_mb}, ram_avail_mb => $self->node->mem_avail_mb, disk_avail_mb => $disk,
            uptime_seconds => $self->node->uptime_seconds,    # the fleet overview shows these per node (docs/fleet.md)
            features => \@rows, warnings => \@warn, ok => ($bad ? JSON::PP::false : JSON::PP::true),
            vips => [ map { { feature => $_->{feature}, address => $_->{address}, held => ($_->{held} ? 1 : 0), hosts => $_->{hosts} } } @vips ],   # this exact shape: the fleet screen and the edge read it (hosts: what the edge sends to the vip)
            dns_records => [ Hearth::DNS::Records::collect($self) ],      # what the features here publish in DNS (the public address symbolic): the dns node of the fleet reads it (docs/dns.md)
        });
        return $bad ? 1 : 0;
    }
    $self->say(sprintf 'hearth %s on %s -- realm %s (%s)', $Hearth::VERSION, $self->node->hostname, $cfg->{base_domain}, Hearth::Realm::name($cfg));
    $self->say(sprintf 'node: RAM %s MB (enabled features need %d MB) · disk / %s MB free · %d of %d features enabled',
        $mem // '?', $fp->{ram_mb}, $disk // '?', scalar(@enabled), scalar($self->features->names));
    $self->say('');
    $self->say(table([ 'FEATURE', 'STATE', 'UNITS', 'LISTENING' ],
        map { [ $_->{name}, $_->{state}, _units_text($_), $_->{listening} || '-' ] } @rows));
    $self->say('', map { "vip: $_->{feature} $_->{address} -- $_->{text}" } @vips) if @vips;
    $self->say('', map { "warning: $_" } @warn) if @warn;
    return $bad ? 1 : 0;
}

# journalctl for a feature's units (and its module's units), or for all of Hearth
sub cmd_logs ($self, $name = undef, @rest) {
    my @cmd = $self->logs_argv($name, @rest);
    $self->say_err('  ' . join(' ', @cmd)) if $self->{opt}{verbose};
    exec { $cmd[0] } @cmd or die "cannot run journalctl: $!\n";
}

# The journalctl command line behind `hearth logs` (the MCP server runs it captured instead of exec).
# With no feature the view is all of Hearth: every enabled feature's units, the apply oneshot, and
# the MCP server's audit lines -- those come from an ssh session, not a unit, so they are found by
# their syslog identifier, and journalctl only ORs a unit with another field as explicit match terms
# (`-u` cannot be followed by `+`): each unit as _SYSTEMD_UNIT= plus PID 1's UNIT= lines, like -u
# does. `hearth logs mcp` is that audit alone.
sub logs_argv ($self, $name = undef, @rest) {
    my @jopt = _logs_options(@rest);
    return ('journalctl', '--no-pager', 'SYSLOG_IDENTIFIER=' . MCP_IDENT, @jopt) if defined $name && $name eq 'mcp';
    my @units;
    if (defined $name) {
        $self->feature_arg('logs', $name);
        (my $u) = $self->features->units_for($name, $self->config->feature($name), $self->module_if_any($name));
        @units = @$u;
        push @units, Hearth::Systemd::APPLY if !@units;
        die "$name has no units to show logs for\n" unless @units;
        return ('journalctl', '--no-pager', (map { ('-u', $_) } @units), @jopt);
    }
    my $cfg = $self->config->load;
    for my $n ($self->features->names) {
        next unless $self->config->is_enabled($n);
        (my $u) = $self->features->units_for($n, $cfg->{features}{$n} // {}, $self->module_if_any($n));
        push @units, @$u;
    }
    push @units, Hearth::Systemd::APPLY;
    return ('journalctl', '--no-pager', (map { ("_SYSTEMD_UNIT=$_", '+', "UNIT=$_", '_PID=1', '+') } @units), 'SYSLOG_IDENTIFIER=' . MCP_IDENT, @jopt);
}

# `hearth fleet ...` (docs/fleet.md): status|doctor|upgrade|apply ask every node through its fleet listener,
# in one table (fleet.nodes, or nodes on the command line); key|allow|deny are the master key and who may ask
# this node; nodes|ask|run|job one node; trust|forget the certificate name pinned for a node. The verbs live
# in Hearth::Fleet. Hearth never uses ssh between nodes.
sub cmd_fleet ($self, $what = 'status', @nodes) {
    require Hearth::Fleet;
    my $fleet = $self->{fleet} // Hearth::Fleet->new(cli => $self);
    if ($what =~ /^(?:help|-h|--help)$/) { $self->say($fleet->usage_text); return 0 }
    if ($what =~ /^(?:overview|key|allow|deny|nodes|ask|run|exec|job|trust|forget|dns-challenge|requests|security)$/) { my $m = 'cmd_' . ($what =~ tr/-/_/r); return $fleet->$m(@nodes) // 0 }
    die "usage: hearth fleet status|doctor|upgrade|apply [<node>...] | security [--json] [<node>...] | overview | key | allow | deny | nodes | ask | run | exec | job | trust | forget | dns-challenge | requests   (hearth fleet help)\n" unless $what =~ /^(?:status|doctor|upgrade|apply)$/;
    my %ro = ($what eq 'upgrade' || $what eq 'apply') ? _rollout_options($what, \@nodes) : ();     # --serial, --parallel <n>, --canary <node>, taken out of @nodes
    if (my ($bad) = grep { /^--?[^-]/ } @nodes) { die "usage: hearth fleet $what: unknown option '$bad'\n" }
    if ($what eq 'upgrade' || $what eq 'apply') {
        $self->need_root("fleet $what");
        $fleet->{serial} = 1 if $ro{serial};
        $fleet->{cap} = $ro{parallel} if defined $ro{parallel};
        $fleet->{canary} = $fleet->resolve_node($ro{canary}) if defined $ro{canary};
        # A roll-out over 33 nodes runs half an hour and outlives the session it was started from: a lost ssh session (SIGHUP,
        # then SIGPIPE on the next print) must not end it between two nodes -- the production roll-out of 2026-12-23 died with
        # its session after 24 nodes and, the rows being printed at the end, said nothing (gap 37). Each row is printed as it
        # is made, and written to the journal (journalctl -t hearth) so the record is there whatever happens to the terminal.
        local $SIG{HUP} = 'IGNORE'; local $SIG{PIPE} = 'IGNORE';
        my $journal = $JOURNAL // ($> == 0 ? 1 : 0);
        { my $old = select($self->{out}); $| = 1; select($old) }
        my $jl = sub (@l) { return unless $journal; require Sys::Syslog; Sys::Syslog::openlog('hearth', 'ndelay,pid', 'daemon') unless $self->{syslog}++; Sys::Syslog::syslog('info', '%s', "fleet $what: $_") for @l };
        my @all = map { Hearth::Fleet::Client::host_of($_) } (@nodes ? @nodes : $fleet->nodes);
        $jl->('starting on ' . scalar(@all) . ' node' . (@all == 1 ? '' : 's') . ": @all") unless $self->{opt}{json};
        # the plan, one line per wave, before the first job starts: the operator sees what is in flight, the journal keeps it
        $fleet->{on_plan} = sub ($plan, $order) { return if $self->{opt}{json}; for my $l (_fleet_plan_lines($plan, $order)) { $self->say($l); $jl->($l) } };
        $fleet->{on_row} = sub ($r) { return if $self->{opt}{json}; my @l = $self->_fleet_row_lines($what, $r); $self->say(@l); $jl->($l[0]) };
        my @rows = $what eq 'upgrade' ? $fleet->upgrade(@nodes) : $fleet->apply_all(@nodes);
        my $bad = grep { $_->{error} || !$_->{ok} } @rows;
        if ($self->{opt}{json}) { print {$self->{out}} JSON::PP->new->canonical->pretty->encode(\@rows); return $bad ? 1 : 0 }
        my $n = scalar @rows;
        my @failed = map { $_->{hostname} // $_->{node} } grep { $_->{error} || !$_->{ok} } @rows;
        my @left = @{ $fleet->{left} // [] };    # the roll-out stopped at a failed job: what was never started
        my $summary = $bad ? "$bad of $n node" . ($n == 1 ? '' : 's') . ' not ok: ' . join(', ', @failed) . (@left ? ' -- stopped there, the rest untouched: ' . join(', ', @left) : '') : "$n node" . ($n == 1 ? '' : 's') . ', all ok';
        $self->say($summary); $jl->($summary);
        return $bad ? 1 : 0;
    }
    my @a = $what eq 'status' ? $fleet->status(@nodes) : $fleet->doctor(@nodes);
    my $bad = grep { $_->{error} || ($what eq 'status' ? !$_->{ok} : !$_->{healthy}) } @a;
    if ($self->{opt}{json}) { print {$self->{out}} JSON::PP->new->canonical->pretty->encode(\@a); return $bad ? 1 : 0 }
    if ($what eq 'status') {
        $self->say(table([ 'NODE', 'HEARTH', 'ENABLED', 'STATE' ], $fleet->status_rows(@a)));
        for my $node (grep { !$_->{error} && @{ $_->{warnings} // [] } } @a) { $self->say("  " . ($node->{hostname} // $node->{node}) . ": $_") for @{ $node->{warnings} } }
    }
    else {
        for my $node (@a) {
            my $name = $node->{hostname} // $node->{node};
            if ($node->{error}) { $self->say("$name: UNREACHABLE: $node->{error}"); next }
            $self->say("$name: " . ($node->{healthy} ? 'healthy' : scalar(@{ $node->{problems} // [] }) . ' problem' . (@{ $node->{problems} // [] } == 1 ? '' : 's')));
            $self->say("  BAD  $_") for @{ $node->{problems} // [] };
        }
    }
    $self->say($bad ? "$bad of " . scalar(@a) . " node" . (@a == 1 ? '' : 's') . ' not ok' : scalar(@a) . ' node' . (@a == 1 ? '' : 's') . ', all ok');
    return $bad ? 1 : 0;
}

# `hearth security facts [--json] [--section <a,b>] [--fresh]` (docs/security.md): the security facts of this node as one JSON
# document -- hashes, fingerprints, modes and counts, never a secret -- for a review that runs elsewhere (the fleet's masters
# ask every node for it with `hearth fleet security`). Built-in like fleet: nothing to enable; the verbs live in Hearth::Security.
sub cmd_security ($self, $what = 'facts', @args) {
    require Hearth::Security;
    my $sec = $self->{security} // Hearth::Security->new(cli => $self);
    if ($what =~ /^(?:help|-h|--help)$/) { $self->say($sec->usage_text); return 0 }
    die "usage: hearth security facts [--json] [--section <a,b>] [--fresh]   (hearth security help)\n" unless $what eq 'facts';
    return $sec->cmd_facts(@args) // 0;
}

# a node joins the realm: `ssh a 'sudo hearth export' | ssh b 'sudo hearth import'` (Hearth::Join)
sub cmd_export ($self, @rest) {
    die "usage: hearth export\n" if @rest;
    $self->need_root('export');
    require Hearth::Join;
    print { $self->{out} } Hearth::Join->new(cli => $self)->bundle;
    return 0;
}
sub cmd_import ($self, @rest) {
    my $move = grep { $_ eq '--move' } @rest; @rest = grep { $_ ne '--move' } @rest;
    die "usage: hearth import [--move] < bundle   (what hearth export printed on another node; --move takes a node that serves another realm into this one)\n" if @rest;
    $self->need_root('import');
    require Hearth::Join;
    my $text = do { local $/; my $in = $self->{in} // \*STDIN; <$in> } // '';
    my @c = Hearth::Join->new(cli => $self, move => $move)->import_bundle($text);
    $self->say(@c ? ((map { "  $_" } @c), 'this node is part of the realm now: sudo hearth enable identity login web ... as needed') : 'nothing to change: this node already has the realm\'s identity');
    return 0;
}

# journalctl options from the command line: -f, --lines N (-n N too, though the global -n means dry-run), --since WHEN (or --since=WHEN)
sub _logs_options (@rest) {
    my @jopt;
    while (@rest) {
        my $a = shift @rest;
        if    ($a =~ /^(-f|--follow)$/) { push @jopt, '-f' }
        elsif ($a =~ /^(?:-n|--lines)$/ && @rest && $rest[0] =~ /^\d+$/) { push @jopt, '-n', shift @rest }
        elsif ($a =~ /^(?:-n|--lines)=?(\d+)$/) { push @jopt, '-n', $1 }
        elsif ($a eq '--since' && @rest) { push @jopt, '--since', shift @rest }
        elsif ($a =~ /^--since=(.+)$/) { push @jopt, '--since', $1 }
        else { die "usage: hearth logs [<feature>] [-f] [--lines N] [--since <when>]\n" }
    }
    push @jopt, '-n', '100' unless grep { $_ eq '-n' } @jopt;
    return @jopt;
}

# fleet upgrade|apply's own options, taken out of the node list: --serial (one node after the other, in fleet.nodes order),
# --parallel <n> (nodes at most in one wave), --canary <node> (the node upgraded first, alone)
sub _rollout_options ($what, $args) {
    my (%o, @rest);
    while (@$args) {
        my $a = shift @$args;
        if ($a eq '--serial') { $o{serial} = 1 }
        elsif ($a =~ /^--parallel(?:=(.*))?$/) {
            my $v = defined $1 ? $1 : shift @$args;
            die "usage: hearth fleet $what --parallel <n>: a whole number of nodes, at least 1\n" unless defined $v && $v =~ /^\d+$/ && $v > 0;
            $o{parallel} = $v;
        }
        elsif ($a =~ /^--canary(?:=(.*))?$/) {
            my $v = defined $1 ? $1 : shift @$args;
            die "usage: hearth fleet $what --canary <node>: the node upgraded first, alone (an address of fleet.nodes, or a node's name)\n" unless defined $v && length $v && $v !~ /^-/;
            $o{canary} = $v;
        }
        else { push @rest, $a }
    }
    @$args = @rest;
    return %o;
}
# the plan of a roll-out in waves, one line per wave: "canary: a", "wave 1: b, c, d", "wave 4 (status unknown, alone): e", "wave 5 (masters): f", "self: g"
my %WAVE_WHY = (unknown => ' (status unknown, alone)', masters => ' (masters)');
sub _fleet_plan_lines ($plan, $order) {
    my $names = ref $plan->{names} eq 'HASH' ? $plan->{names} : {};
    return map {
        my ($label, $nodes, $why) = @$_;
        Hearth::Fleet::wave_word($label) . ($WAVE_WHY{ $why // '' } // '') . ': ' . join(', ', map { $names->{$_} // Hearth::Fleet::Client::host_of($_) } @$nodes)
    } @$order;
}

# the lines of one fleet upgrade|apply row: the node's verdict (with its wave), then what it applied, indented
sub _fleet_row_lines ($self, $what, $r) {
    my $name = ($r->{hostname} // $r->{node}) . (defined $r->{wave} ? ' (' . Hearth::Fleet::wave_word($r->{wave}) . ')' : '');
    return ("$name: ok now ($r->{now}), asked again at the end of the run") if $r->{recheck};
    return ("$name: FAILED: $r->{error}") if $r->{error};
    return ("$name: " . (($r->{was} // '?') eq ($r->{now} // '?') ? "already $r->{now}" : "$r->{was} -> $r->{now}") . ($r->{ok} ? '' : ' (NOT ok afterwards: hearth fleet doctor)'), map { '  ' . ($_ =~ s/^\s+//r) } @{ $r->{changed} // [] }) if $what eq 'upgrade';
    return ("$name: applied" . ($r->{ok} ? '' : ' with errors'), map { '  ' . ($_ =~ s/^\s+//r) } grep { /\S/ } split /\n/, $r->{out} // '');
}

# everything hearth can check about this machine, in one place; exit 1 if anything is wrong
sub cmd_doctor ($self, @rest) {
    die "usage: hearth doctor\n" if @rest;
    my $d = $self->doctor_data;
    my ($ok, $bad, $note) = @$d{qw(ok problems notes)};
    if ($self->{opt}{json}) { print {$self->{out}} JSON::PP->new->canonical->pretty->encode($d); return @$bad ? 1 : 0 }
    $self->say(map { "  ok   $_" } @$ok);
    $self->say(map { "  BAD  $_" } @$bad);
    $self->say(map { "  note $_" } @$note);
    $self->say(@$bad ? scalar(@$bad) . ' problem' . (@$bad == 1 ? '' : 's') : 'healthy');
    return @$bad ? 1 : 0;
}

# what `hearth doctor` knows, as data (the monitor feature and --json use it)
sub doctor_data ($self) {
    my $cfg = $self->config->load;
    my (@ok, @bad, @note);
    my $sd = $self->systemd;
    my $t = $sd->show(Hearth::Systemd::TARGET);
    push @{ $t->{UnitFileState} eq 'enabled' ? \@ok : \@bad }, "hearth.target is " . ($t->{UnitFileState} || 'not installed') . " (" . $t->{ActiveState} . ")";
    my $a = $sd->show(Hearth::Systemd::APPLY);
    push @{ ($a->{ActiveState} // '') eq 'failed' ? \@bad : \@ok }, "hearth-apply.service last result: " . ($a->{ActiveState} eq 'failed' ? 'FAILED' : 'ok');
    for my $n ($self->features->names) {
        my $row = $self->feature_row($n, $cfg);
        next unless $row->{enabled} || $row->{state} eq 'off';
        # an enabled feature's problem is a unit that is not running; a disabled one's is a unit that is
        if ($row->{problem}) { push @bad, join('; ', (map { "$n: $_->{unit} $_->{status}" . ($row->{enabled} ? '' : ' (the feature is off: hearth apply stops it)') } grep { ($row->{enabled} ? $_->{status} ne 'active' : $_->{status} eq 'active') && $_->{unit} !~ /^\(/ } @{ $row->{units} }), @{ $row->{warnings} }) || "$n: not as it should be" }
        else { push @ok, "$n: " . ($row->{enabled} ? 'enabled and running' : 'off and stopped') }
        push @note, @{ $row->{warnings} } unless $row->{problem};
    }
    my $fp = $self->features->footprint(grep { $self->features->exists($_) } $self->config->enabled_features);
    my $mem = $self->node->mem_total_mb;
    push @{ (defined $mem && $fp->{ram_mb} > $mem) ? \@bad : \@ok }, sprintf('RAM: %d MB declared by the enabled features, %s MB on this machine', $fp->{ram_mb}, $mem // '?');
    my $disk = $self->node->disk_avail_mb;
    push @{ (defined $disk && $disk < 1024) ? \@bad : \@ok }, sprintf('disk: %s MB free on /', $disk // '?');
    # a log file that grew huge: something logs too much (the journal is capped, a syslog daemon's files are not)
    push @note, sprintf('%s is %s: something logs a lot (journalctl -t <program> finds it; the journal is capped, rsyslog\'s files rotate weekly)', $_->{path}, Hearth::Util::size_text($_->{mb})) for $self->node->huge_log_files;
    # the OS's own security updates (Hearth::Node; docs/deploying.md "Security updates"): as root, since the hourly count
    # is kept beside the state file -- a plain user's doctor would count again every run and could not remember
    my %numbers;
    if ($self->node->euid == 0) {
        my $node = $self->node;
        my $installed = $node->pkg_installed('unattended-upgrades');
        push @bad, 'unattended-upgrades is not installed: no automatic security updates (hearthd depends on it: sudo apt-get install -f)' unless $installed;
        if (my $pk = $node->reboot_required) {
            push @note, 'a reboot is needed' . (@$pk ? ': ' . join(', ', @$pk) : ' (no package says why)') . ' (nothing reboots a node on its own: pick the moment)';
            $numbers{reboot_required} = 1;
        }
        else { $numbers{reboot_required} = 0 }
        if ($installed) {
            my $last = $node->unattended_upgrades_last_run;
            my $age = defined $last ? time - $last : undef;
            push @note, 'automatic security updates ' . (defined $age ? sprintf('last ran %d days ago', $age / 86400) : 'have not run yet') . ' (apt-daily-upgrade.timer runs them nightly)' if !defined $age || $age > 3 * 86400;
        }
        if (my $su = $node->security_updates) {
            $numbers{security_updates_pending} = $su->{count};
            push @note, sprintf('%d security update%s (automatic upgrades apply them nightly)', $su->{count}, $su->{count} == 1 ? ' waits' : 's wait') if $su->{count};
        }
    }
    # the floating addresses: keepalived running, the holder flag agreeing with the interface, the config right
    require Hearth::VIP;
    my %v = Hearth::VIP::doctor($cfg, systemd => $sd, node => $self->node);
    push @ok, @{ $v{ok} }; push @bad, @{ $v{problems} }, Hearth::VIP::check($cfg, sub { [ $self->node->ipv4_interfaces ] });
    require Hearth::Fleet;
    push @note, Hearth::Fleet::config_warnings($cfg);
    my $plane = Hearth::Fleet::plane_misplaced($self->config);     # the fleet plane in the feature's drop-in (docs/fleet.md): a problem when it outranks fleet-plane.yml
    push @bad, @{ $plane->{problems} }; push @note, @{ $plane->{notes} };
    require Hearth::AI;
    push @note, Hearth::AI::config_warnings($cfg);
    # a firewall Hearth did not write: the OS's own rules, which Hearth knows nothing about
    if (!$self->config->is_enabled('firewall') && $> == 0 && -x '/usr/sbin/nft') {
        require Hearth::Firewall;
        my ($rc, $out) = Hearth::Util::run_cmd('nft', 'list', 'ruleset');
        push @note, Hearth::Firewall::foreign_ruleset_note($out) if $rc == 0;
    }
    # numbers: what the doctor counted as root (the security updates waiting, the reboot flag), for the fleet overview's
    # fleet.prom and the monitor's hearth.prom (docs/metrics-exposed.md); absent when it did not count
    return { hearth => $Hearth::VERSION, hostname => $self->node->hostname, ok => \@ok, problems => \@bad, notes => \@note, healthy => (@bad ? JSON::PP::false : JSON::PP::true),
             (%numbers ? (numbers => \%numbers) : ()) };
}

sub cmd_features ($self, @rest) {
    die "usage: hearth features [--json]\n" if @rest;
    my @m = $self->features->all;
    if ($self->{opt}{json}) { print {$self->{out}} JSON::PP->new->canonical->pretty->encode(\@m); return 0 }
    $self->say(table([ 'FEATURE', 'RAM MB', 'DISK MB', 'PACKAGES', 'SUMMARY' ],
        map { [ $_->{name}, $_->{footprint}{ram_mb}, $_->{footprint}{disk_mb}, join(' ', $self->features->packages_for($_->{name})) || '-', $_->{summary} ] } @m));
    $self->say('', "manifests: " . $self->features->dir);
    return 0;
}

# The effective config with every secret-looking value masked (Hearth::Util::redact): the config
# is meant to hold paths to secret files, not secrets, but a password someone put inline must not
# land in a terminal scrollback, a pasted bug report or an MCP client's context. The files
# themselves are where the real values are read.
sub cmd_config ($self, @rest) {
    die "usage: hearth config [--json]\n" if @rest;
    my $cfg = redact($self->config->load);
    if ($self->{opt}{json}) { print {$self->{out}} JSON::PP->new->canonical->pretty->encode($cfg); return 0 }
    $self->say("# effective config, merged from:", map { "#   $_" } $self->config->sources);
    { local $YAML::XS::Boolean = 'JSON::PP'; print {$self->{out}} YAML::XS::Dump($cfg) }
    return 0;
}

# `hearth mcp`: the Model Context Protocol server over stdin/stdout (docs/mcp.md), for an MCP client
# such as Claude Code run as `ssh <node> sudo hearth mcp`. `--list` prints the tool table for people.
sub cmd_mcp ($self, @rest) {
    require Hearth::MCP;
    my ($list, $all);
    for (@rest) {
        if    ($_ eq '--list') { $list = 1 }
        elsif ($_ eq '--all')  { $all = 1 }
        else { die "usage: hearth mcp [--list [--all]]   (the server speaks MCP on stdin/stdout; --list shows the tools it would offer)\n" }
    }
    die "usage: hearth mcp [--list [--all]]\n" if $all && !$list;
    my $mcp = Hearth::MCP->new(cli => $self);
    if ($list) { $self->say($mcp->list_text(all => $all)); return 0 }
    return $mcp->serve;
}

sub cmd_version ($self, @) { $self->say("hearth $Hearth::VERSION"); return 0 }

sub cmd_help ($self, @) {
    $self->say(<<"EOT");
hearth $Hearth::VERSION -- one package, features enabled per machine from config

usage: hearth <command> [options]

  status [<feature>]     what is enabled here and whether it is running (exit 1 if not)
  features               the features this version knows, with their footprints
  enable <feature>...    turn a feature on: install its packages, tie its units to
                         hearth.target, start it      (writes /etc/hearth/config.d/<feature>.yml)
  disable <feature>...   turn it off: stop + mask its units ("off" is asserted)
  forget <feature>       take a disabled feature off the machine: its packages (and what only they
                         pulled in), the config hearth wrote for it, hearth's masks; its data stays
                         (mailboxes, repository, keys, the database) unless --data
  start|stop|restart [<feature>]   the feature's units, or all of Hearth (hearth.target)
  apply                  make the machine match the config (what enable/disable run;
                         hearth-apply.service runs `apply --boot` before hearth.target)
  config                 print the effective config and where it came from
  logs [<feature>] [-f] [--lines N] [--since=<when>]   journal of the feature's units (or all of Hearth)
  doctor                 every check in one place (exit 1 if anything is wrong)
  fleet [status|doctor] [<node>...]   the same, for every node in fleet.nodes, through its fleet listener
  fleet overview [--json|--cached]   the fleet grid: every node, every feature, ok/PROBLEM/down (what the admin page shows;
                         --write is what hearth-fleet-refresh.timer runs every minute on a master: it keeps the
                         overview in the realm's database and in a file; --cached, or a node that asks no nodes, reads that)
  fleet upgrade [--serial] [--parallel <n>] [--canary <node>] [<node>...]
                         the hearthd upgrade on every node as a job: one node first (the canary), then waves of one node
                         per pool at once, the masters after, this node last; stops at a failed upgrade (--serial: one
                         node after the other in fleet.nodes order; --parallel <n>: at most n nodes in a wave)
  fleet apply [--serial] [--parallel <n>] [--canary <node>] [<node>...]   hearth apply on every node as a job, in the same waves
  fleet security [--json] [<node>...]   every node's `hearth security facts` through its listener, ten nodes at a time: one line of
                         counts per node (--json: every node's document; exit 1 when a node did not answer)
  fleet key              this node's master key (made once, root only); prints the line the nodes allow
  fleet allow "<line>" --from <addr>   let that master ask this node (hearth fleet allow lists them; deny removes one)
  fleet nodes            every node's fleet listener: answering, its certificate name, hearthd, last contact
  fleet ask <node> status|doctor|features|security   a node's hearth --json <verb> through its listener (signed)
  fleet run <node> apply|upgrade   start the job on the node through its listener and follow it (job <node> <id>)
  fleet exec <node> <verb> [<arg>...]   run hearth <verb> on that node through its listener (root there, no stdin)
  fleet trust <node> <name>   pin a node's certificate name by hand (a node of another realm); forget <node> clears a pin
  fleet requests [list|add <kind> [<json>]|run|cancel <id>]   the admin page's requests in the realm's database: list, queue,
                         cancel; run is what hearth-fleet-requests.timer does every minute (the features' facts, then the queue)
  security facts [--json] [--section <a,b>] [--fresh]
                         this node's security facts as one JSON document (os, packages, users, persistence, network,
                         files, access, app): hashes, fingerprints, modes and counts, never a secret; the slow parts are
                         cached a day (--fresh ignores that); without --json one line per section (docs/security.md)
  export                 the realm's identity as a bundle (secrets inside: pipe it) for another node's import
  import                 join the realm described by a bundle on stdin: ssh a 'sudo hearth export' | ssh b 'sudo hearth import'
  mcp [--list]           serve the Model Context Protocol on stdin/stdout: every verb here as a tool for an
                         MCP client (claude mcp add <name> -- ssh <node> sudo hearth mcp); --list shows the tools
  <feature> <verb>       a feature's own commands, e.g. hearth registrar domains,
                         hearth db status, hearth account list  (hearth <feature> help); where the feature is
                         off and fleet.nodes is set, it runs on a node that has it
  notifications ...      the same as hearth account notifications ... (ls, kinds, send, purge)
  version | help

options: --force (-f)  enable past the RAM check     --dry-run (-n)  show, change nothing
         --data        with forget: remove the feature's data as well
         --no-install  apply without installing packages (configs, migrations, restarts still happen; an upgrade runs this)
         --boot        what hearth-apply.service runs: no installs, no module work, unit starts are queued
         --json  machine-readable status/features/config    --verbose (-v)   --quiet (-q)

config: /etc/hearth/hearth.conf + /etc/hearth/config.d/*.yml (drop-ins override)
manifests: /usr/share/hearth/features/   state: /var/lib/hearth/
EOT
    return 0;
}

sub usage ($self, $rc, $msg = undef) {
    $self->say_err("hearth: $msg") if $msg;
    $self->say_err("usage: hearth status|features|enable|disable|forget|start|stop|restart|apply|config|logs|doctor|fleet|security|export|import|mcp|<feature> <verb>|version|help  (hearth help for details)");
    return $rc;
}

# ---- helpers ---------------------------------------------------------------

# the UNITS column: each unit with its state, then the module's own line
sub _units_text ($row, $empty = '-') {
    my @parts = map { $_->{status} ? "$_->{unit} $_->{status}" : $_->{unit} } @{ $row->{units} };
    push @parts, $row->{module_text} if defined $row->{module_text} && length $row->{module_text};
    return join('  ', @parts) || $empty;
}

sub lock ($self) {
    return undef if $self->{opt}{'dry-run'};
    return lock_file($ENV{HEARTH_LOCK} // LOCK);
}

sub footprint_check ($self, $name) {
    my @enabled = grep { $_ ne $name && $self->features->exists($_) } $self->config->enabled_features;
    my $fp = $self->features->footprint(@enabled, $name);
    my $mem = $self->node->mem_total_mb;
    my $avail = $self->node->disk_avail_mb;
    my $new = $self->features->get($name)->{footprint};
    return {
        need_ram => $fp->{ram_mb}, total_ram => $mem, over_ram => (defined $mem && $fp->{ram_mb} > $mem) ? 1 : 0,
        need_disk => $new->{disk_mb}, avail_disk => $avail, over_disk => (defined $avail && $new->{disk_mb} > $avail) ? 1 : 0,
    };
}

# one feature's status as data
sub feature_row ($self, $name, $cfg = undef) {
    $cfg //= $self->config->load;
    my $m    = $self->features->get($name);
    my $fcfg = $cfg->{features}{$name};
    my ($units, $mask, $manager) = $self->features->units_for($name, $fcfg // {}, $self->module_if_any($name));
    my $enabled = $fcfg && bool($fcfg->{enabled}) ? 1 : 0;
    my $state = $enabled ? 'enabled' : (defined $fcfg || $self->state->managed($name)) ? 'off' : '-';
    my $sd = $self->systemd;
    my $listening = $self->node->listening_ports;
    my (@u, @warn, $problem);
    for my $unit (@$units, @$mask) {
        my $st = $sd->show($unit);
        my $status = $st->{LoadState} eq 'not-found' ? 'not installed'
                   : $st->{LoadState} eq 'masked'    ? 'masked'
                   : $st->{ActiveState} eq 'active'  ? 'active'
                   : $st->{ActiveState} eq 'failed'  ? 'FAILED'
                   : $st->{ActiveState};
        my $should_run = $enabled && grep { $_ eq $unit } @$units;
        $problem = 1 if $should_run && $status ne 'active';
        $problem = 1 if !$enabled && $state eq 'off' && $status eq 'active';
        # wanted: this unit should run for the feature (the masks it asserts off are listed too, for the eye -- and the fleet overview must not count them as down)
        push @u, { unit => $unit, status => $status, tied => ($sd->has_want($unit) ? JSON::PP::true : JSON::PP::false), wanted => ($should_run ? JSON::PP::true : JSON::PP::false) };
    }
    push @u, { unit => "(managed by $manager)", status => '' } if $manager && !@$units;
    if ($enabled) {
        for my $req (grep { !($cfg->{features}{$_} && bool($cfg->{features}{$_}{enabled})) } @{ $m->{requires} }) {
            push @warn, "$name needs $req enabled (sudo hearth enable $req)";
            $problem = 1;
        }
    }
    my ($module_text, $extra);
    if ($m->{module} && $enabled) {                       # the module's view of its config
        my $mod = eval { $self->module($name) };
        if ($mod) {
            my $c = $mod->check;
            push @warn, map { "$name: $_" } @{ $c->{problems} // [] }, @{ $c->{notes} // [] };
            $problem = 1 if @{ $c->{problems} // [] };
            $module_text = $mod->status_text;
            $extra = $mod->status_extra if $mod->can('status_extra');
        }
        else { push @warn, "$name: module failed to load: " . errmsg($@); $problem = 1 }
    }
    my @on = $enabled ? grep { $listening->{$_} } @{ $m->{ports} } : ();   # a port is only "ours" when the feature is on
    for my $pkg (sort keys %{ $m->{certified} }) {
        my $v = $self->node->pkg_version($pkg) // next;
        my $ok = Hearth::Node::version_certified($v, $m->{certified}{$pkg});
        push @warn, "$name: $pkg $v is untested with hearth $Hearth::VERSION (certified: " . join(', ', @{ $m->{certified}{$pkg} }) . ")"
            if defined $ok && !$ok;
    }
    return {
        name => $name, state => $state, enabled => ($enabled ? JSON::PP::true : JSON::PP::false),
        units => \@u, listening => join(',', @on), ports => $m->{ports}, manager => $manager,
        footprint => $m->{footprint}, warnings => \@warn, problem => ($problem ? JSON::PP::true : JSON::PP::false),
        module => $m->{module}, module_text => $module_text, %{ $extra // {} },
    };
}

sub feature_line ($self, $name) {
    $self->reread_config;
    my $r = $self->feature_row($name);
    return sprintf '%s: %s  %s%s', $name, $r->{state},
        _units_text($r, '(no units)'),
        $r->{listening} ? "  listening: $r->{listening}" : '';
}

1;
