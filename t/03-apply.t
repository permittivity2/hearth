# The reconcile step against a fake systemctl/apt/dpkg: every command is
# recorded, unit states are a hash we control, and etc_dir is a temp dir.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Features;
use Hearth::Systemd;
use Hearth::Node;
use Hearth::State;
use Hearth::Apply;
use Hearth::Util qw(spew_atomic slurp);

my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/web.yml", "name: web\nsummary: w\npackages: [nginx]\nunits: [nginx.service]\nports: [80]\n");
spew_atomic("$d/features/db.yml", <<'EOT');
name: db
summary: d
packages: [postgresql]
managers:
  systemd: { units: [postgresql.service] }
  patroni: { units: [], mask: [postgresql.service] }
default_manager: systemd
EOT

# ---- the fake world ----
my (%unit, %pkg, @cmds, %auto, %deps, %via, @removed, %prio, %archprio, @manual);
my $hearthd_depends = 'perl:any, perl (>= 5.36), libdbi-perl, libdbd-pg-perl, systemd, apt';   # what dpkg says of the installed hearthd
my $runner = sub (@cmd) {
    push @cmds, join ' ', @cmd;
    my $prog = shift @cmd;
    if ($prog eq 'systemctl') {
        shift @cmd while @cmd && $cmd[0] =~ /^--/ && $cmd[0] ne '--';
        my $verb = shift @cmd;
        if ($verb eq 'show') {
            my $u = $cmd[-1];
            my $s = $unit{$u} // { LoadState => 'not-found', ActiveState => 'inactive' };
            return (0, join('', map { "$_=" . ($s->{$_} // '') . "\n" } qw(LoadState ActiveState SubState UnitFileState FragmentPath)), '');
        }
        my $runtime = grep { $_ eq '--runtime' } @cmd;
        shift @cmd while @cmd && $cmd[0] =~ /^--/ && $cmd[0] ne '--';   # --no-block, --quiet, --runtime
        shift @cmd if @cmd && $cmd[0] eq '--';
        for my $u (@cmd) {
            if    ($verb eq 'mask')   { $unit{$u} = { %{ $unit{$u} // {} }, LoadState => 'masked', ActiveState => 'inactive', UnitFileState => ($runtime ? 'masked-runtime' : 'masked') } }
            elsif ($verb eq 'unmask') {   # the kind must match: a persistent unmask leaves a runtime mask, and the other way round
                my $is_rt = ($unit{$u}{UnitFileState} // '') eq 'masked-runtime';
                next if ($runtime && !$is_rt) || (!$runtime && $is_rt);
                $unit{$u}{LoadState} = $pkg{ $unit{$u}{pkg} // '' } ? 'loaded' : 'not-found'; $unit{$u}{UnitFileState} = 'disabled';
            }
            elsif ($verb eq 'start')  { return (1, '', "Unit $u not found.") if ($unit{$u}{LoadState} // '') ne 'loaded'; $unit{$u}{ActiveState} = 'active' }
            elsif ($verb eq 'stop')   { $unit{$u}{ActiveState} = 'inactive' }
            elsif ($verb eq 'disable') { }
        }
        return (0, '', '');
    }
    if ($prog eq 'dpkg-query') {
        my ($fmt) = grep { /^-f=/ } @cmd;
        # every installed package with its priority and Essential flag (optional/no unless %prio says); hearthd's Depends
        return (0, join('', map { "$_\t" . ($prio{$_}[0] // 'optional') . "\t" . ($prio{$_}[1] // 'no') . "\n" } sort keys %pkg), '') if $fmt =~ /Priority/;
        return $cmd[-1] eq 'hearthd' ? (0, "$hearthd_depends\n\n", '') : (1, '', 'no packages found') if $fmt =~ /Depends/;
        my $p = $cmd[-1]; return $pkg{$p} ? (0, "installed $pkg{$p}", '') : (1, '', 'no packages found');
    }
    if ($prog eq 'apt-mark') {
        if ($cmd[0] eq 'manual') { my @p = @cmd[ (grep { $cmd[$_] eq '--' } 0 .. $#cmd)[0] + 1 .. $#cmd ]; push @manual, @p; delete $auto{$_} for @p; return (0, '', '') }
        return (0, join('', map { "$_\n" } sort grep { $pkg{$_} && $auto{$_} } keys %pkg), '');
    }
    if ($prog eq 'apt-cache') {   # a dependency tree we control, installed packages only
        my @p = @cmd[ (grep { $cmd[$_] eq '--' } 0 .. $#cmd)[0] + 1 .. $#cmd ];
        if ($cmd[0] eq 'show') {   # the archive's record: its Priority is the override's (Ubuntu calls openssl important)
            return (0, join('', map { "Package: $_\nPriority: $archprio{$_}\n\n" } grep { $archprio{$_} } @p), '');
        }
        if ($cmd[0] eq 'depends') {
            my (%seen, @out); my @q = @p;
            while (defined(my $x = shift @q)) { next if $seen{$x}++; push @out, $x; for my $dd (@{ $deps{$x} // [] }) { next unless $pkg{$dd}; push @out, "  Depends: $dd"; push @q, $dd } }
            return (0, join("\n", @out) . "\n", '');
        }
        if ($cmd[0] eq 'rdepends') {
            my @out;
            for my $x (@p) { push @out, $x, 'Reverse Depends:', (map { "  $_" } sort grep { $pkg{$_} && grep { $_ eq $x } @{ $deps{$_} // [] } } keys %pkg), (map { "    $_" } @{ $via{$x} // [] }) }   # 4 spaces: through a Provides, installed or not
            return (0, join("\n", @out) . "\n", '');
        }
    }
    if ($prog eq 'apt-get') {
        return (0, '', '') if $cmd[-1] eq 'update';
        my @i = @cmd[ (grep { $cmd[$_] eq '--' } 0 .. $#cmd)[0] + 1 .. $#cmd ];
        if (my ($verb) = grep { /^(?:remove|purge)$/ } @cmd) {
            my $sim = grep { $_ eq '-s' } @cmd;
            my %going = map { $_ => 1 } grep { $pkg{$_} } @i;
            my $more = 1;   # apt takes the dependents of what goes
            while ($more) { $more = 0; for my $x (grep { $pkg{$_} && !$going{$_} } keys %pkg) { if (grep { $going{$_} } @{ $deps{$x} // [] }) { $going{$x} = 1; $more = 1 } } }
            my @g = sort keys %going;
            unless ($sim) {
                for my $x (@g) { delete $pkg{$x}; for my $u (grep { ($unit{$_}{pkg} // '') eq $x } keys %unit) { $unit{$u}{LoadState} = 'not-found' unless $unit{$u}{LoadState} eq 'masked'; $unit{$u}{ActiveState} = 'inactive' } }
                push @removed, @g;
            }
            return (0, join('', map { $sim ? ($verb eq 'purge' ? 'Purg' : 'Remv') . " $_ [1.0]\n" : "Removing $_ (1.0) ...\n" . ($verb eq 'purge' ? "Purging configuration files for $_ (1.0) ...\n" : '') } @g), '');
        }
        for my $p (@i) {   # "postinst": the unit appears, and starts unless masked
            $pkg{$p} = '1.26.0-1';
            my $u = $p eq 'nginx' ? 'nginx.service' : 'postgresql.service';
            $unit{$u}{pkg} = $p;
            if (($unit{$u}{LoadState} // '') eq 'masked') { $unit{$u}{ActiveState} = 'inactive' }
            else { $unit{$u} = { %{ $unit{$u} // {} }, LoadState => 'loaded', ActiveState => 'active', UnitFileState => 'enabled' } }
        }
        return (0, '', '');
    }
    return (0, '', '');
};

sub world {
    my %o = @_;
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $sd  = Hearth::Systemd->new(runner => $runner, etc_dir => "$d/etc", no_block => delete($o{no_block}) // 0);
    return ($cfg, $sd, Hearth::Apply->new(
        config => $cfg, features => Hearth::Features->new(dir => "$d/features"), systemd => $sd,
        node => Hearth::Node->new(runner => $runner, proc => "$d/noproc"),
        state => Hearth::State->new(path => "$d/state/state.yml"), %o,
    ));
}

# 1. nothing configured, nothing installed: no-op
my ($cfg, $sd, $apply) = world();
my $r = $apply->run;
is_deeply $r, { changed => [], warnings => [], errors => [] }, 'empty config, empty box: nothing to do';

# 2. enable web: install (pre-masked), unmask, tie, take over boot wiring, start
$cfg->set_feature('web', enabled => 1);
@cmds = ();
($cfg, $sd, $apply) = world();
$r = $apply->run;
is_deeply $r->{errors}, [], 'no errors' or diag explain $r;
like "@{$r->{changed}}", qr/installed nginx.*unmasked nginx\.service.*tied nginx\.service.*started nginx\.service/, 'enable sequence' or diag explain $r;
my @sc = grep { /^systemctl/ } @cmds;
my ($mask_i)    = grep { $cmds[$_] =~ /systemctl .*mask --runtime -- nginx\.service/ } 0 .. $#cmds;
ok((grep { /systemctl .*unmask --runtime -- nginx\.service/ } @cmds), 'the pre-install mask is a runtime one, and is lifted as such');
is scalar(grep { /systemctl .*unmask --runtime -- nginx\.service/ } @cmds), 1, 'lifted once (right after the install, whatever systemd says)';
my ($install_i) = grep { $cmds[$_] =~ /^apt-get .*install/ } 0 .. $#cmds;
ok(defined $mask_i && defined $install_i && $mask_i < $install_i, 'masked before apt install') or diag "mask=$mask_i install=$install_i";
is $unit{'nginx.service'}{ActiveState}, 'active', 'nginx running';
is $unit{'nginx.service'}{LoadState}, 'loaded', 'nginx unmasked';
ok !(grep { /--no-block/ } @cmds), 'an interactive apply waits for its starts';
ok -l "$d/etc/hearth.target.wants/nginx.service", 'wants symlink written';
like slurp("$d/etc/nginx.service.d/hearth.conf"), qr/PartOf=hearth\.target/, 'PartOf drop-in written';
ok((grep { /daemon-reload/ } @sc), 'daemon-reload after writing ties');
like slurp("$d/state/state.yml"), qr/managed:\n\s+web:/, 'web recorded as managed';
unlike slurp("$d/state/masked-units"), qr/nginx/, 'nginx not listed as masked any more';

# 3. second run is a no-op
@cmds = ();
($cfg, $sd, $apply) = world();
$r = $apply->run;
is_deeply $r->{changed}, [], 'idempotent' or diag explain $r;
ok !(grep { /daemon-reload|start|mask/ } @cmds), 'no changing commands on a no-op run';

# 4. a stock wants link from apt's postinst is taken over
mkdir "$d/etc/multi-user.target.wants";
symlink '/usr/lib/systemd/system/nginx.service', "$d/etc/multi-user.target.wants/nginx.service";
($cfg, $sd, $apply) = world();
$r = $apply->run;
like "@{$r->{changed}}", qr/took over nginx\.service/, 'stock boot wiring removed';
ok((grep { /systemctl --no-ask-password disable --quiet -- nginx\.service/ } @cmds), 'systemctl disable called');
unlink "$d/etc/multi-user.target.wants/nginx.service";

# 5. --boot with a missing package: warning, not an error, nothing started
$cfg->set_feature('db', enabled => 1);
($cfg, $sd, $apply) = world(install => 0);
$r = $apply->run;
is_deeply $r->{errors}, [], 'no error at boot for a missing package';
like "@{$r->{warnings}}", qr/db: packages not installed \(postgresql\)/, 'boot warns about the missing package';
ok !$pkg{postgresql}, 'nothing installed at boot';

# 5b. --boot (inside hearth-apply.service) with web enabled and nginx stopped:
#     the start is queued with --no-block, never awaited (the unit is ordered
#     After=hearth-apply.service -- waiting would deadlock the boot)
$unit{'nginx.service'}{ActiveState} = 'inactive';
@cmds = ();
($cfg, $sd, $apply) = world(install => 0, no_block => 1);
$r = $apply->run;
is_deeply $r->{errors}, [], 'no errors at boot' or diag explain $r;
like "@{$r->{changed}}", qr/web: queued start of nginx\.service/, 'boot reports the start as queued' or diag explain $r;
ok((grep { $_ eq 'systemctl --no-ask-password start --no-block -- nginx.service' } @cmds), 'boot start uses --no-block') or diag explain \@cmds;
is $unit{'nginx.service'}{ActiveState}, 'active', 'nginx started';

# 6. disable web: stop, mask, untie; state stays managed
$cfg->set_feature('web', enabled => 0);
($cfg, $sd, $apply) = world(only => ['web']);
$r = $apply->run;
like "@{$r->{changed}}", qr/web: stopped nginx\.service, masked nginx\.service, untied nginx\.service/, 'disable sequence' or diag explain $r;
is $unit{'nginx.service'}{LoadState}, 'masked', 'nginx masked';
ok !-e "$d/etc/hearth.target.wants/nginx.service", 'wants link gone';
ok !-e "$d/etc/nginx.service.d/hearth.conf", 'drop-in gone';
like slurp("$d/state/masked-units"), qr/^nginx\.service$/m, 'nginx recorded as masked (for purge)';

# 7. db under patroni: the stock unit is masked, nothing started
$cfg->set_feature('db', enabled => 1, manager => 'patroni');
($cfg, $sd, $apply) = world(only => ['db']);
$r = $apply->run;
is_deeply $r->{errors}, [], 'patroni: no errors' or diag explain $r;
like "@{$r->{changed}}", qr/masked postgresql\.service.*installed postgresql/, 'patroni: stock unit held masked, then installed';
is $unit{'postgresql.service'}{ActiveState}, 'inactive', 'postgresql unit not running';

# 8. a daemon running outside hearth is reported, not touched
unlink "$d/config.d/web.yml";
delete $unit{'nginx.service'}{LoadState}; $unit{'nginx.service'} = { LoadState => 'loaded', ActiveState => 'active', pkg => 'nginx' };
unlink "$d/state/state.yml";                  # forget hearth ever managed web
($cfg, $sd, $apply) = world(only => ['web']);
$r = $apply->run;
is_deeply $r->{changed}, [], 'unmanaged running daemon untouched';
like "@{$r->{warnings}}", qr/web: nginx\.service is running but the feature is not enabled/, 'and reported';

# 8b. two features share a unit (web and edge both run nginx): the one that is off neither
# complains that it runs nor stops it
spew_atomic("$d/features/edge.yml", "name: edge\nsummary: e\npackages: [nginx]\nunits: [nginx.service]\nports: [80]\n");
$cfg->set_feature('web', enabled => 1);
($cfg, $sd, $apply) = world(only => ['edge']);
$r = $apply->run;
is_deeply [ grep { /edge/ } @{ $r->{warnings} } ], [], 'edge off, web on: no complaint about nginx';
$cfg->set_feature('edge', enabled => 0);
@cmds = ();
($cfg, $sd, $apply) = world(only => ['edge']);
$r = $apply->run;
ok !(grep { /systemctl .*(stop|mask) .*nginx\.service/ } @cmds), 'edge disabled: nginx (web\'s too) left running' or diag explain \@cmds;
is_deeply [ grep { /edge: .*nginx/ } @{ $r->{changed} } ], [], 'and nothing claimed';
unlink "$d/config.d/edge.yml", "$d/features/edge.yml";
$cfg->set_feature('web', enabled => 0); unlink "$d/config.d/web.yml";

# 9. dry-run changes nothing
$cfg->set_feature('web', enabled => 0);
@cmds = ();
my $sd_dry = Hearth::Systemd->new(runner => $runner, etc_dir => "$d/etc", dry_run => 1);
($cfg) = world();
$r = Hearth::Apply->new(config => $cfg, features => Hearth::Features->new(dir => "$d/features"), systemd => $sd_dry,
    node => Hearth::Node->new(runner => $runner, dry_run => 1), state => Hearth::State->new(path => "$d/state/s2.yml", dry_run => 1), only => ['web'])->run;
like "@{$r->{changed}}", qr/stopped nginx/, 'dry-run reports what it would do';
is $unit{'nginx.service'}{ActiveState}, 'active', 'dry-run did not stop anything';
ok !(grep { /^systemctl --no-ask-password (stop|mask)/ } @cmds), 'dry-run issued no changing systemctl';

# version certification
is Hearth::Node::version_certified('1.26.0-1ubuntu2', ['1.26', '1.28']), 1, 'prefix match';
is Hearth::Node::version_certified('1.27.1-1', ['1.26', '1.28']), 0, 'untested version';
is Hearth::Node::version_certified('1:1.26.0-1', ['1.26']), 1, 'epoch stripped';
is Hearth::Node::version_certified('1.260.1', ['1.26']), 0, 'no false prefix match';
is Hearth::Node::version_certified('9', []), undef, 'nothing certified';

# 9. install vs reconcile: --no-install (what an upgrade's postinst runs) still does the
#    features' own work; --boot does none of it; a full apply does both
{
    spew_atomic("$d/features/hooky.yml", "name: hooky\nsummary: h\nmodule: Hearth::Module::Hooky\nunits: []\n");
    { package Hearth::Module::Hooky; use parent 'Hearth::Module'; our @calls; sub prepare ($self) { push @calls, 'prepare'; return ('prepared') } sub reconcile ($self) { push @calls, 'reconcile'; return ('reconciled') } }
    $INC{'Hearth/Module/Hooky.pm'} = 1;
    my $hooky = Hearth::Module::Hooky->new(name => 'hooky', config => $cfg, fcfg => { enabled => 1 });
    $cfg->set_feature('hooky', enabled => 1);
    my ($c2, $s2, $a2) = world(install => 0, reconcile => 1, modules => sub ($n) { $hooky });
    @Hearth::Module::Hooky::calls = (); my $n0 = scalar @cmds;
    my $r2 = $a2->run;
    is_deeply \@Hearth::Module::Hooky::calls, ['prepare', 'reconcile'], '--no-install: the module hooks run' or diag explain $r2;
    like "@{ $r2->{changed} }", qr/hooky: prepared.*hooky: reconciled/, 'and report what they did';
    ok !grep({ /^apt-get .*install/ } @cmds[$n0 .. $#cmds]), 'without apt';
    ($c2, $s2, $a2) = world(install => 0, modules => sub ($n) { $hooky });      # --boot: reconcile follows install (off)
    @Hearth::Module::Hooky::calls = ();
    $a2->run;
    is_deeply \@Hearth::Module::Hooky::calls, [], '--boot: no module work';
    ($c2, $s2, $a2) = world(modules => sub ($n) { $hooky });
    @Hearth::Module::Hooky::calls = ();
    $a2->run;
    is_deeply \@Hearth::Module::Hooky::calls, ['prepare', 'reconcile'], 'a full apply: both';
    $cfg->set_feature('hooky', enabled => 0);
}

# 9b. a partial apply (hearth enable X): the daemons here whose view of the config changed with the switch are reconciled
#     too (a restart: the API daemon answers billing at once), the others not; not when the catch-up is held back
{
    spew_atomic("$d/features/$_.yml", "name: $_\nsummary: s\nmodule: Hearth::Module::Svc\nunits: []\n") for qw(svc calm);
    spew_atomic("$d/features/flip.yml", "name: flip\nsummary: f\nmodule: Hearth::Module::Flip\nunits: []\n");
    { package Hearth::Module::Svc; use parent 'Hearth::Module'; our (@calls, %changed);
      sub config_restarts ($self) { 1 } sub config_changed ($self) { return ($changed{ $self->name }, {}) }
      sub reconcile ($self) { push @calls, $self->name; return ('restarted hearth-' . $self->name . ' (its configuration changed: features)') } }
    { package Hearth::Module::Flip; use parent 'Hearth::Module'; sub reconcile ($self) { return () } }
    $INC{'Hearth/Module/Svc.pm'} = 1; $INC{'Hearth/Module/Flip.pm'} = 1;
    my %mods = (svc => Hearth::Module::Svc->new(name => 'svc', config => $cfg, fcfg => { enabled => 1 }), calm => Hearth::Module::Svc->new(name => 'calm', config => $cfg, fcfg => { enabled => 1 }),
                flip => Hearth::Module::Flip->new(name => 'flip', config => $cfg, fcfg => { enabled => 1 }));
    $cfg->set_feature($_, enabled => 1) for qw(svc calm flip);
    %Hearth::Module::Svc::changed = (svc => ['features'], calm => []);
    @Hearth::Module::Svc::calls = ();
    my (undef, undef, $a3) = world(install => 0, reconcile => 1, only => ['flip'], modules => sub ($n) { $mods{$n} });
    my $r3 = $a3->run;
    is_deeply \@Hearth::Module::Svc::calls, ['svc'], 'enable flip: the daemon whose view changed is reconciled, the calm one not' or diag explain $r3;
    like "@{ $r3->{changed} }", qr/svc: restarted hearth-svc \(its configuration changed: features\)/, 'and says so';
    @Hearth::Module::Svc::calls = ();
    (undef, undef, $a3) = world(install => 0, reconcile => 1, only => ['flip'], catchup => 0, modules => sub ($n) { $mods{$n} });
    $a3->run;
    is_deeply \@Hearth::Module::Svc::calls, [], 'catchup held back (hearth enable a b c, all but the last): not yet';
    @Hearth::Module::Svc::calls = ();
    (undef, undef, $a3) = world(install => 0, reconcile => 1, only => ['svc'], modules => sub ($n) { $mods{$n} });
    $a3->run;
    is_deeply \@Hearth::Module::Svc::calls, ['svc'], 'the feature switched itself: reconciled once, not twice';
    %Hearth::Module::Svc::changed = (svc => undef, calm => undef);
    @Hearth::Module::Svc::calls = ();
    (undef, undef, $a3) = world(install => 0, reconcile => 1, only => ['flip'], modules => sub ($n) { $mods{$n} });
    $a3->run;
    is_deeply \@Hearth::Module::Svc::calls, [], 'no record yet (the first apply after an upgrade): nothing';
    $cfg->set_feature($_, enabled => 0) for qw(svc calm flip);
}

# 10. forget: a disabled feature's packages go (with what only they pulled in), hearth's mask
#     comes off, the state forgets it; data stays unless asked; the module's hooks run
{
    %deps = (nginx => ['nginx-common', 'libssl'], postgresql => ['postgresql-18'], 'postgresql-18' => ['postgresql-common', 'libssl', 'libpq5'], 'postgresql-common' => ['perl-base']);
    $pkg{$_} = '1.0' for qw(nginx nginx-common libssl postgresql postgresql-18 postgresql-common libpq5 perl-base);
    %auto = map { $_ => 1 } qw(nginx-common libssl postgresql-18 postgresql-common libpq5);   # perl-base: asked for by the admin
    $unit{'nginx.service'}      = { LoadState => 'masked', ActiveState => 'inactive', UnitFileState => 'masked', pkg => 'nginx' };
    $unit{'postgresql.service'} = { LoadState => 'loaded', ActiveState => 'active', pkg => 'postgresql' };
    $cfg->set_feature('web', enabled => 0); $cfg->set_feature('db', enabled => 1, manager => 'systemd');
    my $st = Hearth::State->new(path => "$d/state/state.yml"); $st->manage('web'); $st->note_masked('nginx.service'); $st->save;

    ($cfg, $sd, $apply) = world(only => ['db']);
    like exception(sub { $apply->forget('db') }), qr/^db is enabled; `sudo hearth disable db` first/, 'an enabled feature is not forgotten';

    # dry run: apt is asked to simulate, nothing changes
    @cmds = (); @removed = ();
    $r = Hearth::Apply->new(config => $cfg, features => Hearth::Features->new(dir => "$d/features"), systemd => Hearth::Systemd->new(runner => $runner, etc_dir => "$d/etc", dry_run => 1),
        node => Hearth::Node->new(runner => $runner, dry_run => 1), state => Hearth::State->new(path => "$d/state/state.yml", dry_run => 1))->forget('web');
    is_deeply $r->{errors}, [], 'dry run: no errors' or diag explain $r;
    like "@{$r->{changed}}", qr/web: removed nginx nginx-common.*unmasked nginx\.service/, 'dry run says what would go' or diag explain $r;
    ok((grep { $_ eq 'apt-get -q -y -s remove -- nginx nginx-common' } @cmds), 'apt-get -s') or diag explain \@cmds;
    ok $pkg{nginx} && !@removed, 'nothing removed'; is $unit{'nginx.service'}{LoadState}, 'masked', 'still masked';
    like slurp("$d/state/state.yml"), qr/^\s+web:/m, 'state still lists web';

    # the real thing
    @cmds = (); @removed = ();
    ($cfg, $sd, $apply) = world(only => ['web']);
    $r = $apply->forget('web');
    is_deeply $r->{errors}, [], 'no errors' or diag explain $r;
    like "@{$r->{changed}}", qr/web: removed nginx nginx-common/, 'the package and what only it pulled in' or diag explain $r;
    is_deeply \@removed, [qw(nginx nginx-common)], 'exactly those';
    ok $pkg{libssl}, 'a library something else needs stays';
    ok((grep { $_ eq 'apt-get -q -y remove -- nginx nginx-common' } @cmds), 'apt-get remove, by name, no purge, no autoremove') or diag explain \@cmds;
    like "@{$r->{changed}}", qr/unmasked nginx\.service/, "hearth's mask comes off";
    is $unit{'nginx.service'}{LoadState}, 'not-found', 'the unit went with the package';
    unlike slurp("$d/state/state.yml"), qr/^\s+web:/m, 'state no longer lists web as managed';
    unlike slurp("$d/state/masked-units"), qr/nginx/, 'mask note gone';
    is_deeply $r->{kept}, [], 'nothing kept for a feature without a module';
    @cmds = (); ($cfg, $sd, $apply) = world(only => ['web']); $r = $apply->forget('web');
    is_deeply [ @{ $r->{changed} }, @{ $r->{errors} } ], [], 'forgetting again changes nothing' or diag explain $r;

    # a package another enabled feature names stays
    spew_atomic("$d/features/static.yml", "name: static\nsummary: s\npackages: [nginx]\nunits: []\n");
    $pkg{nginx} = '1.0'; $cfg->set_feature('web', enabled => 1); $cfg->set_feature('static', enabled => 0);
    @cmds = (); ($cfg, $sd, $apply) = world(only => ['static']); $r = $apply->forget('static');
    like "@{$r->{warnings}}", qr/static: kept nginx \(another enabled feature uses it\)/, 'a package another enabled feature uses stays';
    ok $pkg{nginx}, 'nginx still installed'; ok !(grep { /^apt-get .*remove/ } @cmds), 'no apt-get remove';
    unlink "$d/features/static.yml"; $cfg->set_feature('web', enabled => 0);

    # --data purges; a feature still requiring it is named; a masked stock unit is unmasked
    spew_atomic("$d/features/needy.yml", "name: needy\nsummary: n\nrequires: [db]\nunits: []\n");
    $cfg->set_feature('needy', enabled => 1); $cfg->set_feature('db', enabled => 0, manager => 'systemd');
    $unit{'postgresql.service'} = { LoadState => 'masked', ActiveState => 'inactive', UnitFileState => 'masked', pkg => 'postgresql' };
    $st = Hearth::State->new(path => "$d/state/state.yml"); $st->manage('db'); $st->note_masked('postgresql.service'); $st->save;
    @cmds = (); @removed = ();
    ($cfg, $sd, $apply) = world(only => ['db']); $r = $apply->forget('db', data => 1);
    is_deeply $r->{errors}, [], 'no errors' or diag explain $r;
    like "@{$r->{warnings}}", qr/db: needy still requires db and is enabled/, 'a dependent still enabled is named';
    is_deeply \@removed, [qw(libpq5 postgresql postgresql-18 postgresql-common)], 'the metapackage, the server and their private dependencies; perl-base (asked for) and libssl (nginx still needs it) stay';
    ok((grep { $_ eq 'apt-get -q -y purge -- postgresql libpq5 postgresql-18 postgresql-common' } @cmds), '--data purges') or diag explain \@cmds;
    like "@{$r->{changed}}", qr/db: purged libpq5 postgresql postgresql-18 postgresql-common/, 'reported as purged';
    ok $pkg{libssl} && $pkg{'perl-base'}, 'libssl and perl-base still installed';
    is $unit{'postgresql.service'}{LoadState}, 'not-found', 'stock unit unmasked and gone';
    unlink "$d/features/needy.yml"; unlink "$d/config.d/needy.yml";

    # a ring of packages that only need each other goes (php -> php8.5 -> php8.5-fpm, and php8.5
    # "depends" on php through a name it provides); a package depending on it through a Provides
    # that is not installed does not anchor it (apt-cache lists those unfiltered)
    spew_atomic("$d/features/wm.yml", "name: wm\nsummary: w\npackages: [roundcube]\nunits: []\n");
    %deps = (%deps, roundcube => ['php', 'libjs-x'], php => ['php8.5'], 'php8.5' => ['php8.5-fpm'], 'php8.5-fpm' => ['php8.5-common'], 'php8.5-common' => ['php-common']);
    $pkg{$_} = '1.0' for qw(roundcube php libjs-x php8.5 php8.5-fpm php8.5-common php-common);
    $auto{$_} = 1 for qw(php libjs-x php8.5 php8.5-fpm php8.5-common php-common);
    %via = (php => ['uwsgi-plugin-php', 'php8.5']);
    $cfg->set_feature('wm', enabled => 0);
    @cmds = (); @removed = ();
    ($cfg, $sd, $apply) = world(only => ['wm']); $r = $apply->forget('wm');
    is_deeply $r->{errors}, [], 'no errors' or diag explain $r;
    is_deeply \@removed, [qw(libjs-x php php-common php8.5 php8.5-common php8.5-fpm roundcube)], 'the whole ring goes; the uninstalled dependent through a Provides does not anchor it' or diag explain \@removed;
    ok((grep { /^dpkg-query .* -- uwsgi-plugin-php$/ } @cmds), 'a dependent through a Provides is checked for being installed');
    unlink "$d/features/wm.yml"; unlink "$d/config.d/wm.yml"; %via = ();

    # a module's hooks: disabled, forget, data (kept), forget_data (--data); a db entry is never a file
    spew_atomic("$d/features/keeper.yml", "name: keeper\nsummary: k\nmodule: Hearth::Module::Keeper\nunits: []\n");
    { package Hearth::Module::Keeper; use parent 'Hearth::Module'; our @calls; our $box;
      sub disabled ($self) { push @calls, 'disabled'; return ('table dropped') }
      sub forget ($self)   { push @calls, 'forget'; return ('its file removed') }
      sub data ($self)     { return ({ what => 'the box', path => $box }, { what => 'the keeper schema', db => 1 }) } }
    $INC{'Hearth/Module/Keeper.pm'} = 1;
    mkdir "$d/box"; spew_atomic("$d/box/thing", "x\n"); $Hearth::Module::Keeper::box = "$d/box";
    my $keeper = Hearth::Module::Keeper->new(name => 'keeper', config => $cfg, fcfg => { enabled => 0 });
    $cfg->set_feature('keeper', enabled => 0);
    @Hearth::Module::Keeper::calls = ();
    ($cfg, $sd, $apply) = world(only => ['keeper'], modules => sub ($n) { $keeper }); $r = $apply->forget('keeper');
    is_deeply \@Hearth::Module::Keeper::calls, ['disabled', 'forget'], 'disabled, then forget';
    like "@{$r->{changed}}", qr/keeper: table dropped keeper: its file removed/, 'their changes reported';
    is_deeply [ map { $_->{what} } @{ $r->{kept} } ], ['the box', 'the keeper schema'], 'data kept, both kinds named';
    ok -f "$d/box/thing", 'the data is still there';
    ($cfg, $sd, $apply) = world(only => ['keeper'], modules => sub ($n) { $keeper }); $r = $apply->forget('keeper', data => 1);
    like "@{$r->{changed}}", qr/keeper: removed the box \(\Q$d\E\/box\)/, '--data: the default forget_data removes every path entry';
    ok !-e "$d/box", 'gone';
    is_deeply [ map { $_->{what} } @{ $r->{kept} } ], ['the keeper schema'], 'only the database entry is left to mention';
    unlink "$d/features/keeper.yml"; unlink "$d/config.d/keeper.yml";
}

# 10b. forget lifts every mask recorded for the feature, not only the units its module lists at that moment: a
#      module lists a unit only under a condition (the fleet's refresh timer while a key exists) -- disable
#      masked it while the condition held, and forget runs after it is gone
{
    spew_atomic("$d/features/shrinky.yml", "name: shrinky\nsummary: s\nmodule: Hearth::Module::Shrinky\nunits: [shrinky.service]\n");
    { package Hearth::Module::Shrinky; use parent 'Hearth::Module'; our $key = 1;
      sub units ($self) { return $key ? ('shrinky-refresh.timer') : () } }
    $INC{'Hearth/Module/Shrinky.pm'} = 1;
    my $shrinky = Hearth::Module::Shrinky->new(name => 'shrinky', config => $cfg, fcfg => { enabled => 0 });
    $unit{'shrinky.service'}       = { LoadState => 'loaded', ActiveState => 'active' };
    $unit{'shrinky-refresh.timer'} = { LoadState => 'loaded', ActiveState => 'active' };
    $cfg->set_feature('shrinky', enabled => 0);
    ($cfg, $sd, $apply) = world(only => ['shrinky'], modules => sub ($n) { $shrinky }); $r = $apply->run;
    is_deeply $r->{errors}, [], 'disable: no errors' or diag explain $r;
    like "@{$r->{changed}}", qr/masked shrinky\.service.*masked shrinky-refresh\.timer/, 'disable masks the unit the module lists while its condition holds' or diag explain $r;
    like slurp("$d/state/state.yml"), qr/^\s+shrinky-refresh\.timer: shrinky$/m, 'the mask is recorded for the feature';
    $Hearth::Module::Shrinky::key = 0;                     # the condition is gone: the module lists the timer no more
    ($cfg, $sd, $apply) = world(only => ['shrinky'], modules => sub ($n) { $shrinky }); $r = $apply->forget('shrinky');
    is_deeply $r->{errors}, [], 'forget: no errors' or diag explain $r;
    like "@{$r->{changed}}", qr/unmasked shrinky\.service/, 'the listed unit unmasked';
    like "@{$r->{changed}}", qr/unmasked shrinky-refresh\.timer/, 'and the one the module no longer lists, from the record' or diag explain $r;
    isnt $unit{'shrinky-refresh.timer'}{LoadState}, 'masked', 'the timer is not masked any more';
    unlike slurp("$d/state/masked-units"), qr/shrinky/, 'no mask note left';
    unlike slurp("$d/state/state.yml"), qr/shrinky/, 'the state forgot the feature';
    # a record of a unit someone unmasked by hand in between goes with the feature; a mask of another feature's is left
    $unit{'shrinky-refresh.timer'} = { LoadState => 'loaded', ActiveState => 'inactive' };
    $unit{'other.service'}         = { LoadState => 'masked', ActiveState => 'inactive', UnitFileState => 'masked' };
    my $st = Hearth::State->new(path => "$d/state/state.yml"); $st->manage('shrinky'); $st->note_masked_for('shrinky', 'shrinky-refresh.timer'); $st->note_masked_for('other', 'other.service'); $st->save;
    ($cfg, $sd, $apply) = world(only => ['shrinky'], modules => sub ($n) { $shrinky }); $r = $apply->forget('shrinky');
    is_deeply [ @{ $r->{errors} }, grep { /unmasked/ } @{ $r->{changed} } ], [], 'nothing to unmask' or diag explain $r;
    unlike slurp("$d/state/masked-units"), qr/shrinky/, 'the stale record is gone';
    like slurp("$d/state/masked-units"), qr/^other\.service$/m, "another feature's mask stays recorded";
    is $unit{'other.service'}{LoadState}, 'masked', 'and masked';
    $st = Hearth::State->new(path => "$d/state/state.yml"); $st->note_unmasked('other.service'); $st->save; delete $unit{'other.service'};
    unlink "$d/features/shrinky.yml", "$d/config.d/shrinky.yml";
}

# 11. forget never takes the system's packages: a feature listing openssl keeps it (apt's index calls it
#     important where dpkg's control file says optional) -- and with it what purging it would have taken
#     (ca-certificates, ssl-cert); a package another enabled feature lists is never taken along either;
#     Essential, a system priority, hearthd's own Depends and the list by name; a protected package among
#     the dependents is held and marked manual
{
    # the stock image: openssl manual, ca-certificates and ssl-cert depend on it; certbot pulled in python3-acme
    spew_atomic("$d/features/tls.yml", "name: tls\nsummary: t\npackages: [openssl, certbot]\nunits: []\n");
    %deps = (certbot => ['python3-acme', 'python3'], 'ca-certificates' => ['openssl'], 'ssl-cert' => ['openssl']);
    $pkg{$_} = '1.0' for qw(openssl certbot python3-acme python3 ca-certificates ssl-cert);
    %auto = ('python3-acme' => 1);
    %prio = ('ca-certificates' => ['standard', 'no'], python3 => ['important', 'no']);
    %archprio = (openssl => 'important', certbot => 'optional');
    $cfg->set_feature('tls', enabled => 0);
    # dry run first: the plan is made with simulations only
    @cmds = (); @removed = (); @manual = ();
    $r = Hearth::Apply->new(config => $cfg, features => Hearth::Features->new(dir => "$d/features"), systemd => Hearth::Systemd->new(runner => $runner, etc_dir => "$d/etc", dry_run => 1),
        node => Hearth::Node->new(runner => $runner, dry_run => 1), state => Hearth::State->new(path => "$d/state/state.yml", dry_run => 1))->forget('tls', data => 1);
    is_deeply $r->{errors}, [], 'dry run: no errors' or diag explain $r;
    like "@{$r->{changed}}", qr/tls: purged certbot python3-acme/, 'dry run: certbot and its own dependency would go';
    is_deeply $r->{kept_packages}, [ { package => 'openssl', reason => "Priority: important (apt's index)" } ], 'dry run: openssl kept, with the reason' or diag explain $r->{kept_packages};
    ok !(grep { /^apt-get -q -y (?:purge|remove) / } @cmds), 'dry run: simulations only' or diag explain \@cmds;
    ok $pkg{certbot} && !@removed, 'nothing removed';
    # the real thing
    @cmds = (); @removed = (); @manual = ();
    ($cfg, $sd, $apply) = world(only => ['tls']); $r = $apply->forget('tls', data => 1);
    is_deeply $r->{errors}, [], 'no errors' or diag explain $r;
    is_deeply \@removed, [qw(certbot python3-acme)], 'certbot and what only it pulled in go; openssl stays, and so does everything that needs it' or diag explain \@removed;
    ok $pkg{openssl} && $pkg{'ca-certificates'} && $pkg{'ssl-cert'} && $pkg{python3}, 'openssl, ca-certificates, ssl-cert and python3 still installed';
    is_deeply $r->{kept_packages}, [ { package => 'openssl', reason => "Priority: important (apt's index)" } ], 'openssl kept, with the reason' or diag explain $r->{kept_packages};
    like "@{$r->{changed}}", qr/tls: purged certbot python3-acme/, 'what went is reported';
    ok((grep { $_ eq 'apt-get -q -y purge -- certbot python3-acme' } @cmds), 'the purge names only those') or diag explain \@cmds;
    ok !(grep { /^apt-get -q -y purge -- .*openssl/ } @cmds), 'openssl never on a real purge line';
    is_deeply \@manual, [], 'nothing to mark: openssl was manual already';
    unlink "$d/features/tls.yml", "$d/config.d/tls.yml";

    # a package another enabled feature lists is never taken along: purging nginx would take the dav module
    spew_atomic("$d/features/dav.yml", "name: dav\nsummary: d\npackages: [libnginx-mod-http-dav-ext]\nunits: []\n");
    %deps = (%deps, 'libnginx-mod-http-dav-ext' => ['nginx'], nginx => ['nginx-common']);
    $pkg{$_} = '1.0' for qw(nginx nginx-common libnginx-mod-http-dav-ext); $auto{'nginx-common'} = 1;
    $cfg->set_feature('dav', enabled => 1); $cfg->set_feature('web', enabled => 0);
    @cmds = (); @removed = ();
    ($cfg, $sd, $apply) = world(only => ['web']); $r = $apply->forget('web');
    is_deeply $r->{errors}, [], 'no errors' or diag explain $r;
    is_deeply \@removed, [], 'nothing removed';
    is_deeply $r->{kept_packages}, [ { package => 'nginx', reason => 'removing it would take libnginx-mod-http-dav-ext (another enabled feature uses it)' } ], 'nginx kept: apt would take the module another feature uses' or diag explain $r->{kept_packages};
    ok((grep { $_ eq 'apt-get -q -y -s remove -- nginx' } @cmds), 'apt was asked what the removal takes (a simulation)') or diag explain \@cmds;
    ok !(grep { /^apt-get -q -y remove/ } @cmds), 'no real remove';
    $cfg->set_feature('dav', enabled => 0); unlink "$d/features/dav.yml", "$d/config.d/dav.yml";

    # Essential, hearthd's own Depends, the list by name; a protected package among the dependents is held and marked manual
    spew_atomic("$d/features/sys.yml", "name: sys\nsummary: s\npackages: [perl-base, libdbd-pg-perl, rsync, pgtool]\nunits: []\n");
    %deps = (%deps, pgtool => ['libgdbm6', 'ssl-cert', 'libpgtool']);
    $pkg{$_} = '1.0' for qw(perl-base libdbd-pg-perl rsync pgtool libgdbm6 libpgtool);
    %auto = (libgdbm6 => 1, 'ssl-cert' => 1, libpgtool => 1);
    %prio = (%prio, 'perl-base' => ['required', 'yes'], libgdbm6 => ['important', 'no']);
    $cfg->set_feature('sys', enabled => 0);
    @cmds = (); @removed = (); @manual = ();
    ($cfg, $sd, $apply) = world(only => ['sys']); $r = $apply->forget('sys');
    is_deeply $r->{errors}, [], 'no errors' or diag explain $r;
    is_deeply \@removed, [qw(libpgtool pgtool)], "the feature's own tool and its private library go" or diag explain \@removed;
    is_deeply [ map { "$_->{package}: $_->{reason}" } @{ $r->{kept_packages} } ], [
        'perl-base: Essential', 'libdbd-pg-perl: hearthd depends on it', "rsync: the base system's (hearth never removes it)",
        'libgdbm6: Priority: important; marked manual so autoremove leaves it', "ssl-cert: the base system's (hearth never removes it); marked manual so autoremove leaves it",
    ], 'each kept package with its reason' or diag explain $r->{kept_packages};
    is_deeply [ sort @manual ], [qw(libgdbm6 ssl-cert)], 'the protected dependents marked manual'; ok !$auto{libgdbm6} && !$auto{'ssl-cert'}, 'and no longer auto';
    ok $pkg{'ssl-cert'} && $pkg{openssl} && $pkg{libgdbm6} && $pkg{'perl-base'} && $pkg{rsync} && $pkg{'libdbd-pg-perl'}, 'all of them still installed';
    ok((grep { $_ eq 'apt-get -q -y remove -- pgtool libpgtool' } @cmds), 'the remove names only those') or diag explain \@cmds;
    unlink "$d/features/sys.yml", "$d/config.d/sys.yml"; %prio = (); %archprio = ();
}

sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }

# the applied stamp: every apply touches /run/hearth/applied at its end (the fleet listener drops its cached
# answers when it changes); a box without the directory has no stamp and no error; a dry run touches nothing
{
    require Time::HiRes;
    local $ENV{HEARTH_APPLIED_STAMP} = "$d/run/applied";
    my ($cfg, $sd, $apply) = world();
    $apply->run;
    ok !-e "$d/run/applied", 'no /run/hearth here: no stamp, no error';
    mkdir "$d/run";
    $apply->run;
    ok -f "$d/run/applied", 'the stamp is touched at the end of an apply';
    my $t1 = (Time::HiRes::stat("$d/run/applied"))[9];
    select undef, undef, undef, 0.02;
    $apply->run;
    ok((Time::HiRes::stat("$d/run/applied"))[9] > $t1, 'and again at the next apply (the mtime moves)');
    my $t2 = (Time::HiRes::stat("$d/run/applied"))[9];
    select undef, undef, undef, 0.02;
    Hearth::Apply->new(config => $cfg, features => Hearth::Features->new(dir => "$d/features"), systemd => Hearth::Systemd->new(runner => $runner, etc_dir => "$d/etc", dry_run => 1),
        node => Hearth::Node->new(runner => $runner, dry_run => 1), state => Hearth::State->new(path => "$d/state/s3.yml", dry_run => 1))->run;
    is((Time::HiRes::stat("$d/run/applied"))[9], $t2, 'a dry run leaves the stamp alone');
}

done_testing;
