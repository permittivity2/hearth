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
my (%unit, %pkg, @cmds);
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
    if ($prog eq 'dpkg-query') { my $p = $cmd[-1]; return $pkg{$p} ? (0, "installed $pkg{$p}", '') : (1, '', 'no packages found') }
    if ($prog eq 'apt-get') {
        return (0, '', '') if $cmd[-1] eq 'update';
        my @i = @cmd[ (grep { $cmd[$_] eq '--' } 0 .. $#cmd)[0] + 1 .. $#cmd ];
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

done_testing;
