package Hearth::Systemd;
use v5.36;
use Carp qw(croak);
use File::Path qw(make_path);
use File::Basename qw(dirname);
use Hearth::Util qw(run_cmd spew_atomic);

use constant TARGET => 'hearth.target';
use constant APPLY  => 'hearth-apply.service';

# Thin wrapper around systemctl plus the two pieces of state hearth itself
# writes under /etc/systemd/system:
#   hearth.target.wants/<unit>   -> the unit is part of this machine's Hearth
#   <unit>.d/hearth.conf         -> PartOf=hearth.target, so `systemctl stop
#                                    hearth.target` really stops the daemon
# `runner` and `etc_dir` are injectable so the tests never touch systemd.

sub new ($class, %opt) {
    return bless {
        runner  => $opt{runner}  // \&run_cmd,
        etc_dir => $opt{etc_dir} // $ENV{HEARTH_SYSTEMD_ETC} // '/etc/systemd/system',
        dry_run => $opt{dry_run} // 0,
        no_block => $opt{no_block} // 0,   # queue start/stop jobs instead of waiting (boot)
        log     => $opt{log}     // sub { },
        reload_needed => 0,
    }, $class;
}

sub etc_dir  ($self) { $self->{etc_dir} }
sub no_block ($self) { $self->{no_block} }
sub dry_run  ($self) { $self->{dry_run} }

sub systemctl ($self, @args) {
    return $self->{runner}->('systemctl', '--no-ask-password', @args);
}

# { LoadState, ActiveState, SubState, UnitFileState, FragmentPath }
sub show ($self, $unit) {
    my ($rc, $out, $err) = $self->systemctl('show', '-p', 'LoadState,ActiveState,SubState,UnitFileState,FragmentPath', '--', $unit);
    my %p = map { /^([A-Za-z]+)=(.*)$/ ? ($1 => $2) : () } split /\n/, $out;
    $p{LoadState} //= 'not-found';
    $p{ActiveState} //= 'inactive';
    $p{SubState} //= 'dead';
    $p{UnitFileState} //= '';
    return \%p;
}

sub exists_unit ($self, $unit) { return $self->show($unit)->{LoadState} ne 'not-found' }
sub is_masked   ($self, $unit) { return $self->show($unit)->{LoadState} eq 'masked' }
sub is_active   ($self, $unit) { return $self->show($unit)->{ActiveState} eq 'active' }

sub _change ($self, $what, @args) {
    $self->{log}->("systemctl @args");
    return 1 if $self->{dry_run};
    my ($rc, $out, $err) = $self->systemctl(@args);
    croak "systemctl @args failed (exit $rc): " . ($err || $out) unless $rc == 0;
    return 1;
}

# start/stop/restart queue a job. Inside hearth-apply.service (no_block, i.e.
# `hearth apply --boot`) they must not wait for it: every managed unit is
# ordered After=hearth-apply.service, so waiting for the job would wait for
# ourselves to exit -- a deadlock that hangs the boot. The job runs as soon
# as the apply step exits.
sub _job    ($self, $verb, @u) { $self->_change($verb, $verb, ($self->{no_block} ? '--no-block' : ()), '--', @u) }
sub start   ($self, @u) { $self->_job('start',   @u) }
# a unit whose readiness waits for other nodes (an etcd member of a fresh cluster) is started without waiting for it
sub start_nowait ($self, @u) { $self->_change('start --no-block', 'start', '--no-block', '--', @u) }
sub stop    ($self, @u) { $self->_job('stop',    @u) }
sub restart ($self, @u) { $self->_job('restart', @u) }
sub reload  ($self, @u) { $self->_job('reload',  @u) }
# A persistent mask is a symlink at /etc/systemd/system/<unit>. A unit whose own file
# lives there (bad-ips ships its unit under /etc, as a conffile) cannot be masked that
# way -- systemctl says the file already exists -- so it is held with a runtime mask
# (under /run) instead; `hearth apply --boot` asserts "off" again at every boot.
sub mask ($self, @u) {
    $self->{log}->("systemctl mask -- @u");
    return 1 if $self->{dry_run};
    my ($rc, $out, $err) = $self->systemctl('mask', '--', @u);
    return 1 if $rc == 0;
    return $self->mask_runtime(@u) if ($err // '') =~ /already exists/;
    croak "systemctl mask -- @u failed (exit $rc): " . ($err || $out);
}
sub unmask  ($self, @u) { $self->_change('unmask',  'unmask',  '--', @u) }
# the pre-install mask: a package's postinst must not start a daemon hearth has not
# configured yet. Under /run, so a unit the package ships under /etc (a conffile, dpkg
# would keep the symlink or refuse) is not in the way, and gone at the next boot anyway.
sub mask_runtime   ($self, @u) { $self->_change('mask --runtime',   'mask',   '--runtime', '--', @u) }
sub unmask_runtime ($self, @u) { $self->_change('unmask --runtime', 'unmask', '--runtime', '--', @u) }
# '' (not masked), 'runtime' (under /run) or 'persistent' (under /etc)
sub mask_kind ($self, $unit) {
    my $st = $self->show($unit);
    return '' unless $st->{LoadState} eq 'masked';
    return ($st->{UnitFileState} // '') eq 'masked-runtime' ? 'runtime' : 'persistent';
}
sub reset_failed ($self, @u) { $self->{dry_run} or $self->systemctl('reset-failed', '--', @u); 1 }

# Drop the unit's own [Install] wiring (e.g. multi-user.target.wants/nginx.service
# that apt's postinst created) so hearth.target is the one boot handle. Note
# `systemctl disable` removes *every* symlink to the unit under etc_dir,
# including ours, so callers re-add the want afterwards.
sub disable_stock ($self, $unit) {
    my @links = $self->stock_links($unit);
    return 0 unless @links;
    $self->{log}->("systemctl disable $unit (removing " . join(', ', map { s{^\Q$self->{etc_dir}\E/}{}r } @links) . ")");
    return 1 if $self->{dry_run};
    $self->systemctl('disable', '--quiet', '--', $unit);   # may warn for units with no [Install]
    return 1;
}

# wants/requires symlinks to $unit other than hearth's own
sub stock_links ($self, $unit) {
    return grep { !m{/\Q@{[TARGET]}\E\.wants/} } glob("$self->{etc_dir}/*.wants/$unit"), glob("$self->{etc_dir}/*.requires/$unit");
}

sub daemon_reload ($self) {
    $self->{reload_needed} = 0;
    return $self->_change('daemon-reload', 'daemon-reload');
}

sub reload_if_needed ($self) { $self->daemon_reload if $self->{reload_needed}; 1 }

# ---- hearth.target.wants/<unit> --------------------------------------------

sub want_path ($self, $unit) { return "$self->{etc_dir}/" . TARGET . ".wants/$unit" }

sub has_want ($self, $unit) { return -l $self->want_path($unit) }

sub add_want ($self, $unit) {
    my $link = $self->want_path($unit);
    return 0 if -l $link;
    my $frag = $self->show($unit)->{FragmentPath} || "/usr/lib/systemd/system/$unit";
    $self->{log}->("link $link -> $frag");
    return 1 if $self->{dry_run};
    make_path(dirname($link)) unless -d dirname($link);
    symlink $frag, $link or croak "symlink $link: $!\n";
    $self->{reload_needed} = 1;
    return 1;
}

sub remove_want ($self, $unit) {
    my $link = $self->want_path($unit);
    return 0 unless -l $link || -e $link;
    $self->{log}->("rm $link");
    return 1 if $self->{dry_run};
    unlink $link or croak "unlink $link: $!\n";
    $self->{reload_needed} = 1;
    return 1;
}

# ---- <unit>.d/hearth.conf ---------------------------------------------------

sub dropin_path ($self, $unit) { return "$self->{etc_dir}/$unit.d/hearth.conf" }

sub dropin_text ($unit) {
    return "# Managed by hearth -- do not edit; `hearth disable <feature>` removes it.\n"
         . "# Makes $unit part of hearth.target so start/stop/restart of the target\n"
         . "# reaches this daemon, and orders it after the config has been applied.\n"
         . "[Unit]\nPartOf=" . TARGET . "\nAfter=" . APPLY . "\n";
}

sub has_dropin ($self, $unit) {
    my $p = $self->dropin_path($unit);
    return -f $p && Hearth::Util::slurp($p) eq dropin_text($unit);
}

sub add_dropin ($self, $unit) {
    return 0 if $self->has_dropin($unit);
    my $p = $self->dropin_path($unit);
    $self->{log}->("write $p");
    return 1 if $self->{dry_run};
    spew_atomic($p, dropin_text($unit));
    $self->{reload_needed} = 1;
    return 1;
}

sub remove_dropin ($self, $unit) {
    my $p = $self->dropin_path($unit);
    return 0 unless -e $p;
    $self->{log}->("rm $p");
    return 1 if $self->{dry_run};
    unlink $p or croak "unlink $p: $!\n";
    rmdir dirname($p);   # only if now empty
    $self->{reload_needed} = 1;
    return 1;
}

1;
