package Hearth::Storage;
use v5.36;
use Hearth::Util qw(run_cmd bool);

# Data on disk that a pool of nodes may share (docs/redundancy.md): the mailboxes, the drive's
# files, Radicale's collections, the backup server's repositories. A feature with such a path
# takes `storage: local | shared | auto` in its config (default auto): shared storage changes
# what Hearth writes (indexes kept local, locking for a network filesystem, a RequiresMountsFor=
# on the units so a missing mount stops the service instead of filling the root filesystem,
# the owning user with the same uid on every node, jobs that must run once per pool). Hearth
# never mounts anything: the admin provides the mount, Hearth checks it.
#
# The interface the feature modules code against (the storage work fills it in):
#   mode($mod)                     local | shared | auto, from the feature's config (default auto)
#   shared($mod, $path)            1 when $path is to be treated as shared: the setting says so, or
#                                  (auto) the filesystem under $path is a network or cluster type
#   fstype($path)                  what findmnt says is mounted under $path, or undef
#   mountpoint($path)              the mount holding $path (findmnt -T), or undef
#   on_own_mount($path)            1 when $path lives on a mount other than the root filesystem
#   requires_mounts($unit, $path, $wanted)   the [Unit] RequiresMountsFor= drop-in on a unit,
#                                  written while $wanted, removed otherwise; returns the changes
#   pinned_uid($user)              the fixed uid Hearth gives a service user so files on shared
#                                  storage have one owner everywhere, or undef for an unknown user
#   check($mod, $path, $user)      problems and notes for the doctor about a shared path

use constant SHARED_TYPES => { map { $_ => 1 } qw(nfs nfs4 cifs smb3 fuse.sshfs ceph glusterfs fuse.glusterfs ocfs2 gfs2) };
use constant PINNED => { vmail => 5000, hearth => 5001, radicale => 5002 };

sub mode ($mod) {
    my $f = $mod->fcfg;
    my $m = ref $f eq 'HASH' ? $f->{storage} : undef;
    return defined $m && length $m ? lc $m : 'auto';
}

sub fstype ($path) {
    my ($rc, $out) = run_cmd('findmnt', '-T', $path, '-n', '-o', 'FSTYPE');
    return undef unless $rc == 0 && defined $out;
    ($out) = $out =~ /^\s*(\S+)/ or return undef;
    return $out;
}

sub mountpoint ($path) {
    my ($rc, $out) = run_cmd('findmnt', '-T', $path, '-n', '-o', 'TARGET');
    return undef unless $rc == 0 && defined $out;
    ($out) = $out =~ /^\s*(\S+)/ or return undef;
    return $out;
}

sub on_own_mount ($path) { my $m = mountpoint($path); return (defined $m && $m ne '/') ? 1 : 0 }

sub shared ($mod, $path) {
    my $m = mode($mod);
    return 1 if $m eq 'shared';
    return 0 if $m eq 'local';
    my $t = fstype($path) // return 0;
    return SHARED_TYPES->{$t} ? 1 : 0;
}

sub pinned_uid ($user) { return PINNED->{$user} }

sub requires_mounts ($unit, $path, $wanted) { return () }       # the storage work fills this in
sub check ($mod, $path, $user) { return (problems => [], notes => []) }

1;
