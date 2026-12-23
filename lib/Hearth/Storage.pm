package Hearth::Storage;
use v5.36;
use File::Path qw(make_path);
use File::Basename qw(dirname);
use Hearth::Util qw(run_cmd bool slurp spew_atomic errmsg);

# Data on disk that a pool of nodes may share (docs/redundancy.md): the mailboxes, the drive's
# files, Radicale's collections, the backup server's repositories. A feature with such a path
# takes `storage: local | shared | auto` in its config (default auto): shared storage changes
# what Hearth writes (indexes kept local, locking for a network filesystem, a RequiresMountsFor=
# on the units so a missing mount stops the service instead of filling the root filesystem,
# the owning user with the same uid on every node, jobs that must run once per pool). Hearth
# never mounts anything: the admin provides the mount, Hearth checks it.
#
# The interface the feature modules code against:
#   mode($mod)                     local | shared | auto, from the feature's config (default auto)
#   shared($mod, $path)            1 when $path is to be treated as shared: the setting says so, or
#                                  (auto) the filesystem under $path is a network or cluster type
#   fstype($path)                  what findmnt says is mounted under $path, or undef
#   mountpoint($path)              the mount holding $path (findmnt -T), or undef
#   on_own_mount($path)            1 when $path lives on a mount other than the root filesystem
#   mount_problem($mod, $path)     the doctor's sentence when $path is to be shared but nothing is
#                                  mounted there, else undef -- a module's prepare() dies with it, so
#                                  the service is never started into an empty mountpoint
#   requires_mounts([$mod,] $unit, $path, $wanted)   the [Unit] RequiresMountsFor= drop-in on a unit
#                                  (<unit>.d/hearth-storage.conf), written while $wanted, removed
#                                  otherwise; systemd re-reads on a change; returns the changes. With
#                                  $mod its runner and --dry-run are honored.
#   pinned_uid($user)              the fixed uid Hearth gives a service user so files on shared
#                                  storage have one owner everywhere, or undef for an unknown user
#                                  (a group of the same name takes the same number as its gid)
#   ensure_system_user([$mod,] $name, %o)   the service account that owns files: made with its pinned
#                                  uid when that uid is free (else a dynamic one, and the report says
#                                  so), its group likewise; %o: group, groups, home, shell, comment
#   check($mod, $path, $user)      problems and notes for the doctor about a shared path
#   dir_exists($mod, $user, $dir, %o)   is the directory there -- as this process sees it, else as $user
#   dir_kb($mod, $user, $dir, %o)       what it holds in KB (walked here when this process may, else du as $user), or undef
#   remove_dir($mod, $user, $dir, %o)   remove it: rm -rf as $user through runuser when this process is root and the user
#                                  exists here, remove_tree otherwise; dies when it is still there afterwards. On a share
#                                  bind-mounted into an unprivileged container the storage server squashes root to nobody,
#                                  so root sees nothing of vmail's 2700 directories or radicale's 0750 ones: the owner does.
#                                  %o: as_root => 0|1 and owner => 0|1 let a test say what this process is and whether the
#                                  user exists (the defaults ask the system)
#
# Pool of one (no storage key, the path on the root filesystem): mode auto, nothing shared, no
# drop-in, nothing for the doctor -- what Hearth did before storage existed.

use constant SHARED_TYPES => { map { $_ => 1 } qw(nfs nfs4 cifs smb3 fuse.sshfs ceph glusterfs fuse.glusterfs ocfs2 gfs2) };
# The pinned ids. 5000-5099 is Hearth's; a group named like a pinned user gets the same number.
#   vmail            the mailboxes (the mail feature)
#   hearth           the group every daemon of Hearth's own runs in (there is no hearth user)
#   radicale         the calendar feature's Radicale (the distro's package makes the user; Hearth
#                    makes it first, with this uid, when the package is about to be installed)
#   hearth-drive     the drive's daemon, which owns the files with nginx (group www-data, the distro's 33)
#   hearth-backups   the backup server's account, which owns the repositories
# debian/postinst makes the hearth group with its number on a fresh install (t/48-storage.t keeps
# the two in step).
use constant PINNED => { vmail => 5000, hearth => 5001, radicale => 5002, 'hearth-drive' => 5003, 'hearth-backups' => 5004 };

# a test's stand-in for findmnt and systemctl: sub (@cmd) -> (rc, out, err)
our $RUNNER;
sub runner { return $RUNNER // \&run_cmd }
sub systemd_etc { return $ENV{HEARTH_SYSTEMD_ETC} // $ENV{HEARTH_SYSTEMD_DIR} // '/etc/systemd/system' }

sub mode ($mod) {
    my $f = $mod->fcfg;
    my $m = ref $f eq 'HASH' ? $f->{storage} : undef;
    return defined $m && length $m ? lc $m : 'auto';
}
sub mode_ok ($m) { return $m =~ /^(?:local|shared|auto)$/ ? 1 : 0 }

sub _findmnt ($path, $col) {
    my ($rc, $out) = runner()->('findmnt', '-T', $path, '-n', '-o', $col);
    return undef unless $rc == 0 && defined $out;
    ($out) = $out =~ /^\s*(\S+)/ or return undef;
    return $out;
}
sub fstype ($path)     { return _findmnt($path, 'FSTYPE') }
sub mountpoint ($path) { return _findmnt($path, 'TARGET') }

sub on_own_mount ($path) { my $m = mountpoint($path); return (defined $m && $m ne '/') ? 1 : 0 }

sub shared ($mod, $path) {
    my $m = mode($mod);
    return 1 if $m eq 'shared';
    return 0 if $m eq 'local';
    my $t = fstype($path) // return 0;
    return SHARED_TYPES->{$t} ? 1 : 0;
}

# `storage: shared` with nothing mounted at the path (auto never says shared without a mount)
sub mount_problem ($mod, $path) {
    return undef unless shared($mod, $path) && !on_own_mount($path);
    return "storage: $path is to be shared but sits on the root filesystem (nothing is mounted there)";
}

sub pinned_uid ($user) { return PINNED->{$user} }
# the useradd/groupadd arguments that pin the id, or nothing when the name has no pin or the id is taken here
sub uid_args ($user)  { my $u = pinned_uid($user);  return (defined $u && !defined getpwuid($u)) ? ('--uid', $u) : () }
sub gid_args ($group) { my $g = pinned_uid($group); return (defined $g && !defined getgrgid($g)) ? ('--gid', $g) : () }

# ---- the RequiresMountsFor= drop-in -------------------------------------------------------------

sub dropin_path ($unit) { return systemd_etc() . "/$unit.d/hearth-storage.conf" }
sub dropin_text ($unit, $path) {
    return "# Managed by hearth (storage) -- do not edit; it goes when $path is not on shared storage.\n"
         . "# $unit must not run into an empty mountpoint: the mount that holds $path is started first,\n"
         . "# and when it fails the unit does not start (docs/redundancy.md, storage).\n"
         . "[Unit]\nRequiresMountsFor=$path\n";
}
sub requires_mounts (@args) {
    my $mod = ref $args[0] ? shift @args : undef;
    my ($unit, $path, $wanted) = @args;
    my $file = dropin_path($unit);
    my $want = $wanted ? dropin_text($unit, $path) : '';
    my $have = -f $file ? slurp($file) : undef;
    return () if ($have // '') eq $want;
    unless ($mod && $mod->dry_run) {
        if ($want eq '') { unlink $file or die "cannot remove $file: $!\n"; rmdir dirname($file) }
        else { make_path(dirname($file)) unless -d dirname($file); spew_atomic($file, $want, 0644) }
        _runner_of($mod)->('systemctl', '--no-ask-password', 'daemon-reload');
    }
    return $want eq '' ? ("removed $file (the storage is local)")
                       : ((defined $have ? 'updated' : 'wrote') . " $file (RequiresMountsFor=$path: $unit waits for the mount and does not start without it)");
}
sub _runner_of ($mod) { return $mod && $mod->can('runner') ? $mod->runner : runner() }

# ---- the service account that owns files --------------------------------------------------------

# ensure_system_user([$mod,] $name, %o): nothing when the user exists (its supplementary `groups` are
# completed), else the group (%o{group}, default a group named like the user; made if missing, with the
# pinned number as gid when the name has one and it is free), then the user with --uid <pinned> when that
# uid is free -- else a dynamic one, and the report says so: on shared storage every node must agree.
#   group    primary group;  groups  supplementary (the ones that exist here);  home  (/nonexistent)
#   shell    (/usr/sbin/nologin);  comment  ("Hearth <name>")
#   runner, dry_run  when no $mod is given;  getpwnam, getpwuid, getgrnam, getgrgid, members  lookups a test fakes
sub ensure_system_user (@args) {
    my $mod = ref $args[0] ? shift @args : undef;
    my ($name, %o) = @args;
    my $run = $o{runner} // _runner_of($mod);
    my $dry = $o{dry_run} // ($mod ? $mod->dry_run : 0);
    my $pwnam = $o{getpwnam} // sub ($n) { return scalar getpwnam $n };
    my $pwuid = $o{getpwuid} // sub ($u) { return scalar getpwuid $u };
    my $grnam = $o{getgrnam} // sub ($g) { return scalar getgrnam $g };
    my $grgid = $o{getgrgid} // sub ($g) { return scalar getgrgid $g };
    my $members = $o{members} // sub ($g) { my @g = getgrnam $g; return @g ? split(' ', $g[3] // '') : () };
    my @changed;
    my $group = $o{group} // $name;
    my @groups = grep { defined $grnam->($_) } @{ $o{groups} // [] };
    if (defined $pwnam->($name)) {
        if (my @missing = grep { my $g = $_; !grep { $_ eq $name } $members->($g) } @groups) {
            _run($run, 'usermod', '--append', '--groups', join(',', @missing), $name) unless $dry;
            push @changed, "added $name to " . join(', ', @missing);
        }
        return @changed;
    }
    unless (defined $grnam->($group)) {
        my $gid = pinned_uid($group);
        my $gid_ok = defined $gid && !defined $grgid->($gid);
        _run($run, 'groupadd', '--system', ($gid_ok ? ('--gid', $gid) : ()), $group) unless $dry;
        push @changed, "created group $group" . ($gid_ok ? " (gid $gid)" : defined $gid ? " (gid $gid is taken here, so a dynamic one)" : '');
    }
    my $uid = pinned_uid($name);
    my $uid_ok = defined $uid && !defined $pwuid->($uid);
    _run($run, 'useradd', '--system', ($uid_ok ? ('--uid', $uid) : ()), '--gid', $group, (@groups ? ('--groups', join(',', @groups)) : ()),
         '--home-dir', $o{home} // '/nonexistent', '--no-create-home', '--shell', $o{shell} // '/usr/sbin/nologin', '--comment', $o{comment} // "Hearth $name", $name) unless $dry;
    my @about = ($uid_ok ? "uid $uid" : defined $uid ? "uid $uid is taken here, so a dynamic one: on shared storage every node's $name must have one uid, docs/redundancy.md" : (),
                 @groups ? 'in ' . join(', ', @groups) : ());
    push @changed, "created user $name" . (@about ? ' (' . join('; ', @about) . ')' : '');
    return @changed;
}
sub _run ($run, @cmd) {
    my ($rc, $out, $err) = $run->(@cmd);
    die "$cmd[0] failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return 1;
}

# ---- the doctor's view of a path ------------------------------------------------------------------

# (problems => [...], notes => [...]): the mode must be a known word; a path to be shared must be a
# mount of its own; on shared storage the path's owner must be $user as this node knows it (one uid
# on every node); auto that found a network filesystem says so in a note
sub check ($mod, $path, $user) {
    my (@problems, @notes);
    my $m = mode($mod);
    unless (mode_ok($m)) { push @problems, "storage must be local, shared or auto (got '$m')"; return (problems => \@problems, notes => \@notes) }
    return (problems => \@problems, notes => \@notes) unless shared($mod, $path);
    if (my $p = mount_problem($mod, $path)) { push @problems, $p }
    else {
        push @notes, "storage: $path is on " . (fstype($path) // '?') . ', treated as shared' if $m eq 'auto';
        if (defined $user && -e $path) {
            my $local = scalar getpwnam $user;
            my $owner = (stat $path)[4];
            if (defined $local && $owner != $local) {
                my $who = scalar getpwuid $owner;
                push @problems, "storage: $path is owned by uid $owner" . (defined $who ? " ($who here)" : '') . ", but $user is uid $local on this node: every node that shares it must give $user one uid (docs/redundancy.md) -- usermod -u $owner $user here, or chown -R $user $path";
            }
        }
    }
    return (problems => \@problems, notes => \@notes);
}

# ---- a directory on a store, seen and removed as the store's owner ------------------------------

# Root in an unprivileged container is a foreign user to the storage server (squashed to nobody): it cannot open
# the mailboxes (vmail 2770, Dovecot's 2700 domain directories), the drive (hearth-drive:www-data 2770) or the
# collections (radicale 0750 under 0770). The owner can, and every node gives it the same pinned uid. When this
# process is root and the user exists here, a look or a removal goes through runuser as that user; otherwise (a
# test, a local store read as ourselves) in-process -- never both, so a test's fake runner sees the exact command.
sub as_owner_ok ($user, %o) {
    my $as_root = $o{as_root} // ($> == 0 ? 1 : 0);
    my $owner   = $o{owner}   // (defined $user && getpwnam($user) ? 1 : 0);
    return ($as_root && $owner) ? 1 : 0;
}
sub dir_exists ($mod, $user, $dir, %o) {
    return 1 if -d $dir;
    return 0 unless as_owner_ok($user, %o);
    my ($rc) = _runner_of($mod)->('runuser', '-u', $user, '--', 'test', '-d', $dir);
    return $rc == 0 ? 1 : 0;
}
sub dir_kb ($mod, $user, $dir, %o) {
    if (opendir my $dh, $dir) {           # this process may read it: walk (du's rounding is not wanted; the bytes are)
        closedir $dh;
        my $bytes = 0;
        require File::Find;
        File::Find::find({ wanted => sub { $bytes += -s $_ if -f $_ }, no_chdir => 1 }, $dir);
        return int(($bytes + 1023) / 1024);
    }
    return undef unless as_owner_ok($user, %o);
    my ($rc, $out) = _runner_of($mod)->('runuser', '-u', $user, '--', 'du', '-sk', '--', $dir);
    return ($rc == 0 && ($out // '') =~ /^(\d+)/) ? $1 + 0 : undef;
}
sub remove_dir ($mod, $user, $dir, %o) {
    die "refusing to remove '$dir': not an absolute path of at least two components\n" unless $dir =~ m{^/[^/]+/[^/]+} && $dir !~ m{(?:^|/)\.\.?(?:/|$)};
    if (as_owner_ok($user, %o)) {
        my $run = _runner_of($mod);
        my ($rc, $out, $err) = $run->('runuser', '-u', $user, '--', 'rm', '-rf', '--', $dir);
        die "could not remove $dir as $user: " . errmsg($err || $out) . "\n" if $rc != 0;
        my ($still) = $run->('runuser', '-u', $user, '--', 'test', '-e', $dir);
        die "could not remove $dir (still there as $user sees it)\n" if $still == 0;
        return 1;
    }
    require File::Path;
    File::Path::remove_tree($dir) if -e $dir || -l $dir;
    die "could not remove $dir\n" if -e $dir || -l $dir;
    return 1;
}

1;
