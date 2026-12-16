# Hearth::Storage: data a pool of nodes may share -- the mode, what findmnt says (faked), the
# RequiresMountsFor= drop-in, the pinned ids and the service account that carries one, the doctor's
# view of a shared path, and debian/postinst in step with the pinned hearth gid.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Util qw(slurp spew_atomic);
use Hearth::Module;
use Hearth::Storage;

my $d = tempdir(CLEANUP => 1);
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc";

# a feature module as Storage sees it: fcfg, name, dry_run (through the CLI's options), and maybe a runner
{ package Fake::Mod; use parent -norequire, 'Hearth::Module'; sub runner ($self) { return $self->{runner} } }
sub mod (%o) { return bless { name => $o{name} // 'drive', fcfg => $o{fcfg} // {}, cli => { opt => { ($o{dry_run} ? ('dry-run' => 1) : ()) } } }, 'Hearth::Module' }
sub rmod (%o) { my $m = mod(%o); $m->{runner} = $o{runner}; return bless $m, 'Fake::Mod' }

# findmnt, faked: $mnt{path} = [type, target]; anything else is "no such mount" (findmnt exits 1 for a path that is not there)
my (%mnt, @cmds);
$Hearth::Storage::RUNNER = sub (@cmd) {
    push @cmds, join ' ', @cmd;
    return (0, '', '') unless $cmd[0] eq 'findmnt';
    my ($path, $col) = @cmd[2, 5];
    my $m = $mnt{$path} or return (1, '', "findmnt: can't find $path\n");
    return (0, ($col eq 'FSTYPE' ? $m->[0] : $m->[1]) . "\n", '');
};

# ---- mode
is Hearth::Storage::mode(mod()), 'auto', 'no key: auto';
is Hearth::Storage::mode(mod(fcfg => { storage => 'Shared' })), 'shared', 'lower-cased';
is Hearth::Storage::mode(mod(fcfg => { storage => '' })), 'auto', 'empty: auto';
ok Hearth::Storage::mode_ok($_), "$_ is a mode" for qw(local shared auto);
ok !Hearth::Storage::mode_ok('nfs'), 'nfs is not a mode';

# ---- what findmnt says
%mnt = ('/' => ['ext4', '/'], '/srv/hearth/drive' => ['ext4', '/'], '/mnt/pool' => ['nfs4', '/mnt/pool'], '/mnt/pool/drive' => ['nfs4', '/mnt/pool'],
        '/mnt/scratch' => ['tmpfs', '/mnt/scratch'], '/mnt/smb' => ['cifs', '/mnt/smb']);
is Hearth::Storage::fstype('/srv/hearth/drive'), 'ext4', 'fstype'; is Hearth::Storage::mountpoint('/srv/hearth/drive'), '/', 'mountpoint'; ok !Hearth::Storage::on_own_mount('/srv/hearth/drive'), 'the root filesystem';
is Hearth::Storage::fstype('/mnt/pool/drive'), 'nfs4'; is Hearth::Storage::mountpoint('/mnt/pool/drive'), '/mnt/pool', 'the mount holding the path'; ok Hearth::Storage::on_own_mount('/mnt/pool/drive'), 'a mount of its own';
ok !defined Hearth::Storage::fstype('/nope'), 'a path that is not there: undef'; ok !defined Hearth::Storage::mountpoint('/nope'); ok !Hearth::Storage::on_own_mount('/nope');
is $cmds[-1], 'findmnt -T /nope -n -o TARGET', 'findmnt -T, one column';

# ---- shared: the setting, else the filesystem
ok !Hearth::Storage::shared(mod(), '/srv/hearth/drive'), 'auto on the root filesystem: local';
ok Hearth::Storage::shared(mod(), '/mnt/pool/drive'), 'auto on nfs4: shared'; ok Hearth::Storage::shared(mod(), '/mnt/smb'), 'cifs too';
ok !Hearth::Storage::shared(mod(), '/mnt/scratch'), 'a tmpfs of its own is not shared';
ok !Hearth::Storage::shared(mod(), '/nope'), 'nothing there: local';
ok Hearth::Storage::shared(mod(fcfg => { storage => 'shared' }), '/mnt/scratch'), 'shared forces it (DRBD, a cluster filesystem that looks local)';
ok Hearth::Storage::shared(mod(fcfg => { storage => 'shared' }), '/srv/hearth/drive'), 'even on the root filesystem (the doctor objects)';
ok !Hearth::Storage::shared(mod(fcfg => { storage => 'local' }), '/mnt/pool/drive'), 'local forces it off';

# ---- mount_problem: the sentence prepare() dies with and the doctor shows
is Hearth::Storage::mount_problem(mod(fcfg => { storage => 'shared' }), '/srv/hearth/drive'), 'storage: /srv/hearth/drive is to be shared but sits on the root filesystem (nothing is mounted there)', 'forced, nothing mounted';
is Hearth::Storage::mount_problem(mod(fcfg => { storage => 'shared' }), '/nope'), 'storage: /nope is to be shared but sits on the root filesystem (nothing is mounted there)', 'forced, the path not even there';
ok !defined Hearth::Storage::mount_problem(mod(fcfg => { storage => 'shared' }), '/mnt/scratch'), 'forced on a mount of its own: fine';
ok !defined Hearth::Storage::mount_problem(mod(), '/srv/hearth/drive'), 'auto never says shared without a mount';
ok !defined Hearth::Storage::mount_problem(mod(), '/mnt/pool/drive'), 'auto on nfs: mounted by definition';

# ---- the drop-in
my $sd = "$d/etc/hearth-drive.service.d/hearth-storage.conf";
@cmds = ();
my @ch = Hearth::Storage::requires_mounts('hearth-drive.service', '/mnt/pool/drive', 1);
is_deeply \@ch, [ "wrote $sd (RequiresMountsFor=/mnt/pool/drive: hearth-drive.service waits for the mount and does not start without it)" ], 'written' or diag explain \@ch;
is slurp($sd), "# Managed by hearth (storage) -- do not edit; it goes when /mnt/pool/drive is not on shared storage.\n"
             . "# hearth-drive.service must not run into an empty mountpoint: the mount that holds /mnt/pool/drive is started first,\n"
             . "# and when it fails the unit does not start (docs/redundancy.md, storage).\n[Unit]\nRequiresMountsFor=/mnt/pool/drive\n", 'the text';
is((stat $sd)[2] & 0777, 0644, 'world-readable, as systemd wants');
is_deeply \@cmds, ['systemctl --no-ask-password daemon-reload'], 'systemd re-reads';
@cmds = (); is_deeply [ Hearth::Storage::requires_mounts('hearth-drive.service', '/mnt/pool/drive', 1) ], [], 'again: nothing'; is_deeply \@cmds, [], 'and no reload';
@ch = Hearth::Storage::requires_mounts('hearth-drive.service', '/mnt/other', 1); like $ch[0], qr/^updated \Q$sd\E \(RequiresMountsFor=\/mnt\/other/, 'a new path: updated'; like slurp($sd), qr/^RequiresMountsFor=\/mnt\/other$/m;
@cmds = (); @ch = Hearth::Storage::requires_mounts('hearth-drive.service', '/mnt/other', 0);
is_deeply \@ch, [ "removed $sd (the storage is local)" ], 'not wanted: removed'; ok !-e $sd, 'gone'; ok !-d "$d/etc/hearth-drive.service.d", 'the empty directory too'; is_deeply \@cmds, ['systemctl --no-ask-password daemon-reload'], 'systemd told';
is_deeply [ Hearth::Storage::requires_mounts('hearth-drive.service', '/mnt/other', 0) ], [], 'not wanted, not there: nothing (the pool of one, every apply)';
# with a module: its runner, its --dry-run
my @mcmds; my $rm = rmod(runner => sub (@cmd) { push @mcmds, join ' ', @cmd; return (0, '', '') });
@cmds = (); @ch = Hearth::Storage::requires_mounts($rm, 'radicale.service', '/mnt/pool/radicale', 1);
like $ch[0], qr/^wrote \Q$d\E\/etc\/radicale\.service\.d\/hearth-storage\.conf/, 'written through the module'; is_deeply \@mcmds, ['systemctl --no-ask-password daemon-reload'], 'the module\'s runner'; is_deeply \@cmds, [], 'not the package one';
@mcmds = (); my $dry = rmod(dry_run => 1, runner => sub (@cmd) { push @mcmds, join ' ', @cmd; return (0, '', '') });
@ch = Hearth::Storage::requires_mounts($dry, 'radicale.service', '/mnt/pool/radicale', 0); like $ch[0], qr/^removed /, 'dry run reports'; ok -e "$d/etc/radicale.service.d/hearth-storage.conf", 'but removes nothing'; is_deeply \@mcmds, [], 'and runs nothing';
@ch = Hearth::Storage::requires_mounts($dry, 'dovecot.service', '/var/mail/vhosts', 1); like $ch[0], qr/^wrote /, 'dry run reports a write'; ok !-e "$d/etc/dovecot.service.d/hearth-storage.conf", 'without writing';
Hearth::Storage::requires_mounts('radicale.service', '/mnt/pool/radicale', 0);

# ---- the pinned ids
is Hearth::Storage::pinned_uid('vmail'), 5000, 'vmail'; is Hearth::Storage::pinned_uid('hearth'), 5001, 'the hearth group'; is Hearth::Storage::pinned_uid('radicale'), 5002, 'radicale';
is Hearth::Storage::pinned_uid('hearth-drive'), 5003, 'the drive daemon'; is Hearth::Storage::pinned_uid('hearth-backups'), 5004, 'the backup server account';
ok !defined Hearth::Storage::pinned_uid('www-data'), 'the distro\'s users are its own'; ok !defined Hearth::Storage::pinned_uid('hearth-login'), 'a daemon that owns no files has no pin';
my %seen; for my $n (sort keys %{ +Hearth::Storage::PINNED }) { my $u = Hearth::Storage::PINNED->{$n}; ok !$seen{$u}++, "$n: $u is one of a kind"; ok $u >= 5000 && $u < 5100, "$n: in Hearth's range" }
is_deeply [ Hearth::Storage::uid_args('www-data') ], [], 'no pin: no --uid';
{ my @a = Hearth::Storage::uid_args('vmail'); ok(!@a || "@a" eq '--uid 5000', 'a pin: --uid 5000 when free on this machine (' . (@a ? 'free' : 'taken') . ')') }
{ my @a = Hearth::Storage::gid_args('hearth'); ok(!@a || "@a" eq '--gid 5001', 'the hearth group likewise') }
like slurp("$FindBin::Bin/../debian/postinst"), qr/groupadd --system --gid @{[ Hearth::Storage::PINNED->{hearth} ]} hearth/, 'debian/postinst makes the hearth group with the same gid on a fresh install';
like slurp("$FindBin::Bin/../debian/postinst"), qr/if ! getent group hearth/, 'and leaves an existing group alone';

# ---- ensure_system_user: the account that owns files, with a fake user database
my (%pw, %gr, %members, @ucmds);
my $urun = sub (@cmd) {
    push @ucmds, join ' ', @cmd;
    if ($cmd[0] eq 'useradd') { my ($uid) = "@cmd" =~ /--uid (\d+)/; $pw{ $cmd[-1] } = $uid // 999 }
    if ($cmd[0] eq 'groupadd') { my ($gid) = "@cmd" =~ /--gid (\d+)/; $gr{ $cmd[-1] } = $gid // 998 }
    return (0, '', '');
};
my %fake = (runner => $urun, getpwnam => sub ($n) { $pw{$n} }, getpwuid => sub ($u) { my ($n) = grep { $pw{$_} == $u } keys %pw; $n },
            getgrnam => sub ($g) { $gr{$g} }, getgrgid => sub ($g) { my ($n) = grep { $gr{$_} == $g } keys %gr; $n }, members => sub ($g) { @{ $members{$g} // [] } });
# a fresh box: vmail with its group, both pinned (the mail feature's call)
@ch = Hearth::Storage::ensure_system_user('vmail', %fake, home => '/var/mail/vhosts', comment => 'Hearth mailboxes');
is_deeply \@ch, [ 'created group vmail (gid 5000)', 'created user vmail (uid 5000)' ], 'group and user, pinned' or diag explain \@ch;
is_deeply \@ucmds, [ 'groupadd --system --gid 5000 vmail', 'useradd --system --uid 5000 --gid vmail --home-dir /var/mail/vhosts --no-create-home --shell /usr/sbin/nologin --comment Hearth mailboxes vmail' ], 'the commands' or diag explain \@ucmds;
@ucmds = (); is_deeply [ Hearth::Storage::ensure_system_user('vmail', %fake, home => '/var/mail/vhosts') ], [], 'exists: nothing'; is_deeply \@ucmds, [], 'nothing run';
# the pinned uid taken: a dynamic one, and the report says so
$pw{squatter} = 5002;
@ucmds = (); @ch = Hearth::Storage::ensure_system_user('radicale', %fake, home => '/var/lib/radicale', comment => 'Radicale CalDAV server');
is_deeply \@ch, [ 'created group radicale (gid 5002)', "created user radicale (uid 5002 is taken here, so a dynamic one: on shared storage every node's radicale must have one uid, docs/redundancy.md)" ], 'uid taken: said' or diag explain \@ch;
is $ucmds[0], 'groupadd --system --gid 5002 radicale', 'the gid was free'; like $ucmds[1], qr/^useradd --system --gid radicale --home-dir \/var\/lib\/radicale --no-create-home --shell \/usr\/sbin\/nologin --comment Radicale CalDAV server radicale$/, 'no --uid';
# a daemon's user: group hearth (pinned, made once), the supplementary groups that exist, no pin for one that owns nothing
$gr{'www-data'} = 33;
@ucmds = (); @ch = Hearth::Storage::ensure_system_user('hearth-drive', %fake, group => 'hearth', groups => ['www-data', 'nope'], comment => 'Hearth drive service');
is_deeply \@ch, [ 'created group hearth (gid 5001)', 'created user hearth-drive (uid 5003; in www-data)' ], 'the drive daemon: pinned, in www-data (a group that is not here is skipped)' or diag explain \@ch;
is_deeply \@ucmds, [ 'groupadd --system --gid 5001 hearth', 'useradd --system --uid 5003 --gid hearth --groups www-data --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin --comment Hearth drive service hearth-drive' ], 'the commands' or diag explain \@ucmds;
@ucmds = (); @ch = Hearth::Storage::ensure_system_user('hearth-login', %fake, group => 'hearth', comment => 'Hearth login service');
is_deeply \@ch, [ 'created user hearth-login' ], 'no pin, the group there: just the user';
is_deeply \@ucmds, [ 'useradd --system --gid hearth --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin --comment Hearth login service hearth-login' ], 'as the daemons were made before storage existed' or diag explain \@ucmds;
# an existing user short of a group
@ucmds = (); @ch = Hearth::Storage::ensure_system_user('hearth-login', %fake, group => 'hearth', groups => ['www-data']);
is_deeply \@ch, [ 'added hearth-login to www-data' ], 'completed'; is_deeply \@ucmds, [ 'usermod --append --groups www-data hearth-login' ], 'usermod';
$members{'www-data'} = ['hearth-login']; @ucmds = (); is_deeply [ Hearth::Storage::ensure_system_user('hearth-login', %fake, group => 'hearth', groups => ['www-data']) ], [], 'in it already: nothing';
# the pinned gid taken: a dynamic group, the uid still pinned
%pw = (); %gr = (other => 5004); @ucmds = ();
@ch = Hearth::Storage::ensure_system_user('hearth-backups', %fake, home => '/srv/hearth/backups', shell => '/bin/sh', comment => 'Hearth backup server');
is_deeply \@ch, [ 'created group hearth-backups (gid 5004 is taken here, so a dynamic one)', 'created user hearth-backups (uid 5004)' ], 'gid taken, uid free' or diag explain \@ch;
is_deeply \@ucmds, [ 'groupadd --system hearth-backups', 'useradd --system --uid 5004 --gid hearth-backups --home-dir /srv/hearth/backups --no-create-home --shell /bin/sh --comment Hearth backup server hearth-backups' ], 'the backup server\'s shape: home the root, a real shell for the forced command' or diag explain \@ucmds;
# dry run: the report without the commands
%pw = (); %gr = (); @ucmds = ();
@ch = Hearth::Storage::ensure_system_user('vmail', %fake, dry_run => 1); is_deeply \@ch, [ 'created group vmail (gid 5000)', 'created user vmail (uid 5000)' ], 'dry run reports'; is_deeply \@ucmds, [], 'and runs nothing';
# through a module: its runner and its --dry-run; a failing command is an error with its words
my %none = (getpwnam => sub { undef }, getgrnam => sub { undef }, getpwuid => sub { undef }, getgrgid => sub { undef });
my $failing = rmod(runner => sub (@cmd) { return $cmd[0] eq 'groupadd' ? (0, '', '') : (1, '', "useradd: UID 5000 is not unique\n") });
eval { Hearth::Storage::ensure_system_user($failing, 'vmail', %none) }; is $@, "useradd failed: useradd: UID 5000 is not unique\n", 'a failing command dies with its words';
my @dcmds; my $dmod = rmod(dry_run => 1, runner => sub (@cmd) { push @dcmds, "@cmd"; return (0, '', '') });
@ch = Hearth::Storage::ensure_system_user($dmod, 'vmail', %none); like "@ch", qr/created user vmail \(uid 5000\)/, 'a module in --dry-run: reported'; is_deeply \@dcmds, [], 'not run';

# ---- check: the doctor's view of a path
my $me = scalar getpwuid($>);           # the test's directory is this user's
my $nobody = scalar getpwnam('nobody');
mkdir "$d/data";
sub view (%o) { my %r = Hearth::Storage::check(mod(fcfg => $o{fcfg} // {}), $o{path} // "$d/data", $o{user} // $me); return \%r }
%mnt = ("$d/data" => ['ext4', '/']);
is_deeply view(), { problems => [], notes => [] }, 'auto on the root filesystem: nothing to say (the pool of one)';
is_deeply view(fcfg => { storage => 'local' }), { problems => [], notes => [] }, 'local: nothing';
is_deeply view(fcfg => { storage => 'nfs' }), { problems => ["storage must be local, shared or auto (got 'nfs')"], notes => [] }, 'a mode we do not know';
is_deeply view(fcfg => { storage => 'shared' }), { problems => ["storage: $d/data is to be shared but sits on the root filesystem (nothing is mounted there)"], notes => [] }, 'forced, nothing mounted: the exact words';
%mnt = ("$d/data" => ['tmpfs', "$d/data"]);
is_deeply view(fcfg => { storage => 'shared' }), { problems => [], notes => [] }, 'forced on a mount of its own, owned by the user: fine, and no note (it was told)';
%mnt = ("$d/data" => ['nfs4', "$d/data"]);
is_deeply view(), { problems => [], notes => ["storage: $d/data is on nfs4, treated as shared"] }, 'auto found a network filesystem: a note';
is_deeply view(fcfg => { storage => 'local' }), { problems => [], notes => [] }, 'local on nfs: the admin said so, nothing';
# the owner: the path is this user's, so asked about another user it is not
SKIP: {
    skip 'no nobody user here', 3 unless defined $nobody;
    my $r = view(user => 'nobody');
    is_deeply $r->{notes}, ["storage: $d/data is on nfs4, treated as shared"], 'the note stays';
    is scalar @{ $r->{problems} }, 1, 'one problem';
    is $r->{problems}[0], "storage: $d/data is owned by uid $> ($me here), but nobody is uid $nobody on this node: every node that shares it must give nobody one uid (docs/redundancy.md) -- usermod -u $> nobody here, or chown -R nobody $d/data", 'names both uids and the fix';
}
is_deeply view(user => 'no-such-user-here')->{problems}, [], 'a user this node does not have yet: nothing to compare (the apply makes it)';
is_deeply view(path => "$d/not-there"), { problems => [], notes => [] }, 'a path that is not there under auto: local, nothing';
is_deeply view(path => "$d/not-there", fcfg => { storage => 'shared' })->{problems}, ["storage: $d/not-there is to be shared but sits on the root filesystem (nothing is mounted there)"], 'not there and to be shared: nothing is mounted there';

done_testing;
