# The backup feature: config checks, the passphrase and repository on prepare
# (borg sees the passphrase in its environment, never on its command line), the
# run (database dump, borg create/prune/compact, state), staleness, verbs.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(remove_tree);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Backup;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state secrets etc_hearth stage sysd);
chmod 0700, "$d/secrets";
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(backup db);
spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/sysd"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets"; $ENV{HEARTH_BACKUP_STATE} = "$d/state/backup.yml"; $ENV{HEARTH_BACKUP_STAGE} = "$d/stage"; $ENV{HEARTH_ETC} = "$d/etc_hearth";

my (@cmds, %repo);
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, { argv => [@cmd], env => { BORG_PASSPHRASE => $ENV{BORG_PASSPHRASE}, PGPASSWORD => $ENV{PGPASSWORD}, BORG_RSH => $ENV{BORG_RSH} } };
    if ($cmd[0] eq 'ssh-keygen') { return (0, "ssh-ed25519 AAAAderived root\@ct\n", '') if $cmd[1] eq '-y'; my $f = $cmd[-1]; spew_atomic($f, "PRIVATE\n", 0600); spew_atomic("$f.pub", "ssh-ed25519 AAAAfake root\@ct (hearth backup)\n"); return (0, '', '') }
    if ($cmd[0] eq 'borg') {
        return $repo{exists} ? (0, '{}', '') : (2, '', 'Repository does not exist') if $cmd[1] eq 'info';
        if ($cmd[1] eq 'init') { $repo{exists} = 1; spew_atomic("$cmd[-1]/config", "[repository]\n"); return (0, '', '') }
        if ($cmd[1] eq 'create') { my ($name) = $cmd[-2] =~ /::(.*)$/ ? $1 : (grep { /::/ } @cmd)[0] =~ /::(.*)$/; push @{ $repo{archives} }, $name; return $repo{create_fail} ? (2, '', 'borg: Connection refused') : (0, '{"archive":{"stats":{"deduplicated_size":2097152}}}', '') }
        if ($cmd[1] eq 'list') { my @a = @{ $repo{archives} // [] }; @a = @a ? ($a[-1]) : () if grep { $_ eq '--last' } @cmd;
                                 return (0, '{"archives":[' . join(',', map { qq({"name":"$_","time":"2026-12-07T03:00:00.000000"}) } @a) . ']}', '') }
        if ($cmd[1] eq 'check') { return (0, '', '') }
        if ($cmd[1] eq 'extract') {   # writes into the working directory, like borg
            my $cwd = $opt->{cwd} // die 'extract without cwd';
            my ($aname) = $cmd[-1] =~ /::(.*)$/; return (2, '', 'Archive does not exist') unless grep { $_ eq $aname } @{ $repo{archives} // [] };
            spew_atomic("$cwd$d/etc_hearth/hearth.conf", "base_domain: home.test\n"); spew_atomic("$cwd$d/etc_hearth/secrets/db.password", "pw\n");
            spew_atomic("$cwd$d/stage/hearth.pgdump", 'PGDMP' . ('x' x 3000));
            return (0, '', '');
        }
        return (0, '', '');
    }
    if ($cmd[0] eq 'pg_restore') { return $repo{dump_bad} ? (1, '', 'pg_restore: error: input file does not appear to be a valid archive') : (0, ";\n; Archive created at 2026-12-07\n;\n1; 0 0 ENCODING - ENCODING\n2; 0 0 STDSTRINGS - STDSTRINGS\n215; 1259 16400 TABLE identity accounts hearth\n216; 1259 16410 TABLE identity sessions hearth\n", '') }
    return (0, '', '') if $cmd[0] eq 'runuser' || $cmd[0] eq 'pg_dump' || $cmd[0] eq 'systemctl';
    return (0, 'ct\n', '') if $cmd[0] eq 'hostname';
    return (0, '', '');
};
{ package FakeDBModule; sub new { bless { port => 5432 }, shift } sub local_port ($self) { $self->{port} } }
my $fakedb = FakeDBModule->new;
require Hearth::CLI;
my $NOW = 1_796_600_000;
sub cli ($cfg) { return bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg, node => bless({}, 'FakeNode') }, 'Hearth::CLI' }
{ package FakeNode; sub hostname { 'ct' } }
sub bk (%fcfg) { my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf"); return Hearth::Backup->new(cli => cli($cfg), name => 'backup', config => $cfg, fcfg => { enabled => 1, repository => "$d/repo", %fcfg }, runner => $runner, db => $fakedb, now => sub { $NOW }) }

# ---- config
my $b = bk();
is $b->repository, "$d/repo", 'repository'; ok !$b->is_remote, 'local'; ok bk(repository => 'ssh://u@h:22/./x')->is_remote, 'ssh is remote';
is_deeply $b->keep, { daily => 14, weekly => 8, monthly => 12 }, 'keep defaults'; is_deeply bk(keep => { daily => 3 })->keep, { daily => 3, weekly => 8, monthly => 12 }, 'keep merges';
is_deeply [ $b->paths ], ["$d/etc_hearth"], '/etc/hearth always'; is_deeply [ bk(paths => ['/srv/x'])->paths ], [ "$d/etc_hearth", '/srv/x' ], 'extra paths';
{
    # what an enabled feature keeps outside the database comes along (the calendar's collections)
    local $ENV{HEARTH_RADICALE_DIR} = "$d/collections"; mkdir "$d/collections";
    spew_atomic("$d/features/calendar.yml", "name: calendar\nsummary: test\nmodule: Hearth::Calendar\nunits: [radicale.service]\n");
    spew_atomic("$d/config.d/calendar.yml", "features:\n  calendar:\n    enabled: true\n");
    is_deeply [ bk()->paths ], [ "$d/etc_hearth", "$d/collections" ], 'an enabled feature\'s backup_paths are archived';
    unlink "$d/features/calendar.yml", "$d/config.d/calendar.yml";
}
is_deeply bk()->check->{problems}, [], 'good config';
like join("\n", @{ bk(repository => 'relative', keep => { daily => 'x' }, compression => 'brotli', paths => ['rel'])->check->{problems} }), qr/repository must be.*keep\.daily must be.*compression must be.*paths must be a list of absolute/s, 'problems';
like join("\n", @{ bk()->check->{notes} }), qr/no backup has run yet/, 'note before the first run';
is $b->status_text, 'no backup yet', 'status before';

# ---- prepare
@cmds = ();
my @ch = $b->prepare;
like "@ch", qr/made a passphrase for the repository .*backup\.passphrase.*initialised the borg repository \Q$d\E\/repo/, 'passphrase + init';
ok -f "$d/secrets/backup.passphrase", 'passphrase file'; is((stat "$d/secrets/backup.passphrase")[2] & 0777, 0600, 'passphrase 0600');
my $pw = slurp("$d/secrets/backup.passphrase") =~ s/\s+$//r; like $pw, qr/^[A-Za-z0-9]{48}$/, 'random passphrase';
my ($init) = grep { $_->{argv}[1] eq 'init' } @cmds;
is_deeply $init->{argv}, [ 'borg', 'init', '--encryption=repokey-blake2', "$d/repo" ], 'borg init argv'; is $init->{env}{BORG_PASSPHRASE}, $pw, 'passphrase in the environment'; unlike "@{ $init->{argv} }", qr/\Q$pw\E/, 'never on the command line';
is_deeply [ bk()->prepare ], [], 'second prepare: nothing' or diag explain [ bk()->prepare ];
@ch = bk(schedule => '*-*-* 02:30:00')->prepare;
like "@ch", qr/schedule: \*-\*-\* 02:30:00/, 'schedule drop-in'; like slurp("$d/sysd/hearth-backup.timer.d/hearth-schedule.conf"), qr/^\[Timer\]\nOnCalendar=\nOnCalendar=\*-\*-\* 02:30:00$/m, 'drop-in resets then sets OnCalendar';
@ch = bk()->prepare; like "@ch", qr/schedule back to the default/, 'drop-in removed without a schedule'; ok !-e "$d/sysd/hearth-backup.timer.d/hearth-schedule.conf", 'gone';

# ---- run
@cmds = ();
my @r = bk(paths => ['/srv/x'])->run_backup;
like "@r", qr/dumped database hearth.*archive ct-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d \(2\.0 MB new\).*pruned to 14 daily, 8 weekly, 12 monthly/s, 'run report' or diag explain \@r;
my @argv = map { "@{ $_->{argv} }" } @cmds;
like $argv[0], qr/^runuser -u postgres -- pg_dump -Fc -p 5432 -f \Q$d\E\/stage\/hearth\.pgdump hearth$/, 'database dumped as postgres on the local cluster';
like $argv[1], qr/^borg create --stats --json --compression zstd --exclude-caches \Q$d\E\/repo::ct-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d \Q$d\E\/etc_hearth \/srv\/x \Q$d\E\/stage$/, 'borg create with config, extras and the stage';
like $argv[2], qr/^borg prune --keep-daily 14 --keep-weekly 8 --keep-monthly 12 \Q$d\E\/repo$/, 'prune'; like $argv[3], qr/^borg compact \Q$d\E\/repo$/, 'compact';
ok((grep { $_->{argv}[0] eq 'borg' && $_->{env}{BORG_PASSPHRASE} eq $pw } @cmds) == 3, 'every borg call had the passphrase in its environment');
my $st = bk()->state;
is $st->{status}, 'ok', 'state ok'; like $st->{archive}, qr/^ct-\d{4}-\d\d-\d\dT/, 'archive recorded'; is $st->{epoch}, $NOW, 'epoch';
is bk()->status_text, 'last backup 0 min ago (' . $st->{archive} . ')', 'status after';
is_deeply bk()->check->{problems}, [], 'fresh backup: no problem';
$NOW += 3 * 86400;
like join("\n", @{ bk()->check->{problems} }), qr/the last successful backup is 3 days old/, 'stale backup is a problem'; like bk()->status_text, qr/^last backup 3 d ago/, 'age in days';
$NOW -= 3 * 86400;
# a remote database: pg_dump over the network with PGPASSWORD
$fakedb->{port} = undef; spew_atomic("$d/secrets/db.password", "dbpw\n", 0600);
spew_atomic("$d/config.d/database.yml", "database:\n  host: 10.0.0.9\n  port: 6432\n  name: hearth\n  user: hearth\n  password_file: $d/secrets/db.password\n");
@cmds = (); bk()->run_backup;
like "@{ $cmds[0]{argv} }", qr/^pg_dump -Fc -h 10\.0\.0\.9 -p 6432 -U hearth -f \Q$d\E\/stage\/hearth\.pgdump hearth$/, 'remote dump'; is $cmds[0]{env}{PGPASSWORD}, 'dbpw', 'PGPASSWORD from the secret file'; unlike "@{ $cmds[0]{argv} }", qr/dbpw/, 'not on argv';
$fakedb->{port} = 5432;
# ---- shared storage: borg create runs with the owning groups of its paths added (the share opens to the group, not to a container's root)
{
    my $gid = (stat "$d/etc_hearth")[5];
    is_deeply [ bk()->storage_groups("$d/etc_hearth", "$d/stage", "$d/nowhere", "$d/etc_hearth") ], [ $gid ], 'storage_groups: one gid per owner, a missing path skipped, no repeats';
    is_deeply [ bk()->storage_groups('/') ], [], 'gid 0 is left out (root reads its own)';
    my @seen;
    { no warnings 'redefine'; my $orig = \&Hearth::Backup::as_groups; local *Hearth::Backup::as_groups = sub ($self, $gids, $code) { push @seen, [@$gids]; $orig->($self, $gids, $code) };
      @cmds = (); my @r = bk()->run_backup;
      like "@r", qr/read with the groups \S+/, 'the report names the groups' or diag explain \@r; }
    is_deeply \@seen, [[ $gid ]], 'borg create ran inside as_groups with the gids of the paths' or diag explain \@seen;
    is_deeply bk()->state->{groups}, [ $gid ], 'and the state records them';
    ok((grep { $_->{argv}[1] eq 'create' } @cmds), 'the create call was made');
    # as_groups itself: the code's result comes back; without root the groups are left alone (as root, restored)
    my $before = $);
    is_deeply [ bk()->as_groups([ 5000, 33 ], sub { (1, 2) }) ], [ 1, 2 ], 'as_groups returns what the code returns';
    is $), $before, 'the process groups afterwards are as before';
    is_deeply [ bk()->as_groups([], sub { 'x' }) ], ['x'], 'no gids: the code runs as is';
    # the doctor's note: a backed-up directory the backup cannot open, by name
    SKIP: {
        skip 'running as root: everything is readable', 3 if $> == 0;
        mkdir "$d/locked"; chmod 0000, "$d/locked";
        my @n = bk(paths => ["$d/locked"])->unreadable_notes;
        is scalar @n, 1, 'one note'; like $n[0], qr/^cannot read \Q$d\E\/locked \(Permission denied\) even as its group \S+: the backup will fail on it -- on a share, the directory's group and mode are set on the storage side/, 'names the path and the group';
        is_deeply [ bk()->unreadable_notes ], [], 'nothing when every path opens';
        chmod 0700, "$d/locked";
    }
}
# a failed run is recorded
$repo{create_fail} = 1;
sub run (@argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) } close $o; close $e; return ($rc, $out, $err) }
{
    no warnings 'redefine';
    my $orig = \&Hearth::CLI::module;
    *Hearth::CLI::module = sub ($self, $name) { my $m = $orig->($self, $name); if ($m->isa('Hearth::Backup')) { $m->{runner} = $runner; $m->{db} = $fakedb; $m->{now} = sub { $NOW } } $m };
}
spew_atomic("$d/config.d/backup.yml", "features:\n  backup:\n    enabled: true\n    repository: $d/repo\n");
my ($rc, $out, $err) = run('backup', 'run');
is $rc, 1, 'a failed backup exits 1'; like $err, qr/borg create failed: borg: Connection refused/, 'says why';
is bk()->state->{status}, 'failed', 'failure recorded'; like join("\n", @{ bk()->check->{problems} }), qr/the last backup failed/, 'and is a problem'; like bk()->status_text, qr/FAILED/, 'status shows it';
$repo{create_fail} = 0;
($rc, $out, $err) = run('backup', 'run');
is $rc, 0, 'next run ok' or diag $err; like $out, qr/archive \S+-\d{4}-/, 'report printed';
($rc, $out, $err) = run('backup', 'list');
is $rc, 0, 'list'; like $out, qr/^ct-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d\s+2026-12-07 03:00:00$/m, 'archive row';
($rc, $out, $err) = run('backup', 'check');
is $rc, 0, 'check ok'; like $out, qr/repository: ok \(borg check\)/, 'borg check ran';
($rc, $out, $err) = run('backup', 'info');
like $out, qr/^repository: \Q$d\E\/repo/m, 'info'; like $out, qr/keep: 14 daily, 8 weekly, 12 monthly · compression zstd · schedule \*-\*-\* 03:00:00/, 'policy line';
($rc, $out, $err) = run('status');
like $out, qr/^backup\s+enabled\s+hearth-backup\.timer .*last backup 0 min ago/m, 'status text' or diag $out;

# ---- restoring: extract into a directory, the drill
{
    sub bv ($m, @argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; $m->{cli}{out} = $o; $m->{cli}{err} = $e; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; close $e; $m->{cli}{out} = \*STDOUT; $m->{cli}{err} = \*STDERR; return ($rc, $out, $err, $x) }
    my $rb = bk();
    is $rb->latest_archive, $repo{archives}[-1], 'latest archive from borg list --last 1';
    my ($rc, $out, $err, $x) = bv($rb, 'extract', 'latest');
    like $x, qr/^usage: hearth backup extract/, 'extract needs --to';
    ($rc, $out, $err, $x) = bv($rb, 'extract', 'latest', '--to', 'relative'); like $x, qr/--to must be an absolute path/, 'absolute path';
    my $to = "$d/restore";
    @cmds = ();
    ($rc, $out, $err, $x) = bv($rb, 'extract', 'latest', '--to', $to);
    is $rc, 0, 'extract ok' or diag $x; like $out, qr/^extracted \Q$repo{archives}[-1]\E into \Q$to\E \(3 files, original paths underneath\)\nNothing was put back in place/, 'extract report' or diag $out;
    my ($ex) = grep { $_->{argv}[1] eq 'extract' } @cmds; like "@{ $ex->{argv} }", qr/^borg extract \Q$d\E\/repo::\Q$repo{archives}[-1]\E$/, 'borg extract of the archive'; ok $ex->{env}{BORG_PASSPHRASE}, 'passphrase in the environment';
    ok -f "$to$d/etc_hearth/hearth.conf" && -f "$to$d/stage/hearth.pgdump", 'files under the directory with their original paths'; is((stat $to)[2] & 0777, 0700, 'restore directory is private');
    ($rc, $out, $err, $x) = bv($rb, 'extract', 'latest', '--to', $to); like $x, qr/is not empty/, 'refuses a non-empty directory';
    ($rc, $out, $err, $x) = bv($rb, 'extract', 'nope', '--to', "$d/restore2"); like $x, qr/borg extract failed: Archive does not exist/, 'unknown archive';
    # the drill
    like join("\n", @{ $rb->check->{notes} }), qr/no restore drill yet/, 'noted before any drill';
    @cmds = ();
    ($rc, $out, $err, $x) = bv($rb, 'drill');
    is $rc, 0, 'drill ok' or diag $x;
    like $out, qr/^  archive \Q$repo{archives}[-1]\E\n  3 files extracted into \Q$d\E\/stage\/drill-\d{8}T\d{6}\n  database dump \/.*\/stage\/hearth\.pgdump: readable, 4 objects, \d+ KB\n  2 files under \Q$d\E\/etc_hearth\n  scratch directory removed\ndrill ok: the latest archive extracts and its database dump reads back\n$/, 'drill report' or diag $out;
    ok((grep { $_->{argv}[0] eq 'pg_restore' && $_->{argv}[1] eq '--list' } @cmds), 'pg_restore --list ran');
    ok !grep({ /^drill-/ } do { opendir my $dh, "$d/stage"; readdir $dh }), 'scratch directory gone';
    is $rb->state->{drill_status}, 'ok', 'drill recorded'; unlike join("\n", @{ $rb->check->{notes} }), qr/no restore drill yet/, 'note gone';
    $repo{dump_bad} = 1;
    ($rc, $out, $err, $x) = bv($rb, 'drill');
    like $x, qr/^backup drill: pg_restore cannot read \/.*hearth\.pgdump: pg_restore: error: input file does not appear to be a valid archive/, 'a dump that does not read back fails the drill';
    is $rb->state->{drill_status}, 'failed', 'failure recorded'; like join("\n", @{ $rb->check->{problems} }), qr/the last restore drill failed/, 'a problem for doctor';
    ok !grep({ /^drill-/ } do { opendir my $dh, "$d/stage"; readdir $dh }), 'scratch directory gone after a failure too';
    $repo{dump_bad} = 0;
    { my $dry = bk(); $dry->{cli}{opt}{'dry-run'} = 1; ($rc, $out) = bv($dry, 'drill'); like $out, qr/^would extract .* and read the database dump back/, 'dry run' }
}

# ---- a backup server: the node's key for it (hearth's own, under /etc/hearth/backup), and the ssh options that pin the server
{
    local $ENV{HEARTH_ROOT_SSH} = "$d/root_ssh";   # root's ~/.ssh, where the key lived before 0.67
    my $key = "$d/etc_hearth/backup/id_ed25519";
    my $rb = bk(repository => 'ssh://hearth-backups@203.0.113.9/./ct');
    is $rb->key_file, $key, 'the key is hearth\'s own, next to known_hosts (the fleet listener cannot see root\'s home)'; is $rb->known_hosts, "$d/etc_hearth/backup/known_hosts", 'hearth\'s own known_hosts, inside the config backup';
    is $rb->old_key_file, "$d/root_ssh/id_ed25519", 'root\'s key, the old place';
    is $rb->borg_rsh, "ssh -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$d/etc_hearth/backup/known_hosts", 'BORG_RSH: no prompts, the server pinned on first contact, a changed key refused';
    like join("\n", @{ $rb->check->{notes} }), qr/no ssh key for the remote repository yet: sudo hearth backup key makes one/, 'no key yet: noted';
    $repo{exists} = 0;
    eval { $rb->prepare }; like $@, qr/^the repository ssh:\/\/hearth-backups\@203\.0\.113\.9\/\.\/ct is remote and this node has no ssh key for it yet: sudo hearth backup key makes one and prints it for the backup server \(hearth backupserver add <this node> there\), then sudo hearth apply$/, 'prepare stops with the directions, not a borg error';
    ok !grep({ $_->{argv}[1] eq 'init' } @cmds), 'no init attempted';
    $repo{exists} = 1;
    @cmds = ();
    my ($rc, $out, $err, $x) = bv($rb, 'key');
    is $rc, 0, 'key' or diag $x; is $out, "ssh-ed25519 AAAAfake root\@ct (hearth backup)\n", 'the public key alone on stdout (it pipes into hearth backupserver add)';
    like $err, qr/^On the backup server, with that line on stdin:  sudo hearth backupserver add ct   -- it prints the repository URL;\nthen here: features\.backup\.repository: <that URL> in \/etc\/hearth\/config\.d\/backup\.yml, sudo hearth apply, sudo hearth backup run\.\n$/, 'the directions on stderr, naming this host';
    is_deeply [ map { $_->{argv} } grep { $_->{argv}[0] eq 'ssh-keygen' } @cmds ], [[ 'ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'root@ct (hearth backup)', '-f', $key ]], 'ssh-keygen: ed25519, no passphrase, hearth\'s path';
    is((stat "$d/etc_hearth/backup")[2] & 0777, 0700, 'the directory is root-only'); is((stat $key)[2] & 0777, 0600, 'key 0600'); ok !-e "$d/root_ssh", 'root\'s ~/.ssh untouched (not even made)';
    @cmds = ();
    ($rc, $out) = bv($rb, 'key'); is $out, "ssh-ed25519 AAAAfake root\@ct (hearth backup)\n", 'second time: the same key'; ok !grep({ $_->{argv}[0] eq 'ssh-keygen' } @cmds), 'not made again';
    is $rb->borg_rsh, "ssh -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$d/etc_hearth/backup/known_hosts -i $key -o IdentitiesOnly=yes", 'with the key: that key only';
    unlike join("\n", @{ $rb->check->{notes} }), qr/no ssh key/, 'note gone';
    @cmds = (); $rb->borg('info', '--json', $rb->repository);
    is $cmds[0]{env}{BORG_RSH}, $rb->borg_rsh, 'borg gets it in BORG_RSH'; ok -d "$d/etc_hearth/backup", 'the known_hosts directory exists for ssh to write into'; is((stat "$d/etc_hearth/backup")[2] & 0777, 0700, 'root-only');
    is_deeply [ bk()->prepare ], [], 'a local repository: prepare unchanged';

    # a node wired before 0.67 has root's key: apply copies it (never moves or edits it), says so once, and the server needs nothing
    unlink $key, "$key.pub";
    mkdir "$d/root_ssh"; chmod 0700, "$d/root_ssh";
    spew_atomic("$d/root_ssh/id_ed25519", "ROOTS PRIVATE\n", 0600); spew_atomic("$d/root_ssh/id_ed25519.pub", "ssh-ed25519 AAAAroots root\@ct\n");
    like join("\n", @{ $rb->check->{notes} }), qr/^the ssh key for the remote repository is still root's own \(\Q$d\E\/root_ssh\/id_ed25519\): sudo hearth apply copies it to \Q$key\E \(root's files stay as they are\)$/m, 'the doctor says what apply will do';
    { my $dry = bk(repository => 'ssh://hearth-backups@203.0.113.9/./ct'); $dry->{cli}{opt}{'dry-run'} = 1;
      is_deeply [ $dry->migrate_key ], ["would copy root's ssh key $d/root_ssh/id_ed25519 to $key (root's files untouched)"], 'dry run says'; ok !-e $key, 'and copies nothing' }
    @cmds = ();
    my @ch = $rb->prepare;
    is_deeply \@ch, ["copied root's ssh key $d/root_ssh/id_ed25519 to $key (root's files untouched; the backup server knows this key already)"], 'apply copies the key and says so' or diag explain \@ch;
    is slurp($key), "ROOTS PRIVATE\n", 'the same private key'; is((stat $key)[2] & 0777, 0600, 'mode 0600'); is slurp("$key.pub"), "ssh-ed25519 AAAAroots root\@ct\n", 'and its public half';
    is slurp("$d/root_ssh/id_ed25519"), "ROOTS PRIVATE\n", 'root\'s private key still there'; ok -f "$d/root_ssh/id_ed25519.pub", 'and its .pub'; ok !grep({ $_->{argv}[0] eq 'ssh-keygen' } @cmds), 'no key made';
    is_deeply [ $rb->prepare ], [], 'the next apply: nothing to say';
    is $rb->borg_rsh, "ssh -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$d/etc_hearth/backup/known_hosts -i $key -o IdentitiesOnly=yes", 'borg uses the copy';
    unlike join("\n", @{ $rb->check->{notes} }), qr/ssh key/, 'no note about the key any more';
    # hearth backup key copies too, and derives the .pub when root has none
    unlink $key, "$key.pub", "$d/root_ssh/id_ed25519.pub";
    @cmds = ();
    ($rc, $out, $err, $x) = bv($rb, 'key');
    is $rc, 0, 'key after the copy' or diag $x; is $out, "ssh-ed25519 AAAAderived root\@ct\n", 'the public key, derived from the private with ssh-keygen -y';
    like $err, qr/^copied root's ssh key \Q$d\E\/root_ssh\/id_ed25519 to \Q$key\E \(root's files untouched; the backup server knows this key already\)\nOn the backup server/, 'says so on stderr, then the directions';
    is slurp($key), "ROOTS PRIVATE\n", 'the copy'; is_deeply [ map { $_->{argv} } grep { $_->{argv}[0] eq 'ssh-keygen' } @cmds ], [[ 'ssh-keygen', '-y', '-f', $key ]], 'ssh-keygen -y on the copy, nothing made';
    ok !-e "$d/root_ssh/id_ed25519.pub", 'root\'s directory not written to';
    remove_tree("$d/root_ssh");
}

# ---- forget: the schedule, the stage and the state go; the repository and its passphrase are data
{
    bk(schedule => '*-*-* 02:30:00')->prepare;
    spew_atomic("$d/etc_hearth/backup/known_hosts", "[203.0.113.9]:22 ssh-ed25519 AAAAserver\n", 0600);
    ok -f "$d/sysd/hearth-backup.timer.d/hearth-schedule.conf" && -f "$d/state/backup.yml" && -d "$d/stage" && -f "$d/etc_hearth/backup/id_ed25519", 'things to forget, and the key';
    @cmds = ();
    my @c = bk()->forget;
    like "@c", qr/removed \Q$d\E\/sysd\/hearth-backup\.timer\.d\/hearth-schedule\.conf removed \Q$d\E\/state\/backup\.yml removed \Q$d\E\/stage/, 'all three' or diag explain \@c;
    ok !-e "$d/sysd/hearth-backup.timer.d" && !-e "$d/state/backup.yml" && !-e "$d/stage", 'gone';
    like "@c", qr/removed \Q$d\E\/etc_hearth\/backup\/known_hosts$/, 'the pinned host key too'; ok !-e "$d/etc_hearth/backup/known_hosts", 'gone';
    ok -f "$d/etc_hearth/backup/id_ed25519" && -f "$d/etc_hearth/backup/id_ed25519.pub", 'the ssh key stays: the backup server trusts it (data)';
    ok((grep { "@{$_->{argv}}" eq 'systemctl --no-ask-password daemon-reload' } @cmds), 'systemd told about the drop-in');
    my @data = bk()->data;
    is_deeply [ map { $_->{path} } @data ], [ "$d/repo", "$d/secrets/backup.passphrase", "$d/etc_hearth/backup/id_ed25519" ], 'repository, the passphrase, the key';
    like $data[1]{what}, qr/without it the repository cannot be read/, 'the passphrase is explained'; like $data[2]{what}, qr/the ssh key the backup server trusts/, 'and the key';
    my ($remote) = bk(repository => 'ssh://b@h:22/./x')->data;
    like $remote->{what}, qr/^the remote repository ssh:\/\/b\@h:22\/\.\/x \(not on this machine: not touched\)/, 'a remote repository is only mentioned'; ok !defined $remote->{path}, 'and never removed';
    is_deeply [ bk()->forget ], [], 'idempotent';
    like "@{[ bk()->forget_data ]}", qr/removed the borg repository \(\Q$d\E\/repo\).*removed the repository passphrase.*removed the ssh key the backup server trusts/, '--data: repository, passphrase, key';
    ok !-d "$d/repo" && !-e "$d/secrets/backup.passphrase", 'gone'; ok !-e "$d/etc_hearth/backup/id_ed25519" && !-e "$d/etc_hearth/backup/id_ed25519.pub" && !-d "$d/etc_hearth/backup", 'the key, its public half and the empty directory too';
}

done_testing;
