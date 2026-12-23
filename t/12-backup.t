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
$ENV{HEARTH_BACKUP_RUN} = "$d/run"; $ENV{HEARTH_BACKUP_CACHE} = "$d/cache"; $ENV{HEARTH_BACKUP_LIB} = "$d/lib";
spew_atomic("$d/noproc/sys/kernel/hostname", "ct\n");   # the CLI's node is `ct` too (archive names carry the host)

# borg's archive glob (sh: rules) as a regex: *, ?, and [0-9] classes
sub glob_re ($g) { my $re = ''; for my $c (split //, $g) { $re .= $c eq '*' ? '.*' : $c eq '?' ? '.' : $c =~ /[\[\]0-9-]/ ? $c : quotemeta $c } return qr/^$re$/ }
my (@cmds, %repo);
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    my %rec = (env => { map { $_ => $ENV{$_} } qw(BORG_PASSPHRASE PGPASSWORD BORG_RSH BORG_CACHE_DIR BORG_CONFIG_DIR) });
    if ("@cmd" =~ /^setpriv --reuid (\d+) --regid (\d+) --clear-groups -- /) {   # the uid switch of a store's archive: what follows runs as that user
        $rec{as} = [ $1, $2 ]; splice @cmd, 0, 7;
        $rec{key_copy} = ($ENV{BORG_RSH} // '') =~ /-i (\S+)/ ? (-f $1 ? sprintf('%04o', (stat $1)[2] & 0777) : 'missing') : 'no -i';   # seen while the run directory exists
    }
    $rec{argv} = [@cmd];
    push @cmds, \%rec;
    if ($cmd[0] eq 'ssh-keygen') { return (0, "ssh-ed25519 AAAAderived root\@ct\n", '') if $cmd[1] eq '-y'; my $f = $cmd[-1]; spew_atomic($f, "PRIVATE\n", 0600); spew_atomic("$f.pub", "ssh-ed25519 AAAAfake root\@ct (hearth backup)\n"); return (0, '', '') }
    if ($cmd[0] eq 'borg') {
        return $repo{info_fail} ? (2, '', $repo{info_fail}) : $repo{exists} ? (0, '{}', '') : (2, '', 'Repository does not exist') if $cmd[1] eq 'info';
        if ($cmd[1] eq 'init') { return (2, '', "A repository already exists at $cmd[-1].") if $repo{init_exists}; $repo{exists} = 1; spew_atomic("$cmd[-1]/config", "[repository]\n"); return (0, '', '') }
        if ($cmd[1] eq 'create') { my ($name) = (grep { /::/ } @cmd)[0] =~ /::(.*)$/; push @{ $repo{archives} }, $name;
                                   return ($repo{create_fail} || ($repo{create_fail_for} && $name =~ $repo{create_fail_for})) ? (2, '', 'borg: Connection refused') : (0, '{"archive":{"stats":{"deduplicated_size":2097152}}}', '') }
        if ($cmd[1] eq 'list') { my @a = @{ $repo{archives} // [] };
                                 if (my ($i) = grep { $cmd[$_] eq '-a' } 0 .. $#cmd) { my $re = glob_re($cmd[ $i + 1 ]); @a = grep { $_ =~ $re } @a }
                                 @a = @a ? ($a[-1]) : () if grep { $_ eq '--last' } @cmd;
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
sub bk (%fcfg) { my $o = delete $fcfg{_opt} // {}; my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf"); return Hearth::Backup->new(cli => cli($cfg), name => 'backup', config => $cfg, fcfg => { enabled => 1, repository => "$d/repo", %fcfg }, runner => $runner, db => $fakedb, now => sub { $NOW }, %$o) }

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
my ($r, $errs) = bk(paths => ['/srv/x'])->run_backup;
like "@$r", qr/dumped database hearth.*archive ct-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d \(2\.0 MB new\).*pruned to 14 daily, 8 weekly, 12 monthly \(root\)/s, 'run report' or diag explain $r;
is_deeply $errs, [], 'no errors';
my @argv = map { "@{ $_->{argv} }" } @cmds;
like $argv[0], qr/^runuser -u postgres -- pg_dump -Fc -p 5432 -f \Q$d\E\/stage\/hearth\.pgdump hearth$/, 'database dumped as postgres on the local cluster';
like $argv[1], qr/^borg create --stats --json --compression zstd --exclude-caches \Q$d\E\/repo::ct-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d \Q$d\E\/etc_hearth \/srv\/x \Q$d\E\/stage$/, 'borg create with config, extras and the stage';
is $argv[2], "borg list --json $d/repo", 'the series in the repository are listed';
is $argv[3], "borg prune --keep-daily 14 --keep-weekly 8 --keep-monthly 12 -a ct-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T* $d/repo", 'prune of the root series alone (borg\'s archive glob)'; like $argv[4], qr/^borg compact \Q$d\E\/repo$/, 'compact';
is $argv[5], "borg list --json $d/repo", 'the archives are counted after the prune (the admin page shows the count without a borg call of its own)';
ok((grep { $_->{argv}[0] eq 'borg' && $_->{env}{BORG_PASSPHRASE} eq $pw } @cmds) == 5, 'every borg call had the passphrase in its environment');
ok !(grep { $_->{as} } @cmds), 'nothing ran as another user: root reads every path here';
my $st = bk()->state;
is $st->{status}, 'ok', 'state ok'; like $st->{archive}, qr/^ct-\d{4}-\d\d-\d\dT/, 'archive recorded'; is $st->{epoch}, $NOW, 'epoch';
is $st->{series}{root}{status}, 'ok', 'the root series recorded'; is $st->{series}{root}{archive}, $st->{archive}, 'with its archive'; is_deeply [ keys %{ $st->{series} } ], ['root'], 'the only series';
is bk()->status_text, 'last backup 0 min ago (' . $st->{archive} . ')', 'status after';
is_deeply bk()->check->{problems}, [], 'fresh backup: no problem';
$NOW += 3 * 86400;
like join("\n", @{ bk()->check->{problems} }), qr/the last successful backup is 3 days old/, 'stale backup is a problem'; like bk()->status_text, qr/^last backup 3 d ago/, 'age in days';
$NOW -= 3 * 86400;
# ---- the admin page's facts and its "Back up now" (admin_facts / admin_requests, docs/fleet.md): from the state alone, no borg
{
    is $st->{archives}, 1, 'the state carries the archive count the fake repository listed after the first run';
    my $n = @cmds;
    my $f = bk()->admin_facts;
    is_deeply $f, { repository => "$d/repo", archives => 1, last => { at => $NOW, archive => $st->{archive}, ok => JSON::PP::true, bytes => 2097152, stores => {} } }, 'facts: the repository, the count, the last run (epoch, archive, ok, new bytes), no `next` while systemd says nothing' or diag explain $f;
    ok JSON::PP->new->canonical->encode($f), 'JSON-able';
    ok !(grep { $_->{argv}[0] eq 'borg' } @cmds[ $n .. $#cmds ]), 'the facts asked nothing of borg';
    # the timer's next run, when systemd can say it as an epoch
    { no warnings 'redefine'; local *Hearth::Backup::runner = sub ($self) { return sub (@cmd) { pop @cmd if ref $cmd[-1]; return ($cmd[0] eq 'systemctl' && "@cmd" =~ /show --timestamp=unix -p NextElapseUSecRealtime --value hearth-backup\.timer$/) ? (0, "\@1796650000\n", '') : $runner->(@cmd) } };
      is bk()->admin_facts->{next}, 1796650000, 'next: the timer\'s next elapse as an epoch' }
    # before any run: last is null, no count
    { local $ENV{HEARTH_BACKUP_STATE} = "$d/state/none.yml"; is_deeply bk()->admin_facts, { repository => "$d/repo", last => undef }, 'no run yet: last is null, no archives key' }
    # the request: what hearth backup run does, its report as the result lines
    my %rq = bk()->admin_requests;
    is_deeply [ sort keys %rq ], ['backup.run'], 'one kind'; is $rq{'backup.run'}{code}, 'request_run', 'its method'; like $rq{'backup.run'}{summary}, qr/back up this node now/, 'its summary';
    @cmds = ();
    my @lines = bk()->request_run({});
    like "@lines", qr/dumped database hearth.*archive ct-.*pruned to 14 daily/s, 'the run\'s report lines come back' or diag explain \@lines;
    is bk()->state->{archives}, 2, 'the count moved on';
    # a store that fails: the request dies with the report and the error (the result is the message)
    $repo{create_fail} = 1;
    my $x = eval { bk()->request_run({}); 1 } ? '' : $@;
    like $x, qr/^dumped database hearth\narchive ct-\S+ FAILED: borg create failed: borg: Connection refused\nbackup: root: borg create failed: borg: Connection refused\n$/, 'dies with the lines and the errors' or diag $x;
    $repo{create_fail} = 0;
    my $after = bk()->admin_facts;
    ok !$after->{last}{ok}, 'the facts say the last run failed'; like $after->{last}{error}, qr/root: borg create failed/, 'and why';
    is $after->{archives}, 2, 'the count stays from the last run that pruned';
}
# a remote database: pg_dump over the network with PGPASSWORD
$fakedb->{port} = undef; spew_atomic("$d/secrets/db.password", "dbpw\n", 0600);
spew_atomic("$d/config.d/database.yml", "database:\n  host: 10.0.0.9\n  port: 6432\n  name: hearth\n  user: hearth\n  password_file: $d/secrets/db.password\n");
@cmds = (); bk()->run_backup;
like "@{ $cmds[0]{argv} }", qr/^pg_dump -Fc -h 10\.0\.0\.9 -p 6432 -U hearth -f \Q$d\E\/stage\/hearth\.pgdump hearth$/, 'remote dump'; is $cmds[0]{env}{PGPASSWORD}, 'dbpw', 'PGPASSWORD from the secret file'; unlike "@{ $cmds[0]{argv} }", qr/dbpw/, 'not on argv';
$fakedb->{port} = 5432;
# ---- the stores: what root reads goes into the root archive; a store root cannot read gets an archive of its own,
# made by borg running as the store's owner (setpriv), with a per-run copy of the key and a borg cache per uid
{
    # three fake features with a directory each: a local one root reads, two on shares root cannot open (mail: vmail 5000; drive: hearth-drive 5003 in www-data 33)
    { package Hearth::FakeStore; our %PATH; sub new ($c, %o) { return bless {%o}, $c } sub fcfg ($s) { return $s->{fcfg} } sub backup_paths ($s) { return ($PATH{ $s->{name} }) } }
    $INC{'Hearth/FakeStore.pm'} = __FILE__;
    for my $n (qw(wiki mail drive)) { mkdir "$d/store-$n"; mkdir "$d/store-$n/one"; spew_atomic("$d/features/$n.yml", "name: $n\nsummary: test\nmodule: Hearth::FakeStore\nunits: []\n"); $Hearth::FakeStore::PATH{$n} = "$d/store-$n" }
    spew_atomic("$d/config.d/stores.yml", "features:\n  wiki: { enabled: true }\n  mail: { enabled: true, storage: shared }\n  drive: { enabled: true, storage: shared }\n");
    local $Hearth::Storage::RUNNER = sub (@c) { return (0, "ext4\n", '') };   # findmnt, for wiki's storage: auto -> a local filesystem
    no warnings 'redefine';
    local *Hearth::Backup::read_problems = sub ($self, $p) { return $p =~ m{/store-(mail|drive)$} ? ("$p: Permission denied") : () };   # root's probe: the shares are closed to it
    local *Hearth::Backup::store_owner = sub ($self, $p) { return $p =~ /mail/ ? (5000, 5000) : (5003, 33) };
    local *Hearth::Backup::user_of = sub ($self, $uid) { return { 5000 => 'vmail', 5003 => 'hearth-drive' }->{$uid} // $uid };
    my %remote = (repository => 'ssh://hearth-backups@203.0.113.9/./ct', _opt => { euid => 0 });
    spew_atomic("$d/config.d/backup.yml", "features:\n  backup:\n    enabled: true\n    repository: $d/repo\n");   # the verbs want the feature enabled
    mkdir "$d/etc_hearth/backup"; chmod 0700, "$d/etc_hearth/backup"; spew_atomic("$d/etc_hearth/backup/id_ed25519", "PRIVATE\n", 0600); spew_atomic("$d/etc_hearth/backup/known_hosts", "[203.0.113.9]:22 ssh-ed25519 AAAAserver\n", 0600);
    # the stores and the plan
    is_deeply [ map { [ @$_{qw(name path shared)} ] } bk()->stores ], [ [ 'drive', "$d/store-drive", 1 ], [ 'mail', "$d/store-mail", 1 ], [ 'wiki', "$d/store-wiki", 0 ] ], 'stores: one per feature path, named by the feature, shared as its storage says';
    my $plan = bk(%remote)->plan("$d/stage");
    is_deeply $plan->{root}, [ "$d/etc_hearth", "$d/store-wiki", "$d/stage" ], 'the root archive: /etc/hearth, the store root reads, the stage';
    is_deeply [ map { [ @$_{qw(name uid gid user)}, exists $_->{problem} ? 'problem' : 'ok' ] } @{ $plan->{own} } ], [ [ 'drive', 5003, 33, 'hearth-drive', 'ok' ], [ 'mail', 5000, 5000, 'vmail', 'ok' ] ], 'two stores read as their owners: uid and gid by stat, the user by name' or diag explain $plan;
    like bk(_opt => { euid => 0 })->plan->{own}[0]{problem}, qr/^root cannot read \Q$d\E\/store-drive \(\Q$d\E\/store-drive: Permission denied\), and the repository is a local path only root can write: a store read as its owner needs an ssh repository/, 'a local repository cannot take a store archive as another user: the problem is named';
    # the run: three archives, the two stores' as their owners, with their own key copy and borg cache
    $repo{exists} = 1; @cmds = ();
    my ($r, $errs) = bk(%remote)->run_backup;
    is_deeply $errs, [], 'no errors' or diag explain $errs;
    my $stamp = $r->[1] =~ /^archive ct-(\S+)/ ? $1 : '?';
    is_deeply $r, [ 'dumped database hearth', "archive ct-$stamp (2.0 MB new)", "archive ct-drive-$stamp read as hearth-drive (2.0 MB new)", "archive ct-mail-$stamp read as vmail (2.0 MB new)", 'pruned to 14 daily, 8 weekly, 12 monthly (root, drive, mail)' ], 'the report: one line per archive, the owner named' or diag explain $r;
    my @creates = grep { $_->{argv}[0] eq 'borg' && $_->{argv}[1] eq 'create' } @cmds;
    is scalar @creates, 3, 'three borg create calls';
    ok !$creates[0]{as}, 'the root archive as root'; is join(' ', @{ $creates[0]{argv} }[7 .. $#{ $creates[0]{argv} }]), "ssh://hearth-backups\@203.0.113.9/./ct::ct-$stamp $d/etc_hearth $d/store-wiki $d/stage", 'with /etc/hearth, the readable store and the stage';
    like $creates[0]{env}{BORG_RSH}, qr/UserKnownHostsFile=\Q$d\E\/etc_hearth\/backup\/known_hosts -i \Q$d\E\/etc_hearth\/backup\/id_ed25519 -o IdentitiesOnly=yes$/, 'root with hearth\'s own key'; ok !defined $creates[0]{env}{BORG_CACHE_DIR}, 'and borg\'s default cache';
    is_deeply $creates[1]{as}, [ 5003, 33 ], 'the drive archive under setpriv as hearth-drive, primary group www-data'; is_deeply [ @{ $creates[1]{argv} }[1, 7, 8] ], [ 'create', "ssh://hearth-backups\@203.0.113.9/./ct::ct-drive-$stamp", "$d/store-drive" ], 'its archive and its one path';
    is_deeply $creates[2]{as}, [ 5000, 5000 ], 'the mail archive as vmail'; is $creates[2]{argv}[-1], "$d/store-mail", 'the mailboxes';
    is $creates[2]{env}{BORG_RSH}, "ssh -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$d/run/5000/known_hosts -i $d/run/5000/id_ed25519 -o IdentitiesOnly=yes", 'BORG_RSH: the per-run copies of the key and known_hosts in the owner\'s directory under /run';
    is $creates[2]{key_copy}, '0600', 'the key copy was there, 0600, while borg ran'; is $creates[2]{env}{BORG_CACHE_DIR}, "$d/cache/5000", 'borg\'s cache per uid'; is $creates[2]{env}{BORG_CONFIG_DIR}, "$d/lib/borg-5000", 'and its config (security) directory per uid';
    is $creates[2]{env}{BORG_PASSPHRASE}, $pw, 'the passphrase in the environment, inherited through setpriv'; unlike "@{ $creates[2]{argv} }", qr/\Q$pw\E|PRIVATE/, 'no secret on the command line';
    ok !-e "$d/run/5000" && !-e "$d/run/5003", 'the run directories are gone afterwards'; ok -d "$d/cache/5000" && -d "$d/lib/borg-5000" && -d "$d/cache/5003", 'the caches stay'; is((stat "$d/cache/5000")[2] & 0777, 0700, 'cache 0700'); is((stat "$d/lib/borg-5003")[2] & 0777, 0700, 'config 0700');
    is_deeply [ map { "@{ $_->{argv} }" } grep { $_->{argv}[1] eq 'prune' } @cmds ],
        [ map { "borg prune --keep-daily 14 --keep-weekly 8 --keep-monthly 12 -a $_ ssh://hearth-backups\@203.0.113.9/./ct" } 'ct-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*', 'ct-drive-*', 'ct-mail-*' ], 'prune per series, by archive glob';
    is scalar(grep { $_->{argv}[1] eq 'compact' } @cmds), 1, 'compact once';
    ok !(grep { $_->{as} && $_->{argv}[1] ne 'create' } @cmds), 'only the creates ran as another user';
    my $st = bk()->state;
    is_deeply [ sort keys %{ $st->{series} } ], [qw(drive mail root)], 'state per series'; is $st->{series}{mail}{archive}, "ct-mail-$stamp", 'the store\'s archive'; is $st->{series}{mail}{user}, 'vmail', 'read as'; is $st->{series}{mail}{status}, 'ok', 'ok';
    is $st->{status}, 'ok', 'the run ok'; is $st->{archive}, "ct-$stamp", 'the root archive is the run\'s'; ok !exists $st->{groups}, 'no groups (0.67.0\'s supplementary groups are gone)';
    is bk()->status_text, "last backup 0 min ago (ct-$stamp + drive, mail)", 'status names the stores';
    is_deeply bk()->check->{problems}, [], 'doctor: nothing';
    # a shared store carries the night's claim: <store>/.hearth-backup, written as the owner -- another member that
    # finished inside 20 h, or started inside 4 h without an end, means this node leaves the store alone (skipped, not failed)
    my $mk = sub ($store, %m) { spew_atomic("$d/store-$store/.hearth-backup", JSON::PP->new->canonical->encode(\%m) . "\n") };
    my $marker = sub ($store) { JSON::PP->new->decode(slurp("$d/store-$store/.hearth-backup")) };
    is_deeply $marker->('drive'), { host => 'ct', started => $NOW, finished => $NOW, archive => "ct-drive-$stamp" }, 'the run left its claim in the drive store: host, start, end, archive';
    is $marker->('mail')->{archive}, "ct-mail-$stamp", 'and in the mail store'; ok !-e "$d/store-wiki/.hearth-backup", 'none in a local store';
    $mk->('drive', host => 'other', started => $NOW - 7200, finished => $NOW - 3600, archive => 'other-drive-x'); @cmds = ();
    ($r, $errs) = bk(%remote)->run_backup;
    is_deeply $errs, [], 'no errors'; is scalar(grep { $_->{argv}[1] eq 'create' } @cmds), 2, 'two archives: the drive store was another member\'s tonight';
    is $r->[2], 'drive store: archived by other 1 h ago (other-drive-x) -- not archived here', 'the report says so' or diag explain $r;
    $st = bk()->state; is $st->{status}, 'ok', 'the run is ok'; is $st->{series}{drive}{status}, 'skipped', 'the series says skipped'; like $st->{series}{drive}{why}, qr/^archived by other/, 'and why'; ok !defined $st->{series}{drive}{archive}, 'no archive of ours';
    is_deeply bk()->check->{problems}, [], 'the doctor: nothing wrong with a skipped store'; is bk()->status_text, "last backup 0 min ago (ct-$stamp + drive (by other), mail)", 'status names who has it' or diag bk()->status_text;
    is_deeply $marker->('drive'), { host => 'other', started => $NOW - 7200, finished => $NOW - 3600, archive => 'other-drive-x' }, 'the other member\'s claim is left as it was';
    $mk->('drive', host => 'other', started => $NOW - 1800); @cmds = (); ($r) = bk(%remote)->run_backup;
    is $r->[2], 'drive store: being archived by other (started 30 min ago) -- not archived here', 'another member in the middle of it: skipped too';
    $mk->('drive', host => 'other', started => $NOW - 25 * 3600, finished => $NOW - 24 * 3600, archive => 'y'); @cmds = (); ($r) = bk(%remote)->run_backup;
    is scalar(grep { $_->{argv}[1] eq 'create' } @cmds), 2, 'a finish a day old still holds: last night\'s archiver keeps the store (one repository holds its history)';
    $mk->('drive', host => 'other', started => $NOW - 50 * 3600, finished => $NOW - 45 * 3600, archive => 'old'); @cmds = (); ($r) = bk(%remote)->run_backup;
    is scalar(grep { $_->{argv}[1] eq 'create' } @cmds), 3, 'a claim older than the window: this node archives'; is $marker->('drive')->{host}, 'ct', 'and takes the claim';
    $mk->('drive', host => 'other', started => $NOW - 7200, failed => $NOW - 3600, error => 'x'); @cmds = (); bk(%remote)->run_backup;
    is scalar(grep { $_->{argv}[1] eq 'create' } @cmds), 3, 'a failed claim stops nobody';
    $mk->('drive', host => 'other', started => $NOW - 7200, finished => $NOW - 3600, archive => 'other-drive-x'); @cmds = (); bk(%remote, shared_once => 0)->run_backup;
    is scalar(grep { $_->{argv}[1] eq 'create' } @cmds), 3, 'shared_once: false archives on every member';
    unlink "$d/store-drive/.hearth-backup", "$d/store-mail/.hearth-backup"; @cmds = (); bk(%remote)->run_backup;
    # one store fails: the others are made, the run ends non-zero, the state says which, the doctor names it
    $repo{create_fail_for} = qr/-mail-/; @cmds = ();
    my $rb = bk(%remote);
    my ($rc, $out, $err, $x) = bv($rb, 'run');
    like $x, qr/^backup: mail: borg create failed: borg: Connection refused$/, 'the run fails naming the store' or diag $out;
    like $out, qr/^  archive ct-\S+ \(2\.0 MB new\)\n  archive ct-drive-\S+ read as hearth-drive \(2\.0 MB new\)\n  archive ct-mail-\S+ as vmail FAILED: borg create failed: borg: Connection refused\n  pruned to/m, 'the report shows the root and drive archives made, mail failed, prune still run' or diag $out;
    is scalar(grep { $_->{argv}[1] eq 'create' } @cmds), 3, 'every archive was attempted';
    ok !-e "$d/run/5000", 'the failed store\'s run directory is gone too';
    $st = bk()->state;
    is $st->{status}, 'failed', 'the run failed'; is $st->{series}{mail}{status}, 'failed', 'mail failed'; is $st->{series}{root}{status}, 'ok', 'root ok'; is $st->{series}{drive}{status}, 'ok', 'drive ok';
    like $st->{error}, qr/^mail: borg create failed/, 'the error names the store'; is $st->{good_epoch}, $NOW, 'good_epoch kept from the good run';
    is_deeply bk()->check->{problems}, [ "the last backup of the mail store (read as vmail) failed ($st->{last_run}): borg create failed: borg: Connection refused" ], 'the doctor is BAD and names the store';
    like bk()->status_text, qr/^last backup FAILED/, 'status';
    $repo{create_fail_for} = undef;
    # dry run says what would be read as whom; info lists the owner-read stores
    { my $dry = bk(%remote); $dry->{cli}{opt}{'dry-run'} = 1; my (undef, $o) = bv($dry, 'run'); like $o, qr/^backup: would dump the database and archive \Q$d\E\/etc_hearth, \Q$d\E\/store-wiki, \Q$d\E\/stage to ssh:.*\nbackup: would archive \Q$d\E\/store-drive as its owner hearth-drive \(drive store\)\nbackup: would archive \Q$d\E\/store-mail as its owner vmail \(mail store\)\n$/, 'dry run' or diag $o }
    { my (undef, $o) = bv(bk(%remote), 'info'); like $o, qr/^stores read as their owners, each an archive of its own: drive \(hearth-drive\), mail \(vmail\)$/m, 'info names the owner-read stores' or diag $o }
    # a local repository: the store archives cannot be made as another user -- each store's failure, the root archive still made, the doctor says so before the night
    @cmds = (); ($r, $errs) = bk(_opt => { euid => 0 })->run_backup;
    like $errs->[0], qr/^drive: root cannot read .* needs an ssh repository/, 'the problem is the store\'s error'; is scalar @$errs, 2, 'both stores'; is scalar(grep { $_->{argv}[1] eq 'create' } @cmds), 1, 'the root archive alone was made';
    like join("\n", @{ bk(_opt => { euid => 0 })->check->{problems} }), qr/^the drive store cannot be backed up: root cannot read/m, 'the doctor names it as a problem';
    # series names
    is bk()->series_of('ct', "ct-mail-$stamp"), 'mail', 'series_of: a store'; is bk()->series_of('ct', "ct-$stamp"), 'root', 'the root'; ok !defined bk()->series_of('ct', "other-$stamp"), 'another host: none';
    is bk()->series_of('hearth-mail21', "hearth-mail21-mail-$stamp"), 'mail', 'a host with hyphens'; is bk()->series_of('hearth-mail21', "hearth-mail21-$stamp"), 'root', 'its root archive';
    is bk()->series_glob('ct', 'mail'), 'ct-mail-*', 'the glob of a store series'; is bk()->series_glob('ct', 'root'), 'ct-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*', 'of the root series';
    # tidy: the fake features go, the key too (the key tests below start without one)
    unlink "$d/features/$_.yml" for qw(wiki mail drive); unlink "$d/config.d/stores.yml", "$d/etc_hearth/backup/id_ed25519", "$d/etc_hearth/backup/known_hosts"; rmdir "$d/etc_hearth/backup";
}
# ---- the probes and the uid switch as they really run (no root here: the switch is a no-op that says so)
SKIP: {
    skip 'running as root: everything is readable', 12 if $> == 0;
    mkdir "$d/probe"; mkdir "$d/probe/example.com"; mkdir "$d/probe/example.com/box";
    is_deeply [ bk()->read_problems("$d/probe") ], [], 'a readable store: nothing';
    chmod 0000, "$d/probe/example.com";
    is_deeply [ bk()->read_problems("$d/probe") ], [ "$d/probe/example.com: Permission denied" ], 'the root opens but the first directory below does not (Dovecot\'s 2700 domain directories): named';
    chmod 0000, "$d/probe";
    is_deeply [ bk()->read_problems("$d/probe") ], [ "$d/probe: Permission denied" ], 'the root itself closed: named';
    # run_as without root: the code runs as we are, a command goes to the runner as it is, and the module remembers
    my $b = bk();
    is_deeply [ $b->run_as(5000, 5000, sub { (1, 2) }) ], [ 1, 2 ], 'code: its result'; ok $b->{ran_as_self}, 'remembered';
    @cmds = (); $b->run_as(5000, 5000, [ 'hostname' ]); is_deeply $cmds[-1]{argv}, ['hostname'], 'a command: no setpriv'; ok !$cmds[-1]{as}, 'no switch';
    # the doctor's owner probe: a fake store on the closed directory, read "as its owner" (us), the problem named with the owner
    { package Hearth::FakeStore2; our $PATH; sub new ($c, %o) { return bless {%o}, $c } sub fcfg ($s) { return $s->{fcfg} } sub backup_paths ($s) { return ($PATH) } }
    $INC{'Hearth/FakeStore2.pm'} = __FILE__; $Hearth::FakeStore2::PATH = "$d/probe";
    spew_atomic("$d/features/probe.yml", "name: probe\nsummary: test\nmodule: Hearth::FakeStore2\nunits: []\n"); spew_atomic("$d/config.d/probe.yml", "features:\n  probe: { enabled: true, storage: shared }\n");
    no warnings 'redefine';
    local *Hearth::Backup::store_owner = sub ($self, $p) { return (5000, 5000) }; local *Hearth::Backup::user_of = sub ($self, $uid) { return 'vmail' };
    my ($p, $n) = bk(repository => 'ssh://hearth-backups@203.0.113.9/./ct')->owner_checks;
    is_deeply $p, [], 'no problem (an ssh repository)';
    is_deeply $n, [ "cannot read $d/probe as its owner vmail: $d/probe: Permission denied -- the night's archive of probe will fail; on a share the owner and mode are set on the storage side (docs/backup.md, shared storage)" ], 'the note names the path, the owner and the reason';
    ($p, $n) = bk()->owner_checks;
    like $p->[0], qr/^the probe store cannot be backed up: root cannot read \Q$d\E\/probe \(\Q$d\E\/probe: Permission denied\), and the repository is a local path only root can write/, 'a local repository: a problem'; is_deeply $n, [], 'and no note';
    chmod 0700, "$d/probe", "$d/probe/example.com";
    is_deeply [ bk(repository => 'ssh://hearth-backups@203.0.113.9/./ct')->owner_checks ], [ [], [] ], 'readable again: nothing (the store goes into the root archive)';
    unlink "$d/features/probe.yml", "$d/config.d/probe.yml";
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
push @{ $repo{archives} }, 'elsewhere-2026-12-07T03-00-00';   # as if another host had written into this repository
($rc, $out, $err) = run('backup', 'list');
is $rc, 0, 'list'; like $out, qr/^ARCHIVE\s+STORE\s+WHEN$/m, 'the store column'; like $out, qr/^ct-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d\s+root\s+2026-12-07 03:00:00$/m, 'a root archive row';
like $out, qr/^ct-mail-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d\s+mail\s+2026-12-07 03:00:00$/m, 'a store archive row, named by its store'; like $out, qr/^elsewhere-2026-12-07T03-00-00\s+-\s+2026/m, 'an archive not of this host: no store';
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
    my $last_root = (grep { /^ct-\d{4}/ } @{ $repo{archives} })[-1];
    isnt $repo{archives}[-1], $last_root, 'the newest archive in the repository is not a root archive (a store\'s, and one of another host, came after)';
    is $rb->latest_archive, $last_root, 'latest = the newest root archive (borg list --last 1 with the root glob)';
    like "@{ $cmds[-1]{argv} }", qr/^borg list --json --last 1 -a ct-\[0-9\]\[0-9\]\[0-9\]\[0-9\]-\[0-9\]\[0-9\]-\[0-9\]\[0-9\]T\* \Q$d\E\/repo$/, 'asked with the glob';
    my ($rc, $out, $err, $x) = bv($rb, 'extract', 'latest');
    like $x, qr/^usage: hearth backup extract/, 'extract needs --to';
    ($rc, $out, $err, $x) = bv($rb, 'extract', 'latest', '--to', 'relative'); like $x, qr/--to must be an absolute path/, 'absolute path';
    my $to = "$d/restore";
    @cmds = ();
    ($rc, $out, $err, $x) = bv($rb, 'extract', 'latest', '--to', $to);
    is $rc, 0, 'extract ok' or diag $x; like $out, qr/^extracted \Q$last_root\E into \Q$to\E \(3 files, original paths underneath\)\nNothing was put back in place/, 'extract report' or diag $out;
    my ($ex) = grep { $_->{argv}[1] eq 'extract' } @cmds; like "@{ $ex->{argv} }", qr/^borg extract \Q$d\E\/repo::\Q$last_root\E$/, 'borg extract of the archive'; ok $ex->{env}{BORG_PASSPHRASE}, 'passphrase in the environment';
    ok -f "$to$d/etc_hearth/hearth.conf" && -f "$to$d/stage/hearth.pgdump", 'files under the directory with their original paths'; is((stat $to)[2] & 0777, 0700, 'restore directory is private');
    ($rc, $out, $err, $x) = bv($rb, 'extract', 'latest', '--to', $to); like $x, qr/is not empty/, 'refuses a non-empty directory';
    ($rc, $out, $err, $x) = bv($rb, 'extract', 'nope', '--to', "$d/restore2"); like $x, qr/borg extract failed: Archive does not exist/, 'unknown archive';
    # the drill
    like join("\n", @{ $rb->check->{notes} }), qr/no restore drill yet/, 'noted before any drill';
    @cmds = ();
    ($rc, $out, $err, $x) = bv($rb, 'drill');
    is $rc, 0, 'drill ok' or diag $x;
    like $out, qr/^  archive \Q$last_root\E\n  3 files extracted into \Q$d\E\/stage\/drill-\d{8}T\d{6}\n  database dump \/.*\/stage\/hearth\.pgdump: readable, 4 objects, \d+ KB\n  2 files under \Q$d\E\/etc_hearth\n  scratch directory removed\ndrill ok: the latest archive extracts and its database dump reads back\n$/, 'drill report' or diag $out;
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
    # the server cannot answer (full: opening a repository writes a lock; unreachable): nothing initialised, apply goes on
    spew_atomic($key, "PRIVATE\n", 0600);
    $repo{info_fail} = "Remote: [Errno 28] No space left on device: '/srv/hearth/backups/ct/lock.exclusive'"; @cmds = ();
    my @pc = eval { $rb->prepare }; is $@, '', 'prepare does not die on a server that cannot answer';
    like join("\n", @pc), qr/^could not open the repository ssh:\/\/hearth-backups\@203\.0\.113\.9\/\.\/ct \(the backup server full or unreachable\?\): left as it is$/m, 'and says so';
    ok !grep({ $_->{argv}[1] eq 'init' } @cmds), 'no init attempted on an unknown answer';
    $repo{info_fail} = undef; $repo{exists} = 0; $repo{init_exists} = 1; @cmds = ();
    @pc = eval { $rb->prepare }; is $@, '', 'init answered "already exists": not an error';
    like join("\n", @pc), qr/^the repository ssh:\/\/hearth-backups\@203\.0\.113\.9\/\.\/ct was there after all$/m, 'said as such';
    $repo{init_exists} = 0; unlink $key;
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
    like "@c", qr/removed \Q$d\E\/etc_hearth\/backup\/known_hosts removed \Q$d\E\/run removed \Q$d\E\/cache removed \Q$d\E\/lib$/, 'the pinned host key, and the owners\' run, cache and config directories too'; ok !-e "$d/etc_hearth/backup/known_hosts", 'gone';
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
