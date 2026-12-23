package Hearth::Backup;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path remove_tree);
use File::Find ();
use POSIX qw(strftime);
use YAML::XS ();
use JSON::PP ();
use Hearth::Util qw(run_cmd table slurp spew_atomic read_secret write_secret errmsg bool);
use Hearth::DB::Client;
use Hearth::Storage;

# Feature module `backup`: borg. Every night (hearth-backup.timer) `hearth backup
# run` dumps the suite's database, then sends the dump, /etc/hearth (config,
# secrets, TLS and DKIM keys) and the stores (the mailboxes, the drive, the
# collections) to the repository, prunes to the keep policy and compacts. The
# repository is a local path or ssh://; the passphrase lives in
# /etc/hearth/secrets/backup.passphrase (made on enable). Keep a copy of that
# passphrase somewhere else: without it the backups are noise.
#
#   features:
#     backup:
#       enabled: true
#       repository: /var/backups/hearth/borg       # or ssh://hearth-backups@host/./<node>: a backupserver node (hearth backup key here, hearth backupserver add there)
#       keep: { daily: 14, weekly: 8, monthly: 12 }
#       paths: [/srv/wiki]                         # extra paths; /etc/hearth and the stores are always in
#       schedule: "*-*-* 03:00:00"                 # systemd OnCalendar
#       shared_once: true                           # a shared store is archived by one member of the pool a night (docs/backup.md)
#       compression: zstd
#
# A remote repository is reached as root with hearth's own ssh identity and known_hosts
# under /etc/hearth/backup (id_ed25519 made by `hearth backup key`; in the config backup,
# and visible to the fleet listener, which cannot see root's home): the first contact
# pins the server's host key, a changed one is refused. A node wired before 0.67 used
# root's own /root/.ssh/id_ed25519: apply and `backup key` copy it over, once, and never
# touch root's files.
#
# One archive per run and per store (docs/backup.md, shared storage). The root archive
# <host>-<stamp> holds /etc/hearth, the stage with the database dump, the extra paths and
# every store root reads itself. On a share bind-mounted into an unprivileged container,
# root is a foreign user to the storage server: the mailboxes (vmail 2770, Dovecot's
# per-domain directories 2700 under it), the drive (hearth-drive:www-data 2770) and the
# collections (radicale 0770) open to their owner alone -- a storage server with
# manage-gids ignores the groups a client sends, and a 2700 directory shuts the group out
# anyway. Such a store gets an archive of its own, <host>-<store>-<stamp> (mail, drive,
# calendar), made by borg running as the store's owner (run_as: setpriv to its uid and
# primary gid) with a per-run copy of the ssh key under /run/hearth/backup/<uid> and borg's
# cache and config per uid under /var/cache/hearth/backup and /var/lib/hearth/backup.
# One repository holds every series; prune runs per series, compact once.

sub secrets_dir     { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }
sub passphrase_file { return secrets_dir() . '/backup.passphrase' }
sub state_file      ($self) { return $self->{state_file} // $ENV{HEARTH_BACKUP_STATE} // '/var/lib/hearth/backup.yml' }
sub stage_dir       ($self) { return $self->{stage_dir} // $ENV{HEARTH_BACKUP_STAGE} // '/var/backups/hearth/stage' }
sub systemd_etc     ($self) { return $self->{systemd_etc} // $ENV{HEARTH_SYSTEMD_ETC} // '/etc/systemd/system' }
sub etc_hearth      ($self) { return $self->{etc_hearth} // $ENV{HEARTH_ETC} // '/etc/hearth' }
sub backup_dir      ($self) { return $self->etc_hearth . '/backup' }                   # hearth's own, root-only (0700): the ssh identity and known_hosts
sub key_file        ($self) { return $self->backup_dir . '/id_ed25519' }
sub known_hosts     ($self) { return $self->backup_dir . '/known_hosts' }
sub root_ssh_dir    ($self) { return $self->{root_ssh} // $ENV{HEARTH_ROOT_SSH} // '/root/.ssh' }   # where the key lived before 0.67: read for the copy, never written
sub old_key_file    ($self) { return $self->root_ssh_dir . '/id_ed25519' }
sub run_dir         ($self) { return $self->{run_dir} // $ENV{HEARTH_BACKUP_RUN} // '/run/hearth/backup' }           # the owner-run borg's copies of the key, one directory per uid, for one run (tmpfs)
sub cache_root      ($self) { return $self->{cache_dir} // $ENV{HEARTH_BACKUP_CACHE} // '/var/cache/hearth/backup' }  # borg's files and chunks cache per uid, kept between runs
sub lib_root        ($self) { return $self->{lib_dir} // $ENV{HEARTH_BACKUP_LIB} // '/var/lib/hearth/backup' }        # borg's config (its security record of the repository) per uid, kept
sub runner          ($self) { return $self->{runner} // \&run_cmd }
sub euid            ($self) { return $self->{euid} // $> }                              # a test says 0 to see the uid switch through the runner
sub hostname        ($self) { return $self->cli ? $self->cli->node->hostname : 'hearth' }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner db state_file stage_dir systemd_etc etc_hearth root_ssh now run_dir cache_dir lib_dir euid) }

sub verbs ($self) {
    return (
        { name => 'run',   summary => 'back up now: database dump, config and the stores -> repository (a store root cannot read, as its owner), then prune', code => 'cmd_run', root => 1 },
        { name => 'list',  summary => 'the archives in the repository', code => 'cmd_list', root => 1, read => 1 },
        { name => 'check', summary => 'is the last backup recent and did it succeed; borg check of the repository', code => 'cmd_check', root => 1, read => 1 },
        { name => 'info',  summary => 'repository size and the keep policy', code => 'cmd_info', root => 1, read => 1 },
        { name => 'extract', args => '<archive>|latest --to <dir>', summary => 'restore an archive\'s files into a directory (nothing is put back in place)', code => 'cmd_extract', root => 1 },
        { name => 'drill', summary => 'restore drill: extract the latest archive to a scratch directory, read the database dump back, report', code => 'cmd_drill', root => 1 },
        { name => 'key',   summary => 'this node\'s ssh public key for a backup server (made if missing): hearth backupserver add <this node> there takes it on stdin', code => 'cmd_key', root => 1 },
    );
}

# ---- config ----------------------------------------------------------------------

sub repository ($self) { return $self->fcfg->{repository} // '/var/backups/hearth/borg' }
sub is_remote ($self) { return $self->repository =~ m{^ssh://} ? 1 : 0 }
sub keep ($self) { my $k = $self->fcfg->{keep}; return { daily => 14, weekly => 8, monthly => 12, %{ ref $k eq 'HASH' ? $k : {} } } }
sub compression ($self) { return $self->fcfg->{compression} // 'zstd' }
sub schedule ($self) { return $self->fcfg->{schedule} }
sub extra_paths ($self) { my $e = $self->fcfg->{paths} // []; return map { "$_" } (ref $e eq 'ARRAY' ? @$e : ($e)) }

# What the enabled features keep outside the database, one store per directory: { name, feature, path, shared }.
# The name is the feature's (mail, drive, calendar; a feature's second path: <feature>2), shared what the
# feature's storage setting says (storage: shared, or auto on a network filesystem -- Hearth::Storage).
sub stores ($self) {
    my $cli = $self->cli or return ();
    my @s;
    for my $n (grep { $_ ne $self->name } $cli->features->names) {
        my $m = eval { $cli->features->get($n) } or next;
        next unless $m->{module} && $cli->config->is_enabled($n);
        my $mod = eval { $cli->module($n) } or next;
        next unless $mod->can('backup_paths');
        my $i = 0;
        for my $p (grep { -d $_ } $mod->backup_paths) {
            push @s, { name => $n . (++$i > 1 ? $i : ''), feature => $n, path => $p, shared => (Hearth::Storage::shared($mod, $p) ? 1 : 0) };
        }
    }
    return @s;
}

# everything the run archives, as one list (info, the config check)
sub paths ($self) {
    my %seen;
    return grep { !$seen{$_}++ } ($self->etc_hearth, (map { $_->{path} } $self->stores), $self->extra_paths);
}

sub check ($self) {
    my (@problems, @notes);
    my $repo = $self->repository;
    push @problems, "repository must be an absolute path or ssh://user\@host[:port]/path (got '$repo')" unless $repo =~ m{^/} || $repo =~ m{^ssh://[^/\s]+/\S+$};
    my $k = $self->keep;
    for my $w (qw(daily weekly monthly)) { push @problems, "keep.$w must be a whole number" unless ($k->{$w} // '') =~ /^\d+$/ }
    push @problems, 'compression must be like zstd, lz4, zlib or none' unless $self->compression =~ /^(none|lz4|zstd(,\d+)?|zlib(,\d+)?|lzma(,\d+)?)$/;
    my $extra = $self->fcfg->{paths} // [];
    push @problems, 'paths must be a list of absolute paths' if ref $extra ne 'ARRAY' || grep { !m{^/} } @$extra;
    my $st = $self->state;
    if (!$st->{last_run}) { push @notes, 'no backup has run yet (hearth backup run, or wait for the nightly timer)' }
    else {
        # per series: the root archive, and each store archived as its owner -- a failed one is named; a shared
        # store another member archived that night (skipped) is as good as done
        my $ser = ref $st->{series} eq 'HASH' ? $st->{series} : {};
        my @failed = grep { ($ser->{$_}{status} // '') !~ /^(?:ok|skipped)$/ } _series_order(keys %$ser);
        for my $name (@failed) {
            my $s = $ser->{$name};
            push @problems, $name eq 'root' ? "the last backup failed ($st->{last_run}): $s->{error}"
                                            : "the last backup of the $name store (read as " . ($s->{user} // '?') . ") failed ($st->{last_run}): $s->{error}";
        }
        push @problems, "the last backup failed ($st->{last_run}): $st->{error}" if $st->{status} ne 'ok' && !@failed;   # prune, or a run that ended before any archive
        my $age = ($self->{now} ? $self->{now}->() : time) - ($st->{epoch} // 0);
        push @problems, sprintf('the last successful backup is %.0f days old (%s)', $age / 86400, $st->{last_run}) if $st->{status} eq 'ok' && $age > 2 * 86400;
    }
    push @notes, 'keep a copy of ' . passphrase_file() . ' somewhere else: without it the repository cannot be read' if -f passphrase_file() && !$st->{last_run};
    if ($self->is_remote && !-f $self->key_file) {
        push @notes, -f $self->old_key_file
            ? 'the ssh key for the remote repository is still root\'s own (' . $self->old_key_file . '): sudo hearth apply copies it to ' . $self->key_file . ' (root\'s files stay as they are)'
            : 'no ssh key for the remote repository yet: sudo hearth backup key makes one and prints it for the backup server';
    }
    if ($self->euid == 0) {   # only root can tell what the backup will see: the stores it reads itself, and those read as their owners
        my ($p, $n) = $self->owner_checks;
        push @problems, @$p;
        push @notes, @$n;
    }
    push @notes, 'no restore drill yet: hearth backup drill extracts the latest archive and reads the dump back' if $st->{last_run} && !$st->{last_drill};
    push @problems, "the last restore drill failed ($st->{last_drill}): $st->{drill_error}" if ($st->{drill_status} // 'ok') eq 'failed';
    return { problems => \@problems, notes => \@notes };
}

sub state ($self) {
    my $f = $self->state_file;
    return {} unless -f $f;
    my $s = eval { local $YAML::XS::Boolean = 'JSON::PP'; YAML::XS::Load(slurp($f)) };
    return ref $s eq 'HASH' ? $s : {};
}
sub save_state ($self, %s) {
    my $f = $self->state_file;
    make_path((split m{/(?=[^/]+$)}, $f)[0]);
    local $YAML::XS::Boolean = 'JSON::PP';
    my %all = (%{ $self->state }, %s);
    delete $all{$_} for grep { !defined $all{$_} } keys %all;    # an error that cleared, a key an older version wrote
    spew_atomic($f, "# Hearth backup state -- written by `hearth backup run`; not configuration.\n" . YAML::XS::Dump(\%all));
}

sub status_text ($self) {
    my $st = $self->state;
    return 'no backup yet' unless $st->{last_run};
    my $age = ($self->{now} ? $self->{now}->() : time) - ($st->{epoch} // 0);
    my $when = $age < 3600 ? int($age / 60) . ' min ago' : $age < 86400 ? int($age / 3600) . ' h ago' : int($age / 86400) . ' d ago';
    return "last backup FAILED $when" unless $st->{status} eq 'ok';
    my $ser = ref $st->{series} eq 'HASH' ? $st->{series} : {};
    my @stores = map { ($ser->{$_}{status} // '') eq 'skipped' && ($ser->{$_}{why} // '') =~ /by (\S+)/ ? "$_ (by $1)" : $_ } grep { $_ ne 'root' } _series_order(keys %$ser);
    return "last backup $when ($st->{archive}" . (@stores ? ' + ' . join(', ', @stores) : '') . ')';
}

sub _series_order (@names) { return sort { ($b eq 'root') <=> ($a eq 'root') || $a cmp $b } @names }   # root first, then the stores by name

# ---- borg, with the passphrase in the environment (never on a command line) ---------

# ssh for borg: no prompts, hearth's key only, the server pinned in hearth's own known_hosts on first contact.
# $dir holds the key and known_hosts: /etc/hearth/backup for root, the per-run copy for a store's owner.
sub borg_rsh ($self, $dir = $self->backup_dir) {
    my ($key, $kh) = ("$dir/id_ed25519", "$dir/known_hosts");
    my @o = ('ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', '-o', 'StrictHostKeyChecking=accept-new', '-o', "UserKnownHostsFile=$kh");
    push @o, '-i', $key, '-o', 'IdentitiesOnly=yes' if -f $key;
    return join ' ', @o;
}

# borg(@args), or borg({ as => $owner }, @args): the latter runs as a store's owner, with its key copy, its own borg
# cache and config directories (as_owner makes them) -- the passphrase is inherited through the environment
sub borg ($self, @args) {
    my $o = ref $args[0] eq 'HASH' ? shift @args : {};
    local $ENV{BORG_PASSPHRASE} = read_secret(passphrase_file());
    local $ENV{BORG_RELOCATED_REPO_ACCESS_IS_OK} = 'yes';
    if (my $as = $o->{as}) {
        local $ENV{BORG_RSH} = $self->borg_rsh($as->{run_dir});
        local $ENV{BORG_CACHE_DIR} = $as->{cache_dir};
        local $ENV{BORG_CONFIG_DIR} = $as->{config_dir};
        return $self->run_as($as->{uid}, $as->{gid}, [ 'borg', @args ]);
    }
    local $ENV{BORG_RSH} = $self->borg_rsh;
    $self->ensure_backup_dir if $self->is_remote && !$self->dry_run;   # ssh cannot pin a host into a file whose directory is missing
    return $self->runner->('borg', @args);
}
sub borg_ok ($self, @args) {
    my $o = ref $args[0] eq 'HASH' ? shift @args : {};
    my ($rc, $out, $err) = $self->borg($o, @args);
    die "borg $args[0] failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return ($out, $err);
}

# ---- prepare: passphrase, repository, schedule --------------------------------------

sub prepare ($self) {
    my @changed;
    my $pwf = passphrase_file();
    unless (-f $pwf) {
        write_secret($pwf, _random(48)) unless $self->dry_run;
        push @changed, "made a passphrase for the repository ($pwf) -- keep a copy of it somewhere else";
    }
    my $repo = $self->repository;
    if (!$self->is_remote && !-d $repo) { make_path($repo) unless $self->dry_run }
    push @changed, $self->migrate_key if $self->is_remote;   # a node wired with root's key before 0.67: the copy, before borg asks the server anything
    # is the repository there? 1, 0 (borg says it does not exist), or undef: borg could not tell -- the server full
    # (opening a repository writes its lock), unreachable, the key refused. Then nothing is initialised and apply
    # goes on: a backup server in trouble must not stop a node's configs and daemons (the doctor names it).
    my $exists = $self->is_remote ? do { my ($rc, $out, $err) = $self->borg('info', '--json', $repo); $rc == 0 ? 1 : (($err // '') . ($out // '')) =~ /does not exist|is not a valid repository|No such file/i ? 0 : undef } : (-f "$repo/config" ? 1 : 0);
    die "the repository $repo is remote and this node has no ssh key for it yet: sudo hearth backup key makes one and prints it for the backup server (hearth backupserver add <this node> there), then sudo hearth apply\n"
        if defined $exists && !$exists && $self->is_remote && !-f $self->key_file && !$self->dry_run;
    if (!defined $exists) { push @changed, "could not open the repository $repo (the backup server full or unreachable?): left as it is" }
    elsif (!$exists && !$self->dry_run) {
        my ($rc, $out, $err) = $self->borg('init', '--encryption=repokey-blake2', $repo);
        if ($rc == 0) { push @changed, "initialised the borg repository $repo" }
        elsif ((($err // '') . ($out // '')) =~ /already exists/i) { push @changed, "the repository $repo was there after all" }
        else { die "borg init failed: " . errmsg($err || $out) . "\n" }
    }
    push @changed, "would initialise the borg repository $repo" if defined $exists && !$exists && $self->dry_run;
    # the schedule, as a drop-in on the shipped timer
    my $dir = $self->systemd_etc . '/hearth-backup.timer.d';
    my $drop = "$dir/hearth-schedule.conf";
    if (my $sched = $self->schedule) {
        my $text = "# Managed by hearth (backup feature): features.backup.schedule\n[Timer]\nOnCalendar=\nOnCalendar=$sched\n";
        if (!-f $drop || slurp($drop) ne $text) {
            unless ($self->dry_run) { make_path($dir); spew_atomic($drop, $text) }
            push @changed, "schedule: $sched ($drop)";
            $self->{reload} = 1;
        }
    }
    elsif (-f $drop) { unlink $drop unless $self->dry_run; push @changed, 'schedule back to the default (03:00 nightly)'; $self->{reload} = 1 }
    return @changed;
}

# ---- forget: the schedule, the stage, the state, the pinned host key and the owners' borg caches go; the
# repository, the passphrase and the ssh key the backup server trusts stay (data: --data removes them) -----------

sub forget ($self) {
    my @changed;
    my $drop = $self->systemd_etc . '/hearth-backup.timer.d/hearth-schedule.conf';
    if (-f $drop) {
        unless ($self->dry_run) { unlink $drop; rmdir $self->systemd_etc . '/hearth-backup.timer.d'; $self->runner->('systemctl', '--no-ask-password', 'daemon-reload') }
        push @changed, "removed $drop";
    }
    for my $p ($self->state_file, $self->stage_dir, $self->known_hosts, $self->run_dir, $self->cache_root, $self->lib_root) {
        next unless -e $p;
        unless ($self->dry_run) { if (-d $p) { remove_tree($p) } else { unlink $p } }
        push @changed, "removed $p";
    }
    rmdir $self->backup_dir if -d $self->backup_dir && !$self->dry_run;   # gone when nothing (no key) is left in it
    return @changed;
}

sub forget_data ($self) {
    my @changed = $self->SUPER::forget_data;
    my $pub = $self->key_file . '.pub';
    unless ($self->dry_run) { unlink $pub if -e $pub; rmdir $self->backup_dir if -d $self->backup_dir }   # the public half goes with the key
    return @changed;
}

# ---- the key a backup server takes -----------------------------------------------------------------

sub ensure_backup_dir ($self) {
    my $dir = $self->backup_dir;
    unless (-d $dir) { make_path($dir); chmod 0700, $dir }
    return $dir;
}

# Until 0.67 the key was root's own (/root/.ssh/id_ed25519, made by `hearth backup key` -- or there before
# Hearth). When hearth's file is missing and root's is there, copy it (and its .pub, derived when missing):
# the backup server knows this key already, so nothing changes for it. Copy, never move or edit: root's files
# are root's. Returns the one line to report, or nothing when there is nothing to do.
sub migrate_key ($self) {
    my ($key, $old) = ($self->key_file, $self->old_key_file);
    return () if -f $key || !-f $old;
    return ("would copy root's ssh key $old to $key (root's files untouched)") if $self->dry_run;
    $self->ensure_backup_dir;
    spew_atomic($key, slurp($old), 0600);
    if (-f "$old.pub") { spew_atomic("$key.pub", slurp("$old.pub"), 0644) }
    else {
        my ($rc, $out, $err) = $self->runner->('ssh-keygen', '-y', '-f', $key);
        die 'ssh-keygen -y failed: ' . errmsg($err || $out) . "\n" if $rc != 0;
        spew_atomic("$key.pub", $out, 0644);
    }
    return ("copied root's ssh key $old to $key (root's files untouched; the backup server knows this key already)");
}

sub ensure_key ($self) {
    my $key = $self->key_file;
    unless (-f $key) {
        $self->say_err($_) for $self->migrate_key;
    }
    unless (-f $key) {
        $self->ensure_backup_dir;
        my $host = $self->hostname;
        my ($rc, $out, $err) = $self->runner->('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', "root\@$host (hearth backup)", '-f', $key);
        die 'ssh-keygen failed: ' . errmsg($err || $out) . "\n" if $rc != 0;
        chmod 0600, $key;
    }
    return slurp("$key.pub") =~ s/\s+$//r;
}

# the key on stdout alone, so it pipes straight into `hearth backupserver add`; the directions on stderr
sub cmd_key ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth backup key\n" if @args;
    my $pub = $self->ensure_key;
    my $host = $self->hostname;
    $self->say($pub);
    $self->say_err("On the backup server, with that line on stdin:  sudo hearth backupserver add $host   -- it prints the repository URL;",
                   'then here: features.backup.repository: <that URL> in /etc/hearth/config.d/backup.yml, sudo hearth apply, sudo hearth backup run.');
    return 0;
}

sub data ($self) {
    my @d;
    if ($self->is_remote) { push @d, { what => 'the remote repository ' . $self->repository . ' (not on this machine: not touched)' } }
    elsif (-d $self->repository) { push @d, { what => 'the borg repository', path => $self->repository } }
    push @d, { what => 'the repository passphrase (without it the repository cannot be read)', path => passphrase_file() } if -f passphrase_file();
    push @d, { what => 'the ssh key the backup server trusts (without it: hearth backupserver add <this node> there again)', path => $self->key_file } if -f $self->key_file;
    return @d;
}

sub reconcile ($self) {
    return () unless $self->{reload} && !$self->dry_run;
    $self->runner->('systemctl', '--no-ask-password', 'daemon-reload');
    my ($rc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', 'hearth-backup.timer');
    $self->runner->('systemctl', '--no-ask-password', 'restart', '--', 'hearth-backup.timer') if $rc == 0;
    return ('timer reloaded');
}

# ---- the stores: who reads which ------------------------------------------------------------------

# Can this process read a store: its root, and the first directory under it (Dovecot's per-domain
# directories are 2700: the mailbox root may open and the mail below it not). The reason, or nothing.
sub read_problems ($self, $path) {
    opendir(my $dh, $path) or return ("$path: $!");
    my ($sub) = sort grep { !/^\.\.?$/ && -d "$path/$_" } readdir $dh;
    closedir $dh;
    return () unless defined $sub;
    opendir(my $sh, "$path/$sub") or return ("$path/$sub: $!");
    closedir $sh;
    return ();
}

# the store's owner (uid, gid), by stat of its root: the pinned service users (vmail 5000, radicale 5002,
# hearth-drive 5003 in www-data) -- and the name the uid has on this node, or the number
sub store_owner ($self, $path) { my @st = stat $path; return @st ? @st[4, 5] : () }
sub user_of ($self, $uid) { return scalar(getpwuid($uid)) // $uid }

# The run's plan. root: what the root archive takes -- /etc/hearth, every store root reads itself, the extra
# paths, and @also (the stage). own: the stores root cannot read, each for an archive of its own made as the
# store's owner ({ name, path, shared, uid, gid, user }; `problem` set when that cannot work: a local repository
# is root's alone -- borg as another user could not write it -- or the store is root's own and still closed).
sub plan ($self, @also) {
    my (@root, @own) = ($self->etc_hearth);
    for my $s ($self->stores) {
        my ($why) = $self->read_problems($s->{path});
        if (!defined $why) { push @root, $s->{path}; next }
        my ($uid, $gid) = $self->store_owner($s->{path});
        my $o = { %$s, uid => $uid, gid => $gid, user => $self->user_of($uid) };
        $o->{problem} = "root cannot read $s->{path} ($why), and the repository is a local path only root can write: a store read as its owner needs an ssh repository (hearth backupserver, docs/backup.md)" if !$self->is_remote;
        $o->{problem} //= "root cannot read $s->{path} ($why) though root owns it" if $uid == 0;
        push @own, $o;
    }
    push @root, $self->extra_paths, @also;
    my %seen;
    return { root => [ grep { !$seen{$_}++ } @root ], own => \@own };
}

# Run a command (array ref) or code as another user -- the owner of a store root cannot read: that uid, that gid
# as the primary group and no other (a storage server with manage-gids honours the primary gid alone; the owner's
# uid is what opens its 2700 directories). A command goes through the runner behind setpriv (util-linux, always
# installed) and inherits the environment; code runs in a child that dropped to that user and hands the lines it
# returns back over a pipe. Not root (a test, --dry-run as a user): run as we are, and remember that the switch
# did not happen ({ran_as_self}).
sub run_as ($self, $uid, $gid, $what) {
    if ($self->euid != 0 || ($> != 0 && ref $what eq 'CODE')) {   # not root (a test says it is: the command path is faked, the code path cannot switch)
        $self->{ran_as_self} = 1 if $self->euid != 0;
        return ref $what eq 'CODE' ? $what->() : $self->runner->(@$what);
    }
    return $self->runner->('setpriv', '--reuid', $uid, '--regid', $gid, '--clear-groups', '--', @$what) if ref $what eq 'ARRAY';
    pipe(my $rd, my $wr) or die "pipe: $!\n";
    my $pid = fork // die "fork: $!\n";
    if (!$pid) {
        close $rd;
        my @lines = eval {
            $) = "$gid $gid";                                               # the supplementary groups: that one alone
            POSIX::setgid($gid) or die "setgid $gid: $!\n";
            POSIX::setuid($uid) or die "setuid $uid: $!\n";
            die "still uid $> after setuid $uid\n" unless $> == $uid && $< == $uid;
            $what->();
        };
        print {$wr} ($@ ? 'error: ' . errmsg($@) . "\n" : map { "$_\n" } @lines);
        close $wr;
        POSIX::_exit(0);                                                    # never the parent's END blocks and destructors
    }
    close $wr;
    my @lines = map { s/\n\z//r } <$rd>;
    close $rd;
    waitpid $pid, 0;
    return @lines;
}

# Everything the owner-run borg needs, around one call of $code->($ctx): a fresh 0700 directory of the owner's
# under /run/hearth/backup with copies of the ssh key and known_hosts (/etc/hearth/backup itself stays root's,
# 0700), and the owner's own borg cache and config directories, kept between runs (a fresh cache would read
# every mailbox again each night; the config holds borg's security record of the repository). The run directory
# goes afterwards, failure or not. $ctx is the store with run_dir, cache_dir, config_dir added.
sub as_owner ($self, $s, $code) {
    my ($uid, $gid) = @$s{qw(uid gid)};
    my $run = $self->run_dir . "/$uid";
    remove_tree($run) if -e $run;
    make_path($run);
    chmod 0700, $run;
    my @r = eval {
        if ($self->is_remote) {
            spew_atomic("$run/id_ed25519", slurp($self->key_file), 0600) if -f $self->key_file;
            spew_atomic("$run/known_hosts", (-f $self->known_hosts ? slurp($self->known_hosts) : ''), 0600);
        }
        my ($cache, $conf) = ($self->cache_root . "/$uid", $self->lib_root . "/borg-$uid");
        for my $d ($cache, $conf) { make_path($d) unless -d $d; chmod 0700, $d }
        $self->_own($_, $uid, $gid) for grep { -e } $run, "$run/id_ed25519", "$run/known_hosts", $cache, $conf;
        $code->({ %$s, run_dir => $run, cache_dir => $cache, config_dir => $conf });
    };
    my $err = $@;
    remove_tree($run) if -e $run;
    die $err if $err;
    return @r;
}
sub _own ($self, $path, $uid, $gid) { return 1 unless $> == 0; return chown($uid, $gid, $path) || die "cannot give $path to uid $uid: $!\n" }

# The doctor's (as root): a store that has to be read as its owner -- can the owner read it, its root and one
# level below (else the share's owner or mode is not what the feature expects: a note); and a store that cannot
# be archived at all (a local repository: a problem, the night's run will fail on it)
sub owner_checks ($self) {
    my (@problems, @notes);
    for my $s (@{ $self->plan->{own} }) {
        if ($s->{problem}) { push @problems, "the $s->{name} store cannot be backed up: $s->{problem}"; next }
        my @bad = $self->run_as($s->{uid}, $s->{gid}, sub { $self->read_problems($s->{path}) });
        push @notes, map { "cannot read $s->{path} as its owner $s->{user}: $_ -- the night's archive of $s->{name} will fail; on a share the owner and mode are set on the storage side (docs/backup.md, shared storage)" } @bad;
    }
    return (\@problems, \@notes);
}

# ---- a shared store on a pool: one archive a night, by whoever runs first ---------------------------------
# A pool's members mount the same store (docs/redundancy.md); without a vip to say who is live (the drive is
# multi-active) each member would archive it -- three copies of the same files on the backup server every
# night, and a backup server full of them. The store itself carries the claim: `<store>/.hearth-backup`, one
# line of JSON written as the store's owner (the same pinned uid on every member), says which host started
# and when it finished. A member that finds another's finish inside SHARED_WINDOW, or another's start inside
# SHARED_BUSY with no end, skips the store and records that as its series' state (skipped, not failed). Its
# own marker never stops it; a marker that says failed stops nobody. The window is longer than a day on
# purpose: the member that archived the store last night keeps it tonight whatever the timers' jitter says,
# so the store's history stays in ONE repository (each member has its own: a different winner each night
# would be a full copy of the store in each of them); another member takes over only after the usual one has
# missed a night. features.backup.shared_once: false archives on every member regardless (a pool whose
# members do NOT share the store would set storage: local).
use constant { SHARED_WINDOW => 44 * 3600, SHARED_BUSY => 4 * 3600 };
sub shared_once ($self) { my $v = $self->fcfg->{shared_once}; return defined $v ? bool($v) : 1 }
sub marker_path ($s) { return "$s->{path}/.hearth-backup" }
sub read_marker ($self, $s) {
    my @lines = $self->run_as($s->{uid}, $s->{gid}, sub { my $p = marker_path($s); return -f $p ? (slurp($p)) : () });
    return undef unless @lines && $lines[0] !~ /^error: /;
    my $m = eval { JSON::PP->new->decode(join "\n", @lines) };
    return ref $m eq 'HASH' ? $m : undef;
}
sub write_marker ($self, $s, %m) {
    my $json = JSON::PP->new->canonical->encode(\%m);
    my @r = $self->run_as($s->{uid}, $s->{gid}, sub { spew_atomic(marker_path($s), "$json\n", 0644); return ('ok') });
    die "cannot write the claim " . marker_path($s) . ": " . ($r[0] =~ s/^error: //r) . "\n" if @r && $r[0] =~ /^error: /;
    return 1;
}
# why this node leaves the store alone tonight, or undef: archive it
sub shared_skip ($self, $s, $now) {
    return undef unless $s->{shared} && $self->shared_once;
    my $m = $self->read_marker($s) or return undef;
    return undef if ($m->{host} // '') eq $self->hostname;
    return "archived by $m->{host} " . _ago($now - $m->{finished}) . ($m->{archive} ? " ($m->{archive})" : '') if ($m->{finished} // 0) > $now - SHARED_WINDOW;
    return "being archived by $m->{host} (started " . _ago($now - $m->{started}) . ')' if !$m->{finished} && !$m->{failed} && ($m->{started} // 0) > $now - SHARED_BUSY;
    return undef;
}
sub _ago ($s) { return $s < 3600 ? int($s / 60) . ' min ago' : $s < 86400 ? int($s / 3600) . ' h ago' : int($s / 86400) . ' d ago' }

# ---- the backup itself --------------------------------------------------------------

# the database into the stage, with pg_dump -Fc; returns the report line, or nothing without a database
sub dump_database ($self, $stage) {
    my $cfg = $self->config->load;
    return () unless ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    my $s = Hearth::DB::Client::settings($cfg);
    my $dump = "$stage/$s->{name}.pgdump";
    my $db = $self->{db} // ($self->cli ? eval { $self->cli->module('db') } : undef);
    if ($db && defined $db->local_port) {
        # the superuser dumps as postgres, so postgres must be able to write the stage (root can always read it)
        if ((my $uid = (getpwnam('postgres'))[2]) && $> == 0) { chown $uid, 0, $stage }
        my ($rc, $out, $err) = $self->runner->('runuser', '-u', 'postgres', '--', 'pg_dump', '-Fc', '-p', $db->local_port, '-f', $dump, $s->{name});
        die "pg_dump failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    }
    else {
        local $ENV{PGPASSWORD} = defined $s->{password_file} ? read_secret($s->{password_file}) : undef;
        my ($rc, $out, $err) = $self->runner->('pg_dump', '-Fc', '-h', $s->{host}, '-p', $s->{port}, '-U', $s->{user}, '-f', $dump, $s->{name});
        die "pg_dump failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    }
    return ("dumped database $s->{name}");
}

# borg create of one archive, as root or ({ as => $owner }) as a store's owner; returns the deduplicated size
sub create_archive ($self, $archive, $paths, $as = undef) {
    my ($out) = $self->borg_ok(($as ? ({ as => $as }) : ()), 'create', '--stats', '--json', '--compression', $self->compression, '--exclude-caches', $self->repository . "::$archive", @$paths);
    my $stats = eval { JSON::PP->new->decode($out) } // {};
    return $stats->{archive}{stats}{deduplicated_size};
}

# the series in the repository: root, and every store ever archived on its own (<host>-<store>-<stamp>)
sub series ($self, $host) {
    my ($out) = $self->borg_ok('list', '--json', $self->repository);
    my $j = eval { JSON::PP->new->decode($out) } // {};
    my %s = (root => 1);
    for my $a (@{ $j->{archives} // [] }) { $s{$1} = 1 if ($a->{name} // '') =~ /^\Q$host\E-([a-z][a-z0-9-]*?)-\d{4}-\d\d-\d\dT/ }
    return _series_order(keys %s);
}
# borg's archive glob for a series (sh: rules): the root archives are <host>-<date>T..., a store's <host>-<store>-...
sub series_glob ($self, $host, $series) { return $series eq 'root' ? "$host-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*" : "$host-$series-*" }
# which series an archive name belongs to: root, a store's name, or undef for a name not of this host's making
sub series_of ($self, $host, $name) { return $name =~ /^\Q$host\E-(?:([a-z][a-z0-9-]*?)-)?\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d$/ ? ($1 // 'root') : undef }

# prune every series to the keep policy (a series that ended still ages out), then compact once; the series
sub prune_all ($self, $host) {
    my $k = $self->keep;
    my @series = $self->series($host);
    $self->borg_ok('prune', '--keep-daily', $k->{daily}, '--keep-weekly', $k->{weekly}, '--keep-monthly', $k->{monthly}, '-a', $self->series_glob($host, $_), $self->repository) for @series;
    $self->borg_ok('compact', $self->repository);
    return @series;
}
# how many archives the repository holds (every series, every host that writes to it): one borg list, asked after the
# prune so the state carries the count the admin page shows without borg being run for it (admin_facts)
sub archive_count ($self) {
    my ($out) = $self->borg_ok('list', '--json', $self->repository);
    my $j = eval { JSON::PP->new->decode($out) } // {};
    return scalar @{ $j->{archives} // [] };
}

# The run: the root archive first (the database dump into the stage, then /etc/hearth, the stage and what root
# reads), then one archive per store root cannot read, as its owner; a failure of one does not stop the others.
# Then prune per series and compact, when anything was written. Returns (\@report, \@errors) and records the
# state per series.
sub run_backup ($self) {
    my $now = $self->{now} ? $self->{now}->() : time;
    my $stamp = strftime('%Y-%m-%dT%H-%M-%S', localtime $now);
    my $host = $self->hostname;
    my $stage = $self->stage_dir;
    make_path($stage);
    chmod 0700, $stage;
    my $plan = $self->plan($stage);
    my (@report, @errors, %series);
    # 1. the root archive
    my $root_archive = "$host-$stamp";
    eval {
        push @report, $self->dump_database($stage);
        my $size = $self->create_archive($root_archive, $plan->{root});
        push @report, "archive $root_archive" . _new($size);
        $series{root} = { archive => $root_archive, status => 'ok', paths => $plan->{root}, new_bytes => $size };
        1;
    } or do {
        my $e = errmsg($@);
        $series{root} = { archive => $root_archive, status => 'failed', error => $e, paths => $plan->{root} };
        push @errors, "root: $e";
        push @report, "archive $root_archive FAILED: $e";
    };
    # 2. the stores read as their owners -- a shared one only when no other member of the pool has it tonight
    for my $s (@{ $plan->{own} }) {
        my $archive = "$host-$s->{name}-$stamp";
        my %rec = (archive => $archive, path => $s->{path}, user => $s->{user}, uid => $s->{uid}, shared => $s->{shared});
        if (my $why = ($s->{problem} ? undef : eval { $self->shared_skip($s, $now) })) {
            $series{ $s->{name} } = { %rec, archive => undef, status => 'skipped', why => $why };
            push @report, "$s->{name} store: $why -- not archived here";
            next;
        }
        my $claim = (!$s->{problem} && $s->{shared} && $self->shared_once) ? eval { $self->write_marker($s, host => $host, started => $now); 1 } : 0;
        my $size = eval {
            die "$s->{problem}\n" if $s->{problem};
            my ($n) = $self->as_owner($s, sub ($ctx) { $self->create_archive($archive, [ $s->{path} ], $ctx) });
            $n;
        };
        if (my $x = $@) {
            my $e = errmsg($x);
            $series{ $s->{name} } = { %rec, status => 'failed', error => $e };
            push @errors, "$s->{name}: $e";
            push @report, "archive $archive as $s->{user} FAILED: $e";
            eval { $self->write_marker($s, host => $host, started => $now, failed => ($self->{now} ? $self->{now}->() : time), error => substr($e, 0, 200)) } if $claim;
        }
        else {
            $series{ $s->{name} } = { %rec, status => 'ok', new_bytes => $size };
            push @report, "archive $archive read as $s->{user}" . _new($size) . ($self->{ran_as_self} ? ' (not root: read as myself)' : '');
            eval { $self->write_marker($s, host => $host, started => $now, finished => ($self->{now} ? $self->{now}->() : time), archive => $archive) } if $claim;
        }
    }
    # 3. prune per series + compact, once something was written; then count what the repository holds
    my $archives;
    if (grep { $_->{status} eq 'ok' } values %series) {
        my $k = $self->keep;
        my @pruned = eval { $self->prune_all($host) };
        if (my $x = $@) { my $e = errmsg($x); push @errors, "prune: $e"; push @report, "prune FAILED: $e" }
        else { push @report, "pruned to $k->{daily} daily, $k->{weekly} weekly, $k->{monthly} monthly (" . join(', ', @pruned) . ')' }
        $archives = eval { $self->archive_count };       # a count that fails is no failure of the backup: the old one stays in the state
    }
    my $ok = !@errors;
    $self->save_state(last_run => strftime('%Y-%m-%d %H:%M', localtime $now), epoch => $now, ($ok ? (good_epoch => $now) : ()), archive => $root_archive,
                      status => ($ok ? 'ok' : 'failed'), error => ($ok ? undef : join('; ', @errors)), series => \%series, paths => undef, groups => undef,
                      (defined $archives ? (archives => $archives) : ()));
    return (\@report, \@errors);
}
sub _new ($size) { return defined $size ? ' (' . _human($size) . ' new)' : '' }

# the run with its state recorded whatever happens: (\@report, \@errors) from run_backup, or a die of the run as a whole
# (before or after the archives: the stage, the state) written down as a failed run before it is rethrown
sub run_recorded ($self) {
    my ($report, $errors) = eval { $self->run_backup };
    if ($@) {
        my $e = errmsg($@);
        my $now = $self->{now} ? $self->{now}->() : time;
        $self->save_state(last_run => strftime('%Y-%m-%d %H:%M', localtime $now), epoch => $now, status => 'failed', error => $e);
        die "backup: $e\n";
    }
    return ($report, $errors);
}

sub cmd_run ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth backup run\n" if @args;
    if ($self->dry_run) {
        my $plan = $self->plan($self->stage_dir);
        $self->say('backup: would dump the database and archive ' . join(', ', @{ $plan->{root} }) . ' to ' . $self->repository);
        $self->say("backup: would archive $_->{path} as its owner $_->{user} ($_->{name} store" . ($_->{problem} ? " -- $_->{problem}" : '') . ')') for @{ $plan->{own} };
        return 0;
    }
    my ($report, $errors) = $self->run_recorded;
    $self->say(map { "  $_" } @$report);
    die 'backup: ' . join('; ', @$errors) . "\n" if @$errors;
    return 0;
}

# ---- the admin page (docs/login.md "Features"; the worker is hearth fleet requests, docs/fleet.md) -----------------
# admin_facts: what this node's backups look like, from the state `hearth backup run` writes -- never a borg call
# (the repository may be a backup server across the network, and the facts are asked every minute):
#   last       { at (epoch), archive (the root archive's name), ok (bool), bytes (new bytes the run wrote, every
#              series), error (when not ok), stores => { <store> => ok|failed|skipped } } -- or null before the first run
#   repository the repository's path or ssh URL (a user and a host; no secret lives in it)
#   archives   how many archives the repository held after the last run's prune (recorded since 0.89.0; absent before)
#   next       when hearth-backup.timer fires next (epoch), when systemd can say
# admin_requests: backup.run -- what `hearth backup run` does, on the node the page named (the worker holds it
# to its target); the result is the run's report, or the errors when a series failed.
sub admin_facts ($self) {
    my $st = $self->state;
    my %f = (repository => $self->repository, last => undef);
    $f{archives} = $st->{archives} + 0 if defined $st->{archives};
    if ($st->{last_run}) {
        my $ser = ref $st->{series} eq 'HASH' ? $st->{series} : {};
        my $bytes = 0;
        $bytes += $_->{new_bytes} // 0 for values %$ser;
        $f{last} = { at => ($st->{epoch} // 0) + 0, archive => $st->{archive}, ok => (($st->{status} // '') eq 'ok' ? JSON::PP::true : JSON::PP::false), bytes => $bytes,
                     (($st->{status} // '') eq 'ok' ? () : (error => $st->{error})),
                     stores => { map { $_ => ($ser->{$_}{status} // 'unknown') } grep { $_ ne 'root' } keys %$ser } };
    }
    my $next = $self->next_run;
    $f{next} = $next if defined $next;
    return \%f;
}
# the timer's next elapse as an epoch, or undef when systemd cannot say (the timer inactive, an old systemd without --timestamp=unix)
sub next_run ($self) {
    my ($rc, $out) = $self->runner->('systemctl', '--no-ask-password', 'show', '--timestamp=unix', '-p', 'NextElapseUSecRealtime', '--value', 'hearth-backup.timer');
    return undef unless $rc == 0 && ($out // '') =~ /@(\d+)/;
    return $1 + 0;
}
sub admin_requests ($self) {
    return ('backup.run' => { summary => 'back up this node now: the database dump, the config and the stores to the repository, as hearth backup run does', code => 'request_run' });
}
sub request_run ($self, $args = {}) {
    my ($report, $errors) = $self->run_recorded;
    die join("\n", @$report, 'backup: ' . join('; ', @$errors)) . "\n" if @$errors;
    return @$report;
}

sub cmd_list ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth backup list [--json]\n" if @args;
    my ($out) = $self->borg_ok('list', '--json', $self->repository);
    my $j = eval { JSON::PP->new->decode($out) } // {};
    my $host = $self->hostname;
    my @a = map { { %$_, store => $self->series_of($host, $_->{name}) } } @{ $j->{archives} // [] };
    if ($self->opt('json')) { $self->json(\@a); return 0 }
    $self->say(@a ? table([ 'ARCHIVE', 'STORE', 'WHEN' ], map { [ $_->{name}, $_->{store} // '-', $_->{time} =~ s/T/ /r =~ s/\.\d+$//r ] } @a) : 'no archives yet (hearth backup run)');
    return 0;
}

sub cmd_check ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth backup check\n" if @args;
    my $c = $self->check;
    $self->say("problem: $_") for @{ $c->{problems} };
    $self->say($self->status_text);
    my ($rc, $out, $err) = $self->borg('check', '--repository-only', $self->repository);
    $self->say($rc == 0 ? 'repository: ok (borg check)' : 'repository: BROKEN -- ' . errmsg($err || $out));
    return (@{ $c->{problems} } || $rc != 0) ? 1 : 0;
}

sub cmd_info ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth backup info [--json]\n" if @args;
    my ($out) = $self->borg_ok('info', '--json', $self->repository);
    my $j = eval { JSON::PP->new->decode($out) } // {};
    my $k = $self->keep;
    my $plan = $self->plan;
    my $data = { repository => $self->repository, keep => $k, paths => [ $self->paths ], compression => $self->compression, schedule => ($self->schedule // '*-*-* 03:00:00'),
                 owner_stores => [ map { { name => $_->{name}, path => $_->{path}, user => $_->{user}, shared => $_->{shared} } } @{ $plan->{own} } ],
                 unique_size_mb => (defined $j->{cache}{stats}{unique_csize} ? sprintf('%.1f', $j->{cache}{stats}{unique_csize} / 1048576) : undef), state => $self->state };
    if ($self->opt('json')) { $self->json($data); return 0 }
    $self->say("repository: $data->{repository}" . (defined $data->{unique_size_mb} ? " ($data->{unique_size_mb} MB stored)" : ''),
        "paths: " . join(', ', @{ $data->{paths} }),
        (@{ $plan->{own} } ? ('stores read as their owners, each an archive of its own: ' . join(', ', map { "$_->{name} ($_->{user})" } @{ $plan->{own} })) : ()),
        "keep: $k->{daily} daily, $k->{weekly} weekly, $k->{monthly} monthly · compression $data->{compression} · schedule $data->{schedule}",
        'status: ' . $self->status_text);
    return 0;
}

# ---- restoring: into a directory, never over the live system ----------------------------

# the newest root archive (<host>-<stamp>): the one with the config and the database dump
sub latest_archive ($self) {
    my $host = $self->hostname;
    my ($out) = $self->borg_ok('list', '--json', '--last', '1', '-a', $self->series_glob($host, 'root'), $self->repository);
    my $j = eval { JSON::PP->new->decode($out) } // {};
    my $a = ($j->{archives} && @{ $j->{archives} }) ? $j->{archives}[-1]{name} : undef;
    die 'no archives in ' . $self->repository . " yet (hearth backup run)\n" unless defined $a;
    return $a;
}

# borg extract writes into the current directory: run it inside $dir (empty or new); returns the file count
sub extract ($self, $archive, $dir) {
    make_path($dir) unless -d $dir;
    opendir my $dh, $dir or die "cannot open $dir: $!\n";
    my @in = grep { !/^\.\.?$/ } readdir $dh;
    closedir $dh;
    die "$dir is not empty\n" if @in;
    chmod 0700, $dir;
    my ($rc, $out, $err) = $self->borg('extract', $self->repository . "::$archive", { cwd => $dir });
    die "borg extract failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    my $n = 0;
    File::Find::find({ wanted => sub { $n++ if -f $_ }, no_chdir => 1 }, $dir);
    return $n;
}

sub cmd_extract ($self, @args) {
    my $o = $self->getopts(\@args, 'to=s');
    my $archive = shift @args;
    die "usage: hearth backup extract <archive>|latest --to <dir>\n" if !defined $archive || @args || !defined $o->{to};
    die "--to must be an absolute path\n" unless $o->{to} =~ m{^/};
    $archive = $self->latest_archive if $archive eq 'latest';
    if ($self->dry_run) { $self->say("would extract $archive into $o->{to}"); return 0 }
    my $n = $self->extract($archive, $o->{to});
    $self->say("extracted $archive into $o->{to} ($n files, original paths underneath)",
               'Nothing was put back in place. The restore notes: /usr/share/doc/hearthd/backup.md');
    return 0;
}

# the drill: can the latest root archive be read back? Extract it to a scratch directory under
# the stage, list the database dump with pg_restore, count what came out, clean up.
sub cmd_drill ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth backup drill\n" if @args;
    my $now = $self->{now} ? $self->{now}->() : time;
    my $archive = $self->latest_archive;
    my $dir = $self->stage_dir . '/drill-' . strftime('%Y%m%dT%H%M%S', localtime $now);
    if ($self->dry_run) { $self->say("would extract $archive into $dir and read the database dump back"); return 0 }
    my @report = ("archive $archive");
    my ($ok, $err) = (1, undef);
    eval {
        my $n = $self->extract($archive, $dir);
        push @report, "$n files extracted into $dir";
        my @dumps;
        File::Find::find({ wanted => sub { push @dumps, $_ if -f $_ && /\.pgdump$/ }, no_chdir => 1 }, $dir);
        for my $dump (@dumps) {
            my ($rc, $out, $perr) = $self->runner->('pg_restore', '--list', $dump);
            my $short = $dump =~ s{^\Q$dir\E}{}r;
            die "pg_restore cannot read $short: " . errmsg($perr || $out) . "\n" if $rc != 0;
            my $entries = grep { /^\d+;/ } split /\n/, $out;
            push @report, sprintf('database dump %s: readable, %d objects, %s', $short, $entries, _human(-s $dump));
        }
        push @report, 'no database dump in the archive' unless @dumps;
        my $etc = "$dir" . $self->etc_hearth;
        if (-d $etc) { my $c = 0; File::Find::find({ wanted => sub { $c++ if -f $_ }, no_chdir => 1 }, $etc); push @report, "$c files under " . $self->etc_hearth }
        1;
    } or do { $ok = 0; $err = errmsg($@) };
    remove_tree($dir) if -d $dir;
    push @report, 'scratch directory removed';
    $self->save_state(last_drill => strftime('%Y-%m-%d %H:%M', localtime $now), drill_epoch => $now, drill_status => ($ok ? 'ok' : 'failed'), drill_error => $err);
    $self->say(map { "  $_" } @report);
    die "backup drill: $err\n" unless $ok;
    $self->say('drill ok: the latest archive extracts and its database dump reads back');
    return 0;
}

sub _human ($bytes) { return $bytes >= 1048576 ? sprintf('%.1f MB', $bytes / 1048576) : $bytes >= 1024 ? sprintf('%.0f KB', $bytes / 1024) : "$bytes B" }

sub _random ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9);
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

1;
