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

# Feature module `backup`: borg. Every night (hearth-backup.timer) `hearth backup
# run` dumps the suite's database, then sends the dump, /etc/hearth (config,
# secrets, TLS and DKIM keys) and the mailboxes to the repository, prunes to the
# keep policy and compacts. The repository is a local path or ssh://; the
# passphrase lives in /etc/hearth/secrets/backup.passphrase (made on enable).
# Keep a copy of that passphrase somewhere else: without it the backups are noise.
#
#   features:
#     backup:
#       enabled: true
#       repository: /var/backups/hearth/borg       # or ssh://hearth-backups@host/./<node>: a backupserver node (hearth backup key here, hearth backupserver add there)
#       keep: { daily: 14, weekly: 8, monthly: 12 }
#       paths: [/srv/wiki]                         # extra paths; /etc/hearth and the mailboxes are always in
#       schedule: "*-*-* 03:00:00"                 # systemd OnCalendar
#       compression: zstd
#
# A remote repository is reached as root with hearth's own ssh identity and known_hosts
# under /etc/hearth/backup (id_ed25519 made by `hearth backup key`; in the config backup,
# and visible to the fleet listener, which cannot see root's home): the first contact
# pins the server's host key, a changed one is refused. A node wired before 0.67 used
# root's own /root/.ssh/id_ed25519: apply and `backup key` copy it over, once, and never
# touch root's files.
#
# Shared storage (docs/redundancy.md): on a share bind-mounted into an unprivileged
# container, root is a foreign user to the storage server, and the mailboxes (vmail,
# 2770), the drive (www-data, 2770) and the collections (radicale, 0770) open to their
# group alone -- so borg create runs with the owning groups of its paths added
# (storage_groups, as_groups), and the doctor says when a path still cannot be read.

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
sub runner          ($self) { return $self->{runner} // \&run_cmd }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner db state_file stage_dir systemd_etc etc_hearth root_ssh now) }

sub verbs ($self) {
    return (
        { name => 'run',   summary => 'back up now: database dump, config, mailboxes -> repository, then prune', code => 'cmd_run', root => 1 },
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
sub paths ($self) {
    my @p = ($self->etc_hearth);
    if (my $cli = $self->cli) {
        # what the enabled features keep outside the database: the mailboxes, the calendars
        for my $n (grep { $_ ne $self->name } $cli->features->names) {
            my $m = eval { $cli->features->get($n) } or next;
            next unless $m->{module} && $cli->config->is_enabled($n);
            my $mod = eval { $cli->module($n) } or next;
            next unless $mod->can('backup_paths');
            push @p, grep { -d $_ } $mod->backup_paths;
        }
    }
    my $extra = $self->fcfg->{paths} // [];
    push @p, map { "$_" } (ref $extra eq 'ARRAY' ? @$extra : ($extra));
    my %seen;
    return grep { !$seen{$_}++ } @p;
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
        push @problems, "the last backup failed ($st->{last_run}): $st->{error}" if $st->{status} ne 'ok';
        my $age = ($self->{now} ? $self->{now}->() : time) - ($st->{epoch} // 0);
        push @problems, sprintf('the last successful backup is %.0f days old (%s)', $age / 86400, $st->{last_run}) if $st->{status} eq 'ok' && $age > 2 * 86400;
    }
    push @notes, 'keep a copy of ' . passphrase_file() . ' somewhere else: without it the repository cannot be read' if -f passphrase_file() && !$st->{last_run};
    if ($self->is_remote && !-f $self->key_file) {
        push @notes, -f $self->old_key_file
            ? 'the ssh key for the remote repository is still root\'s own (' . $self->old_key_file . '): sudo hearth apply copies it to ' . $self->key_file . ' (root\'s files stay as they are)'
            : 'no ssh key for the remote repository yet: sudo hearth backup key makes one and prints it for the backup server';
    }
    push @notes, $self->unreadable_notes if $> == 0;   # only root can tell what the backup (root with the groups) will see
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
    spew_atomic($f, "# Hearth backup state -- written by `hearth backup run`; not configuration.\n" . YAML::XS::Dump({ %{ $self->state }, %s }));
}

sub status_text ($self) {
    my $st = $self->state;
    return 'no backup yet' unless $st->{last_run};
    my $age = ($self->{now} ? $self->{now}->() : time) - ($st->{epoch} // 0);
    my $when = $age < 3600 ? int($age / 60) . ' min ago' : $age < 86400 ? int($age / 3600) . ' h ago' : int($age / 86400) . ' d ago';
    return $st->{status} eq 'ok' ? "last backup $when ($st->{archive})" : "last backup FAILED $when";
}

# ---- borg, with the passphrase in the environment (never on a command line) ---------

# ssh for borg: no prompts, root's key only, the server pinned in hearth's own known_hosts on first contact
sub borg_rsh ($self) {
    my @o = ('ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', '-o', 'StrictHostKeyChecking=accept-new', '-o', 'UserKnownHostsFile=' . $self->known_hosts);
    push @o, '-i', $self->key_file, '-o', 'IdentitiesOnly=yes' if -f $self->key_file;
    return join ' ', @o;
}

sub borg ($self, @args) {
    local $ENV{BORG_PASSPHRASE} = read_secret(passphrase_file());
    local $ENV{BORG_RSH} = $self->borg_rsh;
    $self->ensure_backup_dir if $self->is_remote && !$self->dry_run;   # ssh cannot pin a host into a file whose directory is missing
    local $ENV{BORG_RELOCATED_REPO_ACCESS_IS_OK} = 'yes';
    return $self->runner->('borg', @args);
}
sub borg_ok ($self, @args) {
    my ($rc, $out, $err) = $self->borg(@args);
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
    my $exists = $self->is_remote ? do { my ($rc) = $self->borg('info', '--json', $repo); $rc == 0 } : -f "$repo/config";
    die "the repository $repo is remote and this node has no ssh key for it yet: sudo hearth backup key makes one and prints it for the backup server (hearth backupserver add <this node> there), then sudo hearth apply\n"
        if !$exists && $self->is_remote && !-f $self->key_file && !$self->dry_run;
    unless ($exists || $self->dry_run) {
        $self->borg_ok('init', '--encryption=repokey-blake2', $repo);
        push @changed, "initialised the borg repository $repo";
    }
    push @changed, "would initialise the borg repository $repo" if !$exists && $self->dry_run;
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

# ---- forget: the schedule, the stage, the state and the pinned host key go; the repository, the passphrase
# and the ssh key the backup server trusts stay (data: --data removes them) --------------------------------

sub forget ($self) {
    my @changed;
    my $drop = $self->systemd_etc . '/hearth-backup.timer.d/hearth-schedule.conf';
    if (-f $drop) {
        unless ($self->dry_run) { unlink $drop; rmdir $self->systemd_etc . '/hearth-backup.timer.d'; $self->runner->('systemctl', '--no-ask-password', 'daemon-reload') }
        push @changed, "removed $drop";
    }
    for my $p ($self->state_file, $self->stage_dir, $self->known_hosts) {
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
        my $host = $self->cli ? $self->cli->node->hostname : 'hearth';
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
    my $host = $self->cli ? $self->cli->node->hostname : 'hearth';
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

# ---- shared storage: the owning groups of what borg reads ---------------------------------

# The gids owning the paths (one each, root's own gid 0 left out). Inside an unprivileged container root is an
# ordinary foreign uid to a storage server, so a share opens to the backup through its group alone: Dovecot
# makes 0770 directories and 0660 files under the 2770 mailbox root, the drive's daemon 2770/0660 under its
# www-data root, Radicale 0750/0640 under the radicale-owned collections.
sub storage_groups ($self, @paths) {
    my %seen;
    return grep { defined && $_ != 0 && !$seen{$_}++ } map { (stat $_)[5] } grep { -e } @paths;
}

# Run $code with those groups added to the process (setgroups, through $)), for that call alone: the forked
# borg inherits them. Root only -- anyone else (a test, --dry-run as a user) runs the code as is.
sub as_groups ($self, $gids, $code) {
    return $code->() unless $> == 0 && @$gids;
    local $) = join ' ', 0, 0, @$gids;       # the effective gid, then the list: root's own and the owners'
    return $code->();
}

# The doctor's: a backed-up directory the backup cannot open even with its group -- the share's group or
# mode is not what the feature expects (docs/backup.md, shared storage). Nothing when every path opens.
sub unreadable_notes ($self) {
    my @dirs = grep { -d } $self->paths;
    my @gids = $self->storage_groups(@dirs);
    return $self->as_groups(\@gids, sub {
        my @n;
        for my $p (@dirs) {
            next if opendir(my $dh, $p);
            next unless $!{EACCES};
            my $g = scalar(getgrgid((stat $p)[5])) // (stat $p)[5];
            push @n, "cannot read $p (Permission denied) even as its group $g: the backup will fail on it -- on a share, the directory's group and mode are set on the storage side (docs/backup.md, shared storage)";
        }
        return @n;
    });
}

# ---- the backup itself --------------------------------------------------------------

sub run_backup ($self) {
    my $now = $self->{now} ? $self->{now}->() : time;
    my $stamp = strftime('%Y-%m-%dT%H-%M-%S', localtime $now);
    my $host = $self->cli ? $self->cli->node->hostname : 'hearth';
    my $archive = "$host-$stamp";
    my @report;
    my $stage = $self->stage_dir;
    make_path($stage);
    chmod 0700, $stage;
    # 1. the database
    my $cfg = $self->config->load;
    if (ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} }) {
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
        push @report, "dumped database $s->{name}";
    }
    # 2. the archive, read with the owning groups of its paths (shared storage opens to the group, not to root)
    my @paths = ($self->paths, $stage);
    my @gids = $self->storage_groups(@paths);
    my ($out) = $self->as_groups(\@gids, sub { $self->borg_ok('create', '--stats', '--json', '--compression', $self->compression, '--exclude-caches', $self->repository . "::$archive", @paths) });
    my $stats = eval { JSON::PP->new->decode($out) } // {};
    my $size = $stats->{archive}{stats}{deduplicated_size};
    push @report, "archive $archive" . (defined $size ? ' (' . _human($size) . ' new)' : '');
    push @report, 'read with the groups ' . join(', ', map { scalar(getgrgid($_)) // $_ } @gids) if @gids;
    # 3. prune + compact
    my $k = $self->keep;
    $self->borg_ok('prune', '--keep-daily', $k->{daily}, '--keep-weekly', $k->{weekly}, '--keep-monthly', $k->{monthly}, $self->repository);
    $self->borg_ok('compact', $self->repository);
    push @report, "pruned to $k->{daily} daily, $k->{weekly} weekly, $k->{monthly} monthly";
    $self->save_state(last_run => strftime('%Y-%m-%d %H:%M', localtime $now), epoch => $now, good_epoch => $now, archive => $archive, status => 'ok', error => undef, paths => \@paths, groups => \@gids);
    return @report;
}

sub cmd_run ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth backup run\n" if @args;
    if ($self->dry_run) { $self->say('backup: would dump the database and archive ' . join(', ', $self->paths) . ' to ' . $self->repository); return 0 }
    my @r = eval { $self->run_backup };
    if ($@) {
        my $e = errmsg($@);
        my $now = $self->{now} ? $self->{now}->() : time;
        $self->save_state(last_run => strftime('%Y-%m-%d %H:%M', localtime $now), epoch => $now, status => 'failed', error => $e);
        die "backup: $e\n";
    }
    $self->say(map { "  $_" } @r);
    return 0;
}

sub cmd_list ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth backup list [--json]\n" if @args;
    my ($out) = $self->borg_ok('list', '--json', $self->repository);
    my $j = eval { JSON::PP->new->decode($out) } // {};
    my @a = @{ $j->{archives} // [] };
    if ($self->opt('json')) { $self->json(\@a); return 0 }
    $self->say(@a ? table([ 'ARCHIVE', 'WHEN' ], map { [ $_->{name}, $_->{time} =~ s/T/ /r =~ s/\.\d+$//r ] } @a) : 'no archives yet (hearth backup run)');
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
    my $data = { repository => $self->repository, keep => $k, paths => [ $self->paths ], compression => $self->compression, schedule => ($self->schedule // '*-*-* 03:00:00'),
                 unique_size_mb => (defined $j->{cache}{stats}{unique_csize} ? sprintf('%.1f', $j->{cache}{stats}{unique_csize} / 1048576) : undef), state => $self->state };
    if ($self->opt('json')) { $self->json($data); return 0 }
    $self->say("repository: $data->{repository}" . (defined $data->{unique_size_mb} ? " ($data->{unique_size_mb} MB stored)" : ''),
        "paths: " . join(', ', @{ $data->{paths} }), "keep: $k->{daily} daily, $k->{weekly} weekly, $k->{monthly} monthly · compression $data->{compression} · schedule $data->{schedule}",
        'status: ' . $self->status_text);
    return 0;
}

# ---- restoring: into a directory, never over the live system ----------------------------

sub latest_archive ($self) {
    my ($out) = $self->borg_ok('list', '--json', '--last', '1', $self->repository);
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

# the drill: can the latest archive be read back? Extract it to a scratch directory under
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
