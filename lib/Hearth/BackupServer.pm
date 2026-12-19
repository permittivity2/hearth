package Hearth::BackupServer;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path remove_tree);
use POSIX qw(strftime);
use YAML::XS ();
use Digest::SHA ();
use MIME::Base64 ();
use Cwd ();
use JSON::PP ();
use Hearth::Storage;
use Hearth::Util qw(run_cmd table slurp spew_atomic errmsg valid_hostname valid_ipv4);

# Feature module `backupserver`: the machine the fleet's backups go to. One system
# account the nodes ssh in as, one borg repository per node under `root`, and an
# authorized_keys that hearth writes whole from its own record of the nodes
# (/etc/hearth/backupserver/nodes.yml -- in the config backup). Every key line is
#
#   command="borg serve --restrict-to-repository <root>/<node>",restrict <key> <node>
#
# so a node's key reaches its own repository and nothing else: no shell, no port
# forwarding, no pty, and an attacker who takes a node cannot read or delete another
# node's backups. The nodes do the rest as before (`hearth backup` inits the
# repository and pushes to it; the passphrase stays on the node -- this machine
# cannot read what it stores). sshd is the system's; hearth does not manage it.
#
#   features:
#     backupserver:
#       enabled: true
#       root: /srv/hearth/backups      # one directory per node under it
#       user: hearth-backups           # the account the nodes ssh in as (made on enable, no password)
#       keep_free_mb: 2048             # status/doctor warn under this much free space
#       host: 203.0.113.9              # the address in the URLs `add` prints (default: this node's fleet address, else its first global one)
#       allow: [203.0.113.0/24]        # who may ssh in for borg: these networks, else every address in fleet.nodes (22/tcp in the firewall)
#       storage: auto                  # local | shared | auto: is root on storage other nodes share (Hearth::Storage;
#                                      # sshd serves the repositories, so the doctor's mount check is the guard)
#
# Freshness is read from the repositories' mtimes (borg writes a new index.N at every
# transaction), never with `borg info`: that needs the passphrase, which is the node's.

my $MARK = '# Managed by hearth (backupserver feature) -- do not edit; `hearth backupserver add|remove <node>` changes it.';
my $KEY  = qr/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519\@openssh\.com|sk-ecdsa-sha2-nistp256\@openssh\.com) ([A-Za-z0-9+\/]+={0,3})(?:\s+(\S.*))?$/;
my $NODE = qr/^[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?$/;
my $STALE = 2 * 86400;

sub root         ($self) { return $self->fcfg->{root} // '/srv/hearth/backups' }
sub user         ($self) { return $self->fcfg->{user} // 'hearth-backups' }
sub keep_free_mb ($self) { return $self->fcfg->{keep_free_mb} // 2048 }
sub nodes_file   ($self) { return $self->{nodes_file} // $ENV{HEARTH_BACKUPSERVER_NODES} // '/etc/hearth/backupserver/nodes.yml' }
sub sshd_config  ($self) { return $self->{sshd_config} // $ENV{HEARTH_SSHD_CONFIG} // '/etc/ssh/sshd_config' }
sub ssh_dir      ($self) { return $self->root . '/.ssh' }
sub authorized_keys ($self) { return $self->ssh_dir . '/authorized_keys' }
sub repo_path    ($self, $node) { return $self->root . "/$node" }
sub runner       ($self) { return $self->{runner} // \&run_cmd }
sub now          ($self) { return $self->{now} ? $self->{now}->() : time }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner nodes_file sshd_config now getpw getgr stdin host_ips) }

sub verbs ($self) {
    return (
        { name => 'status', args => '[--json]', summary => 'the nodes, each repository\'s size and last backup, free space', code => 'cmd_status', root => 1, read => 1 },
        { name => 'nodes',  args => '[--json]', summary => 'the nodes allowed to push and their keys', code => 'cmd_nodes', read => 1 },
        { name => 'add',    args => '<node>', summary => 'allow a node: its public key on stdin (hearth backup key there); prints the repository URL for it', code => 'cmd_add', root => 1 },
        { name => 'remove', args => '<node> [--data]', summary => 'drop a node\'s key; its repository stays unless --data', code => 'cmd_remove', root => 1 },
        { name => 'check',  summary => 'borg check --repository-only on every repository, as the backups user', code => 'cmd_check', root => 1, read => 1 },
    );
}

# ---- the record of the nodes ---------------------------------------------------------------

sub nodes ($self) {
    return $self->{nodes} //= do {
        my $f = $self->nodes_file;
        my $y = -f $f ? eval { YAML::XS::Load(slurp($f)) } : undef;
        my $n = ref $y eq 'HASH' && ref $y->{nodes} eq 'HASH' ? $y->{nodes} : {};
        my %ok = map { $_ => $n->{$_} } grep { $_ =~ $NODE && ref $n->{$_} eq 'HASH' && ($n->{$_}{key} // '') =~ $KEY } keys %$n;
        \%ok;
    };
}
sub _save_nodes ($self) {
    return if $self->dry_run;
    spew_atomic($self->nodes_file, "# Hearth backup server -- the nodes allowed to push, written by `hearth backupserver add|remove`.\n"
        . "# Not configuration (features.backupserver is); the keys are public.\n" . YAML::XS::Dump({ nodes => $self->nodes }), 0644);
}

sub _parse_key ($line) {
    $line = ($line // '') =~ s/^\s+|\s+$//gr;
    die "that is not an ssh public key (one line: ssh-ed25519 AAAA... or ssh-rsa/ecdsa; `hearth backup key` on the node prints it)\n" unless $line =~ $KEY;
    return "$1 $2";
}
sub fingerprint ($key) {
    my ($type, $b64) = $key =~ $KEY;
    return 'SHA256:' . (MIME::Base64::encode_base64(Digest::SHA::sha256(MIME::Base64::decode_base64($b64)), '') =~ s/=+$//r);
}

# the node's key from standard input: a prompt on a terminal, one line from a pipe otherwise
sub read_key_stdin ($self) {
    my $in = $self->{stdin} // \*STDIN;
    print { $self->{cli}{err} } "the node's public key (one line, from `hearth backup key` there): " if -t $in;
    my $line = <$in>;
    die "no key was given on stdin (pipe it in: hearth backup key on the node | hearth backupserver add <node> here)\n" unless defined $line && $line =~ /\S/;
    return _parse_key($line);
}

# ---- what sshd must find ----------------------------------------------------------------------

sub render_authorized_keys ($self) {
    my $n = $self->nodes;
    my $t = "$MARK\n# One line per node: borg serve confined to that node's repository; no shell, no forwarding, no pty (restrict).\n";
    $t .= sprintf(qq{command="borg serve --restrict-to-repository %s",restrict %s %s\n}, $self->repo_path($_), $n->{$_}{key}, $_) for sort keys %$n;
    return $t;
}
# the root is the backups user's (0750): `hearth status` without sudo sees none of what is under it
sub root_readable ($self) { my $r = $self->root; return -d $r ? ((-r $r && -x $r) ? 1 : 0) : 1 }
# undef when this process cannot read it
sub authorized_keys_current ($self) { my $f = $self->authorized_keys; return undef unless $self->root_readable; return -f $f && -r $f && slurp($f) eq $self->render_authorized_keys ? 1 : 0 }

sub ids ($self) {
    my @pw = $self->{getpw} ? $self->{getpw}->($self->user) : getpwnam($self->user);
    return @pw >= 4 ? ($pw[2], $pw[3]) : ();
}
sub user_exists ($self) { return $self->ids ? 1 : 0 }
# ownership only matters on the real machine, as root; a test runs as whoever runs it
sub _own ($self, @paths) {
    return unless $> == 0;
    my ($uid, $gid) = $self->ids or return;
    chown $uid, $gid, @paths;
}
sub _dir ($self, $path, $mode) {
    make_path($path) unless -d $path;
    chmod $mode, $path;
    $self->_own($path);
}

# $drift: a difference found at apply time means someone edited the file (said so); add/remove expect one
sub write_authorized_keys ($self, $drift = 0) {
    my $f = $self->authorized_keys;
    my $want = $self->render_authorized_keys;
    my $old = -f $f ? slurp($f) : undef;
    return () if defined $old && $old eq $want;
    unless ($self->dry_run) {
        $self->_dir($self->root, 0750);
        $self->_dir($self->ssh_dir, 0700);
        spew_atomic($f, $want, 0600);
        $self->_own($f);
    }
    my $n = keys %{ $self->nodes };
    return ((defined $old ? 'rewrote' : 'wrote') . " $f for $n node" . ($n == 1 ? '' : 's') . (defined $old && $old !~ /^\Q$MARK\E/m ? ' (it was not hearth\'s)' : defined $old && $drift ? ' (it had drifted)' : ''));
}

sub ensure_repo ($self, $node) {
    my $p = $self->repo_path($node);
    return () if -d $p;
    $self->_dir($p, 0700) unless $self->dry_run;
    return ("made the repository directory $p");
}

# A root that is to be shared but has nothing mounted at it stops the apply: the repositories
# must not land on the root filesystem. The account owns the repositories, so on shared storage
# it has one uid on every node: Hearth::Storage makes it with its pinned uid when that is free.
sub prepare ($self) {
    my @changed;
    if (my $p = Hearth::Storage::mount_problem($self, $self->root)) { die "$p\n" }
    unless ($self->user_exists) {
        my @made = Hearth::Storage::ensure_system_user($self, $self->user, home => $self->root, shell => '/bin/sh', comment => 'Hearth backup server',
                                                       ($self->{getpw} ? (getpwnam => sub ($n) { my @pw = $self->{getpw}->($n); return @pw >= 3 ? $pw[2] : undef }) : ()),
                                                       ($self->{getgr} ? (getgrnam => sub ($g) { my @gr = $self->{getgr}->($g); return @gr >= 3 ? $gr[2] : undef }) : ()));
        my ($u) = map { /^created user \S+ \((.*)\)$/ ? $1 : () } @made;      # "uid 5004", or why it is dynamic
        push @changed, (grep { /^created group/ } @made), 'made the system user ' . $self->user . ' (' . ($u ? "$u; " : '') . 'no password; the nodes\' keys sign in)';
    }
    unless (-d $self->root) {
        $self->_dir($self->root, 0750) unless $self->dry_run;
        push @changed, 'made ' . $self->root;
    }
    push @changed, $self->ensure_repo($_) for sort keys %{ $self->nodes };
    push @changed, $self->write_authorized_keys(1);
    return @changed;
}

# ---- off, forget ------------------------------------------------------------------------------

sub disabled ($self) {
    my $f = $self->authorized_keys;
    return () unless -f $f;
    unlink $f unless $self->dry_run;
    return ("removed $f (nothing can push until the feature is enabled again; the repositories and the nodes record stay)");
}
sub forget ($self) {
    my @c = $self->disabled;
    if (-d $self->ssh_dir) { rmdir $self->ssh_dir unless $self->dry_run }
    for my $f ($self->nodes_file) {
        next unless -e $f;
        unless ($self->dry_run) { unlink $f; rmdir($f =~ s{/[^/]+$}{}r) }
        push @c, "removed $f";
    }
    return @c;
}
sub data ($self) { return -d $self->root ? ({ what => 'the nodes\' repositories', path => $self->root }) : () }
sub forget_data ($self) {
    my @c = $self->SUPER::forget_data;
    if ($self->user_exists) {
        unless ($self->dry_run) { my ($rc, $out, $err) = $self->runner->('userdel', $self->user); die 'userdel ' . $self->user . ' failed: ' . errmsg($err || $out) . "\n" if $rc != 0 }
        push @c, 'removed the system user ' . $self->user;
    }
    return @c;
}

# nothing of its own in the firewall: 22 is the firewall feature's rule (admin_nets / trusted_nets)
# borg comes in over ssh as the nodes' root: port 22 opens to the nodes that back up here -- features.backupserver.allow
# (networks) when set, else every address in fleet.nodes -- on top of the firewall's own ssh rule for the admin networks.
# Nothing when neither is set (a one-node suite: the admin networks reach ssh already).
sub allow_nets ($self) {
    my $a = $self->fcfg->{allow};
    my @n = map { s/^\s+|\s+$//gr } grep { defined && !ref && /\S/ } (ref $a eq 'ARRAY' ? @$a : defined $a ? ($a) : ());
    unless (@n) {
        my $f = (eval { $self->config->load } // {})->{fleet};
        my $nodes = ref $f eq 'HASH' ? $f->{nodes} : undef;
        @n = map { m{/} ? $_ : "$_/32" } grep { Hearth::Util::valid_ipv4($_) } map { s/^[^@]+@//r } grep { defined && !ref && /\S/ } (ref $nodes eq 'ARRAY' ? @$nodes : ());
    }
    my %seen; return grep { !$seen{$_}++ } @n;
}
sub firewall_ports ($self) { my @from = $self->allow_nets; return @from ? ({ port => 22, proto => 'tcp', from => \@from }) : () }

# ---- what is there --------------------------------------------------------------------------------

sub free_mb ($self) {
    return undef unless -d $self->root;
    my ($rc, $out) = $self->runner->('df', '-Pm', '--', $self->root);
    return undef unless $rc == 0;
    my @f = split ' ', (split /\n/, $out)[-1] // '';
    return ($f[3] // '') =~ /^\d+$/ ? $f[3] + 0 : undef;
}

# one repository: on disk?, initialised?, MB, when borg last wrote to it (the newest index.N: one per
# transaction). The directories are the backups user's (0700): without root, `readable` is 0 and the rest undef.
sub repo_info ($self, $node) {
    return $self->{info}{$node} //= do {
        my $p = $self->repo_path($node);
        my %i = (node => $node, path => $p, exists => ($self->root_readable ? (-d $p ? 1 : 0) : undef), readable => undef, initialised => undef, size_mb => undef, changed => undef);
        if (!defined $i{exists}) { $i{readable} = 0 }
        elsif ($i{exists} && opendir(my $dh, $p)) {
            my @idx = map { (stat "$p/$_")[9] } grep { /^index\.\d+$/ } readdir $dh;
            closedir $dh;
            $i{readable} = 1;
            $i{initialised} = -f "$p/config" ? 1 : 0;
            my ($rc, $out) = $self->runner->('du', '-sm', '--', $p);
            $i{size_mb} = $out =~ /^(\d+)/ ? $1 + 0 : undef if $rc == 0;
            $i{changed} = @idx ? (sort { $b <=> $a } @idx)[0] : (stat $p)[9] if $i{initialised};
        }
        elsif ($i{exists}) { $i{readable} = 0 }
        \%i;
    };
}
sub can_see ($self) { return $self->root_readable && !grep { $_->{exists} && !$_->{readable} } $self->infos }
sub infos ($self) { return map { $self->repo_info($_) } sort keys %{ $self->nodes } }

sub host ($self) {
    return $self->fcfg->{host} if defined $self->fcfg->{host} && length $self->fcfg->{host};
    my @ips = $self->{host_ips} ? @{ $self->{host_ips} } : do {
        my ($rc, $out) = $self->runner->('ip', '-4', '-o', 'addr', 'show', 'scope', 'global');
        $rc == 0 ? (map { m{inet (\d+\.\d+\.\d+\.\d+)/} ? $1 : () } split /\n/, $out) : ();
    };
    # the fleet address (the fleet.nodes entry that is this node, else the address on the metrics node's network), else the first
    return Hearth::Exporters::own_address($self, @ips) // $ips[0] // '<this host>';
}
sub url ($self, $node) { return 'ssh://' . $self->user . '@' . $self->host . "/./$node" }

# sshd settings that would keep the nodes out, read from the file (cheap, offline)
sub sshd_problems ($self) {
    my $f = $self->sshd_config;
    return () unless -f $f;
    my @files = ($f);
    if (opendir my $dh, "$f.d") { push @files, map { "$f.d/$_" } sort grep { /\.conf$/ } readdir $dh; closedir $dh }
    my (%opt, $in_match);
    for my $file (@files) {
        $in_match = 0;
        for my $line (split /\n/, eval { slurp($file) } // '') {
            next unless $line =~ /^\s*([A-Za-z]+)\s+(.+?)\s*$/;
            my ($k, $v) = (lc $1, $2);
            if ($k eq 'match') { $in_match = 1; next }
            next if $in_match;
            push @{ $opt{$k} }, $v;
        }
    }
    my @p;
    my $u = $self->user;
    push @p, "sshd: PubkeyAuthentication is off in $f -- the nodes sign in with keys" if grep { lc($_) eq 'no' } @{ $opt{pubkeyauthentication} // [] };
    push @p, "sshd: AllowUsers in $f does not include $u" if @{ $opt{allowusers} // [] } && !grep { grep { $_ eq $u || $_ eq "$u\@*" } split ' ' } @{ $opt{allowusers} };
    push @p, "sshd: AllowGroups in $f does not include $u" if @{ $opt{allowgroups} // [] } && !grep { grep { $_ eq $u } split ' ' } @{ $opt{allowgroups} };
    push @p, "sshd: DenyUsers in $f names $u" if grep { grep { $_ eq $u } split ' ' } @{ $opt{denyusers} // [] };
    return @p;
}

sub check ($self) {
    my (@problems, @notes);
    my $root = $self->root;
    push @problems, "root must be an absolute path (got '$root')" unless $root =~ m{^/};
    if (-d $root) {
        my $real = Cwd::realpath($root);
        push @problems, "root $root is a symlink to $real: borg compares the repository path literally, so put the real path in the config" if defined $real && $real ne $root;
    }
    push @problems, 'user must be a system account name' unless $self->user =~ /^[a-z_][a-z0-9_-]{0,31}$/;
    push @problems, 'keep_free_mb must be a whole number of MB' unless $self->keep_free_mb =~ /^\d+$/;
    push @problems, "host '" . $self->fcfg->{host} . "' is not an address or host name" if defined $self->fcfg->{host} && !valid_ipv4($self->fcfg->{host}) && !valid_hostname($self->fcfg->{host});
    push @problems, 'the system user ' . $self->user . ' does not exist (sudo hearth apply)' unless $self->user_exists;
    push @problems, $self->authorized_keys . ' is not what the nodes record says (sudo hearth apply rewrites it)' if defined $self->authorized_keys_current && !$self->authorized_keys_current;
    push @problems, $self->sshd_problems;
    # sshd serves the repositories (no unit of Hearth's to hang a RequiresMountsFor= on): this check is the guard
    my %s = Hearth::Storage::check($self, $root, $self->user);
    push @problems, @{ $s{problems} };
    push @notes, @{ $s{notes} };
    my $free = $self->free_mb;
    push @problems, sprintf('%s MB free under %s, under keep_free_mb (%s)', $free, $root, $self->keep_free_mb) if defined $free && $self->keep_free_mb =~ /^\d+$/ && $free < $self->keep_free_mb;
    my $n = $self->nodes;
    push @notes, 'no nodes yet: hearth backupserver add <node> with the node\'s key (hearth backup key there)' unless %$n;
    for my $i ($self->infos) {
        next if !$i->{readable};
        if (!$i->{initialised}) { push @notes, "$i->{node} has not pushed yet (its repository is empty)"; next }
        my $age = $self->now - $i->{changed};
        push @notes, sprintf('no backup from %s for %d days (last %s)', $i->{node}, $age / 86400, strftime('%Y-%m-%d %H:%M', localtime $i->{changed})) if $age > $STALE;
    }
    return { problems => \@problems, notes => \@notes };
}

sub _size ($mb) { return !defined $mb ? '-' : $mb >= 1024 ? sprintf('%.1f GB', $mb / 1024) : "$mb MB" }
sub _ago ($self, $t) {
    return 'never' unless $t;
    my $s = $self->now - $t;
    return $s < 90 ? 'just now' : $s < 5400 ? int($s / 60) . ' min ago' : $s < 172800 ? int($s / 3600) . ' h ago' : int($s / 86400) . ' days ago';
}

sub status_text ($self) {
    my @i = $self->infos;
    return 'no nodes yet (hearth backupserver add <node>)' unless @i;
    my $total = 0; $total += $_->{size_mb} // 0 for @i;
    my ($newest) = sort { $b <=> $a } grep { defined } map { $_->{changed} } @i;
    my $free = $self->free_mb;
    return scalar(@i) . ' node' . (@i == 1 ? '' : 's') . (defined $free ? ', ' . _size($free) . ' free' : '') . ' (sizes and ages need root: sudo hearth status)' unless $self->can_see;
    return scalar(@i) . ' node' . (@i == 1 ? '' : 's') . ', ' . _size($total) . (defined $free ? ', ' . _size($free) . ' free' : '')
        . '; ' . ($newest ? 'newest backup ' . $self->_ago($newest) : 'no backup yet');
}

# ---- verbs ------------------------------------------------------------------------------------------

sub _json_opt ($self, $o) { return $o->{json} || $self->opt('json') }

sub cmd_status ($self, @args) {
    my $o = $self->getopts(\@args, 'json');
    die "usage: hearth backupserver status [--json]\n" if @args;
    my $c = $self->check;
    my @i = $self->infos;
    if ($self->_json_opt($o)) {
        $self->json({ root => $self->root, user => $self->user, host => $self->host, free_mb => $self->free_mb, keep_free_mb => $self->keep_free_mb,
                      nodes => [ map { { %$_, url => $self->url($_->{node}), added => $self->nodes->{ $_->{node} }{added}, fingerprint => fingerprint($self->nodes->{ $_->{node} }{key}) } } @i ],
                      problems => $c->{problems}, notes => $c->{notes} });
        return @{ $c->{problems} } ? 1 : 0;
    }
    $self->say('backupserver: ' . $self->status_text . ' -- ' . $self->root . ', user ' . $self->user);
    $self->say(table([ 'NODE', 'SIZE', 'LAST BACKUP', 'ADDED', 'REPOSITORY' ],
        map { [ $_->{node}, _size($_->{size_mb}), ($_->{initialised} ? $self->_ago($_->{changed}) : $_->{readable} ? 'nothing yet' : '?'), $self->nodes->{ $_->{node} }{added} =~ s/ .*//r, $self->url($_->{node}) ] } @i)) if @i;
    $self->say("  problem: $_") for @{ $c->{problems} };
    $self->say("  note: $_") for @{ $c->{notes} };
    return @{ $c->{problems} } ? 1 : 0;
}

sub cmd_nodes ($self, @args) {
    my $o = $self->getopts(\@args, 'json');
    die "usage: hearth backupserver nodes [--json]\n" if @args;
    my $n = $self->nodes;
    if ($self->_json_opt($o)) { $self->json([ map { { name => $_, key => $n->{$_}{key}, fingerprint => fingerprint($n->{$_}{key}), added => $n->{$_}{added}, repository => $self->repo_path($_), url => $self->url($_) } } sort keys %$n ]); return 0 }
    if (!%$n) { $self->say('no nodes yet: hearth backupserver add <node>  (the node\'s key on stdin: hearth backup key there)'); return 0 }
    $self->say(table([ 'NODE', 'KEY', 'ADDED', 'REPOSITORY' ], map { [ $_, fingerprint($n->{$_}{key}), $n->{$_}{added}, $self->repo_path($_) ] } sort keys %$n));
    return 0;
}

sub cmd_add ($self, @args) {
    $self->getopts(\@args);
    my $node = shift @args;
    die "usage: hearth backupserver add <node>   (the node's public key on stdin)\n" if !defined $node || @args;
    die "'$node' is not a node name (lower-case letters, digits, dots and dashes, like the node's hostname)\n" unless $node =~ $NODE;
    die 'the system user ' . $self->user . " does not exist yet: sudo hearth apply\n" unless $self->user_exists || $self->dry_run;
    my $key = $self->read_key_stdin;
    my $n = $self->nodes;
    my ($other) = grep { $_ ne $node && $n->{$_}{key} eq $key } sort keys %$n;
    die "that key is ${other}'s: one key reaches one repository (hearth backupserver remove $other first, or another key)\n" if $other;
    my $had = $n->{$node};
    if ($self->dry_run) { $self->say(($had ? "would replace the key of $node" : "would add $node") . ' and write ' . $self->authorized_keys); return 0 }
    $n->{$node} = { key => $key, added => ($had ? $had->{added} : strftime('%Y-%m-%d %H:%M', localtime $self->now)) };
    $self->_save_nodes;
    my @c = ($self->ensure_repo($node), $self->write_authorized_keys);
    my $url = $self->url($node);
    if ($self->opt('json')) { $self->json({ node => $node, repository => $self->repo_path($node), url => $url, fingerprint => fingerprint($key), replaced => ($had ? JSON::PP::true : JSON::PP::false) }); return 0 }
    $self->say("$node: " . ($had ? 'key replaced (' . fingerprint($key) . '; the repository is kept)' : 'added (' . fingerprint($key) . ')'), (map { "  $_" } @c),
               "On $node, in /etc/hearth/config.d/backup.yml:", '  features:', '    backup:', "      repository: $url",
               "then there: sudo hearth apply && sudo hearth backup run");
    return 0;
}

sub cmd_remove ($self, @args) {
    my $o = $self->getopts(\@args, 'data');
    my $node = shift @args;
    die "usage: hearth backupserver remove <node> [--data]\n" if !defined $node || @args;
    my $n = $self->nodes;
    die "no node '$node' here (hearth backupserver nodes)\n" unless $n->{$node};
    my $data = $o->{data} || $self->opt('data');
    my $p = $self->repo_path($node);
    if ($self->dry_run) { $self->say("would remove ${node}'s key" . ($data ? " and its repository $p" : "; its repository $p would stay")); return 0 }
    delete $n->{$node};
    $self->_save_nodes;
    my @c = ("$node: key removed, it can no longer push", map { "  $_" } $self->write_authorized_keys);
    if ($data) { if (-d $p) { remove_tree($p); die "cannot remove $p\n" if -d $p } push @c, "  removed its repository $p" }
    elsif (-d $p) { push @c, "  its repository is kept at $p (hearth backupserver remove $node --data would have removed it)"; }
    $self->say(@c);
    return 0;
}

# borg check --repository-only as the backups user: no passphrase needed for that, and nothing here is root's to write
sub cmd_check ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth backupserver check\n" if @args;
    my @i = $self->infos;
    if (!@i) { $self->say('no nodes yet'); return 0 }
    my $bad = 0;
    for my $i (@i) {
        if (!$i->{initialised}) { $self->say("$i->{node}: nothing pushed yet"); next }
        my ($rc, $out, $err) = $self->runner->('runuser', '-u', $self->user, '--', 'env', 'HOME=' . $self->root, 'borg', 'check', '--repository-only', '--lock-wait', '10', $i->{path});
        if ($rc == 0) { $self->say("$i->{node}: ok (" . _size($i->{size_mb}) . ', last backup ' . $self->_ago($i->{changed}) . ')') }
        else { $bad++; $self->say("$i->{node}: BROKEN or busy -- " . errmsg($err || $out)) }
    }
    return $bad ? 1 : 0;
}

1;
