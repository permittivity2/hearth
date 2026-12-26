package Hearth::Security;
use v5.36;
use parent 'Hearth::Module';
use JSON::PP ();
use Digest::SHA qw(sha256_hex);
use POSIX ();
use Time::HiRes ();
use Socket ();
use Hearth;
use Hearth::Util qw(run_cmd slurp spew_atomic errmsg table);

# `hearth security facts` (docs/security.md): what a security review of this node starts from, as one JSON
# document -- the facts and nothing but the facts, read here, judged elsewhere (the Hearth sentry, a Claude
# analyst on the operator's workstation, reads every node's document through `hearth fleet security` and
# never changes a thing). Built like `fleet`: a built-in command, not a feature -- there is nothing to enable,
# it reads what every node has.
#
# Eight sections, each with `at` (when it was read) and `ms` (how long it took), and a `missing` list for
# anything that could not be read ({ section, why }: not root, a tool absent, a database away):
#
#   os           release, kernel, uptime, container, boot id, reboot-required, the last unattended-upgrades run
#   packages     count and a hash of the installed set, hearthd's version, held packages, the security updates
#                waiting, packages no configured apt source offers (one apt-cache policy pass), dpkg -V over a
#                fixed security set plus the enabled features' packages
#   users        the accounts (those with a shell listed), uid 0, accounts with a password, the sudo groups'
#                members, sudoers files hashed, every authorized_keys file with its keys' fingerprints, sshd's
#                effective settings
#   persistence  systemd unit files and drop-ins no package owns and Hearth did not write, cron files, user
#                crontabs, at, rc.local, ld.so.preload, profile.d, the kernel module set
#   network      the listening sockets with their process and package and whether each is expected (the
#                firewall's ports, the enabled features' manifests, their loopback daemons), established
#                connections to addresses outside the suite's planes, the nft ruleset's hash and foreign
#                tables, the firewall's drift notes, hosts/resolv hashes, routes, interfaces
#   files        setuid/setgid binaries (the unowned ones hashed), world-writable files under the system
#                trees, the modes of everything under /etc/hearth (names only), executables in temp
#                directories, files under /etc newer than the last apply
#   access       the last day's journal: ssh failures/acceptances/invalid users by source, last(1), sudo use,
#                the fleet listener's asks and refusals, the MCP server's calls, the login/API/webdav daemons'
#                refused sign-ins and tokens by source
#   app          where the feature runs here: identity (audit counts by event, the admins and their second
#                factor, tokens, roles, OAuth clients), badips, mail (queue, auth failures, top senders, relay
#                denials), web (4xx/5xx and top clients per site), dns (zones: records, serial, hash)
#
# **Never a secret, by construction.** Files are hashed (sha256) or stat'ed, keys are fingerprinted
# (ssh-keygen -lf), everything else is a count or a name. No file content is ever copied into the document:
# not a key, not a password line, not a token, not the body of anything under /etc/hearth/secrets/, and
# `hearth export` is never run. t/73-security.t plants secrets and asserts the serialized document carries
# none of them.
#
# Every external command is a fixed list (Hearth::Util::run_cmd, never a shell) under a timeout; nothing read
# from the node is interpolated into a command. The slow parts -- dpkg -V, the two finds, the apt origin pass
# -- are kept in /var/lib/hearth/security-cache.json (root, 0600) for 20 hours; --fresh ignores it. Warm, a
# run takes a few seconds; cold, well under a minute.

use constant SECTIONS      => qw(os packages users persistence network files access app);
use constant CACHE_TTL     => 20 * 3600;     # seconds a cached slow part is reused
use constant TIMEOUT       => 90;            # seconds any one command may run (dpkg -V over many packages is the longest)
use constant OUT_MAX       => 32 * 1048576;  # bytes of a command's output kept
use constant JOURNAL_LINES => 20000;         # journal lines read per source: bounded, whatever a day brought
use constant LIST_MAX      => 200;           # entries kept in any list (a count is always whole)
use constant TOP           => 20;            # entries kept in a "by source" tally
use constant VERIFY_SET    => qw(openssh-server sudo passwd login systemd bash coreutils util-linux nftables hearthd);
use constant BASE_PACKAGES => qw(hearthd systemd openssh-server chrony systemd-resolved systemd-timesyncd isc-dhcp-client dhcpcd dhcpcd-base);   # daemons of the OS itself: expected wherever they listen
use constant SUDO_GROUPS   => qw(sudo admin wheel);
use constant WW_DIRS       => qw(/etc /usr /var/lib/hearth /srv /var/www /usr/local /opt);
use constant TMP_DIRS      => qw(/tmp /var/tmp /dev/shm);

sub new ($class, %o) {
    my $cli = $o{cli};
    return Hearth::Module::new($class, cli => $cli, name => 'security', config => ($cli ? $cli->config : undef), %o);
}
# the knobs a test turns: runner (every command), root (a directory stood in for /), proc, now, euid, cache_file, firewall
# (an object with all_ports), journal_since (the journal's window), hostname
sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner root proc now euid cache_file firewall journal_since hostname resolver) }

sub verbs ($self) {
    return (
        { name => 'facts', args => '[--json] [--section <a,b>] [--fresh]', summary => 'the security facts of this node as one JSON document (os, packages, users, persistence, network, files, access, app): hashes, fingerprints, modes and counts, never a secret; --section limits it, --fresh ignores the daily cache of the slow parts; without --json one line per section', read => 1 },
    );
}

# ---- knobs and helpers ---------------------------------------------------------------------------------

sub runner  ($self) { return $self->{runner} // \&run_cmd }
sub root    ($self) { return ($self->{root} // '') =~ s{/+$}{}r }
sub proc    ($self) { return $self->{proc} // $ENV{HEARTH_PROC} // '/proc' }
sub now     ($self) { return $self->{now} ? $self->{now}->() : time }
sub is_root ($self) { return ($self->{euid} // $>) == 0 ? 1 : 0 }
sub cache_file ($self) { return $self->{cache_file} // (($ENV{HEARTH_STATE} // '/var/lib/hearth/state.yml') =~ s{[^/]*$}{security-cache.json}r) }
sub _p ($self, $path) { return $self->root . $path }                   # a path under the stand-in root
sub _unp ($self, $path) { my $r = $self->root; return length $r && index($path, $r) == 0 ? substr($path, length $r) || '/' : $path }   # ... and back
sub iso ($t) { return defined $t ? POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime $t) : undef }
sub _true ($v) { return $v ? JSON::PP::true : JSON::PP::false }

# every command: list form, a timeout, output capped; ($rc, $out, $err)
sub run ($self, @cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    $opt->{timeout} //= TIMEOUT;
    $opt->{max} //= OUT_MAX;
    return $self->runner->(@cmd, $opt);
}
# one entry per section and reason; the same thing missing again (every site's log, as a plain user) counts up instead
sub miss ($self, $what, $why) {
    $why = errmsg($why);
    if (my ($e) = grep { $_->{section} eq $what && $_->{why} eq $why } @{ $self->{missing} }) { $e->{count} = ($e->{count} // 1) + 1; return undef }
    push @{ $self->{missing} }, { section => $what, why => $why };
    return undef;
}

# a file's sha256 and stat, never its content: { sha256, mode, owner, group, size, mtime }, or undef (and a missing entry) when unreadable
sub file_facts ($self, $path, %o) {
    my @st = lstat $path;
    return undef unless @st;
    my $f = { mode => sprintf('%04o', $st[2] & 07777), owner => $self->_uname($st[4]), group => $self->_gname($st[5]), size => $st[7] + 0, mtime => iso($st[9]) };
    $f->{type} = -l $path ? 'symlink' : -d _ ? 'directory' : -f _ ? 'file' : 'other';
    $f->{target} = readlink $path if $f->{type} eq 'symlink';
    if ($f->{type} eq 'file' && !$o{no_hash}) {
        my $c = eval { slurp($path) };
        if (defined $c) { $f->{sha256} = sha256_hex($c); $f->{lines} = scalar(() = $c =~ /\n/g) if $o{lines} }
        else { $self->miss($o{what} // $self->_unp($path), "cannot read " . $self->_unp($path) . ($self->is_root ? '' : ' (needs root)')) }
    }
    return $f;
}
# uid and gid to names: the node's own passwd/group (read once), then the running system's
sub _uname ($self, $uid) { return $self->_pw->{by_uid}{$uid} // scalar(getpwuid($uid)) // "$uid" }
sub _gname ($self, $gid) { return $self->_gr->{by_gid}{$gid} // scalar(getgrgid($gid)) // "$gid" }
sub _pw ($self) {
    return $self->{pw} //= do {
        my (%by_uid, @users);
        for my $l (grep { /\S/ && !/^#/ } split /\n/, eval { slurp($self->_p('/etc/passwd')) } // '') {
            my @f = split /:/, $l, 7;
            next unless @f >= 7 && $f[2] =~ /^\d+$/;
            push @users, { name => $f[0], uid => $f[2] + 0, gid => $f[3] + 0, home => $f[5], shell => $f[6] };
            $by_uid{ $f[2] } //= $f[0];
        }
        { users => \@users, by_uid => \%by_uid };
    };
}
sub _gr ($self) {
    return $self->{gr} //= do {
        my (%by_gid, %members, %gid_of);
        for my $l (grep { /\S/ && !/^#/ } split /\n/, eval { slurp($self->_p('/etc/group')) } // '') {
            my @f = split /:/, $l, 4;
            next unless @f >= 3 && $f[2] =~ /^\d+$/;
            $by_gid{ $f[2] } //= $f[0];
            $gid_of{ $f[0] } = $f[2] + 0;
            $members{ $f[0] } = [ grep { length } split /,/, $f[3] // '' ];
        }
        { by_gid => \%by_gid, members => \%members, gid_of => \%gid_of };
    };
}
# the first LIST_MAX of a list, and how many there were
sub _cap ($list, $max = LIST_MAX) { return @$list > $max ? [ @$list[ 0 .. $max - 1 ] ] : $list }
# a tally { key => n } cut to its TOP entries, largest first
sub _top ($h, $n = TOP) { my @k = sort { $h->{$b} <=> $h->{$a} || $a cmp $b } keys %$h; return { map { $_ => $h->{$_} } @k[ 0 .. ($#k < $n - 1 ? $#k : $n - 1) ] } }

# ---- the daily cache: the slow parts kept 20 h, root only ---------------------------------------------------

sub _cache ($self) {
    return $self->{cache} //= do {
        my $f = $self->cache_file;
        my $c = (-f $f && !-l $f) ? eval { JSON::PP->new->decode(slurp($f)) } : undef;
        (ref $c eq 'HASH' && ref $c->{entries} eq 'HASH') ? $c : { version => 1, entries => {} };
    };
}
# the cached value of $name when it is younger than CACHE_TTL and --fresh was not given, else $code->() kept for next time
sub cached ($self, $name, $code) {
    my $e = $self->_cache->{entries}{$name};
    my $now = $self->now;
    if (!$self->{fresh} && ref $e eq 'HASH' && defined $e->{at} && $e->{at} =~ /^\d+$/ && $now - $e->{at} >= 0 && $now - $e->{at} < CACHE_TTL && ref $e->{data} eq 'HASH') {
        $self->{cache_used}{$name} = $now - $e->{at};
        return { %{ $e->{data} }, cached => JSON::PP::true, checked => iso($e->{at}), age_seconds => $now - $e->{at} };
    }
    my $data = $code->();
    $self->_cache->{entries}{$name} = { at => $now, data => $data };
    $self->{cache_dirty} = 1;
    $self->save_cache;      # at once, part by part: a run killed by the listener's clock still leaves what it computed for the next
    return { %$data, cached => JSON::PP::false, checked => iso($now), age_seconds => 0 };
}
sub save_cache ($self) {
    return 0 unless $self->{cache_dirty};
    my $f = $self->cache_file;
    my $ok = eval { spew_atomic($f, JSON::PP->new->canonical->encode($self->_cache) . "\n", 0600); 1 };
    $self->{cache_written} = $ok ? 1 : 0;
    return $ok ? 1 : 0;
}

# ---- the document ---------------------------------------------------------------------------------------

# every section (or the ones asked for), with the frame: { hearthd, hostname, node, base_domain, at, took_ms, sections, missing, cache }
sub facts ($self, %o) {
    my $t0 = [Time::HiRes::gettimeofday()];
    my @want = @{ $o{sections} // [SECTIONS] };
    my %known = map { $_ => 1 } SECTIONS;
    die "usage: hearth security facts --section: unknown section '$_' (one of " . join(', ', SECTIONS) . ")\n" for grep { !$known{$_} } @want;
    local $self->{fresh} = $o{fresh} ? 1 : 0;
    local $self->{missing} = [];
    local $self->{cache_used} = {};
    my %s;
    for my $name (@want) {
        my $m = "section_$name";
        my $at = $self->now;
        my $t = [Time::HiRes::gettimeofday()];
        my $r = eval { $self->$m };
        if ($@) { $self->miss($name, $@); $r = {} }
        $r = {} unless ref $r eq 'HASH';
        $r->{at} = iso($at);
        $r->{ms} = int(Time::HiRes::tv_interval($t) * 1000);
        $s{$name} = $r;
    }
    $self->save_cache;
    my $bd = lc(eval { $self->config->load->{base_domain} } // 'example.com');
    my $host = $self->{hostname} // eval { $self->{cli}->node->hostname } // 'localhost';
    return {
        hearthd => $Hearth::VERSION, hostname => $host, node => Hearth::Util::node_label($host) . ".$bd", base_domain => $bd,
        at => iso($self->now), took_ms => int(Time::HiRes::tv_interval($t0) * 1000), root => _true($self->is_root),
        sections => \%s, missing => $self->{missing},
        cache => { file => $self->cache_file, used => [ sort keys %{ $self->{cache_used} } ], written => _true($self->{cache_written}), ttl_seconds => CACHE_TTL },
    };
}

# ---- os ----------------------------------------------------------------------------------------------------

sub section_os ($self) {
    my %r;
    my $rel = eval { slurp($self->_p('/etc/os-release')) } // '';
    my %os = map { /^([A-Z_]+)=("?)(.*)\2\s*$/ ? ($1 => $3) : () } split /\n/, $rel;
    $r{release} = { name => $os{PRETTY_NAME} // $os{NAME}, id => $os{ID}, version => $os{VERSION_ID} };
    $r{kernel} = (eval { slurp($self->proc . '/sys/kernel/osrelease') } // '') =~ s/\s+//gr || undef;
    $r{boot_id} = (eval { slurp($self->proc . '/sys/kernel/random/boot_id') } // '') =~ s/\s+//gr || undef;
    $r{uptime_seconds} = (eval { slurp($self->proc . '/uptime') } // '') =~ /^(\d+)/ ? $1 + 0 : undef;
    $r{container} = Hearth::Util::in_container();
    my $rr = -e $self->_p('/run/reboot-required');
    my %seen;
    $r{reboot_required} = { required => _true($rr), packages => $rr ? [ grep { length && !$seen{$_}++ } split /\n/, (eval { slurp($self->_p('/run/reboot-required.pkgs')) } // '') ] : [] };
    my @st = stat $self->_p('/var/lib/apt/periodic/unattended-upgrades-stamp');
    $r{unattended_upgrades} = { installed => _true(-e $self->_p('/usr/bin/unattended-upgrade')), last_run => iso(@st ? $st[9] : undef), last_run_age_seconds => (@st ? $self->now - $st[9] : undef) };
    $r{timezone} = (eval { slurp($self->_p('/etc/timezone')) } // '') =~ s/\s+//gr || undef;
    return \%r;
}

# ---- packages -----------------------------------------------------------------------------------------------

sub section_packages ($self) {
    my %r;
    my ($rc, $out, $err) = $self->run('dpkg-query', '-W', '-f=${Package}\t${Version}\t${db:Status-Status}\n');
    die "dpkg-query failed: " . errmsg($err || "exit $rc") . "\n" unless $rc == 0;
    my @pk = map { [ split /\t/ ] } grep { /\S/ } split /\n/, $out // '';
    my @inst = grep { ($_->[2] // '') eq 'installed' } @pk;
    my %ver = map { $_->[0] => $_->[1] } @inst;
    $r{count} = scalar @inst;
    $r{set_sha256} = sha256_hex(join "\n", map { "$_->[0] $_->[1]" } sort { $a->[0] cmp $b->[0] } @inst);
    $r{hearthd} = $ver{hearthd};
    $r{not_fully_installed} = [ map { { name => $_->[0], status => $_->[2] } } grep { ($_->[2] // '') !~ /^(?:installed|config-files|not-installed)$/ } @pk ];
    ($rc, $out) = $self->run('apt-mark', 'showhold');
    $r{held} = $rc == 0 ? [ sort grep { /\S/ } split /\n/, $out // '' ] : $self->miss('packages.held', 'apt-mark showhold failed');
    if ($self->is_root) {
        my $su = eval { $self->{cli}->node->security_updates(now => $self->now) };
        $r{security_updates} = $su ? { count => $su->{count} + 0, packages => $su->{packages} // [], checked => iso($su->{checked}) } : $self->miss('packages.security_updates', 'apt-get -s upgrade could not say');
    }
    else { $self->miss('packages.security_updates', 'needs root (the hourly count is kept beside the state file)') }
    $r{origins} = $self->cached('origins', sub { $self->apt_origins(\%ver) });
    $r{verify}  = $self->cached('verify',  sub { $self->dpkg_verify(\%ver) });
    return \%r;
}

# one `apt-cache policy` pass over every installed package: the ones whose installed version no configured source offers
# (installed from a .deb by hand, or left behind by a source that is gone) -- { foreign: [ { name, version } ], sources: [...], checked_packages }
sub apt_origins ($self, $ver) {
    my ($rc, $out, $err) = $self->run('apt-cache', 'policy');
    my @sources = $rc == 0 ? map { s/^\s*\d+\s+//r } grep { /^\s*\d+\s+\S+:\/\/|^\s*\d+\s+(?:cdrom|file):/ } split /\n/, $out // '' : ();
    my %src; @sources = grep { !$src{$_}++ } @sources;
    my @names = sort keys %$ver;
    return { foreign => [], sources => \@sources, checked_packages => 0, error => 'apt-cache policy failed: ' . errmsg($err || "exit $rc") } unless $rc == 0;
    ($rc, $out, $err) = $self->run('apt-cache', 'policy', @names);
    return { foreign => [], sources => \@sources, checked_packages => 0, error => 'apt-cache policy <packages> failed: ' . errmsg($err || "exit $rc") } unless $rc == 0;
    my (@foreign, $pkg, $installed, $in_installed, $has_source, $saw, $checked);
    my $close = sub { push @foreign, { name => $pkg, version => $installed } if defined $pkg && defined $installed && $installed ne '(none)' && $saw && !$has_source };
    for my $l (split /\n/, $out // '') {
        if ($l =~ /^(\S+):$/) { $close->(); ($pkg, $installed, $in_installed, $has_source, $saw) = ($1, undef, 0, 0, 0); $checked++; next }
        if ($l =~ /^\s+Installed:\s+(\S+)/) { $installed = $1; next }
        if ($l =~ /^ (?:\*\*\*| {3}) (\S+) \d+$/) { $in_installed = defined $installed && $1 eq $installed ? 1 : 0; $saw = 1 if $in_installed; next }   # a version line: "*** 1.2-3 500" is the installed one
        if ($in_installed && $l =~ /^\s+\d+\s+(\S+)/) { $has_source = 1 if $1 ne '/var/lib/dpkg/status'; next }
    }
    $close->();
    return { foreign => \@foreign, sources => \@sources, checked_packages => $checked // 0 };
}

# dpkg -V over the security set, libpam-*, and the enabled features' packages (those installed): the files that differ from
# what their package shipped -- { packages: [...], changed: [ { path, flags, conffile } ], missing_files: [...] }
sub verify_set ($self, $ver) {
    my %set = map { $_ => 1 } VERIFY_SET, grep { /^libpam-/ } keys %$ver;
    my $cli = $self->{cli};
    if ($cli) {
        for my $n (eval { $cli->config->enabled_features }) {
            next unless eval { $cli->features->exists($n) };
            $set{$_} = 1 for eval { $cli->features->packages_for($n, $cli->config->feature($n)) };
        }
    }
    return sort grep { $ver->{$_} } keys %set;
}
# the files Hearth itself writes over a package's own (its features configure the packages they drive), and the one the
# container host rewrites when a container starts: a change dpkg -V reports there has a reason; anything else is unexplained
our %KNOWN_WRITES = (
    '/etc/nftables.conf'                                       => 'written by the firewall feature',
    '/etc/opendkim.conf'                                       => 'written by the mail feature',
    '/etc/postfix/main.cf'                                     => 'written by the mail feature',
    '/etc/postfix/master.cf'                                   => 'written by the mail feature',
    '/etc/radicale/config'                                     => 'written by the calendar feature',
    '/etc/roundcube/config.inc.php'                            => 'written by the webmail feature',
    '/etc/roundcube/plugins/password/config.inc.php'           => 'written by the webmail feature',
    '/usr/share/roundcube/program/lib/Roundcube/bootstrap.php' => 'patched by the webmail feature (the suite sign-in)',
    '/usr/lib/systemd/system/container-getty@.service'         => 'rewritten by the container host when the container starts',
    '/lib/systemd/system/container-getty@.service'             => 'rewritten by the container host when the container starts',
);
sub dpkg_verify ($self, $ver) {
    my @set = $self->verify_set($ver);
    return { packages => [], changed => [], unexplained => [], missing_files => [] } unless @set;
    my ($rc, $out, $err) = $self->run('dpkg', '-V', @set);
    return { packages => \@set, changed => [], missing_files => [], error => 'dpkg -V failed: ' . errmsg($err || "exit $rc") } unless $rc == 0 || $rc == 1;
    my (@changed, @missing);
    for my $l (split /\n/, $out // '') {
        if ($l =~ /^missing\s+(?:(c)\s+)?(\/\S.*)$/) { push @missing, { path => $2, conffile => _true($1) }; next }
        if ($l =~ /^([?.a-zA-Z0-9]{9})\s(.)\s(\/.*)$/) { push @changed, { path => $3, flags => $1, conffile => _true($2 eq 'c'), why => $KNOWN_WRITES{$3} }; next }
    }
    my @unexplained = grep { !defined $_->{why} } @changed;
    return { packages => \@set, changed => \@changed, changed_count => scalar @changed, unexplained => \@unexplained, unexplained_count => scalar @unexplained, missing_files => \@missing };
}

# ---- users ---------------------------------------------------------------------------------------------------

sub section_users ($self) {
    my %r;
    my $pw = $self->_pw;
    my @users = @{ $pw->{users} };
    die "cannot read /etc/passwd\n" unless @users;
    $r{count} = scalar @users;
    $r{with_shell} = [ map { { name => $_->{name}, uid => $_->{uid}, home => $_->{home}, shell => $_->{shell} } } grep { $_->{shell} !~ m{/(?:nologin|false|sync|halt|shutdown)$} } @users ];
    $r{uid0} = [ map { $_->{name} } grep { $_->{uid} == 0 } @users ];
    # shadow: who has a password at all (a hash), who could sign in with none (an empty field); never the hashes
    if (my $sh = eval { slurp($self->_p('/etc/shadow')) }) {
        my (@set, @empty, @locked);
        for my $l (grep { /\S/ } split /\n/, $sh) {
            my ($name, $hash) = split /:/, $l;
            next unless defined $hash;
            if ($hash eq '') { push @empty, $name } elsif ($hash =~ /^\$/) { push @set, $name } else { push @locked, $name }
        }
        $r{password_set} = \@set; $r{password_empty} = \@empty; $r{password_locked_count} = scalar @locked;
    }
    else { $self->miss('users.shadow', $self->is_root ? 'cannot read /etc/shadow' : 'needs root') }
    # the sudo groups: the members named in /etc/group, and the accounts whose primary group it is
    my $gr = $self->_gr;
    my %sudo;
    for my $g (SUDO_GROUPS) {
        next unless exists $gr->{members}{$g};
        my %m = map { $_ => 1 } @{ $gr->{members}{$g} }, map { $_->{name} } grep { $_->{gid} == $gr->{gid_of}{$g} } @users;
        $sudo{$g} = [ sort keys %m ];
    }
    $r{sudo_members} = \%sudo;
    # sudoers: hashed and stat'ed, never quoted
    my @sudoers = ($self->_p('/etc/sudoers'), sort glob($self->_p('/etc/sudoers.d') . '/*'));
    $r{sudoers} = [ map { my $f = $self->file_facts($_, lines => 1, what => 'users.sudoers'); $f ? +{ path => $self->_unp($_), %$f } : () } grep { -e } @sudoers ];
    # every account's authorized_keys: the file's mode and owner, each key's type, size, fingerprint and comment
    my @keys;
    my %home_seen;
    for my $u (@users) {
        my $home = $u->{home} // next;
        next unless length $home && $home ne '/' && $home !~ m{^/(?:nonexistent|dev|proc|run|bin|sbin|usr/sbin|usr/bin)(?:/|$)};
        next if $home_seen{$home}++;
        for my $name (qw(authorized_keys authorized_keys2)) {
            my $p = $self->_p("$home/.ssh/$name");
            next unless -e $p;
            my $f = $self->file_facts($p, lines => 1, no_hash => 1, what => 'users.authorized_keys');
            my $e = { user => $u->{name}, path => "$home/.ssh/$name", mode => $f->{mode}, owner => $f->{owner}, size => $f->{size}, keys => [] };
            my ($rc, $out, $err) = $self->run('ssh-keygen', '-lf', $p);
            if ($rc == 0) {
                for my $l (split /\n/, $out // '') {
                    next unless $l =~ /^(\d+) (\S+) (.*?) ?\((\S+)\)\s*$/;
                    push @{ $e->{keys} }, { bits => $1 + 0, fingerprint => $2, comment => $3, type => $4 };
                }
            }
            else { $e->{error} = 'ssh-keygen could not read it' . ($self->is_root ? '' : ' (needs root)'); $self->miss('users.authorized_keys', "$home/.ssh/$name: " . errmsg($err || "ssh-keygen exit $rc")) }
            push @keys, $e;
        }
    }
    $r{authorized_keys} = \@keys;
    $r{key_count} = 0; $r{key_count} += scalar @{ $_->{keys} } for @keys;
    # sshd as it runs (sshd -T: the effective settings, root only): the few that decide who gets in
    if ($self->is_root && -x $self->_p('/usr/sbin/sshd')) {
        my ($rc, $out) = $self->run('sshd', '-T');
        if ($rc == 0) {
            my %want = map { $_ => 1 } qw(port permitrootlogin passwordauthentication pubkeyauthentication kbdinteractiveauthentication permitemptypasswords allowusers allowgroups denyusers authenticationmethods x11forwarding allowtcpforwarding);
            my %s;
            for my $l (split /\n/, $out // '') { my ($k, $v) = split ' ', $l, 2; next unless defined $k && $want{ lc $k }; push @{ $s{ lc $k } }, $v // '' }
            $r{sshd} = { map { $_ => (@{ $s{$_} } == 1 ? $s{$_}[0] : $s{$_}) } keys %s };
        }
        else { $self->miss('users.sshd', 'sshd -T failed') }
    }
    $r{sshd_config} = $self->file_facts($self->_p('/etc/ssh/sshd_config'), what => 'users.sshd_config') if -e $self->_p('/etc/ssh/sshd_config');
    return \%r;
}

# ---- persistence ---------------------------------------------------------------------------------------------

# one `dpkg -S` over many paths: { path => [ packages ] }; a path no package owns is absent. Paths with glob characters are
# left out (dpkg -S treats its arguments as patterns; a backslash is doubled so it stands for itself). A merged-/usr system
# has two spellings of a path under /usr/{bin,sbin,lib,lib64,libexec}, and dpkg knows the one the package was built with:
# both are asked, the answer stands for the path as given.
sub dpkg_owners ($self, @paths) {
    my %own;
    my (%alias_of, @ask);
    for my $p (grep { !/[*?\[]/ } @paths) {
        push @ask, $p;
        my $alias = $p =~ m{^/usr(/(?:bin|sbin|lib|lib64|libexec)/.+)$} ? $1 : $p =~ m{^(/(?:bin|sbin|lib|lib64|libexec)/.+)$} ? "/usr$1" : undef;
        if (defined $alias) { $alias_of{$alias} = $p; push @ask, $alias }
    }
    return \%own unless @ask;
    while (my @batch = splice @ask, 0, 400) {
        my ($rc, $out) = $self->run('dpkg', '-S', map { s/\\/\\\\/gr } @batch);
        for my $l (split /\n/, $out // '') {
            next if $l =~ /^diversion by /;
            my ($pk, $p) = $l =~ /^(.+?): (\/.*)$/ or next;
            $own{$p} = [ sort map { s/^\s+|\s+$//gr =~ s/:\S+$//r } split /,/, $pk ];    # "pkg:amd64, other: /path"
        }
    }
    $own{ $alias_of{$_} } //= $own{$_} for grep { $own{$_} } keys %alias_of;
    return \%own;
}
sub _is_hearths ($self, $path) {
    my $p = $self->_unp($path);
    return 1 if $p =~ m{/hearth\.target\.wants/};
    return 1 if $p =~ m{\.d/hearth(?:-(?:metrics|cluster|drive|edge|root|schedule|storage|backupserver))?\.conf$};   # the drop-ins hearth apply writes (Hearth::Systemd, the modules)
    return 1 if $p =~ m{/hearth-(?:job|verb|cert-pull)-[0-9a-z-]+\.service(?:\.d/.*)?$};
    return 1 if $p =~ m{/hearth-monitor\.timer\.d/interval\.conf$};                              # the monitor's interval (Hearth::Monitor)
    return 0;
}
sub section_persistence ($self) {
    my %r;
    my $lib_is_link = -l $self->_p('/lib');
    my @unit_dirs = grep { -d } map { $self->_p($_) } '/etc/systemd/system', '/usr/lib/systemd/system', ($lib_is_link ? () : '/lib/systemd/system'), '/usr/local/lib/systemd/system', '/run/systemd/system';
    my (@files, @links);
    for my $dir (@unit_dirs) {
        for my $e (sort glob("$dir/*")) {
            if (-l $e) { push @links, $e }
            elsif (-f $e) { push @files, $e }
            elsif (-d $e && $e =~ /\.(?:d|wants|requires)$/) {
                for my $f (sort glob("$e/*")) { if (-l $f) { push @links, $f } elsif (-f $f) { push @files, $f } }
            }
        }
    }
    my @cron_files = grep { -f } ($self->_p('/etc/crontab'), $self->_p('/etc/anacrontab'), map { sort glob($self->_p($_) . '/*') } qw(/etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly));
    my @profile = grep { -f } sort glob($self->_p('/etc/profile.d') . '/*');
    my $own = $self->dpkg_owners(map { $self->_unp($_) } @files, @cron_files, @profile);
    # a unit file or drop-in no package owns and Hearth did not write: foreign
    my (@foreign, $hearth, $owned);
    for my $f (@files) {
        my $p = $self->_unp($f);
        if ($own->{$p}) { $owned++; next }
        if ($self->_is_hearths($f)) { $hearth++; next }
        my $ff = $self->file_facts($f, what => 'persistence.units');
        push @foreign, { path => $p, %$ff, enabled_by => [] };
    }
    # a symlink in a .wants/.requires directory enables its target: noted on the foreign target, or foreign itself when the
    # target is a file no package owns (a link to a unit kept elsewhere on the disk)
    my %by_path = map { $_->{path} => $_ } @foreign;
    for my $l (@links) {
        next if $self->_is_hearths($l);
        my $p = $self->_unp($l);
        my $t = readlink $l // next;
        next if $t eq '/dev/null';                                            # a mask
        my $abs = $t =~ m{^/} ? $t : ($p =~ s{/[^/]+$}{}r) . "/$t";
        1 while $abs =~ s{/[^/]+/\.\./}{/};
        if (my $e = $by_path{$abs}) { push @{ $e->{enabled_by} }, $p; next }   # enables a foreign unit: noted on it
        next if $own->{$abs} || !-f $self->_p($abs);                            # a packaged unit, or a dangling link
        next if $abs =~ m{^/(?:usr/)?lib/systemd/system/};                     # a unit of the OS, whichever spelling of the path
        my $ff = $self->file_facts($self->_p($abs), what => 'persistence.units');
        push @foreign, { path => $abs, %$ff, enabled_by => [$p] };
        $by_path{$abs} = $foreign[-1];
    }
    # what systemd says of the foreign units: enabled? active? (one call)
    my @names = map { ($_->{path} =~ m{([^/]+\.(?:service|timer|socket|path|mount|automount|target))$})[0] // () } grep { $_->{path} !~ /\.d\/[^\/]+\.conf$/ } @foreign;
    if (@names) {
        my ($rc, $out) = $self->run('systemctl', '--no-ask-password', 'show', '-p', 'Id,UnitFileState,ActiveState,SubState', '--', @names);
        my %st;
        for my $block (split /\n\n/, $out // '') {
            my %p = map { /^([^=]+)=(.*)$/ ? ($1, $2) : () } split /\n/, $block;
            $st{ $p{Id} } = \%p if defined $p{Id};
        }
        for my $e (@foreign) {
            my ($n) = $e->{path} =~ m{([^/]+)$};
            my $p = $st{$n} or next;
            $e->{unit_state} = $p->{UnitFileState}; $e->{active} = $p->{ActiveState} . ($p->{SubState} ? " ($p->{SubState})" : '');
        }
    }
    $r{units} = { files => scalar @files, owned => $owned // 0, hearth => $hearth // 0, foreign => _cap(\@foreign), foreign_count => scalar @foreign };
    # the transient units of the moment: Hearth's jobs and verbs, and anything else
    my @transient = map { ($_ =~ m{([^/]+)$})[0] } grep { /\.(?:service|timer|scope)$/ } glob($self->_p('/run/systemd/transient') . '/*');
    $r{transient} = { count => scalar @transient, hearth => scalar(grep { /^hearth-(?:job|verb|cert-pull)-/ } @transient), other => [ grep { !/^hearth-(?:job|verb|cert-pull)-/ && !/^(?:session-\d+|user|run-|init)/ } @transient ] };
    # timers active now (names; a foreign one is flagged above through its file)
    my ($rc, $out) = $self->run('systemctl', '--no-ask-password', 'list-units', '--type=timer', '--all', '--no-legend', '--plain', '--no-pager');
    $r{timers} = $rc == 0 ? { active => [ sort map { (split ' ', $_)[0] } grep { /\sactive\s/ } split /\n/, $out // '' ] } : $self->miss('persistence.timers', 'systemctl list-units failed');
    # cron: the system's files (owned or not), the users' crontabs (hashed), at jobs
    $r{cron} = { files => [ map { my $p = $self->_unp($_); my $ff = $self->file_facts($_, lines => 1, what => 'persistence.cron'); +{ path => $p, %$ff, package => ($own->{$p} // [])->[0] } } @cron_files ] };
    $r{cron}{foreign} = [ map { $_->{path} } grep { !defined $_->{package} } @{ $r{cron}{files} } ];
    my $spool = $self->_p('/var/spool/cron/crontabs');
    if (-d $spool) {
        if (opendir my $dh, $spool) {
            my @c = sort grep { !/^\./ && -f "$spool/$_" } readdir $dh;
            closedir $dh;
            $r{cron}{user_crontabs} = [ map { my $ff = $self->file_facts("$spool/$_", lines => 1, what => 'persistence.cron'); +{ user => $_, %$ff } } @c ];
        }
        else { $self->miss('persistence.cron', 'cannot list /var/spool/cron/crontabs' . ($self->is_root ? '' : ' (needs root)')) }
    }
    else { $r{cron}{user_crontabs} = [] }
    if (-x $self->_p('/usr/bin/atq')) { my ($rc, $out) = $self->run('atq'); $r{at_jobs} = $rc == 0 ? scalar(grep { /\S/ } split /\n/, $out // '') : undef }
    # the classic places
    $r{rc_local} = -e $self->_p('/etc/rc.local') ? { present => JSON::PP::true, %{ $self->file_facts($self->_p('/etc/rc.local'), lines => 1, what => 'persistence.rc_local') // {} }, executable => _true(-x $self->_p('/etc/rc.local')) } : { present => JSON::PP::false };
    $r{ld_so_preload} = -e $self->_p('/etc/ld.so.preload') ? { present => JSON::PP::true, %{ $self->file_facts($self->_p('/etc/ld.so.preload'), lines => 1, what => 'persistence.ld_so_preload') // {} } } : { present => JSON::PP::false };
    $r{profile_d} = { files => scalar @profile, foreign => [ map { my $p = $self->_unp($_); my $ff = $self->file_facts($_, what => 'persistence.profile_d'); +{ path => $p, %$ff } } grep { !$own->{ $self->_unp($_) } } @profile ] };
    $r{environment} = $self->file_facts($self->_p('/etc/environment'), what => 'persistence.environment') if -e $self->_p('/etc/environment');
    # the kernel modules loaded: the set, hashed, and how many
    my @mods = sort map { (split ' ', $_)[0] } grep { /\S/ } split /\n/, (eval { slurp($self->proc . '/modules') } // '');
    $r{kernel_modules} = { count => scalar @mods, set_sha256 => sha256_hex(join "\n", @mods) };
    return \%r;
}

# ---- network ---------------------------------------------------------------------------------------------------

# the firewall module: the feature's own when enabled, else one built on this config (all_ports reads the enabled features anyway)
sub firewall ($self) {
    return $self->{firewall} if $self->{firewall};
    my $cli = $self->{cli} or return undef;
    return $self->{firewall} = eval { $cli->module_if_any('firewall') } // eval { require Hearth::Firewall; Hearth::Firewall->new(cli => $cli, name => 'firewall', config => $cli->config, fcfg => $cli->config->feature('firewall')) };
}
# the ports the node is meant to answer on: { "port/proto" => why }, ranges as [lo, hi, proto, why]
sub expected_ports ($self) {
    my (%exp, @ranges);
    my $add = sub ($port, $proto, $why) {
        return unless defined $port;
        if ("$port" =~ /^(\d+)-(\d+)$/) { push @ranges, [ $1 + 0, $2 + 0, $proto, $why ]; return }
        return unless "$port" =~ /^\d+$/;
        $exp{"$port/$proto"} //= $why;
    };
    if (my $fw = $self->firewall) { for my $p (eval { $fw->all_ports }) { $add->($p->{port}, lc($p->{proto} // 'tcp'), 'firewall: ' . ($p->{feature} // 'open')) } }
    my $cli = $self->{cli};
    if ($cli) {
        for my $n (eval { $cli->config->enabled_features }) {
            next unless eval { $cli->features->exists($n) };
            my $m = eval { $cli->features->get($n) } or next;
            $add->($_, 'tcp', "manifest: $n") for @{ $m->{ports} // [] };
            $add->($_->{port}, 'tcp', "metrics: $n ($_->{job})") for grep { !$_->{via} && defined $_->{port} } eval { $cli->features->metrics_on ? $cli->features->metrics_jobs($n) : () };
            my $fcfg = $cli->config->feature($n);
            $add->($1, 'tcp', "listen: $n") if defined $fcfg->{listen} && !ref $fcfg->{listen} && $fcfg->{listen} =~ /:(\d+)(?:\/|$)/;
        }
    }
    $add->(22, 'tcp', 'ssh');
    return (\%exp, \@ranges);
}
# the packages whose daemons may listen on the loopback without a manifest port: the enabled features' and the OS's own
sub allowed_packages ($self) {
    my %a = map { $_ => 1 } BASE_PACKAGES;
    my $cli = $self->{cli} or return \%a;
    for my $n (eval { $cli->config->enabled_features }) {
        next unless eval { $cli->features->exists($n) };
        $a{$_} = 1 for eval { $cli->features->packages_for($n, $cli->config->feature($n)) };
    }
    return \%a;
}
# the units the enabled features manage (manifest units, the module's, the exporters'): { unit => feature }
sub feature_units ($self) {
    return $self->{feature_units} if $self->{feature_units};
    my %u;
    my $cli = $self->{cli} or return $self->{feature_units} = \%u;
    for my $n (eval { $cli->config->enabled_features }) {
        next unless eval { $cli->features->exists($n) };
        my ($units) = eval { $cli->features->units_for($n, $cli->config->feature($n), $cli->module_if_any($n)) } or next;
        $u{$_} //= $n for @$units;
    }
    return $self->{feature_units} = \%u;
}
# the systemd unit a process runs in, from its cgroup (0::/system.slice/radicale.service), or undef
sub unit_of_pid ($self, $pid) {
    my $c = eval { slurp($self->proc . "/$pid/cgroup") } // return undef;
    return $c =~ m{/([^/\s]+\.(?:service|scope))\s*$}m ? $1 : undef;
}
sub _split_addr ($s) { my ($a, $p) = $s =~ /^(.*):(\S+)$/ or return (undef, undef); $a =~ s/^\[|\]$//g; return ($a, $p) }
sub _is_loopback ($a) { return ($a // '') =~ /^(?:127\.|::1$|\[::1\]|localhost$)/ ? 1 : 0 }
sub _is_linklocal ($a) { return ($a // '') =~ /^(?:169\.254\.|fe80:)/i ? 1 : 0 }
sub _v4mapped ($a) { return defined $a && $a =~ /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i ? $1 : $a }   # a dual-stack socket shows IPv4 peers as ::ffff:a.b.c.d
# the process part of an ss line: users:(("sshd",pid=1,fd=3),("sshd",pid=2,fd=3)) -> every (name, pid)
sub _ss_users ($rest) { my @u; while (($rest // '') =~ /\("([^"]*)",pid=(\d+)/g) { push @u, [ $1, $2 + 0 ] } return @u }
# the socket's owner among them: a daemon's child that inherited the socket (apt-cache under hearth status, systemd-run)
# shows as a user of it too -- a process whose unit is a service of its own wins, the oldest (lowest pid) among those
sub _ss_owner ($self, $rest) {
    my @u = _ss_users($rest) or return (undef, undef);
    my @svc = grep { my $un = $self->unit_of_pid($_->[1]) // ''; $un =~ /\.service$/ && $un !~ /^hearth-(?:verb|job)-/ } @u;
    my ($pick) = sort { $a->[1] <=> $b->[1] } (@svc ? @svc : @u);
    return @$pick;
}
# the ruleset's structure: set elements (bad-ips's bans come and go) and counters (every packet) left out, so the hash
# says whether the RULES changed
sub _nft_structure ($text) { my $t = $text; $t =~ s/elements\s*=\s*\{[^}]*\}/elements = { ... }/gs; $t =~ s/counter packets \d+ bytes \d+/counter/g; return $t }

sub section_network ($self) {
    my %r;
    # what listens
    my ($rc, $out, $err) = $self->run('ss', '-H', '-tulnp');
    die "ss -tulnp failed: " . errmsg($err || "exit $rc") . "\n" unless $rc == 0;
    my (@listen, %pids);
    for my $l (split /\n/, $out // '') {
        my ($proto, $state, $local, $rest) = $l =~ /^(tcp|udp)\s+(\S+)\s+\d+\s+\d+\s+(\S+)\s+\S+\s*(.*)$/ or next;
        next if $proto eq 'tcp' && $state ne 'LISTEN';
        my ($addr, $port) = _split_addr($local);
        next unless defined $port && $port =~ /^\d+$/;
        my ($name, $pid) = $self->_ss_owner($rest);
        $pids{$pid} = 1 if $pid;
        push @listen, { proto => $proto, address => $addr, port => $port + 0, process => $name, pid => $pid };
    }
    # each pid's binary, and one dpkg -S over them
    my %exe;
    for my $pid (keys %pids) { my $e = readlink($self->proc . "/$pid/exe") // next; $e =~ s/ \(deleted\)$//; $exe{$pid} = $e }
    my %exe_uniq = map { $_ => 1 } values %exe;
    my $own = %exe_uniq ? $self->dpkg_owners(sort keys %exe_uniq) : {};
    $self->miss('network.processes', 'the processes behind the sockets could not be read (needs root)') if %pids && !%exe && !$self->is_root;
    my ($exp, $ranges) = $self->expected_ports;
    my $allowed = $self->allowed_packages;
    my $funits = $self->feature_units;
    for my $s (@listen) {
        $s->{exe} = $exe{ $s->{pid} // 0 };
        $s->{package} = defined $s->{exe} ? ($own->{ $s->{exe} } // [])->[0] : undef;
        $s->{unit} = $s->{pid} ? $self->unit_of_pid($s->{pid}) : undef;
        my $key = "$s->{port}/$s->{proto}";
        my $why = $exp->{$key};
        $why //= $_->[3] for grep { $_->[2] eq $s->{proto} && $s->{port} >= $_->[0] && $s->{port} <= $_->[1] } @$ranges;
        $why //= 'base system' if defined $s->{package} && grep { $_ eq $s->{package} } BASE_PACKAGES;
        $why //= "loopback daemon of $s->{package}" if _is_loopback($s->{address}) && defined $s->{package} && $allowed->{ $s->{package} };
        $why //= "unit of $funits->{ $s->{unit} }: $s->{unit}" if _is_loopback($s->{address}) && defined $s->{unit} && $funits->{ $s->{unit} };   # a daemon under an interpreter (radicale under python): its unit says whose it is
        $s->{expected} = _true(defined $why);
        $s->{why} = $why;
    }
    @listen = sort { $a->{port} <=> $b->{port} || $a->{proto} cmp $b->{proto} || ($a->{address} // '') cmp ($b->{address} // '') } @listen;
    $r{listening} = \@listen;
    $r{unexpected} = [ grep { !$_->{expected} } @listen ];
    # established connections to addresses outside the suite's planes: a connection that arrived at one of this node's
    # listening ports is inbound (a client of nginx, the metrics node scraping an exporter) -- only the ones this node
    # opened count, and of those only the ones that leave the suite
    ($rc, $out) = $self->run('ss', '-H', '-tnp', 'state', 'established');
    my (%out_tally, %out_meta, $total, $inside, $inbound);
    my %inside = $self->inside_addresses;
    my @prefixes = $self->own_prefixes;
    my %listen_tcp = map { $_->{port} => 1 } grep { $_->{proto} eq 'tcp' } @listen;
    if ($rc == 0) {
        for my $l (split /\n/, $out // '') {
            my ($local, $peer, $rest) = $l =~ /^\s*(?:tcp\s+\S+\s+)?\d+\s+\d+\s+(\S+)\s+(\S+)\s*(.*)$/ or next;
            my ($la, $lp) = _split_addr($local); my ($pa, $pp) = _split_addr($peer);
            next unless defined $pa;
            $pa = _v4mapped($pa);
            $total++;
            if (defined $lp && $listen_tcp{$lp}) { $inbound++; next }
            if (_is_loopback($pa) || _is_linklocal($pa) || $inside{$pa} || _in_prefixes($pa, \@prefixes)) { $inside++; next }
            my ($name, $pid) = $self->_ss_owner($rest);
            my $k = join "\t", $pa, $pp // '?', $name // '?';
            $out_tally{$k}++;
            $out_meta{$k} //= { peer => $pa, port => ($pp // '?') =~ /^\d+$/ ? $pp + 0 : $pp, process => $name, pid => $pid };
        }
        $r{outbound} = { connections => $total // 0, inbound => $inbound // 0, inside => $inside // 0, outside => _cap([ map { { %{ $out_meta{$_} }, count => $out_tally{$_} } } sort { $out_tally{$b} <=> $out_tally{$a} || $a cmp $b } keys %out_tally ]) };
    }
    else { $self->miss('network.outbound', 'ss state established failed') }
    # the firewall: nft's ruleset hashed, its tables, the ones that are not Hearth's; the feature's own drift notes
    my $fw_on = eval { $self->{cli}->config->is_enabled('firewall') } ? 1 : 0;
    my %nft = (firewall_feature => _true($fw_on));
    if ($self->is_root && -x $self->_p('/usr/sbin/nft')) {
        ($rc, $out) = $self->run('nft', 'list', 'ruleset');
        if ($rc == 0) {
            my @tables = $out =~ /^table\s+(\S+\s+\S+)\s*\{/mg;
            $nft{ruleset_sha256} = sha256_hex(_nft_structure($out // ''));   # the rules, not the bans or the counters
            $nft{tables} = \@tables;
            $nft{foreign_tables} = [ grep { my $t = $_; !grep { $t eq $_ } ('inet hearth', 'inet badips') } @tables ];
            require Hearth::Firewall;
            $nft{note} = (Hearth::Firewall::foreign_ruleset_note($out))[0] unless $fw_on;
        }
        else { $self->miss('network.nft', 'nft list ruleset failed') }
    }
    elsif (!$self->is_root) { $self->miss('network.nft', 'needs root') }
    if ($fw_on && (my $fw = $self->firewall)) {
        my $c = eval { $fw->check } // { problems => [ 'the firewall module could not check: ' . errmsg($@) ], notes => [] };
        $nft{drift} = [ @{ $c->{problems} // [] }, grep { /changed with the config|not loaded/ } @{ $c->{notes} // [] } ];
    }
    $r{nft} = \%nft;
    # names and routes
    $r{hosts} = $self->file_facts($self->_p('/etc/hosts'), lines => 1, what => 'network.hosts');
    my $resolv = eval { slurp($self->_p('/etc/resolv.conf')) };
    $r{resolv} = defined $resolv ? { sha256 => sha256_hex($resolv), nameservers => [ $resolv =~ /^nameserver\s+(\S+)/mg ], search => [ map { split ' ' } $resolv =~ /^search\s+(.*)$/mg ] } : undef;
    ($rc, $out) = $self->run('ip', '-4', 'route', 'show');
    $r{routes} = $rc == 0 ? [ grep { /\S/ } split /\n/, $out // '' ] : [];
    $r{interfaces} = [ $self->interfaces ];
    return \%r;
}
# this node's global IPv4 addresses with their prefixes (ip -4 -o addr show scope global)
sub interfaces ($self) {
    return @{ $self->{ifaces} } if $self->{ifaces};
    my ($rc, $out) = $self->run('ip', '-4', '-o', 'addr', 'show', 'scope', 'global');
    my @a;
    if ($rc == 0) {
        for my $l (split /\n/, $out // '') {
            my ($iface, $addr, $bits) = $l =~ m{^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)} or next;
            push @a, { iface => $iface, address => $addr, prefix => $bits + 0 };
        }
    }
    $self->{ifaces} = \@a;
    return @a;
}
sub own_prefixes ($self) { return map { [ $_->{address}, $_->{prefix} ] } $self->interfaces }
sub _ip_int ($ip) { my @o = split /\./, $ip; return @o == 4 ? (($o[0] << 24) | ($o[1] << 16) | ($o[2] << 8) | $o[3]) : undef }
sub _in_prefixes ($ip, $prefixes) {
    my $n = _ip_int($ip) // return 0;
    for my $p (@$prefixes) {
        my $base = _ip_int($p->[0]) // next;
        my $mask = $p->[1] >= 32 ? 0xFFFFFFFF : $p->[1] <= 0 ? 0 : (0xFFFFFFFF << (32 - $p->[1])) & 0xFFFFFFFF;
        return 1 if ($n & $mask) == ($base & $mask);
    }
    return 0;
}
# the addresses of the suite itself: fleet.nodes/edges/dns/metrics/ai, the database host, every feature's vip and mail_host
sub inside_addresses ($self) {
    my $cfg = eval { $self->config->load } // {};
    my %in;
    my $f = ref $cfg->{fleet} eq 'HASH' ? $cfg->{fleet} : {};
    for my $k (qw(nodes edges dns metrics ai)) {
        my $v = $f->{$k};
        $in{ $_ =~ s/^[^@]+@//r } = 1 for grep { defined && !ref && length } (ref $v eq 'ARRAY' ? @$v : ($v));
    }
    $in{ $cfg->{database}{host} } = 1 if ref $cfg->{database} eq 'HASH' && defined $cfg->{database}{host};
    if (ref $cfg->{features} eq 'HASH') {
        for my $fc (grep { ref $_ eq 'HASH' } values %{ $cfg->{features} }) {
            $in{ $fc->{vip} } = 1 if defined $fc->{vip} && !ref $fc->{vip};
            $in{ $fc->{mail_host} } = 1 if defined $fc->{mail_host} && !ref $fc->{mail_host} && Hearth::Util::valid_ipv4($fc->{mail_host});
            if (ref $fc->{cluster} eq 'HASH') { $in{ $fc->{cluster}{vip} } = 1 if defined $fc->{cluster}{vip}; $in{$_} = 1 for grep { defined && !ref } @{ $fc->{cluster}{members} // [] } }
        }
    }
    # the suite's own public addresses: the dns feature's public_ip where this node has it, and what <base_domain> and
    # login.<base_domain> resolve to -- a node reaches its own suite through the gateway (Dovecot's XOAUTH2 check asks
    # login.<base_domain>, which answers with the edges' public addresses), and that is inside, not outside
    if (ref $cfg->{features} eq 'HASH' && ref $cfg->{features}{dns} eq 'HASH' && defined(my $pi = $cfg->{features}{dns}{public_ip})) {
        $in{$_} = 1 for grep { defined && !ref && length } (ref $pi eq 'ARRAY' ? @$pi : ($pi));
    }
    if (my $bd = $cfg->{base_domain}) { $in{$_} = 1 for map { $self->resolve($_) } ($bd, "login.$bd") }
    delete $in{''};
    return %in;
}
# the IPv4 addresses a name resolves to (none when it does not resolve); tests inject a resolver
sub resolve ($self, $name) {
    return $self->{resolver}->($name) if $self->{resolver};
    my ($err, @res) = Socket::getaddrinfo($name, undef, { socktype => Socket::SOCK_STREAM(), family => Socket::AF_INET() });
    return () if $err;
    my %seen;
    return grep { !$seen{$_}++ } map { my ($e, $host) = Socket::getnameinfo($_->{addr}, Socket::NI_NUMERICHOST(), Socket::NIx_NOSERV()); $e ? () : $host } @res;
}

# ---- files ---------------------------------------------------------------------------------------------------------

# a find with -printf, rows split on tabs; rc 1 (some directory unreadable) is accepted and noted
sub _find ($self, $what, @args) {
    my ($rc, $out, $err) = $self->run('find', @args);
    $self->miss($what, 'find could not read everything' . ($self->is_root ? '' : ' (needs root)') . ': ' . (split /\n/, $err // '')[0] // '') if $rc != 0;
    return map { [ split /\t/ ] } grep { /\S/ } split /\n/, $out // '';
}
sub section_files ($self) {
    my %r;
    my $setuid = $self->cached('setuid', sub {
        # lost+found is pruned: on an unprivileged container the host's root owns it, so nothing inside can read it -- or hide in it
        my @rows = $self->_find('files.setuid', $self->_p('/') || '/', '-xdev', '(', '-type', 'd', '-name', 'lost+found', '-prune', ')', '-o', '-type', 'f', '(', '-perm', '-4000', '-o', '-perm', '-2000', ')', '-printf', '%p\t%m\t%u\t%g\t%s\n');
        my @e = map { { path => $self->_unp($_->[0]), mode => $_->[1], owner => $_->[2], group => $_->[3], size => $_->[4] + 0 } } @rows;
        my $own = $self->dpkg_owners(map { $_->{path} } @e);
        for my $e (@e) {
            $e->{package} = ($own->{ $e->{path} } // [])->[0];
            next if defined $e->{package};
            my $c = eval { slurp($self->_p($e->{path})) };
            $e->{sha256} = defined $c ? sha256_hex($c) : undef;
        }
        return { count => scalar @e, unowned => [ grep { !defined $_->{package} } @e ], entries => _cap([ map { { path => $_->{path}, mode => $_->{mode}, package => $_->{package} } } @e ]) };
    });
    $r{setuid} = $setuid;
    $r{world_writable} = $self->cached('world_writable', sub {
        my @dirs = grep { -d } map { $self->_p($_) } WW_DIRS;
        return { entries => [], count => 0 } unless @dirs;
        my @rows = $self->_find('files.world_writable', @dirs, '-xdev', '(', '-type', 'f', '-o', '-type', 'd', ')', '-perm', '-0002', '!', '(', '-type', 'd', '-perm', '-1000', ')', '-printf', '%p\t%m\t%u\t%y\n');
        my @e = map { { path => $self->_unp($_->[0]), mode => $_->[1], owner => $_->[2], type => ($_->[3] eq 'd' ? 'directory' : 'file') } } @rows;
        return { count => scalar @e, entries => _cap(\@e) };
    });
    # /etc/hearth: every name with its mode (secrets/ included: names, never bodies); a secret readable beyond root is loose
    my $hd = $self->_p('/etc/hearth');
    if (-d $hd) {
        my @rows = $self->_find('files.hearth_etc', $hd, '-printf', '%P\t%m\t%u\t%g\t%s\t%y\n');
        my @e = map { { path => $_->[0], mode => $_->[1], owner => $_->[2], group => $_->[3], size => $_->[4] + 0, type => ($_->[5] eq 'd' ? 'directory' : $_->[5] eq 'l' ? 'symlink' : 'file') } } grep { length $_->[0] } @rows;
        my @loose = map { $_->{path} } grep { $_->{type} eq 'file' && $_->{path} =~ m{^(?:secrets/|fleet/master\.key$|tls/.*/key$|tls/.*\.key$|ca/.*\.key$|dkim/.*\.private$)} && oct($_->{mode}) & 0007 } @e;
        $r{hearth_etc} = { count => scalar @e, entries => _cap([ sort { $a->{path} cmp $b->{path} } @e ], 400), loose_modes => \@loose };
    }
    # executables in the temp directories: a dropper's first home
    my @tmp = grep { -d } map { $self->_p($_) } TMP_DIRS;
    if (@tmp) {
        my @rows = $self->_find('files.temp_executables', @tmp, '-xdev', '-type', 'f', '-perm', '/0111', '-printf', '%p\t%m\t%u\t%s\n');
        $r{temp_executables} = _cap([ map { { path => $self->_unp($_->[0]), mode => $_->[1], owner => $_->[2], size => $_->[3] + 0 } } @rows ]);
    }
    # files under /etc newer than the last hearth apply (the stamp /run/hearth/applied)
    require Hearth::Apply;
    my $stamp = $self->_p(Hearth::Apply::applied_stamp());
    $stamp = Hearth::Apply::applied_stamp() if !-e $stamp && -e Hearth::Apply::applied_stamp();
    if (my @st = stat $stamp) {
        # /etc/hearth/tls is left out: certificates and bundles renew there by timer between applies (the outside probe watches them)
        my @rows = $self->_find('files.etc_changed', $self->_p('/etc'), '-xdev', '(', '-path', $self->_p('/etc/hearth/tls'), '-prune', ')', '-o', '-type', 'f', '-newer', $stamp, '-printf', '%p\t%m\t%u\n');
        $r{etc_changed_since_apply} = { since => iso($st[9]), count => scalar @rows, paths => _cap([ map { $self->_unp($_->[0]) } @rows ]) };
    }
    else { $r{etc_changed_since_apply} = { since => undef, count => 0, paths => [] } }
    return \%r;
}

# ---- access: the last day's journal ---------------------------------------------------------------------------------

# journal lines, plain text, bounded: ($lines_ref) or undef with a missing entry
sub journal ($self, $what, @match) {
    my ($rc, $out, $err) = $self->run('journalctl', '--no-pager', '-q', '-o', 'cat', '--since', $self->{journal_since} // '-24h', '-n', JOURNAL_LINES, @match);
    if ($rc != 0) { $self->miss($what, 'journalctl failed' . ($self->is_root ? '' : ' (needs root)') . ': ' . ((split /\n/, $err // '')[0] // "exit $rc")); return undef }
    return [ split /\n/, $out // '' ];
}
sub section_access ($self) {
    my %r;
    $r{window} = $self->{journal_since} // '-24h';
    # ssh: sshd's lines (and sshd-session's, the socket-activated instances)
    if (my $l = $self->journal('access.ssh', 'SYSLOG_IDENTIFIER=sshd', '+', 'SYSLOG_IDENTIFIER=sshd-session')) {
        my (%failed, %invalid, %accepted, %preauth, $failed_n, $accepted_n);
        for (@$l) {
            if (/Failed (?:password|publickey|keyboard-interactive\S*|none) for (?:invalid user )?\S+ from (\S+) port/) { $failed{$1}++; $failed_n++; next }
            if (/Invalid user (\S+) from (\S+)/) { $invalid{$1}++; next }
            if (/Accepted (\S+) for (\S+) from (\S+) port \d+ ssh2(?:: (\S+) (SHA256:\S+))?/) { $accepted{ join "\t", $2, $3, $1, $4 // '', $5 // '' }++; $accepted_n++; next }
            if (/Connection (?:closed|reset) by (?:invalid user \S+ |authenticating user \S+ )?(\S+) port \d+ \[preauth\]/) { $preauth{$1}++; next }
        }
        $r{ssh} = { lines => scalar @$l, failed => { total => $failed_n // 0, by_source => _top(\%failed) }, invalid_users => _top(\%invalid, 50),
                    accepted => { total => $accepted_n // 0, sessions => [ map { my @f = split /\t/, $_, 5; +{ user => $f[0], source => $f[1], method => $f[2], key_type => $f[3] || undef, fingerprint => $f[4] || undef, count => $accepted{$_} } } sort keys %accepted ] },
                    preauth_closed_by_source => _top(\%preauth) };
    }
    # last(1): the last 30 sessions as the wtmp has them -- where the tool exists (a release without it has the journal's ssh lines above)
    my ($rc, $out) = -x $self->_p('/usr/bin/last') ? $self->run('last', '-n', '30', '-w', '-i') : (127);
    if ($rc == 127) { $r{last} = { available => JSON::PP::false, why => 'last(1) is not installed' } }
    elsif ($rc == 0) {
        my @s;
        for my $line (grep { /\S/ && !/^wtmp begins/ } split /\n/, $out // '') {
            my ($user, $tty, $src, $rest) = $line =~ /^(\S+)\s+(\S+)\s+(\S+)\s+(.*)$/ or next;
            push @s, { user => $user, tty => $tty, source => $src, when => $rest =~ s/\s+/ /gr };
        }
        $r{last} = \@s;
    }
    else { $self->miss('access.last', 'last(1) failed') }
    # sudo: who ran what (the binary, never the arguments), and failed attempts
    if (my $l = $self->journal('access.sudo', '_COMM=sudo')) {
        my (%by_user, %bins, $fail);
        for (@$l) {
            if (/^\s*(\S+) :\s+(?:TTY=\S+ ; )?PWD=.*? ; USER=(\S+) ; (?:ENV=\S+ ; )?COMMAND=(\S+)/) { $by_user{$1}{count}++; $by_user{$1}{as}{$2}++; $bins{$3}++; next }   # sudo and sudo-rs (no TTY field, two spaces)
            if (/authentication failure|incorrect password attempt|NOT in sudoers|command not allowed/) { $fail++; next }
        }
        $r{sudo} = { by_user => { map { $_ => { count => $by_user{$_}{count}, as => $by_user{$_}{as} } } keys %by_user }, commands => _top(\%bins, 30), failures => $fail // 0 };
    }
    # the fleet listener: who asked what from where, and every refusal
    if (my $l = $self->journal('access.fleet', '-t', 'hearth-fleet')) {
        my (%asks, %refused, %paths);
        for (@$l) {
            if (/^key=(\S+) from=(\S+) (GET|POST) (\S+) (\S+)/) { $asks{"$1 from $2"}{total}++; $asks{"$1 from $2"}{paths}{"$3 $4"}++; $asks{"$1 from $2"}{results}{$5}++; next }
            if (/^from=(\S+) (GET|POST) (\S+) refused "([^"]*)"/) { $refused{ join "\t", $1, "$2 $3", $4 }++; next }
        }
        $r{fleet} = { lines => scalar @$l, asks => \%asks, refused => [ map { my @f = split /\t/, $_, 3; +{ from => $f[0], what => $f[1], why => $f[2], count => $refused{$_} } } sort keys %refused ] };
        my $seen_file = $ENV{HEARTH_FLEET_SEEN} // (($ENV{HEARTH_FLEET_STATE} // '/var/lib/hearth/fleet') . '/seen.json');
        $seen_file = $self->_p($seen_file) if -e $self->_p($seen_file);
        if (my $seen = -f $seen_file ? eval { JSON::PP->new->decode(slurp($seen_file)) } : undef) {
            $r{fleet}{masters_seen} = [ map { { label => $_->{label}, from => $_->{from}, at => iso($_->{at}) } } sort { ($b->{at} // 0) <=> ($a->{at} // 0) } grep { ref $_ eq 'HASH' } values %$seen ];
        }
    }
    # the MCP server's calls
    if (my $l = $self->journal('access.mcp', '-t', 'hearth-mcp')) {
        my (%tools, %clients, $errors);
        for (@$l) { $tools{$1}++ if /tools\/call (\S+)/; $clients{$1}++ if /client=(\S+)/; $errors++ if / error "/ }
        $r{mcp} = { calls => scalar(grep { /tools\/call/ } @$l), tools => _top(\%tools, 30), clients => _top(\%clients), errors => $errors // 0 };
    }
    # the login, API and webdav daemons: what they refused, by source (the lines the badips rules read)
    if (my $l = $self->journal('access.daemons', '-u', 'hearth-login.service', '-u', 'hearth-api.service', '-u', 'hearth-webdav.service')) {
        my (%failed, %throttled, %tokens, %sf, %webdav, %accounts, $refused_acct);
        for (@$l) {
            if (/webdav sign-in failed for \S+ from (\S+)$/) { $webdav{$1}++; next }     # before the plain one: its words contain it
            if (/sign-in failed for (\S+) from (\S+)$/) { $failed{$2}++; $accounts{$1}++; next }
            if (/sign-in throttled for (\S+) from (\S+)$/) { $throttled{$2}++; $accounts{$1}++; next }
            if (/sign-in refused for \S+ from (\S+): the account is throttled/) { $refused_acct++; next }
            if (/token refused from (\S+)$/) { $tokens{$1}++; next }
            if (/second-factor code (?:wrong|refused) for \S+ from (\S+)/) { $sf{$1}++; next }
        }
        my $sum = sub ($h) { my $n = 0; $n += $_ for values %$h; $n };
        $r{daemons} = { lines => scalar @$l, signin_failed => { total => $sum->(\%failed), by_source => _top(\%failed) }, signin_throttled => { total => $sum->(\%throttled), by_source => _top(\%throttled) },
                        refused_account_throttled => $refused_acct // 0, token_refused => { total => $sum->(\%tokens), by_source => _top(\%tokens) },
                        second_factor_wrong => { total => $sum->(\%sf), by_source => _top(\%sf) }, webdav_failed => { total => $sum->(\%webdav), by_source => _top(\%webdav) },
                        accounts_targeted => scalar keys %accounts };
    }
    return \%r;
}

# ---- app: where the feature runs here ------------------------------------------------------------------------------

sub section_app ($self) {
    my %r;
    my $cli = $self->{cli} or return \%r;
    my %part = (identity => 'app_identity', badips => 'app_badips', mail => 'app_mail', web => 'app_web', dns => 'app_dns');
    for my $f (sort keys %part) {
        next unless eval { $cli->config->is_enabled($f) };
        my $m = $part{$f};
        my $v = eval { $self->$m };
        if ($@) { $self->miss("app.$f", $@); next }
        $r{$f} = $v if defined $v;
    }
    return \%r;
}
sub app_identity ($self) {
    die "needs root (the database password)\n" unless $self->is_root;
    my $mod = $self->{cli}->module('identity');
    my $store = $mod->store;
    my $since = $self->now - 86400;
    my $all = $store->list(all => 1);
    my @admins = map { { email => $_->{email}, status => $_->{status}, second_factor => $_->{second_factor_kinds} // undef, second_factor_required => _true($_->{second_factor_required}) } }
                 grep { ($_->{status} // '') ne 'deleted' && ($_->{roles} // '') =~ /(?:^|,)admin(?:,|$)/ } @$all;
    for my $a (@admins) { next if defined $a->{second_factor}; my $f = eval { $store->second_factor_of((grep { $_->{email} eq $a->{email} } @$all)[0]{account_id}) }; $a->{second_factor} = $f && $f->{confirmed} ? $f->{kind} : undef }
    my $oauth = { apps => [ map { { client_id => $_->{client_id}, name => $_->{name}, kind => $_->{kind}, public => _true($_->{public}), created_at => $_->{created_at}, last_used_at => $_->{last_used_at}, accounts => ($_->{accounts} // 0) + 0, tokens => ($_->{tokens} // 0) + 0, registered_by => $_->{registered_by} } } @{ (eval { $store->oauth_apps }) // [] } ],
                  suite => [ map { { client_id => $_->{client_id}, name => $_->{name}, created_at => $_->{created_at} } } eval { $store->oauth_clients } ] };
    require Hearth::Identity::Admin;
    return { accounts => $store->counts, audit_24h => $store->audit_event_counts(since => $since), admins => \@admins, admin_count => scalar @admins,
             admins_without_second_factor => scalar(grep { !defined $_->{second_factor} } @admins), admin_second_factor_required => _true(Hearth::Identity::Admin::admin_second_factor($self->config->load)),
             roles => $store->role_counts, tokens => $store->token_counts, oauth => $oauth };
}
sub app_badips ($self) {
    my $m = $self->{cli}->module('badips');
    my %r = (role => $m->role, interfaces => [ $m->interfaces ]);
    if ($self->is_root) {
        my ($rc) = $self->run('systemctl', '--no-ask-password', 'is-active', '--', 'bad_ips.service');
        $r{daemon_active} = _true($rc == 0);
        my $c = eval { $m->counts };
        $r{bans} = ref $c eq 'ARRAY' ? { active => $c->[0] + 0, from_here => $c->[1] + 0 } : undef;
        $r{table_loaded} = _true(eval { $m->table_loaded }) if $m->role eq 'block' || $m->role eq 'watch';
    }
    else { $self->miss('app.badips', 'needs root for the daemon state and the shared list') }
    return \%r;
}
sub app_mail ($self) {
    my $m = $self->{cli}->module('mail');
    my @domains = $m->domains;
    my %r = (mail_host => $m->mail_host, domains => scalar @domains);
    $r{queue} = $self->is_root ? eval { $m->queue_count } : $self->miss('app.mail.queue', 'needs root');
    if (my $l = $self->journal('app.mail.journal', '-u', 'postfix@-.service', '-u', 'postfix.service', '-u', 'dovecot.service')) {
        my (%dovecot, %sasl, %relay, %senders, %rcpt_rejected);
        for (@$l) {
            if (/auth failed, \d+ attempts in \d+ secs\): .*rip=([0-9a-fA-F.:]+)/) { $dovecot{$1}++; next }
            if (/\[([0-9a-fA-F.:]+)\]: SASL \S+ authentication failed/) { $sasl{$1}++; next }
            if (/NOQUEUE: reject: RCPT from \S+\[([0-9a-fA-F.:]+)\]: 554 5\.7\.1 .*Relay access denied/) { $relay{$1}++; next }
            if (/NOQUEUE: reject: RCPT from \S+\[([0-9a-fA-F.:]+)\]: 5\d\d .*(?:Recipient address rejected|Sender address rejected|blocked)/) { $rcpt_rejected{$1}++; next }
            if (/: from=<([^>]*)>, size=\d+, nrcpt=\d+ \(queue active\)/) { $senders{ lc($1) || '<>' }++; next }
        }
        my $sum = sub ($h) { my $n = 0; $n += $_ for values %$h; $n };
        $r{auth_failures} = { dovecot => { total => $sum->(\%dovecot), by_source => _top(\%dovecot) }, postfix_sasl => { total => $sum->(\%sasl), by_source => _top(\%sasl) } };
        $r{relay_denied} = { total => $sum->(\%relay), by_source => _top(\%relay) };
        $r{recipient_rejected} = { total => $sum->(\%rcpt_rejected), by_source => _top(\%rcpt_rejected) };
        $r{top_senders} = _top(\%senders, 10);
        $r{messages_queued} = $sum->(\%senders);
    }
    return \%r;
}
sub app_web ($self) {
    my $m = $self->{cli}->module('web');
    my @sites;
    for my $s (eval { $m->site_logs }) {
        my $log = $self->_p($s->{log});
        next unless -f $log;
        my ($rc, $out) = $self->run('tail', '-n', '200000', $log);
        if ($rc != 0) { $self->miss('app.web', 'cannot read the access logs' . ($self->is_root ? '' : ' (needs root)')); next }
        my ($n, $c4, $c5, %clients, %codes) = (0, 0, 0);
        for my $l (split /\n/, $out // '') {
            my ($ip, $code) = $l =~ /^(\S+) \S+ \S+ \[[^\]]*\] "[^"]*" (\d{3}) / or next;
            $n++; $clients{$ip}++; $codes{$code}++;
            $c4++ if $code =~ /^4/; $c5++ if $code =~ /^5/;
        }
        push @sites, { site => $s->{name}, default_server => _true($s->{default}), requests => $n, status_4xx => $c4, status_5xx => $c5, by_status => _top(\%codes, 15), top_clients => _top(\%clients, 10) };
    }
    return { sites => \@sites };
}
sub app_dns ($self) {
    die "needs root (the database password)\n" unless $self->is_root;
    my $m = $self->{cli}->module('dns');
    my $dbh = $m->connect;
    my $zones = $dbh->selectall_arrayref(<<'SQL', { Slice => {} });
SELECT d.id, d.name, d.type, count(r.id) AS records,
       (SELECT split_part(content, ' ', 3) FROM records s WHERE s.domain_id = d.id AND s.type = 'SOA' LIMIT 1) AS serial
  FROM domains d LEFT JOIN records r ON r.domain_id = d.id GROUP BY d.id ORDER BY d.name
SQL
    my %mine = map { $_ => 1 } $m->zones;
    my $rows = $dbh->selectall_arrayref('SELECT domain_id, name, type, content, ttl FROM records ORDER BY domain_id, name, type, content');
    my %hash;
    for my $z (@$zones) { $hash{ $z->{id} } = sha256_hex(join "\n", map { join "\t", @$_[1 .. 4] } grep { $_->[0] == $z->{id} } @$rows) }
    return { zones => [ map { { name => $_->{name}, type => $_->{type}, records => $_->{records} + 0, serial => $_->{serial}, sha256 => $hash{ $_->{id} }, managed => _true($mine{ $_->{name} }) } } @$zones ] };
}

# ---- the counts that matter: one line's worth, for the text forms here and in `hearth fleet security` ----------------

# the numbers a reader looks at first, from a document (or a node's answer carrying one): a flat hash, every key present
sub counts ($doc) {
    my $s = ref $doc eq 'HASH' && ref $doc->{sections} eq 'HASH' ? $doc->{sections} : {};
    my $n = sub ($v) { ref $v eq 'ARRAY' ? scalar @$v : ref $v eq 'HASH' ? scalar keys %$v : defined $v && $v =~ /^\d+$/ ? $v + 0 : 0 };
    my ($os, $pk, $us, $pe, $ne, $fi, $ac, $ap) = map { ref $s->{$_} eq 'HASH' ? $s->{$_} : {} } SECTIONS;
    my $d = ref $ac->{daemons} eq 'HASH' ? $ac->{daemons} : {};
    return {
        unexpected_listeners => $n->($ne->{unexpected}), outbound_outside => $n->(ref $ne->{outbound} eq 'HASH' ? $ne->{outbound}{outside} : undef),
        foreign_units => $n->(ref $pe->{units} eq 'HASH' ? $pe->{units}{foreign_count} // $pe->{units}{foreign} : undef), foreign_cron => $n->(ref $pe->{cron} eq 'HASH' ? $pe->{cron}{foreign} : undef),
        unowned_setuid => $n->(ref $fi->{setuid} eq 'HASH' ? $fi->{setuid}{unowned} : undef), world_writable => $n->(ref $fi->{world_writable} eq 'HASH' ? $fi->{world_writable}{count} // $fi->{world_writable}{entries} : undef),
        loose_modes => $n->(ref $fi->{hearth_etc} eq 'HASH' ? $fi->{hearth_etc}{loose_modes} : undef), temp_executables => $n->($fi->{temp_executables}),
        uid0 => (ref $us->{uid0} eq 'ARRAY' ? $us->{uid0} : []), keys => $n->($us->{key_count}), password_empty => $n->($us->{password_empty}),
        security_updates => $n->(ref $pk->{security_updates} eq 'HASH' ? $pk->{security_updates}{count} : undef), foreign_packages => $n->(ref $pk->{origins} eq 'HASH' ? $pk->{origins}{foreign} : undef),
        verify_changed => $n->(ref $pk->{verify} eq 'HASH' ? ($pk->{verify}{unexplained} // $pk->{verify}{changed}) : undef), reboot_required => (ref $os->{reboot_required} eq 'HASH' && $os->{reboot_required}{required}) ? 1 : 0,
        ssh_failed => $n->(ref $ac->{ssh} eq 'HASH' && ref $ac->{ssh}{failed} eq 'HASH' ? $ac->{ssh}{failed}{total} : undef), ssh_accepted => $n->(ref $ac->{ssh} eq 'HASH' && ref $ac->{ssh}{accepted} eq 'HASH' ? $ac->{ssh}{accepted}{total} : undef),
        signin_failed => $n->(ref $d->{signin_failed} eq 'HASH' ? $d->{signin_failed}{total} : undef), token_refused => $n->(ref $d->{token_refused} eq 'HASH' ? $d->{token_refused}{total} : undef),
        fleet_refused => $n->(ref $ac->{fleet} eq 'HASH' ? $ac->{fleet}{refused} : undef), nft_foreign_tables => $n->(ref $ne->{nft} eq 'HASH' ? $ne->{nft}{foreign_tables} : undef),
        admins_without_second_factor => $n->(ref $ap->{identity} eq 'HASH' ? $ap->{identity}{admins_without_second_factor} : undef),
        missing => $n->(ref $doc eq 'HASH' ? $doc->{missing} : undef),
    };
}
# the counts as one line of words (what `hearth fleet security` prints per node)
sub counts_line ($c) {
    return join ' · ', "listeners unexpected $c->{unexpected_listeners}", "outbound outside $c->{outbound_outside}", "foreign units $c->{foreign_units}", "foreign cron $c->{foreign_cron}",
        "unowned setuid $c->{unowned_setuid}", "world-writable $c->{world_writable}", 'uid0 ' . scalar(@{ $c->{uid0} }) . (@{ $c->{uid0} } ? ' (' . join(',', @{ $c->{uid0} }) . ')' : ''), "keys $c->{keys}",
        "changed by dpkg -V $c->{verify_changed}", "foreign packages $c->{foreign_packages}", "updates waiting $c->{security_updates}", "ssh failed $c->{ssh_failed}", "sign-ins failed $c->{signin_failed}",
        "tokens refused $c->{token_refused}", "asks refused $c->{fleet_refused}", "missing $c->{missing}";
}

# ---- the verb -------------------------------------------------------------------------------------------------------

sub cmd_facts ($self, @args) {
    my $o = $self->getopts(\@args, 'json', 'fresh', 'section=s');
    die "usage: hearth security facts [--json] [--section <a,b>] [--fresh]\n" if @args;
    my @sections = defined $o->{section} ? grep { length } split /[,\s]+/, $o->{section} : ();
    my $doc = $self->facts(fresh => $o->{fresh}, (@sections ? (sections => \@sections) : ()));
    if ($self->opt('json') || $o->{json}) { $self->json($doc); return 0 }
    $self->say($_) for $self->text_lines($doc);
    return 0;
}
sub _ago ($s) { return !defined $s ? '?' : $s < 90 ? "$s s" : $s < 5400 ? int($s / 60) . ' min' : $s < 172800 ? int($s / 3600) . ' h' : int($s / 86400) . ' d' }
sub text_lines ($self, $doc) {
    my $s = $doc->{sections};
    my $c = counts($doc);
    my @l = (sprintf('hearth security facts -- %s, hearthd %s, %s, %d ms%s%s', $doc->{node}, $doc->{hearthd}, $doc->{at}, $doc->{took_ms},
                     (@{ $doc->{cache}{used} } ? ' (cached: ' . join(', ', @{ $doc->{cache}{used} }) . ')' : ''), $doc->{root} ? '' : ' -- NOT ROOT: much is missing'));
    my @rows;
    if (my $os = $s->{os}) {
        push @rows, [ 'os', join(', ', grep { defined } ($os->{release}{name} // $os->{release}{id}), (defined $os->{kernel} ? "kernel $os->{kernel}" : undef), (defined $os->{uptime_seconds} ? 'up ' . _ago($os->{uptime_seconds}) : undef),
                                 ($os->{reboot_required}{required} ? 'REBOOT REQUIRED' : 'no reboot needed'), 'security updates ' . (defined $os->{unattended_upgrades}{last_run_age_seconds} ? 'ran ' . _ago($os->{unattended_upgrades}{last_run_age_seconds}) . ' ago' : 'never ran')) ];
    }
    if (my $p = $s->{packages}) {
        push @rows, [ 'packages', join(', ', "$p->{count} installed", scalar(@{ $p->{held} // [] }) . ' held', (ref $p->{security_updates} eq 'HASH' ? "$p->{security_updates}{count} security updates waiting" : 'security updates unknown'),
                                       "$c->{foreign_packages} from no apt source", "dpkg -V: $c->{verify_changed} unexplained of " . ($p->{verify}{changed_count} // 0) . ' changed files in ' . scalar(@{ $p->{verify}{packages} // [] }) . ' packages' . ($p->{verify}{cached} ? ' (cached)' : '')) ];
    }
    if (my $u = $s->{users}) {
        my %sudo = %{ $u->{sudo_members} // {} };
        push @rows, [ 'users', join(', ', "$u->{count} accounts", scalar(@{ $u->{with_shell} // [] }) . ' with a shell', 'uid 0: ' . (join(' ', @{ $u->{uid0} // [] }) || 'none'), 'sudo: ' . (join(' ', map { @{ $sudo{$_} } } sort keys %sudo) || 'nobody'),
                                    scalar(@{ $u->{authorized_keys} // [] }) . ' authorized_keys files', "$c->{keys} keys", 'password set: ' . (ref $u->{password_set} eq 'ARRAY' ? scalar @{ $u->{password_set} } : '?'), ($c->{password_empty} ? "EMPTY PASSWORD: $c->{password_empty}" : ())) ];
    }
    if (my $p = $s->{persistence}) {
        push @rows, [ 'persistence', join(', ', ($p->{units}{files} // 0) . " unit files, $c->{foreign_units} foreign", scalar(@{ $p->{cron}{files} // [] }) . " cron files, $c->{foreign_cron} foreign", scalar(@{ $p->{cron}{user_crontabs} // [] }) . ' user crontabs',
                                          'rc.local ' . ($p->{rc_local}{present} ? 'PRESENT' : 'absent'), 'ld.so.preload ' . ($p->{ld_so_preload}{present} ? 'PRESENT' : 'absent'), ($p->{kernel_modules}{count} // 0) . ' kernel modules') ];
    }
    if (my $n = $s->{network}) {
        push @rows, [ 'network', join(', ', scalar(@{ $n->{listening} // [] }) . " listening, $c->{unexpected_listeners} unexpected", "$c->{outbound_outside} outbound outside the suite", 'nft: ' . (ref $n->{nft}{tables} eq 'ARRAY' ? scalar(@{ $n->{nft}{tables} }) . " tables, $c->{nft_foreign_tables} foreign" : 'not read'),
                                      (@{ $n->{nft}{drift} // [] } ? 'FIREWALL DRIFT' : ())) ];
    }
    if (my $f = $s->{files}) {
        push @rows, [ 'files', join(', ', ($f->{setuid}{count} // 0) . " setuid/setgid, $c->{unowned_setuid} unowned", "$c->{world_writable} world-writable", '/etc/hearth: ' . ($f->{hearth_etc}{count} // 0) . " entries, $c->{loose_modes} loose", "$c->{temp_executables} executables in temp dirs",
                                    ($f->{etc_changed_since_apply}{count} // 0) . ' files in /etc changed since the last apply') ];
    }
    if (my $a = $s->{access}) {
        my @p = ("ssh: $c->{ssh_failed} failed, $c->{ssh_accepted} accepted, " . scalar(keys %{ $a->{ssh}{invalid_users} // {} }) . ' invalid users');
        push @p, 'sudo: ' . (join(' ', map { "$_ $a->{sudo}{by_user}{$_}{count}" } sort keys %{ $a->{sudo}{by_user} // {} }) || 'none') . ($a->{sudo}{failures} ? ", $a->{sudo}{failures} failures" : '') if $a->{sudo};
        push @p, 'fleet: ' . scalar(keys %{ $a->{fleet}{asks} // {} }) . " askers, $c->{fleet_refused} refused" if $a->{fleet};
        push @p, "login/api: $c->{signin_failed} failed sign-ins, $c->{token_refused} tokens refused" if $a->{daemons};
        push @rows, [ 'access', join(', ', @p) ];
    }
    if (my $ap = $s->{app}) {
        my @p;
        push @p, 'identity: ' . ($ap->{identity}{accounts}{active} // 0) . " active accounts, $ap->{identity}{admin_count} admins ($ap->{identity}{admins_without_second_factor} without a second factor)" if $ap->{identity};
        push @p, 'badips: ' . $ap->{badips}{role} . (ref $ap->{badips}{bans} eq 'HASH' ? ", $ap->{badips}{bans}{active} bans" : '') if $ap->{badips};
        push @p, 'mail: queue ' . ($ap->{mail}{queue} // '?') . ', ' . (($ap->{mail}{auth_failures}{dovecot}{total} // 0) + ($ap->{mail}{auth_failures}{postfix_sasl}{total} // 0)) . ' auth failures, ' . ($ap->{mail}{relay_denied}{total} // 0) . ' relay denials' if $ap->{mail};
        push @p, 'web: ' . scalar(@{ $ap->{web}{sites} // [] }) . ' sites, ' . (eval { my $n = 0; $n += $_->{status_4xx} + $_->{status_5xx} for @{ $ap->{web}{sites} }; $n } // 0) . ' 4xx/5xx' if $ap->{web};
        push @p, 'dns: ' . scalar(@{ $ap->{dns}{zones} // [] }) . ' zones' if $ap->{dns};
        push @rows, [ 'app', join(', ', @p) || 'no feature with facts here' ];
    }
    push @rows, [ 'missing', join('; ', map { "$_->{section}: $_->{why}" } @{ $doc->{missing} }) ] if @{ $doc->{missing} };
    push @l, table([ 'SECTION', 'FACTS' ], @rows);
    return @l;
}

1;
