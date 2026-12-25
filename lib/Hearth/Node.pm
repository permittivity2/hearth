package Hearth::Node;
use v5.36;
use Carp qw(croak);
use JSON::PP ();
use Hearth::Util qw(run_cmd slurp spew_atomic);

# Facts about this machine that hearth reads: RAM, free disk, listening TCP
# ports, installed package versions, what the OS's own updates left behind;
# plus the one thing it changes outside systemd: installing stock packages
# with apt. Paths/runner are injectable; `root` is where the machine's
# filesystem is read (a test lays one out in a directory), `euid` who asks.

sub new ($class, %opt) {
    return bless {
        runner   => $opt{runner}  // \&run_cmd,
        proc     => $opt{proc}    // $ENV{HEARTH_PROC} // '/proc',
        dry_run  => $opt{dry_run} // 0,
        log      => $opt{log}     // sub { },
        root     => $opt{root}    // '/',
        euid     => $opt{euid},
        security_updates_file => $opt{security_updates_file},
    }, $class;
}

sub euid ($self) { return $self->{euid} // $> }                 # a test says 0: the doctor's root-only checks run against its runner
sub _path ($self, $rel) { return ($self->{root} =~ s{/+$}{}r) . "/$rel" }

sub hostname ($self) {
    my $h = eval { slurp("$self->{proc}/sys/kernel/hostname") } // '';
    chomp $h;
    return $h || 'localhost';
}

# the global IPv4 addresses, in the order `ip` lists them (the fleet listener and the exporters pick
# the one the fleet knows this node by: Hearth::Exporters::own_address)
sub ipv4_addresses ($self) {
    my ($rc, $out) = $self->{runner}->('ip', '-4', '-o', 'addr', 'show', 'scope', 'global');
    return () if $rc != 0;
    return map { m{inet (\d+\.\d+\.\d+\.\d+)/} ? $1 : () } split /\n/, $out // '';
}

# the same with their interface and prefix, as `ip` lists them: { iface, address, prefix, secondary }.
# A secondary is an address added to an interface that has a primary already -- a floating address
# keepalived holds here shows up as one (Hearth::VIP).
sub ipv4_interfaces ($self) {
    my ($rc, $out) = $self->{runner}->('ip', '-4', '-o', 'addr', 'show', 'scope', 'global');
    return () if $rc != 0;
    my @a;
    for my $l (split /\n/, $out // '') {
        my ($iface, $addr, $bits, $rest) = $l =~ m{^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)\s+(.*)$} or next;   # copies: the next match would clobber $1..
        push @a, { iface => $iface, address => $addr, prefix => $bits + 0, secondary => ($rest =~ /\bsecondary\b/ ? 1 : 0) };
    }
    return @a;
}

# the interface carrying this node's IPv4 default route, as `ip -4 route show default` says: { iface, via }, or
# undef when there is none (the edge's gateway sends the fleet's outbound out of it; several defaults: the first,
# which is the one with the lowest metric)
sub ipv4_default_route ($self) { my ($r) = $self->ipv4_default_routes; return $r }
# every IPv4 default route, in the kernel's order (the lowest metric first): { iface, via, metric } each. An edge with
# two -- its public one and one into the data plane -- NATs the fleet's outbound out of the wrong interface (seen
# live), so the edge's doctor counts them
sub ipv4_default_routes ($self) {
    my ($rc, $out) = $self->{runner}->('ip', '-4', 'route', 'show', 'default');
    return () if $rc != 0;
    my @r;
    for my $l (split /\n/, $out // '') {
        next unless $l =~ /^default\b/;
        my ($dev) = $l =~ /\bdev\s+(\S+)/ or next;          # copies: the next match would clobber $1
        my ($via) = $l =~ /\bvia\s+(\d+\.\d+\.\d+\.\d+)/;
        my ($metric) = $l =~ /\bmetric\s+(\d+)/;
        push @r, { iface => $dev, via => $via, metric => $metric };
    }
    return @r;
}

# a kernel setting as /proc/sys has it (net.ipv4.ip_forward -> /proc/sys/net/ipv4/ip_forward), or undef
sub sysctl ($self, $key) {
    my $v = eval { slurp("$self->{proc}/sys/" . ($key =~ tr{.}{/}r)) } // return undef;
    chomp $v;
    return $v;
}

# run a command through the node's runner (tests inject one): ($rc, $out, $err)
sub run ($self, @cmd) { return $self->{runner}->(@cmd) }

sub mem_total_mb ($self) {
    my $mi = eval { slurp("$self->{proc}/meminfo") } // '';
    return $mi =~ /^MemTotal:\s+(\d+)\s*kB/m ? int($1 / 1024) : undef;
}

# what is free to use now (MemAvailable: the kernel's own estimate, cache counted as free)
sub mem_avail_mb ($self) {
    my $mi = eval { slurp("$self->{proc}/meminfo") } // '';
    return $mi =~ /^MemAvailable:\s+(\d+)\s*kB/m ? int($1 / 1024) : undef;
}

# seconds since boot, whole
sub uptime_seconds ($self) {
    my $u = eval { slurp("$self->{proc}/uptime") } // '';
    return $u =~ /^(\d+)/ ? $1 + 0 : undef;
}

sub disk_avail_mb ($self, $path = undef) {
    my ($rc, $out) = $self->{runner}->('df', '-Pm', '--', $path // $self->{root});
    return undef unless $rc == 0;
    my @l = split /\n/, $out;
    return undef unless @l >= 2;
    my @f = split ' ', $l[-1];
    return $f[3] =~ /^\d+$/ ? $f[3] + 0 : undef;
}

# log files that have grown huge -- by what was written (the apparent size; a compressing filesystem may hold it in a
# sixth of that). The journal is capped (journald.conf.d/hearth.conf, 0.78.0); a syslog daemon's copy of it rotates
# weekly and is not, so a daemon that logs every request fills a small root in a week (the blackbox exporter did: gap
# 38). The doctor notes each such file. ( { path, mb }, ... ); nothing when find cannot look (not root).
sub huge_log_files ($self, %o) {
    my $dir = $o{dir} // '/var/log';
    my $min = $o{min_mb} // 1024;
    my ($rc, $out) = $self->{runner}->('find', $dir, '-xdev', '-type', 'f', '-size', "+${min}M", '-printf', '%p\t%s\n');
    return () unless $rc == 0 && defined $out;
    return map { my ($p, $s) = split /\t/; { path => $p, mb => int($s / 1048576) } } grep { /\t\d+$/ } split /\n/, $out;
}

# ---- the OS's own security updates --------------------------------------------------------------------------
# hearthd depends on unattended-upgrades and ships the apt configuration that has it apply the security pocket
# nightly (/etc/apt/apt.conf.d/52hearth-unattended-upgrades; docs/deploying.md "Security updates"). The doctor
# reads what that machinery leaves behind: the reboot flag a kernel or libc upgrade raises, the stamp of the last
# run, and -- at most once an hour, the answer kept beside the state -- how many security updates wait.

# the packages that asked for a reboot (a list, possibly empty: nothing said which) while /run/reboot-required
# exists; undef when it does not. A reboot clears the flag; nothing of Hearth reboots a node on its own.
sub reboot_required ($self) {
    return undef unless -e $self->_path('run/reboot-required');
    my %seen;
    return [ grep { length && !$seen{$_}++ } split /\n/, (eval { slurp($self->_path('run/reboot-required.pkgs')) } // '') ];
}

# when unattended-upgrades last ran (unix time: the stamp apt's daily script touches after each run), undef: never
sub unattended_upgrades_last_run ($self) {
    my @st = stat $self->_path('var/lib/apt/periodic/unattended-upgrades-stamp');
    return @st ? $st[9] : undef;
}

# where the hourly count is kept: beside Hearth's state file, /var/lib/hearth/security-updates.json
sub security_updates_file ($self) { return $self->{security_updates_file} // (($ENV{HEARTH_STATE} // '/var/lib/hearth/state.yml') =~ s{[^/]*$}{security-updates.json}r) }

# the security updates waiting, { count, packages, checked (unix time) }: apt's simulation (`apt-get -s upgrade`,
# about a second, no lock taken) at most once an hour -- the doctor runs every few minutes on every node, and for
# every master through the listener -- with the answer kept in security_updates_file until it is an hour old.
# When apt cannot say, the kept answer stands; undef when there is none.
sub security_updates ($self, %o) {
    my $now = $o{now} // time;
    my $max_age = $o{max_age} // 3600;
    my $f = $self->security_updates_file;
    my $kept = -f $f ? eval { JSON::PP->new->decode(slurp($f)) } : undef;
    $kept = undef unless ref $kept eq 'HASH' && defined $kept->{checked} && $kept->{checked} =~ /^\d+$/ && defined $kept->{count} && $kept->{count} =~ /^\d+$/;
    return $kept if $kept && $now >= $kept->{checked} && $now - $kept->{checked} < $max_age;
    local $ENV{LC_ALL} = 'C';
    my ($rc, $out) = $self->{runner}->('apt-get', '-s', '-o', 'Debug::NoLocking=true', 'upgrade');
    return $kept unless $rc == 0 && defined $out;
    my @pkgs = map { /^Inst (\S+) .*-security/ ? $1 : () } split /\n/, $out;
    my $r = { checked => $now, count => scalar @pkgs, packages => \@pkgs };
    eval { spew_atomic($f, JSON::PP->new->canonical->encode($r) . "\n") };      # not writable (not root, no directory yet): counted again next time
    return $r;
}

# set of TCP ports in LISTEN state (v4 + v6), from /proc/net
sub listening_ports ($self) {
    my %p;
    for my $f ("$self->{proc}/net/tcp", "$self->{proc}/net/tcp6") {
        my $t = eval { slurp($f) } // next;
        for my $line (split /\n/, $t) {
            my @f = split ' ', $line;
            next unless @f > 3 && $f[3] eq '0A';          # 0A = LISTEN
            next unless $f[1] =~ /:([0-9A-Fa-f]{4})$/;
            $p{ hex $1 } = 1;
        }
    }
    return \%p;
}

sub pkg_version ($self, $pkg) {
    my ($rc, $out) = $self->{runner}->('dpkg-query', '-W', '-f=${db:Status-Status} ${Version}', '--', $pkg);
    return undef unless $rc == 0 && $out =~ /^installed (\S+)/;
    return $1;
}

sub pkg_installed ($self, $pkg) { return defined $self->pkg_version($pkg) }

sub missing_packages ($self, @pkgs) { return grep { !$self->pkg_installed($_) } @pkgs }

# Version prefix match against a feature's certified list: '1.26' certifies
# 1.26.x (and Debian's 1.26.0-1ubuntu2). Returns 1 if ok, 0 if untested,
# undef if nothing is certified for that package.
sub version_certified ($version, $prefixes) {
    return undef unless $prefixes && @$prefixes;
    my $v = $version =~ s/^\d+://r;                       # strip epoch
    for my $p (@$prefixes) {
        return 1 if $v eq $p || $v =~ /^\Q$p\E[.~+-]/;
    }
    return 0;
}

sub apt_install ($self, @pkgs) {
    # A daemon's postinst inherits our locale: pg_createcluster takes its encoding
    # from it, and an unset or C locale means SQL_ASCII. Give it UTF-8.
    local $ENV{LANG}   = ($ENV{LANG}   // '') =~ /^(C|POSIX)?$/ ? 'C.UTF-8' : $ENV{LANG};
    local $ENV{LC_ALL} = ($ENV{LC_ALL} // '') =~ /^(C|POSIX)$/  ? 'C.UTF-8' : $ENV{LC_ALL};
    delete $ENV{LC_ALL} unless defined $ENV{LC_ALL};
    return 1 unless @pkgs;
    $self->{log}->("apt-get install @pkgs");
    return 1 if $self->{dry_run};
    local $ENV{DEBIAN_FRONTEND} = 'noninteractive';
    # a fresh machine runs unattended-upgrades at boot: wait for the dpkg lock instead of failing on it
    my @lock = ('-o', 'DPkg::Lock::Timeout=600');
    my ($rc, $out, $err) = $self->{runner}->('apt-get', '-q', @lock, 'update');
    $self->{log}->("apt-get update failed (exit $rc); trying the install anyway") unless $rc == 0;
    # Keep-Downloaded-Packages false: the .deb files go once installed (apt-get keeps them by default; half a
    # gigabyte of old packages on an 8 GB root after a month of upgrades)
    ($rc, $out, $err) = $self->{runner}->('apt-get', '-q', '-y', '--no-install-recommends', @lock, '-o', 'APT::Keep-Downloaded-Packages=false',
        '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold', 'install', '--', @pkgs);
    croak "apt-get install @pkgs failed (exit $rc):\n" . (_tail($err || $out) || "(apt-get printed nothing)\n") unless $rc == 0;
    return 1;
}

# ---- the apt cache: packages already installed need not stay on disk --------------
# apt-get keeps every .deb it downloaded unless told otherwise (Hearth's installs say so since 0.78.0); a
# node upgraded for weeks carried half a gigabyte of them on an 8 GB root. Run from apply when the cache
# holds any: `apt-get clean`, as root, failure ignored (apt busy: the next apply gets it). Returns the change.
sub apt_archives ($self) { return $self->{apt_archives} // $ENV{HEARTH_APT_ARCHIVES} // '/var/cache/apt/archives' }
sub apt_clean ($self) {
    return () unless $> == 0;
    my @debs = glob($self->apt_archives . '/*.deb') or return ();
    my $mb = 0; $mb += (-s $_) // 0 for @debs; $mb = int($mb / 1048576);
    return ("would clean the apt package cache (@{[ scalar @debs ]} files, $mb MB)") if $self->{dry_run};
    my ($rc) = $self->{runner}->('apt-get', '-q', 'clean');
    return $rc == 0 ? ("cleaned the apt package cache (@{[ scalar @debs ]} files, $mb MB)") : ();
}

# ---- removing a feature's packages (hearth forget) ----------------------------

# Packages apt marked auto-installed: pulled in as dependencies, never asked for.
sub auto_packages ($self) {
    my ($rc, $out) = $self->{runner}->('apt-mark', 'showauto');
    return {} unless $rc == 0;
    return { map { $_ => 1 } grep { length } split /\s+/, $out };
}

# The installed packages in the Depends/Pre-Depends tree under @pkgs (not @pkgs themselves).
sub depends_closure ($self, @pkgs) {
    my ($rc, $out) = $self->{runner}->('apt-cache', 'depends', '--installed', '--recurse', '--no-recommends', '--no-suggests',
                                        '--no-conflicts', '--no-breaks', '--no-replaces', '--no-enhances', '--', @pkgs);
    return {} unless $rc == 0;
    my %in = map { $_ => 1 } @pkgs;
    my %c;
    for my $line (split /\n/, $out) {
        next unless $line =~ /^\s*\|?(?:Pre)?Depends:\s+(\S+)/;
        my $p = $1 =~ s/:[a-z0-9-]+$//r;                  # :amd64
        next if $p =~ /^</ || $in{$p};                     # a virtual package: its provider is listed under its own name
        $c{$p} = 1;
    }
    return \%c;
}

# Installed packages that Depend on, Pre-Depend on or Recommend each of @pkgs: { pkg => [...] }.
# apt-cache indents a package that depends on it by name two spaces, and one that depends
# on a name it Provides four; --installed filters only the former, so the latter are checked.
sub reverse_depends ($self, @pkgs) {
    my ($rc, $out) = $self->{runner}->('apt-cache', 'rdepends', '--installed', '--no-suggests', '--no-conflicts', '--no-breaks',
                                        '--no-replaces', '--no-enhances', '--', @pkgs);
    my (%r, $cur);
    for my $line (split /\n/, $out) {
        if ($line =~ /^(\S+)$/) { $cur = $1; $r{$cur} //= []; next }      # a package header
        next if $line =~ /^Reverse Depends:/ || !defined $cur;
        if    ($line =~ /^  \|?(\S+)$/)   { push @{ $r{$cur} }, $1 =~ s/:[a-z0-9-]+$//r }
        elsif ($line =~ /^    \|?(\S+)$/) { my $p = $1 =~ s/:[a-z0-9-]+$//r; push @{ $r{$cur} }, $p if $self->pkg_installed($p) }
    }
    return \%r;
}

# What goes with a feature's packages: the auto-installed packages in their dependency
# tree that nothing staying behind depends on or recommends. A candidate stays when a
# package outside the set needs it, or a candidate already found to stay does -- to a
# fixed point, so a ring of packages that only need each other (php -> php8.5 ->
# php8.5-fpm -> ...) goes. apt's own autoremove is not asked: it keeps a server package
# its metapackage pulled in (postgresql-common lists them in APT::NeverAutoRemove) and
# would also sweep up unrelated leftovers.
sub dependents_to_drop ($self, @pkgs) { my ($drop) = $self->_dependents({}, @pkgs); return @$drop }

# the same with the system's packages (protection(), below) and those in %$keep held back from the
# start -- so what they need stays with them: (\@drop, { package => why it stays })
sub _dependents ($self, $keep, @pkgs) {
    return ([], {}) unless @pkgs;
    my %going = map { $_ => 1 } @pkgs;
    my $auto  = $self->auto_packages;
    my %cand  = map { $_ => 1 } grep { $auto->{$_} } keys %{ $self->depends_closure(@pkgs) };
    return ([], {}) unless %cand;
    my $prot  = $self->protection(sort keys %cand);
    my %held  = map { $_ => ($keep->{$_} // $prot->{$_}) } grep { $keep->{$_} // $prot->{$_} } keys %cand;
    my $rd = $self->reverse_depends(sort keys %cand);
    my %keepit = map { $_ => 1 } keys %held;
    my $changed;
    do {
        $changed = 0;
        for my $p (grep { !$keepit{$_} } sort keys %cand) {
            next unless grep { !$going{$_} && (!$cand{$_} || $keepit{$_}) } @{ $rd->{$p} // [] };
            $keepit{$p} = 1; $changed = 1;
        }
    } while $changed;
    return ([ sort grep { !$keepit{$_} } keys %cand ], \%held);
}

# ---- what forget never takes: the system's packages --------------------------------------
#
# A feature lists what it needs, and some of that is the system's whatever the feature: openssl,
# ca-certificates, ssl-cert on a stock image. Installing it is harmless (apt marks it manual);
# removing it is not -- `apt-get purge openssl` takes ca-certificates and ssl-cert with it, and
# PostgreSQL through ssl-cert, and the https apt repo is out of reach. So a package is never
# removed by forget when it is Essential, when dpkg or apt's index gives it Priority
# required/important/standard (Ubuntu's archive calls openssl important where its own control
# file says optional, so both are asked), when hearthd itself depends on it, or when it is on
# the short list below: the base system by name, whatever the priorities say.
our @NEVER_REMOVE = qw(
    openssl ca-certificates ssl-cert perl perl-base apt dpkg systemd systemd-sysv udev dbus init
    netplan.io netplan-generator systemd-networkd systemd-resolved iproute2 netbase
    openssh-server openssh-client sudo curl rsync wget gnupg python3 hearthd);
our @NEVER_REMOVE_RE = (qr/^perl-modules-/, qr/^libperl\d/, qr/^libsystemd/, qr/^libnetplan/, qr/^python3-netplan$/,
                        qr/^libapt-pkg/, qr/^libc6$/, qr/^libssl\d/, qr/^ubuntu-(?:minimal|standard|server)/);
my %SYSTEM_PRIORITY = map { $_ => 1 } qw(required important standard);
my $NEVER_WHY = 'the base system\'s (hearth never removes it)';

# every installed package dpkg calls Essential or gives a system priority, and hearthd's own
# Depends: { package => why it is protected }, read once
sub protected_packages ($self) {
    return $self->{protected} //= do {
        my %p;
        my ($rc, $out) = $self->{runner}->('dpkg-query', '-W', '-f=${Package}\t${Priority}\t${Essential}\n');
        if ($rc == 0) {
            for my $l (split /\n/, $out // '') {
                my ($pkg, $prio, $ess) = split /\t/, $l;
                next unless defined $pkg && length $pkg;
                if    (($ess // '') eq 'yes')           { $p{$pkg} = 'Essential' }
                elsif ($SYSTEM_PRIORITY{ $prio // '' }) { $p{$pkg} = "Priority: $prio" }
            }
        }
        ($rc, $out) = $self->{runner}->('dpkg-query', '-W', '-f=${Depends}\n${Pre-Depends}\n', '--', 'hearthd');
        if ($rc == 0) {
            for my $dep (split /\s*[,|]\s*/, $out // '') {
                my ($pkg) = $dep =~ /^\s*([a-z0-9][a-z0-9.+-]*)/ or next;     # 'perl (>= 5.36)', 'perl:any'
                $p{$pkg} //= 'hearthd depends on it';
            }
        }
        \%p;
    };
}

# why each of @pkgs is protected, for those that are: { package => reason }. The installed facts
# above first, then apt's index (its Priority is the archive's), then the list by name.
sub protection ($self, @pkgs) {
    my $p = $self->protected_packages;
    my %r = map { $_ => $p->{$_} } grep { defined $p->{$_} } @pkgs;
    if (my @ask = grep { !$r{$_} } @pkgs) {
        my ($rc, $out) = $self->{runner}->('apt-cache', 'show', '--', @ask);
        my $cur;
        for my $l (split /\n/, $out // '') {
            if    ($l =~ /^Package:\s*(\S+)/) { $cur = $1 }
            elsif (defined $cur && $l =~ /^Priority:\s*(\S+)/ && $SYSTEM_PRIORITY{$1}) { $r{$cur} //= "Priority: $1 (apt's index)" }
        }
    }
    my %never = map { $_ => 1 } @NEVER_REMOVE;
    for my $pkg (grep { !$r{$_} } @pkgs) { $r{$pkg} = $NEVER_WHY if $never{$pkg} || grep { $pkg =~ $_ } @NEVER_REMOVE_RE }
    return \%r;
}

# The plan for taking a feature's packages off: which of @{$o{packages}} go, which stay and why.
# One stays when it is protected (above) or in %{$o{keep}} (another enabled feature's: the reason
# is the value); then apt is asked what removing the rest would take (`apt-get -s`: openssl takes
# ca-certificates and ssl-cert along, nginx takes the modules another feature uses), and a package
# whose removal takes a protected one stays too, the protected one named. What goes is joined by
# what only it pulled in (_dependents), the protected among those held back and marked manual so a
# later autoremove leaves them as well. Returns { remove => [...], kept => [ { package, reason } ] }.
sub removal_plan ($self, %o) {
    my @pkgs = @{ $o{packages} // [] };
    my %keep = %{ $o{keep} // {} };
    my (@kept, @cand, %seen);
    my $prot = $self->protection(@pkgs);
    for my $p (grep { !$seen{$_}++ } @pkgs) {
        if (my $why = $keep{$p} // $prot->{$p}) { push @kept, { package => $p, reason => $why } } else { push @cand, $p }
    }
    while (@cand) {
        my %is_cand = map { $_ => 1 } @cand;
        my @along = grep { !$is_cand{$_} } $self->apt_remove(packages => \@cand, purge => $o{purge}, simulate => 1);
        my $pa = $self->protection(@along);
        my %bad = map { $_ => ($keep{$_} // $pa->{$_}) } grep { $keep{$_} // $pa->{$_} } @along;
        last unless %bad;
        my %culprit;
        for my $c (@cand) {                            # which of ours takes it: each asked alone
            my ($b) = grep { $bad{$_} } $self->apt_remove(packages => [$c], purge => $o{purge}, simulate => 1);
            $culprit{$c} = $b if defined $b;
        }
        %culprit = map { $_ => (sort keys %bad)[0] } @cand unless %culprit;    # only together: all stay
        push @kept, map { { package => $_, reason => "removing it would take $culprit{$_} ($bad{$culprit{$_}})" } } grep { $culprit{$_} } @cand;
        @cand = grep { !$culprit{$_} } @cand;
    }
    my ($with, $held) = $self->_dependents(\%keep, @cand);
    for my $p (sort keys %$held) {
        my $marked = $self->apt_mark_manual($p);
        push @kept, { package => $p, reason => $held->{$p} . ($marked ? '; marked manual so autoremove leaves it' : '') };
    }
    return { remove => [ @cand, @$with ], kept => \@kept };
}

# a package apt pulled in as a dependency is told it is wanted for its own sake (nothing in a dry run)
sub apt_mark_manual ($self, $pkg) {
    $self->{log}->("apt-mark manual $pkg");
    return 1 if $self->{dry_run};
    my ($rc, $out, $err) = $self->{runner}->('apt-mark', 'manual', '--', $pkg);
    return $rc == 0 ? 1 : 0;
}

# apt-get remove (purge with purge => 1) of the given packages; apt takes their
# dependents with them. Returns the names apt removed, parsed from its output -- in a
# dry run, or with simulate => 1, those it says it would (apt-get -s).
sub apt_remove ($self, %o) {
    my @pkgs = @{ $o{packages} // [] };
    return () unless @pkgs;
    my $verb = $o{purge} ? 'purge' : 'remove';
    my $sim  = $o{simulate} || $self->{dry_run};
    $self->{log}->("apt-get $verb @pkgs") unless $o{simulate};
    local $ENV{DEBIAN_FRONTEND} = 'noninteractive';
    my ($rc, $out, $err) = $self->{runner}->('apt-get', '-q', '-y', ($sim ? ('-s') : ()), $verb, '--', @pkgs);
    croak "apt-get $verb @pkgs failed (exit $rc):\n" . _tail($err || $out) unless $rc == 0;
    my %seen;
    my @gone = grep { !$seen{$_}++ } map { s/:[a-z0-9-]+$//r }
        ($sim ? ($out =~ /^(?:Remv|Purg) (\S+)/mg) : ($out =~ /^(?:Removing|Purging configuration files for) (\S+)/mg));
    return @gone ? @gone : @pkgs;
}

sub _tail ($s, $n = 15) { my @l = split /\n/, $s; return join "\n", @l[ (@l > $n ? -$n : 0) .. -1 ] }

1;
