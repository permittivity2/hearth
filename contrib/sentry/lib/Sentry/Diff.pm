package Sentry::Diff;
# The keyed-set diff between two collections of one suite. Every source file of a run is reduced to sets of
# `node | section | key => value`; the sets of the earlier run and the later one are compared key by key: added,
# removed, changed. allowlist.yml entries mark items `known` (shown in their own group, never hidden, never counted
# as a change). The rendering (diff.md) is for a human: grouped by class -- signs of compromise, exposed holes,
# hygiene, known -- then node, section, key; the blind spots (collection errors, sections a node could not read)
# and the counts after.
use v5.36;
use JSON::PP ();
use YAML::XS ();

# which sections belong to which class, and a word on each for the rendering
our %SECTION = (
    # signs of compromise: a change here is somebody's hand on the machine until proven otherwise
    users           => [ compromise => 'local accounts (passwd)' ],
    uid0            => [ compromise => 'accounts with uid 0' ],
    keys            => [ compromise => 'authorized ssh keys (user + fingerprint)' ],
    sudoers         => [ compromise => 'sudoers files (hash, mode)' ],
    sudo_members    => [ compromise => 'members of the sudo/admin groups' ],
    units           => [ compromise => 'systemd units not from a package and not Hearth\'s' ],
    timers          => [ compromise => 'systemd timers not from a package and not Hearth\'s' ],
    cron            => [ compromise => 'cron files and spools (hash)' ],
    rc_local        => [ compromise => 'rc.local' ],
    at_jobs         => [ compromise => 'at jobs' ],
    listeners       => [ compromise => 'listening sockets (proto:addr:port:process)' ],
    outbound        => [ compromise => 'established connections to addresses outside the suite' ],
    setuid          => [ compromise => 'setuid/setgid binaries' ],
    world_writable  => [ compromise => 'world-writable files under /etc /usr /var/lib/hearth /srv' ],
    verify          => [ compromise => 'packages of the security set whose files differ from the package (dpkg -V)' ],
    nft             => [ compromise => 'the nftables ruleset (hash, drift, foreign tables)' ],
    network_files   => [ compromise => '/etc/hosts and resolv.conf (hash)' ],
    hearth_modes    => [ compromise => 'modes and owners under /etc/hearth' ],
    foreign_packages => [ compromise => 'packages from no suite apt source' ],
    fleet_askers    => [ compromise => 'fleet keys that asked this node, and from where' ],
    fleet_refused   => [ holes => 'asks the fleet listener refused (from, what, why)' ],
    ssh_accepted    => [ compromise => 'ssh sessions accepted (user, source, method, key)' ],
    password_empty  => [ compromise => 'accounts with an empty password' ],
    ld_so_preload   => [ compromise => '/etc/ld.so.preload' ],
    profile_d       => [ compromise => 'profile.d files from no package, /etc/environment' ],
    temp_executables => [ compromise => 'executables in the temp directories' ],
    sshd            => [ holes => 'sshd as it runs (the settings that decide who gets in)' ],
    kernel_modules  => [ hygiene => 'the kernel module set (hash)' ],
    role_counts     => [ hygiene => 'accounts per role' ],
    oauth_clients   => [ compromise => 'OAuth clients of the suite' ],
    admins          => [ compromise => 'admin accounts and their second factor' ],
    role_grants     => [ compromise => 'database role grants' ],
    relay           => [ compromise => 'the port-25 relay dialogue from the internet' ],
    axfr            => [ compromise => 'zone transfers from the internet' ],
    recursion       => [ compromise => 'DNS recursion from the internet' ],
    dns_records     => [ compromise => 'NS/MX/TXT/CAA/DMARC/DKIM as the internet sees them' ],
    # exposed holes: the suite's surface is not what it should be
    outside_ports   => [ holes => 'ports as nmap sees them from the internet' ],
    top100          => [ holes => 'ports of nmap\'s top 100 found open' ],
    dns_service     => [ holes => 'DNS over UDP/TCP from the internet' ],
    tls             => [ holes => 'TLS per site and port (protocol, verify, issuer)' ],
    tls11           => [ holes => 'TLS 1.1 offered' ],
    headers         => [ holes => 'the safety headers Hearth sets' ],
    http_redirect   => [ holes => 'plain HTTP redirecting to https' ],
    dnsbl           => [ holes => 'DNS blocklists' ],
    mail_ports      => [ holes => '465/110/995 from the jumper' ],
    alerts          => [ holes => 'alerts firing' ],
    prom            => [ holes => 'Prometheus rows that should be none' ],
    accounts        => [ holes => 'accounts (roles, status, second factor)' ],
    badips          => [ holes => 'bad-ips on the block node' ],
    # hygiene: expected to change; worth a line, not an alarm
    packages        => [ hygiene => 'installed packages (name, version)' ],
    held            => [ hygiene => 'held packages' ],
    os              => [ hygiene => 'release, kernel, hearthd' ],
    etc_changed     => [ hygiene => 'files under /etc newer than the last apply' ],
    routes          => [ hygiene => 'routes' ],
    token_counts    => [ hygiene => 'admin token counts (a new one means a step-up happened)' ],
    cert_expiry     => [ hygiene => 'certificate end dates as served' ],
    zones           => [ hygiene => 'zones served (record counts)' ],
);
my @CLASS_ORDER = qw(compromise holes hygiene);
my %CLASS_TITLE = (compromise => 'Signs of compromise', holes => 'Exposed holes', hygiene => 'Hygiene', known => 'Known (allowlisted; shown, never hidden)');
# sections where only additions matter (a connection that ended is not news)
my %ADDED_ONLY = map { $_ => 1 } qw(outbound);

# ---- reading a run -----------------------------------------------------------------------------
sub read_json ($path) {
    open my $fh, '<', $path or return undef;
    my $t = do { local $/; <$fh> };
    return eval { JSON::PP->new->utf8->decode($t) };
}
sub _rows ($x, $namekey = 'name') {
    return () unless defined $x;
    return map { ref $_ eq 'HASH' ? $_ : { $namekey => "$_" } } @$x if ref $x eq 'ARRAY';
    return map { ref $x->{$_} eq 'HASH' ? { $namekey => $_, %{ $x->{$_} } } : { $namekey => $_, value => $x->{$_} } } sort keys %$x if ref $x eq 'HASH';
    return ();
}
sub _v ($x) { return defined $x ? (ref $x ? JSON::PP->new->canonical->encode($x) : "$x") : '-' }

# every set of a run: { "node|section" => { key => value } }; the node is '-' for suite-level sources
sub sets_of_run ($run_dir) {
    my %S;
    my $put = sub ($node, $section, $key, $value) { $S{"$node|$section"}{$key} = _v($value) };
    for my $f (sort glob("$run_dir/nodes/*.json")) {
        my $facts = read_json($f) or next;
        my ($node) = $f =~ m{([^/]+)\.json$};
        _facts_sets($put, $node, $facts);
    }
    if (my $a = read_json("$run_dir/alerts.json")) {
        for my $al (@{ ref $a eq 'HASH' ? $a->{alerts} // [] : [] }) {
            my $l = $al->{labels} // $al;
            $put->('-', 'alerts', ($l->{alertname} // '?') . ' ' . ($l->{host} // $l->{instance} // ''), $l->{severity} // 'firing');
        }
    }
    if (my $acc = read_json("$run_dir/accounts.json")) {
        for my $r (@{ ref $acc eq 'ARRAY' ? $acc : [] }) {
            next unless ref $r eq 'HASH' && $r->{email};
            $put->('-', 'accounts', $r->{email}, join ' ', 'roles=' . ($r->{roles} // '-'), 'status=' . ($r->{status} // '-'), '2fa=' . ($r->{second_factor_kinds} // 'none'));
            $put->('-', 'admins', $r->{email}, '2fa=' . ($r->{second_factor_kinds} // 'none')) if ($r->{roles} // '') =~ /\badmin\b/;
        }
    }
    if (my $p = read_json("$run_dir/prom.json")) {
        for my $q (sort keys %{ ref $p eq 'HASH' ? $p : {} }) {
            next unless $p->{$q}{diff};
            for my $row (@{ $p->{$q}{rows} // [] }) {
                my %l = %{ $row->{labels} // {} };
                delete @l{qw(__name__ job)};
                my $v = $row->{value} // '';
                $v = sprintf('%d', $v) if $v =~ /^-?\d+(?:\.\d+)?(?:e[+-]?\d+)?$/i;
                $put->('-', 'prom', "$q {" . join(',', map { "$_=$l{$_}" } sort keys %l) . '}', $v);
            }
        }
    }
    if (my $z = read_json("$run_dir/zones.json")) {
        $put->('-', 'zones', $_->{name}, 'records=' . ($_->{records} // '?') . ' type=' . ($_->{type} // '?')) for grep { ref $_ eq 'HASH' && $_->{name} } @{ ref $z eq 'ARRAY' ? $z : [] };
    }
    if (my $b = read_json("$run_dir/badips.json")) {
        my $st = ref $b eq 'HASH' ? $b->{status} : undef;
        if (ref $st eq 'HASH') { $put->('-', 'badips', $_, $st->{$_}) for grep { defined $st->{$_} } qw(role daemon config_ok table) }
    }
    if (my $o = read_json("$run_dir/outside.json")) { _outside_sets($put, $o) }
    return \%S;
}

# the per-node facts document as `hearth security facts --json` writes it (docs/security.md): a frame { hearthd, hostname, node,
# at, sections => { os, packages, users, persistence, network, files, access, app }, missing } -- reduced to keyed sets
sub _facts_sets ($put, $node, $f) {
    return unless ref $f eq 'HASH';
    my $S = ref $f->{sections} eq 'HASH' ? $f->{sections} : $f;
    my ($os, $pk, $us, $pe, $ne, $fi, $ac, $ap) = map { ref $S->{$_} eq 'HASH' ? $S->{$_} : {} } qw(os packages users persistence network files access app);
    # os
    $put->($node, 'os', 'release', ref $os->{release} eq 'HASH' ? ($os->{release}{name} // $os->{release}{id}) : $os->{release}) if defined $os->{release};
    $put->($node, 'os', 'kernel', $os->{kernel}) if defined $os->{kernel};
    $put->($node, 'os', 'hearthd', $f->{hearthd} // $pk->{hearthd}) if defined($f->{hearthd} // $pk->{hearthd});
    $put->($node, 'os', 'reboot_required', $os->{reboot_required}{required} ? 'yes (' . join(' ', @{ $os->{reboot_required}{packages} // [] }) . ')' : 'no') if ref $os->{reboot_required} eq 'HASH';
    # packages: the installed set as one hash (the list itself is not carried), the ones not fully installed, held, foreign, dpkg -V
    $put->($node, 'packages', 'set_sha256', $pk->{set_sha256} // $pk->{set_hash}) if defined($pk->{set_sha256} // $pk->{set_hash});
    $put->($node, 'packages', "state:$_->{name}", $_->{status} // '?') for _rows($pk->{not_fully_installed});
    $put->($node, 'held', $_->{name}, 'held') for _rows($pk->{held});
    $put->($node, 'foreign_packages', $_->{name}, $_->{version} // $_->{origin} // '?') for _rows(ref $pk->{origins} eq 'HASH' ? $pk->{origins}{foreign} : $pk->{foreign});
    if (ref $pk->{verify} eq 'HASH') {
        $put->($node, 'verify', $_->{path}, ($_->{flags} // '?') . ($_->{conffile} ? ' conffile' : '') . (exists $_->{why} ? (defined $_->{why} ? " ($_->{why})" : ' UNEXPLAINED') : '')) for grep { defined $_->{path} } _rows($pk->{verify}{changed}, 'path');
        $put->($node, 'verify', "missing:$_->{path}", 'file missing') for grep { defined $_->{path} } _rows($pk->{verify}{missing_files}, 'path');
    }
    # users
    $put->($node, 'users', $_->{name}, 'uid=' . ($_->{uid} // '?') . ' shell=' . ($_->{shell} // '?')) for _rows($us->{with_shell} // $us->{passwd});
    $put->($node, 'uid0', $_->{name}, 'uid 0') for _rows($us->{uid0});
    $put->($node, 'password_empty', $_->{name}, 'EMPTY PASSWORD') for _rows($us->{password_empty});
    $put->($node, 'sudoers', $_->{path}, ($_->{sha256} // '?') . ' mode=' . ($_->{mode} // '?') . ' owner=' . ($_->{owner} // '?')) for grep { defined $_->{path} } _rows($us->{sudoers}, 'path');
    for my $g (_rows($us->{sudo_members}, 'group')) {
        my @m = ref $g->{members} eq 'ARRAY' ? @{ $g->{members} } : ref $g->{value} eq 'ARRAY' ? @{ $g->{value} } : ();
        $put->($node, 'sudo_members', "$g->{group}:$_", 'member') for @m;
    }
    for my $ak (_rows($us->{authorized_keys}, 'path')) {
        my $user = $ak->{user} // '?';
        $put->($node, 'keys', "$user " . ($_->{fingerprint} // '?'), join(' ', ($_->{type} // '?'), ($_->{comment} // ''), "($ak->{path}" . (defined $ak->{mode} ? " mode=$ak->{mode}" : '') . ')')) for @{ ref $ak->{keys} eq 'ARRAY' ? $ak->{keys} : [] };
        $put->($node, 'keys', "$user (unread)", "$ak->{path}: $ak->{error}") if $ak->{error};
    }
    if (ref $us->{sshd} eq 'HASH') { $put->($node, 'sshd', $_, $us->{sshd}{$_}) for sort keys %{ $us->{sshd} } }
    $put->($node, 'sshd', 'sshd_config', $us->{sshd_config}{sha256} . ' mode=' . ($us->{sshd_config}{mode} // '?')) if ref $us->{sshd_config} eq 'HASH' && $us->{sshd_config}{sha256};
    # persistence
    $put->($node, 'units', $_->{path} // $_->{unit} // $_->{name}, join(' ', ($_->{sha256} // ()), 'state=' . ($_->{unit_state} // $_->{enabled} // '?'), 'active=' . ($_->{active} // '?'), (@{ $_->{enabled_by} // [] } ? 'enabled_by=' . join(',', @{ $_->{enabled_by} }) : ()))) for _rows(ref $pe->{units} eq 'HASH' ? $pe->{units}{foreign} : $pe->{units}, 'path');
    $put->($node, "units", "transient:$_->{name}", "a transient unit that is not Hearth's") for grep { $_->{name} !~ /^session-[a-z]*\d+\.scope$/ } _rows(ref $pe->{transient} eq "HASH" ? $pe->{transient}{other} : undef);   # a login session's scope comes and goes with every ssh (the collector's own included)
    $put->($node, 'timers', $_->{unit} // $_->{name}, 'active') for _rows(ref $pe->{timers} eq 'HASH' ? $pe->{timers}{active} : $pe->{timers}, 'unit');
    my $cron = ref $pe->{cron} eq 'HASH' ? $pe->{cron} : { files => $pe->{cron} };
    $put->($node, 'cron', $_->{path}, ($_->{sha256} // '?') . ' ' . ($_->{package} ? $_->{package} : 'FOREIGN')) for grep { defined $_->{path} } _rows($cron->{files}, 'path');
    $put->($node, 'cron', "user:$_->{user}", $_->{sha256} // '?') for grep { defined $_->{user} } _rows($cron->{user_crontabs}, 'user');
    $put->($node, 'rc_local', 'rc.local', ($pe->{rc_local}{sha256} // 'present') . ($pe->{rc_local}{executable} ? ' executable' : '')) if ref $pe->{rc_local} eq 'HASH' && $pe->{rc_local}{present};
    $put->($node, 'ld_so_preload', 'ld.so.preload', $pe->{ld_so_preload}{sha256} // 'present') if ref $pe->{ld_so_preload} eq 'HASH' && $pe->{ld_so_preload}{present};
    $put->($node, 'profile_d', $_->{path}, $_->{sha256} // '?') for grep { defined $_->{path} } _rows(ref $pe->{profile_d} eq 'HASH' ? $pe->{profile_d}{foreign} : undef, 'path');
    $put->($node, 'profile_d', '/etc/environment', $pe->{environment}{sha256}) if ref $pe->{environment} eq 'HASH' && $pe->{environment}{sha256};
    if (defined(my $aj = $pe->{at_jobs})) { $put->($node, "at_jobs", "count", $aj) if $aj =~ /^\d+$/ && $aj > 0 }
    $put->($node, 'kernel_modules', 'set', $pe->{kernel_modules}{set_sha256}) if ref $pe->{kernel_modules} eq 'HASH' && $pe->{kernel_modules}{set_sha256};
    # network
    for my $l (_rows($ne->{listening} // $ne->{listeners})) {
        # keyed by the unit where the socket belongs to a service (a daemon's process name may change as it forks), else the process
        my $who = ($l->{unit} // "") =~ /\.service$/ ? $l->{unit} : ($l->{process} // "?");
        my $k = join ":", ($l->{proto} // "tcp"), ($l->{address} // $l->{addr} // "*"), ($l->{port} // "?"), $who;
        $put->($node, "listeners", $k, ($l->{expected} ? "expected" . ($l->{why} ? " ($l->{why})" : "") : "UNEXPECTED" . ($l->{package} ? " ($l->{package})" : $l->{exe} ? " ($l->{exe})" : "")) . ($who ne ($l->{process} // "?") ? " process=$l->{process}" : ""));
    }
    $put->($node, 'outbound', ($_->{peer} // '?') . ':' . ($_->{port} // '?'), $_->{process} // '?') for _rows(ref $ne->{outbound} eq 'HASH' ? $ne->{outbound}{outside} : $ne->{outbound});
    my $nft = ref $ne->{nft} eq 'HASH' ? $ne->{nft} : {};
    $put->($node, 'nft', 'ruleset', $nft->{ruleset_sha256} // $ne->{nft_hash}) if defined($nft->{ruleset_sha256} // $ne->{nft_hash});
    $put->($node, 'nft', "table:$_->{name}", 'foreign') for _rows($nft->{foreign_tables});
    $put->($node, 'nft', 'drift', join('; ', @{ $nft->{drift} })) if ref $nft->{drift} eq 'ARRAY' && @{ $nft->{drift} };
    $put->($node, 'nft', 'note', $nft->{note}) if defined $nft->{note} && length $nft->{note};
    $put->($node, 'network_files', 'hosts', $ne->{hosts}{sha256}) if ref $ne->{hosts} eq 'HASH' && $ne->{hosts}{sha256};
    if (ref $ne->{resolv} eq 'HASH') {
        $put->($node, 'network_files', 'resolv', $ne->{resolv}{sha256}) if $ne->{resolv}{sha256};
        $put->($node, 'network_files', 'nameservers', join(' ', @{ $ne->{resolv}{nameservers} // [] })) if ref $ne->{resolv}{nameservers} eq 'ARRAY';
    }
    $put->($node, 'routes', $_->{name}, 'route') for _rows($ne->{routes});
    # files
    my $su = ref $fi->{setuid} eq 'HASH' ? $fi->{setuid} : { entries => $fi->{setuid} };
    my %unowned = map { $_->{path} => $_ } grep { defined $_->{path} } _rows($su->{unowned}, 'path');
    for my $e (grep { defined $_->{path} } _rows($su->{entries}, 'path')) {
        my $u = $unowned{ $e->{path} };
        $put->($node, 'setuid', $e->{path}, join(' ', 'mode=' . ($e->{mode} // '?'), $u ? ('owner=' . ($u->{owner} // '?'), 'UNOWNED', ($u->{sha256} // ())) : $e->{package} ? $e->{package} : 'UNOWNED'));
    }
    $put->($node, 'world_writable', $_->{path} // $_->{name}, 'mode=' . ($_->{mode} // '?') . (defined $_->{owner} ? " owner=$_->{owner}" : '') . ($_->{type} ? " $_->{type}" : '')) for _rows(ref $fi->{world_writable} eq 'HASH' ? $fi->{world_writable}{entries} : $fi->{world_writable}, 'path');
    my $he = ref $fi->{hearth_etc} eq 'HASH' ? $fi->{hearth_etc} : { entries => $fi->{hearth_modes} };
    $put->($node, 'hearth_modes', $_->{path}, 'mode=' . ($_->{mode} // '?') . ' owner=' . ($_->{owner} // '?') . ($_->{type} && $_->{type} ne 'file' ? " $_->{type}" : '')) for grep { defined $_->{path} } _rows($he->{entries}, 'path');
    $put->($node, 'hearth_modes', "LOOSE:$_->{name}", 'a secret readable beyond root') for _rows($he->{loose_modes});
    $put->($node, 'temp_executables', $_->{path}, 'mode=' . ($_->{mode} // '?') . ' owner=' . ($_->{owner} // '?')) for grep { defined $_->{path} } _rows($fi->{temp_executables}, 'path');
    $put->($node, 'etc_changed', $_->{name}, 'newer than the last apply') for _rows(ref $fi->{etc_changed_since_apply} eq 'HASH' ? $fi->{etc_changed_since_apply}{paths} : $fi->{etc_newer_than_apply});
    # access: who asked the fleet listener and who got in over ssh -- the pairs, never the counts (those churn)
    if (ref $ac->{fleet} eq 'HASH') {
        $put->($node, 'fleet_askers', $_, 'asked') for sort keys %{ ref $ac->{fleet}{asks} eq 'HASH' ? $ac->{fleet}{asks} : {} };
        $put->($node, 'fleet_askers', "$_->{label}\@$_->{from}", 'seen') for grep { defined $_->{label} } _rows($ac->{fleet}{masters_seen}, 'label');
        $put->($node, 'fleet_refused', join(' ', $_->{from} // '?', $_->{what} // '?', $_->{why} // '?'), 'refused') for _rows($ac->{fleet}{refused});
    }
    if (ref $ac->{ssh} eq 'HASH' && ref $ac->{ssh}{accepted} eq 'HASH') {
        $put->($node, 'ssh_accepted', join(' ', $_->{user} // '?', 'from', $_->{source} // '?', $_->{method} // '?', ($_->{fingerprint} // ())), 'accepted') for _rows($ac->{ssh}{accepted}{sessions});
    }
    # app -- the identity facts are the suite's (every identity node reads the same database), so they are keyed under
    # the pseudo-node 'identity' once, not once per node; of the token counts only the admin tokens are diffed (a new one
    # means a step-up happened) -- access, refresh, app and personal tokens come and go with ordinary use
    my $id = ref $ap->{identity} eq 'HASH' ? $ap->{identity} : {};
    my $suite_node = 'identity';
    $put->($suite_node, 'admins', $_->{email}, '2fa=' . ($_->{second_factor} // $_->{second_factor_kinds} // 'none') . (defined $_->{status} ? " status=$_->{status}" : '')) for grep { defined $_->{email} } _rows($id->{admins}, 'email');
    my $oauth = ref $id->{oauth} eq 'HASH' ? $id->{oauth} : {};
    $put->($suite_node, 'oauth_clients', $_->{client_id} // $_->{id}, join(' ', ($_->{name} // '?'), 'kind=' . ($_->{kind} // '?'), ($_->{public} ? 'public' : ()), ($_->{registered_by} ? "by=$_->{registered_by}" : ()))) for grep { defined($_->{client_id} // $_->{id}) } _rows($oauth->{apps} // $id->{oauth_clients}, 'client_id');
    $put->($suite_node, 'oauth_clients', $_->{client_id}, ($_->{name} // '?') . ' (a suite client)') for grep { defined $_->{client_id} } _rows($oauth->{suite}, 'client_id');
    if (ref $id->{roles} eq 'HASH') { $put->($suite_node, 'role_counts', $_, $id->{roles}{$_}) for sort keys %{ $id->{roles} } }
    if (ref $id->{tokens} eq 'HASH') { $put->($suite_node, 'token_counts', $_, $id->{tokens}{$_}) for grep { /^admin/ } sort keys %{ $id->{tokens} } }
    my $bi = ref $ap->{badips} eq 'HASH' ? $ap->{badips} : {};
    $put->($node, 'badips', $_, $bi->{$_}) for grep { defined $bi->{$_} } qw(role daemon_active table_loaded);
    my $dns = ref $ap->{dns} eq 'HASH' ? $ap->{dns} : {};
    $put->('dns', 'zones', $_->{name}, 'records=' . ($_->{records} // '?') . (defined $_->{sha256} ? " sha256=$_->{sha256}" : defined $_->{hash} ? " hash=$_->{hash}" : '')) for grep { defined $_->{name} } _rows($dns->{zones});   # the dns pool serves one set of zones: keyed once
}

sub _outside_sets ($put, $o) {
    for my $e (sort keys %{ $o->{edges} // {} }) {
        my $E = $o->{edges}{$e};
        for my $p (sort { $a <=> $b } keys %{ $E->{ports} // {} }) {
            my $P = $E->{ports}{$p};
            $put->('-', 'outside_ports', "$e:tcp:$p", "$P->{state} (expected $P->{expected})" . ($P->{via_jumper} ? ' via the jumper' : ''));
        }
        $put->('-', 'top100', "$e:tcp:$_", 'open') for @{ $E->{top100}{open} // [] };
        $put->('-', 'dns_service', "$e:$_", $E->{dns}{$_}{status} // '-') for grep { $E->{dns}{$_} } qw(udp53 tcp53);
        $put->('-', 'recursion', $e, ($E->{dns}{recursion}{status} // '-') . (@{ $E->{dns}{recursion}{answers} // [] } ? ' WITH ANSWERS' : '')) if $E->{dns}{recursion};
        for my $z (sort keys %{ $E->{zones} // {} }) {
            my $Z = $E->{zones}{$z};
            $put->('-', 'axfr', "$e:$z", $Z->{axfr}{verdict} // '-');
            $put->('-', 'dns_records', "$e:$z:DNSSEC", $Z->{dnssec} // '-');
            $put->('-', 'dns_records', "$e:$z:\U$_", join(' ; ', @{ $Z->{$_} // [] }) || '(none)') for qw(ns mx caa spf dmarc);
            $put->('-', 'dns_records', "$e:$z:TXT", join(' ; ', grep { !/^"?v=spf1/i } @{ $Z->{txt} // [] }) || '(none)');
            $put->('-', 'dns_records', "$e:$z:DKIM:$_", join(' ; ', @{ $Z->{dkim}{$_} }) || '(none)') for sort keys %{ $Z->{dkim} // {} };
        }
        for my $p (sort { $a <=> $b } keys %{ $E->{mail_tls} // {} }) {
            my $m = $E->{mail_tls}{$p};
            _tls_sets($put, "$e:mail:$p", $m->{tls}, $m->{x509}, $m->{tls11});
        }
        # listed or not: a list that answers a public resolver with its error code one night and NXDOMAIN the next must not flap the diff
        $put->("-", "dnsbl", "$e $_", ($E->{dnsbl}{$_}{verdict} // "-") eq "listed" ? "LISTED" : "not listed") for sort keys %{ $E->{dnsbl} // {} };
        $put->('-', 'relay', $e, ($E->{relay}{verdict} // '-') . ($E->{relay}{rcpt} ? " ($E->{relay}{rcpt}{code})" : '')) if $E->{relay};
        $put->('-', 'mail_ports', "$e:tcp:$_", $E->{nc}{$_}{state} // '-') for sort { $a <=> $b } keys %{ $E->{nc} // {} };
    }
    for my $site (sort keys %{ $o->{sites} // {} }) {
        for my $e (sort keys %{ $o->{sites}{$site} }) {
            my $S = $o->{sites}{$site}{$e};
            _tls_sets($put, "$e:$site:443", $S->{tls}, $S->{x509}, $S->{tls11});
            if (my $h = $S->{headers}) {
                next unless $h->{status} || $h->{error};
                $put->('-', 'headers', "$e:$site:status", $h->{status} // "error: $h->{error}");
                $put->('-', 'headers', "$e:$site:$_", 'present') for @{ $h->{present} // [] };
                $put->('-', 'headers', "$e:$site:$_", 'MISSING') for @{ $h->{missing} // [] };
                $put->('-', 'headers', "$e:$site:server", $h->{server}) if defined $h->{server};
            }
            if (my $h = $S->{http}) { $put->('-', 'http_redirect', "$e:$site", ($h->{status} // "error: " . ($h->{error} // '?')) . ($h->{location} ? " -> $h->{location}" : '')) }
        }
    }
}
sub _tls_sets ($put, $key, $tls, $x509, $tls11) {
    if ($tls) {
        $put->('-', 'tls', $key, $tls->{connected}
            ? join(' ', $tls->{protocol} // '?', 'verify=' . ($tls->{verify_code} // '?') . (($tls->{verify_code} // 0) ? " ($tls->{verify_text})" : ''), 'issuer=' . ($x509->{issuer} // $tls->{chain}[0]{issuer} // '?'))
            : 'NOT CONNECTED (' . ($tls->{error} // '?') . ')');
    }
    $put->('-', 'cert_expiry', $key, $x509->{not_after}) if $x509 && $x509->{not_after};
    $put->('-', 'tls11', $key, $tls11->{verdict} . ($tls11->{by} ? " ($tls11->{by})" : '')) if $tls11 && $tls11->{verdict};
}

# ---- the allowlist -----------------------------------------------------------------------------
sub load_allowlist ($path) {
    return [] unless defined $path && -f $path;
    my $y = YAML::XS::LoadFile($path);
    return [] unless ref $y eq 'ARRAY';
    for my $i (0 .. $#$y) {
        my $e = $y->[$i];
        die "allowlist entry $i is not a mapping\n" unless ref $e eq 'HASH' && ref $e->{match} eq 'HASH';
        die "allowlist entry $i needs match.section\n" unless defined $e->{match}{section};
        die "allowlist entry $i needs a why\n" unless defined $e->{why} && length $e->{why};
    }
    return $y;
}
sub _glob_re ($g) { my $r = quotemeta $g; $r =~ s/\\\*/.*/g; $r =~ s/\\\?/./g; return qr/^$r$/ }
sub known_by ($allow, $suite, $node, $section, $key) {
    for my $e (@$allow) {
        my $m = $e->{match};
        next if defined $m->{suite} && $m->{suite} ne '*' && $m->{suite} ne $suite;
        next if $m->{section} ne '*' && $m->{section} ne $section;
        next if defined $m->{node_glob} && $node !~ _glob_re($m->{node_glob});
        next if defined $m->{key} && $key !~ _glob_re($m->{key});
        return $e;
    }
    return undef;
}

# ---- the diff ----------------------------------------------------------------------------------
sub diff ($before_dir, $after_dir, %o) {
    my $allow = $o{allowlist} // [];
    my $suite = $o{suite} // '-';
    # list context on purpose: a scalar glob is an iterator whose state outlives the call
    my @earlier = defined $before_dir && -d $before_dir ? (glob("$before_dir/*.json"), glob("$before_dir/nodes/*.json")) : ();
    my $baseline = !@earlier;
    my $B = $baseline ? {} : sets_of_run($before_dir);
    my $A = sets_of_run($after_dir);
    my %r = (suite => $suite, baseline => $baseline ? JSON::PP::true : JSON::PP::false, before => $before_dir, after => $after_dir, added => [], removed => [], changed => [], known => [], errors => [], blind_spots => []);
    my %all = map { $_ => 1 } keys %$B, keys %$A;
    for my $ns (sort keys %all) {
        my ($node, $section) = split /\|/, $ns, 2;
        my $class = $SECTION{$section} ? $SECTION{$section}[0] : 'hygiene';
        my ($b, $a) = ($B->{$ns} // {}, $A->{$ns} // {});
        for my $k (sort keys %{ { %$b, %$a } }) {
            my $kind = !exists $b->{$k} ? 'added' : !exists $a->{$k} ? 'removed' : $b->{$k} ne $a->{$k} ? 'changed' : next;
            next if $kind eq 'removed' && $ADDED_ONLY{$section};
            my $item = { kind => $kind, node => $node, section => $section, class => $class, key => $k, before => $b->{$k}, after => $a->{$k} };
            if (my $e = known_by($allow, $suite, $node, $section, $k)) { $item->{why} = $e->{why}; $item->{by} = $e->{by}; push @{ $r{known} }, $item }
            else { push @{ $r{$kind} }, $item }
        }
    }
    if (my $e = read_json("$after_dir/errors.json")) { @{ $r{errors} } = @{ ref $e eq 'ARRAY' ? $e : [] } }
    for my $f (sort glob("$after_dir/nodes/*.json")) {
        my $facts = read_json($f) or next;
        my ($node) = $f =~ m{([^/]+)\.json$};
        push @{ $r{blind_spots} }, { node => $node, section => $_->{section} // '?', why => $_->{why} // '?' } for @{ ref $facts->{missing} eq 'ARRAY' ? $facts->{missing} : [] };
        push @{ $r{blind_spots} }, { node => $node, section => 'all', why => "did not answer: $facts->{error}" } if defined $facts->{error} && length $facts->{error};
    }
    my %by_class;
    for my $kind (qw(added removed changed)) { $by_class{ $_->{class} }{$kind}++ for @{ $r{$kind} } }
    $r{counts} = { added => scalar @{ $r{added} }, removed => scalar @{ $r{removed} }, changed => scalar @{ $r{changed} }, known => scalar @{ $r{known} }, errors => scalar(grep { ($_->{severity} // '') ne 'note' } @{ $r{errors} }), notes => scalar(grep { ($_->{severity} // '') eq 'note' } @{ $r{errors} }), blind_spots => scalar @{ $r{blind_spots} }, by_class => \%by_class };
    $r{empty} = ($r{counts}{added} || $r{counts}{removed} || $r{counts}{changed} || $r{counts}{errors}) ? JSON::PP::false : JSON::PP::true;
    return \%r;
}

# ---- diff.md -----------------------------------------------------------------------------------
sub render_md ($r, %o) {
    my $cap = $o{cap} // 200;
    my $date = $o{date} // '';
    my @md;
    push @md, "# Sentry diff -- $r->{suite} -- $date", '';
    if ($r->{baseline}) { push @md, '**First collection: there is nothing earlier to compare against. Everything below is the inventory, listed as "added".**', '' }
    else { push @md, "Compared against the previous collection" . ($r->{before} ? " ($r->{before})" : '') . '.', '' }
    my $c = $r->{counts};
    push @md, "**" . ($r->{empty} ? 'No change.' : "Changes: $c->{added} added, $c->{removed} removed, $c->{changed} changed.") . "** Known (allowlisted): $c->{known}. Collection errors: $c->{errors}" . ($c->{notes} ? " (+$c->{notes} notes)" : '') . ". Blind spots: $c->{blind_spots}.", '';
    my %group;
    for my $kind (qw(added removed changed)) { push @{ $group{ $_->{class} } }, $_ for @{ $r->{$kind} } }
    for my $class (@CLASS_ORDER) {
        my @items = @{ $group{$class} // [] } or next;
        push @md, "## $CLASS_TITLE{$class} (" . scalar(@items) . ')', '';
        _render_items(\@md, \@items, $cap);
    }
    if (@{ $r->{known} }) {
        push @md, "## $CLASS_TITLE{known} (" . scalar(@{ $r->{known} }) . ')', '';
        _render_items(\@md, $r->{known}, $cap, 1);
    }
    if (@{ $r->{errors} } || @{ $r->{blind_spots} }) {
        push @md, '## Blind spots (what this collection could not see)', '';
        push @md, "- collection error `$_->{step}`: $_->{why}" . ($_->{stderr} ? " -- " . ($_->{stderr} =~ s/\n/ | /gr) : '') for grep { ($_->{severity} // '') ne 'note' } @{ $r->{errors} };
        push @md, "- note `$_->{step}`: $_->{why}" for grep { ($_->{severity} // '') eq 'note' } @{ $r->{errors} };
        push @md, "- $_->{node}: section `$_->{section}` not read: $_->{why}" for @{ $r->{blind_spots} };
        push @md, '';
    }
    my $bc = $c->{by_class};
    push @md, '## Counts', '';
    for my $class (grep { $bc->{$_} } @CLASS_ORDER) {
        push @md, "- $CLASS_TITLE{$class}: " . join(', ', map { "$_ " . ($bc->{$class}{$_} // 0) } qw(added removed changed));
    }
    push @md, "- known: $c->{known}; errors: $c->{errors}; blind spots: $c->{blind_spots}";
    push @md, '';
    return join "\n", @md;
}
sub _render_items ($md, $items, $cap, $known = 0) {
    my %by;
    push @{ $by{ $_->{node} }{ $_->{section} } }, $_ for @$items;
    for my $node (sort { ($a eq '-') <=> ($b eq '-') || $a cmp $b } keys %by) {
        push @$md, '### ' . ($node eq '-' ? 'the suite (outside-in, metrics, accounts, zones)' : "node $node"), '';
        for my $section (sort keys %{ $by{$node} }) {
            my @it = @{ $by{$node}{$section} };
            my $what = $SECTION{$section} ? $SECTION{$section}[1] : $section;
            push @$md, "**$section** -- $what (" . scalar(@it) . ')', '';
            my $n = 0;
            for my $i (@it) {
                if (++$n > $cap) { push @$md, '- ... and ' . (@it - $cap) . ' more (diff.json has them all)'; last }
                my $line = "- [$i->{kind}] `$i->{key}`";
                $line .= $i->{kind} eq 'changed' ? ": `" . _short($i->{before}) . "` -> `" . _short($i->{after}) . "`" : $i->{kind} eq 'added' ? ': `' . _short($i->{after}) . '`' : ' (was `' . _short($i->{before}) . '`)';
                $line .= " -- known: $i->{why}" . ($i->{by} ? " ($i->{by})" : '') if $known;
                push @$md, $line;
            }
            push @$md, '';
        }
    }
}
sub _short ($s) { $s //= '-'; $s =~ s/`/'/g; return length $s > 160 ? substr($s, 0, 157) . '...' : $s }

1;
