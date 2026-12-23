# Several mail nodes (docs/mail.md, "Several mail nodes"): features.mail.storage and features.mail.vip.
# First the pool-of-one invariant -- with neither set and the mailbox root on the root filesystem, every
# file mail renders is byte-identical to what hearthd rendered before the pool work (the expectations under
# t/data/mail-pool-of-one/ were written by that code: HEARTH_WRITE_EXPECTATIONS=1 prove -l t/46-mail-pool.t
# rewrites them, which is only ever right when the change to today's rendering is meant). Then what shared
# storage and a vip change: Dovecot's settings for a network filesystem, the inet listeners for LMTP and
# SASL, Postfix pointed at the vip, the firewall's two source-restricted ports, the doctor's problems, the
# backup of the maildirs on the holder alone.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Mail;
use Hearth::DB;
use Hearth::Storage ();
use Hearth::VIP ();

my $root = "$FindBin::Bin/..";
my $expect_dir = "$root/t/data/mail-pool-of-one";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state secrets tls postfix dovecot dovecot/conf.d spool spool/private vhosts vip);
chmod 0700, "$d/secrets";
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(mail identity db firewall);
spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
spew_atomic("$d/dovecot/conf.d/10-auth.conf", "auth_mechanisms = plain\n!include auth-system.conf.ext\n");
spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n");          # the verbs ask the config whether mail is enabled
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets"; $ENV{HEARTH_TLS_DIR} = "$d/tls"; $ENV{HEARTH_POSTFIX_DIR} = "$d/postfix"; $ENV{HEARTH_DOVECOT_DIR} = "$d/dovecot"; $ENV{HEARTH_POSTFIX_QUEUE} = "$d/spool";
$ENV{HEARTH_DKIM_DIR} = "$d/dkim"; $ENV{HEARTH_OPENDKIM_CONF} = "$d/opendkim.conf"; $ENV{HEARTH_MAIL_GRANTS_STATE} = "$d/state/mail-grants.sql";
$ENV{HEARTH_VIP_DIR} = "$d/vip"; $ENV{HEARTH_DOVECOT_INDEXES} = "$d/indexes"; $ENV{HEARTH_MAIL_STORAGE_STATE} = "$d/state/mail-storage";

# ---- the fakes: the suite database, the db module, the commands mail runs, the filesystem under the mailbox root
my (@cmds, %pc, %active, %banner, @ifaces);
our ($FSTYPE, $MOUNTPOINT) = ('ext4', '/');            # what findmnt would say about the mailbox root
{
    no warnings 'redefine';
    *Hearth::Storage::fstype     = sub ($path) { return $FSTYPE };
    *Hearth::Storage::mountpoint = sub ($path) { return $MOUNTPOINT };
}
{
    package FakeSuiteDBH;
    sub new { bless { quota_table => 1 }, shift }
    sub selectrow_array ($self, $sql, @) { return ($self->{quota_table} ? 1 : 0) if $sql =~ /to_regclass/; die "unexpected query: $sql" }
}
{
    package FakeDBModule;
    our @ISA = ('Hearth::DB');     # the real ensure_role / role_doctor run over these fakes of the cluster
    sub new { bless { roles => { mail => 1 }, sql => [], port => 5432, fcfg => {}, config => Hearth::Config->new(conf_path => "$d/hearth.conf") }, shift }
    sub role_connect_error ($self, $role, $pw, $db = undef) { return $self->{connect_error} }
    sub local_port ($self) { return $self->{port} }
    sub role_exists ($self, $r) { return $self->{roles}{$r} ? 1 : 0 }
    sub superuser_sql ($self, $sql, $db = 'postgres') { push @{ $self->{sql} }, [ $db, $sql ]; '' }
}
my $fdbh = FakeSuiteDBH->new;
my $fakedb = FakeDBModule->new;
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, { argv => [@cmd], stdin => $opt->{stdin} };
    my $j = "@cmd";
    if ($cmd[0] eq 'postconf') {
        if ($cmd[1] eq '-h') { return exists $pc{ $cmd[2] } ? (0, "$pc{$cmd[2]}\n", '') : (1, '', "postconf: warning: $cmd[2]: unknown parameter") }
        if ($cmd[1] eq '-e') { for (@cmd[2 .. $#cmd]) { my ($k, $v) = /^(\S+) = (.*)$/s; $pc{$k} = $v } return (0, '', '') }
        if ($cmd[1] eq '-M') { my ($svc) = $cmd[2] =~ m{^([^/=]+)/inet}; if ($cmd[2] !~ /=/) { return $pc{"_svc.$svc"} ? (0, "$svc inet n - y - - smtpd\n", '') : (1, '', '') } $pc{"_svc.$svc"} = 1; return (0, '', '') }
        if ($cmd[1] eq '-P') { if (@cmd == 3 && $cmd[2] !~ /=/) { my ($svc, $k) = $cmd[2] =~ m{^([^/]+)/inet/([^/]+)$}; return exists $pc{"svc.$svc.$k"} ? (0, "$svc/inet/$k = $pc{\"svc.$svc.$k\"}\n", '') : (1, '', '') } for (@cmd[2 .. $#cmd]) { my ($svc, $k, $v) = m{^([^/]+)/inet/([^=]+)=(.*)$}s; $pc{"svc.$svc.$k"} = $v } return (0, '', '') }
        if ($cmd[1] eq '-MX') { my ($svc) = $cmd[2] =~ m{^([^/]+)/inet}; delete $pc{"_svc.$svc"}; return (0, '', '') }
    }
    if ($cmd[0] eq 'openssl') {
        my ($out) = map { $cmd[$_ + 1] } grep { $cmd[$_] eq '-out' } 0 .. $#cmd;
        if ($cmd[1] eq 'req') { my ($k) = map { $cmd[$_ + 1] } grep { $cmd[$_] eq '-keyout' } 0 .. $#cmd; spew_atomic($k, "KEY\n"); spew_atomic($out, "CERT\n"); return (0, '', '') }
        if ($cmd[1] eq 'genrsa') { spew_atomic($out, "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"); return (0, '', '') }
        if ($cmd[1] eq 'rsa') { spew_atomic($out, "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END PUBLIC KEY-----\n"); return (0, '', '') }
        return (0, '', '');
    }
    if ($cmd[0] eq 'doveconf') { return (0, 'ok', '') }
    if ($cmd[0] eq 'dovecot' && $cmd[1] eq '--version') { return (0, ($pc{_dovecot} // '2.4.2 (0962ed2104)') . "\n", '') }
    if ($j =~ /is-active -- (\S+)/) { return ($active{$1} ? 0 : 3, '', '') }
    if ($j eq 'ip -4 -o addr show scope global') { return (0, join('', map { "2: eth0    inet $_ brd 0.0.0.0 scope global eth0\\       valid_lft forever preferred_lft forever\n" } @ifaces), '') }
    if ($cmd[0] eq 'postqueue') { return (0, "Mail queue is empty\n", '') }
    return (0, '', '');
};
require Hearth::CLI;
sub cli ($cfg) { return bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI' }
sub mail (%fcfg) {
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    return Hearth::Mail->new(cli => cli($cfg), name => 'mail', config => $cfg, fcfg => { enabled => 1, mailbox_root => "$d/vhosts", fts => 0, %fcfg },
                             runner => $runner, connect => sub { $fdbh }, migrate => sub { () }, db => $fakedb, oauth_tables => 0, probe => sub ($port) { $banner{$port} });
}
sub run_verb ($m, @argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; $m->{cli}{out} = $o; $m->{cli}{err} = $e; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; close $e; $m->{cli}{out} = \*STDOUT; $m->{cli}{err} = \*STDERR; return ($rc, $out, $x, $err) }

# ---- the pool-of-one invariant ------------------------------------------------------------------------------
# Every rendering, with the temp directory written as @TMP@ so the files are the same on every machine.
sub renderings ($m) {
    my %r;
    $m->{dovecot_version} = '2.4'; $r{'dovecot-2.4.conf'} = $m->dovecot_conf('PW');
    $m->{dovecot_version} = '2.3'; $r{'dovecot-2.3.conf'} = $m->dovecot_conf('PW'); $r{'dovecot-2.3-sql.conf.ext'} = $m->dovecot_sql_ext('PW');
    delete $m->{dovecot_version};
    my $s = $m->postfix_settings;
    $r{'postfix-main.cf'} = join('', map { "$_ = $s->{$_}\n" } sort keys %$s);
    my %svc = $m->master_services;
    $r{'postfix-master.cf'} = join('', map { my ($line, $p) = @{ $svc{$_} }; "$_: $line\n" . join('', map { "  $_ = $p->{$_}\n" } sort keys %$p) } sort keys %svc);
    $r{'firewall-ports.txt'} = join('', map { "$_->{port}/$_->{proto}" . ($_->{from} ? ' from ' . join(', ', @{ $_->{from} }) : '') . "\n" } $m->firewall_ports);
    $r{'backup-paths.txt'} = join('', map { "$_\n" } $m->backup_paths);
    s/\Q$d\E/\@TMP\@/g for values %r;
    return \%r;
}
my %cases = (
    'single'  => sub { mail() },                                                         # one node, nothing set
    'edges'   => sub { spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  edges: [198.51.100.1, 198.51.100.2]\n"); my $m = mail(); $m },
);
my $write = $ENV{HEARTH_WRITE_EXPECTATIONS} ? 1 : 0;
for my $case (sort keys %cases) {
    local $FSTYPE = 'ext4'; local $MOUNTPOINT = '/';
    my $m = $cases{$case}->();
    my $r = renderings($m);
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");         # the edges case changes it
    for my $f (sort keys %$r) {
        my $path = "$expect_dir/$case/$f";
        if ($write) { make_path("$expect_dir/$case"); spew_atomic($path, $r->{$f}); pass "wrote $path"; next }
        ok -f $path, "expectation $case/$f exists" or next;
        is $r->{$f}, slurp($path), "pool of one ($case): $f is byte-identical to the committed rendering";
    }
}
if ($write) { done_testing; exit 0 }
ok -d $expect_dir, 'the expectations are committed';
ok !mail()->storage_shared, 'storage: auto on a local filesystem is local';
is mail()->storage_text, 'local', 'and says so';

# ---- shared storage: what Dovecot gets, both versions; auto by the filesystem, forced either way ----------------
{
    local $FSTYPE = 'nfs4'; local $MOUNTPOINT = "$d/vhosts";
    my $m = mail();
    ok $m->storage_shared, 'auto: an nfs4 root is shared'; is $m->storage_text, 'shared (nfs4)', 'named with the filesystem';
    my $c24 = $m->dovecot_conf('pw');
    like $c24, qr/^mail_inbox_path = \Q$d\E\/vhosts\/%\{user\|domain\}\/%\{user\|username\}\n# shared storage \(features\.mail\.storage\).*\n# stay on this node.*\nmail_index_path = \Q$d\E\/indexes\/%\{user\|domain\}\/%\{user\|username\}\nmmap_disable = yes\nmail_fsync = always\nlock_method = fcntl\n# quotas/m,
        '2.4: indexes on this node, no mmap, fsync always, fcntl locks -- right after the mail paths' or diag $c24;
    unlike $c24, qr/mail_nfs/, '2.4: not mail_nfs_index or mail_nfs_storage (the 2.4 documentation says to leave them off)';
    $m->{dovecot_version} = '2.3';
    my $c23 = $m->dovecot_conf('pw');
    like $c23, qr{^mail_location = maildir:\Q$d\E/vhosts/%d/%n:INDEX=\Q$d\E/indexes/%d/%n$}m, '2.3: INDEX= in mail_location';
    like $c23, qr/^mail_gid = vmail\n# shared storage .*\n.*\nmmap_disable = yes\nmail_fsync = always\nlock_method = fcntl\nfirst_valid_uid = 100$/m, '2.3: the same three settings';
    unlike $c23, qr/mail_index_path/, '2.3 has no mail_index_path';
    is mail(storage => 'local')->storage_shared, 0, 'storage: local overrides the filesystem';
    is mail(storage => 'SHARED')->storage_mode, 'shared', 'case does not matter';
    like join("\n", @{ mail(storage => 'sometimes')->check->{problems} }), qr/storage must be local, shared or auto \(got 'sometimes'\)/, 'a bad storage value is a problem';
    is_deeply mail()->check->{problems}, [], 'shared on its own mount: no problem' or diag explain mail()->check;
    is mail()->postfix_settings->{virtual_transport}, 'lmtp:unix:private/dovecot-lmtp', 'shared storage without a vip: postfix still uses the socket';
    is_deeply [ grep { $_->{from} } mail()->firewall_ports ], [], 'and the firewall opens nothing more';
    # forced shared with the root on the root filesystem: nothing is mounted there -- the doctor and prepare refuse
    local $FSTYPE = 'ext4'; local $MOUNTPOINT = '/';
    ok mail(storage => 'shared')->storage_shared, 'storage: shared forces it';
    like join("\n", @{ mail(storage => 'shared')->check->{problems} }), qr/^storage: \Q$d\E\/vhosts is to be shared but sits on the root filesystem \(nothing is mounted there\)$/m, 'doctor: refused (Storage::check says it)';
    eval { mail(storage => 'shared')->prepare };
    like $@, qr/^storage: \Q$d\E\/vhosts is to be shared but sits on the root filesystem \(nothing is mounted there\)\n\z/, 'prepare: refused before anything is written';
    ok !-e "$d/dovecot/conf.d/90-hearth.conf", 'nothing written';
}

# ---- prepare on shared storage: vmail's uid, the index root, the memory, the mount drop-ins; the mount goes missing ---
{
    local $FSTYPE = 'nfs4'; local $MOUNTPOINT = "$d/vhosts";
    my @rm;                                              # what Hearth::Storage::requires_mounts was asked
    no warnings 'redefine';
    local *Hearth::Storage::requires_mounts = sub ($unit, $path, $wanted) { push @rm, "$unit $path $wanted"; return ("drop-in on $unit " . ($wanted ? 'written' : 'removed')) };
    %pc = (inet_interfaces => 'all'); @cmds = ();
    my @ch = mail()->prepare;
    SKIP: {
        my ($ua) = grep { $_->{argv}[0] eq 'useradd' } @cmds;
        skip 'a vmail user exists on this machine', 2 unless $ua;
        if (defined getpwuid(5000)) { unlike "@{ $ua->{argv} }", qr/--uid/, 'uid 5000 is taken here: useradd picks one' }
        else { like "@{ $ua->{argv} }", qr/^useradd --system --uid 5000 --gid vmail --home-dir \Q$d\E\/vhosts /, 'vmail gets uid 5000 (Hearth::Storage::pinned_uid) while that uid is free: one owner on every node' }
        like "@ch", qr/created user vmail \(uid 5000, the same on every node of a pool\)|created user vmail$/, 'said so';
    }
    like "@ch", qr/created \Q$d\E\/indexes \(dovecot's indexes stay on this node\)/, 'the index root is made'; ok -d "$d/indexes", 'exists';
    like "@ch", qr/mailbox storage is shared \(nfs4\): dovecot keeps its indexes under \Q$d\E\/indexes, writes for a network filesystem/, 'the storage is named once';
    is_deeply \@rm, [ "dovecot.service $d/vhosts 1", "postfix.service $d/vhosts 1" ], 'RequiresMountsFor asked for dovecot and postfix';
    like "@ch", qr/drop-in on dovecot\.service written/, 'and what it changed is reported';
    is slurp("$d/state/mail-storage"), "shared\n", 'remembered';
    like slurp("$d/dovecot/conf.d/90-hearth.conf"), qr/^mail_index_path = /m, 'the written config carries the shared settings';
    @rm = (); my @again = grep { !/created (group|user) vmail|^drop-in/ } mail()->prepare;
    is_deeply \@again, [], 'second prepare: quiet' or diag explain \@again;
    # the mount goes missing: auto sees the root filesystem, the memory says shared -- refuse, never render for local
    {
        local $FSTYPE = 'ext4'; local $MOUNTPOINT = '/';
        ok mail()->storage_lost, 'the shared root turned up on the root filesystem';
        like join("\n", @{ mail()->check->{problems} }), qr/^\Q$d\E\/vhosts was on shared storage at the last apply and is on the root filesystem now: the mount is missing \(storage: local goes back on purpose\)$/m, 'doctor: the mount is missing';
        eval { mail()->prepare };
        like $@, qr/^\Q$d\E\/vhosts was on shared storage at the last apply and is on the root filesystem now -- the mount is missing/, 'prepare refuses';
        like slurp("$d/dovecot/conf.d/90-hearth.conf"), qr/^mail_index_path = /m, 'nothing was re-rendered';
        # going back on purpose
        @rm = (); my @back = mail(storage => 'local')->prepare;
        like "@back", qr/mailbox storage is local again \(storage: local\)/, 'storage: local goes back'; ok !-e "$d/state/mail-storage", 'the memory is gone';
        is_deeply \@rm, [ "dovecot.service $d/vhosts 0", "postfix.service $d/vhosts 0" ], 'the drop-ins asked off';
        unlike slurp("$d/dovecot/conf.d/90-hearth.conf"), qr/mail_index_path/, 'rendered for local storage again';
        is_deeply mail(storage => 'local')->check->{problems}, [], 'and the doctor is content';
    }
    ok((grep { $_->{what} =~ /dovecot's indexes/ && $_->{path} eq "$d/indexes" } mail()->data), 'the index root is data forget keeps unless --data');
}

# ---- the vip: postfix at the vip, dovecot's inet listeners, the firewall, the doctor, the backup on the holder ------
{
    local $FSTYPE = 'nfs4'; local $MOUNTPOINT = "$d/vhosts";
    @ifaces = ('198.51.100.11/24', '203.0.113.5/32');
    my $v = mail(vip => '198.51.100.240');
    is $v->vip, '198.51.100.240', 'the vip'; is $v->vip_net, '198.51.100.0/24', "its network, read off this node's interfaces";
    my $s = $v->postfix_settings;
    is $s->{virtual_transport}, 'lmtp:inet:198.51.100.240:24', 'postfix delivers over LMTP at the vip'; is $s->{smtpd_sasl_path}, 'inet:198.51.100.240:12345', 'and asks SASL there'; is $s->{smtpd_sasl_type}, 'dovecot', 'still dovecot';
    for my $ver ('2.4', '2.3') {
        $v->{dovecot_version} = $ver;
        my $c = $v->dovecot_conf('pw');
        like $c, qr/^# the mailbox endpoint is the pool's vip \(198\.51\.100\.240\).*\nservice lmtp \{\n  inet_listener lmtp \{\n    port = 24\n  \}\n\}\nservice auth \{\n  inet_listener sasl \{\n    port = 12345\n  \}\n\}\nservice imap-login \{/m,
            "dovecot $ver: inet listeners for LMTP and SASL, no address (every address, never the vip itself)" or diag $c;
        unlike $c, qr/unix_listener|198\.51\.100\.240:|address = /, "dovecot $ver: the sockets are gone, nothing binds the vip";
    }
    my @fw = $v->firewall_ports;
    is_deeply [ grep { $_->{port} == 24 || $_->{port} == 12345 } @fw ], [ { port => 24, proto => 'tcp', from => ['198.51.100.0/24'] }, { port => 12345, proto => 'tcp', from => ['198.51.100.0/24'] } ], "firewall: 24 and 12345 from the vip's network only";
    is_deeply [ map { $_->{port} } grep { !$_->{from} } @fw ], [ 25, 587, 143, 993 ], 'the public ports as before';
    is_deeply $v->check->{problems}, [], 'shared storage, the vip in a network of ours: no problem' or diag explain $v->check;
    like join("\n", @{ $v->check->{notes} }), qr/this node does not hold the vip 198\.51\.100\.240: the node that does serves IMAP and delivery and backs the mailboxes up/, 'not the holder: a note';
    # the holder: keepalived's flag (Hearth::VIP::holder_file) -- it alone backs the maildirs up
    spew_atomic("$d/vip/mail", "198.51.100.240\n");
    push @ifaces, '198.51.100.240/24';   # and the address is on this node: held() wants the flag and the address
    ok mail(vip => '198.51.100.240')->vip_held, 'held'; is_deeply [ mail(vip => '198.51.100.240')->backup_paths ], ["$d/vhosts"], 'the holder backs the maildirs up';
    unlike join("\n", @{ mail(vip => '198.51.100.240')->check->{notes} }), qr/does not hold/, 'no note on the holder';
    unlink "$d/vip/mail";
    pop @ifaces;
    is_deeply [ mail(vip => '198.51.100.240')->backup_paths ], [], 'another node holds it: this one does not'; is_deeply [ mail()->backup_paths ], ["$d/vhosts"], 'no vip: a pool of one holds everything';
    # the doctor: a vip needs shared storage; the vip must be in a network of ours; a bad address
    { local $FSTYPE = 'ext4'; local $MOUNTPOINT = '/';
      like join("\n", @{ mail(vip => '198.51.100.240')->check->{problems} }), qr/^a vip needs shared storage \(the mailboxes must be the same on every node\): mount it at \Q$d\E\/vhosts \(storage: auto sees a network filesystem\) or set storage: shared$/m, 'a vip with local storage: refused' }
    like join("\n", @{ mail(vip => '192.0.2.9')->check->{problems} }), qr/the vip 192\.0\.2\.9 is in none of this node's networks \(ip -4 addr\)/, 'a vip outside our networks';
    is_deeply [ grep { $_->{from} } mail(vip => '192.0.2.9')->firewall_ports ], [], 'and nothing is opened for it';
    like join("\n", @{ mail(vip => 'mail-vip')->check->{problems} }), qr/vip 'mail-vip' is not an IPv4 address/, 'not an address'; ok !defined mail(vip => 'mail-vip')->vip, 'and ignored';
    # the pool's endpoints are probed on this node while dovecot runs (the vip is the edge's business)
    %active = ('dovecot.service' => 1); %banner = (143 => '* OK Dovecot ready.', 24 => '220 mail.home.test Dovecot ready.', 12345 => "VERSION\t1\t2");
    is_deeply mail(vip => '198.51.100.240')->check->{problems}, [], 'lmtp and sasl answer: fine';
    %banner = (143 => '* OK Dovecot ready.');
    like join("\n", @{ mail(vip => '198.51.100.240')->check->{problems} }), qr/dovecot is running but lmtp \(24\) does not answer\ndovecot is running but the sasl listener \(12345\) does not answer/, 'both silent: two problems';
    is_deeply mail()->check->{problems}, [], 'without a vip they are not probed';
    %active = (); %banner = ();
    # status
    my ($rc, $out, $x) = run_verb(mail(vip => '198.51.100.240'), 'status');
    is $x, '', 'status runs' or diag $x;
    like $out, qr/^  storage:        shared \(nfs4\)\n  vip:            198\.51\.100\.240 held by another node \(lmtp 24, sasl 12345\)\n/m, 'status: the storage and the vip' or diag $out;
    ($rc, $out) = run_verb(mail(), 'status'); like $out, qr/^  storage:        shared \(nfs4\)\n  tls:/m, 'no vip: no vip line';
    # prepare: the postconf plan and the written dovecot file
    %pc = (inet_interfaces => 'all');
    mail(vip => '198.51.100.240')->prepare;
    is $pc{virtual_transport}, 'lmtp:inet:198.51.100.240:24', 'postconf set the transport'; is $pc{smtpd_sasl_path}, 'inet:198.51.100.240:12345', 'and the sasl path';
    like slurp("$d/dovecot/conf.d/90-hearth.conf"), qr/inet_listener sasl \{\n    port = 12345/, 'the dovecot file carries the listeners';
    # the edge listeners stay as they are: on every address (so reachable at the vip), trusted from the edges alone
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  edges: [198.51.100.1]\n");
    my $ev = mail(vip => '198.51.100.240');
    like $ev->dovecot_conf('pw'), qr/inet_listener imap_edge \{\n    port = 10143\n    haproxy = yes\n  \}/, 'edge listeners unchanged'; unlike $ev->dovecot_conf('pw'), qr/address =/, 'bound to every address: reachable at the vip';
    is_deeply [ map { "$_->{port}:" . join(',', @{ $_->{from} }) } grep { $_->{from} } $ev->firewall_ports ], [ '10025:198.51.100.1/32', '10143:198.51.100.1/32', '10587:198.51.100.1/32', '10993:198.51.100.1/32', '24:198.51.100.0/24', '12345:198.51.100.0/24' ],
        "firewall: the edge ports from the edges, LMTP and SASL from the vip's network";
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
    @ifaces = ();
    # forget takes the memory and the drop-ins with it
    my @rm; no warnings 'redefine'; local *Hearth::Storage::requires_mounts = sub ($unit, $path, $wanted) { push @rm, "$unit $wanted"; return () };
    mail()->forget;
    is_deeply \@rm, [ 'dovecot.service 0', 'postfix.service 0' ], 'forget: the drop-ins asked off'; ok !-e "$d/state/mail-storage", 'forget: the memory is gone';
}

# ---- full-text search on shared storage: the indexes (and so the Xapian index) beside the mail, or kept local ----
{
    local $FSTYPE = 'nfs4'; local $MOUNTPOINT = "$d/vhosts";
    my $m = mail(fts => 1);
    ok $m->fts_shared_index, 'fts on shared storage: the index goes beside the mail';
    like $m->dovecot_conf('pw'), qr/^mail_index_path = \Q$d\E\/vhosts\/\.indexes\/%\{user\|domain\}\/%\{user\|username\}\nmmap_disable = yes\nmail_fsync = always\nlock_method = fcntl/m, 'mail_index_path under <mailbox_root>/.indexes, still no mmap and fsync always';
    like $m->dovecot_conf('pw'), qr/beside the mail/, 'and the config says why';
    is $m->fts_dir('Ann@Home.Test'), "$d/vhosts/.indexes/home.test/ann", 'the account index dir';
    my $l = mail(fts => 1, fts_index => 'local');
    ok !$l->fts_shared_index, 'fts_index: local keeps them on the node';
    like $l->dovecot_conf('pw'), qr/^mail_index_path = \Q$d\E\/indexes\//m, 'the old local path'; is $l->fts_dir('ann@home.test'), "$d/indexes/home.test/ann", 'its dir';
    ok !mail(fts => 0)->fts_shared_index, 'fts off: never';
    my @vm; my $base = $m->{runner}; $m->{runner} = sub (@c) { if ($c[0] eq 'runuser') { push @vm, "@c[0..6]"; return $c[4] eq 'test' ? (1, '', '') : (0, '', '') } return $base->(@c) };
    File::Path::rmtree("$d/vhosts/.indexes");
    my @ch = $m->_prepare_storage("$d/vhosts");
    like $vm[0], qr/^runuser -u vmail -- test -d/, 'vmail looks (a container root may not see the share)';
    ok -d "$d/vhosts/.indexes", 'prepare makes the shared index directory'; like "@ch", qr/created \Q$d\E\/vhosts\/\.indexes/, 'and says so';
}

done_testing;
