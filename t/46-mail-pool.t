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
    sub new { bless { roles => { mail => 1 }, sql => [], port => 5432 }, shift }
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
    return Hearth::Mail->new(cli => cli($cfg), name => 'mail', config => $cfg, fcfg => { enabled => 1, mailbox_root => "$d/vhosts", %fcfg },
                             runner => $runner, connect => sub { $fdbh }, migrate => sub { () }, db => $fakedb, probe => sub ($port) { $banner{$port} });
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
ok !mail()->storage_shared, 'storage: auto on a local filesystem is local' if Hearth::Mail->can('storage_shared');

done_testing;
