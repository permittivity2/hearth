# Joining a node: `hearth export` on node a (a YAML bundle with the suite's identity),
# `hearth import` on node b (config drop-ins, secrets, the CA). Idempotent; refuses junk;
# refuses to export a database that only listens on localhost.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use YAML::XS ();
use Hearth::Config;
use Hearth::Features;
use Hearth::Util qw(spew_atomic slurp run_cmd read_secret);
use Hearth::Join;

my ($orc) = run_cmd('openssl', 'version');
plan skip_all => 'openssl is not installed' if $orc != 0;
my $root = "$FindBin::Bin/..";
require Hearth::CLI;
{ package FakeNode; sub hostname { 'node-a' } }

# ---- node a: the suite's database node, with the CA
my $a = tempdir(CLEANUP => 1);
mkdir "$a/$_" for qw(config.d features secrets ca tls dkim dkim/home.test);
spew_atomic("$a/dkim/home.test/hearth1.private", "-----BEGIN PRIVATE KEY-----\nk1\n-----END PRIVATE KEY-----\n", 0640); spew_atomic("$a/dkim/home.test/hearth1.public", "-----BEGIN PUBLIC KEY-----\np1\n-----END PUBLIC KEY-----\n");
spew_atomic("$a/dkim/home.test/stray.txt", "not a key\n");
chmod 0700, "$a/secrets";
spew_atomic("$a/hearth.conf", "base_domain: home.test\ninclude: $a/config.d/\n");
spew_atomic("$a/features/$_.yml", slurp("$root/features/$_.yml")) for qw(certificates db);
spew_atomic("$a/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n  password_file: $a/secrets/db.password\n");
spew_atomic("$a/config.d/db.yml", "features:\n  db:\n    enabled: true\n");
spew_atomic("$a/config.d/certificates.yml", "features:\n  certificates:\n    enabled: true\n");
spew_atomic("$a/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n    dkim_selector: hearth1\n");
spew_atomic("$a/secrets/db.password", "db-secret-1\n", 0600); spew_atomic("$a/secrets/mail.password", "mail-secret-1\n", 0600); spew_atomic("$a/secrets/backup.passphrase", "never-exported\n", 0600);
run_cmd('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '30', '-subj', '/O=Hearth/CN=Hearth CA home.test',
        '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', "$a/ca/ca.key", '-out', "$a/ca/ca.crt");

sub cli_for ($conf, $features) { my $cfg = Hearth::Config->new(conf_path => $conf); return bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg, features => Hearth::Features->new(dir => $features), node => bless({}, 'FakeNode') }, 'Hearth::CLI' }
sub with_env ($dir, $code) {
    local $ENV{HEARTH_CONF} = "$dir/hearth.conf"; local $ENV{HEARTH_FEATURES_DIR} = "$dir/features"; local $ENV{HEARTH_SECRETS_DIR} = "$dir/secrets";
    local $ENV{HEARTH_CA_DIR} = "$dir/ca"; local $ENV{HEARTH_TLS_DIR} = "$dir/tls"; local $ENV{HEARTH_DKIM_DIR} = "$dir/dkim"; local $ENV{HEARTH_STATE} = "$dir/state.yml"; local $ENV{HEARTH_SYSTEMD_ETC} = "$dir/etc"; local $ENV{HEARTH_NO_ROOT_CHECK} = 1;
    return $code->();
}

# the database only listens on localhost: refused
my $err = with_env($a, sub { my $j = Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features")); eval { $j->bundle }; $@ });
like $err, qr/export: the database listens on localhost only\. Set features\.db\.listen/, 'no export without a reachable database address';
spew_atomic("$a/config.d/db.yml", "features:\n  db:\n    enabled: true\n    listen: [203.0.113.9]\n    allow: [203.0.113.0/24]\n");
my $bundle = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
like $bundle, qr/^# hearth export -- the suite\x27s identity for another node; `sudo hearth import` reads it on stdin\.\n# CONTAINS SECRETS: pipe it, do not keep it\. hearthd \d+\.\d+\.\d+, \d{4}-\d\d-\d\d \d\d:\d\d on node-a\.\n---\n/, 'header' or diag $bundle;
my $b = YAML::XS::Load($bundle);
is $b->{hearth_export}, 1, 'marker'; is $b->{base_domain}, 'home.test', 'base_domain';
is_deeply $b->{database}, { host => '203.0.113.9', port => 5432, name => 'hearth', user => 'hearth' }, 'the database with the listen address, never 127.0.0.1';
is_deeply $b->{secrets}, { 'db.password' => 'db-secret-1', 'mail.password' => 'mail-secret-1' }, 'the suite role passwords; never the backup passphrase';
like $b->{ca}{key}, qr/^-----BEGIN (EC )?PRIVATE KEY-----/, 'CA key'; like $b->{ca}{cert}, qr/^-----BEGIN CERTIFICATE-----/, 'CA cert'; ok !exists $b->{fleet}, 'no fleet block when none';
is_deeply $b->{dkim}, { 'home.test' => { hearth1 => { private => "-----BEGIN PRIVATE KEY-----\nk1\n-----END PRIVATE KEY-----\n", public => "-----BEGIN PUBLIC KEY-----\np1\n-----END PUBLIC KEY-----\n" } } }, 'the DKIM key pairs, only real ones';
is_deeply $b->{mail}, { dkim_selector => 'hearth1' }, 'and which selector signs';
# a node that itself points at a remote database exports that address
{
    spew_atomic("$a/config.d/database.yml", "database:\n  host: 203.0.113.10\n  port: 6432\n  name: hearth\n  user: hearth\n  password_file: $a/secrets/db.password\n");
    spew_atomic("$a/config.d/fleet.yml", "fleet:\n  nodes: [203.0.113.9, 203.0.113.11]\n  user: ops\n");
    my $b2 = YAML::XS::Load(with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle }));
    is_deeply $b2->{database}, { host => '203.0.113.10', port => 6432, name => 'hearth', user => 'hearth' }, 'remote address passed through';
    is_deeply $b2->{fleet}, { nodes => ['203.0.113.9', '203.0.113.11'], user => 'ops' }, 'fleet block carried';
    $bundle = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
}

# ---- node b: empty, joins
my $n = tempdir(CLEANUP => 1);
mkdir "$n/$_" for qw(config.d features secrets ca tls etc);
spew_atomic("$n/hearth.conf", "base_domain: example.com\ninclude: $n/config.d/\n");
spew_atomic("$n/features/$_.yml", slurp("$root/features/$_.yml")) for qw(certificates db);
my @ch = with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($bundle) });
like "@ch", qr/base_domain home\.test/, 'base_domain set'; like "@ch", qr/database 203\.0\.113\.10:6432\/hearth as hearth/, 'database set';
like "@ch", qr/wrote \Q$n\E\/secrets\/db\.password/, 'db password written'; like "@ch", qr/wrote \Q$n\E\/secrets\/mail\.password/, 'mail password written';
like "@ch", qr/imported the CA O ?= ?Hearth, CN ?= ?Hearth CA home\.test \(sha256 /, 'CA imported (OpenSSL 3.0 spaces its subject, 3.5 does not)'; unlike "@ch", qr/issued a certificate/, 'no certificate issued while the feature is off';
like "@ch", qr/fleet: 203\.0\.113\.9 203\.0\.113\.11/, 'fleet set';
like "@ch", qr/wrote DKIM key hearth1 for home\.test.*mail signs with DKIM selector hearth1/s, 'DKIM key and selector carried';
is slurp("$n/dkim/home.test/hearth1.private"), slurp("$a/dkim/home.test/hearth1.private"), 'same private key'; is((stat "$n/dkim/home.test/hearth1.private")[2] & 0777, 0640, 'private key 0640'); ok -f "$n/dkim/home.test/hearth1.public", 'public half too';
my $ncfg = with_env($n, sub { Hearth::Config->new(conf_path => "$n/hearth.conf")->load });
is $ncfg->{base_domain}, 'home.test', 'the drop-in overrides base_domain';
is_deeply $ncfg->{database}, { host => '203.0.113.10', port => 6432, name => 'hearth', user => 'hearth', password_file => "$n/secrets/db.password" }, 'database block';
is $ncfg->{features}{mail}{dkim_selector}, 'hearth1', 'mail selector set on b'; ok !$ncfg->{features}{mail}{enabled}, 'without enabling mail there';
is read_secret("$n/secrets/db.password"), 'db-secret-1', 'secret content'; is((stat "$n/secrets/db.password")[2] & 0777, 0600, 'secret mode');
is slurp("$n/ca/ca.crt"), slurp("$a/ca/ca.crt"), 'same CA certificate'; is((stat "$n/ca/ca.key")[2] & 0777, 0600, 'CA key mode');
ok !-e "$n/secrets/backup.passphrase", 'the backup passphrase stayed home';
# again: nothing
is_deeply [ with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($bundle) }) ], [], 'second import: nothing to change';
# a rotation on a travels: the new key, the selector, the retiring one
spew_atomic("$a/dkim/home.test/hearth2.private", "-----BEGIN PRIVATE KEY-----\nk2\n-----END PRIVATE KEY-----\n", 0640); spew_atomic("$a/dkim/home.test/hearth2.public", "-----BEGIN PUBLIC KEY-----\np2\n-----END PUBLIC KEY-----\n");
spew_atomic("$a/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n    dkim_selector: hearth2\n    dkim_retiring: { selector: hearth1, since: 1796600000 }\n");
$bundle = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
my @rot = with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($bundle) });
is_deeply \@rot, [ 'wrote DKIM key hearth2 for home.test', 'mail signs with DKIM selector hearth2 once enabled here (features.mail is written, mail stays off)' ], 'the rotation reaches b (mail is not on there yet)' or diag explain \@rot;
my $nm = with_env($n, sub { Hearth::Config->new(conf_path => "$n/hearth.conf")->load })->{features}{mail};
is $nm->{dkim_selector}, 'hearth2', 'b signs with hearth2'; is_deeply $nm->{dkim_retiring}, { selector => 'hearth1', since => 1796600000 }, 'and retires hearth1 with a';
is_deeply [ with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($bundle) }) ], [], 'again: nothing';
# a changed password on a: replaced on b
spew_atomic("$a/secrets/mail.password", "mail-secret-2\n", 0600);
$bundle = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
like join("\n", with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($bundle) })), qr/^replaced \Q$n\E\/secrets\/mail\.password$/, 'a changed secret is replaced, nothing else touched';
# junk
for my $junk ([ '', qr/not a hearth export bundle/ ], [ "hello: world\n", qr/no hearth_export marker/ ], [ "hearth_export: 1\n", qr/no base_domain/ ], [ "hearth_export: 1\nbase_domain: x.test\n", qr/no database block/ ]) {
    my $e = with_env($n, sub { eval { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($junk->[0]) }; $@ });
    like $e, $junk->[1], "refused: $junk->[1]";
}

# ---- through the CLI: export prints the bundle, import reads stdin
sub run (@argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) } close $o; close $e; return ($rc, $out, $err) }
{
    my ($rc, $out, $err) = with_env($a, sub { run('export') });
    is $rc, 0, 'hearth export ok' or diag $err; like $out, qr/^# hearth export/, 'prints the bundle';
    ($rc, $out, $err) = with_env($a, sub { run('export', 'x') }); is $rc, 2, 'export takes no arguments';
    my $in; open $in, '<', \$out if 0;
    my $bundle_out = (with_env($a, sub { run('export') }))[1];
    open my $fh, '<', \$bundle_out;
    { no warnings 'redefine'; local *Hearth::CLI::run = \&Hearth::CLI::run; }
    my $imp = with_env($n, sub { my $cli = cli_for("$n/hearth.conf", "$n/features"); $cli->{in} = $fh; my ($o2, $e2) = ('', ''); open my $oh, '>', \$o2; $cli->{out} = $oh; my $r = $cli->cmd_import; close $oh; [ $r, $o2 ] });
    is $imp->[0], 0, 'cmd_import ok'; like $imp->[1], qr/nothing to change: this node already has the suite\x27s identity/, 'idempotent through the CLI';
}

done_testing;
