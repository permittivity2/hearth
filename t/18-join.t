# Joining a node: `hearth export` on node a (a YAML bundle with the realm's identity),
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

# ---- node a: the realm's database node, with the CA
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
    local $ENV{HEARTH_THEME_ETC} = "$dir/theme"; local $ENV{HEARTH_CA_DIR} = "$dir/ca"; local $ENV{HEARTH_TLS_DIR} = "$dir/tls"; local $ENV{HEARTH_DKIM_DIR} = "$dir/dkim"; local $ENV{HEARTH_STATE} = "$dir/state.yml"; local $ENV{HEARTH_SYSTEMD_ETC} = "$dir/etc"; local $ENV{HEARTH_NO_ROOT_CHECK} = 1;
    return $code->();
}

# the database only listens on localhost: refused
my $err = with_env($a, sub { my $j = Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features")); eval { $j->bundle }; $@ });
like $err, qr/export: the database listens on localhost only\. Set features\.db\.listen/, 'no export without a reachable database address';
spew_atomic("$a/config.d/db.yml", "features:\n  db:\n    enabled: true\n    listen: [203.0.113.9]\n    allow: [203.0.113.0/24]\n");
my $bundle = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
like $bundle, qr/^# hearth export -- the realm\x27s identity for another node; `sudo hearth import` reads it on stdin\.\n# CONTAINS SECRETS: pipe it, do not keep it\. hearthd \d+\.\d+\.\d+, \d{4}-\d\d-\d\d \d\d:\d\d on node-a\.\n---\n/, 'header' or diag $bundle;
my $b = YAML::XS::Load($bundle);
is $b->{hearth_export}, 1, 'marker'; is $b->{base_domain}, 'home.test', 'base_domain';
is_deeply $b->{database}, { host => '203.0.113.9', port => 5432, name => 'hearth', user => 'hearth' }, 'the database with the listen address, never 127.0.0.1';
is_deeply $b->{secrets}, { 'db.password' => 'db-secret-1', 'mail.password' => 'mail-secret-1' }, 'the realm role passwords; never the backup passphrase';
ok((grep { $_ eq 'login.secret' } @{ +Hearth::Join::SECRETS }), 'the login secret is one of the secrets that travel (a pool of login nodes signs alike)');
ok((grep { $_ eq 'webmail.oauth_secret' } @{ +Hearth::Join::SECRETS }), 'the Roundcube OAuth client secret is a realm secret (one client for every webmail node)');
is_deeply [ sort grep { /^(?:dns|badips|mail|webmail)\.password$/ } @{ +Hearth::Join::SECRETS } ], [qw(badips.password dns.password mail.password webmail.password)],
    'the features\' role passwords travel: every node that uses a role carries the same one (docs/db.md, "Roles of the features on a shared database")';
ok((grep { $_ eq 'db.superuser.password' } @{ +Hearth::Join::SECRETS }), 'the cluster\'s superuser password travels: a node elsewhere provisions its roles with it');
like $b->{ca}{key}, qr/^-----BEGIN (EC )?PRIVATE KEY-----/, 'CA key'; like $b->{ca}{cert}, qr/^-----BEGIN CERTIFICATE-----/, 'CA cert'; ok !exists $b->{fleet}, 'no fleet block when none';
is_deeply $b->{dkim}, { 'home.test' => { hearth1 => { private => "-----BEGIN PRIVATE KEY-----\nk1\n-----END PRIVATE KEY-----\n", public => "-----BEGIN PUBLIC KEY-----\np1\n-----END PUBLIC KEY-----\n" } } }, 'the DKIM key pairs, only real ones';
is_deeply $b->{mail}, { dkim_selector => 'hearth1' }, 'and which selector signs';
# a node that itself points at a remote database exports that address
{
    spew_atomic("$a/config.d/database.yml", "database:\n  host: 203.0.113.10\n  port: 6432\n  name: hearth\n  user: hearth\n  password_file: $a/secrets/db.password\n");
    spew_atomic("$a/config.d/fleet.yml", "fleet:\n  nodes: [203.0.113.9, 203.0.113.11]\n  edges: [203.0.113.2]\n  user: ops\n");
    my $b2 = YAML::XS::Load(with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle }));
    is_deeply $b2->{database}, { host => '203.0.113.10', port => 6432, name => 'hearth', user => 'hearth' }, 'remote address passed through';
    is_deeply $b2->{fleet}, { nodes => ['203.0.113.9', '203.0.113.11'], edges => ['203.0.113.2'] }, 'fleet block carried, without fleet.user (the ssh days)';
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
unlike "@ch", qr/allowed/, 'no master to allow: a has no master key and answers to nobody';
like "@ch", qr/wrote DKIM key hearth1 for home\.test.*mail signs with DKIM selector hearth1/s, 'DKIM key and selector carried';
is slurp("$n/dkim/home.test/hearth1.private"), slurp("$a/dkim/home.test/hearth1.private"), 'same private key'; is((stat "$n/dkim/home.test/hearth1.private")[2] & 0777, 0640, 'private key 0640'); ok -f "$n/dkim/home.test/hearth1.public", 'public half too';
my $ncfg = with_env($n, sub { Hearth::Config->new(conf_path => "$n/hearth.conf")->load });
is $ncfg->{base_domain}, 'home.test', 'the drop-in overrides base_domain';
is_deeply $ncfg->{database}, { host => '203.0.113.10', port => 6432, name => 'hearth', user => 'hearth', password_file => "$n/secrets/db.password" }, 'database block';
is $ncfg->{features}{mail}{dkim_selector}, 'hearth1', 'mail selector set on b'; ok !$ncfg->{features}{mail}{enabled}, 'without enabling mail there';

# ---- node c serves another realm (a feature enabled under its own base_domain): the bundle is refused unless --move
{
    my $c = tempdir(CLEANUP => 1);
    mkdir "$c/$_" for qw(config.d features secrets ca tls etc);
    spew_atomic("$c/hearth.conf", "base_domain: other.test\ninclude: $c/config.d/\n");
    spew_atomic("$c/features/$_.yml", slurp("$root/features/$_.yml")) for qw(certificates db web);
    spew_atomic("$c/config.d/web.yml", "features:\n  web:\n    enabled: true\n");
    my $err = with_env($c, sub { eval { Hearth::Join->new(cli => cli_for("$c/hearth.conf", "$c/features"))->import_bundle($bundle) }; $@ });
    like $err, qr/^import: this node serves other\.test \(1 feature enabled\) and the bundle is home\.test's -- `hearth import --move` takes the node into that realm$/, 'a node in service in another realm refuses the bundle (the edge of one realm once took the other realm\'s)';
    ok !-e "$c/config.d/suite.yml", 'and nothing was written';
    my @mv = with_env($c, sub { Hearth::Join->new(cli => cli_for("$c/hearth.conf", "$c/features"), move => 1)->import_bundle($bundle) });
    like "@mv", qr/base_domain home\.test/, '--move takes the node into the realm';
}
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
# the login secret: written on the joining node; replaced on a node whose login daemon runs -> that daemon is restarted
{
    spew_atomic("$a/secrets/login.secret", "login-secret-1\n", 0600);
    $bundle = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
    is YAML::XS::Load($bundle)->{secrets}{'login.secret'}, 'login-secret-1', 'exported';
    my (@cmds, $active);
    my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; push @cmds, "@cmd"; return ($cmd[2] eq 'is-active' ? ($active ? 0 : 3) : 0, '', '') };
    my @w = with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"), runner => $runner)->import_bundle($bundle) });
    is_deeply \@w, [ "wrote $n/secrets/login.secret" ], 'written on b (no daemon to restart: first write)'; is read_secret("$n/secrets/login.secret"), 'login-secret-1', 'content';
    is_deeply \@cmds, [], 'nothing asked of systemd for a first write';
    spew_atomic("$a/secrets/login.secret", "login-secret-2\n", 0600);
    $bundle = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
    @w = with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"), runner => $runner)->import_bundle($bundle) });
    is_deeply \@w, [ "replaced $n/secrets/login.secret" ], 'replaced; the daemon is not running: nothing to restart';
    is_deeply \@cmds, [ 'systemctl --no-ask-password is-active -- hearth-login.service' ], 'asked whether it runs';
    $active = 1; @cmds = ();
    spew_atomic("$a/secrets/login.secret", "login-secret-3\n", 0600);
    $bundle = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
    @w = with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"), runner => $runner)->import_bundle($bundle) });
    is_deeply \@w, [ "replaced $n/secrets/login.secret", 'restarted hearth-login (it signs with the shared secret now)' ], 'a running daemon is restarted';
    is_deeply \@cmds, [ 'systemctl --no-ask-password is-active -- hearth-login.service', 'systemctl --no-ask-password restart -- hearth-login.service' ], 'the restart';
    is_deeply [ with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"), runner => $runner)->import_bundle($bundle) }) ], [], 'again: nothing';
    unlink "$a/secrets/login.secret";
    $bundle = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
}
# the drive key (features.drive.encrypt): a realm secret -- every drive and webdav node must open the same files
{
    ok((grep { $_ eq 'drive.key' } @{ +Hearth::Join::SECRETS }), 'the drive key is one of the secrets that travel');
    my $hex = 'ab' x 32;
    spew_atomic("$a/secrets/drive.key", "$hex\n", 0600);
    $bundle = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
    is YAML::XS::Load($bundle)->{secrets}{'drive.key'}, $hex, 'exported';
    my @w = with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($bundle) });
    is_deeply \@w, [ "wrote $n/secrets/drive.key" ], 'written on the joining node'; is read_secret("$n/secrets/drive.key"), $hex, 'the same key';
    unlink "$a/secrets/drive.key";
    $bundle = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
}
# junk
for my $junk ([ '', qr/not a hearth export bundle/ ], [ "hello: world\n", qr/no hearth_export marker/ ], [ "hearth_export: 1\n", qr/no base_domain/ ], [ "hearth_export: 1\nbase_domain: x.test\n", qr/no database block/ ]) {
    my $e = with_env($n, sub { eval { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($junk->[0]) }; $@ });
    like $e, $junk->[1], "refused: $junk->[1]";
}

# ---- the fleet's trust travels: a's master key line (a asks the nodes) and the masters a answers to; b allows them
SKIP: {
    skip 'CryptX is not installed', 14 unless eval { require Crypt::PK::Ed25519; 1 };
    require Hearth::Fleet::Sign;
    { package FakeNodeA; sub hostname { 'node-a' } sub ipv4_addresses { ('203.0.113.9') } }
    my $akey = Hearth::Fleet::Sign::keygen("$a/fleet/master.key", 'node-a');
    my $edge = Hearth::Fleet::Sign::keygen("$a/fleet/edge.key", 'edge');
    spew_atomic("$a/config.d/fleet-masters.yml", "fleet:\n  masters:\n    - key: \"$edge\"\n      from: [203.0.113.2]\n    - key: junk\n      from: [203.0.113.3]\n");
    my $cli_a = sub { my $c = cli_for("$a/hearth.conf", "$a/features"); $c->{node} = bless({}, 'FakeNodeA'); $c };
    local $ENV{HEARTH_FLEET_DIR} = "$a/fleet";
    my $fb = YAML::XS::Load(with_env($a, sub { Hearth::Join->new(cli => $cli_a->())->bundle }));
    is_deeply $fb->{fleet}{master}, { key => $akey, from => ['203.0.113.9'] }, 'the exporting node\'s own key line with its fleet address: it is the master the joining node answers to';
    is_deeply $fb->{fleet}{masters}, [ { key => $edge, from => ['203.0.113.2'] }, { key => 'junk', from => ['203.0.113.3'] } ], 'and the masters it answers to itself, as configured';
    is_deeply [ sort keys %{ $fb->{fleet} } ], [qw(edges master masters nodes)], 'the fleet block: nodes, edges, masters, master; never user/ssh';
    my $fbundle = with_env($a, sub { Hearth::Join->new(cli => $cli_a->())->bundle });
    # b already has a fleet block of its own (its nodes stay) and allows nobody yet
    my $m = tempdir(CLEANUP => 1);
    mkdir "$m/$_" for qw(config.d features secrets ca tls etc fleet);
    spew_atomic("$m/hearth.conf", "base_domain: home.test\ninclude: $m/config.d/\n");
    spew_atomic("$m/config.d/fleet.yml", "fleet:\n  nodes: [203.0.113.9, 203.0.113.12]\n");
    spew_atomic("$m/features/$_.yml", slurp("$root/features/$_.yml")) for qw(certificates db);
    local $ENV{HEARTH_FLEET_DIR} = "$m/fleet";
    my @mch = with_env($m, sub { Hearth::Join->new(cli => cli_for("$m/hearth.conf", "$m/features"))->import_bundle($fbundle) });
    my @allowed = grep { /^allowed / } @mch;
    is_deeply \@allowed, [ "allowed node-a from 203.0.113.9 ($m/config.d/fleet-masters.yml)", "allowed edge from 203.0.113.2 ($m/config.d/fleet-masters.yml)" ], 'import allows the exporting node first, then its masters; the junk entry is left out' or diag explain \@mch;
    ok !(grep { /^fleet: / } @mch), 'b\'s own fleet.nodes are kept (the shared part is written only when there is none)';
    my $mcfg = with_env($m, sub { Hearth::Config->new(conf_path => "$m/hearth.conf")->load });
    is_deeply $mcfg->{fleet}{nodes}, ['203.0.113.9', '203.0.113.12'], 'b\'s nodes untouched';
    is_deeply $mcfg->{fleet}{masters}, [ { key => $akey, from => ['203.0.113.9'] }, { key => $edge, from => ['203.0.113.2'] } ], 'the masters in config.d/fleet-masters.yml (the file hearth fleet allow owns)';
    ok -f "$m/config.d/fleet-masters.yml", 'that file'; ok !exists $mcfg->{fleet}{master}, 'fleet.master is not config: it became an allow';
    is_deeply [ with_env($m, sub { Hearth::Join->new(cli => cli_for("$m/hearth.conf", "$m/features"))->import_bundle($fbundle) }) ], [], 'again: nothing (the masters are already allowed from those addresses)';
    # a node with nothing: the shared part is written (without masters), the masters allowed
    my $e = tempdir(CLEANUP => 1);
    mkdir "$e/$_" for qw(config.d features secrets ca tls etc fleet);
    spew_atomic("$e/hearth.conf", "base_domain: home.test\ninclude: $e/config.d/\n");
    spew_atomic("$e/features/$_.yml", slurp("$root/features/$_.yml")) for qw(certificates db);
    local $ENV{HEARTH_FLEET_DIR} = "$e/fleet";
    my @ech = with_env($e, sub { Hearth::Join->new(cli => cli_for("$e/hearth.conf", "$e/features"))->import_bundle($fbundle) });
    like "@ech", qr/fleet: 203\.0\.113\.9 203\.0\.113\.11/, 'the fleet list written'; is scalar(grep { /^allowed / } @ech), 2, 'and two masters allowed';
    my $ecfg = with_env($e, sub { Hearth::Config->new(conf_path => "$e/hearth.conf")->load });
    is_deeply [ sort keys %{ $ecfg->{fleet} } ], [qw(edges masters nodes)], 'nodes and edges in fleet-plane.yml, masters in fleet-masters.yml, nothing else';
    ok !-e "$e/config.d/fleet.yml", 'nothing is written to fleet.yml (the fleet feature\'s own drop-in: a plane there outranked the operator\'s fleet-plane.yml by sort order)'; unlike slurp("$e/config.d/fleet-plane.yml"), qr/masters|master:/, 'fleet-plane.yml carries no masters (that is hearth fleet allow\'s file)'; like slurp("$e/config.d/fleet-plane.yml"), qr/^  nodes:\n  - 203\.0\.113\.9/m, 'the nodes are there';
    unlink "$a/config.d/fleet-masters.yml";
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
    is $imp->[0], 0, 'cmd_import ok'; like $imp->[1], qr/nothing to change: this node already has the realm\x27s identity/, 'idempotent through the CLI';
}

# ---- the look travels: every file under /etc/hearth/theme (text as text, a png as base64) and the theme: block;
# import adds and replaces, never removes, and leaves a node's own theme block alone
{
    ok !exists $b->{theme_files} && !exists $b->{theme}, 'a node with no skin files and no theme block exports neither';
    my $logo = qq{<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 40"><text x="4" y="28">Home \xc2\xb7 Test</text></svg>\n};   # bytes: a UTF-8 middle dot
    my $png = join '', map { chr } 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0xff, 0xfe, 0x01, 0x80, 0x7f;
    mkdir "$a/theme"; mkdir "$a/theme/default"; mkdir "$a/theme/blue";
    spew_atomic("$a/theme/default/logo.svg", $logo); spew_atomic("$a/theme/default/pic.png", $png); spew_atomic("$a/theme/blue/theme.css", ":root { --surface: #123; }\n");
    spew_atomic("$a/theme/default/.logo.svg.swp", "an editor's leftover\n");
    spew_atomic("$a/config.d/theme.yml", "theme:\n  skin: blue\n  product: Home Suite\n  footer: \"Run by us - https://us.example/\"\n");
    $bundle = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
    my $tb = YAML::XS::Load($bundle);
    is_deeply [ sort keys %{ $tb->{theme_files} } ], [qw(blue/theme.css default/logo.svg default/pic.png)], 'every file under the theme directory by relative path; the dotfile left out';
    my $want = $logo; utf8::decode($want);
    is $tb->{theme_files}{'default/logo.svg'}{text}, $want, 'text travels as text'; ok !exists $tb->{theme_files}{'default/logo.svg'}{base64}, 'not as base64';
    is $tb->{theme_files}{'default/pic.png'}{base64}, MIME::Base64::encode_base64($png, ''), 'binary travels as base64'; ok !exists $tb->{theme_files}{'default/pic.png'}{text}, 'not as text';
    like $bundle, qr/Home \xc2\xb7 Test/, 'the character is in the bundle once (no double encoding)';
    is_deeply $tb->{theme}, { skin => 'blue', product => 'Home Suite', footer => 'Run by us - https://us.example/' }, 'the theme: block';
    # b has nothing of its own: the files and the block
    my @tch = with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($bundle) });
    is_deeply \@tch, [ "wrote $n/theme/blue/theme.css", "wrote $n/theme/default/logo.svg", "wrote $n/theme/default/pic.png", "theme: footer, product, skin written to $n/config.d/theme.yml" ], 'import writes the files and the theme block' or diag explain \@tch;
    is slurp("$n/theme/default/logo.svg"), $logo, 'the logo, byte for byte'; is slurp("$n/theme/default/pic.png"), $png, 'the png, byte for byte'; is slurp("$n/theme/blue/theme.css"), ":root { --surface: #123; }\n", 'the skin\'s stylesheet';
    is((stat "$n/theme/default/logo.svg")[2] & 0777, 0644, 'files 0644'); is((stat "$n/theme/default")[2] & 0777, 0755, 'directories 0755'); ok !-e "$n/theme/default/.logo.svg.swp", 'the dotfile stayed home';
    my $tcfg = with_env($n, sub { Hearth::Config->new(conf_path => "$n/hearth.conf")->load });
    is_deeply $tcfg->{theme}, { skin => 'blue', product => 'Home Suite', footer => 'Run by us - https://us.example/' }, 'the theme block is config on b now (config.d/theme.yml)';
    is_deeply [ with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($bundle) }) ], [], 'again: nothing (same files, block present)';
    # a changed logo on a replaces b's; a file b has that the bundle lacks stays
    spew_atomic("$n/theme/default/favicon.svg", "<svg/>\n");
    spew_atomic("$a/theme/default/logo.svg", "<svg>v2</svg>\n");
    $bundle = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
    is_deeply [ with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($bundle) }) ], [ "replaced $n/theme/default/logo.svg" ], 'a changed file is replaced, nothing else touched';
    is slurp("$n/theme/default/logo.svg"), "<svg>v2</svg>\n", 'new content'; ok -f "$n/theme/default/favicon.svg", 'a file of b\'s own stays: import adds and replaces, never removes';
    # a node with a theme block of its own keeps it; the files come anyway
    my $o = tempdir(CLEANUP => 1);
    mkdir "$o/$_" for qw(config.d features secrets ca tls etc);
    spew_atomic("$o/hearth.conf", "base_domain: home.test\ninclude: $o/config.d/\ntheme:\n  product: Our Name\n");
    spew_atomic("$o/features/$_.yml", slurp("$root/features/$_.yml")) for qw(certificates db);
    my @och = with_env($o, sub { Hearth::Join->new(cli => cli_for("$o/hearth.conf", "$o/features"))->import_bundle($bundle) });
    is scalar(grep { m{^wrote \Q$o\E/theme/} } @och), 3, 'the three files written there too'; ok !(grep { /^theme: / } @och), 'the theme block is not written over one of its own' or diag explain \@och;
    ok !-e "$o/config.d/theme.yml", 'no theme.yml'; is with_env($o, sub { Hearth::Config->new(conf_path => "$o/hearth.conf")->load })->{theme}{product}, 'Our Name', 'its own block kept';
    # realm_name travels like the theme block: exported when set, written where the node has none, never over its own
    ok !exists $tb->{realm_name}, 'no realm_name set: none exported';
    spew_atomic("$a/config.d/realm.yml", "realm_name: MailMasker\n");
    my $rb = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
    is YAML::XS::Load($rb)->{realm_name}, 'MailMasker', 'the bundle carries realm_name';
    my @rch = with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($rb) });
    is scalar(grep { /^realm_name: MailMasker written to \Q$n\E\/config\.d\/realm-name\.yml$/ } @rch), 1, 'import writes it' or diag explain \@rch;
    is with_env($n, sub { Hearth::Config->new(conf_path => "$n/hearth.conf")->load })->{realm_name}, 'MailMasker', 'and it is config there now';
    is scalar(grep { /^realm_name/ } with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($rb) })), 0, 'again: nothing';
    my @och2 = with_env($o, sub { Hearth::Join->new(cli => cli_for("$o/hearth.conf", "$o/features"))->import_bundle($rb) });
    is scalar(grep { /^realm_name/ } @och2), 1, 'a node without its own gets it';
    unlink "$a/config.d/realm.yml"; unlink "$o/config.d/realm-name.yml";
    # a path in a bundle that climbs or hides is left out
    my $junk = YAML::XS::Load($bundle);
    $junk->{theme_files} = { '../evil' => { text => 'x' }, '.hidden/x' => { text => 'x' }, 'default/../../x' => { text => 'x' }, '/abs' => { text => 'x' }, 'default/.x' => { text => 'x' }, 'ok/fine.css' => { text => 'y' }, 'default/nothing' => { size => 3 } };
    my @jch = with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle(YAML::XS::Dump($junk)) });
    is_deeply \@jch, [ "wrote $n/theme/ok/fine.css" ], 'only a plain relative path with content is written' or diag explain \@jch;
    # the landing page's files live beside the skins (/etc/hearth/theme/landing, docs/web.md) and travel the same way:
    # text as text, an image as base64, nested directories kept; b serves the same page after hearth apply
    mkdir "$a/theme/landing"; mkdir "$a/theme/landing/css"; mkdir "$a/theme/landing/images";
    spew_atomic("$a/theme/landing/index.html", "<!doctype html><h1>Example landing</h1>\n"); spew_atomic("$a/theme/landing/css/x.css", "body{color:red}\n"); spew_atomic("$a/theme/landing/images/hero.png", $png);
    $bundle = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
    my $lb = YAML::XS::Load($bundle);
    is_deeply [ sort grep { m{^landing/} } keys %{ $lb->{theme_files} } ], [qw(landing/css/x.css landing/images/hero.png landing/index.html)], 'the landing\'s files are in the bundle, nested paths kept';
    is $lb->{theme_files}{'landing/index.html'}{text}, "<!doctype html><h1>Example landing</h1>\n", 'the page as text'; is $lb->{theme_files}{'landing/images/hero.png'}{base64}, MIME::Base64::encode_base64($png, ''), 'the image as base64';
    my @lch = with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($bundle) });
    is_deeply \@lch, [ "wrote $n/theme/landing/css/x.css", "wrote $n/theme/landing/images/hero.png", "wrote $n/theme/landing/index.html" ], 'import writes them under b\'s theme directory' or diag explain \@lch;
    is slurp("$n/theme/landing/index.html"), "<!doctype html><h1>Example landing</h1>\n", 'the page'; is slurp("$n/theme/landing/css/x.css"), "body{color:red}\n", 'the stylesheet'; is slurp("$n/theme/landing/images/hero.png"), $png, 'the image, byte for byte';
    is((stat "$n/theme/landing/css")[2] & 0777, 0755, 'directories 0755');
    is_deeply [ with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($bundle) }) ], [], 'again: nothing';
    # and the web feature on b serves them: the landing root is built from the imported files (Hearth::Web::landing_source)
    {
        require Hearth::Web;
        local $ENV{HEARTH_THEME_ETC} = "$n/theme"; local $ENV{HEARTH_LANDING_DIR} = "$n/landing"; local $ENV{HEARTH_WWW_DIR} = "$n/www";
        my $cfg = Hearth::Config->new(conf_path => "$n/hearth.conf");
        my $w = Hearth::Web->new(cli => cli_for("$n/hearth.conf", "$n/features"), name => 'web', config => $cfg, fcfg => { enabled => 1 });
        is_deeply $w->landing_source, { source => 'theme', root => "$n/landing", from => "$n/theme/landing", files => 3, www_stale => 0 }, 'b\'s landing comes from the imported files';
        like "@{[ $w->build_landing ]}", qr/^built the landing page \(3 files from \Q$n\E\/theme\/landing over the stock page\) in \Q$n\E\/landing$/, 'and apply builds the served root from them';
        is slurp("$n/landing/index.html"), "<!doctype html><h1>Example landing</h1>\n", 'the same page as on a'; is slurp("$n/landing/images/hero.png"), $png, 'image included';
    }
    # over the cap: refused, with the way out (8 MB: a landing page with images may be bigger than a skin)
    spew_atomic("$a/theme/landing/images/big.bin", "\0" x (8 * 1024 * 1024 + 1));
    my $te = with_env($a, sub { eval { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle }; $@ });
    like $te, qr{^export: the files under \Q$a\E/theme \(the skin and the landing page\) are 8\.0 MB; the bundle carries up to 8 MB -- a skin that size is shipped as a package \(/usr/share/hearth/theme/<name>, docs/theme\.md\), a landing page that size is a static site of its own \(features\.web\.sites, docs/web\.md\)}, 'files over 8 MB in all are refused';
    unlink "$a/theme/landing/images/big.bin";
    $bundle = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
}

# ---- the registrar accounts travel (docs/domains.md "A pool of domains nodes"): settings + key, the pins; a key file that
# cannot be read leaves its account out; the key lands root-only in b's secrets and the settings point at it; again: nothing
{
    spew_atomic("$a/secrets/registrar-main.key", "nc-key-main-1\n", 0600);
    spew_atomic("$a/config.d/registrar.yml", "features:\n  registrar:\n    enabled: true\n    providers:\n      main:\n        type: namecheap\n        api_user: someone\n        api_key_file: $a/secrets/registrar-main.key\n        client_ip: 203.0.113.5\n        sandbox: true\n      gone:\n        type: namecheap\n        api_user: x\n        api_key_file: $a/secrets/registrar-gone.key\n        client_ip: 203.0.113.5\n    domains:\n      example.org: main\n      example.net: gone\n");
    my $b = YAML::XS::Load(with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle }));
    is_deeply $b->{registrar}{providers}, { main => { type => 'namecheap', api_user => 'someone', client_ip => '203.0.113.5', sandbox => 1 } }, 'export: the account with its settings, no key path; one without its key file left out';
    is_deeply $b->{registrar}{keys}, { main => 'nc-key-main-1' }, 'the key itself';
    is_deeply $b->{registrar}{domains}, { 'example.org' => 'main' }, 'the pins of the accounts carried';
    my $bb = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
    my @w = with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($bb) });
    like "@w", qr/wrote \Q$n\E\/secrets\/registrar-main\.key/, 'import: the key written';
    like "@w", qr/registrar account main/, 'the account'; like "@w", qr/registrar pins: example\.org -> main/, 'the pin'; like "@w", qr/registrar turned on/, 'on, as on a';
    is slurp("$n/secrets/registrar-main.key"), "nc-key-main-1\n", 'the same key';
    is sprintf('%o', (stat "$n/secrets/registrar-main.key")[2] & 07777), '600', 'root-only';
    my $rf = with_env($n, sub { Hearth::Config->new(conf_path => "$n/hearth.conf")->load })->{features}{registrar};
    is $rf->{providers}{main}{api_key_file}, "$n/secrets/registrar-main.key", 'the settings point at it';
    is $rf->{providers}{main}{api_user}, 'someone', 'the settings';
    ok $rf->{enabled}, 'enabled';
    is_deeply [ with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($bb) }) ], [], 'again: nothing';
    spew_atomic("$a/secrets/registrar-main.key", "nc-key-main-2\n", 0600);
    $bb = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
    is_deeply [ with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($bb) }) ], [ "replaced $n/secrets/registrar-main.key" ], 'a rotated key: only the key replaced';
    # a porkbun account: its key file holds TWO lines (the API key, the secret API key) and both travel; a fake account has no key
    spew_atomic("$a/secrets/registrar-pb.key", "pk1_fake-public\nsk1_fake-secret\n", 0600);
    spew_atomic("$a/config.d/registrar.yml", "features:\n  registrar:\n    enabled: true\n    providers:\n      pb:\n        type: porkbun\n        api_key_file: $a/secrets/registrar-pb.key\n      fk:\n        type: fake\n        state_file: /tmp/none.json\n");
    my $pbb = with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle });
    my $py = YAML::XS::Load($pbb);
    is $py->{registrar}{keys}{pb}, "pk1_fake-public\nsk1_fake-secret", 'export: the porkbun key with both of its lines';
    is_deeply $py->{registrar}{providers}{fk}, { type => 'fake', state_file => '/tmp/none.json' }, 'an account with no key file travels as its settings';
    ok !exists $py->{registrar}{keys}{fk}, 'and no key';
    @w = with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($pbb) });
    is slurp("$n/secrets/registrar-pb.key"), "pk1_fake-public\nsk1_fake-secret\n", 'import: both lines in the one root-only file';
    is sprintf('%o', (stat "$n/secrets/registrar-pb.key")[2] & 07777), '600', 'root-only';
    require Hearth::Registrar::Provider;
    is_deeply [ Hearth::Registrar::Provider->validate('pb', with_env($n, sub { Hearth::Config->new(conf_path => "$n/hearth.conf")->load })->{features}{registrar}{providers}{pb}) ], [], 'the imported account is valid where it landed';
    is_deeply [ with_env($n, sub { Hearth::Join->new(cli => cli_for("$n/hearth.conf", "$n/features"))->import_bundle($pbb) }) ], [], 'again: nothing';
    unlink "$a/config.d/registrar.yml";
    ok !exists YAML::XS::Load(with_env($a, sub { Hearth::Join->new(cli => cli_for("$a/hearth.conf", "$a/features"))->bundle }))->{registrar}, 'no account: no registrar in the bundle';
}

done_testing;
