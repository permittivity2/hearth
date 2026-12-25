# The badips feature: bad-ips driven by hearth -- the role file before the package
# (no standalone badips.conf), the never-block list from the firewall feature, the
# fleet and the database host, the login + schema on the suite database, the
# db/rules files, --test-config gating, restart on change, disable, check, status,
# the pass-through verbs.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::BadIPs;
use Hearth::DB;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features secrets badips.d share geo);
spew_atomic("$d/geo/UPDATED", "2026-12-05 04:31:07\nIP geolocation by DB-IP (https://db-ip.com), CC BY 4.0\n");
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(badips firewall web db identity login api mail);
spew_atomic("$d/config.d/badips.yml", "features:\n  badips:\n    enabled: true\n");
spew_atomic("$d/config.d/database.yml", "database:\n  host: 10.50.0.5\n  port: 5432\n  name: hearth\n  user: hearth\n");
spew_atomic("$d/share/schema.sql", "CREATE TABLE IF NOT EXISTS jailed_ips (id bigserial PRIMARY KEY);\n");
spew_atomic("$d/bad_ips", "#!/bin/sh\nexit 0\n", 0755);
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1; $ENV{HEARTH_SECRETS_DIR} = "$d/secrets"; $ENV{HEARTH_BADIPS_GEO_DIR} = "$d/geo";

my (@cmds, %st);
%st = (test_rc => 0, test_out => "role: block\ndatabase: hearth on 10.50.0.5:5432 as badips, schema badips\n  reachable; 0 rows\n", active => 0, table => 0, geo_active => 0);
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, [@cmd];
    my $line = "@cmd";
    if ($line =~ /bad_ips --test-config$/)             { return ($st{test_rc}, $st{test_out}, $st{test_rc} ? "rule x: broken\n" : '') }
    if ($line =~ /bad_ips (list|ban|unban|why)\b(.*)$/) { return (0, "$1:$2\n", '') }
    if ($line eq 'systemctl --no-ask-password is-active -- bad_ips.service') { return ($st{active} ? 0 : 3, '', '') }
    if ($line eq 'systemctl --no-ask-password is-active -- bad_ips-geo.timer') { return ($st{geo_active} ? 0 : 3, '', '') }
    if ($line eq 'nft list table inet badips')          { return ($st{table} ? 0 : 1, '', '') }
    return (0, '', '');
};
{ package FakeDB; our @ISA = ('Hearth::DB');     # the real ensure_role / superuser_access / role_doctor run over these fakes of the cluster
  sub new ($c, %o) { bless { local => 1, roles => {}, sql => [], tables => 0, fcfg => {}, config => Hearth::Config->new(conf_path => "$d/hearth.conf"), %o }, $c }
  sub local_port ($s) { $s->{local} ? 5432 : undef }
  sub role_exists ($s, $r) { $s->{roles}{$r} ? 1 : 0 }
  sub superuser_sql ($s, $sql, $db = 'postgres') { push @{ $s->{sql} }, [ $db, $sql ]; $s->{roles}{badips} = 1 if $sql =~ /CREATE ROLE badips/; $s->{tables} = 1 if $sql =~ /CREATE SCHEMA/; return 1 }
  sub superuser_value ($s, $q, $db = 'postgres') { return $s->{tables} }
  sub role_connect_error ($s, $role, $pw, $db = undef) { return $s->{connect_error} } }
{ package FakeNode; sub hostname { 'ct57' } }
require Hearth::CLI;
my $err = '';
sub cli ($cfg) { open my $e, '>', \$err; return bless { out => \*STDOUT, err => $e, opt => {}, config => $cfg, node => bless({}, 'FakeNode') }, 'Hearth::CLI' }
my $fakedb;
sub bi (%o) {
    my %fcfg = %{ delete $o{fcfg} // {} };
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    return Hearth::BadIPs->new(cli => cli($cfg), name => 'badips', config => $cfg, fcfg => { enabled => 1, %fcfg }, runner => $runner,
                               conf_dir => "$d/badips.d", conf_main => "$d/badips.conf", bin => "$d/bad_ips", schema_file => "$d/share/schema.sql",
                               db => $fakedb, is_root => 1, %o);
}
sub run_verb ($m, @argv) { my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; $m->{cli}{out} = \*STDOUT; return ($rc, $out, $x) }

# ---- config
$fakedb = FakeDB->new;
my $m = bi();
is $m->role, 'block', 'block by default'; ok $m->uses_list, 'uses the list'; is_deeply [ $m->interfaces ], [], 'every interface';
is_deeply bi(fcfg => { role => 'Report' })->check->{problems}, [], 'roles are case-insensitive';
like join("\n", @{ bi(fcfg => { role => 'maybe', interfaces => ['eth 0'], never_block => ['300.1.1.1'], never_block_v6 => ['nope'] })->check->{problems} }),
    qr/role 'maybe' is not one of block, watch, report, off\ninterfaces: 'eth 0' is not an interface name\nnever_block: '300\.1\.1\.1' is not a network\nnever_block: 'nope' is not a network/, 'config problems';
is_deeply [ $m->firewall_ports ], [], 'opens nothing';

# ---- never block: the private ranges, then the firewall's nets, the fleet, the database host, the config
is_deeply [ $m->never_block_v4 ], [ qw(127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/4 240.0.0.0/4 0.0.0.0/8 10.50.0.5) ], 'defaults + the database host';
is_deeply [ $m->never_block_v6 ], [ qw(::1/128 fe80::/10 fc00::/7 ff00::/8 ::/128) ], 'v6 defaults';
spew_atomic("$d/config.d/firewall.yml", "features:\n  firewall:\n    enabled: true\n    admin_nets: [203.0.113.0/24, 2001:DB8::/32]\n    trusted_nets: [10.50.0.0/22]\n");
spew_atomic("$d/config.d/fleet.yml", "fleet:\n  nodes: [10.50.0.6, node7.home.test]\n");
my $n = bi(fcfg => { never_block => [ '198.51.100.7', '2001:db8:1::/48', '10.50.0.5' ], never_block_v6 => ['2001:db8:2::/48'] });
is_deeply [ $n->never_block_v4 ], [ qw(127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/4 240.0.0.0/4 0.0.0.0/8 203.0.113.0/24 10.50.0.0/22 10.50.0.6 10.50.0.5 198.51.100.7) ],
    'firewall admin + trusted nets, the fleet address (not the name), the database host, the config -- no duplicates';
is_deeply [ $n->never_block_v6 ], [ qw(::1/128 fe80::/10 fc00::/7 ff00::/8 ::/128 2001:db8::/32 2001:db8:1::/48 2001:db8:2::/48) ], 'v6 from the firewall and both config keys, lower-cased';

# ---- the files
like $n->role_text, qr/^# Managed by hearth \(badips feature\).*\n\[global\]\nrole = block\ndry_run = 0\nblock_interfaces = \nmetrics_dir =\n$/s, 'block role file';
like bi(fcfg => { role => 'watch', interfaces => [ 'eth6', 'eth7' ] })->role_text, qr/\nrole = block\ndry_run = 1\nblock_interfaces = eth6, eth7\n/, 'watch = block, dry run';
like bi(fcfg => { role => 'report' })->role_text, qr/\nrole = report\nmetrics_dir =\n$/, 'report'; unlike bi(fcfg => { role => 'report' })->role_text, qr/block_interfaces/, 'no interfaces for report';
like bi(fcfg => { role => 'off' })->role_text, qr/\nrole = off\n/, 'off';
like $n->never_text, qr/\[global\]\nnever_block_cidrs = 127\.0\.0\.0\/8,10\.0\.0\.0\/8,.*,198\.51\.100\.7\nnever_block_cidrs_v6 = ::1\/128,.*,2001:db8:2::\/48\n$/, 'never-block file';
like $n->db_text('s3cret'), qr/\[global\]\ndb_host = 10\.50\.0\.5\ndb_port = 5432\ndb_name = hearth\ndb_user = badips\ndb_password = s3cret\ndb_schema = badips\ndb_ssl_mode = prefer\n$/, 'db file';
is $n->rules_text, '', 'no rules file on a node with neither web, login, api nor mail';
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n");
my $rt = bi()->rules_text;
like $rt, qr/\[rule:nginx-probe\]\nsource  = \/var\/log\/nginx\/access\.log, \/var\/log\/nginx\/hearth-landing\.access\.log\nformat  = nginx\nmatch   = .*\ncount   = 3\nwindow  = 600\nban     = 604800\nservice = http\n/, 'the shipped probe rule, whole, on the web feature\'s logs';
like $rt, qr/\[rule:nginx-catchall-flood\]\nsource  = \/var\/log\/nginx\/hearth-landing\.access\.log\n.*\ncount   = 50\nwindow  = 600\nban     = 86400\nservice = http\n$/s, 'the catch-all flood rule on the landing site\'s log';
unlike $rt, qr/journal =|postfix|dovecot/, 'nothing for daemons this node does not run';
# a login + api node (the production login trio): every site's log under the probe, and the daemons' journals
spew_atomic("$d/config.d/$_.yml", "features:\n  $_:\n    enabled: true\n") for qw(identity login api);
$rt = bi()->rules_text;
like $rt, qr/\[rule:nginx-probe\]\nsource  = \/var\/log\/nginx\/access\.log, \/var\/log\/nginx\/hearth-account\.access\.log, \/var\/log\/nginx\/hearth-api\.access\.log, \/var\/log\/nginx\/hearth-developer\.access\.log, \/var\/log\/nginx\/hearth-landing\.access\.log, \/var\/log\/nginx\/hearth-login\.access\.log\n/,
    'the probe reads every site\'s log the web feature writes here (asked of the web module, by name; the api feature\'s developer redirect has one too)';
like $rt, qr/\[rule:nginx-catchall-flood\]\nsource  = \/var\/log\/nginx\/hearth-landing\.access\.log\n/, 'the flood stays on the landing, the default server';
for my $daemon (qw(hearth-login hearth-api)) {
    my $service = $daemon =~ s/^hearth-//r;
    like $rt, qr/\[rule:\Q$daemon\E-throttled\]\njournal = \Q$daemon\E\.service\nmatch   = \Q${\ Hearth::BadIPs::daemon_match('throttled') }\E\ncount   = 1\nwindow  = 900\nban     = 3600\nservice = \Q$service\E\n/, "$daemon: one throttle line (ten failures already) bans";
    like $rt, qr/\[rule:\Q$daemon\E-failed\]\njournal = \Q$daemon\E\.service\nmatch   = \Q${\ Hearth::BadIPs::daemon_match('failed') }\E\ncount   = 20\nwindow  = 600\nban     = 3600\nservice = \Q$service\E\n/, "$daemon: twenty failures in ten minutes, slower than the throttle";
}
like $rt, qr/\[rule:hearth-api-token-refused\]\njournal = hearth-api\.service\nmatch   = \Q${\ Hearth::BadIPs::daemon_match('refused') }\E\ncount   = 30\nwindow  = 600\nban     = 3600\nservice = api\n/, 'refused tokens: thirty in ten minutes';
is scalar(() = $rt =~ /^\[rule:/mg), 7, 'seven rules, each once';
# the lines the daemons write (Hearth::Login::App, Hearth::API::Auth, Hearth::API::App) as the journal holds them --
# Mojolicious' prefix, then the words: the rendered patterns take the client address and nothing else
my $prefix = '[2026-12-24 15:45:17.27445] [65551] [warn] ';
my ($m) = $rt =~ /\[rule:hearth-login-failed\]\njournal = [^\n]+\nmatch   = ([^\n]+)\n/;
ok "${prefix}sign-in failed for ann\@home.test from 203.0.113.9" =~ /$m/ && $+{ip} eq '203.0.113.9', 'a failed sign-in: the client address';
ok "${prefix}sign-in failed for x?from?198.51.100.1 from 203.0.113.9" =~ /$m/ && $+{ip} eq '203.0.113.9', 'an address typed into the email field (one word by then) is not the client';
ok "${prefix}sign-in failed for ann\@home.test from 2001:db8::9" =~ /$m/ && $+{ip} eq '2001:db8::9', 'IPv6';
ok "${prefix}sign-in throttled for ann\@home.test from 203.0.113.9" !~ /$m/, 'a throttle line is the other rule\'s';
($m) = $rt =~ /\[rule:hearth-api-token-refused\]\njournal = [^\n]+\nmatch   = ([^\n]+)\n/;
ok "${prefix}token refused from 203.0.113.9" =~ /$m/ && $+{ip} eq '203.0.113.9', 'a refused token: the client address';
ok "${prefix}api: the token could not be checked: timeout from 203.0.113.9" !~ /$m/, 'another line that ends in an address is not counted';
# a mail node: the shipped Postfix rules know only postfix/smtpd, postfix/submission/smtpd and postfix/smtps/smtpd, and
# Hearth's listeners are postfix/submission, postfix/edge and postfix/edge-submission -- so the mail rules come in
# Hearth's terms, reading /var/log/mail.log where rsyslog writes it, else the two units' journals
unlink "$d/config.d/$_.yml" for qw(web identity login api);
spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n");
{
    local $ENV{HEARTH_MAIL_LOG} = "$d/mail.log";
    $rt = bi()->rules_text;
    like $rt, qr/\[rule:postfix-auth\]\njournal = postfix\.service\nmatch   = \^warning: /, 'no mail.log: the Postfix rules read the unit\'s journal (the bare message)';
    like $rt, qr/\[rule:dovecot-auth\]\njournal = dovecot\.service\nmatch   = \^\(\?:imap/, 'and the Dovecot rule its unit\'s';
    unlike $rt, qr/nginx|hearth-login|hearth-api/, 'nothing of web, login or api on a mail node';
    spew_atomic("$d/mail.log", '');
    $rt = bi()->rules_text;
    for my $r (qw(postfix-auth postfix-auth-slow postfix-abuse dovecot-auth)) { like $rt, qr/\[rule:\Q$r\E\]\nsource  = \Q$d\E\/mail\.log\nformat  = rfc3339\n/, "$r reads mail.log with RFC 3339 stamps" }
    like $rt, qr/\[rule:postfix-auth\]\n.*?\ncount   = 5\nwindow  = 600\nban     = 3600\nservice = smtp\n/s, 'the shipped counts kept';
    like $rt, qr/\[rule:dovecot-auth\]\n.*?\ncount   = 5\nwindow  = 600\nban     = 3600\nservice = imap\n/s, 'for Dovecot too';
    my ($pa) = $rt =~ /\[rule:postfix-auth\]\nsource  = [^\n]+\nformat  = rfc3339\nmatch   = ([^\n]+)\n/;
    my $stamp = '2026-12-24T17:40:44.027145-06:00 hearth-pmail81';
    for my $svc (qw(postfix/smtpd postfix/submission/smtpd postfix/edge/smtpd postfix/edge-submission/smtpd)) {
        ok "$stamp ${svc}[68269]: warning: unknown[203.0.113.9]: SASL LOGIN authentication failed: UGFzc3dvcmQ6" =~ /$pa/ && $+{ip} eq '203.0.113.9', "$svc: a SASL failure counts, the client taken from Postfix's brackets";
    }
    ok "$stamp postfix/edge/smtpd[68269]: warning: hostname 203.0.113.9 does not resolve to address 198.51.100.1" !~ /$pa/, 'a warning that is no failed login is not counted';
    my ($da) = $rt =~ /\[rule:dovecot-auth\]\nsource  = [^\n]+\nformat  = rfc3339\nmatch   = ([^\n]+)\n/;
    ok "$stamp dovecot: imap-login: Login aborted: Connection closed (auth failed, 3 attempts in 12 secs) (auth_failed): user=<rip=198.51.100.1>, method=PLAIN, rip=203.0.113.9, lip=10.12.0.81, TLS, session=<abc>" =~ /$da/
        && $+{ip} eq '203.0.113.9' && $+{n} == 3, 'Dovecot 2.4: the attempts weigh the line, the last rip= is the client';
}
unlink "$d/config.d/mail.yml";
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n");

# ---- pre_install: the role file before the package
@cmds = ();
my @c = bi()->pre_install('bad-ips');
like "@c", qr/wrote the role before the package \(role mode/, 'said'; like slurp("$d/badips.d/94-role.conf"), qr/role = block/, 'role file';
is_deeply [ bi()->pre_install('nginx') ], [], 'nothing when bad-ips is not among the missing packages';
is_deeply [ bi()->pre_install('bad-ips') ], [], 'already there: nothing';

# ---- prepare: secret, role, schema, the four files, --test-config
@cmds = (); $fakedb = FakeDB->new;
@c = bi()->prepare;
like "@c", qr/wrote \Q$d\E\/secrets\/badips\.password/, 'secret made'; ok -f "$d/secrets/badips.password", 'file';
like "@c", qr/created database role badips/, 'role'; like "@c", qr/created the badips schema in the suite database/, 'schema';
like $fakedb->{sql}[0][1], qr/^CREATE ROLE badips LOGIN PASSWORD '.{32}';\nALTER ROLE badips SET search_path = badips;\n$/, 'role sql';
is $fakedb->{sql}[1][0], 'hearth', 'schema loaded into the suite database';
like $fakedb->{sql}[1][1], qr/^CREATE SCHEMA IF NOT EXISTS badips AUTHORIZATION badips;\nSET ROLE badips;\nSET search_path TO badips;\nCREATE TABLE IF NOT EXISTS jailed_ips/, 'schema sql: as badips, in its schema, the shipped file';
like "@c", qr/wrote \Q$d\E\/badips\.d\/95-hearth-never-block\.conf/, 'never-block written'; like "@c", qr/wrote \Q$d\E\/badips\.d\/96-hearth-db\.conf/, 'db written'; like "@c", qr/wrote \Q$d\E\/badips\.d\/97-hearth-rules\.conf/, 'rules written';
unlike "@c", qr/94-role/, 'the role file was already right';
my $pw = slurp("$d/secrets/badips.password"); chomp $pw; like slurp("$d/badips.d/96-hearth-db.conf"), qr/db_password = \Q$pw\E\n/, 'the password in the db file';
ok((grep { "@$_" =~ /bad_ips --test-config$/ } @cmds), '--test-config ran');
is_deeply [ bi()->prepare ], [], 'second prepare: nothing';
# a refused configuration stops the apply with bad_ips's words
$st{test_rc} = 1; $st{test_out} = "role: block\n";
spew_atomic("$d/config.d/badips.yml", "features:\n  badips:\n    enabled: true\n    interfaces: [eth9]\n");
eval { bi()->prepare }; like $@, qr/^badips: bad_ips --test-config refuses the configuration:\n  rule x: broken\n  role: block\n$/, 'refused: dies with the errors first, then the output';
$st{test_rc} = 0; spew_atomic("$d/config.d/badips.yml", "features:\n  badips:\n    enabled: true\n");
# standalone badips.conf in the way
spew_atomic("$d/badips.conf", "[global]\n"); eval { bi()->prepare }; like $@, qr/badips\.conf exists: that is standalone mode/, 'main conf refused'; unlink "$d/badips.conf";
# role off: no database work, the db file goes
@c = bi(fcfg => { role => 'off' })->prepare;
like "@c", qr/updated \Q$d\E\/badips\.d\/94-role\.conf/, 'role rewritten'; like "@c", qr/removed \Q$d\E\/badips\.d\/96-hearth-db\.conf/, 'db file gone';
ok !-f "$d/badips.d/96-hearth-db.conf", 'really'; is scalar @{ $fakedb->{sql} }, 2, 'no more sql';
@c = bi()->prepare; like "@c", qr/wrote .*96-hearth-db\.conf/, 'back to block: db file again (the secret is reused)';
is slurp("$d/secrets/badips.password") =~ s/\n\z//r, $pw, 'same password';
# the database on another node and no superuser password here: this node's secret must open the role there (every node
# that uses the role carries the same one, by export | import); a password made here that does not is the error, with the fix
unlink "$d/secrets/badips.password"; $fakedb = FakeDB->new(local => 0, roles => { badips => 1 }, tables => 1, connect_error => 'FATAL: password authentication failed for user "badips"');
eval { bi()->prepare }; like $@, qr/^the badips role cannot connect to the database on 10\.50\.0\.5:5432 \(FATAL: password authentication failed for user "badips"\); this node cannot make or fix it: no password for the superuser of the database on 10\.50\.0\.5 here: hearth import from a node of the suite brings \Q$d\E\/secrets\/db\.superuser\.password$/, 'remote database, a password of its own, no superuser: the import is the fix';
is scalar @{ $fakedb->{sql} }, 0, 'no sql without the superuser';
spew_atomic("$d/secrets/badips.password", "fromnode1", 0600); delete $fakedb->{connect_error};
@c = bi()->prepare; like "@c", qr/updated .*96-hearth-db\.conf/, 'remote database with the secret that opens the role: just the file'; like slurp("$d/badips.d/96-hearth-db.conf"), qr/db_password = fromnode1/, 'carried password';
like "@c", qr/remote database: the badips schema must exist already \(the node that made the badips role made it\); not checked from here: no password for the superuser/, 'the schema is not checked from here, and why';
is scalar @{ $fakedb->{sql} }, 0, 'no sql on a remote database without its superuser';
# with the cluster's superuser password (hearth import brought it): the role and schema are made there, as on a local cluster
spew_atomic("$d/secrets/db.superuser.password", "su-secret\n", 0600);
$fakedb = FakeDB->new(local => 0);
@c = bi()->prepare;
like "@c", qr/created database role badips on 10\.50\.0\.5.*created the badips schema in the suite database on 10\.50\.0\.5/, 'made through the superuser on the other node' or diag explain \@c;
like $fakedb->{sql}[0][1], qr/^CREATE ROLE badips LOGIN PASSWORD 'fromnode1';\nALTER ROLE badips SET search_path = badips;\n$/, 'the same SQL as locally, this node\'s password';
# the role exists there with another password: refused, never ALTERed; the doctor says so, and is quiet once it connects
$fakedb->{connect_error} = 'FATAL: password authentication failed for user "badips"';
unlink "$d/secrets/badips.password";
eval { bi()->prepare }; like $@, qr/^the badips role exists on 10\.50\.0\.5 with another password than \Q$d\E\/secrets\/badips\.password has: hearth import from a node that has it/, 'another password: the fix, not a blind ALTER ROLE';
ok !(grep { $_->[1] =~ /ALTER ROLE badips WITH/ } @{ $fakedb->{sql} }), 'no ALTER ROLE on a database this node does not host';
like join("\n", @{ bi()->check->{problems} }), qr/^the badips role cannot connect to the database on 10\.50\.0\.5:5432 \(FATAL: password authentication failed for user "badips"\): sudo hearth apply makes the role, or says that it exists with another password$/m, 'doctor: the role cannot connect, apply is the fix';
delete $fakedb->{connect_error};
is_deeply [ grep { /badips role/ } @{ bi()->check->{problems} } ], [], 'doctor: quiet when it connects';
is_deeply [ grep { /badips role/ } @{ bi(is_root => 0)->check->{problems} } ], [], 'doctor: quiet for an unprivileged hearth status (the check is root\'s)';
unlink "$d/secrets/db.superuser.password"; spew_atomic("$d/secrets/badips.password", "fromnode1", 0600);
$fakedb = FakeDB->new(roles => { badips => 1 }, tables => 1);

# ---- reconcile: restart on change, when the daemon runs
my $r = bi(); @cmds = (); $st{active} = 1;
is_deeply [ $r->reconcile ], [], 'nothing changed: no restart';
$r = bi(fcfg => { interfaces => ['eth6'] }); $r->prepare; @cmds = ();
is_deeply [ $r->reconcile ], ['restarted bad_ips'], 'changed and running: restarted';
ok((grep { "@$_" eq 'systemctl --no-ask-password restart -- bad_ips.service' } @cmds), 'the restart');
$st{active} = 0; $r = bi(); $r->prepare;
is_deeply [ $r->reconcile ], [], 'changed but not running: apply starts it';

# ---- leftovers: the fleet orchestrator's files go, somebody else's role file stops the apply
my $orch = "# Written by homelab install-orchestrators/badips-orchestrate.sh -- edit there, not here.\n[global]\n";
spew_atomic("$d/badips.d/94-role.conf", $orch . "role = off\n"); spew_atomic("$d/badips.d/95-fleet.conf", $orch . "never_block_cidrs = 10.0.0.0/8\n");
spew_atomic("$d/badips.d/96-fleet-db.conf", $orch . "db_host = x\n"); spew_atomic("$d/badips.d/94-hearth-role.conf", Hearth::BadIPs::HDR() . "[global]\nrole = block\n");
spew_atomic("$d/badips.d/98-mine.conf", "[global]\nblock_interfaces = eth0\n");
@c = bi()->prepare;
like "@c", qr/removed the fleet orchestrator's leftover .*95-fleet\.conf/, '95-fleet.conf gone'; like "@c", qr/removed the fleet orchestrator's leftover .*96-fleet-db\.conf/, '96-fleet-db.conf gone';
like "@c", qr/removed hearth's old .*94-hearth-role\.conf/, 'the 0.28.0 name retired'; like "@c", qr/updated .*94-role\.conf/, 'the fleet role file is now hearth\'s';
ok !-e "$d/badips.d/$_", "$_ really gone" for qw(95-fleet.conf 96-fleet-db.conf 94-hearth-role.conf);
ok -f "$d/badips.d/98-mine.conf", 'an unknown file is not touched'; unlink "$d/badips.d/98-mine.conf";
like slurp("$d/badips.d/94-role.conf"), qr/^# Managed by hearth/, 'ours now';
spew_atomic("$d/badips.d/94-role.conf", "[global]\nrole = report\n");
eval { bi()->prepare }; like $@, qr/94-role\.conf exists and is not hearth's \(nor the fleet orchestrator's\)/, 'a stranger\'s role file stops the apply';
eval { bi()->pre_install('bad-ips') }; like $@, qr/not hearth's/, 'pre_install too';
unlink "$d/badips.d/94-role.conf"; bi()->prepare;

# ---- disabled: role off, the login gone
@c = bi()->disabled;
like "@c", qr/updated .*94-role\.conf/, 'role file'; like "@c", qr/removed .*96-hearth-db\.conf/, 'db file';
like slurp("$d/badips.d/94-role.conf"), qr/role = off/, 'says off';
is_deeply [ bi()->disabled ], [], 'twice: nothing';
bi()->prepare;

# ---- check / status
is_deeply bi()->check->{problems}, [], 'all good';
$st{active} = 1; $st{table} = 0;
like join("\n", @{ bi()->check->{notes} }), qr/no table inet badips yet \(the daemon builds it once it has the list\)/, 'no table: a note';
$st{table} = 1; is_deeply bi()->check->{notes}, [], 'table there: quiet';
is_deeply bi(fcfg => { role => 'report' }, counts => sub { [ 0, 0 ] })->check->{notes}, [], 'report: no table expected';
$st{test_rc} = 1; $st{test_out} = "rule nginx-probe (97-hearth-rules.conf): source '/x' must be an absolute path\n";
like join("\n", @{ bi()->check->{problems} }), qr/bad_ips --test-config refuses the configuration: rule x: broken/, 'refused: a problem (the error line, not the summary)';
$st{test_err} = ''; $st{test_out} = "role:        block  (from 94-role.conf)\nnote:        legacy sections ignored\nERROR:       never_block_cidrs is set differently by more than one file in [global]: 95-fleet.conf says 'a'; 95-hearth-never-block.conf says 'b' -- keep it in exactly one file\nconfiguration has errors; the daemon would refuse to start\n";
like join("\n", @{ bi()->check->{problems} }), qr/refuses the configuration: ERROR:\s+never_block_cidrs is set differently by more than one file/, 'refused with the summary first: the ERROR line is the problem, not the first line';
$st{test_rc} = 0; $st{test_out} = "role: block\n";
spew_atomic("$d/badips.conf", "[global]\n"); like join("\n", @{ bi()->check->{problems} }), qr/badips\.conf exists: standalone mode would shadow the role/, 'main conf: a problem'; unlink "$d/badips.conf";
is bi(counts => sub { [ 12, 3 ] })->status_text, 'block; shared list: 12 active bans (3 from here)', 'status';
is bi(fcfg => { role => 'watch' }, counts => sub { [ 1, 0 ] })->status_text, 'watch (block, dry run); shared list: 1 active ban (0 from here)', 'watch status';
is bi(fcfg => { role => 'off' })->status_text, 'off', 'off status';
is bi(counts => sub { undef })->status_text, 'block; shared list: not reachable', 'list unreachable';
is bi(is_root => 0)->status_text, 'block', 'unprivileged: the role, no list (the secret is root\'s)';

# ---- verbs
my ($rc, $out, $x) = run_verb(bi(counts => sub { [ 2, 1 ] }), 'status');
is $rc, 0, 'status ok';
like $out, qr/^badips: role block\n  daemon:      running\n  config:      accepted by bad_ips --test-config\n  table:       inet badips loaded\n  shared list: 2 active bans, 1 reported from here\n  country data: fetched 2026-12-05 04:31:07 \(DB-IP Lite, CC BY 4\.0\)\n  never block: 127\.0\.0\.0\/8, .*\n  never \(v6\):  ::1\/128, .*\n$/, 'status text' or diag $out;
($rc, $out) = run_verb(bi(counts => sub { [ 2, 1 ] }), 'status', '--json'); like $out, qr/"from_here" : 1/, 'json'; like $out, qr/"role" : "block"/, 'json role';
($rc, $out) = run_verb(bi(), 'test'); is $out, "role: block\n", 'test prints --test-config'; is $rc, 0, 'ok';
@cmds = (); ($rc, $out) = run_verb(bi(), 'list', '--all'); is $out, "list: --all\n", 'list passes through';
($rc, $out) = run_verb(bi(), 'unban', '203.0.113.9', '--hours', '2'); is $out, "unban: 203.0.113.9 --hours 2\n", 'unban passes through';
($rc, $out) = run_verb(bi(), 'why', '203.0.113.9'); is $out, "why: 203.0.113.9\n", 'why';
($rc, $out, $x) = run_verb(bi(), 'why'); like $x, qr/^usage: hearth badips why <address>/, 'usage';
($rc, $out, $x) = run_verb(bi(), 'ban'); like $x, qr/^usage: hearth badips ban/, 'ban usage';

# ---- forget: hearth's files go (not a stranger's); the password is this node's copy, the list is the fleet's
{
    bi()->prepare; bi()->reconcile;
    ok -f "$d/badips.d/94-role.conf" && -f "$d/badips.d/95-hearth-never-block.conf", 'files to forget';
    spew_atomic("$d/badips.d/50-mine.conf", "role = block\n");
    my @c = bi()->forget;
    like "@c", qr/removed \Q$d\E\/badips\.d\/94-role\.conf.*removed \Q$d\E\/badips\.d\/95-hearth-never-block\.conf/, "hearth's files removed" or diag explain \@c;
    ok !-e "$d/badips.d/94-role.conf" && !-e "$d/badips.d/97-hearth-rules.conf", 'gone'; ok -f "$d/badips.d/50-mine.conf", "the admin's file stays";
    my @data = bi()->data;
    is_deeply [ map { $_->{path} // 'db' } @data ], [ "$d/secrets/badips.password", 'db' ], 'password, then the shared list';
    like $data[1]{what}, qr/shared ban list .* every node that runs badips uses them/, 'the list is explained as shared';
    is_deeply [ bi()->forget ], [], 'idempotent';
    unlink "$d/badips.d/50-mine.conf";
}

# ---- the geo timer: gated with the daemon on the block role only; country data in check and status
is_deeply [ bi()->units ], ['bad_ips-geo.timer'], 'block: the geo timer is one of the feature\'s units';
is_deeply [ bi(fcfg => { role => $_ })->units ], [], "$_: not a unit of ours" for qw(watch report off);
{
    $st{geo_active} = 1; @cmds = ();
    my $rep = bi(fcfg => { role => 'report' });
    like "@{[ $rep->reconcile ]}", qr/stopped bad_ips-geo\.timer \(only the block role looks addresses up\)/, 'another role stops a running geo timer';
    ok((grep { "@$_" eq 'systemctl --no-ask-password disable --now -- bad_ips-geo.timer' } @cmds), 'disable --now');
    @cmds = (); $st{active} = 1;
    is_deeply [ bi()->reconcile ], [], 'block: left to the unit gating'; ok !(grep { /bad_ips-geo/ } map { "@$_" } @cmds), 'not touched';
    $st{geo_active} = 0;
    is_deeply [ bi(fcfg => { role => 'report' })->reconcile ], [], 'not running: nothing to say';
    { my $dry = bi(fcfg => { role => 'report' }); $st{geo_active} = 1; $dry->{cli}{opt}{'dry-run'} = 1; @cmds = (); like "@{[ $dry->reconcile ]}", qr/stopped bad_ips-geo/, 'dry run says'; ok !(grep { /disable/ } map { "@$_" } @cmds), 'and does nothing'; $st{geo_active} = 0 }
    is_deeply bi()->geo_state, { updated => '2026-12-05 04:31:07' }, 'the data\'s date from UPDATED';
    my $g2 = bi(geo_dir => "$d/nogeo");
    ok !defined $g2->geo_state, 'no UPDATED: no data';
    $st{table} = 1;
    like join("\n", @{ $g2->check->{notes} }), qr/no country data yet \(bad_ips-geo\.timer fetches it; bans carry no country until then\)/, 'check notes the missing data';
    is_deeply bi(fcfg => { role => 'report' }, geo_dir => "$d/nogeo", counts => sub { [ 0, 0 ] })->check->{notes}, [], 'report: no country data expected';
    my ($rc, $out) = run_verb(bi(geo_dir => "$d/nogeo", counts => sub { [ 0, 0 ] }), 'status');
    like $out, qr/^  country data: not fetched yet \(bad_ips-geo\.timer\)$/m, 'status says so';
    ($rc, $out) = run_verb(bi(fcfg => { role => 'report' }, counts => sub { [ 0, 0 ] }), 'status');
    unlike $out, qr/country data/, 'report: no country line';
}

# ---- exemptions: list, add, remove against a fake handle (the SQL and the binds are what matter)
{
    package FakeDBI;
    sub new { bless { rows => [], sql => [], n => 1 }, shift }
    sub selectall_arrayref ($self, $sql, $attr, @b) { push @{ $self->{sql} }, [ $sql, @b ]; return [ map { { %$_ } } @{ $self->{rows} } ] }
    sub do ($self, $sql, $attr, @b) { push @{ $self->{sql} }, [ $sql, @b ]; return $self->{n} == 0 ? '0E0' : $self->{n} }
}
{
    my $NOW = 1_796_600_000;
    my $dbh = FakeDBI->new;
    my $ex = sub (%o) { bi(connect => sub { $dbh }, now => sub { $NOW }, %o) };
    my ($rc, $out, $x) = run_verb($ex->(), 'exempt');
    is $rc, 0, 'list ok' or diag $x; is $out, "no exemptions running\n", 'none';
    like $dbh->{sql}[-1][0], qr/^SELECT ip::text AS ip, until_at, reason, created_by, created_at FROM badips\.exemptions WHERE until_at > \? ORDER BY until_at, ip$/, 'the query'; is $dbh->{sql}[-1][1], $NOW, 'now bound';
    $dbh->{rows} = [ { ip => '203.0.113.9', until_at => $NOW + 7200, reason => 'moving house', created_by => 'ann', created_at => $NOW - 60 },
                     { ip => '2001:db8::/32', until_at => $NOW + 3 * 86400, reason => undef, created_by => undef, created_at => $NOW } ];
    ($rc, $out) = run_verb($ex->(), 'exempt');
    like $out, qr/^ADDRESS\s+UNTIL\s+LEFT\s+BY\s+REASON\n203\.0\.113\.9\s+\d{4}-\d\d-\d\d \d\d:\d\d\s+2 h\s+ann\s+moving house\n2001:db8::\/32\s+\d{4}-\d\d-\d\d \d\d:\d\d\s+3 d\s+\?\s*\n2 exemptions running\n$/, 'the table' or diag $out;
    ($rc, $out) = run_verb($ex->(), 'exempt', '--json');
    like $out, qr/"address" : "203\.0\.113\.9"/, 'json'; like $out, qr/"until" : @{[ $NOW + 7200 ]}/, 'json until as a number';
    # add
    @{ $dbh->{sql} } = ();
    ($rc, $out, $x) = run_verb($ex->(), 'exempt', 'add', '203.0.113.0/24', '--days', '2', '--reason', 'our office');
    is $rc, 0, 'add ok' or diag $x;
    like $out, qr/^203\.0\.113\.0\/24: exempt until \d{4}-\d\d-\d\d \d\d:\d\d -- every node stops banning it within a minute; a ban already in force: hearth badips unban <address>$/, 'add says' or diag $out;
    is_deeply [ @{ $dbh->{sql}[-1] }[0 .. 3, 5] ], [ 'INSERT INTO badips.exemptions (ip, until_at, reason, created_by, created_at) VALUES (?, ?, ?, ?, ?)', '203.0.113.0/24', $NOW + 2 * 86400, 'our office', $NOW ], 'the insert: network, until, reason, now';
    ok length $dbh->{sql}[-1][4], 'created_by recorded (who ran it)';
    ($rc, $out) = run_verb($ex->(), 'exempt', 'add', '203.0.113.9');
    is $dbh->{sql}[-1][2], $NOW + 86400, '24 h by default'; is $dbh->{sql}[-1][3], 'hearth badips exempt', 'default reason'; like $out, qr/hearth badips unban 203\.0\.113\.9$/, 'a single address: unban names it';
    ($rc, $out) = run_verb($ex->(), 'exempt', 'add', '203.0.113.9', '--hours', '6'); is $dbh->{sql}[-1][2], $NOW + 6 * 3600, '--hours';
    ($rc, $out, $x) = run_verb($ex->(), 'exempt', 'add', 'nope'); like $x, qr/^usage: hearth badips exempt add: 'nope' is not an address or a network/, 'bad address';
    ($rc, $out, $x) = run_verb($ex->(), 'exempt', 'add', '203.0.113.9', '--hours', '1', '--days', '1'); like $x, qr/not both/, 'hours and days together refused';
    ($rc, $out, $x) = run_verb($ex->(), 'exempt', 'add', '203.0.113.9', '--hours', '0'); like $x, qr/at least 1/, 'zero refused';
    ($rc, $out, $x) = run_verb($ex->(), 'exempt', 'add'); like $x, qr/^usage: hearth badips exempt/, 'add needs an address';
    { my $n = @{ $dbh->{sql} }; my $dry = $ex->(); $dry->{cli}{opt}{'dry-run'} = 1; ($rc, $out) = run_verb($dry, 'exempt', 'add', '203.0.113.9'); like $out, qr/^badips: would exempt 203\.0\.113\.9 until /, 'dry run says'; is scalar @{ $dbh->{sql} }, $n, 'and writes nothing' }
    # remove
    $dbh->{n} = 2;
    ($rc, $out) = run_verb($ex->(), 'exempt', 'remove', '203.0.113.9');
    is $out, "203.0.113.9: ended 2 exemptions (kept for `why`; the nodes ban it again if it misbehaves)\n", 'remove says';
    is_deeply $dbh->{sql}[-1], [ 'UPDATE badips.exemptions SET until_at = ? WHERE ip = ? AND until_at > ?', $NOW, '203.0.113.9', $NOW ], 'ended, not deleted (what bad_ips ban does too)';
    $dbh->{n} = 0;
    ($rc, $out) = run_verb($ex->(), 'exempt', 'remove', '203.0.113.9'); is $out, "203.0.113.9: no exemption was running\n", 'nothing to end';
    ($rc, $out, $x) = run_verb($ex->(), 'exempt', 'remove'); like $x, qr/^usage: hearth badips exempt/, 'remove needs an address';
    ($rc, $out, $x) = run_verb($ex->(), 'exempt', 'frob'); like $x, qr/^usage: hearth badips exempt/, 'an unknown word is a usage error';
    # the list is unreachable
    ($rc, $out, $x) = run_verb(bi(connect => sub { die "connection refused\n" }), 'exempt'); like $x, qr/^badips: cannot reach the shared list: connection refused/, 'unreachable: a plain error';
}

done_testing;
