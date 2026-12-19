# The dns feature: the probe's packet handling, the records derived from
# base_domain / sites / config, config checks, prepare (user, role, schema,
# pdns config) with fakes, the database sync with serial bumps, and the verbs.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::DNS;
use Hearth::DB;
use Hearth::DNS::Probe;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state secrets pdns schema);
chmod 0700, "$d/secrets";
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(dns web db);
spew_atomic("$d/schema/schema.pgsql.sql", "CREATE TABLE domains (id serial, name text);\nCREATE TABLE records (id serial);\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets"; $ENV{HEARTH_PDNS_DIR} = "$d/pdns"; $ENV{HEARTH_PDNS_SCHEMA} = "$d/schema/schema.pgsql.sql";
$ENV{HEARTH_NGINX_DIR} = "$d/nginx"; $ENV{HEARTH_WWW_DIR} = "$d/www";

# ---- the probe: build a query, parse a crafted answer with a compression pointer
my ($id, $q) = Hearth::DNS::Probe::build('www.home.test', 'A', 1234);
is unpack('n', $q), 1234, 'query id'; like $q, qr/\x03www\x04home\x04test\x00\x00\x01\x00\x01$/, 'question encoded';
my $answer = pack('n6', 1234, 0x8400, 1, 2, 0, 0) . substr($q, 12)                       # header (QR, AA), the question
           . pack('n', 0xC00C) . pack('n2 N n', 1, 1, 300, 4) . pack('C4', 203, 0, 113, 5)   # www.home.test A (name is a pointer to the question)
           . pack('n', 0xC010) . pack('n2 N n', 6, 1, 60, 0);                             # placeholder SOA, patched below
my $soa_rdata = "\x03ns1" . pack('n', 0xC010) . "\x0ahostmaster" . pack('n', 0xC010) . pack('N5', 2026120701, 10800, 3600, 604800, 3600);
$answer = substr($answer, 0, length($answer) - 2) . pack('n', length $soa_rdata) . $soa_rdata;
my $p = Hearth::DNS::Probe::parse($answer, 1234);
is $p->{rcode}, 'NOERROR', 'rcode'; ok $p->{aa}, 'authoritative flag';
is_deeply $p->{answers}[0], { name => 'www.home.test', type => 'A', ttl => 300, data => '203.0.113.5' }, 'A record decoded through a compression pointer';
is $p->{answers}[1]{type}, 'SOA', 'SOA type'; like $p->{answers}[1]{data}, qr/^ns1\.home\.test hostmaster\.home\.test 2026120701 10800 3600 604800 3600$/, 'SOA decoded';
like exception(sub { Hearth::DNS::Probe::parse($answer, 999) }), qr/id mismatch/, 'id checked';
like exception(sub { Hearth::DNS::Probe::build('x', 'BOGUS') }), qr/unknown record type/, 'type checked';

# ---- the module with fakes
my (@cmds, %dbm, $dbh);
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, { argv => [@cmd], stdin => $opt->{stdin} };
    return (0, "2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n3: eth1    inet 10.50.0.5/22 scope global eth1\n", '') if "@cmd" =~ /^ip -4/;
    return ($dbm{active} ? 0 : 3, '', '') if "@cmd" =~ /is-active/;
    return (0, '', '');
};
{
    package FakeDBModule;
    our @ISA = ('Hearth::DB');     # the real ensure_role / superuser_access / role_doctor run over these fakes of the cluster
    sub new { bless { roles => {}, sql => [], values => {}, port => 5432, fcfg => {}, config => Hearth::Config->new(conf_path => "$d/hearth.conf") }, shift }
    sub local_port ($self) { return $self->{port} }
    sub role_exists ($self, $r) { return $self->{roles}{$r} ? 1 : 0 }
    sub superuser_sql ($self, $sql, $db = 'postgres') { push @{ $self->{sql} }, [ $db, $sql ]; $self->{roles}{pdns} = 1 if $sql =~ /CREATE ROLE pdns/; $self->{schema} = 1 if $sql =~ /CREATE SCHEMA IF NOT EXISTS pdns/; return '' }
    sub superuser_value ($self, $q, $db = 'postgres') { return $q =~ /table_name = 'domains'/ ? ($self->{schema} ? 1 : 0) : '' }
    sub role_connect_error ($self, $role, $pw, $db = undef) { push @{ $self->{tried} }, [ $role, $pw ]; return $self->{connect_error} }
}
{   # an in-memory pdns database: domains + records
    package FakePdnsDBH;
    sub new { bless { domains => {}, records => [], next => 1, tx => 0 }, shift }
    sub do ($self, $sql, $attr = undef, @b) {
        if ($sql =~ /^SET /) { return 1 }
        if ($sql =~ /^DELETE FROM records WHERE domain_id/) { $self->{records} = [ grep { $_->{domain_id} != $b[0] } @{ $self->{records} } ]; return 1 }
        if ($sql =~ /^INSERT INTO records/) { push @{ $self->{records} }, { id => $self->{next}++, domain_id => $b[0], name => $b[1], type => $b[2], content => $b[3], ttl => $b[4], prio => $b[5] }; return 1 }
        die "unexpected do: $sql";
    }
    sub selectrow_array ($self, $sql, $attr, @b) {
        if ($sql =~ /^SELECT id FROM domains WHERE name/) { my ($z) = grep { $_->{name} eq $b[0] } values %{ $self->{domains} }; return $z ? ($z->{id}) : () }
        if ($sql =~ /^INSERT INTO domains/) { my $id = $self->{next}++; $self->{domains}{$id} = { id => $id, name => $b[0], type => 'NATIVE' }; return ($id) }
        die "unexpected selectrow_array: $sql";
    }
    sub selectall_arrayref ($self, $sql, $attr, @b) {
        if ($sql =~ /FROM records WHERE domain_id = \?$/) { return [ map { { %$_ } } grep { $_->{domain_id} == $b[0] } @{ $self->{records} } ] }
        if ($sql =~ /FROM domains d LEFT JOIN records/) { return [ map { my $z = $_; my @r = grep { $_->{domain_id} == $z->{id} } @{ $self->{records} }; my ($soa) = grep { $_->{type} eq 'SOA' } @r;
                                                                   { name => $z->{name}, type => $z->{type}, records => scalar @r, serial => $soa ? (split ' ', $soa->{content})[2] : undef } } sort { $a->{name} cmp $b->{name} } values %{ $self->{domains} } ] }
        if ($sql =~ /FROM records r JOIN domains d/) { my ($z) = grep { $_->{name} eq $b[0] } values %{ $self->{domains} }; return [] unless $z;
                                                       return [ sort { "$a->{name}$a->{type}$a->{content}" cmp "$b->{name}$b->{type}$b->{content}" } map { { name => $_->{name}, type => $_->{type}, ttl => $_->{ttl}, content => $_->{content}, prio => $_->{prio} } } grep { $_->{domain_id} == $z->{id} } @{ $self->{records} } ] }
        die "unexpected selectall_arrayref: $sql";
    }
    sub begin_work ($self) { $self->{tx}++ } sub commit ($self) { $self->{tx}-- } sub rollback ($self) { $self->{tx}-- }
}
my $fakedb = FakeDBModule->new;
$dbh = FakePdnsDBH->new;
my %probe;
sub probe ($server, $name, $type) { return $probe{res} // die "no answer from $server within 2s\n" }
require Hearth::CLI;
sub cli ($cfg) { return bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI' }
sub dns (%fcfg) { my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf"); return Hearth::DNS->new(cli => cli($cfg), name => 'dns', config => $cfg, fcfg => { enabled => 1, %fcfg }, runner => $runner, connect => sub { $dbh }, db => $fakedb, probe => \&probe) }
spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n    sites:\n      wiki:\n        root: /srv/wiki\n      ext:\n        host: ext.other.example\n        root: /srv/ext\n");

my $m = dns();
is_deeply [ $m->node_ips ], [ '10.0.0.5', '10.50.0.5' ], 'node addresses from ip';
is $m->public_ip, '10.0.0.5', 'public_ip defaults to the first global address';
is_deeply [ $m->listen_addrs ], [ '10.0.0.5', '10.50.0.5' ], 'listens on every global address by default';
is_deeply [ dns(listen => ['10.50.0.5'], public_ip => '203.0.113.5')->listen_addrs ], ['10.50.0.5'], 'listen from config';
is_deeply [ $m->nameservers ], ['ns1.home.test'], 'default nameserver';
is_deeply [ dns(nameservers => [ 'ns1', 'ns2.elsewhere.example' ])->nameservers ], [ 'ns1.home.test', 'ns2.elsewhere.example' ], 'bare words under base_domain, dotted names as is';
is_deeply [ dns(zones => ['other.example', 'home.test'])->zones ], [ 'home.test', 'other.example' ], 'zones: base_domain first, no duplicates';
is_deeply [ sort $m->site_hosts ], [ 'ext.other.example', 'home.test', 'wiki.home.test', 'www.home.test' ], 'the web feature\'s hosts';

my $want = dns(public_ip => '203.0.113.5', nameservers => [qw(ns1 ns2)], zones => ['other.example'],
               records => [ { name => 'mail', type => 'A', content => '203.0.113.6' }, { name => '@', type => 'mx', content => '10 mail.home.test.' },
                            { zone => 'other.example', name => '@', type => 'A', content => '203.0.113.7' }, { name => 'www', type => 'A', content => '203.0.113.9' } ])->desired;
is_deeply [ sort keys %$want ], [ 'home.test', 'other.example' ], 'two zones';
my %by = map { ("$_->{name} $_->{type}" => $_) } @{ $want->{'home.test'} };
is $by{'home.test SOA'}{content}, 'ns1.home.test hostmaster.home.test 0 10800 3600 604800 3600', 'SOA with a placeholder serial';
is_deeply [ sort map { $_->{content} } grep { $_->{type} eq 'NS' } @{ $want->{'home.test'} } ], [ 'ns1.home.test', 'ns2.home.test' ], 'NS records';
is $by{'ns2.home.test A'}{content}, '203.0.113.5', 'nameserver A records at public_ip';
is $by{'home.test A'}{content}, '203.0.113.5', 'apex A'; is $by{'wiki.home.test A'}{content}, '203.0.113.5', 'site host A';
is $by{'mail.home.test A'}{content}, '203.0.113.6', 'extra record'; is $by{'home.test MX'}{content}, '10 mail.home.test.', '@ means the apex, type upper-cased';
is $by{'www.home.test A'}{content}, '203.0.113.9', 'a config record for a derived name wins';
# several edges: an A record per address, a nameserver name gets one of them
my $two = dns(public_ip => ['203.0.113.5', '203.0.113.6'], nameservers => [qw(ns1 ns2 ns3)])->desired->{'home.test'};
is_deeply [ sort map { $_->{content} } grep { $_->{name} eq 'home.test' && $_->{type} eq 'A' } @$two ], ['203.0.113.5', '203.0.113.6'], 'apex: both addresses';
is_deeply [ sort map { $_->{content} } grep { $_->{name} eq 'wiki.home.test' && $_->{type} eq 'A' } @$two ], ['203.0.113.5', '203.0.113.6'], 'a site: both';
is_deeply [ map { $_->{content} } grep { $_->{name} =~ /^ns\d/ && $_->{type} eq 'A' } @$two ], ['203.0.113.5', '203.0.113.6', '203.0.113.5'], 'nameservers: one each, round robin';
is dns(public_ip => ['203.0.113.5', '203.0.113.6'])->public_ip, '203.0.113.5', 'public_ip is the first';
like "@{ dns(public_ip => ['203.0.113.5', 'x'])->check->{problems} }", qr/public_ip 'x' is not an IPv4 address/, 'each address checked';
like "@{ dns(public_ip => [])->check->{problems} }", qr/public_ip: a list needs at least one address/, 'an empty list is refused';
is scalar(grep { $_->{name} eq 'www.home.test' } @{ $want->{'home.test'} }), 1, 'and replaces it';
ok !(grep { $_->{name} eq 'ext.other.example' } @{ $want->{'home.test'} }), 'a site under another zone is not in base_domain';
is_deeply [ map { "$_->{type}" } @{ $want->{'other.example'} } ], [qw(SOA NS NS A)], 'the other zone: SOA, NS, the config record (no derived A for the apex)';

# checks
my $c = dns(public_ip => 'nope', listen => ['127.0.0.1', 'x'], nameservers => ['bad host'], zones => ['-bad'], ttl => 'soon',
            records => [ 'junk', { type => 'FOO', content => 'x' }, { name => 'a', type => 'A' }, { zone => 'nowhere.test', name => 'a', type => 'A', content => '1.2.3.4' } ])->check;
like join("\n", @{ $c->{problems} }), qr/public_ip 'nope'.*listen address 'x'.*loopback \(127\.0\.0\.1\).*nameserver 'bad host.*zone '-bad'.*ttl must.*record 1 must be a mapping.*record 2: type 'FOO'.*record 3: content is missing.*record 4: zone 'nowhere\.test' is not served/s, 'config problems found' or diag explain $c;
is_deeply dns(public_ip => '203.0.113.5')->check->{problems}, [], 'a good config has none';

# prepare: user, role, schema, config file
@cmds = (); $fakedb->{roles} = {}; $fakedb->{schema} = 0; $fakedb->{sql} = [];
my $pm = dns(public_ip => '203.0.113.5', listen => ['10.50.0.5']);
my @ch = $pm->prepare;
SKIP: {
    skip 'a pdns user exists on this machine', 1 if getpwnam('pdns');
    like "@ch", qr/created group pdns.*created user pdns/, 'pdns account created before the package can' or diag explain \@ch;
}
like "@ch", qr/wrote .*dns\.password/, 'password written'; like "@ch", qr/created database role pdns/, 'role created'; like "@ch", qr/created the pdns schema/, 'schema loaded';
like "@ch", qr/wrote .*pdns\.d\/hearth\.conf/, 'pdns config written';
my $pw = slurp("$d/secrets/dns.password") =~ s/\s+$//r;
like $fakedb->{sql}[0][1], qr/CREATE ROLE pdns LOGIN PASSWORD '\Q$pw\E';\nALTER ROLE pdns SET search_path = pdns;/, 'role SQL (password via stdin, not argv)';
is $fakedb->{sql}[1][0], 'hearth', 'schema loaded into the suite database';
like $fakedb->{sql}[1][1], qr/CREATE SCHEMA IF NOT EXISTS pdns AUTHORIZATION pdns;\nSET ROLE pdns;\nSET search_path TO pdns;\nCREATE TABLE domains/, 'the distribution\'s schema file, in schema pdns, as pdns';
my $conf = slurp("$d/pdns/pdns.d/hearth.conf");
like $conf, qr/^launch=gpgsql$/m, 'gpgsql backend'; like $conf, qr/^gpgsql-password=\Q$pw\E$/m, 'password in the config pdns reads';
like $conf, qr/^local-address=10\.50\.0\.5$/m, 'binds the configured address only'; like $conf, qr/^gpgsql-user=pdns$/m, 'as pdns'; like $conf, qr/^gpgsql-dbname=hearth$/m, 'the suite database';
is((stat "$d/pdns/pdns.d/hearth.conf")[2] & 0777, 0640, 'config 0640');
ok $pm->{config_changed}, 'remembers the config changed (pdns needs a restart)';
ok Hearth::DNS->can('reconcile_after_others') && Hearth::DNS->reconcile_after_others, 'dns re-derives after other features change (an aggregator like web)';
my $pm2 = dns(public_ip => '203.0.113.5', listen => ['10.50.0.5']);
@ch = grep { !/created (group|user) pdns/ } $pm2->prepare;   # no real pdns account on this machine: those two repeat
is_deeply \@ch, [], 'second prepare: nothing (but the account lines)' or diag explain \@ch;
ok !$pm2->{config_changed}, 'no restart needed';
# no cluster here and no superuser at hand: the role is tried with this node's password (it opens), the schema is not checked
$fakedb->{port} = undef;
like join(' ', dns(public_ip => '203.0.113.5', listen => ['10.50.0.5'])->prepare), qr/remote database: the pdns schema must exist already \(the node that made the pdns role made it\); not checked from here: no postgresql cluster is online here \(database\.host is 127\.0\.0\.1\)/, 'remote database without the superuser: hands off, says why';
is_deeply $fakedb->{tried}[-1], [ 'pdns', $pw ], 'the role was tried with this node\'s password';
{   # the database on another node and this node holding the cluster's superuser password (hearth import brought it):
    # the role and schema are made there, the same way as on a local cluster
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 203.0.113.30\n  port: 5432\n  name: hearth\n  user: hearth\n");
    spew_atomic("$d/secrets/db.superuser.password", "su-secret\n", 0600);
    $fakedb->{roles} = {}; $fakedb->{schema} = 0; $fakedb->{sql} = [];
    my @c = dns(public_ip => '203.0.113.5', listen => ['10.50.0.5'])->prepare;
    like "@c", qr/created database role pdns on 203\.0\.113\.30.*created the pdns schema in the suite database on 203\.0\.113\.30/, 'role and schema made on the remote database' or diag explain \@c;
    like $fakedb->{sql}[0][1], qr/^CREATE ROLE pdns LOGIN PASSWORD '\Q$pw\E';\nALTER ROLE pdns SET search_path = pdns;\n$/, 'the same SQL as locally, with this node\'s password';
    is $fakedb->{sql}[1][0], 'hearth', 'the schema into the suite database there';
    # the role exists there with another password (another node made it; its dns.password is not here): refused, never ALTERed
    $fakedb->{connect_error} = 'FATAL: password authentication failed for user "pdns"';
    unlink "$d/secrets/dns.password";
    eval { dns(public_ip => '203.0.113.5', listen => ['10.50.0.5'])->prepare };
    like $@, qr/^the pdns role exists on 203\.0\.113\.30 with another password than \Q$d\E\/secrets\/dns\.password has: hearth import from a node that has it/, 'another password: the fix, not a blind ALTER ROLE';
    ok !(grep { $_->[1] =~ /ALTER ROLE pdns WITH LOGIN PASSWORD/ } @{ $fakedb->{sql} }), 'no ALTER ROLE on a database this node does not host';
    # the doctor says so too (root reads the secret), and is quiet once the role connects
    like join("\n", @{ dns(public_ip => '203.0.113.5', listen => ['10.50.0.5'])->check->{problems} }), qr/^the pdns role cannot connect to the database on 203\.0\.113\.30:5432 \(FATAL: password authentication failed for user "pdns"\): sudo hearth apply makes the role, or says that it exists with another password$/m, 'doctor: the role cannot connect, apply is the fix';
    delete $fakedb->{connect_error};
    is_deeply [ grep { /pdns role/ } @{ dns(public_ip => '203.0.113.5', listen => ['10.50.0.5'])->check->{problems} } ], [], 'doctor: quiet when it connects';
    spew_atomic("$d/secrets/dns.password", "$pw\n", 0600);
    unlink "$d/secrets/db.superuser.password";
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
}
$fakedb->{port} = 5432;

# reconcile: zones + records into the database, serial bumps, idempotence
my $rm = dns(public_ip => '203.0.113.5', listen => ['10.50.0.5'], zones => ['other.example']);
@ch = $rm->reconcile;
like "@ch", qr/added zone home\.test/, 'zone added'; like "@ch", qr/wrote zone home\.test \(\d+ records, serial \d+\)/, 'records written';
like "@ch", qr/added zone other\.example.*wrote zone other\.example/, 'second zone too';
my ($soa) = grep { $_->{type} eq 'SOA' && $_->{name} eq 'home.test' } @{ $dbh->{records} };
my $serial1 = (split ' ', $soa->{content})[2];
cmp_ok $serial1, '>', 1700000000, 'serial is the epoch on first write';
is $dbh->{tx}, 0, 'transactions balanced';
ok((grep { "@{ $_->{argv} }" eq 'pdns_control purge' } @cmds), 'caches purged after the zones were written (a negative answer must not outlive the record)');
@cmds = ();
is_deeply [ dns(public_ip => '203.0.113.5', listen => ['10.50.0.5'], zones => ['other.example'])->reconcile ], [], 'nothing on the second run';
ok(!(grep { "@{ $_->{argv} }" eq 'pdns_control purge' } @cmds), 'no purge when nothing changed');
my $rm2 = dns(public_ip => '203.0.113.5', listen => ['10.50.0.5'], zones => ['other.example'], records => [ { name => 'mail', type => 'A', content => '203.0.113.6' } ]);
@ch = $rm2->reconcile;
like "@ch", qr/updated zone home\.test/, 'a changed zone is rewritten'; unlike "@ch", qr/other\.example/, 'the unchanged zone is not';
($soa) = grep { $_->{type} eq 'SOA' && $_->{name} eq 'home.test' } @{ $dbh->{records} };
cmp_ok((split ' ', $soa->{content})[2], '>=', $serial1 + 1, 'serial bumped');
ok((grep { $_->{name} eq 'mail.home.test' && $_->{content} eq '203.0.113.6' } @{ $dbh->{records} }), 'new record present');
my ($mx) = grep { $_->{type} eq 'MX' } @{ $dbh->{records} };
ok !$mx, 'no MX in this run yet';
my $rmx = dns(public_ip => '203.0.113.5', listen => ['10.50.0.5'], zones => ['other.example'], records => [ { name => 'mail', type => 'A', content => '203.0.113.6' }, { name => '@', type => 'MX', content => '10 mail.home.test.' }, { name => '_sip._tcp', type => 'SRV', content => '10 60 5060 sip.home.test.' } ]);
@ch = $rmx->reconcile;
($mx) = grep { $_->{type} eq 'MX' } @{ $dbh->{records} };
is_deeply [ $mx->{prio}, $mx->{content} ], [ 10, 'mail.home.test' ], 'MX stored as prio + target without the trailing dot (the SQL backend\x27s form)';
my ($srv) = grep { $_->{type} eq 'SRV' } @{ $dbh->{records} };
is_deeply [ $srv->{prio}, $srv->{content} ], [ 10, '60 5060 sip.home.test' ], 'SRV: priority apart, the rest as content';
is_deeply [ $rmx->reconcile ], [], 'stored and desired forms compare equal: no rewrite';
is scalar(grep { $_->{type} eq 'SOA' && $_->{name} eq 'home.test' } @{ $dbh->{records} }), 1, 'one SOA';
# config change + pdns active -> restart
$dbm{active} = 1; @cmds = ();
my $rm3 = dns(public_ip => '203.0.113.5', listen => ['10.50.0.5', '10.0.0.5'], zones => ['other.example'], records => [ { name => 'mail', type => 'A', content => '203.0.113.6' }, { name => '@', type => 'MX', content => '10 mail.home.test.' } ]);
$rm3->prepare; @ch = $rm3->reconcile;
like "@ch", qr/restarted pdns \(new configuration\)/, 'pdns restarted after a config change';
ok((grep { "@{ $_->{argv} }" =~ /systemctl --no-ask-password restart -- pdns\.service/ } @cmds), 'restart command');

# status + verbs through the CLI
spew_atomic("$d/config.d/dns.yml", "features:\n  dns:\n    enabled: true\n    public_ip: 203.0.113.5\n    listen: [10.50.0.5]\n    zones: [other.example]\n");
spew_atomic("$d/config.d/db.yml", "features:\n  db:\n    enabled: true\n");
{
    no warnings 'redefine';
    my $orig = \&Hearth::CLI::module;
    *Hearth::CLI::module = sub ($self, $name) { my $mm = $orig->($self, $name); if ($mm->isa('Hearth::DNS')) { $mm->{runner} = $runner; $mm->{connect} = sub { $dbh }; $mm->{db} = $fakedb; $mm->{probe} = \&probe; $mm->{fleet_client} = $main::fleet_client } $mm };
}
# the fleet client a node without the dns feature delegates through (docs/fleet.md, "DNS-01 through the listener")
{
    package FakeFleetClient;
    sub new ($class, %o) { return bless { %o, calls => [] }, $class }
    sub dns_challenge ($self, $node, $what, $name, $value = undef) { push @{ $self->{calls} }, [ $node, $what, $name, $value ]; return { node => $node, error => $self->{error} } if $self->{error}; return { node => $node, ok => 1, what => $what, name => $name, record => "_acme-challenge.$name", value => $value, node_name => 'ns.home.test' } }
}
our $fleet_client = FakeFleetClient->new;
sub run (@argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) } close $o; close $e; return ($rc, $out, $err) }
%probe = ();
is dns(public_ip => '203.0.113.5', listen => ['10.50.0.5'])->status_text, 'not answering on 10.50.0.5', 'status when pdns is down';
$probe{res} = { rcode => 'NOERROR', aa => 1, answers => [ { name => 'home.test', type => 'SOA', ttl => 300, data => 'ns1.home.test hostmaster.home.test 5 10800 3600 604800 3600' } ] };
is dns(public_ip => '203.0.113.5', listen => ['10.50.0.5'], zones => ['other.example'])->status_text, 'serving 2 zones on 10.50.0.5, public_ip 203.0.113.5', 'status when serving';
my ($rc, $out, $err) = run('dns', 'zones');
is $rc, 0, 'zones ok' or diag $err; like $out, qr/^home\.test\s+NATIVE\s+\d+\s+\d+\s+hearth$/m, 'zone row'; like $out, qr/^other\.example\s+NATIVE/m, 'other zone row';
($rc, $out, $err) = run('dns', 'records');
like $out, qr/^home\.test\s+SOA\s+300\s+ns1\.home\.test hostmaster\.home\.test \d+ 10800/m, 'SOA row'; like $out, qr/^mail\.home\.test\s+A\s+300\s+203\.0\.113\.6$/m, 'record row';
like $out, qr/^home\.test\s+MX\s+300\s+10 mail\.home\.test$/m, 'MX shown with its priority again';
($rc, $out, $err) = run('dns', 'test');
is $rc, 0, 'test ok'; like $out, qr/^home\.test SOA \@10\.50\.0\.5: NOERROR \(authoritative\)\n  home\.test 300 SOA ns1\.home\.test/, 'test output';
$probe{res} = { rcode => 'NXDOMAIN', aa => 1, answers => [] };
($rc, $out, $err) = run('dns', 'test', 'nope.home.test', 'A');
is $rc, 1, 'nxdomain exits 1'; like $out, qr/nope\.home\.test A \@10\.50\.0\.5: NXDOMAIN/, 'says so';
($rc, $out, $err) = run('status');
like $out, qr/^dns\s+enabled\s+pdns\.service .*answering on 10\.50\.0\.5 but not authoritative/m, 'status text when pdns answers but has no zone yet' or diag $out;

sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }
# ---- DNS-01 challenges: a state file, derived TXT records, the verb syncs and purges the caches
{
    local $ENV{HEARTH_DNS_CHALLENGES} = "$d/challenges.yml";
    my $cm = dns();
    is_deeply $cm->challenges, {}, 'no challenges';
    $cm->save_challenges({ 'home.test' => ['tok1', 'tok2'], 'www.home.test' => ['tok3'], 'elsewhere.example' => ['x'] });
    my $want = $cm->desired;
    my @txt = grep { $_->{type} eq 'TXT' && $_->{name} =~ /^_acme-challenge\./ } @{ $want->{'home.test'} };
    is_deeply [ map { "$_->{name} $_->{content} $_->{ttl}" } @txt ], [ '_acme-challenge.home.test "tok1" 60', '_acme-challenge.home.test "tok2" 60', '_acme-challenge.www.home.test "tok3" 60' ], 'challenge TXT records derived, several per name, ttl 60' or diag explain \@txt;
    ok !grep({ $_->{name} =~ /elsewhere/ } map { @$_ } values %$want), 'a name outside every zone is ignored';
    $cm->save_challenges({});
    ok !-e "$d/challenges.yml", 'an empty set removes the state file';
    @cmds = ();
    my ($rc, $out, $err) = run('dns', 'challenge', 'set', 'Home.test.', 'tok9');
    is $rc, 0, 'challenge set' or diag $err; like $out, qr/published _acme-challenge\.home\.test TXT/, 'says so';
    is_deeply dns()->challenges, { 'home.test' => ['tok9'] }, 'stored (lowercased, no trailing dot)';
    ok((grep { "@{ $_->{argv} }" eq 'pdns_control purge' } @cmds), 'pdns caches purged');
    ok((grep { $_->{type} eq 'TXT' && $_->{name} eq '_acme-challenge.home.test' && $_->{content} eq '"tok9"' } @{ $dbh->{records} }), 'the record is in the database now') or diag explain $dbh->{records};
    run('dns', 'challenge', 'set', 'home.test', 'tok9');
    is_deeply dns()->challenges, { 'home.test' => ['tok9'] }, 'the same value once';
    ($rc, $out) = run('dns', 'challenge', 'clear', 'home.test');
    like $out, qr/removed the _acme-challenge\.home\.test records/, 'cleared'; is_deeply dns()->challenges, {}, 'state gone';
    ok !grep({ $_->{type} eq 'TXT' && $_->{name} =~ /_acme-challenge/ } @{ $dbh->{records} }), 'and out of the database';
    ($rc, $out, $err) = run('dns', 'challenge', 'set', 'nope.example', 'v');
    is $rc, 1, 'a name outside the zones is refused'; like $err, qr/not under a zone hearth serves here/, 'says why';
    ($rc, $out, $err) = run('dns', 'challenge', 'bogus');
    is $rc, 2, 'usage error';
    # a node without the dns feature: the proof goes to the dns node fleet.dns names, through its listener; the
    # other verbs still need the feature here
    my $dns_conf = slurp("$d/config.d/dns.yml");
    spew_atomic("$d/config.d/dns.yml", "features:\n  dns:\n    enabled: false\n");
    ($rc, $out, $err) = run('dns', 'challenge', 'set', 'Edge.home.test.', 'tok-7');
    is $rc, 1, 'without the feature and without fleet.dns: refused'; like $err, qr/^hearth: dns challenge: the dns feature is not enabled here and fleet\.dns names no node that runs it -- a DNS-01 proof needs one \(sudo hearth enable dns here, or fleet\.dns: <the dns node's fleet address> in the config; docs\/fleet\.md\)$/m, 'says what to do' or diag $err;
    is_deeply $fleet_client->{calls}, [], 'nothing asked';
    spew_atomic("$d/config.d/fleet.yml", "fleet:\n  dns: 198.51.100.9\n");
    ($rc, $out, $err) = run('dns', 'challenge', 'set', 'Edge.home.test.', 'tok-7');
    is $rc, 0, 'set through the listener' or diag $err; is_deeply $fleet_client->{calls}, [ [ '198.51.100.9', 'set', 'edge.home.test', 'tok-7' ] ], 'the dns node asked to publish: the name lower-cased, no trailing dot';
    like $out, qr/^published _acme-challenge\.edge\.home\.test TXT through 198\.51\.100\.9 \(ns\.home\.test\)$/m, 'says so, naming the node';
    ok !-e "$d/challenges.yml", 'nothing published here: this node serves no zone';
    ($rc, $out, $err) = run('dns', 'challenge', 'clear', 'edge.home.test');
    is $rc, 0, 'clear through the listener'; is_deeply $fleet_client->{calls}[-1], [ '198.51.100.9', 'clear', 'edge.home.test', undef ], 'the dns node asked to remove';
    like $out, qr/^removed the _acme-challenge\.edge\.home\.test records through 198\.51\.100\.9/m, 'says so';
    ($rc, $out, $err) = run('--dry-run', 'dns', 'challenge', 'set', 'edge.home.test', 'v');
    like $out, qr/^would ask 198\.51\.100\.9 to publish _acme-challenge\.edge\.home\.test TXT$/m, 'dry run'; is scalar @{ $fleet_client->{calls} }, 2, '... asks nothing';
    for my $e ([ 'no listener on 198.51.100.9:8470 (sudo hearth enable fleet there, then hearth fleet allow "<this line>" --from <this address>)', qr/^hearth: dns challenge: no listener on 198\.51\.100\.9:8470 \(sudo hearth enable fleet there/ ],
               [ '198.51.100.9 refused: unknown key -- on 198.51.100.9: hearth fleet allow "<this node\'s line>" --from <this node\'s address>', qr/^hearth: dns challenge: 198\.51\.100\.9 refused: unknown key -- on 198\.51\.100\.9: hearth fleet allow/ ],
               [ '198.51.100.9: this node runs no dns feature: fleet.dns must name one that does', qr/^hearth: dns challenge: 198\.51\.100\.9: this node runs no dns feature: fleet\.dns must name one that does$/ ]) {
        local $fleet_client->{error} = $e->[0];
        ($rc, $out, $err) = run('dns', 'challenge', 'set', 'edge.home.test', 'v');
        is $rc, 1, 'an error from the listener fails the verb (certbot fails cleanly)'; like $err, $e->[1], 'the one line that says what to do' or diag $err;
    }
    # fleet.dns as a list: the nodes are tried in order, the first that takes the proof is it
    spew_atomic("$d/config.d/fleet.yml", "fleet:\n  dns: [198.51.100.9, 198.51.100.19]\n");
    $fleet_client->{calls} = [];
    ($rc, $out, $err) = run('dns', 'challenge', 'set', 'edge.home.test', 'v2');
    is $rc, 0, 'a list: set' or diag $err; is_deeply $fleet_client->{calls}, [ [ '198.51.100.9', 'set', 'edge.home.test', 'v2' ] ], 'the first node took it; the second not asked';
    {
        package FlakyFleetClient; our @ISA = ('FakeFleetClient');
        sub dns_challenge ($self, $node, $what, $name, $value = undef) { push @{ $self->{calls} }, [ $node, $what, $name, $value ]; return { node => $node, error => "no listener on $node:8470 (down)" } if $node eq '198.51.100.9' || $self->{all_down}; return { node => $node, ok => 1, what => $what, name => $name, node_name => 'ns2.home.test' } }
    }
    local $main::fleet_client = FlakyFleetClient->new;
    ($rc, $out, $err) = run('dns', 'challenge', 'set', 'edge.home.test', 'v3');
    is $rc, 0, 'the first node down: the second takes it' or diag $err;
    is_deeply $fleet_client->{calls}, [ [ '198.51.100.9', 'set', 'edge.home.test', 'v3' ], [ '198.51.100.19', 'set', 'edge.home.test', 'v3' ] ], 'tried in order';
    like $out, qr/^published _acme-challenge\.edge\.home\.test TXT through 198\.51\.100\.19 \(ns2\.home\.test\)$/m, 'names the node that took it';
    ($rc, $out, $err) = run('--dry-run', 'dns', 'challenge', 'clear', 'edge.home.test');
    like $out, qr/^would ask 198\.51\.100\.9 to remove the _acme-challenge\.edge\.home\.test records \(then 198\.51\.100\.19 if it does not answer\)$/m, 'dry run names the order';
    $fleet_client->{all_down} = 1;
    ($rc, $out, $err) = run('dns', 'challenge', 'set', 'edge.home.test', 'v4');
    is $rc, 1, 'none takes it: the verb fails'; like $err, qr/^hearth: dns challenge: no dns node fleet\.dns names took it: no listener on 198\.51\.100\.9:8470 \(down\); no listener on 198\.51\.100\.19:8470 \(down\)$/m, 'every node\'s reason on the one line' or diag $err;
    spew_atomic("$d/config.d/fleet.yml", "fleet:\n  dns: 198.51.100.9\n");
    ($rc, $out, $err) = run('dns', 'challenge', 'set', 'bad name', 'v');
    is $rc, 1, 'a bad name is refused here first'; like $err, qr/is not a host name/, 'says so';
    ($rc, $out, $err) = run('dns', 'challenge', 'set', 'edge.home.test');
    is $rc, 2, 'usage checked before anything is asked';
    ($rc, $out, $err) = run('dns', 'zones');
    is $rc, 1, 'every other verb still needs the feature here'; like $err, qr/dns is not enabled/, 'says so';
    unlink "$d/config.d/fleet.yml";
    spew_atomic("$d/config.d/dns.yml", $dns_conf);
}


# ---- liveness: pdns running but not answering for the zone is a problem
{
    $dbm{active} = 1;
    $probe{res} = { rcode => 'NOERROR', aa => 1, answers => [ { name => 'home.test', type => 'SOA', ttl => 300, data => 'ns1.home.test hostmaster.home.test 5 10800 3600 604800 3600' } ] };
    is_deeply dns(public_ip => '203.0.113.5')->check->{problems}, [], 'answering: no problem';
    $probe{res} = { rcode => 'SERVFAIL', aa => 0, answers => [] };
    like join("\n", @{ dns(public_ip => '203.0.113.5')->check->{problems} }), qr/pdns is running but does not answer for home\.test on 10\.0\.0\.5/, 'SERVFAIL is a problem';
    $probe{res} = undef;
    like join("\n", @{ dns(public_ip => '203.0.113.5')->check->{problems} }), qr/pdns is running but does not answer for home\.test on 10\.0\.0\.5: no answer from 10\.0\.0\.5 within 2s/, 'no answer at all';
    $dbm{active} = 0;
    is_deeply dns(public_ip => '203.0.113.5')->check->{problems}, [], 'not running: left to the unit check';
    $probe{res} = { rcode => 'NOERROR', aa => 1, answers => [ { name => 'home.test', type => 'SOA', ttl => 300, data => 'x' } ] };
}

# record names: relative unless already under the zone or written with a trailing dot (0.26.4: the DKIM
# selector 'hearth1._domainkey' was taken for a qualified name and never answered -- Gmail said dkim=permerror)
is Hearth::DNS::_qualify('hearth1._domainkey', 'home.test'), 'hearth1._domainkey.home.test', 'a dotted relative name is still relative';
is Hearth::DNS::_qualify('mail.home.test', 'home.test'), 'mail.home.test', 'a name already under the zone is left alone';
is Hearth::DNS::_qualify('home.test', 'home.test'), 'home.test', 'the zone itself';
is Hearth::DNS::_qualify('ext.other.example.', 'home.test'), 'ext.other.example', 'a trailing dot means as written';
is Hearth::DNS::_qualify('@', 'home.test'), 'home.test', '@ is the apex';
is Hearth::DNS::_qualify('WWW', 'home.test'), 'www.home.test', 'lower-cased';
my $dk = dns(public_ip => '203.0.113.5', records => [ { name => 'sel._domainkey', type => 'TXT', content => '"v=DKIM1; k=rsa; p=x"' } ])->desired;
ok((grep { $_->{name} eq 'sel._domainkey.home.test' && $_->{type} eq 'TXT' } @{ $dk->{'home.test'} }), 'a dotted config record name lands inside the zone');

# ---- forget: the pdns file and pending challenges go; zones and the role are the database's
{
    local $ENV{HEARTH_DNS_CHALLENGES} = "$d/state/dns-challenges.yml";
    spew_atomic("$d/pdns/pdns.d/hearth.conf", "launch=gpgsql\n") unless -f "$d/pdns/pdns.d/hearth.conf";
    spew_atomic("$d/state/dns-challenges.yml", "a: 1\n");
    spew_atomic("$d/secrets/dns.password", "pw\n", 0600);
    my @c = dns()->forget;
    like "@c", qr/removed \Q$d\E\/pdns\/pdns\.d\/hearth\.conf removed \Q$d\E\/state\/dns-challenges\.yml/, 'both removed' or diag explain \@c;
    ok !-e "$d/pdns/pdns.d/hearth.conf" && !-e "$d/state/dns-challenges.yml", 'gone';
    my @data = dns()->data;
    is_deeply [ map { $_->{path} // 'db' } @data ], [ "$d/secrets/dns.password", 'db' ], 'the password is data, the zones are the database\'s';
    like $data[1]{what}, qr/schema pdns/, 'named';
    is_deeply [ dns()->forget ], [], 'idempotent';
}

done_testing;
