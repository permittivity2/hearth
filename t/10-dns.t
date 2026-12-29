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
$ENV{HEARTH_NGINX_DIR} = "$d/nginx"; $ENV{HEARTH_WWW_DIR} = "$d/www"; $ENV{HEARTH_LANDING_DIR} = "$d/landing";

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
{   # a CAA answer: flags, the tag, the value (what `hearth dns test <zone> CAA` shows)
    my ($cid, $cq) = Hearth::DNS::Probe::build('home.test', 'CAA', 77);
    like $cq, qr/\x01\x01\x00\x01$/, 'CAA is type 257';
    my $rd = pack('C2', 0, 5) . 'issue' . 'letsencrypt.org';
    my $ans = pack('n6', 77, 0x8400, 1, 1, 0, 0) . substr($cq, 12) . pack('n', 0xC00C) . pack('n2 N n', 257, 1, 300, length $rd) . $rd;
    is_deeply Hearth::DNS::Probe::parse($ans, 77)->{answers}[0], { name => 'home.test', type => 'CAA', ttl => 300, data => '0 issue "letsencrypt.org"' }, 'CAA decoded in its presentation form';
}

# ---- the module with fakes
my (@cmds, %dbm, $dbh);
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, { argv => [@cmd], stdin => $opt->{stdin} };
    return (0, "2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n3: eth1    inet 10.50.0.5/22 scope global eth1\n", '') if "@cmd" =~ /^ip -4/;
    return ($dbm{active} ? 0 : 3, '', '') if "@cmd" =~ /is-active/;
    return (0, $dbm{current_config} // '', '') if "@cmd" eq 'pdns_control current-config';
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
        if ($sql =~ /^SELECT pg_advisory_xact_lock\(hashtext\(\?\)\)$/) { die "the zone lock outside a transaction\n" unless $self->{tx}; push @{ $self->{locks} }, $b[0]; return 1 }
        if ($sql =~ /^DELETE FROM records WHERE domain_id/) { $self->{records} = [ grep { $_->{domain_id} != $b[0] } @{ $self->{records} } ]; return 1 }
        if ($sql =~ /^DELETE FROM records WHERE id = ANY/) { my %x = map { $_ => 1 } @{ $b[0] }; $self->{records} = [ grep { !$x{ $_->{id} } } @{ $self->{records} } ]; return 1 }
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
        if ($sql =~ /HAVING count\(\*\) > 1/) { my %g; $g{ $self->dupkey($_) }++ for @{ $self->{records} }; my %z;
                                                 for my $k (grep { $g{$_} > 1 } keys %g) { my ($did) = split /\|/, $k; $z{$did}{groups}++; $z{$did}{extra} += $g{$k} - 1 }
                                                 return [ map { { zone => $self->{domains}{$_}{name}, %{ $z{$_} } } } sort { $self->{domains}{$a}{name} cmp $self->{domains}{$b}{name} } keys %z ] }
        if ($sql =~ /FROM records r JOIN domains d/) { my ($z) = grep { $_->{name} eq $b[0] } values %{ $self->{domains} }; return [] unless $z;
                                                       return [ sort { "$a->{name}$a->{type}$a->{content}" cmp "$b->{name}$b->{type}$b->{content}" } map { { name => $_->{name}, type => $_->{type}, ttl => $_->{ttl}, content => $_->{content}, prio => $_->{prio} } } grep { $_->{domain_id} == $z->{id} } @{ $self->{records} } ] }
        die "unexpected selectall_arrayref: $sql";
    }
    sub dupkey ($self, $r) { return join '|', $r->{domain_id}, lc $r->{name}, $r->{type}, $r->{prio} // 0, ($r->{type} eq 'SOA' ? '' : $r->{content}) }
    sub selectcol_arrayref ($self, $sql, $attr = undef, @b) {
        if ($sql =~ /^SELECT name FROM domains/) { return [ sort map { $_->{name} } values %{ $self->{domains} } ] }
        if ($sql =~ /row_number\(\)/) { my (%seen, @ids); for my $r (sort { $a->{id} <=> $b->{id} } grep { $_->{domain_id} == $b[0] } @{ $self->{records} }) { push @ids, $r->{id} if $seen{ $self->dupkey($r) }++ } return \@ids }
        die "unexpected selectcol_arrayref: $sql";
    }
    sub begin_work ($self) { $self->{tx}++ } sub commit ($self) { $self->{tx}-- } sub rollback ($self) { $self->{tx}-- }
}
my $fakedb = FakeDBModule->new;
$dbh = FakePdnsDBH->new;
my %probe;
sub probe ($server, $name, $type) { return $probe{res} // die "no answer from $server within 2s\n" }
require Hearth::CLI;
sub cli ($cfg) { return bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI' }
sub dns (%fcfg) { my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf"); return Hearth::DNS->new(cli => cli($cfg), name => 'dns', config => $cfg, fcfg => { enabled => 1, %fcfg }, runner => $runner, connect => sub { $dbh }, db => $fakedb, probe => \&probe,
                                                                                              fleet_client => $main::fleet_client, state_file => "$d/state/dns-fleet-records.json") }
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
# a config CNAME displaces every derived record of its name, whatever the type (a name with a CNAME holds nothing else);
# a config record of another type still displaces only the derived record of its own name+type
{
    my $at = sub ($zone, $name) { [ sort map { "$_->{type} $_->{content}" } grep { $_->{name} eq $name } @{ $zone->{'home.test'} } ] };
    is_deeply $at->(dns(public_ip => '203.0.113.5', records => [ { name => 'www', type => 'CNAME', content => 'home.test.' } ])->desired, 'www.home.test'), ['CNAME home.test.'],
        'a config CNAME for www displaces the derived A: the CNAME alone at the name';
    is_deeply $at->(dns(public_ip => '203.0.113.5', nameservers => [qw(ns1 ns2)], records => [ { name => '@', type => 'A', content => '203.0.113.9' } ])->desired, 'home.test'),
        [ 'A 203.0.113.9', 'NS ns1.home.test', 'NS ns2.home.test', 'SOA ns1.home.test hostmaster.home.test 0 10800 3600 604800 3600' ], 'a config A displaces only the derived A of its name: the apex keeps its SOA and NS';
    my $bad = dns(public_ip => '203.0.113.5', records => [ { name => 'www', type => 'CNAME', content => 'home.test.' }, { name => 'www', type => 'TXT', content => '"x"' }, { name => 'mail', type => 'A', content => '203.0.113.6' } ])->check;
    is_deeply [ grep { /CNAME/ } @{ $bad->{problems} } ], [ 'records: www.home.test has a CNAME and other records in the config (CNAME, TXT): a CNAME must be the only record at its name' ],
        'a config CNAME beside another config record at one name: a problem naming it' or diag explain $bad;
    like "@{ dns(public_ip => '203.0.113.5', records => [ { name => 'www', type => 'CNAME', content => 'home.test.' }, { name => 'WWW', type => 'cname', content => 'other.example.' } ])->check->{problems} }",
        qr/www\.home\.test has a CNAME and other records in the config \(CNAME, CNAME\)/, 'two CNAMEs at one name (case aside) too';
    ok !(grep { /CNAME/ } @{ dns(public_ip => '203.0.113.5', records => [ { name => 'www', type => 'CNAME', content => 'home.test.' }, { name => 'mail', type => 'A', content => '203.0.113.6' } ])->check->{problems} }), 'a CNAME alone at its name: no problem';
    # at the apex: the derived A goes, the SOA and NS stay (the zone cannot be served without them), and the doctor names the CNAME
    my $m = dns(public_ip => '203.0.113.5', records => [ { name => '@', type => 'CNAME', content => 'other.example.' } ]);
    is_deeply [ sort map { $_->{type} } grep { $_->{name} eq 'home.test' } @{ $m->desired->{'home.test'} } ], [qw(CNAME NS SOA)], 'a config CNAME at the apex displaces the apex A but not the SOA and NS';
    like "@{ $m->check->{problems} }", qr/records: a CNAME at home\.test, the apex of home\.test, is not valid DNS/, '... and is a problem';
}
ok !(grep { $_->{name} eq 'ext.other.example' } @{ $want->{'home.test'} }), 'a site under another zone is not in base_domain';
is_deeply [ map { "$_->{name} $_->{type} $_->{content}" } @{ $want->{'other.example'} } ],
    [ 'other.example SOA ns1.home.test hostmaster.home.test 0 10800 3600 604800 3600', 'other.example NS ns1.home.test', 'other.example NS ns2.home.test', 'ext.other.example A 203.0.113.5', 'other.example A 203.0.113.7' ],
    'the other zone: SOA, NS, the site with a dotted host under it at public_ip (derived like a site under base_domain), the config record (no derived A for the apex)';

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
is $fakedb->{sql}[1][0], 'hearth', 'schema loaded into the realm database';
like $fakedb->{sql}[1][1], qr/CREATE SCHEMA IF NOT EXISTS pdns AUTHORIZATION pdns;\nSET ROLE pdns;\nSET search_path TO pdns;\nCREATE TABLE domains/, 'the distribution\'s schema file, in schema pdns, as pdns';
my $conf = slurp("$d/pdns/pdns.d/hearth.conf");
like $conf, qr/^launch=gpgsql$/m, 'gpgsql backend'; like $conf, qr/^gpgsql-password=\Q$pw\E$/m, 'password in the config pdns reads';
like $conf, qr/^local-address=10\.50\.0\.5$/m, 'binds the configured address only'; like $conf, qr/^gpgsql-user=pdns$/m, 'as pdns'; like $conf, qr/^gpgsql-dbname=hearth$/m, 'the realm database';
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
    like "@c", qr/created database role pdns on 203\.0\.113\.30.*created the pdns schema in the realm database on 203\.0\.113\.30/, 'role and schema made on the remote database' or diag explain \@c;
    like $fakedb->{sql}[0][1], qr/^CREATE ROLE pdns LOGIN PASSWORD '\Q$pw\E';\nALTER ROLE pdns SET search_path = pdns;\n$/, 'the same SQL as locally, with this node\'s password';
    is $fakedb->{sql}[1][0], 'hearth', 'the schema into the realm database there';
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
    *Hearth::CLI::module = sub ($self, $name) { my $mm = $orig->($self, $name); if ($mm->isa('Hearth::DNS')) { $mm->{runner} = $runner; $mm->{connect} = sub { $dbh }; $mm->{db} = $fakedb; $mm->{probe} = \&probe; $mm->{fleet_client} = $main::fleet_client; $mm->{state_file} = "$d/state/dns-fleet-records.json" } $mm };
}
# the fleet client a node without the dns feature delegates through (docs/fleet.md, "DNS-01 through the listener")
{
    package FakeFleetClient;
    sub new ($class, %o) { return bless { %o, calls => [] }, $class }
    # a node's `hearth --json status` (what the dns node asks for its records): %main::status, node -> the answer, or { error }
    sub ask ($self, $node, $what) { push @{ $self->{asked} }, [ $node, $what ]; my $a = $main::status{$node}; return { node => $node, error => "no listener on $node:8470 (sudo hearth enable fleet there, then hearth fleet allow \"<this line>\" --from <this address>)" } unless $a; return { node => $node, error => $a->{error} } if $a->{error}; return { node => $node, exit => 0, %$a } }
    sub dns_challenge ($self, $node, $what, $name, $value = undef) { push @{ $self->{calls} }, [ $node, $what, $name, $value ]; return { node => $node, error => $self->{error} } if $self->{error}; return { node => $node, ok => 1, what => $what, name => $name, record => "_acme-challenge.$name", value => $value, node_name => 'ns.home.test' } }
}
our $fleet_client = FakeFleetClient->new;
our %status;
sub run (@argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) } close $o; close $e; return ($rc, $out, $err) }
%probe = ();
is dns(public_ip => '203.0.113.5', listen => ['10.50.0.5'])->status_text, 'not answering on 10.50.0.5', 'status when pdns is down';
$probe{res} = { rcode => 'NOERROR', aa => 1, answers => [ { name => 'home.test', type => 'SOA', ttl => 300, data => 'ns1.home.test hostmaster.home.test 5 10800 3600 604800 3600' } ] };
is dns(public_ip => '203.0.113.5', listen => ['10.50.0.5'], zones => ['other.example'])->status_text, 'serving 2 zones on 10.50.0.5, public_ip 203.0.113.5', 'status when serving';
my ($rc, $out, $err) = run('dns', 'zones');
is $rc, 0, 'zones ok' or diag $err; like $out, qr/^home\.test\s+NATIVE\s+\d+\s+\d+\s+hearth$/m, 'zone row'; like $out, qr/^other\.example\s+NATIVE/m, 'other zone row';
($rc, $out, $err) = run('dns', 'records');
like $out, qr/^home\.test\s+SOA\s+300\s+ns1\.home\.test hostmaster\.home\.test \d+ 10800/m, 'SOA row'; like $out, qr/^mail\.home\.test\s+A\s+300\s+203\.0\.113\.6\s+not derived$/m, "record row; the FROM column says it is not derived (another test module wrote it)";
like $out, qr/^home\.test\s+MX\s+300\s+10 mail\.home\.test\s+not derived$/m, "MX shown with its priority again";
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
    # a pool of dns nodes: the other dns nodes fleet.dns names (not this node's own address) are asked to publish the same
    # proof -- their caches purged; from inside the fleet (a peer asking) nobody further; a peer down is a line, not a failure
    spew_atomic("$d/config.d/fleet.yml", "fleet:\n  dns: [10.50.0.5, 198.51.100.9]\n");
    $fleet_client->{calls} = [];
    ($rc, $out, $err) = run('dns', 'challenge', 'set', 'home.test', 'tok9');
    is $rc, 0, 'set with peers' or diag $err;
    is_deeply $fleet_client->{calls}, [ [ '198.51.100.9', 'set', 'home.test', 'tok9' ] ], 'the peer asked to publish the same proof; this node\'s own address skipped';
    like $out, qr/^caches refreshed on the dns node 198\.51\.100\.9/m, 'says so';
    { local $ENV{HEARTH_FLEET_INSIDE} = 1; $fleet_client->{calls} = []; run('dns', 'challenge', 'set', 'home.test', 'tok9'); is_deeply $fleet_client->{calls}, [], 'asked from inside the fleet: no peer asked' }
    { local $fleet_client->{error} = 'no listener on 198.51.100.9:8470 (down)'; ($rc, $out) = run('dns', 'challenge', 'set', 'home.test', 'tok9'); is $rc, 0, 'a peer down: still published'; like $out, qr/^the dns node 198\.51\.100\.9 did not refresh its caches \(no listener on 198\.51\.100\.9:8470 \(down\)\) -- its answer may be up to 20 s behind$/m, '... one line about it' }
    $fleet_client->{calls} = [];
    run('dns', 'challenge', 'clear', 'home.test'); is_deeply $fleet_client->{calls}, [ [ '198.51.100.9', 'clear', 'home.test', undef ] ], 'clear reaches the peer too';
    run('dns', 'challenge', 'set', 'home.test', 'tok9'); unlink "$d/config.d/fleet.yml"; $fleet_client->{calls} = [];
    ($rc, $out) = run('--dry-run', 'dns', 'challenge', 'set', 'home.test', 'tok9'); is_deeply $fleet_client->{calls}, [], 'dry run asks no peer';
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

# ---- DNS-01 challenges in the realm's database (schema dns): any dns node's refresh includes them
sub dnsx (%o) { my $m = dns(); $m->{$_} = $o{$_} for keys %o; return $m }
{
    package FakeChallengeStore;
    sub new { bless { rows => [], ok => 1 }, shift }
    sub table_ok ($self) { $self->{ok} }
    sub set ($self, $n, $v, $by = '') { push @{ $self->{rows} }, { name => $n, value => $v, by => $by } unless grep { $_->{name} eq $n && $_->{value} eq $v } @{ $self->{rows} }; 1 }
    sub clear ($self, $n) { $self->{rows} = [ grep { $_->{name} ne $n } @{ $self->{rows} } ]; 1 }
    sub all ($self) { my %c; push @{ $c{ $_->{name} } }, $_->{value} for @{ $self->{rows} }; \%c }
}
{
    local $ENV{HEARTH_DNS_CHALLENGES} = "$d/challenges-db.yml";
    my $store = FakeChallengeStore->new;
    my $node_a = dnsx(challenge_store => $store);
    my $node_b = dnsx(challenge_store => $store);          # another dns node: its own object, the same database
    is_deeply $node_a->challenges, {}, 'the database: no challenges';
    run_with_store($store, 'dns', 'challenge', 'set', 'Home.test.', 'tok-a');
    run_with_store($store, 'dns', 'challenge', 'set', 'home.test', 'tok-b');
    is_deeply $store->all, { 'home.test' => [ 'tok-a', 'tok-b' ] }, 'a wildcard and the apex: two values at one name, in the database' or diag explain $store->all;
    ok !-e "$d/challenges-db.yml", 'no state file when the database takes the proofs';
    my @txt = grep { $_->{type} eq 'TXT' && $_->{name} =~ /^_acme-challenge\./ } @{ $node_b->desired->{'home.test'} };
    is_deeply [ map { $_->{content} } @txt ], [ '"tok-a"', '"tok-b"' ], 'another dns node derives the same proofs (its refresh does not erase them)' or diag explain \@txt;
    $node_b->sync_zones;
    ok((grep { $_->{type} eq 'TXT' && $_->{content} eq '"tok-b"' } @{ $dbh->{records} }), 'and its zone refresh writes them');
    run_with_store($store, 'dns', 'challenge', 'clear', 'home.test');
    is_deeply $store->all, {}, 'cleared in the database';
    # the table is not there yet (the dns schema not migrated): the file serves, as before
    $store->{ok} = 0;
    run_with_store($store, 'dns', 'challenge', 'set', 'home.test', 'tok-f');
    ok -e "$d/challenges-db.yml", 'without the table: the state file'; is_deeply dnsx(challenge_store => $store)->challenges, { 'home.test' => ['tok-f'] }, 'and read from it';
    unlink "$d/challenges-db.yml"; $store->{ok} = 1;
    # the migration: the dns schema, as the realm role
    my @mig;
    my @c = dnsx(migrate => sub { push @mig, 1; ("migrated dns to 001") })->reconcile;
    is $c[0], 'migrated dns to 001', 'apply migrates the dns schema first'; is scalar @mig, 1, 'once';
}
sub run_with_store ($store, @argv) {
    no warnings 'redefine';
    local *Hearth::DNS::Challenges::for_config = sub { $store };
    return run(@argv);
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

# ---- records from the whole fleet (docs/dns.md): every node's `hearth --json status` carries dns_records (the
#      public address symbolic); the dns node asks fleet.nodes, keeps the answers, merges them into the zones --
#      the union, the first source for a record of which only one content makes sense -- and says who said what
{
    require Hearth::DNS::Records; require Hearth::Features;
    my $P = Hearth::DNS::Records::PUBLIC;
    is $P, '@public', 'the public address travels as the word @public';
    # normalize: names whole, the public address symbolic, anything that is not a record dropped
    is_deeply Hearth::DNS::Records::normalize({ name => '@', type => 'mx', content => '10 mail.home.test' }, zone => 'home.test', feature => 'mail'),
        { zone => 'home.test', name => 'home.test', type => 'MX', content => '10 mail.home.test', feature => 'mail' }, 'normalize: @ is the apex, the type upper-cased, the feature kept';
    is_deeply Hearth::DNS::Records::normalize({ zone => 'Other.Example', name => 'hearth1._domainkey', type => 'TXT', content => undef, ttl => 60 }, zone => 'home.test'),
        { zone => 'other.example', name => 'hearth1._domainkey.other.example', type => 'TXT', content => $P, ttl => 60 }, 'normalize: a dotted relative name lands in its zone; content undef is the public address';
    is Hearth::DNS::Records::normalize({ name => '*', type => 'MX', content => '10 mail.home.test' }, zone => 'home.test')->{name}, '*.home.test', 'a wildcard';
    is Hearth::DNS::Records::normalize({ name => 'Mail.Home.Test.', type => 'A', content => ' 203.0.113.9 ' }, zone => 'home.test')->{content}, '203.0.113.9', 'content trimmed, a trailing dot means as written';
    is Hearth::DNS::Records::normalize($_->[0], zone => $_->[1]), undef, "not a record: $_->[2]"
        for [ 'junk', 'home.test', 'a string' ], [ { name => 'x', type => 'A', content => '' }, 'home.test', 'empty content' ], [ { name => 'x', type => 'bad type', content => 'y' }, 'home.test', 'a bad type' ],
            [ { name => 'bad name', type => 'A', content => 'x' }, 'home.test', 'a bad name' ], [ { name => 'x', type => 'A', content => ['y'] }, 'home.test', 'content not a string' ], [ { name => '@', type => 'A', content => 'x' }, undef, 'no zone' ];

    # collect: what this node's enabled modules publish (web is on here: its sites under base_domain)
    my @mine = Hearth::DNS::Records::collect(cli(Hearth::Config->new(conf_path => "$d/hearth.conf")));
    is_deeply [ sort map { "$_->{zone} $_->{name} $_->{type} $_->{content} $_->{feature}" } @mine ], [ "home.test home.test A $P web", "home.test wiki.home.test A $P web", "home.test www.home.test A $P web", "other.example ext.other.example A $P web" ],
        'collect: every web site at the public address, symbolic; a dotted host outside base_domain under its parent domain (the dns node files it by name)';
    is_deeply [ sort map { "$_->{name} $_->{content}" } grep { $_->{type} eq 'A' } @{ dns(public_ip => ['203.0.113.5', '203.0.113.6'])->desired->{'home.test'} } ],
        [ 'home.test 203.0.113.5', 'home.test 203.0.113.6', 'ns1.home.test 203.0.113.5', 'wiki.home.test 203.0.113.5', 'wiki.home.test 203.0.113.6', 'www.home.test 203.0.113.5', 'www.home.test 203.0.113.6' ],
        'desired: apex and every site at both public addresses (the sites through the web feature\'s dns_records), the nameserver at one';
    # `hearth --json status` carries them: what the listener serves to the dns node
    my ($rc, $out, $err) = run('--json', 'status');
    my $j = JSON::PP->new->decode($out);
    is_deeply [ sort map { "$_->{name} $_->{type} $_->{content} $_->{feature}" } @{ $j->{dns_records} } ], [ "ext.other.example A $P web", "home.test A $P web", "wiki.home.test A $P web", "www.home.test A $P web" ], 'hearth --json status: dns_records, the same set' or diag $out;

    # merge: the union, every source named; a record of which only one content makes sense from the first source
    my $rec = sub ($zone, $feature, @e) { map { Hearth::DNS::Records::normalize($_, zone => $zone, feature => $feature) } @e };
    my @common = ({ name => '@', type => 'MX', content => '10 mail.home.test' }, { name => '@', type => 'TXT', content => '"v=spf1 mx -all"' }, { name => 'mail.home.test', type => 'A', content => undef },
                  { name => '_dmarc', type => 'TXT', content => '"v=DMARC1; p=none; rua=mailto:postmaster@home.test"' });
    my @a = $rec->('home.test', 'mail', @common, { name => 'hearth1._domainkey', type => 'TXT', content => '"v=DKIM1; k=rsa; p=KEYA"' });
    my @b = $rec->('home.test', 'mail', @common, { name => 'hearth1._domainkey', type => 'TXT', content => '"v=DKIM1; k=rsa; p=KEYB"' }, { name => 'extra', type => 'A', content => '203.0.113.77' });
    my @w1 = $rec->('home.test', 'web', { name => 'notes', type => 'A', content => undef }, { name => 'login', type => 'A', content => undef });
    my @w2 = $rec->('home.test', 'web', { name => 'notes', type => 'A', content => undef }, { name => 'drive', type => 'A', content => undef });
    my ($recs, $conflicts) = Hearth::DNS::Records::merge({ who => 'here', records => [] }, { who => '10.0.0.11', hostname => 'mail-a', records => \@a }, { who => '10.0.0.12', hostname => 'mail-b', records => \@b },
                                                          { who => '10.0.0.21', hostname => 'web-a', records => \@w1 }, { who => '10.0.0.22', hostname => 'web-b', records => \@w2 });
    my %r = map { ("$_->{name} $_->{type}" => $_) } @$recs;
    is scalar(grep { $_->{name} eq 'home.test' && $_->{type} eq 'MX' } @$recs), 1, 'the same MX from two mail nodes is one record';
    is_deeply [ map { $_->{who} } @{ $r{'home.test MX'}{from} } ], ['10.0.0.11', '10.0.0.12'], '... from both';
    is_deeply [ map { $_->{who} } @{ $r{'notes.home.test A'}{from} } ], ['10.0.0.21', '10.0.0.22'], 'a site two web nodes serve: one A set, from both';
    is_deeply [ map { $_->{who} } @{ $r{'drive.home.test A'}{from} } ], ['10.0.0.22'], 'a site one node serves: from it';
    is_deeply [ map { $_->{who} } @{ $r{'extra.home.test A'}{from} } ], ['10.0.0.12'], 'the union: what only one node says is in';
    is $r{'hearth1._domainkey.home.test TXT'}{content}, '"v=DKIM1; k=rsa; p=KEYA"', 'two DKIM keys for one selector: the first node by address wins';
    is scalar(grep { $_->{name} eq 'hearth1._domainkey.home.test' } @$recs), 1, '... one record';
    is_deeply $conflicts, [ 'hearth1._domainkey.home.test TXT: mail-b (10.0.0.12) says "v=DKIM1; k=rsa; p=KEYB", mail-a (10.0.0.11) says "v=DKIM1; k=rsa; p=KEYA" -- keeping mail-a (10.0.0.11)\'s (the first source)' ], 'the conflict noted' or diag explain $conflicts;
    is scalar(grep { $_->{name} eq '_dmarc.home.test' } @$recs), 1, 'the same DMARC from both: one record, no conflict';
    is Hearth::DNS::Records::from_text(@{ $r{'home.test MX'}{from} }), 'mail-a (mail), mail-b (mail)', 'from_text: hostnames and features';
    my ($own) = Hearth::DNS::Records::merge({ who => 'here', records => [ $rec->('home.test', 'web', { name => 'notes', type => 'A', content => undef }) ] }, { who => '10.0.0.21', hostname => 'web-a', records => \@w1 });
    is_deeply [ map { Hearth::DNS::Records::from_text(@{ $_->{from} }) } @$own ], [ 'here (web), web-a (web)', 'web-a (web)' ], 'this node first: the site both serve names here first, then the node; the node\'s own site after';

    # the dns node asks fleet.nodes (itself left out), keeps the answers, writes the zone with them
    my $mail_a = { hearth => '0.64.0', hostname => 'mail-a', base_domain => 'home.test', ok => JSON::PP::true, features => [],
                   dns_records => [ map { { %$_, feature => 'mail' } } $rec->('home.test', 'mail', @common, { name => 'hearth1._domainkey', type => 'TXT', content => '"v=DKIM1; k=rsa; p=KEYA"' }, { zone => 'other.example', name => '@', type => 'MX', content => '10 mail.home.test' }, { zone => 'nowhere.example', name => '@', type => 'MX', content => '10 mail.home.test' }) ] };
    my $mail_b = { hearth => '0.64.0', hostname => 'mail-b', base_domain => 'home.test', ok => JSON::PP::true, features => [],
                   dns_records => [ map { { %$_, feature => 'mail' } } $rec->('home.test', 'mail', @common, { name => 'hearth1._domainkey', type => 'TXT', content => '"v=DKIM1; k=rsa; p=KEYB"' }) ] };
    my $web_b  = { hearth => '0.64.0', hostname => 'web-b', base_domain => 'home.test', ok => JSON::PP::true, features => [], dns_records => [ map { { %$_, feature => 'web' } } @w2 ] };
    spew_atomic("$d/config.d/fleet.yml", "fleet:\n  nodes: [10.0.0.5, 10.0.0.11, 10.0.0.12, 10.0.0.22]\n");    # 10.0.0.5 is this node (what `ip` says)
    local $main::fleet_client = FakeFleetClient->new;
    local %main::status = ('10.0.0.11' => $mail_a, '10.0.0.22' => $web_b);
    my $fm = dns(public_ip => ['203.0.113.5', '203.0.113.6'], listen => ['10.50.0.5'], zones => ['other.example']);
    is_deeply [ $fm->fleet_nodes ], ['10.0.0.11', '10.0.0.12', '10.0.0.22'], 'fleet.nodes without this node\'s own address';
    like join("\n", @{ $fm->check->{notes} }), qr/^10\.0\.0\.11 has not been asked for its records yet \(hearth apply, or hearth dns refresh\)$/m, 'before the first ask: noted';
    my @asked = $fm->ask_nodes;
    is_deeply \@asked, ['10.0.0.11', '10.0.0.22'], 'the nodes that answered are new; the one that did not is not';
    is_deeply [ sort map { "@$_" } @{ $fleet_client->{asked} } ], [ '10.0.0.11 status', '10.0.0.12 status', '10.0.0.22 status' ], 'every node asked for its status, through the fleet client';
    ok -f "$d/state/dns-fleet-records.json", 'the answers are kept';
    my $st = JSON::PP->new->decode(slurp("$d/state/dns-fleet-records.json"));
    like $st->{nodes}{'10.0.0.12'}{error}, qr/^no listener on 10\.0\.0\.12:8470/, 'the silent node: its error kept'; ok !$st->{nodes}{'10.0.0.12'}{asked_at}, '... it never answered';
    is $st->{nodes}{'10.0.0.11'}{hostname}, 'mail-a', 'the hostname kept'; is scalar @{ $st->{nodes}{'10.0.0.11'}{records} }, 7, 'its records kept, normalized';
    my $want = $fm->desired;
    my %by = map { ("$_->{name} $_->{type} $_->{content}" => $_) } @{ $want->{'home.test'} };
    ok $by{'home.test MX 10 mail.home.test'}, 'the mail node\'s MX is in the zone'; is_deeply [ map { $_->{who} } @{ $by{'home.test MX 10 mail.home.test'}{from} } ], ['10.0.0.11'], '... from the mail node';
    is_deeply [ sort map { $_->{content} } grep { $_->{name} eq 'mail.home.test' && $_->{type} eq 'A' } @{ $want->{'home.test'} } ], ['203.0.113.5', '203.0.113.6'], 'the mail host at both public addresses: the symbol resolved on the dns node';
    is_deeply [ sort map { $_->{content} } grep { $_->{name} eq 'notes.home.test' && $_->{type} eq 'A' } @{ $want->{'home.test'} } ], ['203.0.113.5', '203.0.113.6'], 'the web node\'s site too';
    ok $by{'hearth1._domainkey.home.test TXT "v=DKIM1; k=rsa; p=KEYA"'}, 'the DKIM key travelled (the mail node\'s key, not one of this node)';
    ok $by{'_dmarc.home.test TXT "v=DMARC1; p=none; rua=mailto:postmaster@home.test"'}, 'DMARC too'; ok $by{'home.test TXT "v=spf1 mx -all"'}, 'and SPF';
    ok((grep { $_->{name} eq 'other.example' && $_->{type} eq 'MX' } @{ $want->{'other.example'} }), 'a record for another zone served here lands in that zone');
    ok !(grep { $_->{name} =~ /nowhere/ } map { @$_ } values %$want), 'a record for a zone not served here is dropped';
    like join("\n", @{ $fm->check->{notes} }), qr/^mail-a \(mail\) publishes records under no zone served here, left out: nowhere\.example MX -- add the zone to features\.dns\.zones, or publish them at the nameserver that serves it$/m, '... and the doctor says so, naming the publisher' or diag explain $fm->check->{notes};
    is $by{'home.test A 203.0.113.5'}{from}[0]{feature}, 'dns', 'the apex A is this node\'s own (dns), the web nodes\' claim added to it'; is_deeply [ map { "$_->{who} $_->{feature}" } @{ $by{'home.test A 203.0.113.5'}{from} } ], [ 'here dns', 'here web' ], '... here only (dns, and the landing site): no node claims the apex';
    like join("\n", @{ $fm->check->{notes} }), qr/^10\.0\.0\.12 has never answered \(no listener on 10\.0\.0\.12:8470 .*\): nothing of it is added to the zone, and nothing is removed from the zone while it is unheard$/m, 'the doctor: a node that never answered' or diag explain $fm->check;
    unlike join("\n", @{ $fm->check->{notes} }), qr/conflict/, 'no conflict yet';
    # the second mail node comes up with the same records and another DKIM key for the selector
    $main::status{'10.0.0.12'} = $mail_b;
    @asked = $fm->ask_nodes;
    is_deeply \@asked, ['10.0.0.12'], 'only the node that is new';
    $want = $fm->desired;
    is scalar(grep { $_->{name} eq 'home.test' && $_->{type} eq 'MX' } @{ $want->{'home.test'} }), 1, 'one MX from two mail nodes';
    is_deeply [ map { $_->{who} } @{ (grep { $_->{name} eq 'home.test' && $_->{type} eq 'MX' } @{ $want->{'home.test'} })[0]{from} } ], ['10.0.0.11', '10.0.0.12'], '... from both';
    is_deeply [ map { $_->{content} } grep { $_->{name} eq 'hearth1._domainkey.home.test' } @{ $want->{'home.test'} } ], ['"v=DKIM1; k=rsa; p=KEYA"'], 'one DKIM key: the first node by address';
    like join("\n", @{ $fm->check->{notes} }), qr/^records conflict: hearth1\._domainkey\.home\.test TXT: mail-b \(10\.0\.0\.12\) says "v=DKIM1; k=rsa; p=KEYB", mail-a \(10\.0\.0\.11\) says "v=DKIM1; k=rsa; p=KEYA" -- keeping mail-a \(10\.0\.0\.11\)'s \(the first source\)$/m, 'the doctor notes the conflict';
    # the zone written: apply (reconcile asks first), then nothing changes on a second run
    @cmds = ();
    my @ch = $fm->reconcile;
    like "@ch", qr/updated zone home\.test/, 'reconcile: the zone rewritten with the fleet\'s records' or diag explain \@ch;
    ok((grep { $_->{name} eq 'notes.home.test' && $_->{content} eq '203.0.113.6' } @{ $dbh->{records} }), 'the web node\'s site is in the database') or diag explain $dbh->{records};
    ok((grep { $_->{type} eq 'MX' && $_->{content} eq 'mail.home.test' && $_->{domain_id} } @{ $dbh->{records} }), 'the MX is');
    ok((grep { "@{ $_->{argv} }" eq 'pdns_control purge' } @cmds), 'caches purged'); ok !(grep { "@{ $_->{argv} }" eq 'pdns_control rediscover' } @cmds), 'no new zone: no rediscover';
    is_deeply [ dns(public_ip => ['203.0.113.5', '203.0.113.6'], listen => ['10.50.0.5'], zones => ['other.example'])->reconcile ], [], 'nothing on the second run (the nodes say what they said)';
    # a new zone: pdns is told to look for zones again (its zone cache would answer REFUSED for 5 minutes)
    @cmds = ();
    @ch = dns(public_ip => ['203.0.113.5', '203.0.113.6'], listen => ['10.50.0.5'], zones => ['other.example', 'third.example'])->reconcile;
    like "@ch", qr/added zone third\.example/, 'a zone added';
    is_deeply [ map { "@{ $_->{argv} }" } grep { $_->{argv}[0] eq 'pdns_control' } @cmds ], [ 'pdns_control rediscover', 'pdns_control purge' ], 'pdns_control rediscover (the zone cache), then purge (the packet and query caches)';
    # the status line counts, and the records verb says who
    like $fm->status_text, qr/^serving 2 zones on 10\.50\.0\.5, public_ip 203\.0\.113\.5\/203\.0\.113\.6, (\d+) records \((\d+) from 3 nodes\)$/, 'status: N records, M from the fleet\'s 3 nodes' or diag $fm->status_text;
    my $c = $fm->record_counts;
    is $c->{nodes}, 3, 'three nodes have records in the zones'; cmp_ok $c->{fleet}, '>=', 10, 'the fleet brought records'; cmp_ok $c->{total}, '>', $c->{fleet}, 'this node\'s own are the rest';
    # hearth dns status: the status line, the zones, the nameservers, public_ip, the counts and the last refresh -- read-only
    {
        my $capture = sub ($m, @a) { my $o = ''; open my $fh, '>', \$o; $m->{cli}{out} = $fh; my $r = eval { $m->cmd_status(@a) }; my $x = $@; close $fh; $m->{cli}{out} = \*STDOUT; return ($r, $o, $x) };
        my $n_cmds = scalar @cmds; my $n_asked = scalar @{ $fleet_client->{asked} };
        my ($r, $o, $x) = $capture->($fm);
        is $r, 0, 'status exits 0' or diag $x;
        like $o, qr/^dns: serving 2 zones on 10\.50\.0\.5, public_ip 203\.0\.113\.5\/203\.0\.113\.6, $c->{total} records \($c->{fleet} from 3 nodes\)\n/, 'the line hearth status shows' or diag $o;
        like $o, qr/^  zones:        home\.test, other\.example$/m, 'the zones';
        like $o, qr/^  nameservers:  ns1\.home\.test$/m, 'the nameservers (the default)';
        like $o, qr/^  public_ip:    203\.0\.113\.5, 203\.0\.113\.6$/m, 'public_ip, both';
        like $o, qr/^  records:      $c->{total} in the zones, $c->{fleet} from 3 nodes of the fleet$/m, 'the zone summary';
        like $o, qr/^  last refresh: \d+ s ago \(10\.0\.0\.11, 10\.0\.0\.12, 10\.0\.0\.22 asked; hearth dns refresh asks now\)$/m, 'the last refresh and who is asked' or diag $o;
        like $o, qr/^  10\.0\.0\.11 \(mail-a\): 7 records, answered \d+ s ago$/m, 'a node that answered: its records';
        like $o, qr/^  10\.0\.0\.12 \(mail-b\): \d+ records, answered/m, 'the second mail node';
        like $o, qr/^  note: records conflict: hearth1\._domainkey\.home\.test TXT/m, 'the doctor\'s notes under it';
        is scalar @{ $fleet_client->{asked} }, $n_asked, 'nobody asked'; ok !(grep { "@{ $_->{argv} }" =~ /pdns_control|psql/ } @cmds[$n_cmds .. $#cmds]), 'nothing written, no pdns_control';
        ($r, $o) = $capture->($fm, '--json');
        my $j = JSON::PP->new->decode($o);
        is_deeply [ @$j{qw(zones nameservers public_ip)} ], [ ['home.test', 'other.example'], ['ns1.home.test'], ['203.0.113.5', '203.0.113.6'] ], 'json: zones, nameservers, public_ip';
        is_deeply $j->{records}, $c, 'json: the counts'; ok $j->{last_refresh} > 0, 'json: the refresh stamp'; is $j->{nodes}{'10.0.0.22'}{hostname}, 'web-b', 'json: the nodes';
        # a node that went quiet (as ask_nodes would leave the state): said with what is kept; then through the CLI, with
        # the config's single public_ip
        { local $fm->state->{nodes}{'10.0.0.22'}{error} = 'no listener on 10.0.0.22:8470 (down)';
          ($r, $o) = $capture->($fm);
          like $o, qr/^  10\.0\.0\.22 \(web-b\): not answering \(no listener on 10\.0\.0\.22:8470 \(down\)\); \d+ records kept from \d+ s ago$/m, 'a quiet node: its kept records said' or diag $o; }
        ($rc, $out, $err) = run('dns', 'status');
        is $rc, 0, 'hearth dns status through the CLI' or diag $err;
        like $out, qr/^dns: serving 2 zones on 10\.50\.0\.5, public_ip 203\.0\.113\.5, \d+ records \(\d+ from 3 nodes\)\n  zones:        home\.test, other\.example\n  nameservers:  ns1\.home\.test\n  public_ip:    203\.0\.113\.5\n  health_aware: off \(an A record per public address\)\n  records:      \d+ in the zones, \d+ from 3 nodes of the fleet\n  last refresh: \d+ s ago/, 'the config\'s own view' or diag $out;
        ($rc, $out, $err) = run('dns', 'status', 'extra'); is $rc, 2, 'usage';
    }
    ($rc, $out, $err) = run('dns', 'records');
    is $rc, 0, 'records' or diag $err;
    like $out, qr/^NAME\s+TYPE\s+TTL\s+CONTENT\s+FROM$/m, 'a FROM column';
    like $out, qr/^notes\.home\.test\s+A\s+300\s+203\.0\.113\.5\s+web-b \(web\)$/m, 'a site: the web node that serves it' or diag $out;
    like $out, qr/^home\.test\s+MX\s+300\s+10 mail\.home\.test\s+mail-a \(mail\), mail-b \(mail\)$/m, 'the MX: both mail nodes';
    like $out, qr/^home\.test\s+SOA\s+300\s+ns1\.home\.test .* here \(dns\)$/m, 'the SOA: this node'; like $out, qr/^wiki\.home\.test\s+A\s+300\s+203\.0\.113\.5\s+here \(web\)$/m, 'this node\'s own site: here';
    ($rc, $out, $err) = run('--json', 'dns', 'records');
    my ($mx) = grep { $_->{type} eq 'MX' } @{ JSON::PP->new->decode($out) };
    is_deeply $mx->{from}, [ { who => '10.0.0.11', hostname => 'mail-a', feature => 'mail' }, { who => '10.0.0.12', hostname => 'mail-b', feature => 'mail' } ], '--json: from, in full';
    # the refresh verb: the timer's form is silent while nothing changes; a node that gained a site is in the zone
    ($rc, $out, $err) = run('dns', 'refresh', '--quiet');
    is $rc, 0, 'refresh --quiet'; like $out, qr/^the nodes say what they said before\n  updated zone home\.test /, '... the zone follows the config (one public_ip in config.d: the module above had two): said, even quiet' or diag $out;
    ($rc, $out, $err) = run('dns', 'refresh', '--quiet');
    is $out, '', '... and says nothing while nothing changed' or diag $out;
    push @{ $main::status{'10.0.0.22'}{dns_records} }, { zone => 'home.test', name => 'search.home.test', type => 'A', content => '@public', feature => 'web' };
    ($rc, $out, $err) = run('dns', 'refresh', '--quiet');
    is $out, "new records from 10.0.0.22\n  updated zone home.test (" . (() = grep { $_->{domain_id} == (grep { $_->{name} eq 'home.test' } values %{ $dbh->{domains} })[0]{id} } @{ $dbh->{records} }) . " records, serial " . (split ' ', (grep { $_->{type} eq 'SOA' && $_->{name} eq 'home.test' } @{ $dbh->{records} })[0]{content})[2] . ")\n", 'a node gained a site: said even under --quiet (the journal keeps a rewritten zone), no status line' or diag $out;
    ok((grep { $_->{name} eq 'search.home.test' && $_->{content} eq '203.0.113.5' } @{ $dbh->{records} }), 'the new site is in the database (this module\'s public_ip from the config: one address)');
    ($rc, $out, $err) = run('dns', 'refresh');
    like $out, qr/^the nodes say what they said before\ndns: serving/m, 'without --quiet: always a word';
    ($rc, $out, $err) = run('--dry-run', 'dns', 'refresh');
    like $out, qr/^would ask 10\.0\.0\.11, 10\.0\.0\.12, 10\.0\.0\.22 for their records/, 'dry run asks nothing'; is scalar(grep { $_->[0] eq '10.0.0.11' } @{ $fleet_client->{asked} }), 9, '... indeed (nine rounds so far)';
    ($rc, $out, $err) = run('dns', 'refresh', '--bogus');
    is $rc, 2, 'usage checked';
    # a node that stops answering keeps its records; the doctor says since when
    $main::status{'10.0.0.22'} = { error => 'no listener on 10.0.0.22:8470 (down)' };
    $fm = dns(public_ip => ['203.0.113.5', '203.0.113.6'], listen => ['10.50.0.5'], zones => ['other.example']);     # a fresh module: the state as the refreshes left it on disk
    is_deeply [ $fm->ask_nodes ], [], 'nothing new from a node that went away';
    $want = $fm->desired;
    ok((grep { $_->{name} eq 'search.home.test' } @{ $want->{'home.test'} }), 'its records stay in the zone');
    like join("\n", @{ $fm->check->{notes} }), qr/^10\.0\.0\.22 did not answer \(no listener on 10\.0\.0\.22:8470 \(down\)\); using the records it gave \d+ s ago$/m, 'the doctor says so, and since when';
    # an older hearthd answers no records: noted
    $main::status{'10.0.0.22'} = { hearth => '0.60.0', hostname => 'web-b', base_domain => 'home.test', ok => JSON::PP::true, features => [] };
    $fm->ask_nodes;
    like join("\n", @{ $fm->check->{notes} }), qr/^10\.0\.0\.22 runs hearthd 0\.60\.0, which does not publish its records \(upgrade it\)$/m, 'an older node: noted';
    ok !(grep { $_->{name} eq 'search.home.test' } @{ $fm->desired->{'home.test'} }), '... and its records are gone from the zone (it has none)';
    # a node taken out of fleet.nodes is forgotten with its records; the conflict goes with it
    spew_atomic("$d/config.d/fleet.yml", "fleet:\n  nodes: [10.0.0.5, 10.0.0.11]\n");
    my $fm2 = dns(public_ip => ['203.0.113.5', '203.0.113.6'], listen => ['10.50.0.5'], zones => ['other.example']);
    $fm2->ask_nodes;
    is_deeply [ sort keys %{ $fm2->state->{nodes} } ], ['10.0.0.11'], 'the others forgotten';
    is_deeply [ $fm2->conflicts ], [], 'no conflict left'; unlike join("\n", @{ $fm2->check->{notes} }), qr/10\.0\.0\.12|10\.0\.0\.22|conflict/, 'nothing said of them';
    ok !(grep { $_->{name} eq 'notes.home.test' } @{ $fm2->desired->{'home.test'} }), 'the web node\'s sites are out of the zone';
    # the one-node suite: no other node in fleet.nodes -- nothing asked, nothing written, the status as before
    spew_atomic("$d/config.d/fleet.yml", "fleet:\n  nodes: [10.0.0.5]\n");
    my $one = dns(public_ip => '203.0.113.5', listen => ['10.50.0.5'], zones => ['other.example']);
    is_deeply [ $one->fleet_nodes ], [], 'only itself: nobody to ask';
    my $n = scalar @{ $fleet_client->{asked} };
    is_deeply [ $one->ask_nodes ], [], 'ask_nodes: nothing'; is scalar @{ $fleet_client->{asked} }, $n, '... and nobody asked';
    is $one->status_text, 'serving 2 zones on 10.50.0.5, public_ip 203.0.113.5', 'the status line as before';
    { my $o = ''; open my $fh, '>', \$o; $one->{cli}{out} = $fh; $one->cmd_status; close $fh; $one->{cli}{out} = \*STDOUT;
      like $o, qr/^  records:      \d+ in the zones \(this node's own features; fleet\.nodes names no other node\)\n  last refresh: nothing to ask: fleet\.nodes names no other node$/m, 'dns status on a node alone: no fleet to speak of' or diag $o; }
    ($rc, $out, $err) = run('dns', 'refresh');
    is $rc, 0, 'refresh'; like $out, qr/^nothing to ask: fleet\.nodes names no other node/, 'says why'; ($rc, $out) = run('dns', 'refresh', '--quiet'); is $out, '', 'silent for the timer';
    unlink "$d/config.d/fleet.yml";
    # the units and the manifest
    is_deeply Hearth::Features->new(dir => "$root/features")->get('dns')->{units}, [ 'pdns.service', 'hearth-dns-refresh.timer' ], 'the refresh timer is one of the feature\'s units';
    like slurp("$root/systemd/hearth-dns-refresh.service"), qr/^ExecStart=\/usr\/bin\/hearth dns refresh --quiet$/m, 'the service runs the quiet refresh';
    like slurp("$root/systemd/hearth-dns-refresh.timer"), qr/^OnUnitActiveSec=1min$/m, 'every minute';
    like slurp("$root/debian/hearthd.install"), qr/^systemd\/hearth-dns-refresh\.service usr\/lib\/systemd\/system\nsystemd\/hearth-dns-refresh\.timer usr\/lib\/systemd\/system$/m, 'both installed';
}

# ---- a dns node that cannot hear a node of the fleet never shrinks a zone (gap 2 of the 32-node build: a dns node
#      without a key allowed on the nodes rewrote the shared zones from its own view, 336 records where the master wrote
#      417, and the two flapped every minute). While any fleet node has never answered, what the zone holds beyond this
#      node's view is kept and the zone is only added to; the doctor says what was kept and why; once every node has
#      answered the zone is rewritten whole. And a fresh join says "first refresh pending", not "0 from 0 nodes" (gap 5).
{
    my $rec = sub ($zone, $feature, @e) { map { Hearth::DNS::Records::normalize($_, zone => $zone, feature => $feature) } @e };
    my @common = ({ name => '@', type => 'MX', content => '10 mail.home.test' }, { name => '@', type => 'TXT', content => '"v=spf1 mx -all"' }, { name => 'mail.home.test', type => 'A', content => undef });
    my $mail_a = { hearth => '0.88.0', hostname => 'mail-a', base_domain => 'home.test', ok => JSON::PP::true, features => [], dns_records => [ map { { %$_, feature => 'mail' } } $rec->('home.test', 'mail', @common, { name => 'hearth1._domainkey', type => 'TXT', content => '"v=DKIM1; k=rsa; p=KEYA"' }) ] };
    my $mail_b = { hearth => '0.88.0', hostname => 'mail-b', base_domain => 'home.test', ok => JSON::PP::true, features => [], dns_records => [ map { { %$_, feature => 'mail' } } $rec->('home.test', 'mail', @common, { name => 'hearth1._domainkey', type => 'TXT', content => '"v=DKIM1; k=rsa; p=KEYA"' }, { name => 'extra', type => 'A', content => '203.0.113.77' }) ] };
    spew_atomic("$d/config.d/fleet.yml", "fleet:\n  nodes: [10.0.0.5, 10.0.0.11, 10.0.0.12]\n");
    local $main::fleet_client = FakeFleetClient->new;
    local %main::status = ('10.0.0.11' => $mail_a, '10.0.0.12' => $mail_b);
    $dbh = FakePdnsDBH->new;
    # a module with a state file of its own (the dns() helper above shares one): the constructor's options, not fcfg's
    my $node = sub (%o) { my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf"); return Hearth::DNS->new(cli => cli($cfg), name => 'dns', config => $cfg, fcfg => { enabled => 1, public_ip => '203.0.113.5', listen => ['10.50.0.5'] },
                                                                                                                 runner => $runner, connect => sub { $dbh }, db => $fakedb, probe => \&probe, fleet_client => $main::fleet_client, challenge_store => undef, %o) };
    # a fresh join: nothing asked yet -- the status says so instead of counting nothing
    my $fresh = $node->(state_file => "$d/state/fresh.json");
    is $fresh->status_text, 'serving 1 zone on 10.50.0.5, public_ip 203.0.113.5, first refresh pending (the 2 other nodes not asked yet: hearth dns refresh asks now)', 'status before the first ask: first refresh pending';
    { my $o = ''; open my $fh, '>', \$o; $fresh->{cli}{out} = $fh; $fresh->cmd_status; close $fh; $fresh->{cli}{out} = \*STDOUT;
      like $o, qr/^  records:      \d+ in the zones; first refresh pending \(the fleet's nodes have not been asked yet\)\n  last refresh: never: first refresh pending \(10\.0\.0\.11, 10\.0\.0\.12 to ask; hearth-dns-refresh\.timer runs within the minute, hearth dns refresh asks now\)$/m, 'dns status: pending, not "0 from 0 nodes"' or diag $o;
      ($o) = ''; open $fh, '>', \$o; $fresh->{cli}{out} = $fh; $fresh->cmd_status('--json'); close $fh; $fresh->{cli}{out} = \*STDOUT;
      ok JSON::PP->new->decode($o)->{first_refresh_pending}, '--json: first_refresh_pending'; }
    is_deeply [ $fresh->blind_nodes ], [ '10.0.0.11', '10.0.0.12' ], 'before any ask every node is unheard';
    # a dns node that hears both writes the zone with both nodes' records
    my $sighted = $node->(state_file => "$d/state/sighted.json");
    like join("\n", $sighted->reconcile), qr/wrote zone home\.test/, 'the sighted dns node writes the zone';
    is_deeply [ $sighted->blind_nodes ], [], 'it hears every node';
    ok((grep { $_->{name} eq 'extra.home.test' && $_->{content} eq '203.0.113.77' } @{ $dbh->{records} }), 'mail-b\'s record is in the zone');
    is_deeply $sighted->held, {}, 'nothing kept unaccounted for'; unlike $sighted->status_text, qr/kept/, 'the status says nothing of it';
    # another dns node whose key mail-b refuses: it hears mail-a only -- its view lacks mail-b's record, and the zone keeps it
    $main::status{'10.0.0.12'} = { error => '10.0.0.12 refused: unknown key -- on 10.0.0.12: hearth fleet allow "<this node\'s line>" --from <this node\'s address>' };
    my $blind = $node->(state_file => "$d/state/blind.json", challenges_file => "$d/state/blind-challenges.yml");
    my @ch = $blind->reconcile;
    is_deeply [ grep { /zone/ } @ch ], [], 'the blind node leaves the zone as it is (nothing of its view is missing from it)' or diag explain \@ch;
    is_deeply [ $blind->blind_nodes ], ['10.0.0.12'], 'the refusing node is unheard';
    ok((grep { $_->{name} eq 'extra.home.test' } @{ $dbh->{records} }), 'mail-b\'s record is still in the zone');
    is_deeply $blind->held, { 'home.test' => { kept => 1, nodes => ['10.0.0.12'] } }, 'the state says what was kept and why' or diag explain $blind->held;
    is_deeply $node->(state_file => "$d/state/blind.json")->held, $blind->held, '... and a fresh process reads it';
    like join("\n", @{ $blind->check->{problems} }), qr/^zone home\.test: 1 record kept that this node cannot account for -- 1 node of the fleet never answered \(10\.0\.0\.12\); the zone is never shrunk to this node's view alone \(a master key here: hearth fleet key; allowed on them: hearth fleet allow\)$/m, 'the doctor: a problem naming the zone, the count and the unheard node' or diag explain $blind->check;
    like join("\n", @{ $blind->check->{notes} }), qr/^10\.0\.0\.12 has never answered \(10\.0\.0\.12 refused: unknown key .*\): nothing of it is added to the zone, and nothing is removed from the zone while it is unheard$/m, 'and the note says what unheard means';
    like $blind->status_text, qr/, \d+ records \(\d+ from 1 node\), 1 kept unaccounted for \(unheard nodes\)$/, 'the status line counts what was kept' or diag $blind->status_text;
    { my $o = ''; open my $fh, '>', \$o; $blind->{cli}{out} = $fh; $blind->cmd_status; close $fh; $blind->{cli}{out} = \*STDOUT;
      like $o, qr/^  kept in home\.test: 1 record this node cannot account for \(10\.0\.0\.12 never answered\); the zone is not shrunk to this node's view$/m, 'dns status says so too' or diag $o; }
    # what the blind node adds still lands: its DNS-01 proof is written beside the kept record
    @cmds = ();
    { my $o = ''; open my $fh, '>', \$o; $blind->{cli}{out} = $fh; $blind->cmd_challenge('set', 'home.test', 'tok77'); close $fh; $blind->{cli}{out} = \*STDOUT;
      like $o, qr/^published _acme-challenge\.home\.test TXT\nupdated zone home\.test \(\d+ records, serial \d+\); kept 1 record this node cannot account for: 1 node of the fleet never answered$/, 'the proof published, the kept record said' or diag $o; }
    ok((grep { $_->{type} eq 'TXT' && $_->{name} eq '_acme-challenge.home.test' && $_->{content} eq '"tok77"' } @{ $dbh->{records} }), 'the proof is in the zone');
    ok((grep { $_->{name} eq 'extra.home.test' } @{ $dbh->{records} }), 'and mail-b\'s record still is');
    is scalar(grep { $_->{type} eq 'SOA' } @{ $dbh->{records} }), 1, 'one SOA (this node\'s)';
    # mail-b allows the key: heard, the zone is rewritten whole and the record is accounted for
    $main::status{'10.0.0.12'} = $mail_b;
    @ch = $blind->reconcile;
    like "@ch", qr/asked 10\.0\.0\.12: new records/, 'mail-b answers now'; unlike "@ch", qr/kept/, 'nothing kept any more';
    is_deeply $blind->held, {}, 'the state is clear'; is_deeply [ grep { /kept/ } @{ $blind->check->{problems} } ], [], 'no problem';
    ok((grep { $_->{name} eq 'extra.home.test' } @{ $dbh->{records} }), 'the record is in the zone on mail-b\'s word');
    # a record mail-b dropped is gone once mail-b is heard (the zone follows the fleet again)
    $main::status{'10.0.0.12'} = { %$mail_b, dns_records => [ grep { $_->{name} ne 'extra.home.test' } @{ $mail_b->{dns_records} } ] };
    $blind->reconcile;
    ok !(grep { $_->{name} eq 'extra.home.test' } @{ $dbh->{records} }), 'heard: the zone is rewritten to what the fleet says';
    unlink "$d/config.d/fleet.yml";
}

# ---- a record is filed by its NAME, under the longest zone served here it falls under (docs/dns.md): a web node's site
#      with a dotted host in another zone the realm serves, a child zone, a mail domain that is no zone of its own, a
#      zone nobody here serves (left out, the doctor says so)
{
    require Hearth::DNS::Records;
    is_deeply [ Hearth::DNS::Records::zones('Home.test', ['Other.Example', 'home.test', 'other.example']) ], ['home.test', 'other.example'], 'zones: base_domain first, lower-cased, each once';
    is_deeply [ Hearth::DNS::Records::zones('home.test', 'one.example') ], ['home.test', 'one.example'], '... one zone as a string'; is_deeply [ Hearth::DNS::Records::zones('home.test') ], ['home.test'], '... none configured';
    is Hearth::DNS::Records::zone_for('www.sub.home.test', 'home.test', 'other.example', 'sub.home.test'), 'sub.home.test', 'zone_for: the longest zone the name is under';
    is Hearth::DNS::Records::zone_for('home.test', 'home.test'), 'home.test', '... the apex is in its zone'; is Hearth::DNS::Records::zone_for('nothome.test', 'home.test'), undef, '... a label is not a suffix match';
    is Hearth::DNS::Records::home('wiki.home.test', 'home.test'), 'home.test', 'home: under base_domain';
    is Hearth::DNS::Records::home('www.thedude.example', 'home.test'), 'thedude.example', '... a dotted host elsewhere: its parent domain'; is Hearth::DNS::Records::home('thedude.example', 'home.test'), 'thedude.example', '... an apex: itself';
    is Hearth::DNS::Records::home('a.b.thedude.example', 'home.test'), 'b.thedude.example', '... a deep name: one label off (the dns node files it by name anyway)';
    my $P = Hearth::DNS::Records::PUBLIC;
    my $web = { hearth => '0.70.0', hostname => 'web-c', base_domain => 'home.test', ok => JSON::PP::true, features => [],
                dns_records => [ { zone => 'thedude.example', name => 'www.thedude.example', type => 'A', content => $P, feature => 'web' },
                                 { zone => 'b.thedude.example', name => 'a.b.thedude.example', type => 'A', content => $P, feature => 'web' },
                                 { zone => 'home.test', name => 'wiki.sub.home.test', type => 'A', content => $P, feature => 'web' },
                                 { zone => 'elsewhere.example', name => 'www.elsewhere.example', type => 'A', content => $P, feature => 'web' } ] };
    my $mail = { hearth => '0.70.0', hostname => 'mail-c', base_domain => 'home.test', ok => JSON::PP::true, features => [],
                 dns_records => [ { zone => 'sub.home.test', name => 'sub.home.test', type => 'MX', content => '10 mail.home.test', feature => 'mail' },
                                  { zone => 'sub.home.test', name => 'hearth1._domainkey.sub.home.test', type => 'TXT', content => '"v=DKIM1; k=rsa; p=K"', feature => 'mail' } ] };
    spew_atomic("$d/config.d/fleet.yml", "fleet:\n  nodes: [10.0.0.5, 10.0.0.23, 10.0.0.13]\n");
    local $main::fleet_client = FakeFleetClient->new;
    local %main::status = ('10.0.0.23' => $web, '10.0.0.13' => $mail);
    my $fz = dns(public_ip => ['203.0.113.5', '203.0.113.6'], listen => ['10.50.0.5'], zones => ['other.example', 'thedude.example', 'sub.home.test']);
    is_deeply [ $fz->ask_nodes ], ['10.0.0.23', '10.0.0.13'], 'both nodes answered (in fleet.nodes order)';
    my $want = $fz->desired;
    my $in = sub ($zone, $name, $type) { [ sort map { $_->{content} } grep { $_->{name} eq $name && $_->{type} eq $type } @{ $want->{$zone} // [] } ] };
    is_deeply $in->('thedude.example', 'www.thedude.example', 'A'), ['203.0.113.5', '203.0.113.6'], 'a web node\'s site with a dotted host in another zone served here: an A per public address, like a site under base_domain';
    is_deeply $in->('thedude.example', 'a.b.thedude.example', 'A'), ['203.0.113.5', '203.0.113.6'], 'a deeper name: filed by name under the zone, whatever the web node guessed';
    is_deeply $in->('sub.home.test', 'wiki.sub.home.test', 'A'), ['203.0.113.5', '203.0.113.6'], 'a name under a child zone served here goes to the child (the parent\'s copy would be hidden by the delegation)';
    is_deeply $in->('home.test', 'wiki.sub.home.test', 'A'), [], '... not to base_domain, though the web node said so';
    is_deeply $in->('sub.home.test', 'sub.home.test', 'MX'), ['10 mail.home.test'], 'a mail domain that is a zone here: its MX at its apex';
    is_deeply $in->('sub.home.test', 'hearth1._domainkey.sub.home.test', 'TXT'), ['"v=DKIM1; k=rsa; p=K"'], '... and its DKIM key';
    ok !(grep { $_->{name} =~ /elsewhere/ } map { @$_ } values %$want), 'a site in a zone nobody here serves is left out';
    like join("\n", @{ $fz->check->{notes} }), qr/^web-c \(web\) publishes records under no zone served here, left out: www\.elsewhere\.example A -- add the zone to features\.dns\.zones, or publish them at the nameserver that serves it$/m, '... and the doctor names it and its publisher' or diag explain $fz->check->{notes};
    # the mail domain under base_domain that is no zone of its own: its records land in base_domain's zone
    my $fy = dns(public_ip => ['203.0.113.5'], listen => ['10.50.0.5'], zones => ['other.example', 'thedude.example']);
    $want = $fy->desired;
    is_deeply [ sort map { "$_->{name} $_->{type}" } grep { $_->{name} =~ /sub\.home\.test$/ } @{ $want->{'home.test'} } ], [ 'hearth1._domainkey.sub.home.test TXT', 'sub.home.test MX', 'wiki.sub.home.test A' ], 'without the child zone: the same names in base_domain\'s zone (a mail domain under base_domain needs no zone of its own)';
    unlike join("\n", @{ $fy->check->{notes} }), qr/sub\.home\.test/, '... nothing to note about them';
    unlink "$d/config.d/fleet.yml";
}

# ---- health-aware records (docs/dns.md, "Health-aware records"): features.dns.health_aware with two or more public
#      addresses makes every name at the public address(es) -- the apex, the sites, the mail host's names, whatever a node
#      publishes as @public -- one PowerDNS LUA record (ifportup on health_port, ttl health_ttl); the nameserver names
#      stay plain A; one address or the switch off: plain A as ever; pdns gets enable-lua-records=yes; the doctor
#      checks the running daemon's config and that the apex answers as A
{
    my $P = Hearth::DNS::Records::PUBLIC;
    my @two = ('203.0.113.11', '203.0.113.12');
    my $lua = q{A "ifportup(443, {'203.0.113.11','203.0.113.12'}, {selector='all', backupSelector='all', minimumFailures=2, interval=20})"};
    my $h = dns(public_ip => [@two], nameservers => [qw(ns1 ns2)], health_aware => 1);
    is $h->lua_content(@two), $lua, 'the LUA content: ifportup on 443 over every public address in order; all that are up, all when none is; two failures; every 20 s';
    ok $h->lua_active, 'two addresses and the switch: LUA records in use';
    ok !dns(public_ip => [@two])->lua_active, 'the switch off (the default): not'; ok !dns(public_ip => '203.0.113.11', health_aware => 1)->lua_active, 'one address: not';
    ok !dns(public_ip => [@two], health_aware => 'false')->health_aware, 'the word false is off'; ok dns(public_ip => [@two], health_aware => 'yes')->health_aware, 'yes is on';
    my $want = $h->desired->{'home.test'};
    my $of = sub ($name, $type) { [ sort map { $_->{content} } grep { $_->{name} eq $name && $_->{type} eq $type } @$want ] };
    is_deeply $of->('home.test', 'LUA'), [$lua], 'the apex: one LUA record'; is_deeply $of->('home.test', 'A'), [], '... and no plain A';
    is_deeply $of->('wiki.home.test', 'LUA'), [$lua], 'a site the web feature serves here: LUA'; is_deeply $of->('wiki.home.test', 'A'), [], '... no A';
    is_deeply $of->('www.home.test', 'LUA'), [$lua], 'www too';
    is_deeply $of->('ns1.home.test', 'A'), ['203.0.113.11'], 'the nameserver names stay plain A (their glue is static)'; is_deeply $of->('ns2.home.test', 'A'), ['203.0.113.12'], '... one address each, as before';
    is_deeply $of->('ns1.home.test', 'LUA'), [], '... no LUA record for them';
    my ($apex) = grep { $_->{name} eq 'home.test' && $_->{type} eq 'LUA' } @$want;
    is $apex->{ttl}, 120, 'ttl 120 (health_ttl)'; is_deeply [ map { "$_->{who} $_->{feature}" } @{ $apex->{from} } ], [ 'here dns', 'here web' ], 'from: dns (the apex) and the landing site, as the A set was';
    is_deeply [ sort map { $_->{content} } grep { $_->{name} eq 'ext.other.example' && $_->{type} eq 'LUA' } @{ dns(public_ip => [@two], zones => ['other.example'], health_aware => 1)->desired->{'other.example'} } ], [$lua], 'a site with a dotted host in another zone served here: LUA as well';
    my ($k) = grep { $_->{name} eq 'home.test' && $_->{type} eq 'LUA' } @{ dns(public_ip => [@two], health_aware => 1, health_port => 8443, health_ttl => 60)->desired->{'home.test'} };
    like $k->{content}, qr/^A "ifportup\(8443, \{'203\.0\.113\.11','203\.0\.113\.12'\}, /, 'health_port'; is $k->{ttl}, 60, 'health_ttl';
    # off, or one address: plain A as ever
    my $off = dns(public_ip => [@two])->desired->{'home.test'};
    is_deeply [ sort map { $_->{content} } grep { $_->{name} eq 'home.test' && $_->{type} eq 'A' } @$off ], [@two], 'the switch off: an A per address'; ok !(grep { $_->{type} eq 'LUA' } @$off), '... no LUA record anywhere';
    my $one = dns(public_ip => '203.0.113.11', health_aware => 1)->desired->{'home.test'};
    is_deeply [ map { $_->{content} } grep { $_->{name} eq 'home.test' && $_->{type} eq 'A' } @$one ], ['203.0.113.11'], 'one address with the switch on: plain A'; ok !(grep { $_->{type} eq 'LUA' } @$one), '... no LUA record';
    # a config A record for a name beats the derived LUA record (the name's A by another type)
    my $ov = dns(public_ip => [@two], health_aware => 1, records => [ { name => 'www', type => 'A', content => '203.0.113.9' } ])->desired->{'home.test'};
    is_deeply [ map { "$_->{type} $_->{content}" } grep { $_->{name} eq 'www.home.test' } @$ov ], ['A 203.0.113.9'], 'a config A for www replaces the derived LUA record';
    ok((grep { $_->{name} eq 'wiki.home.test' && $_->{type} eq 'LUA' } @$ov), '... the other names keep theirs');
    # a config CNAME displaces the derived LUA record as it does a derived A: the name holds the CNAME alone
    my $cv = dns(public_ip => [@two], health_aware => 1, records => [ { name => 'www', type => 'CNAME', content => 'home.test.' } ])->desired->{'home.test'};
    is_deeply [ map { "$_->{type} $_->{content}" } grep { $_->{name} eq 'www.home.test' } @$cv ], ['CNAME home.test.'], 'a config CNAME for www displaces the derived LUA record: the CNAME alone at the name';
    ok((grep { $_->{name} eq 'wiki.home.test' && $_->{type} eq 'LUA' } @$cv), '... the other names keep theirs');
    # the fleet's records: a web node's site and the mail node's host names (@public) arrive as LUA; MX, SPF untouched; a
    # nameserver name a node publishes stays plain
    my $web = { hearth => '0.70.0', hostname => 'web-d', base_domain => 'home.test', ok => JSON::PP::true, features => [],
                dns_records => [ { zone => 'home.test', name => 'notes.home.test', type => 'A', content => $P, feature => 'web' }, { zone => 'home.test', name => 'ns2.home.test', type => 'A', content => $P, feature => 'web' } ] };
    my $mail = { hearth => '0.70.0', hostname => 'mail-d', base_domain => 'home.test', ok => JSON::PP::true, features => [],
                 dns_records => [ { zone => 'home.test', name => 'mail.home.test', type => 'A', content => $P, feature => 'mail' }, { zone => 'home.test', name => 'imap.home.test', type => 'A', content => $P, feature => 'mail' },
                                  { zone => 'home.test', name => 'home.test', type => 'MX', content => '10 mail.home.test', feature => 'mail' }, { zone => 'home.test', name => '*.home.test', type => 'MX', content => '10 mail.home.test', feature => 'mail' },
                                  { zone => 'home.test', name => 'home.test', type => 'TXT', content => '"v=spf1 mx -all"', feature => 'mail' } ] };
    spew_atomic("$d/config.d/fleet.yml", "fleet:\n  nodes: [10.0.0.5, 10.0.0.24, 10.0.0.14]\n");
    local $main::fleet_client = FakeFleetClient->new;
    local %main::status = ('10.0.0.24' => $web, '10.0.0.14' => $mail);
    my $fh = dns(public_ip => [@two], nameservers => [qw(ns1 ns2)], health_aware => 1, listen => ['10.50.0.5']);
    is_deeply [ $fh->ask_nodes ], ['10.0.0.24', '10.0.0.14'], 'both nodes answered';
    $want = $fh->desired->{'home.test'};
    is_deeply $of->('notes.home.test', 'LUA'), [$lua], 'a web node\'s site (@public) is one LUA record'; is_deeply $of->('notes.home.test', 'A'), [], '... no A';
    is_deeply $of->('mail.home.test', 'LUA'), [$lua], 'the mail host\'s name from the mail node: LUA'; is_deeply $of->('imap.home.test', 'LUA'), [$lua], 'imap. too';
    is_deeply $of->('home.test', 'MX'), ['10 mail.home.test'], 'the MX untouched'; is_deeply $of->('*.home.test', 'MX'), ['10 mail.home.test'], 'the wildcard MX untouched'; is_deeply $of->('home.test', 'TXT'), ['"v=spf1 mx -all"'], 'SPF untouched';
    is_deeply $of->('ns2.home.test', 'A'), [@two], 'a nameserver name a node publishes at @public: plain A per address (and the dns feature\'s own), never LUA'; is_deeply $of->('ns2.home.test', 'LUA'), [], '... indeed';
    my ($notes) = grep { $_->{name} eq 'notes.home.test' } @$want; is_deeply [ map { $_->{who} } @{ $notes->{from} } ], ['10.0.0.24'], '... from the web node';
    # into the database as type LUA, content as is; idempotent
    @cmds = ();
    my @ch = $fh->reconcile;
    like "@ch", qr/updated zone home\.test/, 'the zone written with the LUA records' or diag explain \@ch;
    my ($row) = grep { $_->{name} eq 'notes.home.test' } @{ $dbh->{records} };
    is_deeply [ @$row{qw(type content ttl prio)} ], [ 'LUA', $lua, 120, 0 ], 'stored as type LUA, the content as is, ttl 120, no priority' or diag explain $row;
    is scalar(grep { $_->{name} eq 'home.test' && $_->{type} eq 'A' } @{ $dbh->{records} }), 0, 'no plain A for the apex in the database';
    is_deeply [ dns(public_ip => [@two], nameservers => [qw(ns1 ns2)], health_aware => 1, listen => ['10.50.0.5'])->reconcile ], [], 'stored and desired compare equal: nothing on the second run';
    # pdns.conf: enable-lua-records=yes while the switch is on (a config change, so pdns restarts)
    like dns(public_ip => [@two], health_aware => 1, listen => ['10.50.0.5'])->pdns_conf_text('pw'), qr/^enable-lua-records=yes$/m, 'pdns.conf: enable-lua-records=yes';
    unlike dns(public_ip => [@two], listen => ['10.50.0.5'])->pdns_conf_text('pw'), qr/lua/, '... not without the switch';
    # the caches: cache_ttl seconds for the packet cache and both query caches, 20 unless set, 0 turns them off
    like dns(listen => ['10.50.0.5'])->pdns_conf_text('pw'), qr/^cache-ttl=20\nquery-cache-ttl=20\nnegquery-cache-ttl=20$/m, 'pdns.conf: the three caches at 20 s by default';
    like dns(listen => ['10.50.0.5'], cache_ttl => 0)->pdns_conf_text('pw'), qr/^cache-ttl=0\nquery-cache-ttl=0\nnegquery-cache-ttl=0$/m, '... cache_ttl: 0 turns them off';
    is dns(cache_ttl => 5)->cache_ttl, 5, 'cache_ttl read'; is dns(cache_ttl => 'soon')->cache_ttl, 20, '... a word falls back to 20';
    like "@{ dns(cache_ttl => 'soon')->check->{problems} }", qr/cache_ttl must be a whole number of seconds/, 'check: cache_ttl must be a number';
    like dns(public_ip => '203.0.113.11', health_aware => 1, listen => ['10.50.0.5'])->pdns_conf_text('pw'), qr/^enable-lua-records=yes$/m, '... written with one address too (a second needs no further change)';
    $fakedb->{roles}{pdns} = 1; $fakedb->{schema} = 1;
    my $pm = dns(public_ip => [@two], health_aware => 1, listen => ['10.50.0.5']);
    like join(' ', $pm->prepare), qr/updated .*pdns\.d\/hearth\.conf/, 'prepare rewrites the file'; ok $pm->{config_changed}, '... and pdns will restart';
    like slurp("$d/pdns/pdns.d/hearth.conf"), qr/^enable-lua-records=yes$/m, 'on disk';
    # hearth dns records / status through the CLI
    my $dns_conf = slurp("$d/config.d/dns.yml");
    spew_atomic("$d/config.d/dns.yml", "features:\n  dns:\n    enabled: true\n    public_ip: [203.0.113.11, 203.0.113.12]\n    nameservers: [ns1, ns2]\n    listen: [10.50.0.5]\n    health_aware: true\n");
    my ($rc, $out, $err) = run('dns', 'records');
    is $rc, 0, 'hearth dns records' or diag $err;
    like $out, qr/^notes\.home\.test\s+LUA\s+120\s+A "ifportup\(443, \{'203\.0\.113\.11','203\.0\.113\.12'\}, \{selector='all', backupSelector='all', minimumFailures=2, interval=20\}\)"\s+web-d \(web\)$/m, 'a LUA record: its type, ttl, the content as written, who publishes the name' or diag $out;
    like $out, qr/^ns1\.home\.test\s+A\s+300\s+203\.0\.113\.11\s+here \(dns\)$/m, 'a nameserver: plain A';
    unlike $out, qr/^home\.test\s+A\s/m, 'no plain A for the apex';
    $probe{res} = { rcode => 'NOERROR', aa => 1, answers => [ { name => 'home.test', type => 'A', ttl => 120, data => '203.0.113.11' }, { name => 'home.test', type => 'A', ttl => 120, data => '203.0.113.12' } ] };
    ($rc, $out, $err) = run('dns', 'status');
    like $out, qr/^  health_aware: on: every public name is one LUA record answering with the addresses up on port 443 \(ttl 120\); the nameserver names plain A$/m, 'dns status says so' or diag $out;
    ($rc, $out, $err) = run('--json', 'dns', 'status');
    my $j = JSON::PP->new->decode($out);
    ok $j->{health_aware} && $j->{lua_records}, 'json: health_aware, lua_records'; is_deeply [ @$j{qw(health_port health_ttl)} ], [ 443, 120 ], 'json: the knobs';
    spew_atomic("$d/config.d/dns.yml", "features:\n  dns:\n    enabled: true\n    public_ip: 203.0.113.11\n    listen: [10.50.0.5]\n    health_aware: true\n");
    ($rc, $out, $err) = run('dns', 'status');
    like $out, qr/^  health_aware: on, but one public address: plain A records \(nothing to choose between\)$/m, 'one address: said';
    like $out, qr/^  note: health_aware does nothing with one public address: the records stay plain A \(public_ip: a list, one address per edge\)$/m, '... and the doctor\'s note under it' or diag $out;
    spew_atomic("$d/config.d/dns.yml", $dns_conf);
    ($rc, $out, $err) = run('dns', 'status');
    like $out, qr/^  health_aware: off \(an A record per public address\)$/m, 'off: said';
    # the doctor: the knobs checked; one address a note; pdns running without enable-lua-records a problem; the apex not
    # answering as A a problem (a LUA record pdns does not evaluate is no A record at all: NXDOMAIN for every site)
    like join("\n", @{ dns(public_ip => [@two], health_aware => 1, health_port => 'web', health_ttl => -1)->check->{problems} }), qr/health_port must be a port number \(1-65535\).*health_ttl must be a whole number of seconds/s, 'the knobs checked';
    like join("\n", @{ dns(public_ip => [@two], health_aware => 1, health_port => 70000)->check->{problems} }), qr/health_port must be a port number/, 'a port out of range';
    $dbm{active} = 0;
    is_deeply dns(public_ip => '203.0.113.11', health_aware => 1)->check->{problems}, [], 'one address: no problem';
    like join("\n", @{ dns(public_ip => '203.0.113.11', health_aware => 1)->check->{notes} }), qr/^health_aware does nothing with one public address/m, '... a note';
    unlike join("\n", @{ dns(public_ip => [@two], health_aware => 1)->check->{notes} }), qr/health_aware/, 'two addresses: no such note';
    is_deeply dns(public_ip => [@two], health_aware => 1)->check->{problems}, [], 'pdns not running: nothing to check (the unit check says)';
    $dbm{active} = 1;
    like join("\n", @{ dns(public_ip => [@two], health_aware => 1)->check->{problems} }), qr/^health_aware is set but the running pdns has enable-lua-records off: the public names \(LUA records\) cannot be answered -- hearth apply writes it and restarts pdns$/m, 'running without enable-lua-records: a problem' or diag explain dns(public_ip => [@two], health_aware => 1)->check;
    ok((grep { "@{ $_->{argv} }" eq 'pdns_control current-config' } @cmds), 'asked of the running daemon (pdns_control current-config), not read off the disk');
    $dbm{current_config} = "# comments\nenable-lua-records=yes\nlaunch=gpgsql\n";
    is_deeply dns(public_ip => [@two], health_aware => 1)->check->{problems}, [], 'enable-lua-records on and the apex answering as A: clean' or diag explain dns(public_ip => [@two], health_aware => 1)->check;
    $dbm{current_config} = "enable-lua-records=no\n";
    like join("\n", @{ dns(public_ip => [@two], health_aware => 1)->check->{problems} }), qr/enable-lua-records off/, 'set to no: the same problem';
    $dbm{current_config} = "enable-lua-records=yes\n";
    $probe{res} = { rcode => 'SERVFAIL', aa => 0, answers => [] };
    like join("\n", @{ dns(public_ip => [@two], health_aware => 1)->check->{problems} }), qr/^pdns does not answer home\.test A on 10\.0\.0\.5 \(SERVFAIL\): the health-aware LUA record is not evaluated \(enable-lua-records off, or a pdns built without Lua\)$/m, 'SERVFAIL for the apex A: the LUA record is not evaluated';
    $probe{res} = { rcode => 'NOERROR', aa => 1, answers => [ { name => 'home.test', type => 'SOA', ttl => 300, data => 'x' } ] };
    like join("\n", @{ dns(public_ip => [@two], health_aware => 1)->check->{problems} }), qr/^pdns does not answer home\.test A on 10\.0\.0\.5 \(NOERROR\)/m, 'an answer without an A record: the same';
    unlike join("\n", @{ dns(public_ip => [@two])->check->{problems} }), qr/LUA|lua/, 'the switch off: none of this';
    $dbm{active} = 0; delete $dbm{current_config};
    unlink "$d/config.d/fleet.yml";
}

# ---- the CAA record (docs/dns.md, "The CAA record"): with Let's Encrypt signing for the realm every zone's apex names it as
# the one authority that may issue; nothing with the Hearth CA; features.dns.caa: false turns it off; a config CAA replaces it
{
    my $caa = sub ($want, $zone) { return [ map { $_->{content} } grep { $_->{name} eq $zone && $_->{type} eq 'CAA' } @{ $want->{$zone} } ] };
    my $w = dns(public_ip => '203.0.113.5', zones => ['other.example'])->desired;
    is_deeply [ $caa->($w, 'home.test'), $caa->($w, 'other.example') ], [ [], [] ], 'the Hearth CA signs (no manager set): no CAA record anywhere';
    spew_atomic("$d/config.d/certificates.yml", "features:\n  certificates:\n    enabled: true\n    manager: letsencrypt\n");
    my $m = dns(public_ip => '203.0.113.5', zones => ['other.example']);
    ok $m->caa, 'manager letsencrypt: caa is on by default';
    $w = $m->desired;
    is_deeply $caa->($w, 'home.test'), [ '0 issue "letsencrypt.org"' ], 'base_domain: one CAA record at the apex, Let\'s Encrypt the one issuer';
    is_deeply $caa->($w, 'other.example'), [ '0 issue "letsencrypt.org"' ], 'every other zone served here too';
    my ($rec) = grep { $_->{type} eq 'CAA' } @{ $w->{'home.test'} };
    is_deeply [ $rec->{ttl}, $rec->{from} ], [ 300, [ { who => 'here', feature => 'dns' } ] ], 'the zone\'s ttl, from the dns feature here';
    ok !(grep { $_->{type} eq 'CAA' && $_->{name} ne 'home.test' && $_->{name} ne 'other.example' } map { @$_ } values %$w), 'at the apexes only';
    is_deeply $caa->(dns(public_ip => '203.0.113.5', zones => ['other.example'], caa => 0)->desired, 'other.example'), [], 'caa: false turns it off';
    is_deeply $caa->(dns(public_ip => '203.0.113.5', caa => 'false')->desired, 'home.test'), [], '... the word too';
    is_deeply $caa->(dns(public_ip => '203.0.113.5', records => [ { name => '@', type => 'CAA', content => '0 issue "ca.other.example"' } ])->desired, 'home.test'), [ '0 issue "ca.other.example"' ], 'a config CAA at the apex replaces the derived one';
    like "@{ dns(public_ip => '203.0.113.5', caa => 'maybe')->check->{problems} }", qr/caa must be true or false/, 'a value that is neither is a problem';
    is_deeply [ grep { /caa/ } @{ dns(public_ip => '203.0.113.5', caa => 1)->check->{notes} } ], [], 'caa: true with letsencrypt: nothing to note';
    unlink "$d/config.d/certificates.yml";
    is_deeply $caa->(dns(public_ip => '203.0.113.5', caa => 1)->desired, 'home.test'), [], 'caa: true with the Hearth CA: still no record (it is no public authority to name)';
    like "@{ dns(public_ip => '203.0.113.5', caa => 1)->check->{notes} }", qr/caa is on but the certificates manager is not letsencrypt: no CAA record is derived/, '... and the doctor notes it';
    is_deeply [ Hearth::DNS::_store_form({ type => 'CAA', content => '0 issue "letsencrypt.org"' }) ], [ 0, '0 issue "letsencrypt.org"' ], 'stored as written (pdns\'s generic backend keeps CAA in its presentation form): flags, tag, value';
}

# ---- forget: the pdns file and pending challenges go; zones and the role are the database's
{
    local $ENV{HEARTH_DNS_CHALLENGES} = "$d/state/dns-challenges.yml";
    spew_atomic("$d/pdns/pdns.d/hearth.conf", "launch=gpgsql\n") unless -f "$d/pdns/pdns.d/hearth.conf";
    spew_atomic("$d/state/dns-challenges.yml", "a: 1\n");
    spew_atomic("$d/secrets/dns.password", "pw\n", 0600);
    my @c = dns()->forget;
    like "@c", qr/removed \Q$d\E\/pdns\/pdns\.d\/hearth\.conf removed \Q$d\E\/state\/dns-challenges\.yml removed \Q$d\E\/state\/dns-fleet-records\.json/, 'all three removed (the other nodes\' answers too)' or diag explain \@c;
    ok !-e "$d/pdns/pdns.d/hearth.conf" && !-e "$d/state/dns-challenges.yml" && !-e "$d/state/dns-fleet-records.json", 'gone';
    my @data = dns()->data;
    is_deeply [ map { $_->{path} // 'db' } @data ], [ "$d/secrets/dns.password", 'db' ], 'the password is data, the zones are the database\'s';
    like $data[1]{what}, qr/schema pdns/, 'named';
    is_deeply [ dns()->forget ], [], 'idempotent';
}

done_testing;
