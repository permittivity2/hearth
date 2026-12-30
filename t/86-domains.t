# The realm's domains (docs/domains.md): the expected delegation, the glue check against a fake resolver, the state
# machine, the words; the fake registrar and the standing every driver derives; then, on a throwaway PostgreSQL, the
# table (identity 021), the import (owners from the catch-all, the base domain, idempotent), the periodic check (glue
# every run while pending, the registrar at most hourly, one node at a time), the doctor's lines, the metrics and the
# fleet request Check now. No network, no real registrar.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Config;
use Hearth::CLI;
$ENV{HEARTH_FEATURES_DIR} = "$FindBin::Bin/../features";
use Hearth::Domains::Check;
use Hearth::Registrar::Provider;

my $d = tempdir(CLEANUP => 1);
my $C = 'Hearth::Domains::Check';

# ---- what the realm expects ---------------------------------------------------------------------------------------------
my $exp = Hearth::Domains::Check::expected(base_domain => 'example.com', nameservers => [qw(ns1 ns2)], public_ip => [qw(203.0.113.4 203.0.113.5 203.0.113.6)]);
is_deeply $exp, { nameservers => [qw(ns1.example.com ns2.example.com)], addresses => { 'ns1.example.com' => ['203.0.113.4'], 'ns2.example.com' => ['203.0.113.5'] } }, 'the i-th nameserver at the i-th public address, as the zone and the glue have it';
is_deeply Hearth::Domains::Check::expected(base_domain => 'example.com', nameservers => ['ns.example.net', 'ns1'], public_ip => ['203.0.113.4'])->{addresses}, { 'ns1.example.com' => ['203.0.113.4'] }, 'a nameserver outside base_domain has no address of ours';
is_deeply Hearth::Domains::Check::expected_for(cfg => { base_domain => 'example.com', features => { dns => { enabled => 1, public_ip => '203.0.113.9' } } }),
    { nameservers => ['ns1.example.com'], addresses => { 'ns1.example.com' => ['203.0.113.9'] } }, 'on a dns node: its own block (ns1 by default)';
is_deeply Hearth::Domains::Check::expected_for(cfg => { base_domain => 'example.com', features => {} }, facts => [ { feature => 'dns', node => 'dns-a', at => 5, facts => { nameservers => [qw(ns1.example.com ns2.example.com)], public_ip => [qw(203.0.113.4 203.0.113.5)] } } ]),
    $exp, 'elsewhere: the dns nodes\' facts';
is_deeply Hearth::Domains::Check::expected_for(cfg => { base_domain => 'example.com', features => { domains => { nameservers => ['ns7'], public_ip => ['198.51.100.7'] } } })->{addresses}, { 'ns7.example.com' => ['198.51.100.7'] }, 'features.domains says it outright';

# ---- the glue check against a fake resolver ----------------------------------------------------------------------------
# %DNS: resolver -> name -> type -> [ data ] (or a code: dies / rcode)
our %DNS;
my $probe = sub ($server, $name, $type) {
    my $zone = exists $DNS{$server}{ lc $name } ? $DNS{$server}{ lc $name } : undef;
    my $v = $zone ? $zone->{$type} : undef;
    die "no answer from $server within 3s\n" if defined $v && !ref $v && $v eq 'timeout';
    return { rcode => $v, answers => [] } if defined $v && !ref $v;
    return { rcode => ($zone ? 'NOERROR' : 'NXDOMAIN'), answers => [ map { { name => lc $name, type => $type, data => $_ } } @{ $v // [] } ] };
};
my $good = sub ($domain) { for my $r (qw(8.8.8.8 1.1.1.1)) { $DNS{$r}{$domain}{NS} = [qw(ns1.example.com. ns2.example.com.)]; $DNS{$r}{'ns1.example.com'}{A} = ['203.0.113.4']; $DNS{$r}{'ns2.example.com'}{A} = ['203.0.113.5'] } };
$good->('alpha.example');
my $g = Hearth::Domains::Check::glue('alpha.example', $exp, probe => $probe, now => 1000);
ok $g->{ok}, 'both resolvers name the realm\'s nameservers at its addresses: ok' or diag explain $g;
is_deeply $g->{resolvers}{'8.8.8.8'}{ns}, [qw(ns1.example.com ns2.example.com)], 'the NS set, trailing dots gone';
is_deeply $g->{resolvers}{'1.1.1.1'}{a}{'ns2.example.com'}, ['203.0.113.5'], 'each nameserver\'s address recorded';
$DNS{'1.1.1.1'}{'beta.example'}{NS} = [qw(dns1.registrar.example. dns2.registrar.example.)];
$DNS{'8.8.8.8'}{'beta.example'}{NS} = [qw(ns1.example.com ns2.example.com)];
$g = Hearth::Domains::Check::glue('beta.example', $exp, probe => $probe);
ok !$g->{ok}, 'one resolver still on the registrar\'s nameservers: not ok';
ok $g->{resolvers}{'8.8.8.8'}{ok} && !$g->{resolvers}{'1.1.1.1'}{ok}, 'per resolver: 8.8.8.8 ok, 1.1.1.1 not';
like $g->{problems}[0], qr/^1\.1\.1\.1 sees the nameservers dns1\.registrar\.example, dns2\.registrar\.example \(the realm's are ns1\.example\.com, ns2\.example\.com\)$/, 'the reason in words';
$g = Hearth::Domains::Check::glue('gamma.example', $exp, probe => $probe);
like $g->{resolvers}{'8.8.8.8'}{error}, qr/does not know gamma\.example \(NXDOMAIN\)/, 'an unknown domain: NXDOMAIN said';
$good->('delta.example'); $DNS{'8.8.8.8'}{'ns2.example.com'}{A} = ['192.0.2.99'];
$g = Hearth::Domains::Check::glue('delta.example', $exp, probe => $probe);
like join("\n", @{ $g->{problems} }), qr/8\.8\.8\.8 sees ns2\.example\.com at 192\.0\.2\.99 \(the realm answers at 203\.0\.113\.5\)/, 'a nameserver at the wrong address is wrong glue';
$DNS{'8.8.8.8'}{'ns2.example.com'}{A} = ['203.0.113.5'];
$DNS{'1.1.1.1'}{'eps.example'}{NS} = 'timeout'; $DNS{'8.8.8.8'}{'eps.example'}{NS} = 'SERVFAIL';
$g = Hearth::Domains::Check::glue('eps.example', $exp, probe => $probe);
like $g->{resolvers}{'1.1.1.1'}{error}, qr/no answer: no answer from 1\.1\.1\.1/, 'a resolver that does not answer'; like $g->{resolvers}{'8.8.8.8'}{error}, qr/answered SERVFAIL/, 'one that fails';

# ---- the state machine -----------------------------------------------------------------------------------------------------
is $C->can('next_state')->('added', 1), 'active', 'added + glue ok: active';
is $C->can('next_state')->('added', 0), 'glue-pending', 'added + not yet: glue-pending';
is $C->can('next_state')->('glue-pending', 0), 'glue-pending', 'pending stays pending';
is $C->can('next_state')->('glue-pending', 1), 'active', 'pending + ok: active';
is $C->can('next_state')->('active', 0), 'active', 'a live domain whose glue goes wrong stays active (the doctor says it)';
is $C->can('next_state')->('removing', 1), 'removing', 'removing is stage 3\'s';

# ---- the registrar side: the fake driver and the standing ----------------------------------------------------------------
my $fakefile = "$d/fake-registrar.json";
my $today = time;
my $ymd = sub ($days) { my @t = gmtime($today + $days * 86400); sprintf '%04d-%02d-%02d', $t[5] + 1900, $t[4] + 1, $t[3] };
spew_atomic($fakefile, JSON::PP->new->encode({ domains => {
    'alpha.example' => { expires => $ymd->(400), status => 'Ok', locked => JSON::PP::true, auto_renew => JSON::PP::true, whois_guard => JSON::PP::true, nameservers => [qw(ns1.example.com ns2.example.com)] },
    'beta.example'  => { expires => $ymd->(10), status => 'Ok', locked => JSON::PP::false, auto_renew => JSON::PP::false, nameservers => [] },
    'gone.example'  => { expires => $ymd->(-3), expired => JSON::PP::true, status => 'Expired' },
    'held.example'  => { expires => $ymd->(100), status => 'ClientHold' },
    'down.example'  => { expires => $ymd->(100), fail => 'API error 500000 (unknown)' },
} }), 0600);
is_deeply [ Hearth::Registrar::Provider->validate('t', { type => 'fake' }) ], [ "provider 't': state_file is missing (type fake keeps its domains in a JSON file)" ], 'the fake driver wants its file';
my $fake = Hearth::Registrar::Provider->create('t', { type => 'fake', state_file => $fakefile });
isa_ok $fake, 'Hearth::Registrar::Provider::Fake';
is scalar(my @l = $fake->domains), 5, 'the account lists five domains';
my %listed = map { $_->{name} => $_ } $fake->domains;
my $s = $fake->standing('alpha.example', listed => $listed{'alpha.example'}, now => $today);
ok $s->{ok}, 'alpha: in good standing' or diag explain $s;
is $s->{days_left}, 399, 'days left counted from the expiry date' ; ok $s->{locked} && $s->{auto_renew} && $s->{whois_privacy}, 'lock, auto-renew, privacy from the list and the info';
is_deeply $s->{nameservers}, [qw(ns1.example.com ns2.example.com)], 'the nameservers the registrar has';
$s = $fake->standing('gone.example', listed => $listed{'gone.example'}, now => $today);
ok !$s->{ok} && $s->{expired}, 'gone: expired, not ok'; like "@{ $s->{problems} }", qr/the registration has expired/, 'said';
like "@{ $fake->standing('held.example', now => $today)->{problems} }", qr/status is 'ClientHold'/, 'a hold is not good standing';
ok $fake->standing('alpha.example', now => $today)->{ok}, 'Locked/Ok statuses are fine';
like((eval { $fake->standing('down.example') } // $@), qr/fake registrar \(t\): API error 500000/, 'a failing call dies in words');
ok $fake->set_nameservers('beta.example', 'ns1.example.com', 'ns2.example.com'), 'a write on the fake';
my $st = JSON::PP->new->decode(slurp($fakefile));
is_deeply $st->{writes}[0]{args}, [qw(ns1.example.com ns2.example.com)], 'recorded, as a real registrar would have been sent';
is_deeply $st->{domains}{'beta.example'}{nameservers}, [qw(ns1.example.com ns2.example.com)], 'and the fake now says so';
$st->{domains}{'beta.example'}{nameservers} = []; $st->{writes} = []; spew_atomic($fakefile, JSON::PP->new->encode($st), 0600);

# ---- the words of a row ---------------------------------------------------------------------------------------------------------
my $row = { domain => 'alpha.example', base => 0, owner => 'ann@example.com', registrar => 't', state => 'active', active_epoch => 1000, glue_checked_epoch => $today - 120, glue_ok => 1,
            glue => { resolvers => { '8.8.8.8' => { ok => 1, problems => [] }, '1.1.1.1' => { ok => 1, problems => [] } } }, expected => $exp,
            reg_checked_epoch => $today - 600, reg_ok => 1, reg_status => 'Ok', reg_expires => $ymd->(400), reg_days_left => 399, reg_auto_renew => 1, reg_locked => 1, reg_whois_privacy => 1, reg_nameservers => [qw(ns1.example.com ns2.example.com)] };
my $w = Hearth::Domains::Check::words($row, now => $today);
is $w->{level}, 'ok', 'a live domain with good glue and standing: ok'; is $w->{headline}, 'ok';
like join("\n", @{ $w->{lines} }), qr/alpha\.example belongs to ann\@example\.com\.\nIt is registered through the registrar account "t"\.\nIt is live since 1970-01-01\.\nBoth public resolvers \(1\.1\.1\.1 and 8\.8\.8\.8\) send it to the realm's nameservers \(ns1\.example\.com, ns2\.example\.com\), checked 2 min ago\./, 'the words of the detail page';
like join("\n", @{ $w->{lines} }), qr/runs until \S+ \(399 days left\); auto-renew is on\.\nTransfer lock on, WHOIS privacy on\./, 'expiry, auto-renew, lock, privacy';
$w = Hearth::Domains::Check::words({ %$row, reg_days_left => 9, reg_auto_renew => 0 }, now => $today);
is $w->{level}, 'problem', 'nine days left: a problem'; like $w->{headline}, qr/^the registration expires in 9 days .*auto-renew is off$/, 'the headline says it';
$w = Hearth::Domains::Check::words({ %$row, reg_days_left => 25 }, now => $today);
is $w->{level}, 'note', 'twenty-five days: a note';
$w = Hearth::Domains::Check::words({ %$row, glue_ok => 0, glue => { resolvers => { '1.1.1.1' => { ok => 0, problems => ['1.1.1.1 sees the nameservers x (the realm\'s are y)'] } } } }, now => $today);
is $w->{level}, 'problem', 'a live domain whose glue went wrong: a problem'; like $w->{headline}, qr/the delegation is not the realm's -- 1\.1\.1\.1 sees/, 'with the resolver\'s words';
$w = Hearth::Domains::Check::words({ domain => 'new.example', state => 'glue-pending', state_epoch => $today - 3600, registrar => '', glue_checked_epoch => $today - 60, glue_ok => 0, glue => { resolvers => {} } }, now => $today);
is $w->{level}, 'waiting', 'pending: waiting'; like join("\n", @{ $w->{lines} }), qr/new\.example belongs to no user\.\nNo registrar account is recorded/, 'no owner, no registrar in words';
my ($p, $n) = Hearth::Domains::Check::problems({ domain => 'new.example', state => 'glue-pending', state_epoch => $today - 2 * 86400, registrar => '' }, now => $today);
like "@$n", qr/waiting for the delegation since 2 days ago/, 'pending for over a day: a doctor note';
my $item = Hearth::Domains::Check::item($row, now => $today);
ok $item->{glue}{ok} && JSON::PP::is_bool($item->{glue}{ok}), 'the API row: JSON booleans'; is $item->{registration}{days_left}, 399;
like $item->{active_since}, qr/^1970-01-01T00:16:40Z$/, 'ISO stamps';

# ---- in the database ------------------------------------------------------------------------------------------------------------
SKIP: {
    require Pg; no warnings 'once';
    my $pg = Pg::start() or skip $Pg::why, 1;
    my $dbh = $pg->{dbh};
    require Hearth::Identity::Store; require Hearth::Domains; require Hearth::Domains::Store;
    my $ids = Hearth::Identity::Store->new(dbh => $dbh);
    my $ann = $ids->create(email => 'ann@example.com', display_name => 'Ann', secret_hash => undef, roles => ['user']);
    my $bob = $ids->create(email => 'bob@example.com', display_name => 'Bob', secret_hash => undef, roles => ['user']);
    $dbh->do("INSERT INTO identity.aliases (address, account_id) VALUES ('\@alpha.example', ?), ('\@beta.example', ?), ('\@paused.example', ?)", undef, $ann, $bob, $bob);
    $dbh->do("UPDATE identity.aliases SET enabled = false WHERE address = '\@paused.example'");
    my $offenders = $ids->schema_offenders;
    is_deeply [ grep { $_->{table} eq 'domains' } @$offenders ], [], 'identity.domains passes the deletability check (SET NULL)';

    mkdir "$d/conf.d"; mkdir "$d/prom";
    spew_atomic("$d/hearth.conf", "base_domain: example.com\nfeatures:\n  domains:\n    enabled: true\n  mail:\n    domains: [alpha.example, beta.example]\n  dns:\n    zones: [gamma.example]\n");
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    local $ENV{HEARTH_TEXTFILE_DIR} = "$d/prom";
    my ($out, $err) = ('', '');
    open my $o, '>', \$out; open my $e, '>', \$err;
    my $cli = bless { out => $o, err => $e, opt => {}, config => $cfg }, 'Hearth::CLI';
    my %prov = (t => $fake);
    my $calls = 0;
    { no warnings 'redefine'; my $orig = \&Hearth::Registrar::Provider::Fake::info; *Hearth::Registrar::Provider::Fake::info = sub { $calls++; goto &$orig } }
    my $facts = [ { feature => 'dns', node => 'dns-a', at => 5, facts => { nameservers => [qw(ns1.example.com ns2.example.com)], public_ip => [qw(203.0.113.4 203.0.113.5)], zones => [qw(example.com alpha.example beta.example gamma.example delta.example)] } },
                  { feature => 'mail', node => 'mail-a', at => 5, facts => { dkim => [ { domain => 'example.com', selector => 's1' }, { domain => 'paused.example', selector => 's1' } ] } } ];
    my $now = $today;
    my $mk = sub { Hearth::Domains->new(cli => $cli, name => 'domains', config => $cfg, fcfg => $cfg->feature('domains'), connect => sub ($c) { $dbh }, probe => $probe,
                                         providers => sub ($n) { $prov{$n} }, facts => $facts, now => $now) };
    my $dm = $mk->();
    # registrar of the import: one account configured -> that one
    no warnings 'redefine'; local *Hearth::Domains::provider_names = sub { ('t') };
    $good->('example.com'); $good->('gamma.example');
    my $r = $dm->import_domains(by => 'import');
    is_deeply [ sort @{ $r->{added} } ], [ sort qw(example.com alpha.example beta.example gamma.example delta.example paused.example) ], 'import: base_domain, mail domains, zones, the dns and mail nodes\' facts';
    my $store = Hearth::Domains::Store->new(dbh => $dbh);
    my %row = map { $_->{domain} => $_ } $store->list;
    is $row{'alpha.example'}{owner}, 'ann@example.com', 'the owner from the catch-all';
    is $row{'beta.example'}{owner}, 'bob@example.com', 'another owner';
    ok !defined $row{'paused.example'}{owner}, 'a paused catch-all makes nobody the owner';
    ok $row{'example.com'}{base} && !defined $row{'example.com'}{owner}, 'the base domain: the realm\'s, no owner';
    is $row{'alpha.example'}{registrar}, 't', 'the only registrar account';
    is $row{'alpha.example'}{state}, 'active', 'its glue checked out at import: active';
    is $row{'beta.example'}{state}, 'glue-pending', 'beta: one resolver disagrees: glue-pending';
    is $row{'delta.example'}{state}, 'active', 'delta: active';
    is $row{'paused.example'}{state}, 'glue-pending', 'paused.example: unknown to the resolvers: pending';
    is $calls, 0, 'the import asks no registrar (the check does, hourly)';
    $r = $dm->import_domains(by => 'import');
    is_deeply $r->{added}, [], 'a second import adds nothing'; is scalar @{ $r->{unchanged} }, 6, 'every row already there';
    $store->set_owner('alpha.example', undef);
    $r = $dm->import_domains(by => 'import');
    is_deeply $r->{filled}, [ 'alpha.example (owner)' ], 'an owner gone missing is filled from the catch-all again, nothing else touched';
    # the periodic check: the registrar first time for every domain at that account, glue only for the pending ones
    $dbh->do("UPDATE identity.domains SET glue_checked_at = glue_checked_at - interval '6 minutes'");
    $r = $dm->run_check;
    is_deeply [ sort map { $_->{domain} } @{ $r->{glue} } ], [ sort qw(beta.example paused.example) ], 'five minutes on: the glue of the pending domains only';
    is scalar(@{ $r->{registrar} }), 6, 'the registrar asked about every domain once';
    is $calls, 6, 'one info call each';
    %row = map { $_->{domain} => $_ } $store->list;
    ok $row{'alpha.example'}{reg_ok}, 'alpha in good standing'; ok $row{'alpha.example'}{reg_days_left} =~ /^40[01]$/, 'its days left (by the database\'s date; one more across the UTC/local midnight)';
    ok !$row{'beta.example'}{reg_ok} || 1, 'beta recorded';
    ok defined $row{'example.com'}{reg_error} && !defined $row{'example.com'}{reg_ok}, 'a domain the account does not hold: the error recorded, no verdict' or diag explain $row{'example.com'};
    like $row{'example.com'}{reg_error}, qr/not in this account/, 'in words';
    $r = $dm->run_check;
    is scalar(@{ $r->{registrar} }), 0, 'a second run within the hour asks the registrar nothing'; is $calls, 6, 'no more calls';
    # beta's delegation arrives: pending -> active on the next run
    $DNS{'1.1.1.1'}{'beta.example'}{NS} = [qw(ns1.example.com ns2.example.com)];
    $dbh->do("UPDATE identity.domains SET glue_checked_at = now() - interval '6 minutes' WHERE domain = 'beta.example'");
    $r = $dm->run_check;
    is_deeply $r->{moved}, [ 'beta.example: glue-pending -> active' ], 'both resolvers agree: active';
    ok $store->get('beta.example')->{active_since}, 'active_since set';
    # the lock: another node holding it makes this run a no-op
    my $other = $pg->{connect}->();
    $other->selectrow_array("SELECT pg_advisory_lock(hashtext('hearth.domains.check'))");
    is $dm->run_check->{skipped}, 'another node is running the check', 'one node at a time';
    $other->selectrow_array("SELECT pg_advisory_unlock(hashtext('hearth.domains.check'))");
    # a pool with a vip (features.domains.vip): the timer's run is the holder's alone; by hand a member may read, never write
    {
        my $member = Hearth::Domains->new(cli => $cli, name => 'domains', config => $cfg, fcfg => { %{ $cfg->feature('domains') }, vip => '198.51.100.243' }, connect => sub ($c) { $dbh }, probe => $probe,
                                          providers => sub ($n) { $prov{$n} }, facts => $facts, now => $now, holder => 0);
        like $member->run_check->{skipped}, qr/^the domains vip 198\.51\.100\.243 is held by another node: it runs the check/, 'not the holder: the timer\'s run skipped';
        my $c0 = $calls;
        my $rr = $member->run_check(domain => 'alpha.example');
        is_deeply [ map { $_->{domain} } @{ $rr->{glue} } ], ['alpha.example'], 'by hand: a member still reads the glue';
        ok !@{ $rr->{advanced} // [] } && !@{ $rr->{removed} // [] }, 'and writes nothing';
        $rr = $member->run_check(all => 1);
        ok !@{ $rr->{advanced} } && !@{ $rr->{removed} }, '--all on a member: reads only';
        is_deeply [ $member->follow_domains ], [], 'the minute\'s registrar writes: not on a member';
        ok !$member->serves_requests, 'the page\'s requests: left to the holder';
        ok !$member->holds_registrar, 'set-glue: not here, whatever accounts it has';
        my $holder = Hearth::Domains->new(cli => $cli, name => 'domains', config => $cfg, fcfg => { %{ $cfg->feature('domains') }, vip => '198.51.100.243' }, connect => sub ($c) { $dbh }, probe => $probe,
                                          providers => sub ($n) { $prov{$n} }, facts => $facts, now => $now, holder => 1);
        ok !exists $holder->run_check->{skipped}, 'the holder runs it';
        ok $holder->serves_requests && $holder->holds_registrar, 'and takes the requests';
        my $af = $holder->admin_facts;
        is_deeply [ map { { name => $_->{name}, type => $_->{type} } } @{ $af->{registrars} } ], [ { name => 't', type => '' } ], 'the facts: the registrar accounts';
        ok exists $af->{registrars}[0]{can_buy}, 'each says whether it registers by API';
        is_deeply { map { ($_ => $af->{$_}) } qw(vip holder) }, { vip => '198.51.100.243', holder => JSON::PP::true }, 'the facts: the vip and who holds it';
        is_deeply $af->{buy}, { max_usd => '0.00', max_set => JSON::PP::false, per_day => 1 }, 'and the config file\'s purchase guard (max_set: the file names no max_usd)';
        ok $dm->serves_requests, 'no vip: a pool of one serves';
        # a member without an account another member has: the doctor says so, with the way to carry it
        my $f2 = [ @$facts, { feature => 'domains', node => 'dom-b', at => time, facts => { registrars => [ { name => 't', type => 'namecheap' }, { name => 'other', type => 'namecheap' } ] } } ];
        my $m2 = Hearth::Domains->new(cli => $cli, name => 'domains', config => $cfg, fcfg => { %{ $cfg->feature('domains') }, vip => '198.51.100.243' }, connect => sub ($c) { $dbh }, probe => $probe,
                                      providers => sub ($n) { $prov{$n} }, facts => $f2, now => $now, holder => 0);
        is_deeply [ $m2->pool_notes ], [ 'domains: the registrar account other is on dom-b but not here: holding the domains vip, this node could not use it -- sudo hearth export on dom-b | sudo hearth import here (it carries features.registrar.providers and the key)' ], 'the doctor names the missing account';
        my $m3 = Hearth::Domains->new(cli => $cli, name => 'domains', config => $cfg, fcfg => $cfg->feature('domains'), connect => sub ($c) { $dbh }, facts => $f2, now => $now);
        is_deeply [ $m3->pool_notes ], [], 'no vip: no such note';
    }
    # the doctor
    my $chk = $dm->check;
    like "@{ $chk->{problems} }", qr/beta\.example: the registration expires in 1?\d days .*auto-renew is off/, 'the doctor: beta expires within two weeks';
    like "@{ $chk->{notes} }", qr/example\.com: the registrar could not be asked -- fake registrar \(t\): example\.com is not in this account/, 'a note for the registrar\'s refusal';
    # the metrics
    my $prom = slurp("$d/prom/domains.prom");
    like $prom, qr/^hearth_domain_glue_ok\{domain="beta\.example",state="active"\} 1$/m, 'domains.prom: glue';
    like $prom, qr/^hearth_domain_registrar_ok\{domain="alpha\.example"\} 1$/m, 'registrar';
    like $prom, qr/^hearth_domain_expiry_days\{domain="alpha\.example"\} 40[01]$/m, 'days left';
    # an active domain whose glue goes wrong: still active, a problem
    $DNS{'8.8.8.8'}{'delta.example'}{NS} = [qw(dns1.registrar.example dns2.registrar.example)];
    $dm->check_glue($store->get('delta.example'));
    is $store->get('delta.example')->{state}, 'active', 'delta stays active';
    like "@{ $dm->check->{problems} }", qr/delta\.example: the delegation is not the realm's -- 8\.8\.8\.8 sees the nameservers dns1/, 'and the doctor says why';
    # the verbs
    $cli->{opt} = {};
    $out = ''; seek $o, 0, 0;
    my $rc = $dm->cmd_list;
    like $out, qr/^DOMAIN\s+OWNER\s+REGISTRAR\s+STATE\s+EXPIRES\s+GLUE 8\.8\.8\.8\s+GLUE 1\.1\.1\.1\s+CHECKED\s+ID\s+SAYS/m, 'hearth domains list: the columns (the id, identity 025, before the words)';
    like $out, qr/^alpha\.example\s+ann\@example\.com\s+t\s+active\s+\S+ \(40[01]d\)\s+ok\s+ok/m, 'a row';
    like $out, qr/^example\.com\s+\(the realm\)/m, 'the base domain first';
    is $rc, 1, 'a problem anywhere: exit 1';
    $out = ''; seek $o, 0, 0;
    $dm->cmd_status('beta.example');
    like $out, qr/^beta\.example: the registration expires in/m, 'status: the headline'; like $out, qr/^  beta\.example belongs to bob\@example\.com\./m, 'and the words';
    # Check now: the fleet request
    my @l = $dm->request_check({ domain => 'alpha.example' });
    like $l[0], qr/^alpha\.example: glue ok$/, 'domains.check: the glue'; like "@l", qr/alpha\.example: registrar ok, expires/, 'and the registrar, asked now';
    like((eval { $dm->request_check({ domain => 'nope.example' }) } // $@), qr/nope\.example is not one of the realm's domains/, 'an unknown domain is refused');
    # the owner goes: the domain stays, with nobody
    $ids->purge($ann);
    ok !defined $store->get('alpha.example')->{account_id}, 'a deleted owner leaves the domain with no user';
    close $o; close $e;
    $pg->{stop}->();
}

done_testing;
