# The realm's domains as a list that scales (docs/domains.md "The list: search, filters, sorting, CSV"), the purchase guard
# as realm settings, and Buy a domain on the admin page:
#   - Hearth::Domains::Query: the search, every filter, the sort both ways, paging, the CSV (RFC 4180, the formula guard);
#   - the API's domains-list: no parameter = the answer as before; q/registrar/level/expires_within_days/glue/sort/limit/
#     offset add up, total counts every match, format=csv; refusals in words;
#   - the purchase guard: identity.settings over the config file (Hearth::Domains::Buy::settings), set_realm audited, the
#     API's domains-buy-settings / set-domains-buy-settings, `hearth domains buy-settings`, the admin page's Settings;
#   - the admin page's Domains: the filters, sortable headers, the pager, the fragment the search box repaints, the CSV
#     download (every match, not one page), the Buy box (off in a sentence, a dry run queued, its words, the second step with
#     the domain typed again, the order queued) and the fleet request's last line the second step reads (the fake driver).
# On a throwaway PostgreSQL; no registrar but the fake one, no network.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Hearth::Util qw(spew_atomic slurp);

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
require Pg; no warnings "once";
my $pg = Pg::start(modules => [qw(identity fleet)]) or plan skip_all => $Pg::why;
$ENV{MOJO_REVERSE_PROXY} = 1; $ENV{MOJO_LOG_LEVEL} = $ENV{DBG} ? 'error' : 'fatal';
require Hearth::Identity::Store; require Hearth::Domains::Store; require Hearth::Fleet::Requests; require Hearth::Domains::Query; require Hearth::Domains::Buy; require Hearth::Registrar::Provider;
sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }
my $dbh = $pg->{dbh};
my $ids = Hearth::Identity::Store->new(dbh => $dbh);
my $ann = $ids->create(email => 'ann@example.com', display_name => 'Ann', secret_hash => undef, roles => [qw(user admin)]);
my $bob = $ids->create(email => 'bob@example.com', display_name => 'Bob', secret_hash => undef, roles => ['user']);
# Ann's authenticator app (a changed purchase guard asks for a fresh code: Hearth::Identity::StepUp); her recovery codes
# stand in for the codes here -- each good once, no clock to wait on
$ids->{key} = 'k' x 32;
my @RC = @{ $ids->enrol_totp($ann)->{recovery_codes} };
{ require Hearth::Identity::TOTP; my ($sec) = $ids->pending_totp($ann); $ids->confirm_totp($ann, Hearth::Identity::TOTP::code($sec, time - 90), time => time - 90) or die "the test's factor was not confirmed\n" }
my $st = Hearth::Domains::Store->new(dbh => $dbh);
$st->add(domain => 'example.com', base => 1, state => 'active', added_by => 'import', serves => [qw(mail dns)]);
# 300 domains: every third Bob's, every fifth at registrar pb, the rest at main; glue ok on the even ones; expiries spread out
for my $i (1 .. 300) {
    my $d = sprintf 'site%03d.example', $i;
    $st->add(domain => $d, registrar => ($i % 5 ? 'main' : 'pb'), account_id => ($i % 3 ? undef : $bob), state => ($i % 7 ? 'active' : 'glue-pending'), added_by => 'import', serves => [qw(mail dns)]);
    my $ok = $i % 2 ? 0 : 1;
    $st->save_glue($d, ok => $ok, glue => { resolvers => { map { ($_ => { ok => $ok, ns => [], a => {}, at => time - $i * 60 }) } qw(8.8.8.8 1.1.1.1) } }, expected => {});
    $dbh->do("UPDATE identity.domains SET glue_checked_at = now() - make_interval(mins => ?) WHERE domain = ?", undef, $i, $d);
    $dbh->do("UPDATE identity.domains SET reg_checked_at = now(), reg_ok = true, reg_expires = current_date + ?::int, reg_auto_renew = ?, reg_locked = true WHERE domain = ?", undef, $i, ($i % 2 ? 1 : 0), $d);
}
$st->add(domain => 'TestOnly.example', state => 'added', added_by => 'test', no_registrar => 1);
$st->add(domain => 'gone.example', registrar => 'main', state => 'active', added_by => 'import');
$st->start_removal('gone.example', { by => 'ann@example.com', at => '2026-12-29T10:00:00Z' }); $st->set_keep_until('gone.example', 14);
my $RQ = Hearth::Fleet::Requests->new(dbh => $dbh);
$RQ->set_facts(feature => 'dns', node => 'dns-a', facts => { nameservers => [qw(ns1.example.com ns2.example.com)], public_ip => [qw(203.0.113.4 203.0.113.5)], zones => ['example.com'] });

# ---- Hearth::Domains::Query -----------------------------------------------------------------------------------------------
{
    my ($q, @bad) = Hearth::Domains::Query::parse({ q => ' SITE01 ', sort => '-expires', level => 'nope', glue => 'not', expires_within_days => 'x', limit => 0 }, api => 1);
    is $q->{q}, 'site01', 'q: trimmed, lower case'; is $q->{sort}, 'expires'; ok $q->{desc}, '-expires: descending'; is $q->{glue}, 'bad', 'glue not = bad';
    is scalar(@bad), 3, 'three refusals (level, expires_within_days, limit)'; like "@bad", qr/level is one of: ok, note, waiting, problem, unknown, removed/;
    ($q) = Hearth::Domains::Query::parse({ per => 77, page => -1 });
    is $q->{per}, 50, 'a page size not offered: 50'; is $q->{page}, 1, 'a bad page: 1'; is $q->{limit}, 50; is $q->{offset}, 0;
    my @rows = grep { $_->{state} ne 'removing' } $st->list;
    my $r = Hearth::Domains::Query::run(\@rows, (Hearth::Domains::Query::parse({}, api => 1))[0]);
    is $r->{total}, 302, 'no query: every row'; is $r->{rows}[0]{domain}, 'example.com', 'the realm first'; is $r->{rows}[1]{domain}, 'site001.example', 'then by name';
    $r = Hearth::Domains::Query::run(\@rows, (Hearth::Domains::Query::parse({ q => 'site01' }, api => 1))[0]);
    is $r->{total}, 10, 'q: a part of the name (site010..site019)';
    $r = Hearth::Domains::Query::run(\@rows, (Hearth::Domains::Query::parse({ registrar => 'PB' }, api => 1))[0]);
    is $r->{total}, 60, 'registrar, any case';
    $r = Hearth::Domains::Query::run(\@rows, (Hearth::Domains::Query::parse({ registrar => 'none' }, api => 1))[0]);
    is_deeply [ map { $_->{domain} } @{ $r->{all} } ], [qw(example.com testonly.example)], 'registrar none: the TEST one and the one with none recorded';
    $r = Hearth::Domains::Query::run(\@rows, { owner => 'none' });
    is $r->{total}, 201, 'owner none: no user, the base domain not counted (200 sites + the TEST one)';
    $r = Hearth::Domains::Query::run(\@rows, { owner => 'bob@example.com' });
    is $r->{total}, 100, 'owner by address';
    $r = Hearth::Domains::Query::run(\@rows, { expires_within_days => 10 });
    is $r->{total}, 10, 'expires within 10 days';
    $r = Hearth::Domains::Query::run(\@rows, { glue => 'ok', registrar => 'main' });
    is $r->{total}, 120, 'filters add up (even and not a multiple of 5)';
    $r = Hearth::Domains::Query::run(\@rows, { level => 'waiting' });
    ok $r->{total} > 30 && !(grep { $_->{w}{level} ne 'waiting' } @{ $r->{all} }), 'level waiting: only those';
    ok((grep { $_->{domain} eq 'testonly.example' } @{ $r->{all} }), 'the added TEST one among them');
    $r = Hearth::Domains::Query::run(\@rows, { sort => 'expires', desc => 1, limit => 3, offset => 0 });
    is_deeply [ map { $_->{domain} } @{ $r->{rows} } ], [qw(site300.example site299.example site298.example)], 'sort -expires, limit 3';
    is $r->{all}[-1]{domain}, 'testonly.example', 'a row without the value is last either way';
    $r = Hearth::Domains::Query::run(\@rows, { sort => 'expires', limit => 2, offset => 1 });
    is_deeply [ map { $_->{domain} } @{ $r->{rows} } ], [qw(site002.example site003.example)], 'offset';
    $r = Hearth::Domains::Query::run(\@rows, { sort => 'checked' });
    is $r->{all}[0]{domain}, 'site300.example', 'checked: the oldest check first';
    $r = Hearth::Domains::Query::run(\@rows, { sort => 'owner' });
    is $r->{all}[0]{domain}, 'example.com', 'owner: the realm first'; is $r->{all}[1]{owner}, 'bob@example.com', 'then the owners'; is $r->{all}[-1]{owner}, undef, 'no user last';
    # the CSV
    is Hearth::Domains::Query::cell('=SUM(A1)'), "'=SUM(A1)", 'formula guard: ='; is Hearth::Domains::Query::cell('+1'), "'+1", '+'; is Hearth::Domains::Query::cell('-1'), "'-1", '-';
    is Hearth::Domains::Query::cell('@x'), "'\@x", '@'; is Hearth::Domains::Query::cell("a,b"), '"a,b"', 'comma quoted'; is Hearth::Domains::Query::cell('say "hi"'), '"say ""hi"""', 'quotes doubled';
    is Hearth::Domains::Query::cell("=a,\"b\""), qq{"'=a,""b"""}, 'both'; is Hearth::Domains::Query::cell("two\nlines"), qq{"two\nlines"}, 'a line break quoted';
    my $csv = Hearth::Domains::Query::csv([ grep { $_->{domain} eq 'site002.example' } @rows ], resolvers => [qw(8.8.8.8 1.1.1.1)]);
    my @l = split /\r\n/, $csv;
    is $l[0], 'domain,owner,registrar,state,state_since,expires,days_left,glue_8.8.8.8,glue_1.1.1.1,auto_renew,locked,whois_privacy,level,headline,uuid', 'the header (uuid, identity 025, last)';
    like $l[1], qr/^site002\.example,,main,active,\d{4}-\d\d-\d\dT[\d:]+Z,\d{4}-\d\d-\d\d,2,ok,ok,no,yes,,problem,"the registration expires in 2 days/, 'a row';
    like $csv, qr/\r\n\z/, 'CRLF line ends';
}

# ---- the purchase guard: the realm's settings over the config file ----------------------------------------------------------
{
    my $cfg = { features => { domains => { buy => { max_usd => 20, per_day => 2 } } } };
    my $s = Hearth::Domains::Buy::settings($cfg, $dbh);
    is $s->{max_cents}, 2000, 'the config file when the realm has none'; is $s->{from}{max_usd}, 'config';
    like exception(sub { Hearth::Domains::Buy::parse_max_usd('lots') }), qr/the ceiling is dollars, 0 to 100000/, 'a bad ceiling';
    like exception(sub { Hearth::Domains::Buy::parse_per_day('1001') }), qr/0 to 1000/, 'a bad count';
    my @aud;
    my $v = Hearth::Domains::Buy::set_realm($dbh, $cfg, max_usd => '12.5', by => { account_id => $ann, email => 'ann@example.com' }, via => 'test', audit => sub ($id, $e, $d) { push @aud, [ $id, $e, $d ] });
    is $v->{max_usd}, '12.50', 'set'; is $v->{from}{max_usd}, 'realm'; is $v->{from}{per_day}, 'config', 'per_day left as it was'; is $v->{per_day}, 2;
    is_deeply [ map { $_->[2]{name} } @aud ], ['domains_buy_max_usd'], 'one change, one audit'; is $aud[0][2]{from}, '20.00'; is $aud[0][2]{to}, '12.50';
    $s = Hearth::Domains::Buy::settings($cfg, $dbh);
    is $s->{max_cents}, 1250, 'the realm\'s setting first';
    Hearth::Domains::Buy::set_realm($dbh, $cfg, max_usd => 0, per_day => 'default');
    $s = Hearth::Domains::Buy::settings($cfg, $dbh);
    is $s->{max_cents}, 0, 'the realm turns buying off even where the config allows it'; is $s->{per_day}, 2, 'per_day: the config file\'s again';
    Hearth::Domains::Buy::set_realm($dbh, $cfg, max_usd => 'default');
    is Hearth::Domains::Buy::settings($cfg, $dbh)->{max_cents}, 2000, 'default: the config file\'s';
    # the guard itself reads them: a realm per_day of 0 stops an order before anything is asked
    Hearth::Domains::Buy::set_realm($dbh, $cfg, per_day => 0);
    like exception(sub { Hearth::Domains::Buy::buy({ dbh => $dbh, provider => Hearth::Registrar::Provider->create('t', { type => 'fake', state_file => '/nonexistent' }), registrar => 't', cfg => $cfg }, 'x.example', confirm => 'x.example', cost => '1') }),
         qr/--quote is the quote id the dry run gave/, 'an order names its quote';
    my $xq = $dbh->selectrow_array(q{INSERT INTO identity.domain_quotes (domain, registrar, cost_cents) VALUES ('x.example', 't', 100) RETURNING quote_id::text});
    like exception(sub { Hearth::Domains::Buy::buy({ dbh => $dbh, provider => Hearth::Registrar::Provider->create('t', { type => 'fake', state_file => '/nonexistent' }), registrar => 't', cfg => $cfg }, 'x.example', confirm => 'x.example', cost => '1', quote => $xq) }),
         qr/0 orders in the last 24 hours already \(the realm's setting is 0\)/, 'the realm\'s per_day is the guard\'s';
    Hearth::Domains::Buy::set_realm($dbh, $cfg, per_day => 'default');
    is_deeply Hearth::Domains::Buy::config_from_facts([ { feature => 'domains', facts => { buy => { max_usd => '7.00', per_day => 3 } } } ]), { max_cents => 700, per_day => 3 }, 'the config file as the domains nodes report it';
    is_deeply [ Hearth::Domains::Buy::buy_registrars([ { feature => 'domains', facts => { registrars => [ { name => 'nc', type => 'namecheap', can_buy => JSON::PP::false }, { name => 'pb', type => 'porkbun', can_buy => JSON::PP::true }, { name => 'old', type => 'fake' } ] } } ]) ], [qw(old pb)], 'the accounts that buy';
    my $QID = '0b7e8c2a-4f61-4d0e-8a3b-2c9d1e5f7a60';
    my $a = Hearth::Domains::Buy::request_args(domain => 'New.Example.', confirm => 'new.example', cost => '$9.7', quote => uc $QID, registrar => 'pb', by => 'ann@example.com', now => 5);
    is_deeply $a, { domain => 'new.example', years => 1, asked_by => 'ann@example.com', asked_at => 5, registrar => 'pb', confirm => 'new.example', cost => '9.70', quote => $QID }, 'the request\'s arguments';
    like exception(sub { Hearth::Domains::Buy::request_args(domain => 'new.example', confirm => 'other.example', cost => '1', quote => $QID) }), qr/type the domain's name, new\.example/, 'confirm must be the name';
    like exception(sub { Hearth::Domains::Buy::request_args(domain => 'new.example', confirm => 'new.example', cost => '1') }), qr/confirm, cost and quote_id go together/, 'an order names the dry run\'s quote';
    like exception(sub { Hearth::Domains::Buy::request_args(domain => 'new.example', confirm => 'new.example', cost => '1', quote => 'q-1') }), qr/quote_id is the id the dry run gave/, 'a quote is a uuid';
    is_deeply Hearth::Domains::Buy::ready_line("x: a dry run\nready to buy: cheap.example for \$9.73 at t"), { domain => 'cheap.example', price => '9.73', registrar => 't', quote_id => undef }, 'the dry run\'s last line, read back (a node before identity 025: no quote)';
    is_deeply Hearth::Domains::Buy::ready_line("x: a dry run\nready to buy: cheap.example for \$9.73 at t (quote $QID)"), { domain => 'cheap.example', price => '9.73', registrar => 't', quote_id => $QID }, 'and with its quote';
    is Hearth::Domains::Buy::ready_line("x\ncannot be bought: premium"), undef, 'no such line: no second step';
}

# ---- the fleet request's dry run ends with the line the page reads (the fake driver) -----------------------------------------
{
    require Hearth::Domains; require Hearth::CLI; require Hearth::Config; require Hearth::Registrar::Provider::Fake;
    my $d = tempdir(CLEANUP => 1);
    spew_atomic("$d/fake.json", JSON::PP->new->encode({ domains => {}, available => { 'cheap.example' => { price => '9.73' }, 'gold.example' => { price => '900.00', premium => JSON::PP::true } } }), 0640);
    my $fake = Hearth::Registrar::Provider->create('t', { type => 'fake', state_file => "$d/fake.json" });
    spew_atomic("$d/hearth.conf", "base_domain: example.com\nfeatures:\n  domains:\n    enabled: true\n    buy:\n      max_usd: 20\n      per_day: 9\n");
    my $hc = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my ($out, $err) = ('', '');
    open my $oh, '>', \$out; open my $eh, '>', \$err;
    my $cli = bless { out => $oh, err => $eh, opt => {}, config => $hc }, 'Hearth::CLI';
    my $dm = Hearth::Domains->new(cli => $cli, name => 'domains', config => $hc, fcfg => $hc->feature('domains'), connect => sub ($c) { $dbh }, providers => sub ($n) { $n eq 't' ? $fake : undef }, holder => 1);
    $dm->{provider_names} = ['t'];
    my @l = $dm->request_buy({ domain => 'cheap.example', asked_by => 'ann@example.com' });
    like $l[-1], qr/^ready to buy: cheap\.example for \$9\.73 at t \(quote ([0-9a-f-]{36})\)$/, 'nothing in the way: the last line says the price and the quote';
    my ($lq) = $l[-1] =~ /quote (\S+)\)/;
    my $qr = Hearth::Domains::Buy::quote_row($dbh, $lq);
    ok $qr && $qr->{domain} eq 'cheap.example' && $qr->{registrar} eq 't' && $qr->{cost_cents} == 973 && !$qr->{used} && !$qr->{expired}, 'the quote: this domain, this account, this price, unused, in its time';
    @l = $dm->request_buy({ domain => 'gold.example', asked_by => 'ann@example.com' });
    unlike "@l", qr/ready to buy/, 'a premium name: no such line';
    ok $dm->provider_can_buy('t'), 'the fake registers by API';
    # hearth domains buy-settings: the realm's numbers from the terminal
    is $dm->cmd_buy_settings('--max-usd', '15', '--per-day', '4'), 0, 'buy-settings set';
    like $out, qr/buying is on: at most \$15\.00 an order \(the realm's setting\); at most 4 orders in any 24 hours \(the realm's setting\)/, 'said';
    like $out, qr/the config file here: max_usd 20\.00, per_day 9/, 'and the config file beside it';
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'settings.changed' AND details->>'name' LIKE 'domains_buy_%' AND details->>'via' = 'cli'}), 2, 'both audited';
    like exception(sub { $dm->cmd_buy_settings('--max-usd', 'x') }), qr/the ceiling is dollars/, 'a bad value: refused';
    $dm->cmd_buy_settings('--max-usd', 'default', '--per-day', 'default');
    close $oh; close $eh;
}

# ---- the API ---------------------------------------------------------------------------------------------------------------
{
    require Hearth::API::App;
    my $t = Test::Mojo->new('Hearth::API::App');
    my $app = $t->app;
    $app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {} } });
    $app->identity($ids);
    $app->store_for('domains', 'Hearth::Domains::Store', $st);
    $app->store_for('requests', 'Hearth::Fleet::Requests', $RQ);
    my %tok = (admin => 'a' x 48, bob => 'b' x 48);
    no warnings 'redefine';
    local *Hearth::Identity::Store::api_token_resolve = sub ($self, $raw) {
        my %t = ($tok{admin} => [ $ann, 'admin', 'admin' ], $tok{bob} => [ $bob, 'session', 'write' ]);
        my $x = $t{ $raw // '' } or return undef;
        my $email = $x->[0] == $ann ? 'ann@example.com' : 'bob@example.com';
        return { account_id => $x->[0], email => $email, display_name => 'X', status => 'active', roles => [ $x->[0] == $ann ? qw(admin user) : 'user' ], kind => $x->[1], scope => $x->[2], session_id => undef, expires_at => '2099-01-01 00:00:00+00' };
    };
    my $H = { Authorization => "Bearer $tok{admin}" };
    $t->get_ok('/api/v1/admin/managed-domains' => $H)->status_is(200)->json_is('/total', 303)->json_is('/items/0/domain', 'example.com')->json_is('/items/1/domain', 'gone.example')
      ->json_is('/counts/active', 259)->json_hasnt('/limit')->json_hasnt('/offset');
    is scalar(@{ $t->tx->res->json->{items} }), 303, 'no parameter: every row, as before (the removed one among them)';
    is_deeply [ sort keys %{ $t->tx->res->json } ], [qw(counts items total)], 'and only the keys it always had';
    $t->get_ok('/api/v1/admin/managed-domains?q=SITE2&sort=-domain&limit=5&offset=5' => $H)->status_is(200)->json_is('/total', 100)->json_is('/limit', 5)->json_is('/offset', 5)
      ->json_is('/items/0/domain', 'site294.example')->json_is('/counts/active', 86);
    is scalar(@{ $t->tx->res->json->{items} }), 5, 'one page';
    $t->get_ok('/api/v1/admin/managed-domains?registrar=pb&glue=bad&expires_within_days=30' => $H)->status_is(200)->json_is('/total', 3, 'site005, site015, site025');
    $t->get_ok('/api/v1/admin/managed-domains?owner=none&level=waiting' => $H)->status_is(200);
    ok !(grep { defined $_->{owner} } @{ $t->tx->res->json->{items} }), 'owner none and a level';
    $t->get_ok('/api/v1/admin/managed-domains?owner=bob@example.com&state=glue-pending' => $H)->status_is(200)->json_is('/total', 14);
    $t->get_ok('/api/v1/admin/managed-domains?owner=nobody@example.com' => $H)->status_is(404, 'an unknown owner: 404 as before');
    $t->get_ok('/api/v1/admin/managed-domains?sort=size&level=great' => $H)->status_is(400)->json_like('/error', qr/level is one of: .*; sort is one of: domain, owner, registrar, state, expires, checked/);
    $t->get_ok('/api/v1/admin/managed-domains?format=xml' => $H)->status_is(400)->json_like('/error', qr/format is json or csv/);
    $t->get_ok('/api/v1/admin/managed-domains?format=csv&q=site00&sort=-domain' => $H)->status_is(200)->content_type_like(qr{^text/csv})
      ->header_like('Content-Disposition' => qr/attachment; filename="domains-example\.com\.csv"/);
    my @l = split /\r\n/, $t->tx->res->body;
    is scalar(@l), 10, 'a header and nine rows'; like $l[1], qr/^site009\.example,bob\@example\.com,main,/, 'sorted, the owner';
    $t->get_ok('/api/v1/admin/managed-domains?q=site' => { Authorization => "Bearer $tok{bob}" })->status_is(403, 'a plain account: refused');
    # the purchase guard over the API
    $t->get_ok('/api/v1/admin/settings/domains-buy' => $H)->status_is(200)->json_is('/max_usd', '0.00')->json_is('/on', Mojo::JSON->false)->json_is('/from/max_usd', 'config')->json_is('/stored', Mojo::JSON->true);
    $RQ->set_facts(feature => 'domains', node => 'ops-a', facts => { registrars => [ { name => 'pb', type => 'porkbun', can_buy => JSON::PP::true } ], buy => { max_usd => '5.00', per_day => 1 } });
    $t->get_ok('/api/v1/admin/settings/domains-buy' => $H)->status_is(200)->json_is('/max_usd', '5.00')->json_is('/config/max_usd', '5.00', 'the domains nodes\' config file, from their facts');
    $t->put_ok('/api/v1/admin/settings/domains-buy' => $H => json => { max_usd => '25', per_day => 2, code => shift @RC })->status_is(200)->json_is('/max_usd', '25.00')->json_is('/per_day', 2)
      ->json_is('/from/max_usd', 'realm')->json_is('/on', Mojo::JSON->true)->json_like('/said', qr/Buying is on: at most \$25\.00 an order, 2 orders in any 24 hours/);
    $t->put_ok('/api/v1/admin/settings/domains-buy' => $H => json => {})->status_is(400);
    $t->put_ok('/api/v1/admin/settings/domains-buy' => $H => json => { per_day => -1 })->status_is(400)->json_like('/error', qr/0 to 1000/);
    $t->put_ok('/api/v1/admin/settings/domains-buy' => $H => json => { per_day => 3 })->status_is(400)->json_like('/error', qr/needs a fresh second-factor code: a code is required/)->json_is('/reason', 'missing');
    $t->put_ok('/api/v1/admin/settings/domains-buy' => $H => json => { per_day => 'default', recovery_code => shift @RC })->status_is(200)->json_is('/per_day', 1)->json_is('/from/per_day', 'config');
    $t->put_ok('/api/v1/admin/settings/domains-buy' => { Authorization => "Bearer $tok{bob}" } => json => { max_usd => 1 })->status_is(403);
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'settings.changed' AND details->>'via' = 'api'}), 3, 'audited through the API';
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'step_up.confirmed' AND details->>'purpose' = 'domains.buy-settings' AND details->>'via' = 'api'}), 2, 'each change\'s fresh code audited with its purpose';
    require Hearth::API::CLI; require Hearth::API::Abilities;
    my %idx = map { $_->{id} => $_ } Hearth::API::Abilities::all();
    like Hearth::API::CLI::usage($idx{'domains-list'}), qr/^hearth-cli admin domains ls .*\[--q <value>\].*\[--expires-within-days <value>\].*\[--sort <value>\].*\[--limit <value>\].*\[--format <value>\]/, 'hearth-cli admin domains ls takes them';
    like Hearth::API::CLI::usage($idx{'set-domains-buy-settings'}), qr/^hearth-cli admin domains buy-settings set \[--max-usd <value>\] \[--per-day <value>\]/, 'admin domains buy-settings set';
    is Hearth::API::CLI::usage($idx{'domains-buy-settings'}), 'hearth-cli admin domains buy-settings show', 'admin domains buy-settings show';
}

# ---- the admin page --------------------------------------------------------------------------------------------------------
{
    require Hearth::Login::App;
    my $t = Test::Mojo->new('Hearth::Login::App');
    my $app = $t->app;
    $app->hearth({ base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false } } });
    $app->store($ids);
    $app->requests($RQ);
    $ids->create_session(session_id => 'S' x 40, account_id => $ann, client => '203.0.113.9');
    my $ck = { Cookie => 'hearth_session=' . ('S' x 40) };
    my $P = { %$ck, Origin => 'https://login.example.com' };
    $t->get_ok('/admin/domains' => $ck)->status_is(200)->element_exists('form.filters[data-live="#domains-results"] input[type=search][name=q]', 'the search box')
      ->element_exists('select[name=state]')->element_exists('select[name=level] option[value=problem]')->element_exists('select[name=registrar] option[value=pb]', 'the registrars of the rows')
      ->element_exists('select[name=glue] option[value=bad]')->element_exists('input[name=owner][data-suggest]')->element_exists('input[name=expires][type=number]')->element_exists('select[name=per] option[value="250"]')
      ->content_like(qr/302 domains/, 'the count (the removed one in its own list)')->content_like(qr/showing 1 to 50/)
      ->element_exists('th.sortable a[href="/admin/domains?sort=domain"]', 'a header sorts')->element_exists('nav.pager a[rel=next][href="/admin/domains?page=2"]', 'the pager')
      ->element_exists('a[href="/admin/domains/csv"][download]', 'Download CSV')->element_exists('section#removed', 'the removed list')->content_like(qr/gone\.example/);
    my $dom = $t->tx->res->dom;
    is $dom->find('#domains tbody tr')->size, 50, 'one page of 50';
    $t->get_ok('/admin/domains?q=site&sort=-expires&per=100&page=3' => $ck)->status_is(200)->content_like(qr/300 domains/)->content_like(qr/showing 201 to 300/)
      ->element_exists('th.sortable[aria-sort=descending] a[href="/admin/domains?per=100&q=site&sort=expires"]', 'sorted descending; the header turns it around, back to page 1')
      ->element_exists('nav.pager a[rel=prev][href="/admin/domains?page=2&per=100&q=site&sort=-expires"]', 'the pager keeps the query')
      ->element_exists('input[type=hidden][name=sort][value="-expires"]', 'the form keeps the sort');
    is $t->tx->res->dom->find('#domains tbody tr')->size, 100, 'the last page';
    is $t->tx->res->dom->find('#domains tbody tr td a strong')->last->text, 'site001.example', 'the lowest expiry last';
    $t->get_ok('/admin/domains?q=site&page=99' => $ck)->status_is(200)->content_like(qr/showing 251 to 300/, 'past the end: the last page');
    $t->get_ok('/admin/domains?q=zzz' => $ck)->status_is(200)->content_like(qr/No domain matches &quot;zzz&quot; with these filters/);
    $t->get_ok('/admin/domains?level=oops' => $ck)->status_is(200)->content_like(qr/Left out of the filter: level is one of/);
    $t->get_ok('/admin/domains?registrar=pb&fragment=1' => $ck)->status_is(200)->element_exists('#domains-results')->element_exists_not('nav.sidenav', 'the fragment alone')->content_like(qr/60 domains/);
    $t->get_ok('/admin/domains/csv?registrar=pb&sort=-domain' => $ck)->status_is(200)->content_type_like(qr{^text/csv})->header_like('Content-Disposition' => qr/attachment; filename="domains-example\.com-\d{8}\.csv"/);
    my @l = split /\r\n/, $t->tx->res->body;
    is scalar(@l), 61, 'every match, not one page'; like $l[1], qr/^site300\.example,bob\@example\.com,pb,/, 'in the sort asked for';
    # the Buy box: on (the realm's ceiling) with a registrar that buys
    $dbh->do(q{DELETE FROM identity.settings WHERE name LIKE 'domains_buy_%'});
    $RQ->set_facts(feature => 'domains', node => 'ops-a', facts => { registrars => [ { name => 'pb', type => 'porkbun', can_buy => JSON::PP::true }, { name => 'main', type => 'namecheap', can_buy => JSON::PP::false } ], buy => { max_usd => '0.00', max_set => JSON::PP::true, per_day => 1 } });
    $t->get_ok('/admin/domains' => $ck)->status_is(200)->content_like(qr/Buying is off: set features\.domains\.buy\.max_usd/, 'off: the sentence')->element_exists_not('form[action="/admin/domains/buy"]');
    $t->post_ok('/admin/domains/buy' => $P => form => { domain => 'new.example' })->status_is(400)->content_like(qr/Buying is off/);
    # Settings -> Buying domains
    $t->get_ok('/admin/settings' => $ck)->status_is(200)->element_exists('section#domains-buy form[action="/admin/settings/domains-buy"] input[name=max_usd]')->content_like(qr/buying is off/);
    $t->post_ok('/admin/settings/domains-buy' => $P => form => { max_usd => 'lots', per_day => 1 })->status_is(400)->content_like(qr/The ceiling is dollars/);
    $t->post_ok('/admin/settings/domains-buy' => $P => form => { max_usd => '30', per_day => '1' })->status_is(400)->content_like(qr/needs a fresh code: A code is required/, 'no code: refused');
    $t->post_ok('/admin/settings/domains-buy' => $P => form => { max_usd => '30', per_day => '1', code => '000000' })->status_is(403)->content_like(qr/needs a fresh code: That code is not right/, 'a wrong code: refused');
    $t->post_ok('/admin/settings/domains-buy' => $P => form => { max_usd => '30', per_day => '1', code => shift @RC })->status_is(302)->header_is(Location => '/admin/settings#domains-buy');
    my $v = Hearth::Domains::Buy::settings_view($dbh, {}, config => { max_cents => 0, per_day => 1 });
    is $v->{max_usd}, '30.00', 'the ceiling set'; is $v->{from}{per_day}, 'config', 'per_day left at the config file\'s number stays the config file\'s';
    $t->get_ok('/admin/settings' => $ck)->content_like(qr/at most \$30\.00 an order/)->content_like(qr/Buying domains is on/)->element_exists('form[action="/admin/settings/domains-buy"] input[name=default][value=both]');
    $t->post_ok('/admin/settings/domains-buy' => $ck => form => { max_usd => '1' })->status_is(403, 'a post from elsewhere is refused');
    $t->get_ok('/admin/activity' => $ck)->content_like(qr/the ceiling of one domain purchase set to \$30\.00/, 'in the activity, in words');
    # the dry run
    $t->get_ok('/admin/domains' => $ck)->status_is(200)->element_exists('form[action="/admin/domains/buy"] input[name=domain]')->element_exists('form[action="/admin/domains/buy"] input[type=hidden][name=registrar][value=pb]', 'the one account that buys')
      ->content_like(qr/At most <strong>\$30\.00<\/strong> an order/);
    $t->post_ok('/admin/domains/buy' => $P => form => { domain => 'bad name', registrar => 'pb' })->status_is(400)->content_like(qr/is not a domain name/);
    $t->post_ok('/admin/domains/buy' => $P => form => { domain => 'New.Example', registrar => 'pb' })->status_is(302)->header_like(Location => qr{^/admin/domains/buy\?request=(\d+)$});
    my ($rid) = $t->tx->res->headers->location =~ /(\d+)$/;
    my $q = $RQ->get($rid);
    is $q->{kind}, 'domains.buy', 'queued'; is $q->{args}{domain}, 'new.example'; ok !exists $q->{args}{confirm}, 'a dry run'; is $q->{args}{registrar}, 'pb';
    $t->get_ok("/admin/domains/buy?request=$rid" => $ck)->status_is(200)->content_like(qr/A dry run of buying new\.example is queued/)->element_exists(qq{#buy-status[data-src="/admin/domains/buy?request=$rid&fragment=1"][data-every="5"]}, 'repaints while it waits')
      ->element_exists_not('form[action="/admin/domains/buy"]', 'no second step yet');
    # the node answers (as request_buy would)
    my $c = $RQ->claim(node => 'ops-a', kinds => ['domains.buy']);
    $RQ->finish($c->{request_id}, ok => 1, result => "new.example: a dry run -- nothing bought\nnew.example at the registrar account pb: available, \$9.73 for 1 year.\nThe registrar's dry run: nothing bought; the account's credit: \$50.00.\nready to buy: new.example for \$9.73 at pb (quote 0b7e8c2a-4f61-4d0e-8a3b-2c9d1e5f7a60)");
    $t->get_ok("/admin/domains/buy?request=$rid&fragment=1" => $ck)->status_is(200)->element_exists_not('#buy-status[data-every]', 'done: no more repaint')
      ->content_like(qr/available, \$9\.73 for 1 year/)->content_like(qr/the account&#39;s credit: \$50\.00/)->content_unlike(qr/ready to buy:/, 'the machine line is not shown')
      ->element_exists('form[action="/admin/domains/buy"] input[type=hidden][name=cost][value="9.73"]')->element_exists('form[action="/admin/domains/buy"] input[name=confirm][required]')
      ->element_exists('form[action="/admin/domains/buy"] input[type=hidden][name=quote_id][value="0b7e8c2a-4f61-4d0e-8a3b-2c9d1e5f7a60"]', 'the quote in a hidden field')->content_like(qr/quote <code[^>]*>0b7e8c2a<\/code>/, 'its first eight characters shown')
      ->content_like(qr/Buy new\.example for \$9\.73/);
    # the order: the domain typed again
    $t->post_ok('/admin/domains/buy' => $P => form => { domain => 'new.example', registrar => 'pb', cost => '9.73', quote_id => '0b7e8c2a-4f61-4d0e-8a3b-2c9d1e5f7a60', confirm => 'nope.example' })->status_is(400)->content_like(qr/Type the domain&#39;s name, new\.example/);
    $t->post_ok('/admin/domains/buy' => $P => form => { domain => 'new.example', registrar => 'pb', cost => '9.73', confirm => 'new.example' })->status_is(400)->content_like(qr/quote_id go together/, 'the order without the quote: refused');
    $t->post_ok('/admin/domains/buy' => $P => form => { domain => 'new.example', registrar => 'pb', cost => '9.73', quote_id => '0b7e8c2a-4f61-4d0e-8a3b-2c9d1e5f7a60', confirm => 'new.example' })->status_is(302);
    ($rid) = $t->tx->res->headers->location =~ /(\d+)$/;
    $q = $RQ->get($rid);
    is $q->{args}{confirm}, 'new.example', 'the order queued: confirmed'; is $q->{args}{cost}, '9.73', 'at the dry run\'s price'; is $q->{args}{quote}, '0b7e8c2a-4f61-4d0e-8a3b-2c9d1e5f7a60', 'naming its quote'; like $q->{args}{asked_at}, qr/^\d+$/, 'when (the node refuses one older than 15 minutes)';
    $t->get_ok("/admin/domains/buy?request=$rid" => $ck)->status_is(200)->content_like(qr/The order of new\.example at \$9\.73 is queued/)->content_like(qr/Buying new\.example/);
    $c = $RQ->claim(node => 'ops-a', kinds => ['domains.buy']);
    $RQ->finish($c->{request_id}, ok => 1, result => 'new.example is bought: order fake-1, $9.73 at pb.');
    $t->get_ok("/admin/domains/buy?request=$rid" => $ck)->status_is(200)->content_like(qr/new\.example is bought: order fake-1/)->element_exists('a[href="/admin/domains?q=new.example#add"]', 'next: Add it');
    $t->get_ok('/admin/domains/buy?request=999999' => $ck)->status_is(404);
    $t->post_ok('/admin/domains/buy' => $ck => form => { domain => 'x.example' })->status_is(403, 'a post from elsewhere is refused');
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'domain.buy-asked' AND details->>'via' = 'page'}), 2, 'both asks audited';
}

$pg->{stop}->();
done_testing;
