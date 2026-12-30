# Stage 2/3 of the realm's domains through the doors people use (docs/domains.md): the API's domain-add (dry run, refusals,
# the row and the queued registrar write), domain-assign, domain-set-glue and domain-remove; hearth-cli's commands for them;
# the admin page's Add a domain, Owner, Nameservers at the registrar, Remove, and the status panel that repaints itself while
# a domain waits; the mail role's RCPT refusal for a domain with no user once it may read the table. On a throwaway
# PostgreSQL; no registrar is called here at all (the writes are left to the node that holds the account: t/88).
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
require Pg; no warnings "once";
my $pg = Pg::start(modules => [qw(identity fleet)]) or plan skip_all => $Pg::why;
$ENV{MOJO_REVERSE_PROXY} = 1; $ENV{MOJO_LOG_LEVEL} = 'fatal';
require Hearth::Identity::Store; require Hearth::Domains::Store; require Hearth::Fleet::Requests;
my $dbh = $pg->{dbh};
my $ID = sub ($d) { scalar $dbh->selectrow_array('SELECT uuid::text FROM identity.domains WHERE domain = ?', undef, lc $d) };     # a domain's id (identity 025): a confirming change carries it
my $ids = Hearth::Identity::Store->new(dbh => $dbh);
my $ann = $ids->create(email => 'ann@example.com', display_name => 'Ann', secret_hash => undef, roles => [qw(user admin)]);
my $bob = $ids->create(email => 'bob@example.com', display_name => 'Bob', secret_hash => undef, roles => ['user']);
my $st = Hearth::Domains::Store->new(dbh => $dbh);
$st->add(domain => 'example.com', base => 1, state => 'active', added_by => 'import', serves => [qw(mail dns)]);
$st->add(domain => 'alpha.example', registrar => 'main', account_id => $bob, state => 'active', added_by => 'import', serves => [qw(mail dns)]);
my $RQ = Hearth::Fleet::Requests->new(dbh => $dbh);
$RQ->set_facts(feature => 'dns', node => 'dns-a', facts => { nameservers => [qw(ns1.example.com ns2.example.com)], public_ip => [qw(203.0.113.4 203.0.113.5)], zones => ['example.com'] });
$RQ->set_facts(feature => 'domains', node => 'ops-a', facts => { registrars => [ { name => 'main', type => 'namecheap' } ] });
my $probe = sub ($server, $name, $type) { return { rcode => 'NXDOMAIN', answers => [] } };

# ---- the API ---------------------------------------------------------------------------------------------------------------
{
    require Hearth::API::App;
    my $t = Test::Mojo->new('Hearth::API::App');
    my $app = $t->app;
    $app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {} } });
    $app->identity($ids);
    $app->store_for('domains', 'Hearth::Domains::Store', $st);
    $app->store_for('requests', 'Hearth::Fleet::Requests', $RQ);
    $app->{domains_probe} = $probe;
    my %tok = (admin => 'a' x 48, bob => 'b' x 48);
    no warnings 'redefine';
    local *Hearth::Identity::Store::api_token_resolve = sub ($self, $raw) {
        my %t = ($tok{admin} => [ $ann, 'admin', 'admin' ], $tok{bob} => [ $bob, 'session', 'write' ]);
        my $x = $t{ $raw // '' } or return undef;
        my $email = $x->[0] == $ann ? 'ann@example.com' : 'bob@example.com';
        return { account_id => $x->[0], email => $email, display_name => ucfirst($email =~ s/\@.*//r), status => 'active', roles => [ $x->[0] == $ann ? qw(admin user) : 'user' ], kind => $x->[1], scope => $x->[2], session_id => undef, expires_at => '2099-01-01 00:00:00+00' };
    };
    my $H = sub ($w) { { Authorization => "Bearer $tok{$w}" } };
    $t->post_ok('/api/v1/admin/managed-domains' => $H->('admin') => json => { domain => 'new.example', owner => 'ann@example.com', dry_run => JSON::PP::true })->status_is(200)
      ->json_is('/dry_run', Mojo::JSON->true)->json_is('/registrar', 'main', 'the only registrar account the realm holds (the facts)')->json_is('/state', undef)
      ->json_like('/steps/6', qr/then the one registrar write: set the nameservers of new\.example to ns1\.example\.com, ns2\.example\.com at "main"/);
    ok !$st->get('new.example'), 'a dry run writes nothing';
    $t->post_ok('/api/v1/admin/managed-domains' => $H->('admin') => json => { domain => 'example.com' })->status_is(400)->json_like('/error', qr/the realm's own domain/);
    $t->post_ok('/api/v1/admin/managed-domains' => $H->('admin') => json => { domain => 'new.example', registrar => 'other' })->status_is(400)->json_like('/error', qr/no registrar account named 'other'/);
    $t->post_ok('/api/v1/admin/managed-domains' => $H->('bob') => json => { domain => 'new.example' })->status_is(403, 'a plain account: refused');
    $t->post_ok('/api/v1/admin/managed-domains' => $H->('admin') => json => { domain => 'new.example', owner => 'ann@example.com' })->status_is(201)
      ->json_is('/domain', 'new.example')->json_is('/state', 'added')->json_is('/owner', 'ann@example.com')->json_like('/request_id', qr/^\d+$/)
      ->json_is('/item/pending/action', 'set-glue')->json_is('/item/pending/to', 'suite')->json_is('/item/serves', [qw(mail dns names)])->json_is('/item/level', 'waiting')
      ->json_is('/item/headline', 'added, waiting for the registrar');
    my ($q) = $RQ->list(kind => 'domains.set-glue');
    is_deeply $q->{args}, { domain => 'new.example', to => 'suite' }, 'the registrar write queued for the node that holds the account';
    $t->post_ok('/api/v1/admin/managed-domains' => $H->('admin') => json => { domain => 'new.example' })->status_is(400)->json_like('/error', qr/one of the realm's domains already/);
    $t->put_ok('/api/v1/admin/managed-domains/new.example/owner' => $H->('admin') => json => { owner => 'bob@example.com' })->status_is(200)->json_is('/from', 'ann@example.com')->json_is('/to', 'bob@example.com')
      ->json_is('/item/owner', 'bob@example.com');
    $t->put_ok('/api/v1/admin/managed-domains/new.example/owner' => $H->('admin') => json => { owner => undef })->status_is(200)->json_is('/to', undef)->json_like('/said', qr/belongs to no user now/);
    $t->put_ok('/api/v1/admin/managed-domains/new.example/owner' => $H->('admin') => json => {})->status_is(400, 'no owner field: refused');
    $t->put_ok('/api/v1/admin/managed-domains/nope.example/owner' => $H->('admin') => json => { owner => 'none' })->status_is(404);
    $t->put_ok('/api/v1/admin/managed-domains/new.example/nameservers' => $H->('admin') => json => { id => $ID->('new.example'), to => 'registrar', confirm => 'wrong.example' })->status_is(400)->json_like('/error', qr/type the domain's name, new\.example, to confirm/);
    $t->put_ok('/api/v1/admin/managed-domains/new.example/nameservers' => $H->('admin') => json => { id => $ID->('new.example'), to => 'registrar', confirm => 'new.example' })->status_is(202)
      ->json_is('/to', 'registrar')->json_like('/request_id', qr/^\d+$/)->json_is('/item/delegate', 'registrar')->json_is('/item/pending/to', 'registrar');
    $t->put_ok('/api/v1/admin/managed-domains/example.com/nameservers' => $H->('admin') => json => { id => $ID->('example.com'), to => 'registrar', confirm => 'example.com' })->status_is(400)->json_like('/error', qr/hearth registrar glue/);
    my $carol = $ids->create(email => 'carol@new.example', display_name => 'Carol', secret_hash => undef, roles => ['user']);
    $t->delete_ok('/api/v1/admin/managed-domains/new.example' => $H->('admin') => json => { id => $ID->('new.example'), confirm => 'new.example' })->status_is(400)->json_like('/error', qr/carol\@new\.example/, 'an account at it: named');
    $ids->purge($carol);
    $t->delete_ok('/api/v1/admin/managed-domains/new.example' => $H->('admin') => json => { id => $ID->('new.example'), confirm => 'new.example', force => JSON::PP::true })->status_is(202)
      ->json_is('/state', 'removing')->json_is('/force', Mojo::JSON->true)->json_is('/restore_registrar_dns', Mojo::JSON->false)->json_like('/said', qr/The registrar is left alone/);
    is $st->get('new.example')->{state}, 'removing', 'removing';
    $t->get_ok('/api/v1/admin/managed-domains/new.example' => $H->('admin'))->status_is(200)->json_is('/removal/force', Mojo::JSON->true)->json_is('/level', 'waiting')->json_is('/headline', 'being removed');
    is $dbh->selectrow_array("SELECT count(*) FROM identity.audit WHERE event LIKE 'domain.%' AND details->>'via' = 'api'"), 5, 'every change audited, via the API (added, assigned twice, glue, removing)';
    # hearth-cli's commands for them
    require Hearth::API::CLI; require Hearth::API::Abilities;
    my %idx = map { $_->{id} => $_ } Hearth::API::Abilities::all();
    is Hearth::API::CLI::usage($idx{'domain-add'}), 'hearth-cli admin domains add <domain> [--registrar <value>] [--owner <value>] [--dry-run]', 'hearth-cli admin domains add';
    is Hearth::API::CLI::usage($idx{'domain-assign'}), 'hearth-cli admin domains assign <domain> <owner>', 'admin domains assign';
    is Hearth::API::CLI::usage($idx{'domain-set-glue'}), 'hearth-cli admin domains set-glue <domain> <to> --confirm <value> --id <value>', 'admin domains set-glue: the name and the id (identity 025)';
    is Hearth::API::CLI::usage($idx{'domain-remove'}), 'hearth-cli admin domains remove <domain> --confirm <value> --id <value> [--force] [--restore-registrar-dns]', 'admin domains remove: the name and the id';
    like Hearth::API::CLI::usage($idx{'domains-buy'}), qr/^hearth-cli admin domains buy <domain> .*--confirm <value>.*--cost <value>.*--quote-id <value>/, 'admin domains buy';
    is Hearth::API::CLI::usage($idx{'domains-buy-status'}), 'hearth-cli admin domains buy-status <domain> <request_id>', 'admin domains buy-status';
    # domains-buy (identity 024): queued for the node that holds the registrar account; a dry run unless confirm + cost
    $t->post_ok('/api/v1/admin/managed-domains/new2.example/buy' => $H->('bob') => json => {})->status_is(403, 'buy: a plain account refused');
    $t->post_ok('/api/v1/admin/managed-domains/new2.example/buy' => $H->('admin') => json => { registrar => 'main' })->status_is(202)
      ->json_is('/dry_run', Mojo::JSON->true)->json_like('/request_id', qr/^\d+$/)->json_is('/price', undef)->json_is('/order_id', undef)->json_is('/purchases', [])
      ->json_like('/said', qr/A dry run of buying new2\.example is queued .* Nothing is bought/);
    my ($bq) = $RQ->list(kind => 'domains.buy');
    is $bq->{args}{domain}, 'new2.example', 'the request: domains.buy'; ok !exists $bq->{args}{confirm}, 'a dry run carries no confirm'; is $bq->{args}{registrar}, 'main', 'the account';
    $t->post_ok('/api/v1/admin/managed-domains/new2.example/buy' => $H->('admin') => json => { confirm => 'new2.example' })->status_is(400)->json_like('/error', qr/confirm, cost and quote_id go together/);
    $t->post_ok('/api/v1/admin/managed-domains/new2.example/buy' => $H->('admin') => json => { confirm => 'new2.example', cost => '4.43' })->status_is(400)->json_like('/error', qr/confirm, cost and quote_id go together/, 'an order without the dry run\'s quote: refused');
    my $QID = '0b7e8c2a-4f61-4d0e-8a3b-2c9d1e5f7a60';
    $t->post_ok('/api/v1/admin/managed-domains/new2.example/buy' => $H->('admin') => json => { confirm => 'new2.example', cost => '4.43', quote_id => 'not-a-uuid' })->status_is(400)->json_like('/error', qr/quote_id is the id the dry run gave/);
    $t->post_ok('/api/v1/admin/managed-domains/new2.example/buy' => $H->('admin') => json => { confirm => 'other.example', cost => '4.43', quote_id => $QID })->status_is(400)->json_like('/error', qr/type the domain's name, new2\.example/);
    $t->post_ok('/api/v1/admin/managed-domains/new2.example/buy' => $H->('admin') => json => { confirm => 'new2.example', cost => 'lots', quote_id => $QID })->status_is(400)->json_like('/error', qr/cost is the price in dollars/);
    $t->post_ok('/api/v1/admin/managed-domains/new2.example/buy' => $H->('admin') => json => { confirm => 'new2.example', cost => '4.43', quote_id => $QID, years => 3 })->status_is(400);
    $dbh->do(q{INSERT INTO identity.domain_purchases (domain, registrar, cost_cents, idem_key, state, order_id) VALUES ('new2.example', 'main', 443, 'k-1', 'ordered', '123456')});
    $t->post_ok('/api/v1/admin/managed-domains/new2.example/buy' => $H->('admin') => json => { confirm => 'new2.example', cost => '4.43', quote_id => uc $QID })->status_is(202)
      ->json_is('/dry_run', Mojo::JSON->false)->json_is('/price', '4.43')->json_is('/order_id', '123456')->json_is('/purchases/0/state', 'ordered')->json_like('/said', qr/was bought already \(order 123456\)/);
    ($bq) = $RQ->list(kind => 'domains.buy');
    is $bq->{args}{cost}, '4.43', 'the real order\'s request carries the typed price'; is $bq->{args}{quote}, $QID, 'and the quote (as a uuid in lower case)';
    # domains-buy-status: the request read back, the quote of a dry run with nothing in the way
    my ($dq) = grep { !exists $_->{args}{confirm} } $RQ->list(kind => 'domains.buy');
    $dbh->do(q{UPDATE fleet.requests SET state = 'done', result = ? WHERE request_id = ?}, undef, "new2.example: a dry run -- nothing bought\nready to buy: new2.example for \$4.43 at main (quote $QID)", $dq->{request_id});
    $t->get_ok("/api/v1/admin/managed-domains/new2.example/buy/$dq->{request_id}" => $H->('admin'))->status_is(200)->json_is('/state', 'done')->json_is('/dry_run', Mojo::JSON->true)->json_is('/ready', Mojo::JSON->true)
      ->json_is('/price', '4.43')->json_is('/quote_id', $QID)->json_is('/registrar', 'main')->json_like('/said', qr/send domains-buy with confirm new2\.example, cost 4\.43 and quote_id \Q$QID\E/);
    $t->get_ok("/api/v1/admin/managed-domains/other.example/buy/$dq->{request_id}" => $H->('admin'))->status_is(404, 'buy-status: another domain\'s request is not this one');
    $t->get_ok("/api/v1/admin/managed-domains/new2.example/buy/$dq->{request_id}" => $H->('bob'))->status_is(403, 'buy-status: admin only'); like $bq->{args}{asked_at}, qr/^\d+$/, 'and when it was asked (the node refuses one older than 15 minutes)';
}

# ---- the admin page ------------------------------------------------------------------------------------------------------------
{
    require Hearth::Login::App;
    my $t = Test::Mojo->new('Hearth::Login::App');
    my $app = $t->app;
    $app->hearth({ base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false } } });
    $app->store($ids);
    $app->requests($RQ);
    $app->{domains_probe} = $probe;
    $ids->create_session(session_id => 'S' x 40, account_id => $ann, client => '203.0.113.9');
    my $ck = { Cookie => 'hearth_session=' . ('S' x 40) };
    my $P = { %$ck, Origin => 'https://login.example.com' };
    $t->get_ok('/admin/domains' => $ck)->status_is(200)->element_exists('form[action="/admin/domains/add"] input[name=domain]', 'Add a domain')
      ->element_exists('select[name=registrar] option[value=main]', 'the registrar accounts the realm holds')->element_exists('select[name=registrar] option[value=none]', 'and none, by hand');
    $t->post_ok('/admin/domains/add' => $P => form => { domain => 'page.example', registrar => 'main', owner => '', dry_run => 1 })->status_is(200)
      ->content_like(qr{<h3>Adding page\.example would</h3>}, 'the steps')->content_like(qr/Nothing was written/);
    ok !$st->get('page.example'), 'nothing written';
    $t->post_ok('/admin/domains/add' => $P => form => { domain => 'example.com', registrar => 'main' })->status_is(400)->content_like(qr/the realm&#39;s own domain/);
    $t->post_ok('/admin/domains/add' => $P => form => { domain => 'page.example', registrar => 'main', owner => 'bob@example.com' })->status_is(302)->header_is(Location => '/admin/domains/show?domain=page.example');
    is $st->get('page.example')->{owner}, 'bob@example.com', 'added, with its owner';
    $t->get_ok('/admin/domains/show?domain=page.example' => $ck)->status_is(200)->content_like(qr/page\.example is added: the realm serves its zone/, 'the notice')
      ->element_exists('section#words[data-src="/admin/domains/show?domain=page.example&fragment=1"][data-every="15"]', 'the status repaints itself while it waits')
      ->content_like(qr/The registrar is to be asked to name the realm&#39;s nameservers \(request \d+\)/, 'the pending write in words')
      ->element_exists('form[action="/admin/domains/assign"]', 'Owner')->element_exists('form[action="/admin/domains/glue"] input[name=confirm]', 'Nameservers, confirmed by the name')
      ->element_exists('form[action="/admin/domains/remove"] input[name=restore_registrar_dns]', 'Remove, with the registrar\'s DNS as an option');
    $t->get_ok('/admin/domains/show?domain=page.example&fragment=1' => $ck)->status_is(200)->element_exists('section#words')->element_exists_not('nav', 'the fragment alone');
    $t->get_ok('/admin/domains/show?domain=alpha.example' => $ck)->status_is(200)->element_exists_not('section#words[data-every]', 'an active domain with nothing waiting does not repaint');
    $t->post_ok('/admin/domains/assign' => $P => form => { domain => 'page.example', none => 1 })->status_is(302);
    is $st->get('page.example')->{owner}, undef, 'no user';
    $t->post_ok('/admin/domains/glue' => $P => form => { domain => 'page.example', id => $ID->('page.example'), to => 'registrar', confirm => 'nope' })->status_is(302);
    $t->get_ok('/admin/domains/show?domain=page.example' => $ck)->content_like(qr/Type the domain&#39;s name, page\.example, to confirm/, 'a wrong name: said');
    $t->post_ok('/admin/domains/remove' => $P => form => { domain => 'page.example', id => $ID->('page.example'), confirm => 'page.example' })->status_is(302);
    is $st->get('page.example')->{state}, 'removing', 'removing';
    $t->get_ok('/admin/domains/show?domain=page.example' => $ck)->content_like(qr/page\.example is being removed/)->element_exists_not('form[action="/admin/domains/remove"]', 'no second Remove');
    $t->post_ok('/admin/domains/remove' => $ck => form => { domain => 'alpha.example', id => $ID->('alpha.example'), confirm => 'alpha.example' })->status_is(403, 'a post from elsewhere is refused');
    $t->get_ok('/admin/activity' => $ck)->status_is(200)->content_like(qr/domain added: page\.example/)->content_like(qr/domain removal started: page\.example/);
}

# ---- the mail role's map: a domain with no user is refused in a sentence, once the role may read the table ----------------------------
{
    require Hearth::Mail; require Hearth::Config;
    my $m = Hearth::Mail->new(name => 'mail', config => Hearth::Config->new(conf_path => '/nonexistent'), fcfg => { enabled => 1 }, connect => sub ($c) { $dbh });
    ok !$m->domains_ready, 'no mail role, no grant: the map stays as it was';
    unlike $m->blocked_query, qr/Nobody receives mail/, 'so no arm for it';
    $dbh->do('CREATE ROLE mail'); $dbh->do('GRANT USAGE ON SCHEMA identity TO mail'); $dbh->do('GRANT SELECT (domain, account_id, state, base, serves) ON identity.domains TO mail');
    ok $m->domains_table_ok, 'identity 022 is there: the grant is made at apply';
    $m = Hearth::Mail->new(name => 'mail', config => Hearth::Config->new(conf_path => '/nonexistent'), fcfg => { enabled => 1 }, connect => sub ($c) { $dbh });
    ok $m->domains_ready, 'the grant: ready';
    like $m->blocked_query, qr/UNION SELECT 'REJECT 5\.1\.1 Nobody receives mail at ' \|\| d\.domain/, 'the arm is in the map';
}

$pg->{stop}->();
done_testing;
