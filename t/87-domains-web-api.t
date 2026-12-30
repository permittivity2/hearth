# The realm's domains through the doors people use (docs/domains.md): the API's domains-list, domain-status (fresh: the
# resolvers asked from the API node, the registrar's half queued as domains.check) and a plain account's my-domains; the
# admin page's Domains, one domain's page, Check now. On a throwaway PostgreSQL with the identity schema; the resolvers
# are a fake, the token resolver is the store's own with the tokens' rows faked.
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
my $ids = Hearth::Identity::Store->new(dbh => $dbh);
my $ann = $ids->create(email => 'ann@example.com', display_name => 'Ann', secret_hash => undef, roles => [qw(user admin)]);
my $bob = $ids->create(email => 'bob@example.com', display_name => 'Bob', secret_hash => undef, roles => ['user']);
my $st = Hearth::Domains::Store->new(dbh => $dbh);
$st->add(domain => 'example.com', base => 1, state => 'active', added_by => 'import');
$st->add(domain => 'alpha.example', registrar => 'main', account_id => $bob, state => 'active', added_by => 'import');
$st->add(domain => 'beta.example', registrar => 'main', state => 'glue-pending', added_by => 'import');
$st->add(domain => 'gamma.example', state => 'added', added_by => 'import');
$st->save_registrar('alpha.example', { ok => 1, status => 'Ok', expires => '2099-01-01', locked => 1, auto_renew => 1, whois_privacy => 1, nameservers => [qw(ns1.example.com ns2.example.com)], problems => [] });
my $RQ = Hearth::Fleet::Requests->new(dbh => $dbh);
$RQ->set_facts(feature => 'dns', node => 'dns-a', facts => { nameservers => [qw(ns1.example.com ns2.example.com)], public_ip => [qw(203.0.113.4 203.0.113.5)], zones => ['example.com'] });

our %NS = ('alpha.example' => [qw(ns1.example.com ns2.example.com)], 'beta.example' => [qw(ns1.example.com ns2.example.com)], 'gamma.example' => [qw(dns1.registrar.example dns2.registrar.example)]);
my %A = ('ns1.example.com' => ['203.0.113.4'], 'ns2.example.com' => ['203.0.113.5']);
my @asked;
my $probe = sub ($server, $name, $type) {
    push @asked, "$server $name $type";
    return { rcode => 'NOERROR', answers => [ map { { name => $name, type => 'NS', data => "$_." } } @{ $NS{$name} // [] } ] } if $type eq 'NS';
    return { rcode => 'NOERROR', answers => [ map { { name => $name, type => 'A', data => $_ } } @{ $A{$name} // [] } ] };
};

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
    my %tok = (admin => 'a' x 48, bob => 'b' x 48, ann => 'c' x 48);
    no warnings 'redefine';
    local *Hearth::Identity::Store::api_token_resolve = sub ($self, $raw) {
        my %t = ($tok{admin} => [ $ann, 'admin', 'admin' ], $tok{ann} => [ $ann, 'session', 'write' ], $tok{bob} => [ $bob, 'session', 'write' ]);
        my $x = $t{ $raw // '' } or return undef;
        my $email = $x->[0] == $ann ? 'ann@example.com' : 'bob@example.com';
        return { account_id => $x->[0], email => $email, display_name => ucfirst($email =~ s/\@.*//r), status => 'active', roles => [ $x->[0] == $ann ? qw(admin user) : 'user' ], kind => $x->[1], scope => $x->[2], session_id => undef, expires_at => '2099-01-01 00:00:00+00' };
    };
    my $H = sub ($w) { { Authorization => "Bearer $tok{$w}" } };
    $t->get_ok('/api/v1/admin/managed-domains' => $H->('admin'))->status_is(200)->json_is('/total', 4)->json_is('/items/0/domain', 'example.com', 'the base domain first')
      ->json_is('/items/0/base', Mojo::JSON->true)->json_is('/counts/active', 2);
    my %by = map { $_->{domain} => $_ } @{ $t->tx->res->json->{items} };
    is $by{'alpha.example'}{owner}, 'bob@example.com', 'the owner'; is $by{'alpha.example'}{registrar}, 'main', 'the registrar account';
    is $by{'alpha.example'}{registration}{expires}, '2099-01-01'; ok $by{'alpha.example'}{registration}{ok}, 'its standing';
    is $by{'gamma.example'}{registrar}, undef, 'no registrar: null';
    is $by{'beta.example'}{level}, 'waiting', 'pending: waiting';
    $t->get_ok('/api/v1/admin/managed-domains?state=glue-pending' => $H->('admin'))->status_is(200)->json_is('/total', 1)->json_is('/items/0/domain', 'beta.example', 'by state');
    $t->get_ok('/api/v1/admin/managed-domains?owner=bob@example.com' => $H->('admin'))->status_is(200)->json_is('/total', 1)->json_is('/items/0/domain', 'alpha.example', 'by owner');
    $t->get_ok('/api/v1/admin/managed-domains?owner=none' => $H->('admin'))->status_is(200)->json_is('/total', 2, 'no user: beta and gamma (not the base)');
    $t->get_ok('/api/v1/admin/managed-domains?state=bogus' => $H->('admin'))->status_is(400);
    $t->get_ok('/api/v1/admin/managed-domains' => $H->('bob'))->status_is(403, 'a plain account: refused');
    $t->get_ok('/api/v1/admin/managed-domains' => $H->('ann'))->status_is(403, 'an administrator\'s sign-in token without the step-up: refused');
    $t->get_ok('/api/v1/admin/managed-domains/beta.example' => $H->('admin'))->status_is(200)->json_is('/state', 'glue-pending')->json_is('/fresh', Mojo::JSON->false)->json_is('/request_id', undef);
    is scalar @asked, 0, 'without fresh nothing is asked';
    $t->get_ok('/api/v1/admin/managed-domains/beta.example?fresh=true' => $H->('admin'))->status_is(200)->json_is('/state', 'active', 'fresh: both resolvers agree -> active')
      ->json_is('/glue/ok', Mojo::JSON->true)->json_is('/fresh', Mojo::JSON->true)->json_like('/request_id', qr/^\d+$/, 'the registrar\'s half queued');
    like "@asked", qr/8\.8\.8\.8 beta\.example NS.*1\.1\.1\.1 beta\.example NS/, 'both resolvers asked';
    my ($q) = $RQ->list(kind => 'domains.check');
    is_deeply $q->{args}, { domain => 'beta.example' }, 'domains.check {domain}'; is $q->{asked_by}, 'ann@example.com';
    @asked = ();
    $t->get_ok('/api/v1/admin/managed-domains/gamma.example?fresh=1' => $H->('admin'))->status_is(200)->json_is('/state', 'glue-pending')->json_is('/glue/ok', Mojo::JSON->false)
      ->json_is('/request_id', undef, 'no registrar recorded: nothing queued')->json_like('/glue/resolvers/8.8.8.8/problems/0', qr/sees the nameservers dns1\.registrar\.example/);
    $t->get_ok('/api/v1/admin/managed-domains/nope.example' => $H->('admin'))->status_is(404);
    $t->get_ok('/api/v1/account/domains' => $H->('bob'))->status_is(200)->json_is('/total', 1)->json_is('/items/0/domain', 'alpha.example', 'my-domains: bob owns alpha');
    $t->get_ok('/api/v1/account/domains' => $H->('ann'))->status_is(200)->json_is('/total', 0, 'ann owns none');
    # the index: the abilities and their places
    $t->get_ok('/api/v1' => $H->('admin'))->status_is(200);
    my %idx = map { $_->{id} => $_ } @{ $t->tx->res->json->{abilities} };
    is $idx{'domains-list'}{path}, '/api/v1/admin/managed-domains'; is $idx{'domain-status'}{path}, '/api/v1/admin/managed-domains/{domain}'; is $idx{'my-domains'}{who}, 'signed-in';
    require Hearth::API::CLI;
    require Hearth::API::Abilities;
    %idx = map { $_->{id} => $_ } Hearth::API::Abilities::all();
    is Hearth::API::CLI::usage($idx{'domain-status'}), 'hearth-cli admin domains status <domain> [--fresh]', 'hearth-cli admin domains status <domain> [--fresh]';
    like Hearth::API::CLI::usage($idx{'domains-list'}), qr/^hearth-cli admin domains ls \[--state <value>\] \[--owner <value>\] \[--q <value>\]/, 'admin domains ls (the search and filters after; t/97)';
    is Hearth::API::CLI::usage($idx{'list-domains'}), 'hearth-cli admin domains mail [--check <value>]', 'the mail domains moved to admin domains mail';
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
    $ids->create_session(session_id => 'B' x 40, account_id => $bob, client => '203.0.113.9');
    my $ck = { Cookie => 'hearth_session=' . ('S' x 40) };
    $t->get_ok('/admin/domains' => $ck)->status_is(200)->text_is('h1' => 'Domains')
      ->element_exists('a[href="/admin/domains"]', 'Domains in the menu')
      ->text_is('tr.domain:first-child td a strong' => 'example.com', 'the base domain first')
      ->content_like(qr{<a href="/admin/accounts/show\?email=bob%40example\.com">bob\@example\.com</a>}, 'the owner links to the account')
      ->content_like(qr{<span class="text-muted">no user</span>}, 'no user said')
      ->content_like(qr{2099-01-01<small class="sub">\d+ days left, auto-renew</small>}, 'the expiry and days left')
      ->content_like(qr{<th>Glue 8\.8\.8\.8</th>\s*<th>Glue 1\.1\.1\.1</th>|<th>Glue 1\.1\.1\.1</th>\s*<th>Glue 8\.8\.8\.8</th>}, 'a column per resolver')
      ->element_exists('form[action="/admin/domains/check"] input[name=domain][value="gamma.example"]', 'Check now per row');
    $t->get_ok('/admin/domains?state=active' => $ck)->status_is(200)->element_count_is('tr.domain', 3, 'filtered by state: example.com, alpha, beta');
    $t->get_ok('/admin/domains' => { Cookie => 'hearth_session=' . ('B' x 40) })->status_is(403, 'a plain account: no admin page');
    $t->get_ok('/admin/domains/show?domain=alpha.example' => $ck)->status_is(200)->content_like(qr{<h1>alpha\.example <span class="pill})
      ->content_like(qr{<p>alpha\.example belongs to bob\@example\.com\.</p>}, 'the words')
      ->content_like(qr{The registrar says it is in good standing \(status Ok\)}, 'the registrar\'s word')
      ->content_like(qr{Transfer lock on, WHOIS privacy on\.});
    $t->get_ok('/admin/domains/show?domain=nope.example' => $ck)->status_is(404)->content_like(qr/not one of the realm&#39;s domains/);
    $t->post_ok('/admin/domains/check' => { %$ck, Origin => 'https://login.example.com' } => form => { domain => 'gamma.example', back => 'show' })->status_is(302)
      ->header_is(Location => '/admin/domains/show?domain=gamma.example', 'back to the domain');
    $t->get_ok('/admin/domains/show?domain=gamma.example' => $ck)->status_is(200)->content_like(qr/gamma\.example: the resolvers do not agree with the realm yet -- 8\.8\.8\.8 sees the nameservers dns1/, 'the notice says what the resolvers said')
      ;
    $st->add(domain => 'delta.example', state => 'added', added_by => 'test'); $NS{'delta.example'} = [qw(ns1.example.com ns2.example.com)];
    $t->post_ok('/admin/domains/check' => { %$ck, Origin => 'https://login.example.com' } => form => { domain => 'delta.example' })->status_is(302);
    $t->get_ok('/admin/domains' => $ck)->content_like(qr/delta\.example: both resolvers send it to the realm&#39;s nameservers\. It is active now\./, 'a step of the state machine said');
    is $st->get('delta.example')->{state}, 'active', 'and made';
    $NS{'gamma.example'} = [qw(ns1.example.com ns2.example.com)];
    my $before = scalar $RQ->list(kind => 'domains.check');
    $t->post_ok('/admin/domains/check' => { %$ck, Origin => 'https://login.example.com' } => form => { domain => 'alpha.example' })->status_is(302)->header_is(Location => '/admin/domains');
    $t->get_ok('/admin/domains' => $ck)->content_like(qr/alpha\.example: both resolvers send it to the realm&#39;s nameservers\. The registrar is asked by a node with the domains feature within a minute \(request \d+\)\./, 'Check now: the resolvers at once, the registrar queued');
    is scalar($RQ->list(kind => 'domains.check')), $before + 1, 'one request more';
    $t->post_ok('/admin/domains/check' => $ck => form => { domain => 'alpha.example' })->status_is(403, 'a post from elsewhere is refused');
}

$pg->{stop}->();
done_testing;
