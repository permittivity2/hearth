# Billing through the API (docs/billing.md, docs/api.md "Billing"): billing, invoices, billing-checkout (a link, never a
# charge: the money guard holds for a write token, an app's token and the MCP tools alike) and the administrator's
# billing-customers; the webhook route POST /billing/stripe/webhook on the raw body (good, bad, a repeat, billing off). On a
# throwaway PostgreSQL; Stripe is t/lib/FakeStripe.pm, the token resolver the store's with the tokens' rows faked.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use File::Temp qw(tempdir);
use JSON::PP ();
use Hearth::Util qw(spew_atomic);

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
require Pg; no warnings "once";
my $pg = Pg::start(modules => [qw(identity billing)]) or plan skip_all => $Pg::why;
$ENV{MOJO_REVERSE_PROXY} = 1; $ENV{MOJO_LOG_LEVEL} = 'fatal';
require Hearth::Identity::Store; require Hearth::Billing::Store; require Hearth::Billing::Stripe; require Hearth::Billing::Core; require Hearth::Billing::Signature; require FakeStripe;
my $dbh = $pg->{dbh};
my $ids = Hearth::Identity::Store->new(dbh => $dbh);
my $ann = $ids->create(email => 'ann@example.com', display_name => 'Ann', secret_hash => undef, roles => [qw(user admin)]);
my $bob = $ids->create(email => 'bob@example.com', display_name => 'Bob', secret_hash => undef, roles => ['user']);
my $f = FakeStripe->new;
my $stripe = Hearth::Billing::Stripe->new(key => 'rk_test_' . ('Zz9Yy8Xx' x 3), mode => 'test', base => '', ua => $f->ua);
my $sec = tempdir(CLEANUP => 1);
my $secret = 'whsec_apiTestEndpointSecret0001';
spew_atomic("$sec/stripe-webhook.secret", "$secret\n", 0600);
my $on = { base_domain => 'example.com', features => { api => { enabled => 1 }, identity => {}, web => {}, billing => { enabled => 1, mode => 'test' } } };
Hearth::Billing::Core->new(cfg => $on, dbh => $dbh, stripe => $stripe)->catalog_sync;

require Hearth::API::App; require Hearth::API::MCP;
my $t = Test::Mojo->new('Hearth::API::App');
my $app = $t->app;
$app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {} } });
$app->identity($ids);
$app->store_for('billing', 'Hearth::Billing::Store', Hearth::Billing::Store->new(dbh => $dbh));
$app->{billing_stripe} = $stripe; $app->{billing_secrets_dir} = $sec;
my %tok = (admin => 'a' x 48, ann => 'c' x 48, bob => 'b' x 48, bobread => 'r' x 48, app => 'p' x 48);
no warnings 'redefine';
local *Hearth::Identity::Store::api_token_resolve = sub ($self, $raw) {
    my %t = ($tok{admin} => [ $ann, 'admin', 'admin' ], $tok{ann} => [ $ann, 'session', 'write' ], $tok{bob} => [ $bob, 'session', 'write' ], $tok{bobread} => [ $bob, 'personal', 'read' ], $tok{app} => [ $bob, 'app', 'write' ]);
    my $x = $t{ $raw // '' } or return undef;
    my $email = $x->[0] == $ann ? 'ann@example.com' : 'bob@example.com';
    return { account_id => $x->[0], email => $email, display_name => ucfirst($email =~ s/\@.*//r), status => 'active', roles => [ $x->[0] == $ann ? qw(admin user) : 'user' ], kind => $x->[1], scope => $x->[2],
             name => ($x->[1] eq 'app' ? 'A phone app' : undef), session_id => undef, expires_at => '2099-01-01 00:00:00+00' };
};
my $H = sub ($w) { { Authorization => "Bearer $tok{$w}" } };

# ---- billing off on this API node: the same answers, empty; the webhook 404 --------------------------------------------------
$t->get_ok('/api/v1/billing' => $H->('bob'))->status_is(200)->json_is('/enabled', JSON::PP::false)->json_is('/subscriptions', [])->json_is('/prices', [], 'off: the same fields, empty');
$t->get_ok('/api/v1/billing/invoices' => $H->('bob'))->status_is(200)->json_is('/total', 0);
$t->post_ok('/api/v1/billing/checkout' => $H->('bob') => json => { product => 'storage-mail' })->status_is(503)->json_like('/error', qr/billing is not enabled/);
$t->post_ok('/billing/stripe/webhook' => { 'Stripe-Signature' => 't=1,v1=00' } => '{}')->status_is(404, 'the webhook: 404 where billing is off');
$t->get_ok('/api/v1/admin/billing/customers' => $H->('admin'))->status_is(503);

# ---- on ----------------------------------------------------------------------------------------------------------------------
$app->hearth($on);
$t->get_ok('/api/v1/billing')->status_is(401, 'no token: 401');
$t->get_ok('/api/v1/billing' => $H->('bob'))->status_is(200)->json_is('/enabled', JSON::PP::true)->json_is('/mode', 'test')->json_is('/customer', JSON::PP::false)->json_is('/applied', JSON::PP::false, 'nothing applied in this release');
my $prices = $t->tx->res->json->{prices};
is_deeply [ map { "$_->{product} $_->{interval} $_->{words}" } @$prices ], [ 'storage-mail year $20/year', 'storage-mail month $2/month', 'storage-drive year $20/year', 'storage-drive month $2/month', 'offsite-backup year $50/year', 'offsite-backup month $5/month' ], 'the prices on sale, yearly first, in words';
ok((!grep { !$_->{ready} } @$prices), 'every one in Stripe');
$t->post_ok('/api/v1/billing/checkout' => $H->('bobread') => json => { product => 'storage-mail' })->status_is(403, 'a read token cannot even ask for a link');
$t->post_ok('/api/v1/billing/checkout' => $H->('bob') => json => {})->status_is(400)->json_like('/error', qr/product is required/);
$t->post_ok('/api/v1/billing/checkout' => $H->('bob') => json => { product => 'gold' })->status_is(400)->json_like('/error', qr/no product 'gold'/);
$t->post_ok('/api/v1/billing/checkout' => $H->('bob') => json => { product => 'storage-mail', blocks => 0 })->status_is(400)->json_like('/error', qr/from 1 to 50/);
my $nw = scalar @{ $f->writes };
$t->post_ok('/api/v1/billing/checkout' => $H->('bob') => json => { product => 'storage-mail', blocks => 2 })->status_is(201)
  ->json_like('/url', qr{^https://checkout\.stripe\.com/c/pay/cs_test_})->json_is('/quantity', 2)->json_is('/total_cents', 4000)->json_is('/words', '$40/year')->json_is('/mode', 'test');
my $co = $t->tx->res->json;
is_deeply [ map { $_->[1] } @{ $f->writes }[ $nw .. $#{ $f->writes } ] ], [ '/v1/customers', '/v1/checkout/sessions' ], 'a customer and a Checkout session: nothing else written';
is $dbh->selectrow_array("SELECT count(*) FROM identity.audit WHERE event = 'billing.checkout' AND account_id = ?", undef, $bob), 1, 'audited';
$t->post_ok('/api/v1/billing/checkout' => $H->('app') => json => { product => 'storage-drive', monthly => JSON::PP::true })->status_is(201, 'an app may ask for a link too (the person still confirms in a browser)')->json_is('/interval', 'month');
like $dbh->selectrow_array('SELECT asked_by FROM billing.checkouts ORDER BY checkout_id DESC LIMIT 1'), qr/\(app A phone app\)/, 'the row says an app asked';
ok !(grep { $_->[0] eq 'POST' && $_->[1] =~ m{^/v1/(?:payment_intents|charges|invoices|subscriptions|refunds)} } @{ $f->calls }), 'the money guard: no charge, no invoice, no subscription written by the API';

# ---- MCP: the tools are the abilities; checkout is a link there too ------------------------------------------------------
my %tools = map { $_->{id} => 1 } Hearth::API::MCP::tools_for($app, { account_id => $bob, roles => ['user'], kind => 'app', scope => 'write' });
ok $tools{'billing'} && $tools{'invoices'} && $tools{'billing-checkout'}, 'an AI client with a write token sees billing, invoices and billing-checkout';
ok !$tools{'billing-customers'}, 'never the administrator\'s list';
%tools = map { $_->{id} => 1 } Hearth::API::MCP::tools_for($app, { account_id => $bob, roles => ['user'], kind => 'app', scope => 'read' });
ok $tools{'billing'} && !$tools{'billing-checkout'}, 'a read token: billing, not checkout';

# ---- the webhook over HTTP: the raw body, the signature ------------------------------------------------------------------------
my ($sub, $inv) = $f->complete_checkout($co->{session_id});
my $ev = $f->event('checkout.session.completed', $f->get_obj(checkout_session => $co->{session_id}));
my $raw = JSON::PP->new->canonical->encode($ev);
$t->post_ok('/billing/stripe/webhook' => { 'Stripe-Signature' => Hearth::Billing::Signature::header($raw, $secret), 'Content-Type' => 'application/json' } => $raw)->status_is(200)->json_is('/received', JSON::PP::true)->json_is('/processed', JSON::PP::true);
$t->post_ok('/billing/stripe/webhook' => { 'Stripe-Signature' => Hearth::Billing::Signature::header($raw, $secret), 'Content-Type' => 'application/json' } => $raw)->status_is(200)->json_is('/duplicate', JSON::PP::true, 'the same event again: a duplicate');
$t->post_ok('/billing/stripe/webhook' => { 'Stripe-Signature' => Hearth::Billing::Signature::header($raw, 'whsec_wrongWrongWrongWrong00'), 'Content-Type' => 'application/json' } => $raw)->status_is(400)->json_like('/error', qr/signature refused/);
$t->post_ok('/billing/stripe/webhook' => { 'Content-Type' => 'application/json' } => $raw)->status_is(400, 'no signature: 400');
my $pretty = JSON::PP->new->canonical->pretty->encode($ev);
$t->post_ok('/billing/stripe/webhook' => { 'Stripe-Signature' => Hearth::Billing::Signature::header($raw, $secret), 'Content-Type' => 'application/json' } => $pretty)->status_is(400, 'the body re-encoded on the way: 400');
is $app->{hearth_metrics}{counters}{hearth_billing_webhook_refused_total}{value}, 3, "three refusals counted (hearth_billing_webhook_refused_total)";
$t->get_ok("/metrics")->status_is(200)->content_like(qr/^hearth_billing_webhook_refused_total(?:\{[^}]*\})? 3$/m, "on /metrics");
is $dbh->selectrow_array('SELECT count(*) FROM billing.stripe_events'), 1, 'one event stored';
$t->get_ok('/api/v1/billing' => $H->('bob'))->status_is(200)->json_is('/customer', JSON::PP::true)->json_is('/subscriptions/0/status', 'active')
  ->json_is('/subscriptions/0/items/0/lookup_key', 'storage-mail-100gb-year-v1')->json_is('/subscriptions/0/items/0/quantity', 2)
  ->json_is('/entitlements/0/kind', 'storage_mail')->json_is('/entitlements/0/quantity', 2)->json_is('/entitlements/0/state', 'active');
$t->get_ok('/api/v1/billing/invoices' => $H->('bob'))->status_is(200)->json_is('/total', 1)->json_is('/items/0/status', 'paid')->json_is('/items/0/paid', JSON::PP::true)
  ->json_is('/items/0/total', 4000)->json_like('/items/0/pdf_url', qr{^https://pay\.stripe\.com/})->json_is('/items/0/lines/0/kind', 'block');
$t->get_ok('/api/v1/billing/invoices' => $H->('ann'))->status_is(200)->json_is('/total', 0, 'another account sees none of them');

# ---- the administrator's list --------------------------------------------------------------------------------------------------
$t->get_ok('/api/v1/admin/billing/customers' => $H->('ann'))->status_is(403, 'a sign-in token, even an administrator\'s: refused');
$t->get_ok('/api/v1/admin/billing/customers' => $H->('admin'))->status_is(200)->json_is('/total', 1)->json_is('/items/0/account', 'bob@example.com')
  ->json_is('/items/0/live_subscriptions', 1)->json_is('/items/0/paid_cents', 4000)->json_like('/items/0/dashboard_url', qr{^https://dashboard\.stripe\.com/test/customers/cus_})->json_is('/mode', 'test');
$t->get_ok('/api/v1/admin/billing/customers?q=nobody' => $H->('admin'))->status_is(200)->json_is('/total', 0);

$pg->{stop}->();
done_testing;
