package Hearth::API::Billing;
use v5.36;
use JSON::PP ();
use Hearth::API::Abilities ();
use Hearth::App::Metrics ();
use Hearth::Billing::Core ();
use Hearth::Billing::Store ();

# Billing in the API (docs/billing.md, docs/api.md "Billing"): the account's plan and invoices, a Checkout link, the
# administrator's list of customers -- and, outside /api/v1 and with no bearer token (Stripe cannot carry one), the
# webhook Stripe calls:
#
#   GET  /api/v1/billing                    billing: the subscriptions, the entitlements, the prices on sale (enabled: false when off)
#   GET  /api/v1/billing/invoices           invoices: the account's invoices, newest first
#   POST /api/v1/billing/checkout           billing-checkout: {product, blocks, monthly} -> 201 {url, ...}: a LINK the person confirms
#                                           in a browser -- the money guard: nothing here, nor any app or AI client, can charge
#   GET  /api/v1/admin/billing/customers    billing-customers (Hearth::API::Admin delegates here): the realm's Stripe customers
#   POST /billing/stripe/webhook            Stripe's events: the signature checked on the raw body with the signing secret, stored
#                                           once by event id (a repeat answers 200 at once), processed by fetching the object
#                                           fresh from Stripe; a refused request counts in hearth_billing_webhook_refused_total
#
# Billing answers on a node where the feature is enabled (features.billing on the API node: the key and the signing secret
# live there). An API node without it hands the call -- the webhook too, its raw body and Stripe-Signature as they came --
# to the API of a node that runs both billing and api (Hearth::API::Relay through api.<realm> on that node's address,
# sticky per client: one client's calls reach one billing node), marked X-Hearth-Relayed so it is never handed on twice;
# with no such node the abilities say billing is off and the webhook answers 404, as before. A test sets $app->{billing_ua} (Stripe's double)
# and $app->{billing_secrets_dir}.

sub register ($class, $app) {
    $app->ability(%$_, handler => Hearth::API::Abilities::handler_of(__PACKAGE__, $_->{id})) for Hearth::API::Abilities::billing();
    Hearth::App::Metrics::counter($app, hearth_billing_webhook_refused_total => 'Webhook requests refused: a signature that did not verify, a stale timestamp, a body that is no event, an event of the other mode.');
    $app->routes->post('/billing/stripe/webhook')->to(cb => \&webhook)->name('billing-webhook');
    return 1;
}

# the billing of this API node: undef when the feature is off here
sub core ($app) {
    return undef unless $app->on('billing');
    my $st = scalar eval { $app->store_for('billing', 'Hearth::Billing::Store') } or return undef;
    return Hearth::Billing::Core->new(cfg => $app->hearth, dbh => $st->dbh, ua => $app->{billing_ua}, stripe => $app->{billing_stripe}, secrets_dir => $app->{billing_secrets_dir}, now => $app->{billing_now});
}
use constant OFF => 'billing is not enabled on this realm\'s API node (docs/billing.md)';

# billing off here: the call relayed to a node that runs billing and api, when there is one and the call was not relayed
# here already. 1 when relayed (the answer is on its way), 0 when the caller answers itself.
use constant RELAYED => 'X-Hearth-Relayed';
sub elsewhere ($c) {
    my $app = $c->app;
    return 0 if $app->on('billing') || defined $c->req->headers->header(RELAYED);
    my $relay = eval { $app->relay } or return 0;
    my @nodes = eval { $relay->order('billing', $c, 'api') };
    return 0 unless @nodes;
    my $method = uc $c->req->method;
    my %h = (RELAYED() => 1);
    my $sig = $c->req->headers->header('Stripe-Signature');
    $h{'Stripe-Signature'} = $sig if defined $sig;
    $relay->relay($c, feature => 'billing', also => 'api', site => 'api', path => $c->req->url->path->to_string, query => $c->req->url->query->to_string,
                  method => $method, headers => \%h, ($method eq 'GET' || $method eq 'HEAD' ? () : (body => 1)));
    return 1;
}

sub billing ($c) {
    return if elsewhere($c);
    my $me = $c->api_current;
    my $b = core($c->app);
    unless ($b && $b->store->table_ok) {
        return $c->render(json => { enabled => JSON::PP::false, mode => undef, customer => JSON::PP::false, subscriptions => [], entitlements => [], applied => JSON::PP::false, prices => [] });
    }
    return $c->render(json => $b->account_view($me->{account_id}));
}

sub invoices ($c) {
    return if elsewhere($c);
    my $me = $c->api_current;
    my $b = core($c->app);
    return $c->render(json => { items => [], total => 0 }) unless $b && $b->store->table_ok;
    my $limit = $c->param('limit') // 50;
    return $c->api_error(400, 'limit is a whole number from 1 to 500') unless $limit =~ /^\d+$/ && $limit >= 1 && $limit <= 500;
    my @i = $b->invoices_view($me->{account_id}, limit => $limit);
    return $c->render(json => { items => \@i, total => scalar @i });
}

sub billing_checkout ($c) {
    return if elsewhere($c);
    my $me = $c->api_current;
    my $b = core($c->app) or return $c->api_error(503, OFF);
    return $c->api_error(503, 'the billing schema is not in the realm\'s database yet') unless $b->store->table_ok;
    my $body = $c->req->json;
    $body = {} unless ref $body eq 'HASH';
    my $product = $body->{product} // $c->param('product');
    return $c->api_error(400, 'product is required (billing lists what is on sale)') unless defined $product && length $product;
    my $blocks = $body->{blocks} // $c->param('blocks') // 1;
    my $monthly = $body->{monthly} // $c->param('monthly');
    $monthly = ($monthly && "$monthly" !~ /^(?:0|false|no)$/i) ? 1 : 0;
    my $who = { account_id => $me->{account_id}, email => $me->{email}, display_name => $me->{display_name}, status => $me->{status} };
    my $r = eval { $b->checkout(account => $who, product => "$product", blocks => $blocks, monthly => $monthly,
                                asked_by => $me->{email} . (($me->{kind} // '') eq 'app' ? ' (app ' . ($me->{name} // $me->{client_id} // '?') . ')' : '')) };
    unless ($r) {
        my $e = ($@ // '') =~ s/^billing: //r =~ s/\s+$//r;
        my $status = $e =~ /not in Stripe yet/ ? 409 : $e =~ /no Stripe key|refused|not enabled|someone else/ ? 503 : $e =~ /could not be made/ ? 502 : 400;
        return $c->api_error($status, $e);
    }
    $c->audit('billing.checkout', product => $r->{product}, lookup_key => $r->{lookup_key}, quantity => $r->{quantity}, session => $r->{session_id}, mode => $r->{mode});
    return $c->render(json => $r, status => 201);
}

# the administrator's list (Hearth::API::Admin::billing_customers)
sub customers ($c) {
    return if elsewhere($c);
    my $b = core($c->app) or return $c->api_error(503, OFF);
    return $c->api_error(503, 'the billing schema is not in the realm\'s database yet') unless $b->store->table_ok;
    my $limit = $c->param('limit') // 100;
    return $c->api_error(400, 'limit is a whole number from 1 to 1000') unless $limit =~ /^\d+$/ && $limit >= 1 && $limit <= 1000;
    my @c = $b->customers_view(q => $c->param('q'), limit => $limit);
    return $c->render(json => { items => \@c, total => scalar @c, mode => $b->mode });
}

# POST /billing/stripe/webhook: the raw body as it arrived (never decoded first), the Stripe-Signature header
sub webhook ($c) {
    $c->res->headers->cache_control('no-store');
    my $app = $c->app;
    return if elsewhere($c);
    my $b = core($app);
    return $c->render(json => { error => 'billing is not enabled here' }, status => 404) unless $b;
    my ($status, $json, $refused) = eval { $b->receive($c->req->body, $c->req->headers->header('Stripe-Signature')) };
    unless (defined $status) {
        $app->log->error('billing: the webhook failed: ' . ($@ // '?'));
        return $c->render(json => { error => 'the event could not be taken: Stripe retries it' }, status => 500);
    }
    if ($refused) {
        Hearth::App::Metrics::count($app, 'hearth_billing_webhook_refused_total');
        $app->log->warn('billing: webhook refused from ' . $c->tx->remote_address . ": $json->{error}");
    }
    return $c->render(json => $json, status => $status);
}

1;
