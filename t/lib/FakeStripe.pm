package FakeStripe;
use v5.36;
use Mojolicious ();
use Mojo::JSON ();

# A Stripe double for the tests (docs/billing.md "Tests"): an in-process Mojolicious app answering the REST calls Hearth makes
# with objects shaped like Stripe's recorded answers (products, prices by lookup key, customers, Checkout sessions,
# subscriptions with their items, invoices with their lines, events, webhook endpoints). No network: a Mojo::UserAgent
# whose server is this app (ua() below). Every call is recorded (calls), Idempotency-Key replays answer the first answer
# again, and a request without a Bearer key of the test mode answers 401 the way Stripe does.
#
#   my $f = FakeStripe->new;  my $ua = $f->ua;          # Hearth::Billing::Stripe->new(..., base => '', ua => $ua)
#   $f->put(subscription => { id => 'sub_1', customer => 'cus_1', status => 'active', items => [...] });
#   $f->calls  -> [ [ 'POST', '/v1/products', { name => ..., metadata => { ... } } ], ... ]

my $SEQ = 1000;
sub new ($class, %o) {
    my $self = bless { obj => {}, calls => [], idem => {}, now => $o{now} // 1798000000, deny => $o{deny} // {} }, $class;
    $self->{app} = $self->_app;
    return $self;
}
sub ua ($self) { require Mojo::UserAgent; my $ua = Mojo::UserAgent->new; $ua->server->app($self->{app}); return $ua }
sub app ($self) { $self->{app} }
sub calls ($self) { $self->{calls} }
sub writes ($self) { return [ grep { $_->[0] eq 'POST' } @{ $self->{calls} } ] }
sub id ($self, $prefix) { return $prefix . '_fake' . ($SEQ++) }
sub put ($self, $kind, $o) { $self->{obj}{$kind}{ $o->{id} } = $o; return $o }
sub get_obj ($self, $kind, $id) { return $self->{obj}{$kind}{$id} }
sub all ($self, $kind) { return sort { ($a->{created} // 0) <=> ($b->{created} // 0) || $a->{id} cmp $b->{id} } values %{ $self->{obj}{$kind} // {} } }

# metadata[app]=x&line_items[0][price]=p -> { metadata => { app => 'x' }, line_items => [ { price => 'p' } ] }
sub unflatten ($pairs) {
    my %out;
    for my $pr (@$pairs) {
        my ($k, $v) = @$pr;
        my ($head, $rest) = $k =~ /^([^\[]+)((?:\[[^\]]*\])*)$/ ? ($1, $2) : ($k, '');
        my @keys = map { s/^\[|\]$//gr } ($rest =~ /(\[[^\]]*\])/g);
        if (!@keys) { $out{$head} = $v; next }
        my $ref = \$out{$head};
        for my $i (0 .. $#keys) {
            my $key = $keys[$i];
            if ($key eq '') { $$ref //= []; push @{ $$ref }, $v; last }
            if ($key =~ /^\d+$/) { $$ref //= []; $ref = \$$ref->[$key] } else { $$ref //= {}; $ref = \$$ref->{$key} }
            $$ref = $v if $i == $#keys;
        }
    }
    return \%out;
}

sub err ($c, $status, $msg, $type = 'invalid_request_error') { return $c->render(json => { error => { type => $type, message => $msg } }, status => $status) }
sub list_of ($self, $c, @all) {
    my $limit = $c->param('limit') // 10;
    if (my $after = $c->param('starting_after')) { my $i = 0; for (@all) { $i++; last if $_->{id} eq $after } splice(@all, 0, $i) }
    my @page = splice(@all, 0, $limit);
    return $c->render(json => { object => 'list', data => \@page, has_more => (@all ? Mojo::JSON->true : Mojo::JSON->false), url => $c->req->url->path->to_string });
}

sub _app ($self) {
    my $app = Mojolicious->new;
    $app->log->level('fatal');
    my $r = $app->routes;
    $app->hook(around_dispatch => sub ($next, $c) {
        my $req = $c->req;
        my $p = $req->method eq 'POST' ? $req->body_params->pairs : [];
        my $n = int(@$p / 2);
        my $form = unflatten([ map { [ $p->[2 * $_], $p->[2 * $_ + 1] ] } 0 .. $n - 1 ]);
        push @{ $self->{calls} }, [ $req->method, $req->url->path->to_string, $form, $req->headers->header('Idempotency-Key') ];
        my ($key) = ($req->headers->authorization // '') =~ /^Bearer\s+(\S+)$/;
        return err($c, 401, 'Invalid API Key provided', 'invalid_request_error') unless defined $key && $key =~ /^rk_test_/;
        if (my $deny = $self->{deny}{ $req->method . ' ' . $req->url->path->to_string }) {
            return err($c, 403, "The provided key 'rk_test_*********xyz' does not have the required permissions for this endpoint on account 'acct_fake'. Having the '$deny' permission would allow this request to continue.", 'invalid_request_error');
        }
        my $idem = $req->headers->header('Idempotency-Key');
        if (defined $idem && $req->method eq 'POST' && (my $was = $self->{idem}{$idem})) { $self->{replays}++; return $c->render(json => $was->[1], status => $was->[0]) }
        $c->stash(form => $form, idem => $idem);
        $next->();
        $self->{idem}{$idem} = [ $c->res->code, $c->res->json ] if defined $idem && $req->method eq 'POST';
    });
    my $now = sub { $self->{now} };
    $r->get('/v1/account' => sub ($c) { $c->render(json => { id => 'acct_fake', object => 'account', charges_enabled => Mojo::JSON->false, country => 'US' }) });
    # ---- products
    $r->get('/v1/products' => sub ($c) { $self->list_of($c, $self->all('product')) });
    $r->get('/v1/products/:id' => sub ($c) { my $o = $self->get_obj(product => $c->param('id')) or return err($c, 404, 'No such product: ' . $c->param('id')); $c->render(json => $o) });
    $r->post('/v1/products' => sub ($c) {
        my $f = $c->stash('form');
        return err($c, 400, 'Missing required param: name.') unless defined $f->{name};
        my $o = $self->put(product => { id => $self->id('prod'), object => 'product', active => (($f->{active} // 'true') eq 'true' ? Mojo::JSON->true : Mojo::JSON->false), name => $f->{name}, description => $f->{description}, metadata => $f->{metadata} // {}, created => $now->(), livemode => Mojo::JSON->false });
        $c->render(json => $o);
    });
    $r->post('/v1/products/:id' => sub ($c) {
        my $o = $self->get_obj(product => $c->param('id')) or return err($c, 404, 'No such product');
        my $f = $c->stash('form');
        $o->{$_} = $f->{$_} for grep { exists $f->{$_} } qw(name description);
        $o->{active} = $f->{active} eq 'true' ? Mojo::JSON->true : Mojo::JSON->false if exists $f->{active};
        $c->render(json => $o);
    });
    # ---- prices
    $r->get('/v1/prices' => sub ($c) {
        my @lk = @{ $c->every_param('lookup_keys[]') };
        my @all = $self->all('price');
        @all = grep { my $p = $_; grep { ($p->{lookup_key} // '') eq $_ } @lk } @all if @lk;
        my $act = $c->param('active');
        @all = grep { ($_->{active} ? 'true' : 'false') eq $act } @all if defined $act;
        $self->list_of($c, @all);
    });
    $r->post('/v1/prices' => sub ($c) {
        my $f = $c->stash('form');
        return err($c, 400, 'No such product: ' . ($f->{product} // '')) unless $self->get_obj(product => $f->{product} // '');
        if (defined $f->{lookup_key} && grep { ($_->{lookup_key} // '') eq $f->{lookup_key} && $_->{active} } $self->all('price')) { return err($c, 400, "A price (price_x) already uses that lookup key.") }
        my $o = $self->put(price => { id => $self->id('price'), object => 'price', active => Mojo::JSON->true, product => $f->{product}, unit_amount => $f->{unit_amount} + 0, currency => $f->{currency},
                                     lookup_key => $f->{lookup_key}, nickname => $f->{nickname}, metadata => $f->{metadata} // {}, created => $now->(), livemode => Mojo::JSON->false,
                                     type => ($f->{recurring} ? 'recurring' : 'one_time'), recurring => ($f->{recurring} ? { interval => $f->{recurring}{interval}, interval_count => 1 } : undef) });
        $c->render(json => $o);
    });
    $r->post('/v1/prices/:id' => sub ($c) {
        my $o = $self->get_obj(price => $c->param('id')) or return err($c, 404, 'No such price');
        my $f = $c->stash('form');
        $o->{active} = $f->{active} eq 'true' ? Mojo::JSON->true : Mojo::JSON->false if exists $f->{active};
        $c->render(json => $o);
    });
    # ---- customers
    $r->post('/v1/customers' => sub ($c) {
        my $f = $c->stash('form');
        my $o = $self->put(customer => { id => $self->id('cus'), object => 'customer', email => $f->{email}, name => $f->{name}, metadata => $f->{metadata} // {}, created => $now->(), livemode => Mojo::JSON->false });
        $c->render(json => $o);
    });
    $r->get('/v1/customers/:id' => sub ($c) { my $o = $self->get_obj(customer => $c->param('id')) or return err($c, 404, 'No such customer'); $c->render(json => $o) });
    # ---- Checkout
    $r->post('/v1/checkout/sessions' => sub ($c) {
        my $f = $c->stash('form');
        return err($c, 400, 'No such customer: ' . ($f->{customer} // '')) unless $self->get_obj(customer => $f->{customer} // '');
        return err($c, 400, 'You must provide at least one recurring price in `subscription` mode when using prices.') unless ref $f->{line_items} eq 'ARRAY' && $self->get_obj(price => $f->{line_items}[0]{price} // '');
        my $id = 'cs_test_' . ($SEQ++) . 'fakeSession';
        my $o = $self->put(checkout_session => { id => $id, object => 'checkout.session', mode => $f->{mode}, status => 'open', payment_status => 'unpaid', customer => $f->{customer},
                                                client_reference_id => $f->{client_reference_id}, metadata => $f->{metadata} // {}, url => "https://checkout.stripe.com/c/pay/$id#fid", expires_at => $now->() + 86400,
                                                success_url => $f->{success_url}, cancel_url => $f->{cancel_url}, subscription => undef, invoice => undef, livemode => Mojo::JSON->false,
                                                line_items_asked => $f->{line_items}, subscription_data => $f->{subscription_data}, created => $now->() });
        $c->render(json => { %$o, line_items_asked => undef, subscription_data => undef });
    });
    $r->get('/v1/checkout/sessions/:id' => sub ($c) { my $o = $self->get_obj(checkout_session => $c->param('id')) or return err($c, 404, 'No such checkout.session'); $c->render(json => $o) });
    # ---- subscriptions, invoices
    $r->get('/v1/subscriptions/:id' => sub ($c) { my $o = $self->get_obj(subscription => $c->param('id')) or return err($c, 404, 'No such subscription'); $c->render(json => $o) });
    $r->get('/v1/subscriptions' => sub ($c) { my $cu = $c->param('customer'); $self->list_of($c, grep { !defined $cu || ($_->{customer} // '') eq $cu } $self->all('subscription')) });
    $r->get('/v1/invoices/:id' => sub ($c) { my $o = $self->get_obj(invoice => $c->param('id')) or return err($c, 404, 'No such invoice'); $c->render(json => $o) });
    $r->get('/v1/invoices' => sub ($c) { my $cu = $c->param('customer'); $self->list_of($c, reverse grep { !defined $cu || ($_->{customer} // '') eq $cu } $self->all('invoice')) });
    # ---- events, endpoints
    $r->get('/v1/events' => sub ($c) {
        my $gt = $c->param('created[gt]') // 0;
        my @types = @{ $c->every_param('types[]') };
        $self->list_of($c, reverse grep { ($_->{created} // 0) > $gt && (!@types || do { my $e = $_; grep { $_ eq $e->{type} } @types }) } $self->all('event'));
    });
    $r->get('/v1/webhook_endpoints' => sub ($c) { $self->list_of($c, $self->all('webhook_endpoint')) });
    $r->post('/v1/webhook_endpoints' => sub ($c) {
        my $f = $c->stash('form');
        my $o = $self->put(webhook_endpoint => { id => $self->id('we'), object => 'webhook_endpoint', url => $f->{url}, enabled_events => $f->{'enabled_events'} // [], status => 'enabled', metadata => $f->{metadata} // {}, created => $now->(), livemode => Mojo::JSON->false });
        $c->render(json => { %$o, secret => 'whsec_fakeSigningSecretFromStripe1234' });
    });
    $r->any('/*whatever' => sub ($c) { err($c, 404, 'Unrecognized request URL (' . $c->req->method . ': ' . $c->req->url->path . ').') });
    return $app;
}

# ---- helpers for a test: Stripe's side of a purchase --------------------------------------------------------------------

# the person paid on the Checkout page: a subscription with one item, its first invoice paid, the session complete
sub complete_checkout ($self, $session_id, %o) {
    my $s = $self->get_obj(checkout_session => $session_id) or die "no session $session_id";
    my $li = $s->{line_items_asked}[0];
    my $price = $self->get_obj(price => $li->{price});
    my $t = $o{at} // $self->{now};
    my $period_end = $t + ($price->{recurring} && $price->{recurring}{interval} eq 'month' ? 30 * 86400 : 365 * 86400);
    my $sub = $self->put(subscription => { id => $o{sub_id} // $self->id('sub'), object => 'subscription', customer => $s->{customer}, status => $o{status} // 'active', cancel_at_period_end => Mojo::JSON->false,
                                           cancel_at => undef, canceled_at => undef, ended_at => undef, start_date => $t, created => $t, livemode => Mojo::JSON->false, metadata => ($s->{subscription_data} // {})->{metadata} // {},
                                           items => { object => 'list', data => [ { id => $self->id('si'), object => 'subscription_item', price => $price, quantity => $li->{quantity} // 1, current_period_start => $t, current_period_end => $period_end } ] } });
    my $inv = $self->put(invoice => { id => $self->id('in'), object => 'invoice', customer => $s->{customer}, status => 'paid', number => 'FAKE-' . ($SEQ++), currency => 'usd', attempt_count => 1, attempted => Mojo::JSON->true,
                                      subtotal => $price->{unit_amount} * ($li->{quantity} // 1), total => $price->{unit_amount} * ($li->{quantity} // 1), total_taxes => [], amount_paid => $price->{unit_amount} * ($li->{quantity} // 1),
                                      amount_due => $price->{unit_amount} * ($li->{quantity} // 1), hosted_invoice_url => 'https://invoice.stripe.com/i/fake', invoice_pdf => 'https://pay.stripe.com/invoice/fake/pdf',
                                      created => $t, period_start => $t, period_end => $t, livemode => Mojo::JSON->false, metadata => {},
                                      parent => { type => 'subscription_details', subscription_details => { subscription => $sub->{id} } },
                                      lines => { object => 'list', has_more => Mojo::JSON->false, data => [ { id => $self->id('il'), amount => $price->{unit_amount} * ($li->{quantity} // 1), description => ($li->{quantity} // 1) . ' x ' . ($price->{nickname} // 'item'),
                                                                                                            quantity => $li->{quantity} // 1, period => { start => $t, end => $period_end }, pricing => { price_details => { price => $price->{id} } } } ] } });
    @$s{qw(status payment_status subscription invoice)} = ('complete', 'paid', $sub->{id}, $inv->{id});
    $s->{customer_details} = { email => 'x@example.com', address => { country => 'US', state => 'TX', postal_code => '75001' } };
    return ($sub, $inv);
}

# an event as Stripe sends it, the object's copy inside (which Hearth never trusts)
sub event ($self, $type, $obj, %o) {
    my $e = { id => $o{id} // ('evt_' . ($SEQ++) . 'fake'), object => 'event', type => $type, api_version => '2026-12-16.endive', created => $o{created} // $self->{now}, livemode => ($o{livemode} ? Mojo::JSON->true : Mojo::JSON->false),
              data => { object => { %$obj } }, pending_webhooks => 1 };
    $self->put(event => $e) unless $o{no_store};
    return $e;
}

1;
