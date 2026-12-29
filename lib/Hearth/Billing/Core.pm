package Hearth::Billing::Core;
use v5.36;
use JSON::PP ();
use POSIX ();
use Hearth::Util qw(read_secret bool errmsg);
use Hearth::Billing::Stripe ();
use Hearth::Billing::Signature ();
use Hearth::Billing::Store ();
use Hearth::Billing::Catalog ();

# What billing does, for the verbs (Hearth::Billing), the API daemon (Hearth::API::Billing: the abilities and the webhook)
# and the tests alike (docs/billing.md). One object per use, on the realm's config and a database handle:
#
#   my $b = Hearth::Billing::Core->new(cfg => $loaded_cfg, dbh => $dbh);        # stripe => / ua => / now => for tests
#   $b->catalog_sync(dry_run => 0)         make or find the catalog in Stripe by lookup key, write the ids back
#   $b->checkout(account => {...}, product => 'storage-mail', blocks => 1, monthly => 0)   -> { url, session_id, ... }
#   $b->receive($raw_body, $signature_header)  -> ($status, $json): the webhook, verified, stored once, processed
#   $b->process_event($event_row)          fetch what the event names FRESH from Stripe and mirror it
#   $b->process_pending                    the stored events not processed yet (a retry after an error)
#   $b->reconcile                          events since the last seen, every customer's subscriptions and invoices, the endpoint
#
# Secrets: /etc/hearth/secrets/stripe.key (the restricted key) and stripe-webhook.secret (the endpoint's signing secret),
# 0640 root:hearth -- the API daemon (user hearth-api, group hearth) reads them for a Checkout and a webhook -- written
# from standard input only (hearth billing key, hearth billing webhook secret), carried by hearth export | import, never
# printed. Nothing here changes a limit or a standing: the entitlements are recorded, their effects come later.

# the events the endpoint asks for (hearth billing webhook register) and the reconcile lists
use constant EVENTS => [qw(checkout.session.completed checkout.session.expired customer.subscription.created customer.subscription.updated customer.subscription.deleted
                           customer.subscription.paused customer.subscription.resumed invoice.created invoice.finalized invoice.paid invoice.payment_failed
                           invoice.payment_action_required invoice.updated invoice.voided invoice.marked_uncollectible charge.refunded charge.dispute.created)];
use constant MAX_ATTEMPTS => 10;
use constant MAX_BODY => 1048576;      # a webhook body larger than this is not Stripe's

sub new ($class, %o) {
    my $self = bless { cfg => $o{cfg} // {}, dbh => $o{dbh}, stripe => $o{stripe}, ua => $o{ua}, now => $o{now}, secrets_dir => $o{secrets_dir} }, $class;
    return $self;
}
sub cfg ($self) { $self->{cfg} }
sub fcfg ($self) { my $f = ref $self->{cfg}{features} eq 'HASH' ? $self->{cfg}{features}{billing} : undef; return ref $f eq 'HASH' ? $f : {} }
sub enabled ($self) { return bool($self->fcfg->{enabled}) ? 1 : 0 }
sub mode ($self) { return $self->fcfg->{mode} // 'test' }
sub allow_live ($self) { return bool($self->fcfg->{allow_live}) ? 1 : 0 }
sub realm ($self) { return lc($self->{cfg}{realm} // $self->{cfg}{base_domain} // '') }
sub app_tag ($self) { my $a = $self->fcfg->{app}; return defined $a && $a =~ /^[a-z0-9][a-z0-9_.-]{0,39}$/ ? $a : 'hearth' }
sub now ($self) { return $self->{now} // time }
sub max_blocks ($self) { my $m = $self->fcfg->{max_blocks}; return defined $m && $m =~ /^\d+$/ && $m > 0 ? $m + 0 : 50 }
sub reconcile_hours ($self) { my $h = $self->fcfg->{reconcile_hours}; return defined $h && $h =~ /^\d+$/ && $h > 0 ? $h + 0 : 24 }
sub api_base ($self) { my $b = $self->fcfg->{api_base}; return defined $b && $b =~ m{^https?://[^\s/]+$} ? $b : Hearth::Billing::Stripe::BASE }

sub secrets_dir ($self) { return $self->{secrets_dir} // $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }
sub key_file ($self) { return $self->secrets_dir . '/stripe.key' }
sub webhook_secret_file ($self) { return $self->secrets_dir . '/stripe-webhook.secret' }
sub key ($self) { my $f = $self->key_file; return -r $f ? eval { read_secret($f) } : undef }
sub webhook_secret ($self) { my $f = $self->webhook_secret_file; return -r $f ? eval { read_secret($f) } : undef }

sub webhook_url ($self) { my $u = $self->fcfg->{webhook_url}; return defined $u && $u =~ m{^https://\S+$} ? $u : 'https://api.' . $self->realm . '/billing/stripe/webhook' }
sub return_url ($self) { return 'https://account.' . $self->realm . '/billing' }
sub dashboard_url ($self, $kind, $id) { return 'https://dashboard.stripe.com/' . ($self->mode eq 'test' ? 'test/' : '') . "$kind/$id" }

sub store ($self) { return $self->{store} //= Hearth::Billing::Store->new(dbh => $self->{dbh}) }
# the Stripe client: the mode guard is in its constructor (a key of the other mode, or live without allow_live, dies here)
# and in the database (the realm's mode recorded at the first call)
sub stripe ($self) {
    return $self->{stripe} if $self->{stripe};
    my $key = $self->key;
    die 'billing: no Stripe key here (' . $self->key_file . "): sudo hearth billing key < <file with the key>\n" unless defined $key;
    my $s = Hearth::Billing::Stripe->new(key => $key, mode => $self->mode, allow_live => $self->allow_live, base => $self->api_base, version => $self->fcfg->{stripe_version}, ($self->{ua} ? (ua => $self->{ua}) : ()));
    $self->store->record_mode($self->mode) if $self->{dbh};
    return $self->{stripe} = $s;
}
# the guard's verdict without a call: undef when a call may be made, else the sentence
sub refusal ($self) {
    return 'billing is not enabled here (features.billing; sudo hearth enable billing)' unless $self->enabled || $self->{stripe};
    return undef if $self->{stripe};
    my $key = $self->key;
    return 'no Stripe key here (' . $self->key_file . '): sudo hearth billing key < <file with the key>' unless defined $key;
    return Hearth::Billing::Stripe::guard_refusal($key, $self->mode, $self->allow_live);
}

sub catalog ($self) { return Hearth::Billing::Catalog::load($self->fcfg) }

sub _iso ($e) { return defined $e && $e =~ /^\d+$/ && $e > 0 ? POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime $e) : undef }
sub _err ($e) { return (errmsg($e) // '') =~ s/^billing: //r }

# ---- the catalog --------------------------------------------------------------------------------------------------------

sub catalog_seed ($self) { Hearth::Billing::Catalog::seed($self->store, $self->catalog); return 1 }
sub catalog_sync ($self, %o) {
    my $cat = $self->catalog;
    return Hearth::Billing::Catalog::sync(stripe => $self->stripe, store => $self->store, catalog => $cat, app => $self->app_tag, dry_run => $o{dry_run}, now => $self->now);
}
# what is on sale now, as the API and the page show it: the yearly price first
sub prices_on_sale ($self) {
    return map { { product => $_->{product}, name => $_->{product_name}, kind => $_->{kind}, unit => $_->{unit}, lookup_key => $_->{lookup_key}, interval => $_->{interval},
                   cents => $_->{cents} + 0, currency => $_->{currency}, words => money_words($_->{cents}, $_->{currency}, $_->{interval}),
                   ready => ($_->{stripe_price_id} ? JSON::PP::true : JSON::PP::false) } }
           grep { $_->{on_sale} } $self->store->prices;
}
sub money_words ($cents, $cur = 'usd', $interval = undef) {
    my $m = (lc($cur // 'usd') eq 'usd' ? '$' : uc($cur) . ' ') . sprintf('%d.%02d', int($cents / 100), $cents % 100);
    $m =~ s/\.00$//;
    return !defined $interval ? $m : $interval eq 'once' ? "$m once" : "$m/$interval";
}

# ---- customers and Checkout --------------------------------------------------------------------------------------------

# the account's Stripe customer in this mode, made the first time (email = the account's address, tagged with the realm)
sub ensure_customer ($self, $account) {
    my $st = $self->store;
    my $mode = $self->mode;
    if (my $c = $st->customer_for($account->{account_id}, $mode)) { return $c }
    my $dbh = $self->{dbh};
    # one maker at a time per account (two buttons pressed at once make one customer)
    my ($got) = $dbh->selectrow_array('SELECT pg_try_advisory_lock(hashtext(?))', undef, "hearth.billing.customer.$account->{account_id}");
    my $c = eval {
        die "billing: someone else is making this account's customer right now: try again in a moment\n" unless $got;
        $st->customer_for($account->{account_id}, $mode) // do {
            my $form = { email => $account->{email}, (defined $account->{display_name} && length $account->{display_name} ? (name => $account->{display_name}) : ()),
                         metadata => { app => $self->app_tag, realm => $self->realm, account_id => $account->{account_id} } };
            my $sc = $self->stripe->post('/v1/customers', $form, idempotency => 'hearth-customer-' . $self->app_tag . '-' . $self->realm . "-$mode-$account->{account_id}");
            $st->add_customer(account_id => $account->{account_id}, email => $account->{email}, stripe_customer_id => $sc->{id}, mode => $mode);
            $st->customer_for($account->{account_id}, $mode);
        };
    };
    my $e = $@;
    $dbh->selectrow_array('SELECT pg_advisory_unlock(hashtext(?))', undef, "hearth.billing.customer.$account->{account_id}") if $got;
    die $e unless $c;
    return $c;
}

# THE MONEY GUARD's door: a Checkout session -- a link to Stripe's own page where the person sees the price and confirms
# in a browser. Nothing is charged here and nothing is granted on the way back: only Stripe's webhook grants. Answers
# { url, session_id, expires_at, ... } or dies with words.
sub checkout ($self, %o) {
    my $account = $o{account} or die "billing: whose purchase?\n";
    die "billing: $account->{email} is not active\n" if defined $account->{status} && $account->{status} ne 'active';
    my $key = $o{product} // '';
    my $st = $self->store;
    my $prod = $st->product($key) or die "billing: no product '$key' in the catalog (hearth billing catalog show)\n";
    die "billing: $key is not for sale\n" unless $prod->{active};
    my $interval = $o{interval} // ($o{monthly} ? 'month' : 'year');
    my @p = grep { $_->{on_sale} && $_->{product} eq $key } $st->prices;
    my ($price) = grep { $_->{interval} eq $interval } @p;
    ($price) = grep { $_->{interval} eq 'once' } @p if !$price && !$o{monthly} && !defined $o{interval};
    die "billing: $key has no " . ($interval eq 'month' ? 'monthly' : $interval eq 'year' ? 'yearly' : $interval) . " price on sale\n" unless $price;
    die "billing: the price $price->{lookup_key} is not in Stripe yet: sudo hearth billing catalog sync\n" unless $price->{stripe_price_id};
    my $blocks = $o{blocks} // 1;
    die "billing: blocks is a whole number from 1 to " . $self->max_blocks . "\n" unless $blocks =~ /^\d+$/ && $blocks >= 1 && $blocks <= $self->max_blocks;
    $blocks = 1 unless $prod->{unit} eq 'block_100gb';
    if (my $why = $self->refusal) { die "billing: $why\n" }
    my $cust = $self->ensure_customer($account);
    my $mode = $self->mode;
    my $id = $st->add_checkout(account_id => $account->{account_id}, customer_id => $cust->{customer_id}, price_id => $price->{price_id}, lookup_key => $price->{lookup_key},
                               quantity => $blocks + 0, mode => $mode, asked_by => $o{asked_by} // $account->{email});
    my $tags = { app => $self->app_tag, realm => $self->realm, account_id => $account->{account_id}, hearth_checkout => $id, lookup_key => $price->{lookup_key} };
    my $once = $price->{interval} eq 'once';
    my $form = {
        mode => ($once ? 'payment' : 'subscription'),
        customer => $cust->{stripe_customer_id},
        client_reference_id => "$account->{account_id}",
        line_items => [ { price => $price->{stripe_price_id}, quantity => $blocks } ],
        billing_address_collection => 'required',
        success_url => $self->return_url . '?checkout=done&session={CHECKOUT_SESSION_ID}',
        cancel_url => $self->return_url . '?checkout=cancelled',
        metadata => $tags,
        ($once ? (payment_intent_data => { metadata => $tags }) : (subscription_data => { metadata => $tags })),
    };
    my $s = eval { $self->stripe->post('/v1/checkout/sessions', $form, idempotency => 'hearth-checkout-' . $self->app_tag . '-' . $self->realm . "-$mode-$id") };
    unless ($s && $s->{url}) {
        my $e = $@ ? _err($@) : 'Stripe answered no link';
        $st->update_checkout($id, state => 'failed', error => $e);
        die "billing: the checkout could not be made: $e\n";
    }
    $st->update_checkout($id, state => 'open', stripe_session_id => $s->{id}, url => $s->{url}, ($s->{expires_at} ? (expires_at => $s->{expires_at}) : ()));
    return { url => $s->{url}, session_id => $s->{id}, expires_at => _iso($s->{expires_at}), product => $key, lookup_key => $price->{lookup_key}, interval => $price->{interval},
             quantity => $blocks + 0, cents_each => $price->{cents} + 0, total_cents => $price->{cents} * $blocks, currency => $price->{currency}, mode => $mode,
             words => money_words($price->{cents} * $blocks, $price->{currency}, $price->{interval}) };
}

# ---- the webhook ----------------------------------------------------------------------------------------------------------

# a POST from Stripe: ($status, $json, $refused) -- refused (1) for a request whose signature or mode is wrong (counted by the
# daemon). The event is stored once by its id before anything else, then processed (fetched fresh); a repeat answers 200 at
# once; an error in processing is recorded on the row and retried by the timer -- Stripe gets 200 as soon as the row is stored.
sub receive ($self, $raw, $sig) {
    return (404, { error => 'billing is not enabled here' }) unless $self->enabled;
    return (413, { error => 'too large to be a Stripe event' }, 1) if length($raw // '') > MAX_BODY;
    my $secret = $self->webhook_secret;
    return (503, { error => 'no signing secret here (' . $self->webhook_secret_file . '): sudo hearth billing webhook secret' }) unless defined $secret;
    my ($ok, $why) = Hearth::Billing::Signature::verify($raw, $sig, $secret, now => $self->now);
    return (400, { error => "signature refused: $why" }, 1) unless $ok;
    my $ev = eval { JSON::PP->new->decode($raw) };
    return (400, { error => 'the body is not a JSON event' }, 1) unless ref $ev eq 'HASH' && ($ev->{id} // '') =~ /^evt_[A-Za-z0-9]+$/ && defined $ev->{type};
    my $live = $ev->{livemode} ? 'live' : 'test';
    return (400, { error => "a $live-mode event on a realm in " . $self->mode . ' mode: refused (the mode guard)' }, 1) if $live ne $self->mode;
    my $st = $self->store;
    my $stored = eval { $st->record_mode($self->mode); $st->add_event($ev, source => 'webhook') };
    return (503, { error => 'the event could not be stored: ' . _err($@) }) unless defined $stored;
    return (200, { received => JSON::PP::true, duplicate => JSON::PP::true }) unless $stored;
    my $row = $st->event($ev->{id});
    my $r = $self->process_one($row);
    return (200, { received => JSON::PP::true, processed => ($r->{ok} ? JSON::PP::true : JSON::PP::false) });
}

# ---- processing: never trust the event's copy; fetch the object fresh and mirror it ---------------------------------------

# one stored event, processed and marked: { ok, result } or { ok => 0, error }
sub process_one ($self, $row) {
    my $r = eval { $self->process_event($row) };
    if (defined $r) { $self->store->mark_event($row->{event_id}, result => $r); return { ok => 1, result => $r } }
    my $e = _err($@);
    eval { $self->store->mark_event($row->{event_id}, error => $e) };
    return { ok => 0, error => $e };
}
sub process_pending ($self, %o) {
    my @done;
    for my $row ($self->store->pending_events(max_attempts => MAX_ATTEMPTS, limit => $o{limit} // 200)) {
        push @done, { event_id => $row->{event_id}, type => $row->{type}, %{ $self->process_one($row) } };
    }
    return @done;
}

# what one event means; answers the words of what was done (the row's result), dies on a failure (retried)
sub process_event ($self, $row) {
    my $type = $row->{type} // '';
    my $obj = ref $row->{payload} eq 'HASH' && ref $row->{payload}{data} eq 'HASH' ? $row->{payload}{data}{object} // {} : {};
    my $id = $row->{object_id} // $obj->{id};
    if ($type =~ /^customer\.subscription\./) { return $self->sync_subscription($id) }
    if ($type =~ /^checkout\.session\./) { return $self->sync_checkout($id) }
    if ($type =~ /^invoice\./) {
        my $r = $self->sync_invoice($id);
        return $r;
    }
    if ($type =~ /^charge\./) { return 'recorded (charges are mirrored through their invoice)' }
    return "recorded ($type is not one Hearth acts on)";
}

# is a Stripe customer this realm's? its row, or -- the first sight of one a Checkout of ours made -- adopted from its tags
sub our_customer ($self, $stripe_customer_id, $tags = {}) {
    return undef unless defined $stripe_customer_id && !ref $stripe_customer_id;
    my $st = $self->store;
    my $c = $st->customer_by_stripe($stripe_customer_id);
    return $c if $c && $c->{mode} eq $self->mode;
    return undef if $c;
    return undef unless ref $tags eq 'HASH' && ($tags->{realm} // '') eq $self->realm && ($tags->{app} // '') eq $self->app_tag && ($tags->{account_id} // '') =~ /^\d+$/;
    my ($email) = $self->{dbh}->selectrow_array('SELECT email FROM identity.accounts WHERE account_id = ?', undef, $tags->{account_id});
    return undef unless defined $email;
    $st->add_customer(account_id => $tags->{account_id} + 0, email => $email, stripe_customer_id => $stripe_customer_id, mode => $self->mode);
    return $st->customer_by_stripe($stripe_customer_id);
}

# a Stripe status -> an entitlement's state (incomplete: none yet -- the first invoice is not paid)
sub entitlement_state ($status) {
    return 'active' if $status =~ /^(?:active|trialing)$/;
    return 'grace'  if $status eq 'past_due';
    return 'paused' if $status =~ /^(?:unpaid|paused|incomplete)$/;
    return 'ended';
}

# one subscription, fetched fresh and mirrored with its lines and entitlements, under a lock of its own (two events of the
# same subscription processed at once write one after the other, each from what Stripe said at that moment)
sub sync_subscription ($self, $sid, $given = undef) {
    die "billing: the event names no subscription\n" unless defined $sid && $sid =~ /^sub_[A-Za-z0-9]+$/;
    my $dbh = $self->{dbh};
    my $own_tx = $dbh->{AutoCommit};
    $dbh->begin_work if $own_tx;
    my $r = eval {
        $dbh->selectrow_array('SELECT pg_advisory_xact_lock(hashtext(?))', undef, "hearth.billing.sub.$sid");
        my $s = $given // $self->stripe->get("/v1/subscriptions/$sid");
        my $words = $self->mirror_subscription($s);
        $dbh->commit if $own_tx;
        $words;
    };
    unless (defined $r) { my $e = $@; eval { $dbh->rollback } if $own_tx; die $e }
    return $r;
}
sub mirror_subscription ($self, $s) {
    my $st = $self->store;
    my $cust = $self->our_customer($s->{customer}, $s->{metadata});
    return "subscription $s->{id}: not this realm's (its customer is no customer of " . $self->realm . ')' unless $cust;
    my @items = ref $s->{items} eq 'HASH' && ref $s->{items}{data} eq 'ARRAY' ? @{ $s->{items}{data} } : ();
    my $first = $items[0] // {};
    my $ps = $s->{current_period_start} // $first->{current_period_start};
    my $pe = $s->{current_period_end} // $first->{current_period_end};
    my $sub_id = $st->save_subscription(account_id => $cust->{account_id}, customer_id => $cust->{customer_id}, stripe_subscription_id => $s->{id}, mode => $self->mode,
                                        status => $s->{status} // 'unknown', current_period_start => $ps, current_period_end => $pe, cancel_at_period_end => ($s->{cancel_at_period_end} ? 1 : 0),
                                        canceled_at => $s->{canceled_at}, ended_at => $s->{ended_at}, created => $s->{created});
    my @rows = $st->set_items($sub_id, map {
        my $pid = ref $_->{price} eq 'HASH' ? $_->{price}{id} : $_->{price};
        my $p = $st->price_by_stripe($pid);
        { stripe_item_id => $_->{id}, stripe_price_id => $pid, price_id => ($p ? $p->{price_id} : undef), lookup_key => ($p ? $p->{lookup_key} : (ref $_->{price} eq 'HASH' ? $_->{price}{lookup_key} : undef)),
          quantity => $_->{quantity} // 1, kind => ($p ? $p->{kind} : undef) } } @items);
    my $state = entitlement_state($s->{status} // '');
    my $ends = $state eq 'ended' ? ($s->{ended_at} // $s->{canceled_at} // $self->now) : ($s->{cancel_at_period_end} ? ($s->{cancel_at} // $pe) : $s->{cancel_at});
    my @kept;
    my $n = 0;
    for my $i (@rows) {
        next unless defined $i->{kind} && defined $cust->{account_id};
        next if ($s->{status} // '') eq 'incomplete' && !$st->dbh->selectrow_array('SELECT 1 FROM billing.entitlements WHERE stripe_item_id = ?', undef, $i->{stripe_item_id});
        $st->save_entitlement(account_id => $cust->{account_id}, kind => $i->{kind}, quantity => $i->{quantity}, item_id => $i->{item_id}, stripe_item_id => $i->{stripe_item_id},
                              stripe_subscription_id => $s->{id}, state => $state, starts_at => $s->{start_date} // $s->{created}, ends_at => $ends);
        push @kept, $i->{stripe_item_id};
        $n++;
    }
    my $ended = $st->end_entitlements($s->{id}, @kept);
    return "subscription $s->{id} ($s->{status}) mirrored for " . ($cust->{account_email} // $cust->{email}) . ": " . scalar(@rows) . ' line' . (@rows == 1 ? '' : 's') . ", $n entitlement" . ($n == 1 ? '' : 's') . " $state" . ($ended ? ", $ended ended" : '');
}

sub _sub_of_invoice ($inv) {
    my $s = $inv->{subscription};
    $s = $s->{id} if ref $s eq 'HASH';
    if (!defined $s && ref $inv->{parent} eq 'HASH' && ref $inv->{parent}{subscription_details} eq 'HASH') { $s = $inv->{parent}{subscription_details}{subscription}; $s = $s->{id} if ref $s eq 'HASH' }
    return $s;
}
sub sync_invoice ($self, $iid, $given = undef) {
    die "billing: the event names no invoice\n" unless defined $iid && $iid =~ /^in_[A-Za-z0-9]+$/;
    my $inv = $given // $self->stripe->get("/v1/invoices/$iid");
    # an invoice paid or failed moves its subscription too: mirror that first, as Stripe has it now, so an invoice that arrives
    # before its subscription's own event is tied to it at once
    my $sid = _sub_of_invoice($inv);
    my $cid = ref $inv->{customer} eq 'HASH' ? $inv->{customer}{id} : $inv->{customer};
    my @w;
    push @w, $self->sync_subscription($sid) if defined $sid && !$given && $self->our_customer($cid, $inv->{metadata});
    unshift @w, $self->mirror_invoice($inv);
    return join '; ', @w;
}
sub mirror_invoice ($self, $inv) {
    my $st = $self->store;
    my $cid = ref $inv->{customer} eq 'HASH' ? $inv->{customer}{id} : $inv->{customer};
    my $cust = $self->our_customer($cid, $inv->{metadata});
    return "invoice $inv->{id}: not this realm's" unless $cust;
    my $sid = _sub_of_invoice($inv);
    my $sub = defined $sid ? $st->subscription_by_stripe($sid) : undef;
    my @lines = ref $inv->{lines} eq 'HASH' && ref $inv->{lines}{data} eq 'ARRAY' ? @{ $inv->{lines}{data} } : ();
    if (ref $inv->{lines} eq 'HASH' && $inv->{lines}{has_more} && !$self->{no_more_lines}) { @lines = eval { $self->stripe->list("/v1/invoices/$inv->{id}/lines", {}) } || @lines }
    my $tax = $inv->{tax};
    $tax = 0 + eval { my $t = 0; $t += ($_->{amount} // 0) for @{ $inv->{total_taxes} // [] }; $t } unless defined $tax;
    my (@l, $ps, $pe);
    for my $x (@lines) {
        my $pid = ref $x->{price} eq 'HASH' ? $x->{price}{id} : undef;
        $pid //= ref $x->{pricing} eq 'HASH' && ref $x->{pricing}{price_details} eq 'HASH' ? $x->{pricing}{price_details}{price} : undef;
        $pid = $pid->{id} if ref $pid eq 'HASH';
        my $p = $st->price_by_stripe($pid);
        my $amt = $x->{amount} // 0;
        my $per = ref $x->{period} eq 'HASH' ? $x->{period} : {};
        $ps = $per->{start} if defined $per->{start} && (!defined $ps || $per->{start} < $ps);
        $pe = $per->{end} if defined $per->{end} && (!defined $pe || $per->{end} > $pe);
        push @l, { stripe_line_id => $x->{id}, kind => ($amt < 0 ? 'credit' : $p && $p->{unit} eq 'block_100gb' ? 'block' : $p && $p->{unit} eq 'domain' ? 'domain' : 'other'),
                   description => $x->{description}, lookup_key => ($p ? $p->{lookup_key} : undef), quantity => $x->{quantity}, period_start => $per->{start}, period_end => $per->{end}, amount => $amt };
    }
    my $inv_id = $st->save_invoice(account_id => $cust->{account_id}, customer_id => $cust->{customer_id}, subscription_id => ($sub ? $sub->{subscription_id} : undef),
                                   stripe_invoice_id => $inv->{id}, mode => $self->mode, number => $inv->{number}, status => $inv->{status} // 'unknown', currency => $inv->{currency} // 'usd',
                                   period_start => $ps // $inv->{period_start}, period_end => $pe // $inv->{period_end}, subtotal => $inv->{subtotal}, tax => $tax, total => $inv->{total},
                                   amount_paid => $inv->{amount_paid}, amount_due => $inv->{amount_due}, hosted_url => $inv->{hosted_invoice_url}, pdf_url => $inv->{invoice_pdf}, created => $inv->{created});
    $st->set_invoice_lines($inv_id, @l);
    my $attempts = $inv->{attempt_count} // 0;
    if ($attempts > 0 || ($inv->{status} // '') eq 'paid') {
        my $status = ($inv->{status} // '') eq 'paid' ? 'succeeded' : (($inv->{status} // '') eq 'open' && $inv->{attempted}) ? 'failed' : 'pending';
        $st->save_payment(invoice_id => $inv_id, attempt => ($attempts || 1), method => undef, cents => (($inv->{status} // '') eq 'paid' ? $inv->{amount_paid} : $inv->{amount_due}) // 0, status => $status, failure => undef);
    }
    return "invoice $inv->{id} (" . ($inv->{number} // 'no number yet') . ", $inv->{status}) mirrored for " . ($cust->{account_email} // $cust->{email});
}

sub sync_checkout ($self, $csid) {
    die "billing: the event names no Checkout session\n" unless defined $csid && $csid =~ /^cs_[A-Za-z0-9_]+$/;
    my $st = $self->store;
    my $s = $self->stripe->get("/v1/checkout/sessions/$csid");
    my $row = $st->checkout_by_session($csid);
    my $tags = ref $s->{metadata} eq 'HASH' ? $s->{metadata} : {};
    return "checkout $csid: not this realm's" unless $row || (($tags->{realm} // '') eq $self->realm && ($tags->{app} // '') eq $self->app_tag);
    my $state = ($s->{status} // '') eq 'complete' ? 'complete' : ($s->{status} // '') eq 'expired' ? 'expired' : 'open';
    $st->update_checkout($row->{checkout_id}, state => $state) if $row && $row->{state} ne $state;
    my $cid = ref $s->{customer} eq 'HASH' ? $s->{customer}{id} : $s->{customer};
    my $cust = $self->our_customer($cid, { %$tags, account_id => ($tags->{account_id} // $s->{client_reference_id}) });
    if ($cust && ref $s->{customer_details} eq 'HASH' && ref $s->{customer_details}{address} eq 'HASH') { $st->set_customer_address($cust->{customer_id}, $s->{customer_details}{address}) }
    my @w = ("checkout $csid $state");
    my $sid = ref $s->{subscription} eq 'HASH' ? $s->{subscription}{id} : $s->{subscription};
    push @w, $self->sync_subscription($sid) if defined $sid;
    my $iid = ref $s->{invoice} eq 'HASH' ? $s->{invoice}{id} : $s->{invoice};
    push @w, $self->sync_invoice($iid) if defined $iid;
    return join '; ', @w;
}

# ---- the reconcile ----------------------------------------------------------------------------------------------------------

# events since the last one seen (stored once, processed), then every customer's subscriptions and invoices mirrored as Stripe
# has them, then the webhook endpoint checked: a missed or refused webhook heals within a day. Answers the summary.
sub reconcile ($self) {
    my $st = $self->store;
    my $stripe = $self->stripe;
    my %r = (events_seen => 0, events_new => 0, subscriptions => 0, invoices => 0, customers => 0, errors => []);
    my $since = $st->settings->{last_event_created} // ($self->now - 2 * 86400);
    my $newest;
    my @ev = eval { $stripe->list('/v1/events', { 'created[gt]' => $since, 'types[]' => EVENTS }, 20) };
    if ($@) { push @{ $r{errors} }, 'the events could not be listed: ' . _err($@) }
    for my $e (@ev) {
        $r{events_seen}++;
        $newest = $e->{created} if !defined $newest || ($e->{created} // 0) > $newest;
        next unless ($e->{livemode} ? 'live' : 'test') eq $self->mode;
        $r{events_new} += $st->add_event($e, source => 'reconcile');
    }
    my @p = $self->process_pending;
    $r{processed} = scalar grep { $_->{ok} } @p;
    push @{ $r{errors} }, map { "$_->{event_id} ($_->{type}): $_->{error}" } grep { !$_->{ok} } @p;
    my $custs = $self->{dbh}->selectall_arrayref('SELECT customer_id, stripe_customer_id FROM billing.customers WHERE mode = ? ORDER BY customer_id', { Slice => {} }, $self->mode);
    for my $c (@$custs) {
        $r{customers}++;
        my @subs = eval { $stripe->list('/v1/subscriptions', { customer => $c->{stripe_customer_id}, status => 'all' }, 5) };
        if ($@) { push @{ $r{errors} }, "$c->{stripe_customer_id}: subscriptions: " . _err($@); next }
        for my $s (@subs) { eval { $self->sync_subscription($s->{id}, $s); $r{subscriptions}++; 1 } or push @{ $r{errors} }, "$s->{id}: " . _err($@) }
        my $inv = eval { $stripe->get('/v1/invoices', { customer => $c->{stripe_customer_id}, limit => 24 }) };
        if (!$inv) { push @{ $r{errors} }, "$c->{stripe_customer_id}: invoices: " . _err($@); next }
        for my $i (@{ $inv->{data} // [] }) { eval { $self->mirror_invoice($i); $r{invoices}++; 1 } or push @{ $r{errors} }, "$i->{id}: " . _err($@) }
    }
    my $w = eval { $self->webhook_check };
    push @{ $r{errors} }, 'the webhook endpoint could not be checked: ' . _err($@) unless $w;
    $r{webhook} = $w ? ($w->{ok} ? 'registered' : $w->{said}) : 'unknown';
    $st->set_reconciled({ %r, at => _iso($self->now) }, $newest);
    return \%r;
}

# the endpoint at Stripe for this realm's address: recorded in billing.settings for the doctor and status
sub webhook_check ($self) {
    my $url = $self->webhook_url;
    my @all = $self->stripe->list('/v1/webhook_endpoints', {}, 5);
    my ($e) = grep { ($_->{url} // '') eq $url } @all;
    my %want = map { $_ => 1 } @{ +EVENTS };
    my $w;
    if (!$e) { $w = { url => $url, ok => JSON::PP::false, said => "no endpoint at Stripe for $url (sudo hearth billing webhook register)" } }
    else {
        my @ev = @{ $e->{enabled_events} // [] };
        my @missing = (grep { $_ eq '*' } @ev) ? () : grep { my $x = $_; !grep { $_ eq $x } @ev } sort keys %want;
        my $ok = ($e->{status} // '') eq 'enabled' && !@missing;
        $w = { url => $url, id => $e->{id}, status => $e->{status}, ok => ($ok ? JSON::PP::true : JSON::PP::false),
               said => $ok ? "the endpoint $e->{id} is enabled for every event billing reads" : ($e->{status} // '') ne 'enabled' ? "the endpoint $e->{id} is $e->{status}" : "the endpoint $e->{id} does not send " . join(', ', @missing) };
    }
    $w->{checked_at} = _iso($self->now);
    $self->store->set_webhook($w);
    return $w;
}

# make the endpoint at Stripe and write its signing secret straight into the secret file (Stripe shows it only this once)
sub webhook_register ($self, %o) {
    my $url = $o{url} // $self->webhook_url;
    die "billing: the endpoint is an https:// address\n" unless $url =~ m{^https://[^\s/]+/\S*$};
    my @all = $self->stripe->list('/v1/webhook_endpoints', {}, 5);
    if (my ($e) = grep { ($_->{url} // '') eq $url } @all) {
        return { said => "an endpoint for $url is there already ($e->{id}, $e->{status}); its signing secret is shown only when it is made: put it here with sudo hearth billing webhook secret (from the dashboard), or delete it in the dashboard and register again", id => $e->{id}, existed => 1 };
    }
    my $form = { url => $url, 'enabled_events[]' => EVENTS, description => 'Hearth billing (' . $self->realm . ')', metadata => { app => $self->app_tag, realm => $self->realm } };
    my $e = $self->stripe->post('/v1/webhook_endpoints', $form, idempotency => 'hearth-webhook-' . $self->app_tag . '-' . $self->realm . '-' . $self->mode);
    die "billing: Stripe made the endpoint $e->{id} but answered no signing secret: copy it from the dashboard into sudo hearth billing webhook secret\n" unless defined $e->{secret} && length $e->{secret};
    $o{write_secret}->($e->{secret}) if $o{write_secret};
    eval { $self->webhook_check };
    return { said => "made the endpoint $e->{id} for $url; its signing secret is in " . $self->webhook_secret_file, id => $e->{id}, existed => 0 };
}

# ---- what an account sees ---------------------------------------------------------------------------------------------------

sub account_view ($self, $account_id) {
    my $st = $self->store;
    my $mode = $self->mode;
    my $c = $st->customer_for($account_id, $mode);
    my @subs = $st->subscriptions_of($account_id, $mode);
    my $b = sub ($v) { $v ? JSON::PP::true : JSON::PP::false };
    return {
        enabled => JSON::PP::true, mode => $mode, customer => $b->($c),
        subscriptions => [ map { my $s = $_; { id => $s->{stripe_subscription_id}, status => $s->{status}, cancel_at_period_end => $b->($s->{cancel_at_period_end}),
                                               current_period_start => $s->{current_period_start}, current_period_end => $s->{current_period_end}, canceled_at => $s->{canceled_at}, ended_at => $s->{ended_at},
                                               items => [ map { { product => $_->{product}, name => $_->{product_name}, lookup_key => $_->{lookup_key}, quantity => ($_->{quantity} // 0) + 0,
                                                                  interval => $_->{interval}, cents => (defined $_->{cents} ? $_->{cents} + 0 : undef), currency => $_->{currency} } } @{ $s->{items} } ] } } @subs ],
        entitlements => [ map { { kind => $_->{kind}, quantity => $_->{quantity} + 0, subject => $_->{subject}, source => $_->{source}, state => $_->{state},
                                  starts_at => $_->{starts_at}, ends_at => $_->{ends_at} } } $st->entitlements_of($account_id) ],
        applied => JSON::PP::false,
        prices => [ $self->prices_on_sale ],
    };
}
sub invoices_view ($self, $account_id, %o) {
    return map { { number => $_->{number}, status => $_->{status}, currency => $_->{currency}, subtotal => $_->{subtotal} + 0, tax => $_->{tax} + 0, total => $_->{total} + 0,
                   amount_paid => $_->{amount_paid} + 0, amount_due => $_->{amount_due} + 0, period_start => $_->{period_start}, period_end => $_->{period_end}, created_at => $_->{stripe_created},
                   hosted_url => $_->{hosted_url}, pdf_url => $_->{pdf_url}, paid => ($_->{status} eq 'paid' ? JSON::PP::true : JSON::PP::false),
                   lines => [ map { { kind => $_->{kind}, description => $_->{description}, lookup_key => $_->{lookup_key}, quantity => (defined $_->{quantity} ? $_->{quantity} + 0 : undef), amount => $_->{amount} + 0,
                                      period_start => $_->{period_start}, period_end => $_->{period_end} } } @{ $_->{lines} } ] } } $self->store->invoices_of($account_id, $self->mode, %o);
}
sub customers_view ($self, %o) {
    return map { { customer_id => $_->{customer_id} + 0, account_id => (defined $_->{account_id} ? $_->{account_id} + 0 : undef), account => $_->{account_email}, email => $_->{email},
                   stripe_customer_id => $_->{stripe_customer_id}, mode => $_->{mode}, created_at => $_->{created_at}, live_subscriptions => $_->{live_subscriptions} + 0,
                   invoices => $_->{invoices} + 0, paid_cents => $_->{paid_cents} + 0, dashboard_url => $self->dashboard_url('customers', $_->{stripe_customer_id}) } } $self->store->customers(mode => $self->mode, %o);
}

1;
