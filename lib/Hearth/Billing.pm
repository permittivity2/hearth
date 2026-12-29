package Hearth::Billing;
use v5.36;
use parent 'Hearth::Module';
use JSON::PP ();
use POSIX ();
use Hearth::Util qw(table errmsg bool write_secret);
use Hearth::DB::Client;
use Hearth::Billing::Core;
use Hearth::Billing::Stripe ();
use Hearth::Billing::Catalog ();

# Feature module `billing` (docs/billing.md): the paid services' foundation. Stripe keeps the money -- the card, the
# charge, the retries, the invoice PDF -- and Hearth keeps the meaning: the catalog (products and prices by lookup key),
# which account is which Stripe customer, the subscriptions, invoices and payments mirrored, and the entitlements they
# give (recorded only: nothing changes a limit or a standing in this release). A purchase is a Checkout link the person
# confirms on Stripe's own page; Stripe tells the realm what happened through the webhook at
# https://api.<realm>/billing/stripe/webhook (the api feature's daemon, on the nodes that run billing too), and the
# nightly reconcile asks Stripe for anything missed. OFF by default; inert when off: no timer, no call, the abilities
# answer that billing is not enabled.
#
#   features:
#     billing:
#       enabled: true
#       mode: test                 # test (the default) or live: must be the key's own (rk_test_... / rk_live_...)
#       allow_live: false          # live mode is refused unless this is true
#       app: hearth                # metadata[app] on every Stripe object Hearth makes (the realm is metadata[realm])
#       max_blocks: 50             # the most 100 GB blocks one Checkout may buy
#       reconcile_hours: 24        # the reconcile runs when the last is older than this (hearth-billing.timer)
#       webhook_url: https://...   # the endpoint's address (default https://api.<realm>/billing/stripe/webhook)
#       catalog: [...]             # the products and prices, replacing the default (Hearth::Billing::Catalog)
#       stripe_version: ...        # pin Stripe's API version (default: the account's)
#       api_base: https://api.stripe.com   # a test double's address in the smoke test; nothing else should set it

use constant LOCK => 'hearth.billing.run';

sub init ($self, %o) {
    $self->{connect} = $o{connect};      # tests: sub ($cfg) -> dbh
    $self->{stripe}  = $o{stripe};       # tests: a Hearth::Billing::Stripe on a fake
    $self->{ua}      = $o{ua};
    $self->{now}     = $o{now};
}

sub verbs ($self) {
    return (
        { name => 'status', args => '[--offline]', summary => 'the mode, the key (its kind only), the webhook secret, the catalog in Stripe, customers, subscriptions, the events, the last reconcile and the endpoint; asks Stripe who the key belongs to unless --offline', code => 'cmd_status', root => 1, read => 1 },
        { name => 'key', summary => 'set the Stripe key (a restricted key, rk_test_... or rk_live_...) from standard input: sudo hearth billing key < <file>; never on a command line', code => 'cmd_key', root => 1 },
        { name => 'catalog', args => 'show', summary => 'the catalog: every product and price with its lookup key and whether Stripe has it', code => 'cmd_catalog', root => 1, read => 1 },
        { name => 'catalog', args => 'sync [--dry-run]', summary => 'make or find every product and price in Stripe by its lookup key, archive the retired ones, write the Stripe ids back (--dry-run: only reads Stripe)', code => 'cmd_catalog', root => 1 },
        { name => 'checkout', args => '<email> <product> [--blocks N] [--monthly]', summary => 'a Checkout link for an account to buy a product (the yearly price unless --monthly): the person opens it and confirms on Stripe\'s page -- nothing is charged here', code => 'cmd_checkout', root => 1 },
        { name => 'customers', args => '[--q <text>]', summary => 'the Stripe customers of this realm and mode: account, customer id, live subscriptions, invoices, paid', code => 'cmd_customers', root => 1, read => 1 },
        { name => 'events', args => '[--errors] [--pending] [--limit N]', summary => 'the webhook events received (and found by the reconcile): type, when, processed, the result or the error', code => 'cmd_events', root => 1, read => 1 },
        { name => 'events', args => 'process', summary => 'process the stored events that are not processed yet (each fetched fresh from Stripe)', code => 'cmd_events', root => 1 },
        { name => 'events', args => 'replay <event_id>', summary => 'process one stored event again (its object fetched fresh from Stripe)', code => 'cmd_events', root => 1 },
        { name => 'reconcile', summary => 'ask Stripe for the events since the last one seen and every customer\'s subscriptions and invoices, mirror them, check the webhook endpoint', code => 'cmd_reconcile', root => 1 },
        { name => 'webhook', args => 'status', summary => 'the endpoint at Stripe for https://api.<realm>/billing/stripe/webhook: there, enabled, the events it sends; and whether the signing secret is here', code => 'cmd_webhook', root => 1, read => 1 },
        { name => 'webhook', args => 'register [--url <url>] [--confirm <url>]', summary => 'make the endpoint at Stripe and write its signing secret straight into the secret file (shown by Stripe only once; live mode needs --confirm <the url>)', code => 'cmd_webhook', root => 1 },
        { name => 'webhook', args => 'secret', summary => 'set the endpoint\'s signing secret (whsec_...) from standard input, for an endpoint made in the dashboard', code => 'cmd_webhook', root => 1 },
        { name => 'run', summary => 'the timer\'s run (hearth-billing.timer, every 10 minutes): the events not processed yet, and the reconcile once a day; one node of the realm at a time', code => 'cmd_run', root => 1 },
    );
}

# ---- the parts ------------------------------------------------------------------------------------------------------------

sub dbh ($self) { return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load) }
sub core ($self) {
    return $self->{core} //= Hearth::Billing::Core->new(cfg => $self->config->load, dbh => $self->dbh, stripe => $self->{stripe}, ua => $self->{ua}, now => $self->{now});
}
sub ready ($self) {
    my $b = $self->core;
    die "billing: the billing schema is not in the database yet (billing 001-005): sudo hearth apply on a database node\n" unless $b->store->table_ok;
    return $b;
}
sub _say_json ($self, $d) { $self->json($d); return 0 }
sub _set_secret_file ($self, $path, $value) {
    write_secret($path, $value);
    my $gid = (getgrnam('hearth'))[2];
    if (defined $gid) { chown 0, $gid, $path; chmod 0640, $path }     # the API daemon reads it (user hearth-api, group hearth)
    return $path;
}

# ---- verbs -----------------------------------------------------------------------------------------------------------------

sub cmd_key ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth billing key   (the key is read from standard input: sudo hearth billing key < <file>)\n" if @args;
    my $k = $self->read_secret_stdin('Stripe key');
    my $km = Hearth::Billing::Stripe::key_mode($k) or die "billing: that is not a Stripe secret or restricted key (rk_test_..., rk_live_..., sk_...)\n";
    my $b = $self->core;
    if (my $why = Hearth::Billing::Stripe::guard_refusal($k, $b->mode, $b->allow_live)) { die "billing: not set -- $why\n" }
    if ($self->dry_run) { $self->say("would set the Stripe key (a $km key)"); return 0 }
    $self->_set_secret_file($b->key_file, $k);
    $self->say("billing: the Stripe key is set (" . Hearth::Billing::Stripe::key_shown($k) . ' in ' . $b->key_file . ", 0640 root:hearth); hearth export | hearth import carries it to the realm's other billing nodes");
    return 0;
}

sub cmd_webhook ($self, @args) {
    my $o = $self->getopts(\@args, 'url=s', 'confirm=s');
    my $sub = shift(@args) // 'status';
    my $b = $self->core;
    if ($sub eq 'secret') {
        die "usage: hearth billing webhook secret   (from standard input)\n" if @args;
        my $s = $self->read_secret_stdin('webhook signing secret');
        die "billing: a signing secret starts whsec_\n" unless $s =~ /^whsec_[A-Za-z0-9+\/=_-]{8,}$/;
        if ($self->dry_run) { $self->say('would set the webhook signing secret'); return 0 }
        $self->_set_secret_file($b->webhook_secret_file, $s);
        $self->say('billing: the webhook signing secret is set (' . $b->webhook_secret_file . ', 0640 root:hearth); the API daemon reads it on the next event');
        return 0;
    }
    if ($sub eq 'register') {
        die "usage: hearth billing webhook register [--url <url>] [--confirm <url>]\n" if @args;
        my $url = $o->{url} // $b->webhook_url;
        die "billing: a live endpoint is made only on purpose: hearth billing webhook register --confirm $url\n" if $b->mode eq 'live' && ($o->{confirm} // '') ne $url;
        if ($self->dry_run) { $self->say("would make the endpoint for $url at Stripe (" . $b->mode . ' mode) and write its signing secret into ' . $b->webhook_secret_file); return 0 }
        $self->ready;
        my $r = $b->webhook_register(url => $url, write_secret => sub ($s) { $self->_set_secret_file($b->webhook_secret_file, $s) });
        return $self->_say_json($r) if $self->opt('json');
        $self->say("billing: $r->{said}");
        return 0;
    }
    if ($sub eq 'status') {
        die "usage: hearth billing webhook status\n" if @args;
        $self->ready;
        my $w = $b->webhook_check;
        my $have = defined $b->webhook_secret ? 1 : 0;
        return $self->_say_json({ %$w, secret_here => ($have ? JSON::PP::true : JSON::PP::false) }) if $self->opt('json');
        $self->say("billing: $w->{said}", 'billing: the signing secret is ' . ($have ? 'here (' . $b->webhook_secret_file . ')' : 'NOT here: sudo hearth billing webhook secret (or webhook register makes the endpoint and writes it)'));
        return $w->{ok} && $have ? 0 : 1;
    }
    die "usage: hearth billing webhook status|register|secret\n";
}

sub cmd_catalog ($self, @args) {
    my $sub = shift(@args) // 'show';
    $self->getopts(\@args);
    die "usage: hearth billing catalog show|sync [--dry-run]\n" if @args || $sub !~ /^(?:show|sync)$/;
    my $b = $self->ready;
    if ($sub eq 'show') {
        # the catalog as the config says it, with what the database knows of each in Stripe: nothing is written
        my %db = map { $_->{lookup_key} => $_ } $b->store->prices;
        my %dp = map { $_->{key} => $_ } $b->store->products;
        my @rows;
        for my $p (@{ $b->catalog }) {
            for my $r (@{ $p->{prices} }) {
                push @rows, { product => $p->{key}, name => $p->{name}, kind => $p->{kind}, unit => $p->{unit}, lookup_key => $r->{lookup_key}, cents => $r->{cents}, currency => $r->{currency},
                              interval => $r->{interval}, on_sale => (Hearth::Billing::Catalog::retired($r, $p, $b->now) ? JSON::PP::false : JSON::PP::true),
                              stripe_product_id => ($dp{ $p->{key} } // {})->{stripe_product_id}, stripe_price_id => ($db{ $r->{lookup_key} } // {})->{stripe_price_id} };
            }
        }
        return $self->_say_json({ items => \@rows, total => scalar @rows }) if $self->opt('json');
        $self->say(table([ 'PRODUCT', 'LOOKUP KEY', 'PRICE', 'ON SALE', 'STRIPE' ],
            map { [ $_->{product}, $_->{lookup_key}, Hearth::Billing::Core::money_words($_->{cents}, $_->{currency}, $_->{interval}), ($_->{on_sale} ? 'yes' : 'no'), $_->{stripe_price_id} // 'not yet (catalog sync)' ] } @rows));
        return 0;
    }
    my $r = $b->catalog_sync(dry_run => $self->dry_run);
    return $self->_say_json($r) if $self->opt('json');
    $self->say(map { "billing: $_" } @{ $r->{lines} });
    $self->say_err(map { "billing: $_" } @{ $r->{errors} });
    return @{ $r->{errors} } ? 1 : 0;
}

sub cmd_checkout ($self, @args) {
    my $o = $self->getopts(\@args, 'blocks=i', 'monthly');
    die "usage: hearth billing checkout <email> <product> [--blocks N] [--monthly]\n" unless @args == 2;
    my ($email, $product) = @args;
    my $b = $self->ready;
    require Hearth::Identity::Store;
    my $a = Hearth::Identity::Store->new(dbh => $self->dbh)->find(lc $email) or die "billing: no account $email\n";
    if ($self->dry_run) { $self->say("would make a Checkout link for $a->{email} to buy $product" . ($o->{blocks} ? " x $o->{blocks}" : '') . ($o->{monthly} ? ' (monthly)' : ' (yearly)')); return 0 }
    my $r = $b->checkout(account => $a, product => $product, blocks => $o->{blocks} // 1, monthly => $o->{monthly}, asked_by => 'root on ' . (eval { $self->cli->node->hostname } // 'a node'));
    return $self->_say_json($r) if $self->opt('json');
    $self->say("billing: a Checkout link for $a->{email}: $r->{words} for $r->{quantity} x $r->{product} ($r->{mode} mode; the link lasts until " . ($r->{expires_at} // 'Stripe says') . ')', $r->{url},
               'billing: nothing is charged until the person confirms on that page; the purchase is recorded when Stripe\'s webhook says it is paid');
    return 0;
}

sub cmd_customers ($self, @args) {
    my $o = $self->getopts(\@args, 'q=s');
    die "usage: hearth billing customers [--q <text>]\n" if @args;
    my $b = $self->ready;
    my @c = $b->customers_view(q => $o->{q});
    return $self->_say_json({ items => \@c, total => scalar @c }) if $self->opt('json');
    unless (@c) { $self->say('billing: no customers yet (' . $b->mode . ' mode)'); return 0 }
    $self->say(table([ 'ACCOUNT', 'CUSTOMER', 'SINCE', 'LIVE SUBS', 'INVOICES', 'PAID' ],
        map { [ $_->{account} // "(deleted; $_->{email})", $_->{stripe_customer_id}, substr($_->{created_at} // '', 0, 10), $_->{live_subscriptions}, $_->{invoices}, Hearth::Billing::Core::money_words($_->{paid_cents}) ] } @c));
    return 0;
}

sub cmd_events ($self, @args) {
    my $o = $self->getopts(\@args, 'errors', 'pending', 'limit=i');
    my $b = $self->ready;
    if (@args && $args[0] eq 'process') {
        die "usage: hearth billing events process\n" if @args > 1;
        if ($self->dry_run) { $self->say('would process ' . scalar($b->store->pending_events(max_attempts => Hearth::Billing::Core::MAX_ATTEMPTS)) . ' event(s)'); return 0 }
        my @r = $b->process_pending;
        return $self->_say_json({ items => \@r }) if $self->opt('json');
        $self->say(@r ? map { "$_->{event_id} $_->{type}: " . ($_->{ok} ? $_->{result} : "FAILED: $_->{error}") } @r : 'billing: no event waits');
        return (grep { !$_->{ok} } @r) ? 1 : 0;
    }
    if (@args && $args[0] eq 'replay') {
        die "usage: hearth billing events replay <event_id>\n" unless @args == 2;
        my $row = $b->store->event($args[1]) or die "billing: no stored event $args[1] (hearth billing events)\n";
        if ($self->dry_run) { $self->say("would process $row->{event_id} ($row->{type}) again"); return 0 }
        my $r = $b->process_one($row);
        return $self->_say_json($r) if $self->opt('json');
        $self->say("$row->{event_id} $row->{type}: " . ($r->{ok} ? $r->{result} : "FAILED: $r->{error}"));
        return $r->{ok} ? 0 : 1;
    }
    die "usage: hearth billing events [--errors] [--pending] [--limit N] | process | replay <event_id>\n" if @args;
    my @e = $b->store->events(errors => $o->{errors}, pending => $o->{pending}, limit => $o->{limit});
    return $self->_say_json({ items => [ map { my %x = %$_; delete $x{payload}; \%x } @e ], counts => $b->store->event_counts }) if $self->opt('json');
    unless (@e) { $self->say('billing: no events'); return 0 }
    $self->say(table([ 'EVENT', 'TYPE', 'RECEIVED', 'FROM', 'PROCESSED', 'SAYS' ],
        map { [ $_->{event_id}, $_->{type}, $_->{received_at}, $_->{source}, $_->{processed_at} // ($_->{attempts} ? "no ($_->{attempts} tries)" : 'not yet'), $_->{error} ? "ERROR: $_->{error}" : $_->{result} // '' ] } @e));
    return 0;
}

sub cmd_reconcile ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth billing reconcile\n" if @args;
    my $b = $self->ready;
    if ($self->dry_run) { $self->say('would ask Stripe for the events since the last one seen and every customer\'s subscriptions and invoices'); return 0 }
    my $r = $self->locked(sub { $b->reconcile }) // { skipped => 'another node is running billing now' };
    return $self->_say_json($r) if $self->opt('json');
    return do { $self->say("billing: $r->{skipped}"); 0 } if $r->{skipped};
    $self->say(sprintf('billing: reconciled: %d event(s) listed, %d new, %d processed; %d customer(s), %d subscription(s), %d invoice(s) mirrored; the webhook endpoint: %s',
                       @$r{qw(events_seen events_new processed customers subscriptions invoices)}, $r->{webhook}));
    $self->say_err(map { "billing: $_" } @{ $r->{errors} });
    return @{ $r->{errors} } ? 1 : 0;
}

# one node of the realm at a time (a database advisory lock): the code's answer, or undef when another node holds it
sub locked ($self, $code) {
    my $dbh = $self->dbh;
    my ($got) = $dbh->selectrow_array('SELECT pg_try_advisory_lock(hashtext(?))', undef, LOCK);
    return undef unless $got;
    my $r = eval { $code->() };
    my $e = $@;
    $dbh->selectrow_array('SELECT pg_advisory_unlock(hashtext(?))', undef, LOCK);
    die $e unless defined $r;
    return $r;
}

sub cmd_run ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth billing run\n" if @args;
    my $b = $self->ready;
    if (my $why = $b->refusal) { $self->say("billing: nothing to run: $why") unless $self->opt('quiet'); return 0 }
    if ($self->dry_run) { $self->say('would process the waiting events and reconcile if due'); return 0 }
    my $r = $self->locked(sub {
        my @p = $b->process_pending;
        my $last = $b->store->settings->{last_reconcile_epoch};
        my $rec = (!defined $last || $b->now - $last >= $b->reconcile_hours * 3600) ? $b->reconcile : undef;
        { processed => \@p, reconcile => $rec };
    });
    return $self->_say_json($r // { skipped => 1 }) if $self->opt('json');
    return 0 unless $r;
    my @l = map { "$_->{event_id} $_->{type}: " . ($_->{ok} ? $_->{result} : "FAILED: $_->{error}") } @{ $r->{processed} };
    push @l, sprintf('reconciled: %d new event(s), %d subscription(s), %d invoice(s); %d error(s)', $r->{reconcile}{events_new}, $r->{reconcile}{subscriptions}, $r->{reconcile}{invoices}, scalar @{ $r->{reconcile}{errors} }) if $r->{reconcile};
    $self->say(map { "billing: $_" } @l) if @l && !$self->opt('quiet');
    return 0;
}

sub cmd_status ($self, @args) {
    my $o = $self->getopts(\@args, 'offline');
    die "usage: hearth billing status [--offline]\n" if @args;
    my $b = $self->ready;
    my $key = $b->key;
    my %s = (mode => $b->mode, live_allowed => ($b->allow_live ? JSON::PP::true : JSON::PP::false), realm => $b->realm, app => $b->app_tag,
             key => (defined $key ? Hearth::Billing::Stripe::key_shown($key) : undef), key_mode => (defined $key ? Hearth::Billing::Stripe::key_mode($key) : undef),
             refusal => $b->refusal, webhook_secret => (defined $b->webhook_secret ? JSON::PP::true : JSON::PP::false), webhook_url => $b->webhook_url);
    my $set = $b->store->settings;
    $s{recorded_mode} = $set->{mode};
    $s{webhook} = $set->{webhook};
    $s{last_reconcile_at} = $set->{last_reconcile_at};
    $s{counts} = $b->store->counts($b->mode);
    $s{events} = $b->store->event_counts;
    if (!$o->{offline} && !$s{refusal}) {
        my $acct = eval { $b->stripe->get('/v1/account') };
        if ($acct) { $s{stripe_account} = $acct->{id}; $s{charges_enabled} = $acct->{charges_enabled} ? JSON::PP::true : JSON::PP::false; eval { $b->store->set_account($acct->{id}) } }
        else { $s{stripe_error} = Hearth::Billing::Core::_err($@) }
    }
    return $self->_say_json(\%s) if $self->opt('json');
    my $c = $s{counts};
    $self->say("billing: $s{mode} mode" . ($s{recorded_mode} && $s{recorded_mode} ne $s{mode} ? " (the realm's records are $s{recorded_mode}-mode: REFUSED)" : '') . " for the realm $s{realm} (metadata app=$s{app})",
               '  key: ' . ($s{key} // 'NOT here (sudo hearth billing key < <file>)') . ($s{refusal} && defined $key ? " -- REFUSED: $s{refusal}" : ''),
               (defined $s{stripe_account} ? "  Stripe account: $s{stripe_account}" . ($s{charges_enabled} ? '' : ' (charges not enabled yet: the dashboard\'s onboarding)') : ()),
               (defined $s{stripe_error} ? "  Stripe: $s{stripe_error}" : ()),
               "  catalog: $c->{products_synced} of $c->{products} products and $c->{prices_synced} of $c->{prices} prices in Stripe",
               "  customers: $c->{customers}; subscriptions: $c->{active_subscriptions} active of $c->{subscriptions}; invoices: $c->{invoices}; entitlements: $c->{entitlements} (recorded; no effect in this release)",
               "  events: $s{events}{total} received, $s{events}{pending} waiting" . ($s{events}{failing} ? ", $s{events}{failing} failing" : '') . (defined $s{events}{last_received_at} ? ", the last at $s{events}{last_received_at}" : ''),
               '  webhook: ' . ($set->{webhook}{said} // "not checked yet ($s{webhook_url})") . '; signing secret ' . ($s{webhook_secret} ? 'here' : 'NOT here'),
               '  reconcile: ' . ($s{last_reconcile_at} // 'never yet'));
    return $s{refusal} ? 1 : 0;
}

# ---- the doctor ------------------------------------------------------------------------------------------------------------

sub check ($self) {
    my (@p, @n);
    my $cfg = eval { $self->config->load } // {};
    return { problems => [], notes => [] } unless bool(($cfg->{features}{billing} // {})->{enabled});
    unless ($self->{connect} || (ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} })) { return { problems => [], notes => [ 'billing needs the realm\'s database (a database: block, or the db feature)' ] } }
    return { problems => [], notes => [] } unless $self->{connect} || Hearth::DB::Client::secret_readable($cfg);
    my $b = eval { $self->core } or return { problems => [ 'billing: ' . errmsg($@) ], notes => [] };
    my $st = $b->store;
    return { problems => [], notes => [ 'billing: the billing schema is not in the database yet (billing 001-005): sudo hearth apply on a database node' ] } unless eval { $st->table_ok };
    my $key = $b->key;
    my $c = eval { $st->counts($b->mode) } // {};
    if (!defined $key) {
        my $m = 'billing: no Stripe key here (' . $b->key_file . '): sudo hearth billing key < <file with the key>';
        if (($c->{customers} // 0) > 0) { push @p, $m } else { push @n, $m }
    }
    elsif (my $why = Hearth::Billing::Stripe::guard_refusal($key, $b->mode, $b->allow_live)) { push @p, "billing: every call to Stripe is refused: $why" }
    my $set = eval { $st->settings } // {};
    push @p, "billing: the realm's billing records are $set->{mode}-mode and this node is configured " . $b->mode . ': refused until they agree' if defined $set->{mode} && $set->{mode} ne $b->mode;
    push @n, 'billing: Stripe\'s webhooks arrive at the api feature\'s daemon: enable billing on the nodes that run api (this one does not)' unless bool(($cfg->{features}{api} // {})->{enabled});
    if (defined $key) {
        push @n, 'billing: no webhook signing secret here (' . $b->webhook_secret_file . '): sudo hearth billing webhook register (or webhook secret)' unless defined $b->webhook_secret;
        my $w = $set->{webhook} // {};
        if (!$w->{checked_at}) { push @n, 'billing: the webhook endpoint has not been checked yet (the reconcile does it; hearth billing webhook status)' }
        elsif (!$w->{ok}) { push @n, "billing: $w->{said}" }
        my $last = $set->{last_reconcile_epoch};
        my $age = defined $last ? (time - $last) / 3600 : undef;
        if (!defined $age) { push @n, 'billing: never reconciled yet (hearth-billing.timer does it daily; hearth billing reconcile now)' }
        elsif ($age > 3 * $b->reconcile_hours) { push @p, sprintf('billing: the last reconcile was %.0f hours ago (hearth-billing.timer; journalctl -u hearth-billing)', $age) }
        elsif ($age > 1.5 * $b->reconcile_hours) { push @n, sprintf('billing: the last reconcile was %.0f hours ago', $age) }
        my $last_r = $set->{last_reconcile};
        push @n, 'billing: the last reconcile had ' . scalar(@{ $last_r->{errors} }) . ' error(s): ' . $last_r->{errors}[0] if ref $last_r eq 'HASH' && ref $last_r->{errors} eq 'ARRAY' && @{ $last_r->{errors} };
    }
    my $ev = eval { $st->event_counts } // {};
    push @p, "billing: $ev->{given_up} webhook event(s) failed " . Hearth::Billing::Core::MAX_ATTEMPTS . ' times and are not retried: hearth billing events --errors, then events replay <id>' if $ev->{given_up};
    push @n, "billing: $ev->{failing} webhook event(s) failing, retried by the timer (hearth billing events --errors)" if ($ev->{failing} // 0) > ($ev->{given_up} // 0);
    push @n, 'billing: live mode' if $b->mode eq 'live';
    push @n, 'billing: features.billing.api_base points at ' . $b->api_base . ', not Stripe (a test double)' if $b->api_base ne Hearth::Billing::Stripe::BASE;
    return { problems => \@p, notes => \@n };
}

sub status_text ($self) {
    my $cfg = eval { $self->config->load } or return undef;
    return undef unless ref $cfg->{database} eq 'HASH' && Hearth::DB::Client::secret_readable($cfg);
    my $b = eval { $self->core } or return undef;
    my $c = eval { $b->store->table_ok ? $b->store->counts($b->mode) : undef } or return undef;
    return sprintf('%s mode, %d of %d prices in Stripe, %d customer%s, %d active subscription%s', $b->mode, $c->{prices_synced}, $c->{prices}, $c->{customers}, $c->{customers} == 1 ? '' : 's', $c->{active_subscriptions}, $c->{active_subscriptions} == 1 ? '' : 's');
}

1;
