package Hearth::Billing::Store;
use v5.36;
use JSON::PP ();

# The billing schema (schema/billing/001-005; docs/billing.md) on one database handle: the settings row, the catalog,
# customers, Checkout sessions, the mirror of subscriptions, invoices and payments, the entitlements derived from them,
# and the webhook events. Plain SQL, no Stripe here: Hearth::Billing::Core decides, this writes. Times come in as epochs
# (Stripe's) and go out as ISO 8601 UTC strings (the API's).

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { $self->{dbh} }
my $J = JSON::PP->new->canonical->allow_nonref;

sub table_ok ($self) { my ($r) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('billing.stripe_events') IS NOT NULL") }; return $r ? 1 : 0 }

# a timestamptz column as ISO 8601 UTC
sub iso_sql ($col) { return "to_char($col AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')" }
sub _rows ($self, $sql, @b) { return @{ $self->{dbh}->selectall_arrayref($sql, { Slice => {} }, @b) } }
sub _row ($self, $sql, @b) { return $self->{dbh}->selectrow_hashref($sql, undef, @b) }
sub _ts ($epoch) { return defined $epoch && $epoch =~ /^\d+$/ && $epoch > 0 ? $epoch + 0 : undef }

# ---- the settings row -------------------------------------------------------------------------------------------------

sub settings ($self) {
    my $r = $self->_row('SELECT mode, currency, grace_days, stripe_account, webhook, last_event_created, last_reconcile, ' . iso_sql('last_reconcile_at') . ' AS last_reconcile_at, '
                        . 'extract(epoch FROM last_reconcile_at)::bigint AS last_reconcile_epoch FROM billing.settings WHERE id = 1') // {};
    $r->{$_} = defined $r->{$_} ? $J->decode($r->{$_}) : undef for qw(webhook last_reconcile);
    $r->{webhook} //= {};
    return $r;
}
sub set_webhook ($self, $w) { $self->{dbh}->do('UPDATE billing.settings SET webhook = ?::jsonb, updated_at = now() WHERE id = 1', undef, $J->encode($w)) }
sub set_account ($self, $acct) { $self->{dbh}->do('UPDATE billing.settings SET stripe_account = ?, updated_at = now() WHERE id = 1', undef, $acct) }
sub set_reconciled ($self, $summary, $last_event) {
    $self->{dbh}->do('UPDATE billing.settings SET last_reconcile_at = now(), last_reconcile = ?::jsonb, last_event_created = GREATEST(COALESCE(last_event_created, 0), COALESCE(?::bigint, 0)), updated_at = now() WHERE id = 1',
                     undef, $J->encode($summary), $last_event);
}
# the mode guard's half in the database: the first call records the realm's mode; a later node of the other mode is refused
sub record_mode ($self, $mode) {
    my $dbh = $self->{dbh};
    $dbh->do('UPDATE billing.settings SET mode = ?, updated_at = now() WHERE id = 1 AND mode IS NULL', undef, $mode);
    my ($have) = $dbh->selectrow_array('SELECT mode FROM billing.settings WHERE id = 1');
    die "billing: this realm's billing records are $have-mode and this node says $mode: refused (features.billing.mode, the key)\n" if defined $have && $have ne $mode;
    return 1;
}

# ---- the catalog --------------------------------------------------------------------------------------------------------

sub products ($self) { return $self->_rows('SELECT product_id, key, name, description, kind, unit, active, stripe_product_id, ' . iso_sql('synced_at') . ' AS synced_at FROM billing.products ORDER BY product_id') }
sub product ($self, $key) { return $self->_row('SELECT product_id, key, name, description, kind, unit, active, stripe_product_id FROM billing.products WHERE key = ?', $key) }
sub save_product ($self, %p) {
    return $self->{dbh}->selectrow_array(
        'INSERT INTO billing.products (key, name, description, kind, unit, active) VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description, kind = EXCLUDED.kind, unit = EXCLUDED.unit, active = EXCLUDED.active
         RETURNING product_id', undef, @p{qw(key name description kind unit)}, $p{active} ? 1 : 0);
}
sub set_product_stripe ($self, $key, $id) { $self->{dbh}->do('UPDATE billing.products SET stripe_product_id = ?, synced_at = now() WHERE key = ?', undef, $id, $key) }

sub prices ($self, %o) {
    my @w; my @b;
    if (defined $o{product}) { push @w, 'p.key = ?'; push @b, $o{product} }
    return $self->_rows('SELECT r.price_id, r.lookup_key, r.cents, r.currency, r.interval, r.tax_inclusive, r.active, r.stripe_price_id, p.key AS product, p.kind, p.unit, p.name AS product_name, '
                        . iso_sql('r.starts_at') . ' AS starts_at, ' . iso_sql('r.ends_at') . ' AS ends_at, ' . iso_sql('r.synced_at') . ' AS synced_at, '
                        . '(r.active AND r.starts_at <= now() AND (r.ends_at IS NULL OR r.ends_at > now())) AS on_sale '
                        . 'FROM billing.prices r JOIN billing.products p USING (product_id)' . (@w ? ' WHERE ' . join(' AND ', @w) : '') . ' ORDER BY p.product_id, r.interval DESC, r.price_id', @b);
}
sub price ($self, $lookup) { my ($r) = grep { $_->{lookup_key} eq $lookup } $self->prices; return $r }
sub price_by_stripe ($self, $id) { return undef unless defined $id; my ($r) = grep { ($_->{stripe_price_id} // '') eq $id } $self->prices; return $r }
sub save_price ($self, %p) {
    return $self->{dbh}->selectrow_array(
        'INSERT INTO billing.prices (product_id, lookup_key, cents, currency, interval, tax_inclusive, starts_at, ends_at, active)
         VALUES (?, ?, ?, ?, ?, ?, COALESCE(?::timestamptz, now()), ?::timestamptz, ?)
         ON CONFLICT (lookup_key) DO UPDATE SET product_id = EXCLUDED.product_id, cents = EXCLUDED.cents, currency = EXCLUDED.currency, interval = EXCLUDED.interval,
             tax_inclusive = EXCLUDED.tax_inclusive, starts_at = COALESCE(?::timestamptz, billing.prices.starts_at), ends_at = EXCLUDED.ends_at, active = EXCLUDED.active
         RETURNING price_id', undef, @p{qw(product_id lookup_key cents currency interval tax_inclusive starts_at ends_at)}, $p{active} ? 1 : 0, $p{starts_at});
}
sub set_price_stripe ($self, $lookup, $id) { $self->{dbh}->do('UPDATE billing.prices SET stripe_price_id = ?, synced_at = now() WHERE lookup_key = ?', undef, $id, $lookup) }

# ---- customers ----------------------------------------------------------------------------------------------------------

my $CUST = 'SELECT c.customer_id, c.account_id, c.email, c.stripe_customer_id, c.mode, c.country, c.state, c.postcode, ' . iso_sql('c.created_at') . ' AS created_at, a.email AS account_email FROM billing.customers c LEFT JOIN identity.accounts a USING (account_id)';
sub customer_for ($self, $account_id, $mode) { return $self->_row("$CUST WHERE c.account_id = ? AND c.mode = ?", $account_id, $mode) }
sub customer_by_stripe ($self, $id) { return $self->_row("$CUST WHERE c.stripe_customer_id = ?", $id) }
sub add_customer ($self, %c) {
    return $self->{dbh}->selectrow_array('INSERT INTO billing.customers (account_id, email, stripe_customer_id, mode) VALUES (?, ?, ?, ?)
                                          ON CONFLICT (stripe_customer_id) DO UPDATE SET account_id = COALESCE(billing.customers.account_id, EXCLUDED.account_id) RETURNING customer_id',
                                         undef, @c{qw(account_id email stripe_customer_id mode)});
}
sub set_customer_address ($self, $customer_id, $a) {
    $self->{dbh}->do('UPDATE billing.customers SET country = ?, state = ?, postcode = ? WHERE customer_id = ?', undef, $a->{country}, $a->{state}, $a->{postal_code}, $customer_id);
}
# the administrator's list: every customer of the mode, newest first, with the counts the page shows (q: part of an address)
sub customers ($self, %o) {
    my @w = ('c.mode = ?'); my @b = ($o{mode});
    if (defined $o{q} && length $o{q}) { push @w, '(lower(c.email) LIKE ? OR lower(a.email) LIKE ? OR c.stripe_customer_id = ?)'; my $q = '%' . lc($o{q}) =~ s/([%_\\])/\\$1/gr . '%'; push @b, $q, $q, $o{q} }
    my $limit = $o{limit} // 100; $limit = 100 unless $limit =~ /^\d+$/;
    return $self->_rows("SELECT x.*, (SELECT count(*) FROM billing.subscriptions s WHERE s.customer_id = x.customer_id AND s.status IN ('active', 'trialing', 'past_due')) AS live_subscriptions,
                                (SELECT count(*) FROM billing.invoices i WHERE i.customer_id = x.customer_id) AS invoices,
                                (SELECT COALESCE(sum(amount_paid), 0) FROM billing.invoices i WHERE i.customer_id = x.customer_id) AS paid_cents
                         FROM ($CUST WHERE " . join(' AND ', @w) . " ORDER BY c.customer_id DESC LIMIT $limit) x ORDER BY x.customer_id DESC", @b);
}

# ---- Checkout sessions --------------------------------------------------------------------------------------------------

sub add_checkout ($self, %c) {
    return $self->{dbh}->selectrow_array('INSERT INTO billing.checkouts (account_id, customer_id, price_id, lookup_key, quantity, mode, asked_by) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING checkout_id',
                                         undef, @c{qw(account_id customer_id price_id lookup_key quantity mode asked_by)});
}
sub update_checkout ($self, $id, %c) {
    my @k = grep { exists $c{$_} } qw(state stripe_session_id url error);
    my @set = map { "$_ = ?" } @k;
    push @set, 'expires_at = to_timestamp(?)' if exists $c{expires_at};
    push @set, 'completed_at = now()' if ($c{state} // '') eq 'complete';
    return unless @set;
    $self->{dbh}->do('UPDATE billing.checkouts SET ' . join(', ', @set) . ' WHERE checkout_id = ?', undef, (map { $c{$_} } @k), (exists $c{expires_at} ? ($c{expires_at}) : ()), $id);
}
sub checkout_by_session ($self, $sid) { return $self->_row('SELECT * FROM billing.checkouts WHERE stripe_session_id = ?', $sid) }

# ---- events -------------------------------------------------------------------------------------------------------------

# stored once by its id: 1 when this call stored it, 0 when it was there already (a repeat)
sub add_event ($self, $ev, %o) {
    my $obj = ref $ev->{data} eq 'HASH' && ref $ev->{data}{object} eq 'HASH' ? $ev->{data}{object} : {};
    my $n = $self->{dbh}->do('INSERT INTO billing.stripe_events (event_id, type, livemode, api_version, stripe_created, object_type, object_id, source, payload)
                              VALUES (?, ?, ?, ?, to_timestamp(?), ?, ?, ?, ?::jsonb) ON CONFLICT (event_id) DO NOTHING',
                             undef, $ev->{id}, $ev->{type} // '?', ($ev->{livemode} ? 1 : 0), $ev->{api_version}, _ts($ev->{created}) // 0, $obj->{object}, $obj->{id}, $o{source} // 'webhook', $J->encode($ev));
    return ($n // 0) > 0 ? 1 : 0;
}
my $EV = 'SELECT event_id, type, livemode, api_version, object_type, object_id, source, attempts, result, error, payload, ' . iso_sql('received_at') . ' AS received_at, '
       . iso_sql('processed_at') . ' AS processed_at, ' . iso_sql('stripe_created') . ' AS created_at, extract(epoch FROM stripe_created)::bigint AS created_epoch FROM billing.stripe_events';
sub _ev ($r) { $r->{payload} = $J->decode($r->{payload}) if defined $r->{payload} && !ref $r->{payload}; $r->{livemode} = $r->{livemode} ? 1 : 0; return $r }
sub event ($self, $id) { my $r = $self->_row("$EV WHERE event_id = ?", $id); return $r ? _ev($r) : undef }
# the events not processed yet, oldest first (Stripe's time), that have not failed too often
sub pending_events ($self, %o) {
    return map { _ev($_) } $self->_rows("$EV WHERE processed_at IS NULL AND attempts < ? ORDER BY stripe_created, received_at LIMIT ?", $o{max_attempts} // 10, $o{limit} // 200);
}
sub events ($self, %o) {
    my @w; my @b;
    push @w, 'error IS NOT NULL' if $o{errors};
    push @w, 'processed_at IS NULL' if $o{pending};
    my $limit = $o{limit} // 50; $limit = 50 unless $limit =~ /^\d+$/;
    return map { _ev($_) } $self->_rows("$EV" . (@w ? ' WHERE ' . join(' AND ', @w) : '') . " ORDER BY received_at DESC LIMIT $limit", @b);
}
sub mark_event ($self, $id, %o) {
    if (defined $o{error}) { $self->{dbh}->do('UPDATE billing.stripe_events SET attempts = attempts + 1, error = ? WHERE event_id = ?', undef, substr($o{error}, 0, 2000), $id) }
    else { $self->{dbh}->do('UPDATE billing.stripe_events SET attempts = attempts + 1, error = NULL, processed_at = now(), result = ? WHERE event_id = ?', undef, substr($o{result} // 'done', 0, 2000), $id) }
}
sub event_counts ($self) {
    return $self->_row("SELECT count(*) AS total, count(*) FILTER (WHERE processed_at IS NULL) AS pending, count(*) FILTER (WHERE processed_at IS NULL AND error IS NOT NULL) AS failing,
                               count(*) FILTER (WHERE processed_at IS NULL AND attempts >= 10) AS given_up, " . iso_sql('max(received_at)') . " AS last_received_at FROM billing.stripe_events");
}

# ---- the mirror: subscriptions, their lines, entitlements -----------------------------------------------------------------

sub subscription_by_stripe ($self, $id) { return $self->_row('SELECT * FROM billing.subscriptions WHERE stripe_subscription_id = ?', $id) }
sub save_subscription ($self, %s) {
    return $self->{dbh}->selectrow_array(
        'INSERT INTO billing.subscriptions (account_id, customer_id, stripe_subscription_id, mode, status, current_period_start, current_period_end, cancel_at_period_end, canceled_at, ended_at, stripe_created, last_synced_at)
         VALUES (?, ?, ?, ?, ?, to_timestamp(?), to_timestamp(?), ?, to_timestamp(?), to_timestamp(?), to_timestamp(?), now())
         ON CONFLICT (stripe_subscription_id) DO UPDATE SET account_id = COALESCE(EXCLUDED.account_id, billing.subscriptions.account_id), customer_id = COALESCE(EXCLUDED.customer_id, billing.subscriptions.customer_id),
             status = EXCLUDED.status, current_period_start = EXCLUDED.current_period_start, current_period_end = EXCLUDED.current_period_end, cancel_at_period_end = EXCLUDED.cancel_at_period_end,
             canceled_at = EXCLUDED.canceled_at, ended_at = EXCLUDED.ended_at, stripe_created = COALESCE(EXCLUDED.stripe_created, billing.subscriptions.stripe_created), last_synced_at = now()
         RETURNING subscription_id', undef,
        @s{qw(account_id customer_id stripe_subscription_id mode status)}, _ts($s{current_period_start}), _ts($s{current_period_end}), ($s{cancel_at_period_end} ? 1 : 0),
        _ts($s{canceled_at}), _ts($s{ended_at}), _ts($s{created}));
}
# the lines of a subscription, replaced by what Stripe says now: answers [ { item_id, stripe_item_id, price_id, lookup_key, quantity } ]
sub set_items ($self, $sub_id, @items) {
    my $dbh = $self->{dbh};
    my @keep = map { $_->{stripe_item_id} } @items;
    if (@keep) { $dbh->do('DELETE FROM billing.subscription_items WHERE subscription_id = ? AND NOT (stripe_item_id = ANY (?))', undef, $sub_id, \@keep) }
    else { $dbh->do('DELETE FROM billing.subscription_items WHERE subscription_id = ?', undef, $sub_id) }
    my @out;
    for my $i (@items) {
        my ($id) = $dbh->selectrow_array('INSERT INTO billing.subscription_items (subscription_id, stripe_item_id, price_id, stripe_price_id, lookup_key, quantity) VALUES (?, ?, ?, ?, ?, ?)
                                          ON CONFLICT (stripe_item_id) DO UPDATE SET subscription_id = EXCLUDED.subscription_id, price_id = EXCLUDED.price_id, stripe_price_id = EXCLUDED.stripe_price_id,
                                              lookup_key = EXCLUDED.lookup_key, quantity = EXCLUDED.quantity RETURNING item_id', undef,
                                         $sub_id, @$i{qw(stripe_item_id price_id stripe_price_id lookup_key)}, $i->{quantity} // 1);
        push @out, { %$i, item_id => $id };
    }
    return @out;
}
# one entitlement per subscription line (source stripe), kept in step with it
sub save_entitlement ($self, %e) {
    return $self->{dbh}->selectrow_array(
        'INSERT INTO billing.entitlements (account_id, kind, quantity, source, item_id, stripe_item_id, stripe_subscription_id, state, starts_at, ends_at, updated_at)
         VALUES (?, ?, ?, \'stripe\', ?, ?, ?, ?, to_timestamp(?), to_timestamp(?), now())
         ON CONFLICT (stripe_item_id) DO UPDATE SET account_id = EXCLUDED.account_id, kind = EXCLUDED.kind, quantity = EXCLUDED.quantity, item_id = EXCLUDED.item_id,
             state = EXCLUDED.state, starts_at = COALESCE(EXCLUDED.starts_at, billing.entitlements.starts_at), ends_at = EXCLUDED.ends_at,
             updated_at = CASE WHEN (billing.entitlements.state, billing.entitlements.quantity, billing.entitlements.ends_at) IS DISTINCT FROM (EXCLUDED.state, EXCLUDED.quantity, EXCLUDED.ends_at) THEN now() ELSE billing.entitlements.updated_at END
         RETURNING entitlement_id', undef, @e{qw(account_id kind quantity item_id stripe_item_id stripe_subscription_id state)}, _ts($e{starts_at}), _ts($e{ends_at}));
}
# the lines gone from a subscription: their entitlements end (kept, as the record)
sub end_entitlements ($self, $stripe_sub_id, @keep_stripe_items) {
    return $self->{dbh}->do("UPDATE billing.entitlements SET state = 'ended', ends_at = COALESCE(ends_at, now()), updated_at = now()
                             WHERE stripe_subscription_id = ? AND state <> 'ended' AND NOT (stripe_item_id = ANY (?))", undef, $stripe_sub_id, [ @keep_stripe_items ]) + 0;
}

# ---- the mirror: invoices, lines, payments ----------------------------------------------------------------------------------

sub save_invoice ($self, %i) {
    return $self->{dbh}->selectrow_array(
        'INSERT INTO billing.invoices (account_id, customer_id, subscription_id, stripe_invoice_id, mode, number, status, currency, period_start, period_end, subtotal, tax, total, amount_paid, amount_due, hosted_url, pdf_url, stripe_created, last_synced_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, to_timestamp(?), to_timestamp(?), ?, ?, ?, ?, ?, ?, ?, to_timestamp(?), now())
         ON CONFLICT (stripe_invoice_id) DO UPDATE SET account_id = COALESCE(EXCLUDED.account_id, billing.invoices.account_id), customer_id = COALESCE(EXCLUDED.customer_id, billing.invoices.customer_id),
             subscription_id = COALESCE(EXCLUDED.subscription_id, billing.invoices.subscription_id), number = EXCLUDED.number, status = EXCLUDED.status, currency = EXCLUDED.currency,
             period_start = EXCLUDED.period_start, period_end = EXCLUDED.period_end, subtotal = EXCLUDED.subtotal, tax = EXCLUDED.tax, total = EXCLUDED.total, amount_paid = EXCLUDED.amount_paid,
             amount_due = EXCLUDED.amount_due, hosted_url = EXCLUDED.hosted_url, pdf_url = EXCLUDED.pdf_url, stripe_created = COALESCE(EXCLUDED.stripe_created, billing.invoices.stripe_created), last_synced_at = now()
         RETURNING invoice_id', undef,
        @i{qw(account_id customer_id subscription_id stripe_invoice_id mode number status currency)}, _ts($i{period_start}), _ts($i{period_end}),
        map({ ($i{$_} // 0) + 0 } qw(subtotal tax total amount_paid amount_due)), @i{qw(hosted_url pdf_url)}, _ts($i{created}));
}
sub set_invoice_lines ($self, $invoice_id, @lines) {
    my $dbh = $self->{dbh};
    $dbh->do('DELETE FROM billing.invoice_lines WHERE invoice_id = ?', undef, $invoice_id);
    $dbh->do('INSERT INTO billing.invoice_lines (invoice_id, stripe_line_id, kind, description, lookup_key, quantity, period_start, period_end, amount) VALUES (?, ?, ?, ?, ?, ?, to_timestamp(?), to_timestamp(?), ?)',
             undef, $invoice_id, @$_{qw(stripe_line_id kind description lookup_key quantity)}, _ts($_->{period_start}), _ts($_->{period_end}), ($_->{amount} // 0) + 0) for @lines;
    return scalar @lines;
}
sub save_payment ($self, %p) {
    $self->{dbh}->do('INSERT INTO billing.payments (invoice_id, attempt, method, cents, status, failure) VALUES (?, ?, ?, ?, ?, ?)
                      ON CONFLICT (invoice_id, attempt) DO UPDATE SET method = COALESCE(EXCLUDED.method, billing.payments.method), cents = EXCLUDED.cents, status = EXCLUDED.status,
                          failure = COALESCE(EXCLUDED.failure, billing.payments.failure)', undef, @p{qw(invoice_id attempt method cents status failure)});
}

# ---- what the API and the verbs read ---------------------------------------------------------------------------------------

sub subscriptions_of ($self, $account_id, $mode) {
    my @s = $self->_rows('SELECT subscription_id, stripe_subscription_id, status, cancel_at_period_end, ' . join(', ', map { iso_sql($_) . " AS $_" } qw(current_period_start current_period_end canceled_at ended_at stripe_created last_synced_at))
                         . ' FROM billing.subscriptions WHERE account_id = ? AND mode = ? ORDER BY subscription_id DESC', $account_id, $mode);
    for my $s (@s) {
        $s->{items} = [ $self->_rows('SELECT i.stripe_item_id, i.lookup_key, i.quantity, r.cents, r.currency, r.interval, p.key AS product, p.name AS product_name
                                      FROM billing.subscription_items i LEFT JOIN billing.prices r USING (price_id) LEFT JOIN billing.products p USING (product_id)
                                      WHERE i.subscription_id = ? ORDER BY i.item_id', $s->{subscription_id}) ];
    }
    return @s;
}
sub entitlements_of ($self, $account_id) {
    return $self->_rows('SELECT entitlement_id, kind, quantity, subject, source, state, ' . join(', ', map { iso_sql($_) . " AS $_" } qw(starts_at ends_at updated_at)) . ', reason
                         FROM billing.entitlements WHERE account_id = ? ORDER BY (state = \'ended\'), entitlement_id', $account_id);
}
sub invoices_of ($self, $account_id, $mode, %o) {
    my $limit = $o{limit} // 50; $limit = 50 unless $limit =~ /^\d+$/;
    my @i = $self->_rows('SELECT invoice_id, stripe_invoice_id, number, status, currency, subtotal, tax, total, amount_paid, amount_due, hosted_url, pdf_url, '
                         . join(', ', map { iso_sql($_) . " AS $_" } qw(period_start period_end stripe_created)) . " FROM billing.invoices WHERE account_id = ? AND mode = ? AND status <> 'draft'
                         ORDER BY stripe_created DESC NULLS LAST, invoice_id DESC LIMIT $limit", $account_id, $mode);
    for my $i (@i) {
        $i->{lines} = [ $self->_rows('SELECT kind, description, lookup_key, quantity, amount, ' . iso_sql('period_start') . ' AS period_start, ' . iso_sql('period_end') . ' AS period_end FROM billing.invoice_lines WHERE invoice_id = ? ORDER BY line_id', $i->{invoice_id}) ];
    }
    return @i;
}
sub counts ($self, $mode) {
    my $c = $self->_row("SELECT (SELECT count(*) FROM billing.products) AS products, (SELECT count(*) FROM billing.products WHERE stripe_product_id IS NOT NULL) AS products_synced,
                                (SELECT count(*) FROM billing.prices) AS prices, (SELECT count(*) FROM billing.prices WHERE stripe_price_id IS NOT NULL) AS prices_synced,
                                (SELECT count(*) FROM billing.customers WHERE mode = ?) AS customers,
                                (SELECT count(*) FROM billing.subscriptions WHERE mode = ? AND status IN ('active', 'trialing')) AS active_subscriptions,
                                (SELECT count(*) FROM billing.subscriptions WHERE mode = ?) AS subscriptions,
                                (SELECT count(*) FROM billing.invoices WHERE mode = ?) AS invoices,
                                (SELECT count(*) FROM billing.entitlements WHERE state <> 'ended') AS entitlements", $mode, $mode, $mode, $mode);
    return $c;
}

1;
