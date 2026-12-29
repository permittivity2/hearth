package Hearth::Billing::Catalog;
use v5.36;
use Digest::SHA ();
use Hearth::Billing::Stripe ();

# The catalog as code (docs/billing.md "The catalog"): the products and prices Hearth sells live here (DEFAULT) or in the
# realm's config (features.billing.catalog, the same shape, replacing the default whole), are written into billing.products
# and billing.prices, and `hearth billing catalog sync` makes or finds each one in Stripe by its lookup key and writes the
# Stripe ids back. Going live is the same sync with the live key: every product and price appears in live mode under the
# same lookup keys. A price is immutable in Stripe: a new amount is a new lookup key (-v2) and the old price is retired
# (`retired: true`, or `ends_at`), which the sync archives. The sync touches only the products that carry this catalog's
# marks (metadata app and hearth_key) and the prices under its lookup keys: anything made by hand in the Stripe account
# is left exactly as it is.
#
# A product: key, name, description, kind (what it unlocks: storage_mail, storage_drive, offsite_backup, domain_licence,
# vault), unit (block_100gb, domain, flat), prices: [ { lookup_key, cents, interval: month|year|once, currency (usd),
# starts_at, ends_at, retired } ]. The amounts below are the plan's recommendation (DECIDE 1): 100 GB more mail or drive
# for $2 a month or $20 a year, the offsite copy $5 a month or $50 a year per 100 GB; the yearly price is listed first.

use constant DEFAULT => [
    { key => 'storage-mail', name => 'Extra mail storage, 100 GB', kind => 'storage_mail', unit => 'block_100gb',
      description => '100 GB more room for your mailbox, per block.',
      prices => [ { lookup_key => 'storage-mail-100gb-year-v1', cents => 2000, interval => 'year' },
                  { lookup_key => 'storage-mail-100gb-month-v1', cents => 200, interval => 'month' } ] },
    { key => 'storage-drive', name => 'Extra drive storage, 100 GB', kind => 'storage_drive', unit => 'block_100gb',
      description => '100 GB more room for your files, per block.',
      prices => [ { lookup_key => 'storage-drive-100gb-year-v1', cents => 2000, interval => 'year' },
                  { lookup_key => 'storage-drive-100gb-month-v1', cents => 200, interval => 'month' } ] },
    { key => 'offsite-backup', name => 'Offsite backup, 100 GB', kind => 'offsite_backup', unit => 'block_100gb',
      description => 'A copy of your mail and files kept away from home, per 100 GB.',
      prices => [ { lookup_key => 'offsite-100gb-year-v1', cents => 5000, interval => 'year' },
                  { lookup_key => 'offsite-100gb-month-v1', cents => 500, interval => 'month' } ] },
];
use constant KINDS => qw(storage_mail storage_drive offsite_backup domain_licence vault);
use constant UNITS => qw(block_100gb domain flat);

# the catalog in force: features.billing.catalog when it is a list, else DEFAULT; checked, filled in, or a die naming what is wrong
sub load ($fcfg = {}) {
    my $c = ref $fcfg eq 'HASH' && ref $fcfg->{catalog} eq 'ARRAY' ? $fcfg->{catalog} : DEFAULT;
    my (@out, %keys, %lk);
    for my $p (@$c) {
        die "billing: a catalog entry is not a product (key, name, kind, unit, prices)\n" unless ref $p eq 'HASH';
        my $k = $p->{key} // '';
        die "billing: a catalog product's key is lowercase words joined by hyphens: '$k'\n" unless $k =~ /^[a-z][a-z0-9-]*$/;
        die "billing: the catalog names the product $k twice\n" if $keys{$k}++;
        die "billing: the product $k has no name\n" unless defined $p->{name} && length $p->{name};
        die "billing: the product $k: kind is one of " . join(', ', KINDS) . "\n" unless grep { $_ eq ($p->{kind} // '') } KINDS;
        die "billing: the product $k: unit is one of " . join(', ', UNITS) . "\n" unless grep { $_ eq ($p->{unit} // '') } UNITS;
        my @prices;
        for my $r (@{ ref $p->{prices} eq 'ARRAY' ? $p->{prices} : [] }) {
            my $l = $r->{lookup_key} // '';
            die "billing: the product $k: a price's lookup_key is lowercase letters, digits, - and _: '$l'\n" unless $l =~ /^[a-z0-9][a-z0-9_-]*$/;
            die "billing: the catalog names the lookup key $l twice\n" if $lk{$l}++;
            die "billing: the price $l: cents is a whole number of cents\n" unless defined $r->{cents} && $r->{cents} =~ /^\d+$/;
            die "billing: the price $l: interval is month, year or once\n" unless ($r->{interval} // '') =~ /^(?:month|year|once)$/;
            my $cur = lc($r->{currency} // 'usd');
            die "billing: the price $l: currency is three letters\n" unless $cur =~ /^[a-z]{3}$/;
            for my $t (qw(starts_at ends_at)) { die "billing: the price $l: $t is a date (2027-01-01 or 2027-01-01T00:00:00Z)\n" if defined $r->{$t} && $r->{$t} !~ /^\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d)?(?:Z|[+-]\d\d(?::?\d\d)?)?)?$/ }
            push @prices, { lookup_key => $l, cents => $r->{cents} + 0, interval => $r->{interval}, currency => $cur, starts_at => $r->{starts_at}, ends_at => $r->{ends_at},
                            retired => ($r->{retired} && $r->{retired} !~ /^(?:0|false|no)$/i) ? 1 : 0, tax_inclusive => $r->{tax_inclusive} };
        }
        push @out, { key => $k, name => "$p->{name}", description => $p->{description}, kind => $p->{kind}, unit => $p->{unit},
                     active => (defined $p->{active} && $p->{active} =~ /^(?:0|false|no)$/i) ? 0 : 1, prices => \@prices };
    }
    return \@out;
}

# a price is on sale when neither it nor its product is retired and its ends_at has not passed
sub retired ($price, $product = {}, $now = time) {
    return 1 if $price->{retired} || (defined $product->{active} && !$product->{active});
    if (defined $price->{ends_at}) { my $e = _epoch($price->{ends_at}); return 1 if defined $e && $e <= $now }
    return 0;
}
sub _epoch ($d) {
    my ($y, $m, $dd, $H, $M, $S) = $d =~ /^(\d{4})-(\d\d)-(\d\d)(?:[T ](\d\d):(\d\d)(?::(\d\d))?)?/ or return undef;
    require Time::Local;
    return eval { Time::Local::timegm($S // 0, $M // 0, $H // 0, $dd, $m - 1, $y) };
}

# the catalog into the database (billing.products, billing.prices): the rows Hearth reads; idempotent
sub seed ($store, $cat) {
    for my $p (@$cat) {
        my $pid = $store->save_product(%$p);
        for my $r (@{ $p->{prices} }) {
            $store->save_price(product_id => $pid, %$r, active => (retired($r, $p) ? 0 : 1));
        }
    }
    # a product the catalog no longer names stays as a row (old invoices point at its prices), off sale
    my %in = map { $_->{key} => 1 } @$cat;
    $store->dbh->do('UPDATE billing.products SET active = false WHERE NOT (key = ANY (?)) AND active', undef, [ keys %in ]);
    return 1;
}

# the Idempotency-Key of a catalog write: the same request retried is the same key, a changed one a new key
sub idem ($what, $form) { return 'hearth-' . $what . '-' . substr(Digest::SHA::sha1_hex(Hearth::Billing::Stripe::form_string($form)), 0, 24) }

# make or find every product and price in Stripe. Answers { lines => [ words ], errors => [ words ], made => [ { object, id, what } ] }.
# dry_run: Stripe is only read, nothing written anywhere
sub sync (%o) {
    my ($stripe, $store, $cat, $tag) = @o{qw(stripe store catalog app)};
    my $dry = $o{dry_run} ? 1 : 0;
    my $now = $o{now} // time;
    my (@lines, @errors, @made);
    seed($store, $cat) unless $dry;
    my %db = map { $_->{key} => $_ } $store->products;
    my $theirs;      # every product of the account, read once when one has to be found by its marks
    my $find = sub ($key) {
        $theirs //= [ $stripe->list('/v1/products', {}) ];
        my @m = grep { ref $_->{metadata} eq 'HASH' && ($_->{metadata}{hearth_key} // '') eq $key && ($_->{metadata}{app} // '') eq $tag } @$theirs;
        return $m[0];
    };
    for my $p (@$cat) {
        my $want = { name => $p->{name}, (defined $p->{description} && length $p->{description} ? (description => $p->{description}) : ()), active => ($p->{active} ? \1 : \0),
                     metadata => { app => $tag, hearth_key => $p->{key}, kind => $p->{kind}, unit => $p->{unit} } };
        my $sp;
        my $known = $db{ $p->{key} } ? $db{ $p->{key} }{stripe_product_id} : undef;
        if ($known) { $sp = eval { $stripe->get("/v1/products/$known") }; undef $sp if $sp && $sp->{deleted} }
        $sp //= $find->($p->{key});
        if (!$sp) {
            if ($dry) { push @lines, "$p->{key}: would make the product \"$p->{name}\"" }
            else {
                $sp = eval { $stripe->post('/v1/products', $want, idempotency => idem('product', $want)) };
                unless ($sp) { push @errors, "$p->{key}: the product could not be made: " . ($@ =~ s/\s+$//r =~ s/^billing: //r); next }
                push @lines, "$p->{key}: made the product $sp->{id} \"$p->{name}\"";
                push @made, { object => 'product', id => $sp->{id}, what => $p->{key} };
            }
        }
        else {
            my @diff = grep { ($sp->{$_} // '') ne ($want->{$_} // '') } qw(name description);
            push @diff, 'active' if ($sp->{active} ? 1 : 0) != $p->{active};
            if (@diff) {
                my %upd = (map { $_ => $want->{$_} } grep { $_ ne 'active' } @diff); $upd{active} = $want->{active} if grep { $_ eq 'active' } @diff;
                if ($dry) { push @lines, "$p->{key}: would update the product $sp->{id} (" . join(', ', @diff) . ')' }
                elsif (eval { $stripe->post("/v1/products/$sp->{id}", \%upd, idempotency => idem("product-$sp->{id}", \%upd)); 1 }) { push @lines, "$p->{key}: updated the product $sp->{id} (" . join(', ', @diff) . ')' }
                else { push @errors, "$p->{key}: the product $sp->{id} could not be updated: " . ($@ =~ s/\s+$//r =~ s/^billing: //r) }
            }
            else { push @lines, "$p->{key}: the product $sp->{id} is as the catalog says" }
        }
        $store->set_product_stripe($p->{key}, $sp->{id}) if $sp && !$dry;
        next unless @{ $p->{prices} };
        # the prices under the catalog's lookup keys, ten at a time (Stripe's limit on lookup_keys)
        my %have;
        my @keys = map { $_->{lookup_key} } @{ $p->{prices} };
        # (asked once as Stripe answers by default, then -- for a key not found -- among the archived prices, should a default
        # ever leave those out: an archived price keeps its lookup key, and a second price under it is never made)
        for my $active (undef, 'false') {
            my @want = grep { !$have{$_} } @keys;
            while (my @ten = splice(@want, 0, 10)) {
                my $r = eval { $stripe->get('/v1/prices', { 'lookup_keys[]' => \@ten, limit => 100, (defined $active ? (active => $active) : ()) }) };
                unless ($r) { push @errors, "$p->{key}: its prices could not be read: " . ($@ =~ s/\s+$//r =~ s/^billing: //r); next }
                for my $x (grep { defined $_->{lookup_key} } @{ $r->{data} // [] }) { $have{ $x->{lookup_key} } = $x if !$have{ $x->{lookup_key} } || $x->{active} }
            }
        }
        for my $r (@{ $p->{prices} }) {
            my $l = $r->{lookup_key};
            my $off = retired($r, $p, $now);
            my $x = $have{$l};
            my $show = sprintf('%s %d.%02d %s', uc $r->{currency}, int($r->{cents} / 100), $r->{cents} % 100, $r->{interval} eq 'once' ? 'once' : "a $r->{interval}");
            if (!$x) {
                if ($off) { push @lines, "$l: retired and never made: nothing to do"; next }
                if (!$sp) { push @lines, "$l: would make the price ($show)" if $dry; next }
                my $form = { product => $sp->{id}, unit_amount => $r->{cents}, currency => $r->{currency}, lookup_key => $l, nickname => "$p->{name} ($show)",
                             ($r->{interval} ne 'once' ? (recurring => { interval => $r->{interval} }) : ()), metadata => { app => $tag, hearth_key => $p->{key}, lookup_key => $l },
                             (defined $r->{tax_inclusive} ? (tax_behavior => ($r->{tax_inclusive} ? 'inclusive' : 'exclusive')) : ()) };
                if ($dry) { push @lines, "$l: would make the price ($show)"; next }
                my $made = eval { $stripe->post('/v1/prices', $form, idempotency => idem('price', $form)) };
                unless ($made) { push @errors, "$l: the price could not be made: " . ($@ =~ s/\s+$//r =~ s/^billing: //r); next }
                push @lines, "$l: made the price $made->{id} ($show)";
                push @made, { object => 'price', id => $made->{id}, what => $l };
                $store->set_price_stripe($l, $made->{id});
                next;
            }
            # there already: it must be the catalog's price -- Stripe's prices never change, so a difference is refused, never papered over
            my @bad;
            push @bad, "amount $x->{unit_amount} cents, the catalog says $r->{cents}" if ($x->{unit_amount} // -1) != $r->{cents};
            push @bad, "currency $x->{currency}, the catalog says $r->{currency}" if lc($x->{currency} // '') ne $r->{currency};
            my $iv = ref $x->{recurring} eq 'HASH' ? $x->{recurring}{interval} : 'once';
            push @bad, "interval $iv, the catalog says $r->{interval}" if ($iv // '') ne $r->{interval};
            push @bad, "it belongs to the product $x->{product}, not $sp->{id}" if $sp && ($x->{product} // '') ne $sp->{id};
            if (@bad) { push @errors, "$l: Stripe's price $x->{id} under this lookup key differs (" . join('; ', @bad) . "): a price never changes -- give the new one a new lookup key (-v2) and retire this one"; next }
            $store->set_price_stripe($l, $x->{id}) unless $dry;
            if ($off && $x->{active}) {
                if ($dry) { push @lines, "$l: would archive the price $x->{id} (retired in the catalog)"; next }
                if (eval { $stripe->post("/v1/prices/$x->{id}", { active => \0 }, idempotency => idem("price-$x->{id}-archive", { active => 'false' })); 1 }) { push @lines, "$l: archived the price $x->{id} (retired in the catalog)" }
                else { push @errors, "$l: the price $x->{id} could not be archived: " . ($@ =~ s/\s+$//r =~ s/^billing: //r) }
            }
            elsif (!$off && !$x->{active}) {
                if ($dry) { push @lines, "$l: would put the price $x->{id} back on sale"; next }
                if (eval { $stripe->post("/v1/prices/$x->{id}", { active => \1 }, idempotency => idem("price-$x->{id}-active", { active => 'true' })); 1 }) { push @lines, "$l: put the price $x->{id} back on sale" }
                else { push @errors, "$l: the price $x->{id} could not be put back on sale: " . ($@ =~ s/\s+$//r =~ s/^billing: //r) }
            }
            else { push @lines, "$l: the price $x->{id} is as the catalog says ($show" . ($off ? ', retired' : '') . ')' }
        }
    }
    return { lines => \@lines, errors => \@errors, made => \@made };
}

1;
