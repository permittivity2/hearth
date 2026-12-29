# Billing, stages S1 and S2 (docs/billing.md): the webhook signature (good, bad, stale, a body re-encoded), the mode guard
# (a key of the other mode, live without allow_live, the realm's recorded mode), the money guard (no write but the listed
# ones, whoever asks), the catalog and its sync against a fake Stripe (made once, found by lookup key, retired prices
# archived, a changed amount refused, a hand-made product untouched, a dry run writes nothing), Checkout links (one customer
# per account, the Idempotency-Key, the yearly price first), the webhook stored once by event id, events out of order
# (processing fetches the object fresh), another realm's objects left alone, the reconcile healing a missed webhook, the
# endpoint's registration, the verbs and the doctor. On a throwaway PostgreSQL; Stripe is t/lib/FakeStripe.pm: no network.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Billing::Signature;
use Hearth::Billing::Stripe;
use Hearth::Billing::Catalog;
use Hearth::Billing::Core;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Mojolicious; 1 };
require FakeStripe;
my $TK = 'rk_test_' . ('A1b2C3d4' x 3);         # a test key's shape (made up)
my $LK = 'rk_live_' . ('A1b2C3d4' x 3);

# ---- the webhook signature ----------------------------------------------------------------------------------------------
{
    my $secret = 'whsec_testSecretForTheFixtures0001';
    my $body = '{"id":"evt_1","type":"invoice.paid","livemode":false,"data":{"object":{"id":"in_1","object":"invoice"}}}';
    my $t = 1800000000;
    my $h = Hearth::Billing::Signature::header($body, $secret, $t);
    like $h, qr/^t=1800000000,v1=[0-9a-f]{64}$/, 'the header Stripe sends: t=..,v1=<hex>';
    my ($ok, $why) = Hearth::Billing::Signature::verify($body, $h, $secret, now => $t + 10);
    ok $ok, 'a good signature passes' or diag $why;
    ($ok, $why) = Hearth::Billing::Signature::verify($body, $h, 'whsec_anotherSecretEntirely00000', now => $t + 10);
    ok !$ok, 'another secret: refused'; like $why, qr/does not match/, 'in words';
    ($ok, $why) = Hearth::Billing::Signature::verify($body, $h, $secret, now => $t + 301);
    ok !$ok, 'five minutes and a second later: refused (a replay)'; like $why, qr/301 s from now/, 'the age said';
    ($ok) = Hearth::Billing::Signature::verify($body, $h, $secret, now => $t - 400); ok !$ok, 'a timestamp from the future: refused';
    my $reenc = JSON::PP->new->canonical->pretty->encode(JSON::PP->new->decode($body));
    ($ok, $why) = Hearth::Billing::Signature::verify($reenc, $h, $secret, now => $t); ok !$ok, 'the same event re-encoded (other bytes): refused -- the raw body is what is signed';
    my $spaced = $body =~ s/,/, /gr;
    ($ok) = Hearth::Billing::Signature::verify($spaced, $h, $secret, now => $t); ok !$ok, 'a single space added: refused';
    my $two = "t=$t,v1=" . ('0' x 64) . ',' . ($h =~ s/^t=\d+,//r) . ',v0=abc';
    ($ok) = Hearth::Billing::Signature::verify($body, $two, $secret, now => $t); ok $ok, 'two v1 signatures (a secret being rolled): one match is enough';
    ($ok, $why) = Hearth::Billing::Signature::verify($body, undef, $secret); ok !$ok, 'no header'; like $why, qr/no Stripe-Signature/;
    ($ok, $why) = Hearth::Billing::Signature::verify($body, "v1=abc", $secret); ok !$ok, 'no timestamp'; like $why, qr/no timestamp/;
    ($ok, $why) = Hearth::Billing::Signature::verify($body, "t=$t", $secret, now => $t); ok !$ok, 'no v1'; like $why, qr/no v1/;
    ($ok, $why) = Hearth::Billing::Signature::verify($body, $h, undef); ok !$ok, 'no secret here'; 
    ok Hearth::Billing::Signature::equal_ct('abc', 'abc') && !Hearth::Billing::Signature::equal_ct('abc', 'abd') && !Hearth::Billing::Signature::equal_ct('abc', 'abcd'), 'the constant-time compare';
}

# ---- the mode guard and the money guard ----------------------------------------------------------------------------------
{
    is Hearth::Billing::Stripe::key_mode($TK), 'test', 'rk_test_: test'; is Hearth::Billing::Stripe::key_mode($LK), 'live', 'rk_live_: live';
    is Hearth::Billing::Stripe::key_mode('sk_test_' . 'x' x 20), 'test', 'a secret key too'; is Hearth::Billing::Stripe::key_mode('pk_test_abcdefghij'), undef, 'a publishable key is no key for this';
    is Hearth::Billing::Stripe::key_shown($TK), 'rk_test_...', 'a key is shown as its kind only';
    unlike Hearth::Billing::Stripe::mask("bad key $TK here"), qr/A1b2C3d4/, 'a key inside words is masked';
    is Hearth::Billing::Stripe::guard_refusal($TK, 'test'), undef, 'a test key on a test realm: allowed';
    like Hearth::Billing::Stripe::guard_refusal($LK, 'test'), qr/a live key and the realm's billing mode is test/, 'a live key on a test realm: refused';
    like Hearth::Billing::Stripe::guard_refusal($TK, 'live', 1), qr/a test key and the realm's billing mode is live/, 'a test key on a live realm: refused';
    like Hearth::Billing::Stripe::guard_refusal($LK, 'live', 0), qr/allow_live/, 'live without allow_live: refused';
    is Hearth::Billing::Stripe::guard_refusal($LK, 'live', 1), undef, 'live with allow_live and a live key: allowed';
    my $f = FakeStripe->new;
    ok !eval { Hearth::Billing::Stripe->new(key => $LK, mode => 'test', base => '', ua => $f->ua) }, 'the client cannot even be made with the wrong key';
    is scalar @{ $f->calls }, 0, '... and nothing left the node';
    my $s = Hearth::Billing::Stripe->new(key => $TK, mode => 'test', base => '', ua => $f->ua);
    for my $p ('/v1/payment_intents', '/v1/charges', '/v1/invoices', '/v1/invoices/in_1/pay', '/v1/subscriptions', '/v1/subscriptions/sub_1', '/v1/refunds', '/v1/payment_methods/pm_1/attach', '/v1/invoiceitems') {
        ok !eval { $s->post($p, { amount => 100 }) }, "the money guard refuses POST $p"; like $@, qr/money guard/, 'and says so';
    }
    is scalar @{ $f->calls }, 0, 'none of them reached Stripe';
    # every POST in the billing code names a path the guard allows (a new write must be added to WRITES on purpose)
    for my $file (glob("$FindBin::Bin/../lib/Hearth/Billing/*.pm"), glob("$FindBin::Bin/../lib/Hearth/Billing.pm"), "$FindBin::Bin/../lib/Hearth/API/Billing.pm") {
        my $src = slurp($file);
        while ($src =~ /->post\(\s*["'](\/v1\/[^"']+)["']/g) { my $raw = $1; my $p = $raw =~ s/\$\w+(?:->\{\w+\})?/x_1/gr; ok((grep { $p =~ $_ } @{ +Hearth::Billing::Stripe::WRITES }), "$file: POST $raw is one the money guard allows") }
    }
    is Hearth::Billing::Stripe::form_string({ metadata => { app => 'h', realm => 'example.com' }, line_items => [ { price => 'p_1', quantity => 2 } ], 'types[]' => [qw(a b)], active => \0 }),
       'active=false&line_items%5B0%5D%5Bprice%5D=p_1&line_items%5B0%5D%5Bquantity%5D=2&metadata%5Bapp%5D=h&metadata%5Brealm%5D=example.com&types%5B%5D=a&types%5B%5D=b', 'Stripe\'s form encoding: name[key], name[0][key], name[] repeated, booleans';
}

# ---- the catalog ---------------------------------------------------------------------------------------------------------------
{
    my $c = Hearth::Billing::Catalog::load({});
    is_deeply [ map { $_->{key} } @$c ], [qw(storage-mail storage-drive offsite-backup)], 'the default catalog: mail and drive blocks, the offsite copy';
    is $c->[0]{prices}[0]{interval}, 'year', 'the yearly price first';
    is $c->[2]{prices}[0]{cents}, 5000, 'offsite: $50 a year per 100 GB (Gardner\'s price)'; is $c->[2]{prices}[1]{cents}, 500, '... $5 a month';
    my @bad = ([ [ { key => 'Bad Key', name => 'x', kind => 'vault', unit => 'flat' } ], qr/lowercase words/ ], [ [ { key => 'a', name => 'x', kind => 'gold', unit => 'flat' } ], qr/kind is one of/ ],
               [ [ { key => 'a', name => 'x', kind => 'vault', unit => 'flat', prices => [ { lookup_key => 'a-v1', cents => '2.5', interval => 'year' } ] } ], qr/whole number of cents/ ],
               [ [ { key => 'a', name => 'x', kind => 'vault', unit => 'flat', prices => [ { lookup_key => 'a-v1', cents => 1, interval => 'week' } ] } ], qr/month, year or once/ ],
               [ [ { key => 'a', name => 'x', kind => 'vault', unit => 'flat', prices => [ { lookup_key => 'a-v1', cents => 1, interval => 'year' }, { lookup_key => 'a-v1', cents => 2, interval => 'month' } ] } ], qr/twice/ ]);
    for my $b (@bad) { ok !eval { Hearth::Billing::Catalog::load({ catalog => $b->[0] }) }, 'a bad catalog refused'; like $@, $b->[1], 'with the reason' }
    ok Hearth::Billing::Catalog::retired({ ends_at => '2020-01-01' }, {}, time), 'a price past its end is retired';
    ok !Hearth::Billing::Catalog::retired({ ends_at => '2099-01-01' }, {}, time), 'one ending later is on sale';
    ok Hearth::Billing::Catalog::retired({}, { active => 0 }), 'a product off sale retires its prices';
}

# ---- in the database -------------------------------------------------------------------------------------------------------------
SKIP: {
    require Pg; no warnings 'once';
    my $pg = Pg::start(modules => [qw(identity billing)]) or skip $Pg::why, 1;
    my $dbh = $pg->{dbh};
    require Hearth::Identity::Store; require Hearth::Billing::Core; require Hearth::Billing::Store;
    my $ids = Hearth::Identity::Store->new(dbh => $dbh);
    my $ann = $ids->create(email => 'ann@example.com', display_name => 'Ann', secret_hash => undef, roles => ['user']);
    my $bob = $ids->create(email => 'bob@example.com', display_name => 'Bob', secret_hash => undef, roles => ['user']);
    is_deeply [ grep { ($_->{schema} // '') eq 'billing' } @{ $ids->schema_offenders } ], [], 'the billing tables pass the deletability check (CASCADE, or SET NULL for the records kept)';
    my $sec = tempdir(CLEANUP => 1);
    spew_atomic("$sec/stripe.key", "$TK\n", 0600);
    my $f = FakeStripe->new;
    # a product Gardner made by hand in the account: no marks of the catalog -- the sync never touches it
    $f->put(product => { id => 'prod_handmade', object => 'product', name => '1TB something (tax included)', active => JSON::PP::true, metadata => {}, created => 1 });
    $f->put(price => { id => 'price_handmade', object => 'price', product => 'prod_handmade', unit_amount => 500, currency => 'usd', active => JSON::PP::true, recurring => { interval => 'month' }, lookup_key => undef, created => 1 });
    my $cfg = { base_domain => 'example.com', features => { billing => { enabled => 1, mode => 'test' }, api => { enabled => 1 } } };
    my $mk = sub (%o) { Hearth::Billing::Core->new(cfg => $o{cfg} // $cfg, dbh => $dbh, ua => $f->ua, secrets_dir => $sec, now => $o{now} // 1798000000) };
    { no warnings 'redefine'; *Hearth::Billing::Core::api_base = sub { '' } }      # the fake answers relative URLs
    my $b = $mk->();
    # a dry run reads Stripe and writes nothing anywhere
    my $r = $b->catalog_sync(dry_run => 1);
    is_deeply $r->{errors}, [], 'dry run: no errors';
    is scalar(grep { /would make the product/ } @{ $r->{lines} }), 3, 'dry run: three products would be made';
    is scalar @{ $f->writes }, 0, 'dry run: nothing written to Stripe';
    is $dbh->selectrow_array('SELECT count(*) FROM billing.products'), 0, 'dry run: nothing written to the database';
    $r = $b->catalog_sync;
    is_deeply $r->{errors}, [], 'the sync: no errors' or diag explain $r;
    is scalar(grep { $_->{object} eq 'product' } @{ $r->{made} }), 3, 'three products made'; is scalar(grep { $_->{object} eq 'price' } @{ $r->{made} }), 6, 'six prices made';
    my @w = @{ $f->writes };
    ok !(grep { !defined $_->[3] || $_->[3] !~ /^hearth-/ } @w), 'every write carried an Idempotency-Key';
    my ($pw) = grep { $_->[1] eq '/v1/prices' } @w;
    is $pw->[2]{lookup_key}, 'storage-mail-100gb-year-v1', 'the price made under its lookup key'; is $pw->[2]{recurring}{interval}, 'year', 'yearly'; is $pw->[2]{unit_amount}, 2000, '$20';
    my ($prw) = grep { $_->[1] eq '/v1/products' } @w;
    is $prw->[2]{metadata}{app}, 'hearth', 'tagged with the app'; is $prw->[2]{metadata}{hearth_key}, 'storage-mail', 'and its catalog key';
    is $dbh->selectrow_array('SELECT count(*) FROM billing.prices WHERE stripe_price_id IS NOT NULL'), 6, 'every price\'s Stripe id written back';
    is $dbh->selectrow_array("SELECT mode FROM billing.settings"), 'test', 'the realm\'s mode recorded at the first call';
    my $n = scalar @{ $f->writes };
    $r = $mk->()->catalog_sync;
    is scalar @{ $f->writes }, $n, 'a second sync writes nothing: every product and price found as the catalog says';
    is scalar(grep { /is as the catalog says/ } @{ $r->{lines} }), 9, 'and says so for each';
    ok $f->get_obj(product => 'prod_handmade')->{active} && $f->get_obj(price => 'price_handmade')->{active}, 'the hand-made product and price untouched';
    ok !(grep { $_->[1] =~ /handmade/ } @{ $f->calls }), 'never even asked about by id';
    # a fresh database (another realm on the same Stripe account): found by marks and lookup keys, not made twice
    $dbh->do('UPDATE billing.products SET stripe_product_id = NULL'); $dbh->do('UPDATE billing.prices SET stripe_price_id = NULL');
    $r = $mk->()->catalog_sync;
    is scalar @{ $f->writes }, $n, 'found again by their marks and lookup keys: nothing made twice';
    # retire the monthly mail price; a changed amount under an existing key is refused
    my $cat = Hearth::Billing::Catalog::load({});
    $cat->[0]{prices}[1]{retired} = 1;
    $cat->[1]{prices}[0]{cents} = 2500;
    $r = $mk->(cfg => { %$cfg, features => { %{ $cfg->{features} }, billing => { %{ $cfg->{features}{billing} }, catalog => $cat } } })->catalog_sync;
    like join("\n", @{ $r->{lines} }), qr/storage-mail-100gb-month-v1: archived the price/, 'a retired price is archived in Stripe';
    ok !$f->get_obj(price => $dbh->selectrow_array("SELECT stripe_price_id FROM billing.prices WHERE lookup_key = 'storage-mail-100gb-month-v1'"))->{active}, '... inactive there';
    like join("\n", @{ $r->{errors} }), qr/storage-drive-100gb-year-v1: Stripe's price \S+ under this lookup key differs \(amount 2000 cents, the catalog says 2500\): a price never changes -- give the new one a new lookup key/, 'a changed amount under the same key: refused with the way out';
    ok !$dbh->selectrow_array("SELECT on_sale FROM (SELECT (active AND (ends_at IS NULL OR ends_at > now())) AS on_sale FROM billing.prices WHERE lookup_key = 'storage-mail-100gb-month-v1') x"), 'off sale in the database too';
    $mk->()->catalog_sync;      # the default catalog again: the monthly mail price back on sale
    ok $f->get_obj(price => $dbh->selectrow_array("SELECT stripe_price_id FROM billing.prices WHERE lookup_key = 'storage-mail-100gb-month-v1'"))->{active}, 'back on sale when the catalog says so';
    # the realm's recorded mode against a node configured live
    my $live = Hearth::Billing::Core->new(cfg => { base_domain => 'example.com', features => { billing => { enabled => 1, mode => 'live', allow_live => 1 } } }, dbh => $dbh, ua => $f->ua, secrets_dir => $sec);
    ok !eval { $live->stripe }, 'a node configured live with a test key: refused'; like $@, qr/a test key and the realm's billing mode is live/, 'the mode guard says why';
    my $sec2 = tempdir(CLEANUP => 1); spew_atomic("$sec2/stripe.key", "$LK\n", 0600);
    $live = Hearth::Billing::Core->new(cfg => { base_domain => 'example.com', features => { billing => { enabled => 1, mode => 'live', allow_live => 1 } } }, dbh => $dbh, ua => $f->ua, secrets_dir => $sec2);
    ok !eval { $live->stripe }, 'a live key on a realm whose records are test-mode: refused'; like $@, qr/records are test-mode and this node says live/, 'in words';

    # ---- Checkout -----------------------------------------------------------------------------------------------------------
    my $acc = { account_id => $ann, email => 'ann@example.com', display_name => 'Ann', status => 'active' };
    my $co = $b->checkout(account => $acc, product => 'storage-mail', blocks => 2);
    like $co->{url}, qr{^https://checkout\.stripe\.com/c/pay/cs_test_}, 'a Checkout link'; is $co->{interval}, 'year', 'the yearly price unless asked'; is $co->{total_cents}, 4000, 'two blocks: $40';
    is $co->{words}, '$40/year', 'in words';
    my ($cw) = grep { $_->[1] eq '/v1/checkout/sessions' } @{ $f->writes };
    is $cw->[2]{mode}, 'subscription', 'a subscription'; is $cw->[2]{line_items}[0]{quantity}, 2, 'quantity = blocks';
    is $cw->[2]{metadata}{realm}, 'example.com', 'tagged with the realm'; is $cw->[2]{subscription_data}{metadata}{account_id}, $ann, 'the subscription will carry the account';
    is $cw->[2]{client_reference_id}, $ann, 'the account as the reference'; is $cw->[2]{billing_address_collection}, 'required', 'the billing address asked (the tax line)';
    like $cw->[3], qr/^hearth-checkout-hearth-example\.com-test-\d+$/, 'the Idempotency-Key names Hearth\'s row';
    like $cw->[2]{success_url}, qr{^https://account\.example\.com/billing\?checkout=done}, 'back to the account page';
    my $co2 = $b->checkout(account => $acc, product => 'storage-drive', monthly => 1);
    is $co2->{interval}, 'month', 'monthly when asked';
    is scalar(grep { $_->[1] eq '/v1/customers' } @{ $f->writes }), 1, 'one Stripe customer for the account, however many checkouts';
    is $dbh->selectrow_array('SELECT count(*) FROM billing.checkouts WHERE state = ?', undef, 'open'), 2, 'each checkout a row';
    ok !eval { $b->checkout(account => $acc, product => 'storage-mail', blocks => 51) }, 'more blocks than max_blocks: refused'; like $@, qr/from 1 to 50/;
    ok !eval { $b->checkout(account => $acc, product => 'gold') }, 'an unknown product'; like $@, qr/no product 'gold'/;
    $dbh->do("UPDATE billing.prices SET stripe_price_id = NULL WHERE lookup_key = 'offsite-100gb-year-v1'");
    ok !eval { $b->checkout(account => $acc, product => 'offsite-backup') }, 'a price not in Stripe yet'; like $@, qr/catalog sync/;
    $mk->()->catalog_sync;
    is scalar(grep { $_->[1] =~ m{^/v1/(?:payment_intents|charges|invoices|subscriptions)} && $_->[0] eq 'POST' } @{ $f->calls }), 0, 'no charge, payment, invoice or subscription was ever written';

    # ---- the webhook: stored once, processed by fetching fresh -----------------------------------------------------------
    my $secret = 'whsec_fixtureSecretOfTheEndpoint001';
    spew_atomic("$sec/stripe-webhook.secret", "$secret\n", 0600);
    my $now = 1798000000;
    my $send = sub ($ev, %o) {
        my $raw = JSON::PP->new->canonical->encode($ev);
        my $h = $o{header} // Hearth::Billing::Signature::header($o{body} // $raw, $o{secret} // $secret, $o{t} // $now);
        return $mk->(now => $now)->receive($raw, $h);
    };
    my ($sub, $inv) = $f->complete_checkout($co->{session_id});
    my $done = $f->event('checkout.session.completed', $f->get_obj(checkout_session => $co->{session_id}));
    my ($st, $json, $refused) = $send->($done);
    is $st, 200, 'a signed event: 200'; ok $json->{processed}, 'processed at once'; ok !$refused;
    my $row = $dbh->selectrow_hashref('SELECT * FROM billing.subscriptions WHERE stripe_subscription_id = ?', undef, $sub->{id});
    is $row->{status}, 'active', 'the subscription mirrored'; is $row->{account_id}, $ann, 'for the account';
    my $ent = $dbh->selectall_arrayref('SELECT kind, quantity, state, source FROM billing.entitlements WHERE account_id = ?', { Slice => {} }, $ann);
    is_deeply $ent, [ { kind => 'storage_mail', quantity => 2, state => 'active', source => 'stripe' } ], 'the entitlement: two blocks of mail, active';
    is $dbh->selectrow_array("SELECT state FROM billing.checkouts WHERE stripe_session_id = ?", undef, $co->{session_id}), 'complete', 'the checkout complete';
    my $irow = $dbh->selectrow_hashref('SELECT * FROM billing.invoices WHERE stripe_invoice_id = ?', undef, $inv->{id});
    is $irow->{status}, 'paid', 'the first invoice mirrored, paid'; is $irow->{total}, 4000; is $irow->{subscription_id}, $row->{subscription_id}, 'tied to its subscription (the new parent shape)';
    is $dbh->selectrow_array('SELECT count(*) FROM billing.invoice_lines WHERE invoice_id = ? AND kind = ? AND lookup_key = ?', undef, $irow->{invoice_id}, 'block', 'storage-mail-100gb-year-v1'), 1, 'its line, a block';
    is $dbh->selectrow_array('SELECT status FROM billing.payments WHERE invoice_id = ?', undef, $irow->{invoice_id}), 'succeeded', 'the payment';
    is $dbh->selectrow_array('SELECT country FROM billing.customers WHERE account_id = ?', undef, $ann), 'US', 'the billing address kept for the tax line';
    my $calls = scalar @{ $f->calls };
    ($st, $json) = $send->($done);
    is $st, 200, 'the same event again: 200'; ok $json->{duplicate}, 'a duplicate'; is scalar @{ $f->calls }, $calls, 'nothing fetched, nothing processed twice';
    is $dbh->selectrow_array('SELECT count(*) FROM billing.stripe_events'), 1, 'one row per event id';
    is $dbh->selectrow_array('SELECT count(*) FROM billing.entitlements'), 1, 'one entitlement still';
    # refused: a wrong secret, a stale one, a re-encoded body, the other mode
    my $e2 = $f->event('invoice.paid', $inv);
    ($st, $json, $refused) = $send->($e2, secret => 'whsec_notTheEndpointsSecret000000');
    is $st, 400, 'a wrong signature: 400'; ok $refused, 'counted as refused'; like $json->{error}, qr/signature refused/;
    ($st, $json, $refused) = $send->($e2, t => $now - 600); is $st, 400, 'ten minutes old: 400'; like $json->{error}, qr/600 s from now/;
    ($st) = $send->($e2, body => JSON::PP->new->canonical->pretty->encode($e2)); is $st, 400, 'signed over another encoding of the same event: 400';
    ($st, $json, $refused) = $send->($f->event('invoice.paid', $inv, livemode => 1)); is $st, 400, 'a live event on a test realm: 400'; like $json->{error}, qr/the mode guard/;
    is $dbh->selectrow_array('SELECT count(*) FROM billing.stripe_events'), 1, 'none of them stored';
    unlink "$sec/stripe-webhook.secret";
    ($st, $json) = $send->($e2); is $st, 503, 'no signing secret here: 503 (Stripe retries)'; like $json->{error}, qr/webhook secret/;
    spew_atomic("$sec/stripe-webhook.secret", "$secret\n", 0600);
    ($st, $json) = $mk->()->receive('{"id":"nope"}', Hearth::Billing::Signature::header('{"id":"nope"}', $secret, $now)); is $st, 400, 'signed but no event'; 
    my $off = Hearth::Billing::Core->new(cfg => { base_domain => 'example.com', features => {} }, dbh => $dbh, secrets_dir => $sec);
    ($st) = $off->receive('{}', 'x'); is $st, 404, 'billing off: 404, nothing read';

    # ---- out of order: the event's copy is never trusted -----------------------------------------------------------------
    my $co3 = $b->checkout(account => { account_id => $bob, email => 'bob@example.com', status => 'active' }, product => 'offsite-backup');
    my ($sub3) = $f->complete_checkout($co3->{session_id});
    my $copy_created = { %$sub3, status => 'incomplete' };
    my $copy_updated = { %$sub3, status => 'active' };
    $sub3->{status} = 'past_due';      # what Stripe says NOW
    my $upd = $f->event('customer.subscription.updated', $copy_updated, created => $now + 20);
    my $cre = $f->event('customer.subscription.created', $copy_created, created => $now + 10);
    ($st) = $send->($upd); is $st, 200, 'updated arrives first';
    is $dbh->selectrow_array('SELECT status FROM billing.subscriptions WHERE stripe_subscription_id = ?', undef, $sub3->{id}), 'past_due', 'mirrored from Stripe now (past_due), not from the event\'s copy (active)';
    ($st) = $send->($cre); is $st, 200, 'created arrives second';
    is $dbh->selectrow_array('SELECT status FROM billing.subscriptions WHERE stripe_subscription_id = ?', undef, $sub3->{id}), 'past_due', 'the older event does not take it back to incomplete';
    is $dbh->selectrow_array('SELECT state FROM billing.entitlements e JOIN billing.subscription_items i ON i.stripe_item_id = e.stripe_item_id JOIN billing.subscriptions s USING (subscription_id) WHERE s.stripe_subscription_id = ?', undef, $sub3->{id}), 'grace', 'past_due: the entitlement in grace';
    $sub3->{status} = 'canceled'; $sub3->{ended_at} = $now + 30; $sub3->{canceled_at} = $now + 30;
    ($st) = $send->($f->event('customer.subscription.deleted', { %$sub3 }, created => $now + 30));
    ($st) = $send->($f->event('customer.subscription.updated', { %$sub3, status => 'active' }, created => $now + 25));
    is $dbh->selectrow_array('SELECT status FROM billing.subscriptions WHERE stripe_subscription_id = ?', undef, $sub3->{id}), 'canceled', 'a stale "active" after the deletion: still canceled';
    is $dbh->selectrow_array("SELECT state FROM billing.entitlements WHERE stripe_subscription_id = ?", undef, $sub3->{id}), 'ended', 'its entitlement ended';
    # a line taken off the subscription: its entitlement ends
    $sub->{items}{data}[0]{quantity} = 3;
    ($st) = $send->($f->event('customer.subscription.updated', { %$sub }));
    is $dbh->selectrow_array("SELECT quantity FROM billing.entitlements WHERE stripe_subscription_id = ?", undef, $sub->{id}), 3, 'three blocks now';

    # an invoice whose event comes before any event of its subscription: the subscription mirrored first, the invoice tied to it
    my $co5 = $b->checkout(account => $acc, product => 'offsite-backup', monthly => 1);
    my ($sub5, $inv5) = $f->complete_checkout($co5->{session_id});
    ($st) = $send->($f->event('invoice.paid', $inv5));
    ok $dbh->selectrow_array('SELECT i.subscription_id = s.subscription_id FROM billing.invoices i, billing.subscriptions s WHERE i.stripe_invoice_id = ? AND s.stripe_subscription_id = ?', undef, $inv5->{id}, $sub5->{id}),
       'an invoice before its subscription\'s own event: both mirrored, tied together';

    # ---- another realm's objects on the same Stripe account are left alone ------------------------------------------------
    my $foreign = $f->put(subscription => { id => 'sub_foreignRealm1', object => 'subscription', customer => 'cus_otherRealm', status => 'active', metadata => { app => 'hearth', realm => 'example.org', account_id => 1 }, items => { data => [] } });
    ($st, $json) = $send->($f->event('customer.subscription.created', $foreign));
    is $st, 200, 'another realm\'s event: 200 (Stripe sends every event of the account to every endpoint)';
    like $dbh->selectrow_array("SELECT result FROM billing.stripe_events WHERE object_id = 'sub_foreignRealm1'"), qr/not this realm's/, 'recorded as not this realm\'s';
    is $dbh->selectrow_array("SELECT count(*) FROM billing.subscriptions WHERE stripe_subscription_id = 'sub_foreignRealm1'"), 0, 'nothing mirrored';
    ($st) = $send->($f->event('charge.refunded', { id => 'ch_1', object => 'charge' })); is $st, 200, 'an event Hearth only records: 200';

    # ---- a failure in processing: stored, retried, the doctor told ---------------------------------------------------------
    my $ghost = $f->event('customer.subscription.updated', { id => 'sub_ghostNotAtStripe', object => 'subscription', customer => 'cus_x' });
    ($st, $json) = $send->($ghost);
    is $st, 200, 'an event whose object Stripe cannot find: still 200 (stored)'; ok !$json->{processed}, 'not processed';
    like $dbh->selectrow_array('SELECT error FROM billing.stripe_events WHERE event_id = ?', undef, $ghost->{id}), qr/No such subscription/, 'the error recorded';
    my @p = $mk->()->process_pending;
    is scalar(@p), 1, 'the timer retries it'; ok !$p[0]{ok};
    $dbh->do('UPDATE billing.stripe_events SET attempts = 10 WHERE event_id = ?', undef, $ghost->{id});
    is scalar($mk->()->process_pending), 0, 'after ten tries: left for an operator';

    # ---- the reconcile: a webhook that never arrived heals -----------------------------------------------------------------
    my $co4 = $b->checkout(account => $acc, product => 'storage-drive');
    my ($sub4, $inv4) = $f->complete_checkout($co4->{session_id});
    $f->event('customer.subscription.created', $sub4, created => $now + 100);      # Stripe has it; the realm never heard of it
    $f->event('invoice.paid', $inv4, created => $now + 101);
    my $rec = $mk->(now => $now + 200)->reconcile;
    ok $rec->{events_new} >= 2, 'the missed events found' or diag explain $rec;
    is $dbh->selectrow_array('SELECT status FROM billing.subscriptions WHERE stripe_subscription_id = ?', undef, $sub4->{id}), 'active', 'the missed subscription mirrored';
    is $dbh->selectrow_array('SELECT status FROM billing.invoices WHERE stripe_invoice_id = ?', undef, $inv4->{id}), 'paid', 'and its invoice';
    ok $rec->{customers} >= 2 && $rec->{subscriptions} >= 3, 'every customer\'s subscriptions swept';
    is $rec->{webhook}, 'no endpoint at Stripe for https://api.example.com/billing/stripe/webhook (sudo hearth billing webhook register)', 'the endpoint is missing: said';
    my $set = Hearth::Billing::Store->new(dbh => $dbh)->settings;
    ok $set->{last_reconcile_at}, 'the reconcile\'s time recorded'; ok $set->{last_event_created} >= $now + 101, 'the newest event remembered';
    my $before = $dbh->selectrow_array('SELECT count(*) FROM billing.stripe_events');
    $mk->(now => $now + 300)->reconcile;
    is $dbh->selectrow_array('SELECT count(*) FROM billing.stripe_events'), $before, 'a second reconcile stores nothing again';

    # ---- the endpoint: registered, its secret written once, never shown -----------------------------------------------------
    my $got;
    my $reg = $mk->()->webhook_register(write_secret => sub ($s) { $got = $s });
    like $reg->{said}, qr/made the endpoint we_fake\d+ for https:\/\/api\.example\.com\/billing\/stripe\/webhook; its signing secret is in /, 'registered';
    unlike $reg->{said}, qr/whsec_/, 'the secret is not in the words';
    is $got, 'whsec_fakeSigningSecretFromStripe1234', 'the secret handed to the writer';
    my ($ww) = grep { $_->[1] eq '/v1/webhook_endpoints' } @{ $f->writes };
    is_deeply [ sort @{ $ww->[2]{enabled_events} } ], [ sort @{ +Hearth::Billing::Core::EVENTS } ], 'for every event billing reads';
    like $mk->()->webhook_register->{said}, qr/there already/, 'a second register makes nothing';
    ok $mk->()->webhook_check->{ok}, 'the check: registered and enabled';

    # ---- the module: verbs and the doctor -----------------------------------------------------------------------------------
    require Hearth::Config; require Hearth::CLI; require Hearth::Billing;
    my $d = tempdir(CLEANUP => 1);
    spew_atomic("$d/hearth.conf", "base_domain: example.com\nfeatures:\n  billing:\n    enabled: true\n  api:\n    enabled: true\n");
    my $conf = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my ($out, $err) = ('', '');
    open my $o, '>', \$out; open my $e, '>', \$err;
    my $cli = bless { out => $o, err => $e, opt => {}, config => $conf }, 'Hearth::CLI';
    local $ENV{HEARTH_SECRETS_DIR} = $sec;
    local $ENV{HEARTH_NO_ROOT_CHECK} = 1;
    my $stripe = Hearth::Billing::Stripe->new(key => $TK, mode => 'test', base => '', ua => $f->ua);
    my $mod = Hearth::Billing->new(cli => $cli, name => 'billing', config => $conf, fcfg => $conf->feature('billing'), connect => sub ($c) { $dbh }, stripe => $stripe);
    is $mod->cmd_status, 0, 'status: 0';
    like $out, qr/test mode for the realm example\.com/, 'the mode'; like $out, qr/key: rk_test_\.\.\./, 'the key as its kind only'; unlike $out, qr/A1b2C3d4/, 'never the key';
    like $out, qr/Stripe account: acct_fake/, 'whose key'; like $out, qr/catalog: 3 of 3 products and 6 of 6 prices in Stripe/, 'the catalog';
    $out = ''; seek $o, 0, 0;
    is $mod->cmd_catalog('show'), 0; like $out, qr/storage-mail\s+storage-mail-100gb-year-v1\s+\$20\/year\s+yes\s+price_fake/, 'catalog show: the price in words and its Stripe id';
    $out = ''; seek $o, 0, 0;
    is $mod->cmd_customers, 0; like $out, qr/ann\@example\.com\s+cus_fake\d+/, 'the customers';
    $out = ''; seek $o, 0, 0;
    is $mod->cmd_events('--errors'), 0; like $out, qr/sub_ghost|evt_\d+fake/, 'the events with errors';
    $out = ''; seek $o, 0, 0;
    is $mod->cmd_checkout('ann@example.com', 'storage-mail', '--monthly'), 0, 'checkout as root';
    like $out, qr{\$2/month for 1 x storage-mail \(test mode}, 'the price'; like $out, qr{^https://checkout\.stripe\.com/c/pay/cs_test_}m, 'the link on a line of its own';
    like $out, qr/nothing is charged until the person confirms/, 'and what it is not';
    # the key from standard input
    my $sec3 = tempdir(CLEANUP => 1);
    {
        local $ENV{HEARTH_SECRETS_DIR} = $sec3;
        my $m2 = Hearth::Billing->new(cli => $cli, name => 'billing', config => $conf, fcfg => $conf->feature('billing'), connect => sub ($c) { $dbh });
        open my $in, '<', \"$LK\n"; local *STDIN = $in;
        ok !eval { $m2->cmd_key }, 'a live key on a test realm is not even stored'; like $@, qr/not set -- the Stripe key is a live key/;
        ok !-e "$sec3/stripe.key", 'nothing written';
        open my $in2, '<', \"$TK\n"; local *STDIN = $in2;
        $out = ''; seek $o, 0, 0;
        is $m2->cmd_key, 0, 'a test key: set'; is slurp("$sec3/stripe.key"), "$TK\n", 'written'; is((stat "$sec3/stripe.key")[2] & 07777, getgrnam('hearth') ? 0640 : 0600, 'its mode');
        unlike $out, qr/A1b2C3d4/, 'and not printed';
        open my $in3, '<', \"whsec_fromTheDashboard12345\n"; local *STDIN = $in3;
        is $m2->cmd_webhook('secret'), 0, 'the signing secret from stdin'; is slurp("$sec3/stripe-webhook.secret"), "whsec_fromTheDashboard12345\n";
    }
    # the doctor
    my $chk = $mod->check;
    is_deeply $chk->{problems}, [ 'billing: 1 webhook event(s) failed 10 times and are not retried: hearth billing events --errors, then events replay <id>' ], 'the doctor: the event given up on is a problem' or diag explain $chk;
    $dbh->do('UPDATE billing.stripe_events SET processed_at = now(), result = ? WHERE event_id = ?', undef, 'settled by hand', $ghost->{id});
    is_deeply $mod->check->{problems}, [], 'settled: no problem';
    $dbh->do("UPDATE billing.settings SET last_reconcile_at = now() - interval '4 days'");
    like join("\n", @{ $mod->check->{problems} }), qr/the last reconcile was \d+ hours ago/, 'a stale reconcile: a problem';
    $dbh->do("UPDATE billing.settings SET last_reconcile_at = now()");
    {
        local $ENV{HEARTH_SECRETS_DIR} = tempdir(CLEANUP => 1);
        my $m3 = Hearth::Billing->new(cli => $cli, name => 'billing', config => $conf, fcfg => $conf->feature('billing'), connect => sub ($c) { $dbh });
        like join("\n", @{ $m3->check->{problems} }), qr/no Stripe key here/, 'customers exist and no key: a problem';
        spew_atomic("$ENV{HEARTH_SECRETS_DIR}/stripe.key", "$LK\n", 0600);
        like join("\n", @{ $m3->check->{problems} }), qr/every call to Stripe is refused: the Stripe key is a live key/, 'the wrong mode\'s key: a problem';
    }
    spew_atomic("$d/hearth.conf", "base_domain: example.com\nfeatures:\n  billing:\n    enabled: false\n");
    my $c2 = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $m4 = Hearth::Billing->new(cli => bless({ out => $o, err => $e, opt => {}, config => $c2 }, 'Hearth::CLI'), name => 'billing', config => $c2, fcfg => $c2->feature('billing'), connect => sub ($c) { $dbh });
    is_deeply $m4->check, { problems => [], notes => [] }, 'billing off: the doctor says nothing';
    ok !eval { $m4->run('status') }, 'billing off: its verbs refuse'; like $@, qr/billing is not enabled/, 'and say how to turn it on';
    $pg->{stop}->();
}

done_testing;
