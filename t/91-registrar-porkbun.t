# The Porkbun registrar driver (Hearth::Registrar::Provider::Porkbun) against mocked HTTP and the answers in
# t/fixtures/porkbun (some seen live, some documented only: the README says which): the two-line key, the requests
# (credentials in the JSON body, never in the URL), the mapping of the answers, the Idempotency-Key (one per logical write,
# the same on its retries, none on reads), 429 with Retry-After, the error codes in sentences; then the purchase guard
# (Hearth::Domains::Buy, `hearth domains buy`, the fleet request domains.buy) on a throwaway PostgreSQL: the ceiling, the
# registrar's own price, premium and unavailable names, the key in the database before the order leaves, a re-run after a
# lost answer sending the same key and never a second order, the fake driver's buy. No network, no real key.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Config;
use Hearth::Registrar::Provider;
use Hearth::Registrar::Provider::Porkbun;

my $d = tempdir(CLEANUP => 1);
mkdir "$d/secrets"; chmod 0700, "$d/secrets";
spew_atomic("$d/secrets/pb.key", "pk1_fake-public-half\nsk1_fake-secret-half\n", 0600);
my $FIX = "$FindBin::Bin/fixtures/porkbun";
sub fx ($name) { return JSON::PP->new->decode(slurp("$FIX/$name.json")) }
sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }

# ---- the mock: answers by path (a queue per path first, then the default), every request recorded --------------------
our (%QUEUE, %DEFAULT, @REQ, $ON_REQUEST);
%DEFAULT = (
    'ping' => [ 200, fx('ping') ], 'domain/listAll' => [ 200, fx('listAll') ], 'domain/get/alpha.example' => [ 200, fx('get') ],
    'domain/getNs/alpha.example' => [ 200, fx('getNs') ], 'domain/getGlue/alpha.example' => [ 200, fx('getGlue') ],
    'domain/getContacts/alpha.example' => [ 200, fx('getContacts') ], 'domain/checkDomain/newname.example' => [ 200, fx('checkDomain-available') ],
    'domain/getRegistrationRequirements/example' => [ 200, fx('getRegistrationRequirements-example') ], 'domain/getRegistrationRequirements/us' => [ 200, fx('getRegistrationRequirements-us') ],
    'domain/checkDomain/myname.us' => [ 200, fx('checkDomain-available') ],
    'domain/checkDomain/taken.example' => [ 200, fx('checkDomain-taken') ], 'domain/checkDomain/rich.example' => [ 200, fx('checkDomain-premium') ],
);
my $http = sub ($url, $req) {
    my ($path) = $url =~ m{/api/json/v3/(.*)$};
    my $body = JSON::PP->new->decode($req->{content});
    push @REQ, { url => $url, path => $path, headers => { %{ $req->{headers} } }, body => $body, raw => $req->{content} };
    $ON_REQUEST->($path, $body, $req->{headers}) if $ON_REQUEST;
    my $a = (@{ $QUEUE{$path} // [] } ? shift @{ $QUEUE{$path} } : undef) // $DEFAULT{$path}
         // ($path =~ m{^domain/(?:updateNs|createGlue|updateGlue|deleteGlue|updateContacts)/} ? [ 200, fx('success') ] : [ 400, { status => 'ERROR', code => 'DOMAIN_NOT_FOUND', message => 'Domain not found', requestId => 'r' } ]);
    my ($st, $json, $headers) = @$a;
    return { success => ($st >= 200 && $st < 300 ? 1 : 0), status => $st, reason => ($st == 599 ? 'Internal Exception' : 'X'), headers => $headers // {},
             content => ($st == 599 ? 'Timed out while waiting for socket' : ref $json ? JSON::PP->new->encode($json) : ($json // '')) };
};
my @SLEPT;
my $mk = sub (%o) {
    my $p = Hearth::Registrar::Provider->create('pb', { type => 'porkbun', api_key_file => "$d/secrets/pb.key", %{ $o{cfg} // {} } }, http => $http);
    $p->{sleep} = sub ($s) { push @SLEPT, $s };
    $p->{clock} = $o{clock} if $o{clock};
    return $p;
};
my $pb = $mk->();
isa_ok $pb, 'Hearth::Registrar::Provider::Porkbun';
is $pb->type, 'porkbun', 'type porkbun';
is $pb->endpoint, 'https://api.porkbun.com/api/json/v3', 'the documented endpoint';
my $UUID = qr/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

# ---- the account's settings: two lines, no client IP ------------------------------------------------------------------
is_deeply [ Hearth::Registrar::Provider->validate('pb', { type => 'porkbun', api_key_file => "$d/secrets/pb.key" }) ], [], 'a valid account: the key file and nothing else';
spew_atomic("$d/secrets/one.key", "pk1_only\n", 0600);
like join("\n", Hearth::Registrar::Provider->validate('x', { type => 'porkbun', api_key_file => "$d/secrets/one.key" })), qr/must hold two lines: the API key, then the secret API key/, 'one line: named';
spew_atomic("$d/secrets/swap.key", "sk1_a\npk1_b\n", 0600);
like join("\n", Hearth::Registrar::Provider->validate('x', { type => 'porkbun', api_key_file => "$d/secrets/swap.key" })), qr/first line is not an API key \(pk1_\.\.\.\).*second line is not a secret API key/s, 'the lines swapped: both named';
spew_atomic("$d/secrets/loose.key", "pk1_a\nsk1_b\n", 0644);
like join("\n", Hearth::Registrar::Provider->validate('x', { type => 'porkbun', api_key_file => "$d/secrets/loose.key" })), qr/readable by others/, 'a loose key file';
like join("\n", Hearth::Registrar::Provider->validate('x', { type => 'porkbun', api_key_file => "$d/secrets/pb.key", client_ip => '203.0.113.5', api_user => 'u' })),
     qr/api_user is not a setting of type porkbun.*client_ip is not a setting/s, 'no client IP, no user: the allowlist lives at the registrar';
like join("\n", Hearth::Registrar::Provider->validate('x', { type => 'porkbun' })), qr/api_key_file is missing/, 'the key file is required';
is_deeply Hearth::Registrar::Provider::Porkbun::parse_key("pk1_a\n\nsk1_b\n"), { apikey => 'pk1_a', secretapikey => 'sk1_b' }, 'parse_key: blank lines ignored';
ok !defined Hearth::Registrar::Provider::Porkbun::parse_key("pk1_a"), 'parse_key: one line is no key';
is_deeply [ $mk->(cfg => { default_nameservers => [qw(a.example.net b.example.net)] })->default_nameservers ], [qw(a.example.net b.example.net)], 'the registrar\'s own name servers can be set';

# ---- reads: verify, the list, info, nameservers, glue, contacts --------------------------------------------------------
@REQ = ();
$QUEUE{'domain/listAll'} = [ [ 200, fx('listAll-empty') ] ];
my $v = $pb->verify;
is $v->{domains}, 0, 'verify: ping, then the list (an empty account, as seen live)';
is_deeply $v->{scopes}, ['full'], 'the key\'s scopes from ping';
is $REQ[0]{url}, 'https://api.porkbun.com/api/json/v3/ping', 'ping first';
is $REQ[0]{body}{apikey}, 'pk1_fake-public-half', 'the API key in the body'; is $REQ[0]{body}{secretapikey}, 'sk1_fake-secret-half', 'the secret in the body';
ok !(grep { $_->{url} =~ /pk1_|sk1_/ } @REQ), 'never a credential in a URL';
ok !(grep { exists $_->{headers}{'Idempotency-Key'} } @REQ), 'reads carry no Idempotency-Key';
is $REQ[0]{headers}{'Content-Type'}, 'application/json', 'JSON POST';
$QUEUE{'ping'} = [ [ 200, { status => 'SUCCESS', credentialsValid => JSON::PP::false, requestId => 'r' } ] ];
like exception(sub { $pb->verify }), qr/the registrar says the credentials are not valid/, 'ping with credentialsValid false: not ok';

my @dom = $pb->domains;
is_deeply [ map { $_->{name} } @dom ], [qw(alpha.example beta.example)], 'listAll: the names';
is $dom[0]{expires}, '2027-01-02', 'the expiry date, ISO'; is $dom[0]{created}, '2025-01-02', 'created';
ok $dom[0]{locked} && $dom[0]{auto_renew} && $dom[0]{whois_guard} eq 'ENABLED', 'lock, auto-renew, privacy';
ok !$dom[1]{locked} && !$dom[1]{auto_renew}, 'beta: none of them';
ok $dom[1]{expired}, 'an expiry date in the past: expired';
{   # paging: 1000 a page
    local $QUEUE{'domain/listAll'} = [ [ 200, { status => 'SUCCESS', domains => [ map { { domain => "d$_.example", status => 'ACTIVE', expireDate => '2030-01-01 00:00:00' } } 1 .. 1000 ] } ],
                                       [ 200, { status => 'SUCCESS', domains => [ { domain => 'last.example', status => 'ACTIVE' } ] } ] ];
    @REQ = ();
    my @all = $pb->domains;
    is scalar @all, 1001, 'two pages collected';
    is_deeply [ map { $_->{body}{start} } @REQ ], [ '0', '1000' ], 'start 0, then 1000';
}
my $i = $pb->info('alpha.example');
is $i->{status}, 'Active', 'info: the status'; is $i->{expires}, '2027-01-02', 'the expiry';
is_deeply $i->{dns}{nameservers}, [qw(ns1.example.com ns2.example.com)], 'its nameservers (getNs)';
ok !$i->{dns}{our_dns}, 'not the registrar\'s own DNS';
my $s = $pb->standing('alpha.example', now => 1798761600);      # 2027-01-01
ok $s->{ok}, 'standing: good' or diag explain $s;
ok $s->{locked} && $s->{auto_renew}, 'the lock and auto-renew from the domain\'s own answer';
is $s->{days_left}, 1, 'the days left';
like exception(sub { $pb->info('nope.example') }), qr/^porkbun \(pb\): domain\/get\/nope\.example: nope\.example is not in this account \(request r\)$/, 'DOMAIN_NOT_FOUND in words, with the request id';

my $g = $pb->glue('alpha.example', 'ns2.alpha.example');
is $g->{ip}, '192.0.2.2', 'glue: the v4 first'; is_deeply $g->{ips}, [qw(192.0.2.2 2001:db8::2)], 'and every address';
like exception(sub { $pb->glue('alpha.example', 'ns9.alpha.example') }), qr/no glue record ns9\.alpha\.example/, 'no such host';
like exception(sub { $pb->glue('alpha.example', 'ns1.other.example') }), qr/must be a host under the domain/, 'a host elsewhere refused';

my $c = $pb->contacts('alpha.example');
is $c->{registrant}{first_name}, 'Ann', 'contacts: neutral names'; is $c->{registrant}{postal_code}, '75001', 'zip -> postal_code';
like exception(sub { $pb->set_contacts('alpha.example', { registrant => { first_name => 'A' } }) }), qr/missing required fields: registrant\.last_name/, 'set_contacts: required fields checked first';

# ---- writes: the Idempotency-Key ---------------------------------------------------------------------------------------
@REQ = ();
ok $pb->set_nameservers('alpha.example', 'ns1.example.com', 'NS2.example.com'), 'set_nameservers';
is scalar @REQ, 2, 'a dry run, then the write';
ok $REQ[0]{body}{dryRun} && !exists $REQ[0]{headers}{'Idempotency-Key'}, 'the dry run changes nothing: no key';
like $REQ[1]{headers}{'Idempotency-Key'}, $UUID, 'the write carries a v4 UUID';
ok !exists $REQ[1]{body}{dryRun}, 'and is no dry run';
is_deeply $REQ[1]{body}{ns}, [qw(ns1.example.com ns2.example.com)], 'the names, lower-case';
like exception(sub { $pb->set_nameservers('alpha.example', 'only.example.com') }), qr/at least two/, 'two at least';

# a retried write keeps its key; the next write gets a fresh one
@REQ = (); @SLEPT = ();
$QUEUE{'domain/updateNs/alpha.example'} = [ [ 200, fx('success') ], [ 599 ], [ 503, '' ], [ 200, fx('success') ] ];   # the dry run, then two failures, then ok
$pb->set_nameservers('alpha.example', 'ns1.example.com', 'ns2.example.com');
my @w = grep { exists $_->{headers}{'Idempotency-Key'} } @REQ;
is scalar @w, 3, 'no answer, a 503, then ok: three tries of the write';
is scalar(keys %{ { map { $_->{headers}{'Idempotency-Key'} => 1 } @w } }), 1, 'one key across the retries of one operation';
is_deeply \@SLEPT, [ 1, 1 ], 'a pause between the tries';
my $k1 = $w[0]{headers}{'Idempotency-Key'};
@REQ = ();
$pb->set_nameservers('alpha.example', 'ns1.example.com', 'ns2.example.com');
my ($w2) = grep { exists $_->{headers}{'Idempotency-Key'} } @REQ;
isnt $w2->{headers}{'Idempotency-Key'}, $k1, 'the next operation: a fresh key';
# glue: create, update, unchanged, delete -- each its own key
@REQ = ();
is $pb->glue_set('alpha.example', 'ns1.alpha.example', '192.0.2.1')->{action}, 'unchanged', 'glue_set: the same address: unchanged';
ok !(grep { exists $_->{headers}{'Idempotency-Key'} } @REQ), 'and nothing written';
my $u = $pb->glue_set('alpha.example', 'ns1.alpha.example', '192.0.2.9');
is $u->{action}, 'updated', 'updated'; is $u->{old_ip}, '192.0.2.1', 'from the old address';
is $REQ[-1]{path}, 'domain/updateGlue/alpha.example/ns1', 'updateGlue/<domain>/<host under it>'; is_deeply $REQ[-1]{body}{ips}, ['192.0.2.9'], 'ips as a list';
is $pb->glue_set('alpha.example', 'ns3.alpha.example', '2001:db8::3')->{action}, 'created', 'a new host: created (IPv6 taken)';
is $REQ[-1]{path}, 'domain/createGlue/alpha.example/ns3', 'createGlue';
ok $pb->glue_delete('alpha.example', 'ns3.alpha.example'), 'glue_delete'; is $REQ[-1]{path}, 'domain/deleteGlue/alpha.example/ns3', 'deleteGlue';
my @keys = map { $_->{headers}{'Idempotency-Key'} } grep { exists $_->{headers}{'Idempotency-Key'} } @REQ;
is scalar @keys, 3, 'three writes'; is scalar(keys %{ { map { $_ => 1 } @keys } }), 3, 'three keys';
# IDEMPOTENCY_KEY_IN_USE: wait (Retry-After) and send the same key again; MISMATCH: a bug, no retry
@REQ = (); @SLEPT = ();
$QUEUE{'domain/deleteGlue/alpha.example/ns4'} = [ [ 409, { status => 'ERROR', code => 'IDEMPOTENCY_KEY_IN_USE', message => 'in progress', requestId => 'r1' }, { 'retry-after' => '2' } ], [ 200, fx('success') ] ];
ok $pb->glue_delete('alpha.example', 'ns4.alpha.example'), 'in use, then done';
is scalar @REQ, 2, 'sent twice'; is $REQ[0]{headers}{'Idempotency-Key'}, $REQ[1]{headers}{'Idempotency-Key'}, 'with the same key'; is_deeply \@SLEPT, [2], 'after Retry-After';
@REQ = ();
$QUEUE{'domain/deleteGlue/alpha.example/ns5'} = [ [ 422, { status => 'ERROR', code => 'IDEMPOTENCY_KEY_MISMATCH', message => 'body differs', requestId => 'r2' } ] ];
like exception(sub { $pb->glue_delete('alpha.example', 'ns5.alpha.example') }), qr/Idempotency-Key was used before with another body -- a fault in Hearth/, 'a mismatch: a one-line bug report';
is scalar @REQ, 1, 'never retried';
# no answer at all, every try: the outcome is unknown, said so
@REQ = ();
$QUEUE{'domain/deleteGlue/alpha.example/ns6'} = [ [599], [599], [599] ];
like exception(sub { $pb->glue_delete('alpha.example', 'ns6.alpha.example') }), qr/no answer .* after 3 tries -- the outcome is unknown/, 'three silences: unknown';
ok !$pb->last_call->{definitive}, 'last_call: not definitive';
# a read retried: still no key
@REQ = ();
$QUEUE{'domain/getNs/alpha.example'} = [ [599], [ 200, fx('getNs') ] ];
$pb->nameservers('alpha.example');
is scalar @REQ, 2, 'a read retried'; ok !(grep { exists $_->{headers}{'Idempotency-Key'} } @REQ), 'without a key';

# ---- 429 and Retry-After -----------------------------------------------------------------------------------------------
@REQ = (); @SLEPT = ();
$QUEUE{'domain/getNs/alpha.example'} = [ [ 429, '', { 'Retry-After' => '7' } ], [ 200, fx('getNs') ] ];
$pb->nameservers('alpha.example');
is_deeply \@SLEPT, [7], '429: waits Retry-After, then again';
@SLEPT = ();
$QUEUE{'domain/getNs/alpha.example'} = [ [ 429, '', { 'Retry-After' => '900' } ], [ 429, '', { 'Retry-After' => '900' } ], [ 429, '', {} ] ];
like exception(sub { $pb->nameservers('alpha.example') }), qr/too many requests \(429\) after 3 tries/, 'three 429s: given up';
is_deeply \@SLEPT, [ 60, 60 ], 'a long Retry-After capped at a minute';
# checkDomain: at most 10 in any 10 seconds
{
    my $t = 1000;
    my $p2 = $mk->(clock => sub { $t });
    $p2->{sleep} = sub ($s) { push @SLEPT, $s; $t += $s };
    @SLEPT = ();
    $p2->check_available(('newname.example') x 11);
    is_deeply \@SLEPT, [10], 'the eleventh check waits out the window';
}

# ---- the error codes in sentences --------------------------------------------------------------------------------------
my $err_of = sub ($code, $extra = {}) {
    local $QUEUE{'domain/getNs/alpha.example'} = [ [ 403, { status => 'ERROR', code => $code, message => 'm', requestId => 'rq', %$extra } ] ];
    return exception(sub { $pb->nameservers('alpha.example') });
};
like $err_of->('IP_NOT_ALLOWED'), qr/this address is not on the API key's IP allowlist \(porkbun\.com\/account\/api: the realm's calls leave from the edges' public addresses\)/, 'IP_NOT_ALLOWED';
like $err_of->('API_ACCESS_DISABLED'), qr/API access is switched off for alpha\.example at the registrar/, 'API_ACCESS_DISABLED names the domain and the switch';
like $err_of->('INSUFFICIENT_SCOPE', { message => 'missing scope: domains' }), qr/lacks the scope this call needs \(missing scope: domains\)/, 'INSUFFICIENT_SCOPE names the scope';
like $err_of->('SOMETHING_NEW', { message => 'A new thing' }), qr/SOMETHING_NEW: A new thing \(request rq\)/, 'an unknown code: as the registrar wrote it';
unlike $err_of->('IP_NOT_ALLOWED'), qr/sk1_|pk1_| at \S+ line \d+/, 'never a secret, never a code location';
{
    local $QUEUE{'domain/getNs/alpha.example'} = [ [ 403, fx('error-ip-not-allowed') ] ];
    like exception(sub { $pb->nameservers('alpha.example') }), qr/IP allowlist/, 'the probe\'s answer (seen live) in words';
}

# ---- buy at the driver: integer pennies, a dry run without a key, the real order only with the caller's key -------------
@REQ = ();
$QUEUE{'domain/create/newname.example'} = [ [ 400, fx('create-verification-required') ] ];
like exception(sub { $pb->buy('newname.example', cost_cents => 443, dry_run => 1) }), qr/phone number and email address must be verified .* porkbun\.com\/account/, 'VERIFICATION_REQUIRED (seen live) in words';
like $REQ[-1]{raw}, qr/"cost":443[,}]/, 'cost sent as an integer number of pennies (a string is refused: INVALID_INPUT, seen live)';
is $REQ[-1]{body}{agreeToTerms}, 'yes', 'agreeToTerms';
ok $REQ[-1]{body}{dryRun} && !exists $REQ[-1]{headers}{'Idempotency-Key'}, 'the dry run: no key';
$QUEUE{'domain/create/newname.example'} = [ [ 400, fx('create-invalid-cost') ] ];
like exception(sub { $pb->buy('newname.example', cost_cents => 443, dry_run => 1) }), qr/refused what was sent \(Cost must be a valid integer\)/, 'INVALID_INPUT in words';
like exception(sub { $pb->buy('newname.example', cost_cents => 443) }), qr/needs its Idempotency-Key from the caller/, 'a real order without the caller\'s key: refused before anything is sent';
like exception(sub { $pb->buy('newname.example', cost_cents => '4.43', dry_run => 1) }), qr/price in cents/, 'a price that is not whole cents refused';
like exception(sub { $pb->buy('newname.example', cost_cents => 443, years => 2, dry_run => 1) }), qr/minimum term only/, 'years other than 1 refused';
$QUEUE{'domain/create/newname.example'} = [ [ 200, fx('create') ] ];
my $o = $pb->buy('newname.example', cost_cents => 443, idem_key => 'fixed-key-1');
is $o->{order_id}, '123456', 'the order id, as text'; is $o->{cost_cents}, 443, 'the cost'; is $REQ[-1]{headers}{'Idempotency-Key'}, 'fixed-key-1', 'the caller\'s key sent';
my ($a) = $pb->check_available('newname.example');
is $a->{price_cents}, 443, 'checkDomain: "4.43" -> 443 by integer arithmetic'; ok $a->{available} && !$a->{premium}, 'available, not premium';
is $a->{renewal_price}, '7.00', 'the renewal price';
($a) = $pb->check_available('rich.example'); ok $a->{premium}, 'a premium name';
is Hearth::Registrar::Provider::Porkbun::_cents('0.1'), 10, '0.1 -> 10 cents'; is Hearth::Registrar::Provider::Porkbun::_cents('19.99'), 1999, '19.99 -> 1999';
ok !defined Hearth::Registrar::Provider::Porkbun::_cents('1.999'), 'three decimals: not a price';

# the TLD's requirements first: a TLD the registrar registers only on its website is refused before any order
my $rq = $pb->registration_requirements('us');
ok defined $rq->{api_registerable} && !$rq->{api_registerable}, '.us: not API-registerable (seen live)';
ok $rq->{requires_validated_address} && !$rq->{whois_privacy_supported}, 'validated address, no WHOIS privacy'; is $rq->{years}, 1, 'a 1-year term';
@REQ = ();
like exception(sub { $pb->buy('myname.us', cost_cents => 443, dry_run => 1) }), qr/\.us can only be registered on the registrar's website, not through its API -- nothing was bought/, 'buy on .us: refused in a sentence';
ok !(grep { $_->{path} =~ m{^domain/create/} } @REQ), 'before any create call';
is $REQ[0]{path}, 'domain/getRegistrationRequirements/us', 'the requirements asked first';
{
    local $QUEUE{'domain/getRegistrationRequirements/example'} = [ [ 200, { %{ fx('getRegistrationRequirements-example') }, apiRegisterable => JSON::PP::true } ] ];
    local $QUEUE{'domain/create/newname.example'} = [ [ 400, fx('create-tld-not-api-registerable') ] ];
    like exception(sub { $pb->buy('newname.example', cost_cents => 443, dry_run => 1) }), qr/\.example can only be registered on the registrar's website/, 'TLD_NOT_API_REGISTERABLE (seen live) in the same words';
}

# Namecheap keeps "not supported"
require Hearth::Registrar::Provider::Namecheap;
like exception(sub { Hearth::Registrar::Provider::Namecheap->new(name => 'nc', cfg => {})->buy('x.example', cost_cents => 1) }), qr/buy is not supported by namecheap accounts/, 'namecheap: no buy';

# ---- the purchase guard, on a throwaway PostgreSQL ---------------------------------------------------------------------
SKIP: {
    require Pg; no warnings 'once';
    my $pg = Pg::start() or skip $Pg::why, 1;
    my $dbh = $pg->{dbh};
    require Hearth::Domains::Buy;
    ok Hearth::Domains::Buy::table_ok($dbh), 'identity 024: the purchases table';
    my @audit;
    my $cfg = { base_domain => 'example.com', features => { domains => { buy => { max_usd => 25 } } } };
    my $x = { dbh => $dbh, provider => $pb, registrar => 'pb', cfg => $cfg, by => 'root on test', node => 'test', audit => sub ($e, %d) { push @audit, { event => $e, %d } } };
    my $creates = sub { grep { $_->{path} =~ m{^domain/create/} && !$_->{body}{dryRun} } @REQ };
    # a quote as a dry run writes it (identity 025): the order names one
    my $Q = sub ($dom, $cents = 443, $reg = 'pb') { scalar $dbh->selectrow_array(q{INSERT INTO identity.domain_quotes (domain, registrar, cost_cents) VALUES (?, ?, ?) RETURNING quote_id::text}, undef, $dom, $reg, $cents) };
    %QUEUE = ();
    $DEFAULT{'domain/create/newname.example'} = [ 200, fx('create') ];
    $DEFAULT{'domain/create/other.example'} = [ 200, { %{ fx('create') }, domain => 'other.example', orderId => 777 } ];
    $DEFAULT{'domain/checkDomain/other.example'} = [ 200, fx('checkDomain-available') ];

    # the ceiling: 0 (the default) means off -- refused before the registrar is asked anything
    @REQ = ();
    like exception(sub { Hearth::Domains::Buy::buy({ %$x, cfg => { features => { domains => { buy => { max_usd => 0 } } } } }, 'newname.example', confirm => 'newname.example', cost => '4.43') }), qr/buying is switched off: features\.domains\.buy\.max_usd is 0/, 'ceiling 0: off';
    is scalar @REQ, 0, 'and nothing asked';
    like exception(sub { Hearth::Domains::Buy::buy({ %$x, cfg => { features => { domains => { buy => { max_usd => 3 } } } } }, 'newname.example', confirm => 'newname.example', cost => '4.43') }), qr/\$4\.43 is over the ceiling .*\$3\.00/, 'over the ceiling';
    like exception(sub { Hearth::Domains::Buy::buy($x, 'newname.example', confirm => 'other.example', cost => '4.43') }), qr/type the domain's name, newname\.example, to confirm/, 'confirm must be the domain';
    like exception(sub { Hearth::Domains::Buy::buy($x, 'newname.example', confirm => 'newname.example', cost => 'cheap') }), qr/--cost is the price in dollars/, 'cost in dollars';
    # the registrar's own word decides
    like exception(sub { Hearth::Domains::Buy::buy($x, 'taken.example', confirm => 'taken.example', cost => '4.43', quote => $Q->('taken.example')) }), qr/taken\.example is not available/, 'unavailable: refused';
    like exception(sub { Hearth::Domains::Buy::buy($x, 'rich.example', confirm => 'rich.example', cost => '20.00', quote => $Q->('rich.example', 2000)) }), qr/rich\.example is a premium name/, 'premium: refused';
    @REQ = ();
    like exception(sub { Hearth::Domains::Buy::buy($x, 'newname.example', confirm => 'newname.example', cost => '4.40', quote => $Q->('newname.example')) }), qr/the registrar's price for newname\.example is \$4\.43 now, not \$4\.40: nothing was bought/, 'a typed price that is not the registrar\'s: refused';
    is scalar($creates->()), 0, 'no order sent';
    is $dbh->selectrow_array('SELECT count(*) FROM identity.domain_purchases'), 0, 'no row written';
    # the registrar's dry run refuses (the account unverified, as seen live): nothing written, nothing ordered
    $QUEUE{'domain/create/newname.example'} = [ [ 400, fx('create-verification-required') ] ];
    like exception(sub { Hearth::Domains::Buy::buy($x, 'newname.example', confirm => 'newname.example', cost => '4.43', quote => $Q->('newname.example')) }), qr/the registrar's dry run refused the order: .*must be verified/, 'the registrar\'s dry run decides too';
    is $dbh->selectrow_array('SELECT count(*) FROM identity.domain_purchases'), 0, 'still no row';
    # the quote: words, no row
    my $q = Hearth::Domains::Buy::quote($x, 'newname.example');
    is $q->{price_cents}, 443, 'quote: the registrar\'s price'; is_deeply $q->{problems}, [], 'nothing against it';
    like "@{ $q->{words} }", qr/newname\.example at the registrar account pb: available, \$4\.43 for 1 year \(renews at \$7\.00\)/, 'in words';
    like "@{ $q->{words} }", qr/To buy it: sudo hearth domains buy newname\.example --registrar pb --confirm newname\.example --cost 4\.43/, 'and the line that buys it';
    like "@{ $q->{words} }", qr/\.example: WHOIS privacy is supported; registered for 1 year\./, 'the TLD\'s requirements in the dry run\'s words';
    is_deeply $q->{requirements}{api_registerable}, 1, 'and in its answer';
    like exception(sub { Hearth::Domains::Buy::quote($x, 'myname.us') }), qr/\.us can only be registered on the registrar's website, not through its API: buy myname\.us there/, 'quote for .us: refused early';
    @REQ = ();
    like exception(sub { Hearth::Domains::Buy::buy($x, 'myname.us', confirm => 'myname.us', cost => '4.43', quote => $Q->('myname.us')) }), qr/\.us can only be registered on the registrar's website/, 'buy for .us: refused early';
    ok !(grep { $_->{path} =~ m{^domain/(?:create|checkDomain)/} } @REQ), 'nothing but the requirements asked';
    is $dbh->selectrow_array('SELECT count(*) FROM identity.domain_purchases'), 0, 'no row';
    $q = Hearth::Domains::Buy::quote({ %$x, cfg => { features => { domains => { buy => { max_usd => 0 } } } } }, 'newname.example');
    like "@{ $q->{problems} }", qr/buying is switched off/, 'quote with ceiling 0: says buying is off';

    # the order, after a lost answer: the key is in the database BEFORE the order leaves, and a re-run sends the same key
    @REQ = (); @audit = ();
    my $seen_row;
    local $ON_REQUEST = sub ($path, $body, $h) { $seen_row = Hearth::Domains::Buy::open_row($dbh, 'newname.example') if $path eq 'domain/create/newname.example' && !$body->{dryRun} };
    $QUEUE{'domain/create/newname.example'} = [ [ 200, { status => 'SUCCESS', requestId => 'dry' } ], [599], [599], [599] ];
    my $Q1 = $Q->('newname.example');
    like exception(sub { Hearth::Domains::Buy::buy($x, 'newname.example', confirm => 'newname.example', cost => '4.43', quote => $Q1) }), qr/no answer to the order of newname\.example .* run the same command again within 24 hours -- it sends the same key/, 'no answer: said, the key kept';
    ok $seen_row && $seen_row->{state} eq 'sent', 'the row was in the database, state sent, when the order left';
    my @c = $creates->();
    is scalar @c, 3, 'three tries'; is $c[0]{headers}{'Idempotency-Key'}, $seen_row->{idem_key}, 'with the key written down';
    is scalar(keys %{ { map { $_->{headers}{'Idempotency-Key'} => 1 } @c } }), 1, 'the same key on every try';
    like $seen_row->{idem_key}, $UUID, 'a v4 UUID';
    is_deeply [ map { $_->{event} } @audit ], [ 'domain.buy-sent', 'domain.buy-unknown' ], 'audited: sent, then unknown';
    my $K = $seen_row->{idem_key};
    # now the name looks taken (it is ours) -- the re-run does not ask: it sends the same key and gets the first order
    $DEFAULT{'domain/checkDomain/newname.example'} = [ 200, fx('checkDomain-taken') ];
    like exception(sub { Hearth::Domains::Buy::buy($x, 'newname.example', confirm => 'newname.example', cost => '5.00', quote => $Q1) }), qr/unresolved since .*run it again with exactly that account and price \(--cost 4\.43\)/, 'a re-run at another price: refused (another body under the key would be a mismatch)';
    @REQ = (); @audit = ();
    like exception(sub { Hearth::Domains::Buy::buy($x, 'newname.example', confirm => 'newname.example', cost => '4.43', quote => $Q->('newname.example')) }), qr/was made with the quote \Q$Q1\E: run it again with --quote/, 'the re-run names the quote the order was made with';
    my $r = Hearth::Domains::Buy::buy($x, 'newname.example', confirm => 'newname.example', cost => '4.43', quote => $Q1);
    is $r->{order_id}, '123456', 'the re-run: the order'; is $r->{state}, 'ordered', 'ordered';
    @c = $creates->();
    is scalar @c, 1, 'one order sent'; is $c[0]{headers}{'Idempotency-Key'}, $K, 'with the first key';
    ok !(grep { $_->{path} =~ /checkDomain/ } @REQ), 'no availability asked on the replay';
    is_deeply [ map { $_->{event} } @audit ], [ 'domain.buy-resent', 'domain.bought' ], 'audited';
    is $audit[-1]{idempotency_key}, $K, 'the key in the audit row'; ok !(grep { /sk1_|pk1_/ } map { values %$_ } @audit), 'never a secret';
    # and again: the order is never sent a second time
    @REQ = ();
    $r = Hearth::Domains::Buy::buy($x, 'newname.example', confirm => 'newname.example', cost => '4.43', quote => $Q1);
    ok $r->{replayed} && !$r->{sent}, 'bought already: the first order answered'; is $r->{order_id}, '123456', 'the same order';
    like $r->{said}, qr/no second order is sent/, 'said so'; is scalar(@REQ), 0, 'nothing sent at all';
    is $dbh->selectrow_array("SELECT count(*) FROM identity.domain_purchases WHERE domain = 'newname.example'"), 1, 'one row: one purchase';
    # one a day (per_day 1): another domain is refused within 24 hours
    like exception(sub { Hearth::Domains::Buy::buy($x, 'other.example', confirm => 'other.example', cost => '4.43', quote => $Q->('other.example')) }), qr/1 order in the last 24 hours already \(features\.domains\.buy\.per_day is 1\)/, 'per_day';
    # a definitive refusal: failed, and the next attempt gets a fresh key
    my $x2 = { %$x, cfg => { features => { domains => { buy => { max_usd => 25, per_day => 5 } } } } };
    $QUEUE{'domain/create/other.example'} = [ [ 200, { status => 'SUCCESS', requestId => 'dry' } ], [ 402, { status => 'ERROR', code => 'INSUFFICIENT_FUNDS', message => 'no', requestId => 'rf' } ] ];
    like exception(sub { Hearth::Domains::Buy::buy($x2, 'other.example', confirm => 'other.example', cost => '4.43', quote => $Q->('other.example')) }), qr/refused the order of other\.example: .*credit does not cover it -- nothing was bought/, 'refused: in words';
    my ($failed) = Hearth::Domains::Buy::rows($dbh, 'other.example');
    is $failed->{state}, 'failed', 'the row: failed'; is $failed->{request_id}, 'rf', 'with the registrar\'s request id';
    @REQ = ();
    $r = Hearth::Domains::Buy::buy($x2, 'other.example', confirm => 'other.example', cost => '4.43', quote => $Q->('other.example'));
    is $r->{order_id}, '777', 'a new attempt: ordered';
    @c = $creates->();
    isnt $c[0]{headers}{'Idempotency-Key'}, $failed->{idem_key}, 'with a fresh key';
    # an unresolved order older than the registrar's 24 hours: refused, until marked failed by hand
    $dbh->do(q{INSERT INTO identity.domain_purchases (domain, registrar, cost_cents, idem_key, state, sent_at) VALUES ('stale.example', 'pb', 443, 'stale-key', 'sent', now() - interval '25 hours')});
    $DEFAULT{'domain/checkDomain/stale.example'} = [ 200, fx('checkDomain-available') ];
    like exception(sub { Hearth::Domains::Buy::buy($x2, 'stale.example', confirm => 'stale.example', cost => '4.43', quote => $Q->('stale.example')) }), qr/never got an answer, and the registrar replays a key for 24 hours only: look in the account .*--mark-failed/, 'a stale unresolved order: look first';
    like Hearth::Domains::Buy::resolve($x2, 'stale.example')->{said}, qr/marked failed: a new attempt gets a new key/, 'marked failed by hand';
    like exception(sub { Hearth::Domains::Buy::resolve($x2, 'newname.example') }), qr/no unresolved order of newname\.example/, 'nothing to mark';

    # ---- the verb and the fleet request, with the fake driver --------------------------------------------------------
    require Hearth::Domains; require Hearth::CLI; require Hearth::Registrar::Provider::Fake;
    spew_atomic("$d/fake.json", JSON::PP->new->encode({ domains => {}, available => { 'cheap.example' => { price => '9.73' }, 'gold.example' => { price => '900.00', premium => JSON::PP::true } } }), 0640);
    my $fake = Hearth::Registrar::Provider->create('t', { type => 'fake', state_file => "$d/fake.json" });
    mkdir "$d/conf";
    spew_atomic("$d/hearth.conf", "base_domain: example.com\nfeatures:\n  domains:\n    enabled: true\n    buy:\n      max_usd: 20\n      per_day: 9\n");
    my $hc = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my ($out, $err) = ('', '');
    open my $oh, '>', \$out; open my $eh, '>', \$err;
    my $cli = bless { out => $oh, err => $eh, opt => {}, config => $hc }, 'Hearth::CLI';
    my $dm = Hearth::Domains->new(cli => $cli, name => 'domains', config => $hc, fcfg => $hc->feature('domains'), connect => sub ($c) { $dbh }, providers => sub ($n) { $n eq 't' ? $fake : undef }, holder => 1);
    $dm->{provider_names} = ['t'];
    my $rc = $dm->cmd_buy('cheap.example');
    is $rc, 0, 'hearth domains buy: a dry run by default'; like $out, qr/a dry run -- nothing is bought:\n  cheap\.example at the registrar account t: available, \$9\.73/, 'in words';
    my ($cq) = $out =~ /--quote ([0-9a-f-]{36})/; ok $cq, 'the dry run gives a quote and the line that names it';
    is_deeply JSON::PP->new->decode(slurp("$d/fake.json"))->{orders} // {}, {}, 'no order';
    $out = ''; seek $oh, 0, 0; $err = ''; seek $eh, 0, 0;
    $rc = $dm->cmd_buy('gold.example');
    is $rc, 1, 'premium: exit 1'; like $err, qr/gold\.example is a premium name/, 'says why';
    like exception(sub { $dm->cmd_buy('cheap.example', '--confirm', 'cheap.example') }), qr/--confirm and --cost go together/, 'confirm alone: a usage error';
    $out = ''; seek $oh, 0, 0;
    $rc = $dm->cmd_buy('cheap.example', '--confirm', 'cheap.example', '--cost', '9.73', '--quote', $cq);
    is $rc, 0, 'the order'; like $out, qr/cheap\.example is bought: order fake-1, \$9\.73 at t/, 'said';
    $out = ''; seek $oh, 0, 0;
    $dm->cmd_buy('cheap.example', '--confirm', 'cheap.example', '--cost', '9.73', '--quote', $cq);
    like $out, qr/was bought already: order fake-1/, 'again: the first order';
    my $st = JSON::PP->new->decode(slurp("$d/fake.json"));
    is scalar(keys %{ $st->{orders} }), 1, 'the fake registrar recorded one order'; is scalar(grep { $_->{call} eq 'buy' } @{ $st->{writes} }), 1, 'one buy written';
    ok $st->{domains}{'cheap.example'}, 'and holds the domain now';
    # not the vip holder: refused
    my $member = Hearth::Domains->new(cli => $cli, name => 'domains', config => $hc, fcfg => { %{ $hc->feature('domains') }, vip => '198.51.100.243' }, connect => sub ($c) { $dbh }, providers => sub ($n) { $fake }, holder => 0);
    $member->{provider_names} = ['t'];
    like exception(sub { $member->cmd_buy('cheap.example') }), qr/held by another node: it makes the purchases: run this there/, 'only the vip holder buys';
    # the fleet request (the admin ability domains-buy): a dry run, and a real order only within 15 minutes of the ask --
    # the account that asked is the buyer (Policy::may_purchase; the review of 2026-12-30, F7): an administrator always may
    require Hearth::Identity::Store;
    my $ids = Hearth::Identity::Store->new(dbh => $dbh);
    $ids->create(email => 'ann@example.com', display_name => 'Ann', secret_hash => undef, roles => [qw(user admin)]);
    $ids->create(email => 'bob@example.com', display_name => 'Bob', secret_hash => undef, roles => [qw(user)]);
    like exception(sub { $dm->request_buy({ domain => 'cheap.example', confirm => 'cheap.example', cost => '9.73', quote => $cq, asked_at => time, asked_by => 'bob@example.com' }) }),
         qr/bob\@example\.com may not buy at the registrar account t/, 'an asker who is no administrator and not allowed there: refused by the rules';
    my @l = $dm->request_buy({ domain => 'cheap.example', asked_by => 'ann@example.com' });
    like "@l", qr/a dry run -- nothing bought/, 'domains.buy without confirm: a dry run';
    like exception(sub { $dm->request_buy({ domain => 'cheap.example', confirm => 'cheap.example', cost => '9.73', asked_at => time - 3600, asked_by => 'ann@example.com' }) }), qr/asked for 60 minutes ago: a purchase is made only within 15 minutes/, 'a stale request: refused';
    like exception(sub { $dm->request_buy({ domain => 'cheap.example', confirm => 'cheap.example', cost => '9.73', asked_at => time, asked_by => 'ann@example.com' }) }), qr/the order names no quote/, 'an order without a quote (an older asker): refused';
    @l = $dm->request_buy({ domain => 'cheap.example', confirm => 'cheap.example', cost => '9.73', quote => $cq, asked_at => time, asked_by => 'ann@example.com' });
    like "@l", qr/bought already/, 'a fresh one: the guard (bought already: no second order)';
    my ($kind) = grep { $_ eq 'domains.buy' } keys %{ { $dm->admin_requests } };
    is $kind, 'domains.buy', 'the request kind is declared';
    close $oh; close $eh;
    $pg->{stop}->();
}

done_testing;
