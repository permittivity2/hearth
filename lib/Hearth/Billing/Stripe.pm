package Hearth::Billing::Stripe;
use v5.36;
use Hearth;
use Mojo::UserAgent ();
use Mojo::Util ();
use JSON::PP ();

# Stripe's REST API, the one way Hearth talks to it (docs/billing.md "Stripe"): form-encoded requests with the key in the
# Authorization header (never in a URL, never on a command line), JSON answers, an Idempotency-Key on every write that
# names Hearth's own row, so a retried call never makes a second customer or a second Checkout. Two guards live here,
# below every caller:
#
#   the MODE GUARD    the realm's mode (features.billing.mode: test, the default, or live) must be the key's: rk_test_ or
#                     sk_test_ for test, rk_live_ or sk_live_ for live. A mismatch refuses every call -- before anything
#                     leaves the node -- so a test key can never run on a live realm or the reverse. Live is refused
#                     outright unless features.billing.allow_live is true.
#   the MONEY GUARD   Hearth never charges. The writes it may make are listed (WRITES): the catalog (products, prices),
#                     customers, Checkout sessions (a link the person opens and confirms in a browser) and the webhook
#                     endpoint. Anything else -- a charge, a payment intent, paying or creating an invoice, a subscription
#                     made without the person -- dies here, whoever asks.
#
#   my $s = Hearth::Billing::Stripe->new(key => $k, mode => 'test', allow_live => 0, base => 'https://api.stripe.com', ua => $ua);
#   $s->get('/v1/prices', { 'lookup_keys[]' => ['a', 'b'] })  -> the decoded answer; dies "stripe: <words>" on an error
#   $s->post('/v1/customers', { email => ..., metadata => { app => ... } }, idempotency => 'hearth-...')
#   $s->list('/v1/products', { active => 'true' })            -> every object of a list, page after page (at most 50 pages)

use constant BASE => 'https://api.stripe.com';

# the writes Hearth may make (the money guard): the catalog, customers, a Checkout session, the webhook endpoint
use constant WRITES => [
    qr{^/v1/products(?:/[A-Za-z0-9_-]+)?$},
    qr{^/v1/prices(?:/[A-Za-z0-9_-]+)?$},
    qr{^/v1/customers(?:/[A-Za-z0-9_-]+)?$},
    qr{^/v1/checkout/sessions$},
    qr{^/v1/webhook_endpoints$},
];

# which mode a key is: 'test', 'live', or undef for something that is not a Stripe secret or restricted key
sub key_mode ($key) {
    return undef unless defined $key && !ref $key;
    return $1 if $key =~ /^(?:rk|sk)_(test|live)_[A-Za-z0-9]{8,}$/;
    return undef;
}
# a key as it may be shown: its kind and mode only (rk_test_...), never more
sub key_shown ($key) { my ($p) = ($key // '') =~ /^((?:rk|sk)_(?:test|live)_)/; return defined $p ? "$p..." : '(not a Stripe key)' }
# any key-looking string in words from outside (an error message) masked to its prefix
sub mask ($text) { return ($text // '') =~ s/\b((?:rk|sk|pk|whsec|rak)_(?:(?:test|live)_)?)[A-Za-z0-9*]{4,}/$1.../gr }

# the mode guard, as a sentence: undef when the key may be used for the mode, else why not
sub guard_refusal ($key, $mode, $allow_live = 0) {
    $mode //= 'test';
    return "features.billing.mode is '$mode': it is test or live" unless $mode =~ /^(?:test|live)$/;
    my $km = key_mode($key);
    return 'the Stripe key is not a Stripe secret or restricted key (rk_test_..., rk_live_...)' unless $km;
    return "the Stripe key is a $km key and the realm's billing mode is $mode: every call is refused until the two agree (features.billing.mode, sudo hearth billing key)" if $km ne $mode;
    return 'live mode is refused unless features.billing.allow_live is true (docs/billing.md "Going live")' if $mode eq 'live' && !$allow_live;
    return undef;
}

sub new ($class, %o) {
    my $self = bless { key => $o{key}, mode => $o{mode} // 'test', allow_live => $o{allow_live} ? 1 : 0, base => $o{base} // BASE,
                       version => $o{version}, timeout => $o{timeout} // 20, ua => $o{ua}, log => $o{log} }, $class;
    if (my $why = guard_refusal($self->{key}, $self->{mode}, $self->{allow_live})) { die "billing: $why\n" }
    $self->{ua} //= Mojo::UserAgent->new(connect_timeout => 10, request_timeout => $self->{timeout}, inactivity_timeout => $self->{timeout}, max_redirects => 0);
    return $self;
}
sub mode ($self) { $self->{mode} }
sub ua ($self) { $self->{ua} }
# what every call carries: the key in the header, Stripe's version when the realm pins one, who is calling
sub headers ($self) {
    return { Authorization => "Bearer $self->{key}", 'User-Agent' => "hearthd/$Hearth::VERSION", ($self->{version} ? ('Stripe-Version' => $self->{version}) : ()) };
}

# Stripe's form encoding: a hash as name[key], a list as name[0], name[1]; a list under a name ending in [] repeated
sub form_pairs ($h, $prefix = undef) {
    my @p;
    for my $k (sort keys %$h) {
        my $v = $h->{$k};
        my $name = defined $prefix ? "${prefix}[$k]" : $k;
        next unless defined $v;
        if (ref $v eq 'HASH') { push @p, form_pairs($v, $name) }
        elsif (ref $v eq 'ARRAY' && $name =~ /\[\]$/) { push @p, map { [ $name, $_ ] } @$v }
        elsif (ref $v eq 'ARRAY') { my $i = 0; for my $x (@$v) { push @p, ref $x eq 'HASH' ? form_pairs($x, "${name}[$i]") : [ "${name}[$i]", $x ]; $i++ } }
        elsif (JSON::PP::is_bool($v) || ref $v eq 'SCALAR') { push @p, [ $name, ((ref $v eq 'SCALAR' ? $$v : $v) ? 'true' : 'false') ] }
        else { push @p, [ $name, "$v" ] }
    }
    return @p;
}
sub form_string ($h) { return join '&', map { Mojo::Util::url_escape($_->[0], '^A-Za-z0-9\-._~') . '=' . Mojo::Util::url_escape($_->[1], '^A-Za-z0-9\-._~') } form_pairs($h) }

sub get ($self, $path, $q = {}) {
    die "billing: not a Stripe API path: $path\n" unless $path =~ m{^/v1/[A-Za-z0-9_/.-]+$};
    my $qs = form_string($q);
    return $self->_call('GET', $path . (length $qs ? "?$qs" : ''), undef);
}
sub post ($self, $path, $form = {}, %o) {
    die "billing: not a Stripe API path: $path\n" unless $path =~ m{^/v1/[A-Za-z0-9_/.-]+$};
    # the money guard: only the writes in WRITES, whoever asks
    die "billing: the money guard refuses POST $path: Hearth never charges, pays or bills by itself; a purchase is a Checkout link the person confirms in a browser\n"
        unless grep { $path =~ $_ } @{ +WRITES };
    return $self->_call('POST', $path, form_string($form), $o{idempotency});
}

# every object of a list, page after page (starting_after), at most $max pages of 100
sub list ($self, $path, $q = {}, $max = 50) {
    my (@all, $after);
    for (1 .. $max) {
        my $r = $self->get($path, { limit => 100, %$q, (defined $after ? (starting_after => $after) : ()) });
        my $d = ref $r->{data} eq 'ARRAY' ? $r->{data} : [];
        push @all, @$d;
        last unless $r->{has_more} && @$d;
        $after = $d->[-1]{id};
    }
    return @all;
}

sub _call ($self, $method, $path_q, $body, $idem = undef) {
    my $h = $self->headers;
    $h->{'Idempotency-Key'} = $idem if defined $idem;
    my $url = $self->{base} . $path_q;
    my $tx = $method eq 'GET' ? $self->{ua}->get($url => $h)
           : $self->{ua}->post($url => { %$h, 'Content-Type' => 'application/x-www-form-urlencoded' } => $body // '');
    my $code = $tx->res->code // 0;
    my $json = eval { $tx->res->json };
    if (!$code) { my $e = $tx->error; die 'billing: Stripe could not be reached: ' . mask($e && $e->{message} ? $e->{message} : 'no answer') . "\n" }
    if ($code >= 400 || ref $json ne 'HASH') {
        my $e = ref $json eq 'HASH' && ref $json->{error} eq 'HASH' ? $json->{error} : {};
        my $words = mask($e->{message} // ('HTTP ' . $code));
        # a restricted key without the permission: say which call wants which permission (Dashboard > Developers > API keys)
        if ($code == 403 || (($e->{message} // '') =~ /does not have the required permissions/i)) {
            die "billing: the Stripe key may not $method " . ($path_q =~ s/\?.*//r) . ' -- give the restricted key that permission (Dashboard > Developers > API keys): ' . $words . "\n";
        }
        my $kind = join '/', grep { defined && length } $e->{type}, $e->{code};
        die "billing: Stripe answered $code" . (length $kind ? " ($kind)" : '') . ": $words\n";
    }
    return $json;
}
1;
