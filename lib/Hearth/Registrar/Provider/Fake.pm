package Hearth::Registrar::Provider::Fake;
use v5.36;
use parent 'Hearth::Registrar::Provider';
use JSON::PP ();
use POSIX ();
use Hearth::Util qw(slurp spew_atomic valid_hostname);

# The test driver: a registrar account whose domains live in a JSON file, so the domains checker, the API and the
# admin page can be proven on a sandbox with no registrar at all. Never chosen unless the config says `type: fake`.
#
# provider config (features.registrar.providers.<name>):
#   type: fake
#   state_file: /var/lib/hearth/registrar-fake.json
#
# The file: { "domains": { "example.org": { "expires": "2027-01-02", "status": "Ok", "locked": true, "auto_renew": false,
#   "whois_guard": true, "is_owner": true, "nameservers": ["ns1.example.com", "ns2.example.com"], "fail": "words" } },
#   "writes": [ { "at": <epoch>, "call": "set_nameservers", "domain": "...", "args": [...] } ] }
# A domain with `fail` makes every call about it die with those words (an API error); a write changes the file and is
# appended to `writes`, so a test sees exactly what would have been sent to a real registrar.
#
# Availability and purchases (hearth domains buy against no registrar at all): "available": { "new.example": { "price":
# "9.73", "premium": false } } -- a name listed there is available at that price, any other is taken; buy() records the
# order under "orders" keyed by its Idempotency-Key (the same key again answers the first order, as a registrar replays it)
# and puts the domain into "domains"; a dry run records nothing.

sub type { 'fake' }

sub validate_cfg ($class, $name, $cfg) {
    return ("provider '$name': state_file is missing (type fake keeps its domains in a JSON file)") unless defined $cfg->{state_file} && length $cfg->{state_file} && !ref $cfg->{state_file};
    return ();
}

# where an added account's state file may be: a JSON file right under /var/lib/hearth (root writes it at the account's
# first write, so an account added through a request of the queue -- registrar-add -- never names another file;
# Hearth::API::Admin::registrar_add refuses the same before it queues anything)
use constant STATE_FILE_RE => qr{^/var/lib/hearth/[A-Za-z0-9._-]+\.json$};
sub state_file_ok ($class, $f) { return defined $f && !ref $f && $f =~ STATE_FILE_RE ? 1 : 0 }

# `hearth registrar provider add <name> --type fake --state-file <path>`: no key at all
sub add_spec ($class) {
    return { secret_lines => 0, secret_what => '', refuse => [qw(user client-ip sandbox username key-file)], cfg => sub ($o) {
        die "usage: hearth registrar provider add: --state-file <path> is required for type fake\n" unless defined $o->{'state-file'} && length $o->{'state-file'};
        die "usage: hearth registrar provider add: --state-file must be a JSON file right under /var/lib/hearth/ (e.g. /var/lib/hearth/registrar-fake.json)\n" unless $class->state_file_ok($o->{'state-file'});
        return ({ state_file => $o->{'state-file'} }, "fake, state in $o->{'state-file'}");
    } };
}

sub file ($self) { return $self->{cfg}{state_file} }
sub load ($self) {
    my $f = $self->file;
    return { domains => {}, writes => [] } unless -e $f;
    my $s = eval { JSON::PP->new->decode(slurp($f)) } or die "fake registrar ($self->{name}): cannot read $f: " . ($@ =~ s/\s+$//r) . "\n";
    $s->{domains} = {} unless ref $s->{domains} eq 'HASH';
    $s->{writes}  = [] unless ref $s->{writes} eq 'ARRAY';
    $s->{available} = {} unless ref $s->{available} eq 'HASH';
    $s->{orders} = {} unless ref $s->{orders} eq 'HASH';
    return $s;
}
sub save ($self, $s) { spew_atomic($self->file, JSON::PP->new->canonical->pretty->encode($s), 0640); return 1 }

sub _d ($self, $s, $domain) {
    die "registrar: '" . ($domain // '') . "' is not a domain name\n" unless valid_hostname($domain // '');
    my $d = $s->{domains}{ lc $domain } or die "fake registrar ($self->{name}): $domain is not in this account\n";
    die "fake registrar ($self->{name}): $d->{fail}\n" if defined $d->{fail} && length $d->{fail};
    return $d;
}
sub _tf ($v) { return defined $v ? ($v ? 1 : 0) : undef }

sub verify ($self) { my $s = $self->load; return { ok => 1, domains => scalar keys %{ $s->{domains} } } }

sub domains ($self) {
    my $s = $self->load;
    return map { my $d = $s->{domains}{$_}; +{
        name => $_, provider => $self->{name}, created => $d->{created}, expires => $d->{expires},
        expired => _tf($d->{expired}) // 0, locked => _tf($d->{locked}), auto_renew => _tf($d->{auto_renew}),
        whois_guard => ($d->{whois_guard} ? 'ENABLED' : 'NOTPRESENT'), our_dns => (@{ $d->{nameservers} // [] } ? 0 : 1), premium => 0,
    } } sort keys %{ $s->{domains} };
}

sub info ($self, $domain) {
    my $s = $self->load;
    my $d = $self->_d($s, $domain);
    my @ns = @{ $d->{nameservers} // [] };
    return {
        name => lc $domain, provider => $self->{name}, status => $d->{status} // 'Ok', owner => 'fake', is_owner => _tf($d->{is_owner} // 1),
        premium => 0, created => $d->{created}, expires => $d->{expires}, years => 1, whois_guard => _tf($d->{whois_guard}), can_modify => 1,
        dns => { provider_type => (@ns ? 'CUSTOM' : 'FREE'), our_dns => (@ns ? 0 : 1), host_count => 0, email_type => '', nameservers => [ map { lc } @ns ] },
    };
}

sub nameservers ($self, $domain) {
    my $i = $self->info($domain);
    return { domain => lc $domain, our_dns => $i->{dns}{our_dns}, premium_dns => 0, free_dns => $i->{dns}{our_dns}, nameservers => $i->{dns}{nameservers} };
}

sub _write ($self, $call, $domain, @args) {
    my $s = $self->load;
    my $d = $self->_d($s, $domain);
    push @{ $s->{writes} }, { at => time, call => $call, domain => lc $domain, args => [ @args ] };
    return ($s, $d);
}
sub set_nameservers ($self, $domain, @ns) {
    die "registrar: at least two nameservers are needed\n" unless @ns >= 2;
    die "registrar: '$_' is not a host name\n" for grep { !valid_hostname($_) } @ns;
    my ($s, $d) = $self->_write('set_nameservers', $domain, @ns);
    $d->{nameservers} = [ map { lc } @ns ];
    return $self->save($s);
}
sub set_default_nameservers ($self, $domain) {
    my ($s, $d) = $self->_write('set_default_nameservers', $domain);
    $d->{nameservers} = [];
    return $self->save($s);
}

sub check_available ($self, @names) {
    die "registrar: '$_' is not a domain name\n" for grep { !valid_hostname($_) } @names;
    my $s = $self->load;
    return map { my $n = lc $_; my $a = $s->{available}{$n};
        my $cents = ref $a eq 'HASH' && defined $a->{price} && $a->{price} =~ /^(\d+)(?:\.(\d\d))?$/ ? $1 * 100 + ($2 // 0) : undef;
        +{ domain => $n, available => ((ref $a eq 'HASH' && !$s->{domains}{$n}) ? 1 : 0), premium => (ref $a eq 'HASH' && $a->{premium} ? 1 : 0),
           price => (ref $a eq 'HASH' ? $a->{price} : undef), price_cents => $cents, error => undef } } @names;
}

sub buy ($self, $domain, %o) {
    die "registrar: '" . ($domain // '') . "' is not a domain name\n" unless valid_hostname($domain // '');
    my $d = lc $domain;
    my $s = $self->load;
    if (!$o{dry_run} && defined $o{idem_key} && (my $old = $s->{orders}{ $o{idem_key} })) {     # the registrar's replay of a key
        die "fake registrar ($self->{name}): IDEMPOTENCY_KEY_MISMATCH: the key was used for another order\n" if $old->{domain} ne $d || $old->{cost_cents} != $o{cost_cents};
        return { %$old, replayed => 1 };
    }
    my $a = $s->{available}{$d};
    die "fake registrar ($self->{name}): $d is not available\n" unless ref $a eq 'HASH' && !$s->{domains}{$d};
    die "fake registrar ($self->{name}): $d is a premium name\n" if $a->{premium};
    my ($cents) = ($a->{price} // '') =~ /^(\d+)(?:\.(\d\d))?$/ ? ($1 * 100 + ($2 // 0)) : (undef);
    die "fake registrar ($self->{name}): COST_MISMATCH: $d costs " . ($a->{price} // '?') . "\n" unless defined $cents && $cents == ($o{cost_cents} // -1);
    return { domain => $d, dry_run => 1, order_id => undef, cost_cents => $cents, balance => undef, request_id => 'fake-dry' } if $o{dry_run};
    die "fake registrar ($self->{name}): a real order needs an Idempotency-Key\n" unless defined $o{idem_key} && length $o{idem_key};
    my $n = 1 + keys %{ $s->{orders} };
    my $order = { domain => $d, dry_run => 0, order_id => "fake-$n", cost_cents => $cents, balance => undef, request_id => "fake-req-$n", idem_key => $o{idem_key} };
    $s->{orders}{ $o{idem_key} } = $order;
    $s->{domains}{$d} = { expires => sprintf('%04d-%s', (gmtime)[5] + 1901, POSIX::strftime('%m-%d', gmtime)), status => 'Ok', locked => JSON::PP::true, auto_renew => JSON::PP::false, nameservers => [] };
    push @{ $s->{writes} }, { at => time, call => 'buy', domain => $d, args => [ $cents, $o{idem_key} ] };
    $self->save($s);
    return { %$order };
}

1;
