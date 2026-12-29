package Hearth::Registrar::Provider::Fake;
use v5.36;
use parent 'Hearth::Registrar::Provider';
use JSON::PP ();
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

sub type { 'fake' }

sub validate_cfg ($class, $name, $cfg) {
    return ("provider '$name': state_file is missing (type fake keeps its domains in a JSON file)") unless defined $cfg->{state_file} && length $cfg->{state_file} && !ref $cfg->{state_file};
    return ();
}

sub file ($self) { return $self->{cfg}{state_file} }
sub load ($self) {
    my $f = $self->file;
    return { domains => {}, writes => [] } unless -e $f;
    my $s = eval { JSON::PP->new->decode(slurp($f)) } or die "fake registrar ($self->{name}): cannot read $f: " . ($@ =~ s/\s+$//r) . "\n";
    $s->{domains} = {} unless ref $s->{domains} eq 'HASH';
    $s->{writes}  = [] unless ref $s->{writes} eq 'ARRAY';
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

1;
