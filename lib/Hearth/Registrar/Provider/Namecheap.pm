package Hearth::Registrar::Provider::Namecheap;
use v5.36;
use parent 'Hearth::Registrar::Provider';
use HTTP::Tiny;
use XML::LibXML;
use JSON::PP ();
use Hearth;
use Hearth::Util qw(bool read_secret valid_hostname valid_ipv4);

# Namecheap's XML API: one HTTPS POST per command, the answer an <ApiResponse>
# with Status OK|ERROR. Credentials: the account login (ApiUser/UserName), the
# API key (read from api_key_file at call time) and the whitelisted ClientIp.
# https://www.namecheap.com/support/api/  -- API access must be enabled on the
# account and the calling IP whitelisted there.
#
# provider config (features.registrar.providers.<name>):
#   type: namecheap
#   api_user: <login>                 # UserName defaults to the same
#   api_key_file: /etc/hearth/secrets/registrar-<name>.key   # root, 0600
#   client_ip: 203.0.113.5            # the whitelisted IPv4
#   sandbox: false                    # true -> api.sandbox.namecheap.com
#   endpoint: https://...             # optional override (tests)

use constant {
    PROD    => 'https://api.namecheap.com/xml.response',
    SANDBOX => 'https://api.sandbox.namecheap.com/xml.response',
};

my %ROLE  = (registrant => 'Registrant', admin => 'Admin', tech => 'Tech', billing => 'AuxBilling');
my @ROLES = qw(registrant admin tech billing);
# neutral field name -> Namecheap field
my @FIELDS = (
    [ organization => 'OrganizationName' ], [ first_name => 'FirstName' ], [ last_name => 'LastName' ],
    [ job_title => 'JobTitle' ], [ address1 => 'Address1' ], [ address2 => 'Address2' ], [ city => 'City' ],
    [ state => 'StateProvince' ], [ state_choice => 'StateProvinceChoice' ], [ postal_code => 'PostalCode' ],
    [ country => 'Country' ], [ phone => 'Phone' ], [ phone_ext => 'PhoneExt' ], [ fax => 'Fax' ],
    [ email => 'EmailAddress' ],
);
my @REQUIRED = qw(first_name last_name address1 city state postal_code country phone email);

sub type { 'namecheap' }

sub validate_cfg ($class, $name, $cfg) {
    my @p;
    for my $k (qw(api_user api_key_file client_ip)) {
        push @p, "provider '$name': $k is missing" unless defined $cfg->{$k} && length $cfg->{$k} && !ref $cfg->{$k};
    }
    push @p, "provider '$name': client_ip must be the whitelisted IPv4 address (got '$cfg->{client_ip}')"
        if defined $cfg->{client_ip} && !valid_ipv4($cfg->{client_ip});
    push @p, Hearth::Registrar::Provider::key_file_problems($name, $cfg->{api_key_file}) if defined $cfg->{api_key_file} && !ref $cfg->{api_key_file};
    push @p, "provider '$name': endpoint must be an https URL"
        if defined $cfg->{endpoint} && $cfg->{endpoint} !~ m{^https?://};
    return @p;
}

# `hearth registrar provider add <name> --type namecheap --user <login> --client-ip <ipv4> [--sandbox] [--username <u>]`
sub add_spec ($class) {
    return { secret_lines => 1, secret_what => 'API key', refuse => [qw(state-file)], cfg => sub ($o) {
        die "usage: hearth registrar provider add: --user <login> is required for type namecheap\n" unless defined $o->{user} && length $o->{user};
        die "usage: hearth registrar provider add: --client-ip must be the IPv4 address the registrar has whitelisted\n" unless valid_ipv4($o->{'client-ip'} // '');
        my %c = (api_user => $o->{user}, client_ip => $o->{'client-ip'});
        $c{username} = $o->{username} if defined $o->{username} && length $o->{username};
        $c{sandbox}  = JSON::PP::true if $o->{sandbox};
        return (\%c, "namecheap, user $o->{user}, client IP $o->{'client-ip'}" . ($o->{sandbox} ? ', sandbox' : ''));
    } };
}

sub endpoint ($self) { return $self->{cfg}{endpoint} // (bool($self->{cfg}{sandbox}) ? SANDBOX : PROD) }

sub http ($self) {
    return $self->{http} //= do {
        my $ua = HTTP::Tiny->new(agent => "hearth/$Hearth::VERSION", timeout => 30, verify_SSL => 1);
        sub ($url, $form) { $ua->post_form($url, $form) };
    };
}

sub api_key ($self) { return $self->{key} //= read_secret($self->{cfg}{api_key_file}) }

# One API command; returns the <CommandResponse> element. Dies on HTTP or API
# errors with the provider name, never with the key.
sub call ($self, $command, %p) {
    my $c = $self->{cfg};
    my %form = (
        ApiUser => $c->{api_user}, UserName => $c->{username} // $c->{api_user},
        ApiKey  => $self->api_key, ClientIp => $c->{client_ip}, Command => $command, %p,
    );
    my $res = $self->http->($self->endpoint, \%form);
    die sprintf("namecheap (%s): HTTP %s %s%s\n", $self->{name}, $res->{status} // '?', $res->{reason} // '',
        ($res->{status} // 0) == 599 ? ": " . ($res->{content} // '') =~ s/\s+$//r : '') unless $res->{success};
    my $doc = eval { XML::LibXML->load_xml(string => $res->{content}, no_network => 1, load_ext_dtd => 0, expand_entities => 0) }
        or die "namecheap ($self->{name}): unreadable response to $command: " . ($@ =~ s/\s+$//r) . "\n";
    my $root = $doc->documentElement;
    die "namecheap ($self->{name}): unexpected response to $command (<" . $root->localname . ">)\n"
        unless $root->localname eq 'ApiResponse';
    if (($root->getAttribute('Status') // '') ne 'OK') {
        my @err = map { ($_->getAttribute('Number') // '?') . ' ' . ($_->textContent =~ s/\s+/ /gr) } _kids(_kid($root, 'Errors'), 'Error');
        die "namecheap ($self->{name}): $command failed: " . (join('; ', @err) || 'no reason given') . "\n";
    }
    return _kid($root, 'CommandResponse') // die "namecheap ($self->{name}): no CommandResponse to $command\n";
}

# ---- the interface -----------------------------------------------------------

sub verify ($self) {
    my $cr = $self->call('namecheap.domains.getList', PageSize => 10, Page => 1);
    my $pg = _kid($cr, 'Paging');
    return { ok => 1, domains => ($pg ? _text($pg, 'TotalItems') // 0 : 0) + 0 };
}

sub domains ($self) {
    my @d;
    my $page = 1;
    while (1) {
        my $cr = $self->call('namecheap.domains.getList', PageSize => 100, Page => $page, SortBy => 'NAME');
        my $r = _kid($cr, 'DomainGetListResult') or last;
        my @here = map { {
            name => lc($_->getAttribute('Name') // ''), provider => $self->{name},
            created => _date($_->getAttribute('Created')), expires => _date($_->getAttribute('Expires')),
            expired => _tf($_->getAttribute('IsExpired')), locked => _tf($_->getAttribute('IsLocked')),
            auto_renew => _tf($_->getAttribute('AutoRenew')), whois_guard => $_->getAttribute('WhoisGuard'),
            our_dns => _tf($_->getAttribute('IsOurDNS')), premium => _tf($_->getAttribute('IsPremium')),
        } } _kids($r, 'Domain');
        push @d, @here;
        my $pg = _kid($cr, 'Paging');
        my $total = $pg ? (_text($pg, 'TotalItems') // 0) : 0;
        my $size  = $pg ? (_text($pg, 'PageSize') // 100) : 100;
        last if !@here || $page * $size >= $total;
        $page++;
    }
    return @d;
}

sub info ($self, $domain) {
    _check_domain($domain);
    my $cr = $self->call('namecheap.domains.getInfo', DomainName => $domain);
    my $r = _kid($cr, 'DomainGetInfoResult') or die "namecheap ($self->{name}): no DomainGetInfoResult for $domain\n";
    my ($dd, $dns, $wg, $mr) = map { _kid($r, $_) } qw(DomainDetails DnsDetails Whoisguard Modificationrights);
    return {
        name => lc($r->getAttribute('DomainName') // $domain), provider => $self->{name},
        status => $r->getAttribute('Status'), owner => $r->getAttribute('OwnerName'),
        is_owner => _tf($r->getAttribute('IsOwner')), premium => _tf($r->getAttribute('IsPremium')),
        created => $dd ? _date(_text($dd, 'CreatedDate')) : undef, expires => $dd ? _date(_text($dd, 'ExpiredDate')) : undef,
        years => $dd ? _text($dd, 'NumYears') : undef,
        whois_guard => $wg ? _tf($wg->getAttribute('Enabled')) : undef,
        can_modify  => $mr ? _tf($mr->getAttribute('All')) : undef,
        dns => {
            provider_type => $dns ? $dns->getAttribute('ProviderType') : undef,
            our_dns => $dns ? _tf($dns->getAttribute('IsUsingOurDNS')) : undef,
            host_count => $dns ? $dns->getAttribute('HostCount') : undef,
            email_type => $dns ? $dns->getAttribute('EmailType') : undef,
            nameservers => [ $dns ? map { lc $_->textContent } _kids($dns, 'Nameserver') : () ],
        },
    };
}

sub nameservers ($self, $domain) {
    my ($sld, $tld) = _split(_check_domain($domain));
    my $cr = $self->call('namecheap.domains.dns.getList', SLD => $sld, TLD => $tld);
    my $r = _kid($cr, 'DomainDNSGetListResult') or die "namecheap ($self->{name}): no DomainDNSGetListResult for $domain\n";
    return {
        domain => $domain, our_dns => _tf($r->getAttribute('IsUsingOurDNS')),
        premium_dns => _tf($r->getAttribute('IsPremiumDNS')), free_dns => _tf($r->getAttribute('IsUsingFreeDNS')),
        nameservers => [ map { lc $_->textContent } _kids($r, 'Nameserver') ],
    };
}

sub set_nameservers ($self, $domain, @ns) {
    my ($sld, $tld) = _split(_check_domain($domain));
    die "registrar: at least two nameservers are needed\n" unless @ns >= 2;
    die "registrar: '$_' is not a host name\n" for grep { !valid_hostname($_) } @ns;
    my $cr = $self->call('namecheap.domains.dns.setCustom', SLD => $sld, TLD => $tld, Nameservers => join(',', @ns));
    my $r = _kid($cr, 'DomainDNSSetCustomResult');
    die "namecheap ($self->{name}): nameservers for $domain were not updated\n" unless $r && _tf($r->getAttribute('Updated'));
    return 1;
}

sub set_default_nameservers ($self, $domain) {
    my ($sld, $tld) = _split(_check_domain($domain));
    my $cr = $self->call('namecheap.domains.dns.setDefault', SLD => $sld, TLD => $tld);
    my $r = _kid($cr, 'DomainDNSSetDefaultResult');
    die "namecheap ($self->{name}): nameservers for $domain were not updated\n" unless $r && _tf($r->getAttribute('Updated'));
    return 1;
}

sub glue ($self, $domain, $host) {
    my ($sld, $tld) = _split(_check_domain($domain));
    _check_glue_host($domain, $host);
    my $cr = $self->call('namecheap.domains.ns.getInfo', SLD => $sld, TLD => $tld, Nameserver => $host);
    my $r = _kid($cr, 'DomainNSInfoResult') or die "namecheap ($self->{name}): no DomainNSInfoResult for $host\n";
    my $st = _kid($r, 'NameserverStatuses');
    return {
        domain => $domain, host => lc($r->getAttribute('Nameserver') // $host), ip => $r->getAttribute('IP'),
        statuses => [ $st ? map { $_->textContent } _kids($st, 'Status') : () ],
    };
}

# Create or update: Namecheap takes IPv4 glue only ("Parameter IP is TooLong" for IPv6).
sub glue_set ($self, $domain, $host, $ip) {
    my ($sld, $tld) = _split(_check_domain($domain));
    _check_glue_host($domain, $host);
    die "registrar: '$ip' is not an IPv4 address (Namecheap registers IPv4 glue only)\n" unless valid_ipv4($ip);
    my $cur = eval { $self->glue($domain, $host) };
    my $lookup_err = $@;
    if ($cur) {
        return { action => 'unchanged', host => $host, ip => $ip } if ($cur->{ip} // '') eq $ip;
        my $cr = $self->call('namecheap.domains.ns.update', SLD => $sld, TLD => $tld, Nameserver => $host, OldIP => $cur->{ip}, IP => $ip);
        my $r = _kid($cr, 'DomainNSUpdateResult');
        die "namecheap ($self->{name}): glue record $host was not updated\n" unless $r && _tf($r->getAttribute('IsSuccess'));
        return { action => 'updated', host => $host, ip => $ip, old_ip => $cur->{ip} };
    }
    my $cr = eval { $self->call('namecheap.domains.ns.create', SLD => $sld, TLD => $tld, Nameserver => $host, IP => $ip) };
    die "namecheap ($self->{name}): could not read glue record $host (" . ($lookup_err =~ s/\s+$//r) . ") and could not create it (" . ($@ =~ s/\s+$//r) . ")\n"
        unless $cr;
    my $r = _kid($cr, 'DomainNSCreateResult');
    die "namecheap ($self->{name}): glue record $host was not created\n" unless $r && _tf($r->getAttribute('IsSuccess'));
    return { action => 'created', host => $host, ip => $ip };
}

sub glue_delete ($self, $domain, $host) {
    my ($sld, $tld) = _split(_check_domain($domain));
    _check_glue_host($domain, $host);
    my $cr = $self->call('namecheap.domains.ns.delete', SLD => $sld, TLD => $tld, Nameserver => $host);
    my $r = _kid($cr, 'DomainNSDeleteResult');
    die "namecheap ($self->{name}): glue record $host was not deleted\n" unless $r && _tf($r->getAttribute('IsSuccess'));
    return 1;
}

sub contacts ($self, $domain) {
    _check_domain($domain);
    my $cr = $self->call('namecheap.domains.getContacts', DomainName => $domain);
    my $r = _kid($cr, 'DomainContactsResult') or die "namecheap ($self->{name}): no DomainContactsResult for $domain\n";
    my %out;
    for my $role (@ROLES) {
        my $node = _kid($r, $ROLE{$role}) or next;
        my %c;
        for my $f (@FIELDS) {
            my ($ours, $theirs) = @$f;
            my $v = _text($node, $theirs);
            $c{$ours} = $v if defined $v && length $v;
        }
        $out{$role} = \%c;
    }
    return \%out;
}

# All four roles are required by the API; every role needs the required fields.
sub set_contacts ($self, $domain, $contacts) {
    _check_domain($domain);
    die "registrar: contacts must be a mapping of registrant/admin/tech/billing\n" unless ref $contacts eq 'HASH';
    my (%form, @missing);
    for my $role (@ROLES) {
        my $c = $contacts->{$role};
        if (ref $c ne 'HASH') { push @missing, "$role (whole contact)"; next }
        push @missing, map { "$role.$_" } grep { !defined $c->{$_} || !length $c->{$_} } @REQUIRED;
        for my $f (@FIELDS) {
            my ($ours, $theirs) = @$f;
            next unless defined $c->{$ours} && length $c->{$ours};
            $form{ $ROLE{$role} . $theirs } = $c->{$ours};
        }
        my @unknown = grep { my $k = $_; !grep { $_->[0] eq $k } @FIELDS } sort keys %$c;
        die "registrar: unknown contact field(s) for $role: @unknown (known: " . join(', ', map { $_->[0] } @FIELDS) . ")\n" if @unknown;
    }
    die "registrar: contacts are missing required fields: " . join(', ', @missing) . "\n" if @missing;
    my $cr = $self->call('namecheap.domains.setContacts', DomainName => $domain, %form);
    my $r = _kid($cr, 'DomainSetContactResult');
    die "namecheap ($self->{name}): contacts for $domain were not updated\n" unless $r && _tf($r->getAttribute('IsSuccess'));
    return 1;
}

sub check_available ($self, @names) {
    die "registrar: '$_' is not a domain name\n" for grep { !valid_hostname($_) } @names;
    my $cr = $self->call('namecheap.domains.check', DomainList => join(',', @names));
    return map { {
        domain => lc($_->getAttribute('Domain') // ''), available => _tf($_->getAttribute('Available')),
        premium => _tf($_->getAttribute('IsPremiumName')), price => $_->getAttribute('PremiumRegistrationPrice'),
        error => (($_->getAttribute('ErrorNo') // '0') ne '0' ? join(' ', grep { defined && length } $_->getAttribute('ErrorNo'), $_->getAttribute('Description')) : undef),
    } } _kids($cr, 'DomainCheckResult');
}

# ---- helpers ------------------------------------------------------------------

sub _check_domain ($d) { die "registrar: '" . ($d // '') . "' is not a domain name\n" unless valid_hostname($d); return $d }
sub _check_glue_host ($domain, $host) {
    die "registrar: '" . ($host // '') . "' is not a host name\n" unless valid_hostname($host);
    die "registrar: a glue record must be a host under the domain ($host is not under $domain)\n" unless $host =~ /\.\Q$domain\E$/;
    return $host;
}
# Namecheap wants SLD and TLD apart: example.co.uk -> example + co.uk
sub _split ($domain) { return split /\./, $domain, 2 }

sub _kid ($node, $name) {
    return undef unless $node;
    for my $c ($node->childNodes) { return $c if $c->nodeType == 1 && $c->localname eq $name }
    return undef;
}
sub _kids ($node, $name) { return () unless $node; return grep { $_->nodeType == 1 && $_->localname eq $name } $node->childNodes }
sub _text ($node, $name) { my $k = _kid($node, $name); return $k ? $k->textContent =~ s/^\s+|\s+$//gr : undef }
sub _tf ($v) { return defined $v ? (lc($v) eq 'true' ? 1 : 0) : undef }
# Namecheap dates come as MM/DD/YYYY; keep ISO.
sub _date ($v) { return undef unless defined $v; return $v =~ m{^(\d{1,2})/(\d{1,2})/(\d{4})} ? sprintf('%04d-%02d-%02d', $3, $1, $2) : $v }

1;
