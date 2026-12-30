package Hearth::Registrar::Provider::Porkbun;
use v5.36;
use parent 'Hearth::Registrar::Provider';
use HTTP::Tiny;
use JSON::PP ();
use POSIX ();
use Hearth;
use Hearth::Util qw(read_secret valid_hostname valid_ipv4);

# Porkbun's JSON API (v3): one HTTPS POST per call to <endpoint>/<path>, the credentials (apikey, secretapikey) in the
# JSON body -- never in a URL, never in a log line. Every answer carries `status` SUCCESS|ERROR; an error has a stable
# `code`, a `message` and often `next_action.retryable`; every answer has a `requestId`.
#
# provider config (features.registrar.providers.<name>):
#   type: porkbun
#   api_key_file: /etc/hearth/secrets/registrar-<name>.key   # root, 0600: TWO lines, the API key then the secret key
#   endpoint: https://...                                     # optional override (tests)
#   default_nameservers: [a.example, b.example]               # optional: the registrar's own DNS (set_default_nameservers)
#
# No client IP and no sandbox: the key's IP allowlist, its scopes (read, domains, purchase, ...), its domain allowlist and
# its spend limit live at the registrar (porkbun.com/account/api). The realm's calls leave from the edges' public addresses.
#
# Idempotency: every WRITE carries `Idempotency-Key: <uuid>`, made once per logical operation and reused across that
# operation's retries (no answer, a 5xx, a 429, IDEMPOTENCY_KEY_IN_USE) -- never for another request: the registrar
# replays the first answer to a key for 24 hours, so a key reused with another body would answer the old operation
# (IDEMPOTENCY_KEY_MISMATCH, a bug here, dies). A caller may pass its own key (idem_key =>) -- `buy` does: the key is in
# the database before the request leaves (Hearth::Domains::Buy), so a re-run after a crash gets the first order back.
# Reads carry no key; a dryRun is a read (it changes nothing at the registrar).
#
# The answers' field names come from the registrar's documentation (v3.161, read 2026-12-29) and are mapped loosely
# (several spellings accepted) until the first live answers replace the fixtures (t/fixtures/porkbun/README).

use constant ENDPOINT => 'https://api.porkbun.com/api/json/v3';
# the registrar's own name servers (documented; set_default_nameservers): overridable by default_nameservers
use constant DEFAULT_NS => qw(curitiba.ns.porkbun.com fortaleza.ns.porkbun.com maceio.ns.porkbun.com salvador.ns.porkbun.com);
use constant { ATTEMPTS => 3, MAX_WAIT => 60, PAGE => 1000, CHECKS_PER_WINDOW => 10, CHECK_WINDOW => 10 };

my @ROLES = qw(registrant admin tech billing);
# neutral field name -> the registrar's (documented, not yet seen live)
my @FIELDS = (
    [ organization => 'organization' ], [ first_name => 'firstName' ], [ last_name => 'lastName' ], [ address1 => 'address1' ],
    [ address2 => 'address2' ], [ city => 'city' ], [ state => 'state' ], [ postal_code => 'zip' ], [ country => 'country' ],
    [ phone => 'phone' ], [ email => 'email' ],
);
my @REQUIRED = qw(first_name last_name address1 city state postal_code country phone email);

sub type { 'porkbun' }

# --- the account's settings -------------------------------------------------------------------------------------------

# the key file holds two lines: the API key (pk1_...) and the secret API key (sk1_...)
sub parse_key ($text) {
    my @l = grep { length } map { s/^\s+|\s+$//gr } split /\r?\n/, ($text // '');
    return undef unless @l == 2;
    return { apikey => $l[0], secretapikey => $l[1] };
}
sub key_problems ($text) {
    my @l = grep { length } map { s/^\s+|\s+$//gr } split /\r?\n/, ($text // '');
    return ('the key file must hold two lines: the API key, then the secret API key') unless @l == 2;
    my @p;
    push @p, 'its first line is not an API key (pk1_...)' unless $l[0] =~ /^pk1_\S+$/;
    push @p, 'its second line is not a secret API key (sk1_...)' unless $l[1] =~ /^sk1_\S+$/;
    return @p;
}

sub validate_cfg ($class, $name, $cfg) {
    my @p;
    for my $k (qw(api_user client_ip sandbox username)) {
        push @p, "provider '$name': $k is not a setting of type porkbun (the key's IP allowlist and scopes live at the registrar)" if exists $cfg->{$k};
    }
    push @p, "provider '$name': api_key_file is missing" unless defined $cfg->{api_key_file} && length $cfg->{api_key_file} && !ref $cfg->{api_key_file};
    if (defined $cfg->{api_key_file} && !ref $cfg->{api_key_file}) {
        my @k = Hearth::Registrar::Provider::key_file_problems($name, $cfg->{api_key_file});
        push @p, @k;
        if (!@k && -r $cfg->{api_key_file}) {
            my $text = eval { read_secret($cfg->{api_key_file}) };
            push @p, map { "provider '$name': api_key_file $cfg->{api_key_file}: $_" } key_problems($text) if defined $text;
        }
    }
    push @p, "provider '$name': endpoint must be an https URL" if defined $cfg->{endpoint} && $cfg->{endpoint} !~ m{^https?://};
    push @p, "provider '$name': default_nameservers must be a list of two or more host names"
        if defined $cfg->{default_nameservers} && (ref $cfg->{default_nameservers} ne 'ARRAY' || @{ $cfg->{default_nameservers} } < 2 || grep { !valid_hostname($_ // '') } @{ $cfg->{default_nameservers} });
    return @p;
}

# `hearth registrar provider add <name> --type porkbun`: no --user, no --client-ip; the two lines on stdin
sub add_spec ($class) {
    return { secret_lines => 2, secret_what => 'API key and secret API key (two lines)', refuse => [qw(user client-ip sandbox username state-file)],
             cfg => sub ($o) { return ({}, 'porkbun') } };
}

sub endpoint ($self) { return ($self->{cfg}{endpoint} // ENDPOINT) =~ s{/+$}{}r }
sub default_nameservers ($self) { my $n = $self->{cfg}{default_nameservers}; return ref $n eq 'ARRAY' && @$n >= 2 ? map { lc } @$n : DEFAULT_NS }

# the HTTP client: sub ($url, { headers => {...}, content => $json }) -> an HTTP::Tiny answer (tests inject their own)
sub http ($self) {
    return $self->{http} //= do {
        my $ua = HTTP::Tiny->new(agent => "hearth/$Hearth::VERSION", timeout => 30, verify_SSL => 1);
        sub ($url, $req) { $ua->request('POST', $url, $req) };
    };
}
sub _sleep ($self, $s) { return $self->{sleep} ? $self->{sleep}->($s) : sleep($s) }
sub _now ($self) { return $self->{clock} ? $self->{clock}->() : time }

sub credentials ($self) {
    return $self->{creds} //= do {
        my $text = read_secret($self->{cfg}{api_key_file});
        my $c = parse_key($text) or die "porkbun ($self->{name}): the key file $self->{cfg}{api_key_file} must hold two lines: the API key, then the secret API key\n";
        $c;
    };
}

# a fresh idempotency key (a version 4 UUID from /dev/urandom)
sub new_key ($class_or_self = undef) {
    open my $fh, '<:raw', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read($fh, my $b, 16) == 16 or die "cannot read /dev/urandom: $!\n";
    close $fh;
    my @b = unpack 'C16', $b;
    $b[6] = ($b[6] & 0x0f) | 0x40;
    $b[8] = ($b[8] & 0x3f) | 0x80;
    return sprintf '%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x', @b;
}

# the last answer's facts, for a caller that must tell "refused" from "no answer" (buy): { request_id, code, definitive,
# idem_key, http_status, attempts } -- definitive is 1 when the registrar answered (success or a stated error), 0 when
# the outcome is unknown (no answer, a 5xx after the retries)
sub last_call ($self) { return $self->{last} // {} }

# one call. %o: write => 1 (an Idempotency-Key is sent: idem_key => or a fresh one, the same on every retry), domain => (for
# the words of an error). Answers the decoded body of a SUCCESS; dies with one line otherwise, never with a secret.
sub call ($self, $path, $params = {}, %o) {
    my $url = $self->endpoint . '/' . ($path =~ s{^/+}{}r);
    my $key = $o{write} ? ($o{idem_key} // $self->new_key) : undef;
    my $body = JSON::PP->new->canonical->encode({ %{ $self->credentials }, %$params });
    my %h = ('Content-Type' => 'application/json', 'Accept' => 'application/json', (defined $key ? ('Idempotency-Key' => $key) : ()));
    my $attempts = $self->{attempts} // ATTEMPTS;
    my ($what, $last_status);
    $self->{last} = { idem_key => $key, definitive => 0, attempts => 0 };
    for my $try (1 .. $attempts) {
        $self->{last}{attempts} = $try;
        my $res = $self->http->($url, { headers => { %h }, content => $body });
        my $st = $res->{status} // 599;
        $last_status = $st;
        $self->{last}{http_status} = $st;
        my $data = eval { JSON::PP->new->decode($res->{content} // '') };
        $data = undef unless ref $data eq 'HASH';
        $self->{last}{request_id} = $data->{requestId} if $data && defined $data->{requestId};
        my $wait = _retry_after($res->{headers}) // 1;
        if ($st == 599) { $what = 'no answer (' . (($res->{content} // '') =~ s/\s+$//r =~ s/\s+/ /gr || 'connection failed') . ')' }
        elsif ($st == 429) { $what = 'too many requests (429)' }
        elsif ($data && uc($data->{status} // '') eq 'SUCCESS') { $self->{last}{definitive} = 1; return $data }
        elsif ($data && ($data->{code} // '') eq 'IDEMPOTENCY_KEY_IN_USE') { $what = 'the same operation is still running at the registrar (IDEMPOTENCY_KEY_IN_USE)' }
        elsif ($data && uc($data->{status} // '') eq 'ERROR') {
            $self->{last}{definitive} = 1;
            $self->{last}{code} = $data->{code};
            die "porkbun ($self->{name}): " . $self->_words($path, $data, $o{domain}) . "\n";
        }
        elsif ($st >= 500) { $what = "HTTP $st " . ($res->{reason} // '') }
        else { $self->{last}{definitive} = 1; die "porkbun ($self->{name}): HTTP $st " . ($res->{reason} // '') . " to $path (an answer that is not the API's)\n" }
        last if $try == $attempts;
        $self->_sleep($wait > MAX_WAIT ? MAX_WAIT : $wait);
    }
    die "porkbun ($self->{name}): $path: $what after $attempts tries"
      . (defined $key ? ' -- the outcome is unknown; running it again is safe within 24 hours only with the same Idempotency-Key' : '') . "\n";
}

sub _retry_after ($h) {
    return undef unless ref $h eq 'HASH';
    my ($k) = grep { lc $_ eq 'retry-after' } keys %$h;
    my $v = defined $k ? $h->{$k} : undef;
    $v = $v->[0] if ref $v eq 'ARRAY';
    return defined $v && $v =~ /^\s*(\d+)\s*$/ ? $1 + 0 : undef;
}

# an error code in words (documented codes; the message as the registrar wrote it for the others)
sub _words ($self, $path, $data, $domain) {
    my $code = $data->{code} // '';
    my $msg = ($data->{message} // '') =~ s/\s+/ /gr =~ s/^\s+|\s+$//gr;
    my $d = $domain // 'the domain';
    my %w = (
        IP_NOT_ALLOWED => 'this address is not on the API key\'s IP allowlist (porkbun.com/account/api: the realm\'s calls leave from the edges\' public addresses)',
        API_ACCESS_DISABLED => "API access is switched off for $d at the registrar (the domain's own \"API access\" switch in the account's domain list)",
        INSUFFICIENT_SCOPE => 'the API key lacks the scope this call needs' . (length $msg ? " ($msg)" : '') . ' -- add it to the key at porkbun.com/account/api',
        DOMAIN_NOT_FOUND => "$d is not in this account",
        INVALID_API_KEY => 'the API key or the secret API key is wrong (the key file\'s two lines)',
        INVALID_CREDENTIALS => 'the API key or the secret API key is wrong (the key file\'s two lines)',
        COST_MISMATCH => "the price sent is not the registrar's price for $d now -- nothing was bought; ask again (hearth domains buy $d) and confirm the new price",
        INSUFFICIENT_FUNDS => "the account's credit does not cover it -- nothing was bought",
        DOMAIN_NOT_AVAILABLE => "$d is not available to register -- nothing was bought",
        PREMIUM_DOMAIN => "$d is a premium name: the API does not register those -- nothing was bought",
        SPEND_LIMIT_EXCEEDED => "the API key's spend limit would be passed -- nothing was bought",
        IDEMPOTENCY_KEY_MISMATCH => "the Idempotency-Key was used before with another body -- a fault in Hearth, not the registrar's: nothing was sent twice (report it)",
        RATE_LIMITED => 'the registrar asks to slow down; try again in a minute',
        VERIFICATION_REQUIRED => 'the registrar account\'s phone number and email address must be verified before it can buy anything: verify both at porkbun.com/account, then ask again -- nothing was bought',
        TLD_NOT_API_REGISTERABLE => ($domain && $domain =~ /\.([^.]+)$/ ? ".$1" : 'this TLD') . ' can only be registered on the registrar\'s website, not through its API -- nothing was bought',
        INVALID_INPUT => 'the registrar refused what was sent' . (length $msg ? " ($msg)" : '') . ' -- a fault in Hearth\'s request, nothing was changed',
    );
    my $s = $w{$code} // ((length $code ? "$code: " : '') . (length $msg ? $msg : 'no reason given'));
    return "$path: $s" . (defined $data->{requestId} ? " (request $data->{requestId})" : '');
}

# --- the interface ----------------------------------------------------------------------------------------------------

sub verify ($self) {
    my $p = $self->call('ping');
    die "porkbun ($self->{name}): ping: the registrar says the credentials are not valid (the key file's two lines)\n" if exists $p->{credentialsValid} && !_tf($p->{credentialsValid});
    my @d = $self->domains;
    return { ok => 1, domains => scalar @d, your_ip => $p->{yourIp}, (map { defined $p->{$_} ? ($_ => $p->{$_}) : () } qw(scopes pricing balance)),
             (ref $p->{domains} eq 'ARRAY' ? (key_domains => $p->{domains}) : ()) };
}

sub domains ($self) {
    my (@d, $start);
    $start = 0;
    while (1) {
        my $r = $self->call('domain/listAll', { start => "$start", includeLabels => 'no' });
        my @here = ref $r->{domains} eq 'ARRAY' ? @{ $r->{domains} } : ();
        push @d, map { $self->_listed($_) } grep { ref $_ eq 'HASH' } @here;
        last if @here < PAGE;
        $start += PAGE;
    }
    return @d;
}

sub _listed ($self, $x) {
    my $expires = _date($x->{expireDate} // $x->{expires});
    my $status = $x->{status};
    return {
        name => lc($x->{domain} // ''), provider => $self->{name}, created => _date($x->{createDate} // $x->{created}), expires => $expires,
        expired => ((defined $status && $status =~ /expired/i) || (defined $expires && $expires lt _today()) ? 1 : 0),
        locked => _tf($x->{securityLock}), auto_renew => _tf($x->{autoRenew}), whois_guard => (_tf($x->{whoisPrivacy}) ? 'ENABLED' : 'NOTPRESENT'),
        our_dns => undef, premium => 0, status => $status,
    };
}

sub info ($self, $domain) {
    _check_domain($domain);
    return $self->{info_memo}{$domain} if $self->{info_memo} && $self->{info_memo}{$domain};
    my $r = $self->call("domain/get/$domain", {}, domain => $domain);
    my $x = ref $r->{domain} eq 'HASH' ? $r->{domain} : $r;
    my @ns = @{ $self->nameservers($domain)->{nameservers} };
    my %def = map { $_ => 1 } $self->default_nameservers;
    my $ours = (@ns && !grep { !$def{$_} } @ns) ? 1 : 0;
    my $status = $x->{status};
    my $i = {
        name => lc($x->{domain} // $x->{name} // $domain), provider => $self->{name}, status => (defined $status ? ucfirst(lc $status) : undef), owner => undef, is_owner => 1,
        premium => 0, created => _date($x->{createDate} // $x->{created}), expires => _date($x->{expireDate} // $x->{expires}), years => undef,
        whois_guard => _tf($x->{whoisPrivacy}), can_modify => 1, locked => _tf($x->{securityLock}), auto_renew => _tf($x->{autoRenew}),
        dns => { provider_type => ($ours ? 'REGISTRAR' : 'CUSTOM'), our_dns => $ours, host_count => undef, email_type => undef, nameservers => \@ns },
    };
    $self->{info_memo}{$domain} = $i if $self->{info_memo};
    return $i;
}

# the standing: the lock and auto-renew come from info() here (the base class reads them from the list entry)
sub standing ($self, $domain, %o) {
    local $self->{info_memo} = {};
    my $i = $self->info($domain);
    my $l = { %{ ref $o{listed} eq 'HASH' ? $o{listed} : {} } };
    $l->{locked} //= $i->{locked};
    $l->{auto_renew} //= $i->{auto_renew};
    return $self->SUPER::standing($domain, %o, listed => $l);
}

sub nameservers ($self, $domain) {
    _check_domain($domain);
    my $r = $self->call("domain/getNs/$domain", {}, domain => $domain);
    my @ns = map { lc s/\.$//r } grep { defined && !ref } @{ ref $r->{ns} eq 'ARRAY' ? $r->{ns} : [] };
    my %def = map { $_ => 1 } $self->default_nameservers;
    my $ours = (@ns && !grep { !$def{$_} } @ns) ? 1 : 0;
    return { domain => $domain, our_dns => $ours, premium_dns => 0, free_dns => $ours, nameservers => \@ns };
}

# a dry run first (the registrar checks the names, nothing changes), then the write with its own key
sub set_nameservers ($self, $domain, @ns) {
    _check_domain($domain);
    die "registrar: at least two nameservers are needed\n" unless @ns >= 2;
    my @list = map { lc(($_ // '') =~ s/\.$//r) } @ns;
    die "registrar: '$_' is not a host name\n" for grep { !valid_hostname($_) } @list;
    $self->call("domain/updateNs/$domain", { ns => \@list, dryRun => JSON::PP::true }, domain => $domain);
    $self->call("domain/updateNs/$domain", { ns => \@list }, write => 1, domain => $domain, idem_key => $self->{idem_key});
    return 1;
}

sub set_default_nameservers ($self, $domain) { return $self->set_nameservers($domain, $self->default_nameservers) }

# getGlue answers hosts as [ [ "ns1.example.org", { v4 => [...], v6 => [...] } ], ... ] (documented)
sub _glue_hosts ($self, $domain) {
    my $r = $self->call("domain/getGlue/$domain", {}, domain => $domain);
    my %h;
    for my $e (@{ ref $r->{hosts} eq 'ARRAY' ? $r->{hosts} : [] }) {
        my ($host, $ips) = ref $e eq 'ARRAY' ? @$e : ref $e eq 'HASH' ? ($e->{host}, $e) : ();
        next unless defined $host && !ref $host;
        $host = lc($host =~ s/\.$//r);
        $host .= ".$domain" unless $host =~ /\./;
        my @ip = ref $ips eq 'HASH' ? (@{ $ips->{v4} // [] }, @{ $ips->{v6} // [] }) : ref $ips eq 'ARRAY' ? @$ips : ();
        $h{$host} = [ grep { defined && !ref } @ip ];
    }
    return \%h;
}

sub glue ($self, $domain, $host) {
    _check_domain($domain);
    _check_glue_host($domain, $host);
    my $h = $self->_glue_hosts($domain);
    my $ips = $h->{ lc $host } or die "porkbun ($self->{name}): no glue record $host at $domain\n";
    return { domain => $domain, host => lc $host, ip => $ips->[0], ips => [ @$ips ], statuses => [] };
}

sub _sub ($domain, $host) { return lc($host) =~ s/\.\Q$domain\E$//r }

# create or update by what exists (IPv4 or IPv6; the registrar takes a list, Hearth sets one address)
sub glue_set ($self, $domain, $host, $ip) {
    _check_domain($domain);
    _check_glue_host($domain, $host);
    die "registrar: '$ip' is not an IP address\n" unless valid_ipv4($ip) || $ip =~ /^[0-9a-f:]+$/i && $ip =~ /:/;
    my $have = $self->_glue_hosts($domain)->{ lc $host };
    my $sub = _sub($domain, $host);
    if ($have) {
        return { action => 'unchanged', host => lc $host, ip => $ip } if @$have == 1 && $have->[0] eq $ip;
        $self->call("domain/updateGlue/$domain/$sub", { ips => [$ip] }, write => 1, domain => $domain, idem_key => $self->{idem_key});
        return { action => 'updated', host => lc $host, ip => $ip, old_ip => $have->[0] };
    }
    $self->call("domain/createGlue/$domain/$sub", { ips => [$ip] }, write => 1, domain => $domain, idem_key => $self->{idem_key});
    return { action => 'created', host => lc $host, ip => $ip };
}

sub glue_delete ($self, $domain, $host) {
    _check_domain($domain);
    _check_glue_host($domain, $host);
    $self->call("domain/deleteGlue/$domain/" . _sub($domain, $host), {}, write => 1, domain => $domain, idem_key => $self->{idem_key});
    return 1;
}

sub contacts ($self, $domain) {
    _check_domain($domain);
    my $r = $self->call("domain/getContacts/$domain", {}, domain => $domain);
    my $c = ref $r->{contacts} eq 'HASH' ? $r->{contacts} : $r;
    my %out;
    for my $role (@ROLES) {
        my $node = $c->{$role} // $c->{ucfirst $role};
        next unless ref $node eq 'HASH';
        my %one;
        for my $f (@FIELDS) {
            my ($ours, $theirs) = @$f;
            my $v = $node->{$theirs} // $node->{$ours};
            $one{$ours} = $v if defined $v && !ref $v && length $v;
        }
        $out{$role} = \%one;
    }
    return \%out;
}

sub set_contacts ($self, $domain, $contacts) {
    _check_domain($domain);
    die "registrar: contacts must be a mapping of registrant/admin/tech/billing\n" unless ref $contacts eq 'HASH';
    my (%send, @missing);
    for my $role (@ROLES) {
        my $c = $contacts->{$role};
        if (ref $c ne 'HASH') { push @missing, "$role (whole contact)"; next }
        my @unknown = grep { my $k = $_; !grep { $_->[0] eq $k } @FIELDS } sort keys %$c;
        die "registrar: unknown contact field(s) for $role: @unknown (known: " . join(', ', map { $_->[0] } @FIELDS) . ")\n" if @unknown;
        push @missing, map { "$role.$_" } grep { !defined $c->{$_} || !length $c->{$_} } @REQUIRED;
        $send{$role} = { map { ($_->[1] => $c->{ $_->[0] }) } grep { defined $c->{ $_->[0] } && length $c->{ $_->[0] } } @FIELDS };
    }
    die "registrar: contacts are missing required fields: " . join(', ', @missing) . "\n" if @missing;
    $self->call("domain/updateContacts/$domain", { contacts => \%send }, write => 1, domain => $domain, idem_key => $self->{idem_key});
    return 1;
}

# one checkDomain per name, at most 10 in any 10 seconds (the registrar's documented limit)
sub check_available ($self, @names) {
    die "registrar: '$_' is not a domain name\n" for grep { !valid_hostname($_) } @names;
    my @out;
    for my $n (map { lc } @names) {
        $self->_throttle_check;
        my $r = eval { $self->call("domain/checkDomain/$n", {}, domain => $n) };
        if (!$r) { push @out, { domain => $n, available => undef, premium => undef, price => undef, price_cents => undef, error => Hearth::Util::errmsg($@) =~ s/^porkbun \([^)]*\): //r }; next }
        my $x = ref $r->{response} eq 'HASH' ? $r->{response} : $r;
        my $price = $x->{price};
        push @out, {
            domain => $n, available => _yn($x->{avail} // $x->{available}), premium => _yn($x->{premium}) // 0, price => $price, price_cents => _cents($price),
            regular_price => $x->{regularPrice}, first_year_promo => _yn($x->{firstYearPromo}), min_years => $x->{minDuration} // $x->{minYears},
            kind => $x->{type}, renewal_price => (ref $x->{additional} eq 'HASH' && ref $x->{additional}{renewal} eq 'HASH' ? $x->{additional}{renewal}{price} : undef),
            error => undef, request_id => $r->{requestId},
        };
    }
    return @out;
}

sub _throttle_check ($self) {
    my $q = $self->{checks} //= [];
    my $now = $self->_now;
    @$q = grep { $_ > $now - CHECK_WINDOW } @$q;
    if (@$q >= CHECKS_PER_WINDOW) {
        my $wait = $q->[0] + CHECK_WINDOW - $now;
        $self->_sleep($wait) if $wait > 0;
        $now = $self->_now;
        @$q = grep { $_ > $now - CHECK_WINDOW } @$q;
    }
    push @$q, $now;
}

# What the registry of a TLD asks before a registration (domain/getRegistrationRequirements/<tld>, a read):
# { tld, api_registerable, requires_validated_address, whois_privacy_supported, years, raw }. Seen live for one TLD
# (apiRegisterable, requiresValidatedAddress, whoisPrivacySupported); the term's field name is read loosely.
sub registration_requirements ($self, $tld) {
    $tld = lc($tld // '') =~ s/^\.//r;
    die "registrar: '$tld' is not a TLD\n" unless $tld =~ /^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/;
    my $r = $self->call("domain/getRegistrationRequirements/$tld");
    my $x = ref $r->{requirements} eq 'HASH' ? $r->{requirements} : ref $r->{response} eq 'HASH' ? $r->{response} : $r;
    my $years = $x->{term} // $x->{years} // $x->{registrationYears} // $x->{minDuration} // $x->{minYears};
    $years = $years->{min} // $years->{years} // $years->{fixed} if ref $years eq 'HASH';
    $years = undef if ref $years;
    return { tld => $tld, api_registerable => _tf($x->{apiRegisterable}), requires_validated_address => _tf($x->{requiresValidatedAddress}),
             whois_privacy_supported => _tf($x->{whoisPrivacySupported}), years => $years, request_id => $r->{requestId} };
}
sub _tld_of ($domain) { return (split /\./, $domain, 2)[1] }

# Register a domain: POST domain/create/<domain> with cost (cents; the registrar refuses with COST_MISMATCH when it is not
# its price now) and agreeToTerms. dry_run => 1 asks the registrar to check everything and buy nothing (no key: nothing
# changes); the real order needs idem_key (the caller keeps it in the database before the call). Premium names are
# refused by the registrar's API; one order is capped at the registrar's limit. Answers { domain, dry_run, order_id,
# cost_cents, balance, request_id, idem_key, said } -- the words of a dry run carry whatever the registrar said.
sub buy ($self, $domain, %o) {
    _check_domain($domain);
    my $cents = $o{cost_cents};
    die "registrar: buy needs the price in cents (the registrar's own price, from its availability answer)\n" unless defined $cents && $cents =~ /^\d+$/ && $cents > 0;
    my $years = $o{years} // 1;
    die "registrar: this registrar's API registers a domain for its minimum term only (one year here): renew it later for more\n" unless $years == 1;
    # the TLD first (a cheap read): one the registrar registers only on its website is refused here, in a sentence
    my $req = $self->registration_requirements(_tld_of($domain));
    die "porkbun ($self->{name}): .$req->{tld} can only be registered on the registrar's website, not through its API -- nothing was bought\n"
        if defined $req->{api_registerable} && !$req->{api_registerable};
    my %p = (cost => $cents + 0, agreeToTerms => 'yes');
    $p{whoisPrivacy} = $o{whois_privacy} ? 'yes' : 'no' if defined $o{whois_privacy};
    $p{payWith} = $o{pay_with} if defined $o{pay_with} && length $o{pay_with};
    if ($o{dry_run}) {
        my $r = $self->call("domain/create/$domain", { %p, dryRun => JSON::PP::true }, domain => $domain);
        return { domain => $domain, dry_run => 1, order_id => undef, cost_cents => _order_cents($r->{cost}) // $cents + 0, balance => $r->{balance}, request_id => $r->{requestId}, answer => _plain($r), requirements => $req };
    }
    die "registrar: a real order needs its Idempotency-Key from the caller (written down before the order leaves)\n" unless defined $o{idem_key} && length $o{idem_key};
    my $r = $self->call("domain/create/$domain", \%p, write => 1, domain => $domain, idem_key => $o{idem_key});
    my $order = $r->{orderId} // $r->{order_id};
    return { domain => $domain, dry_run => 0, order_id => (defined $order ? "$order" : undef), cost_cents => _order_cents($r->{cost}) // $cents + 0, balance => $r->{balance}, request_id => $r->{requestId}, idem_key => $o{idem_key}, answer => _plain($r) };
}

# --- helpers ----------------------------------------------------------------------------------------------------------

sub _check_domain ($d) { die "registrar: '" . ($d // '') . "' is not a domain name\n" unless valid_hostname($d // ''); return $d }
sub _check_glue_host ($domain, $host) {
    die "registrar: '" . ($host // '') . "' is not a host name\n" unless valid_hostname($host // '');
    die "registrar: a glue record must be a host under the domain ($host is not under $domain)\n" unless lc($host) =~ /\.\Q$domain\E$/;
    return $host;
}
sub _today () { return POSIX::strftime('%Y-%m-%d', gmtime) }
# "2027-01-02 17:52:51" (the registrar's) -> 2027-01-02
sub _date ($v) { return undef unless defined $v && !ref $v && length $v; return $v =~ /^(\d{4}-\d\d-\d\d)/ ? $1 : $v }
sub _tf ($v) { return undef unless defined $v; return JSON::PP::is_bool($v) ? ($v ? 1 : 0) : ($v =~ /^(?:1|yes|true|on)$/i ? 1 : 0) }
sub _yn ($v) { return _tf($v) }
# "9.73" -> 973: a price in dollars as the availability answer writes it
sub _cents ($v) {
    return undef unless defined $v && !ref $v && $v =~ /^\s*\$?(\d+)(?:\.(\d{1,2}))?\s*$/;
    return $1 * 100 + (defined $2 ? ($2 . ('0' x (2 - length $2))) + 0 : 0);
}
# the order's `cost`: pennies, as it was sent (an integer); a value with a point is read as dollars
sub _order_cents ($v) { return undef unless defined $v && !ref $v; return $v =~ /^\s*(\d+)\s*$/ ? $1 + 0 : _cents($v) }
# the answer without the credentials' echo (there is none) and without nested objects the words do not need
sub _plain ($r) { return { map { ($_ => $r->{$_}) } grep { !ref $r->{$_} || ref $r->{$_} eq 'HASH' || JSON::PP::is_bool($r->{$_}) } grep { !/^(?:apikey|secretapikey)$/ } keys %$r } }

1;
