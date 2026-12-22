package Hearth::AI::Client;
use v5.36;
use JSON::PP ();
use File::Temp ();
use Hearth::Util qw(read_secret bool errmsg);

# What every other feature calls to ask a model something (docs/ai.md): the Messages API request
# goes to the AI service of the suite (hearth-ai, Hearth::AI::App) over HTTPS and the answer comes
# back as Anthropic sent it. A caller never holds the API key; it holds the suite's token and says
# who it is (client), which consent the request is made under (consent) and, if it likes, an opaque
# key for per-account totals (account).
#
#   my $ai = Hearth::AI::Client->new(cfg => $cfg);        # the effective config (Hearth::Config->load)
#   return unless $ai->configured;                        # a token to present and a node to ask
#   my $r = $ai->messages({ model => 'claude-haiku-5-5', max_tokens => 200, messages => [ ... ] },
#                         client => 'search', consent => $notice_hash, account => $opaque);
#   # { status => 200, json => {...}, body => '<the bytes>', headers => { 'content-type' => ... } }
#   # dies with one line when no node could be asked; an HTTP error (a 429 budget, a 400) is a result
#   $ai->messages_p(\%req, client => ...)->then(sub ($r) { ... })   # the promise form, for a runner that must not block
#
# Where the service is: `fleet.ai: [<fleet address>, ...]` in the config, tried in order, and this node
# itself first when it runs the ai feature (features.ai.address, else its fleet address). An entry may be
# `addr`, `addr:port` (port 8475 or features.ai.port otherwise) or a full http(s):// URL (tests).
#
# TLS: the service answers with the node certificate. The chain is verified against the Hearth CA when
# there is one here (/etc/hearth/tls/ca.crt or /etc/hearth/ca/ca.crt) AND the system store, as the
# fleet's client does; a node is addressed by IP, so instead of the address the certificate must carry
# a name under .<base_domain>.
#
# The request is encoded ONCE, here, with canonical JSON (keys sorted): Anthropic's prompt cache matches
# a byte prefix, and the same request must be the same bytes every time, from every process. Numbers
# must be numbers in the hash you pass (JSON::PP encodes what a scalar last was used as).

use constant PORT => 8475;
use constant CLIENT_RE  => qr/\A[A-Za-z0-9._-]{1,40}\z/;
use constant CONSENT_RE => qr/\A[A-Za-z0-9._:-]{1,120}\z/;
use constant ACCOUNT_RE => qr/\A[A-Za-z0-9._@+-]{1,200}\z/;

sub new ($class, %o) {
    return bless {
        cfg         => $o{cfg} // {},
        token       => $o{token},                       # tests / a caller outside Hearth; else /etc/hearth/secrets/ai.token
        nodes       => $o{nodes},                       # override: where to ask (else fleet.ai and this node)
        node_ips    => $o{node_ips},                    # this node's addresses (tests); else asked of the machine
        ca_file     => $o{ca_file},                     # the Hearth CA (tests); else looked for
        ioloop      => $o{ioloop},                      # tests: share the loop the fake service runs in
        timeout     => $o{timeout} // 200,              # above the service's own 180 s towards Anthropic
        connect_timeout => $o{connect_timeout} // 10,
    }, $class;
}

sub cfg ($self) { return $self->{cfg} }
sub secrets_dir ($self) { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }
sub fcfg ($self) { my $f = $self->cfg->{features}; my $a = ref $f eq 'HASH' ? $f->{ai} : undef; return ref $a eq 'HASH' ? $a : {} }
sub port ($self) { my $p = $self->fcfg->{port}; return (defined $p && $p =~ /\A\d+\z/) ? $p + 0 : PORT }
sub local_enabled ($self) { return bool($self->fcfg->{enabled}) }

# the suite's token, or undef (not made yet, or not readable by this user)
sub token ($self) {
    return $self->{token} if defined $self->{token} && length $self->{token};
    my $t = eval { read_secret($self->secrets_dir . '/ai.token') };
    return $t;
}

# this node's own address for the service: features.ai.address, else the fleet address (fleet.nodes entry
# that is this node's) -- the same rule the daemon binds by
sub local_address ($self) {
    return $self->fcfg->{address} if defined $self->fcfg->{address} && length $self->fcfg->{address};
    my @ips = $self->{node_ips} ? @{ $self->{node_ips} } : eval { require Hearth::Node; Hearth::Node->new->ipv4_addresses };
    require Hearth::Exporters;
    return Hearth::Exporters::own_address(Hearth::AI::Client::Cfg->new($self->cfg), @ips) // '127.0.0.1';
}

# fleet.ai as a list (a scalar is a list of one)
sub fleet_nodes ($self) {
    my $f = $self->cfg->{fleet};
    my $n = ref $f eq 'HASH' ? $f->{ai} : undef;
    my %seen;
    return grep { !$seen{$_}++ } map { s/^\s+|\s+$//gr } grep { defined && !ref && /\S/ } (ref $n eq 'ARRAY' ? @$n : ($n));
}

# the nodes to ask, in order, as base URLs
sub nodes ($self) {
    my @n = $self->{nodes} ? @{ $self->{nodes} } : ((($self->local_enabled ? ($self->local_address) : ()), $self->fleet_nodes));
    my (%seen, @urls);
    for my $e (@n) {
        my $u = $e =~ m{^https?://}i ? $e =~ s{/+$}{}r : $e =~ /^(?:[^:\s]+|\[[0-9a-fA-F:]+\]):\d+$/ ? "https://$e" : 'https://' . ($e =~ /:/ && $e !~ /^\[/ ? "[$e]" : $e) . ':' . $self->port;
        push @urls, $u unless $seen{$u}++;
    }
    return @urls;
}

# a token to present and somewhere to ask
sub configured ($self) { return (defined $self->token && @{ [ $self->nodes ] }) ? 1 : 0 }

# ---- the connection ------------------------------------------------------------------------------

sub _hearth_ca ($self) {
    return $self->{ca_file} if defined $self->{ca_file} && -f $self->{ca_file};
    my ($ca) = grep { -f } (($ENV{HEARTH_TLS_DIR} // '/etc/hearth/tls') . '/ca.crt', ($ENV{HEARTH_CA_DIR} // '/etc/hearth/ca') . '/ca.crt');
    return $ca;
}

sub ua ($self) {
    return $self->{ua} //= do {
        require Mojo::UserAgent;     # not at load: the module is read before the feature's packages are installed
        my $ua = Mojo::UserAgent->new(connect_timeout => $self->{connect_timeout}, inactivity_timeout => $self->{timeout}, request_timeout => $self->{timeout});
        $ua->ioloop($self->{ioloop}) if $self->{ioloop};
        # the Hearth CA and the system store together: one file, which Mojo hands to OpenSSL as the CA file
        if (my $ca = $self->_hearth_ca) {
            my $bundle = File::Temp->new(SUFFIX => '.pem');
            for my $f ($ca, grep { -f } '/etc/ssl/certs/ca-certificates.crt') {
                open my $fh, '<', $f or next;
                local $/; my $pem = <$fh>; close $fh;
                $pem .= "\n" unless $pem =~ /\n\z/;
                print {$bundle} $pem;
            }
            close $bundle;
            $self->{bundle} = $bundle;
            $ua->ca($bundle->filename);
        }
        my $bd = lc($self->cfg->{base_domain} // '');
        # the node is addressed by IP: the name check is "a name of this suite", as the fleet's client's
        $ua->tls_options({ SSL_verifycn_scheme => { callback => sub ($identity, $cn, @alt) { return scalar grep { /\.\Q$bd\E\z/i } @alt } } }) if length $bd;
        $ua;
    };
}

# ---- the request ---------------------------------------------------------------------------------

# the request as bytes, once, in canonical form
sub encode ($class, $req) { return JSON::PP->new->canonical->utf8->encode($req) }

sub _headers ($self, %o) {
    my $token = $self->token // die "no AI token here (/etc/hearth/secrets/ai.token: hearth enable ai on a node and hearth export | hearth import, or the token of the service)\n";
    my %h = ('Authorization' => "Bearer $token", 'Accept' => 'application/json');
    $h{'X-Hearth-Client'} = $o{client} if defined $o{client};
    $h{'X-Hearth-Consent'} = $o{consent} if defined $o{consent};
    $h{'X-Hearth-Account'} = $o{account} if defined $o{account} && $o{account} =~ ACCOUNT_RE;
    return \%h;
}

# ($bytes, \%headers, @urls) or dies with a line
sub _prepare ($self, $req, %o) {
    die "AI request: the request must be a hash (a Messages API request)\n" unless ref $req eq 'HASH';
    die "AI request: client is required (the name this caller goes by: search, calendar)\n" unless defined $o{client} && $o{client} =~ CLIENT_RE;
    die "AI request: consent is required: the tag of the consent this request is made under\n" unless defined $o{consent} && $o{consent} =~ CONSENT_RE;
    my @urls = $self->nodes or die "no AI service configured (fleet.ai: [<fleet address>] in the config, or hearth enable ai here)\n";
    my $h = $self->_headers(%o);
    my $body = $self->encode($req);
    $h->{'Content-Type'} = 'application/json';
    return ($body, $h, @urls);
}

sub _result ($res) {
    my $body = $res->body;
    my $json = $body =~ /\A\s*[\{\[]/ ? eval { JSON::PP->new->utf8->decode($body) } : undef;
    my %h = map { lc($_) => $res->headers->header($_) } @{ $res->headers->names };
    return { status => $res->code, json => $json, body => $body, headers => \%h };
}
# a node that cannot answer for itself (down, no key yet, upstream unreachable): the next one is tried
sub _next_node ($res) { return $res->code == 502 || $res->code == 503 }
sub _why ($url, $tx) {
    my $e = $tx->error;
    return "$url: " . ($e ? ($e->{code} ? "HTTP $e->{code}" : errmsg($e->{message} // 'connection error')) : 'no answer');
}

sub messages ($self, $req, %o) {
    my ($body, $h, @urls) = $self->_prepare($req, %o);
    my @why;
    for my $i (0 .. $#urls) {
        my $tx = $self->ua->post("$urls[$i]/v1/messages" => $h => $body);
        if (my $e = $tx->error) { unless ($e->{code}) { push @why, _why($urls[$i], $tx); next } }
        if (_next_node($tx->res) && $i < $#urls) { push @why, _why($urls[$i], $tx); next }
        return _result($tx->res);
    }
    die 'the AI service did not answer: ' . join('; ', @why) . "\n";
}

sub messages_p ($self, $req, %o) {
    require Mojo::Promise;
    my ($body, $h, @urls) = eval { $self->_prepare($req, %o) } or return Mojo::Promise->reject(($@ // 'AI request failed') =~ s/\s+\z//r);
    return $self->_try_p("/v1/messages", 'POST', $h, $body, \@urls, 0, []);
}
sub _try_p ($self, $path, $method, $h, $body, $urls, $i, $why) {
    return Mojo::Promise->reject('the AI service did not answer: ' . join('; ', @$why)) if $i > $#$urls;
    my $url = $urls->[$i];
    my $p = $method eq 'GET' ? $self->ua->get_p("$url$path" => $h) : $self->ua->post_p("$url$path" => $h => $body);
    return $p->then(
        sub ($tx) {
            if (_next_node($tx->res) && $i < $#$urls) { push @$why, _why($url, $tx); return $self->_try_p($path, $method, $h, $body, $urls, $i + 1, $why) }
            return _result($tx->res);
        },
        sub ($err) { push @$why, "$url: " . errmsg($err); return $self->_try_p($path, $method, $h, $body, $urls, $i + 1, $why) },
    );
}

# GET /v1/ping: { ok, client, node, url } from the first node that answers, or dies with a line
sub ping ($self, %o) { return $self->_get('/v1/ping', %o) }
# GET /v1/usage?days=N
sub usage ($self, %o) { my $days = delete $o{days}; return $self->_get('/v1/usage' . (defined $days && $days =~ /\A\d{1,3}\z/ ? "?days=$days" : ''), %o) }
sub _get ($self, $path, %o) {
    my $h = $self->_headers(client => $o{client} // 'cli');
    my @urls = $self->nodes or die "no AI service configured (fleet.ai: [<fleet address>] in the config, or hearth enable ai here)\n";
    my @why;
    for my $url (@urls) {
        my $tx = $self->ua->get("$url$path" => $h);
        my $e = $tx->error;
        if ($e && !$e->{code}) { push @why, _why($url, $tx); next }
        my $r = _result($tx->res);
        if ($r->{status} == 200 && ref $r->{json} eq 'HASH') { $r->{json}{url} = $url; $r->{json}{node} //= $r->{headers}{'x-hearth-node'}; return $r->{json} }
        push @why, "$url: " . ($r->{status} == 401 ? 'refused the token (is ai.token the suite\'s? hearth export | hearth import)' : "HTTP $r->{status}" . (ref $r->{json} eq 'HASH' && $r->{json}{error} ? ": $r->{json}{error}" : ''));
    }
    die 'the AI service did not answer: ' . join('; ', @why) . "\n";
}

# the little object Hearth::Exporters::own_address wants (->config->load)
package Hearth::AI::Client::Cfg;
sub new ($class, $cfg) { return bless { cfg => $cfg }, $class }
sub config ($self) { return $self }
sub load ($self) { return $self->{cfg} }

1;
