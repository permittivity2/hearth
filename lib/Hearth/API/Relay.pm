package Hearth::API::Relay;
use Mojo::Base -base, -signatures;
use Mojo::UserAgent;
use Mojo::URL;
use Mojo::Content::MultiPart;
use Mojo::IOLoop;
use Socket qw(getaddrinfo AI_NUMERICHOST SOCK_STREAM IPPROTO_TCP);
use Sys::Hostname ();
use Time::HiRes ();
use Digest::MD5 ();
use Hearth::Fleet::Overview ();
use Hearth::Util qw(errmsg);

# The relay (docs/api.md, "Drive", "Notes", "Search"): the API's drive, notes and search abilities are the apps' own
# JSON routes, reached through the API's one address. A relayed request goes to a node that runs the feature,
# through the feature's own site -- https://drive.<base_domain>/api/list, say -- so nginx asks the login who the
# token is (auth_request), the app resolves the token itself again (Hearth::App::current: a sign-in, personal or
# admin token of the API is good at every app), and the app's answer is the API's answer: its status, its headers,
# its body, streamed through as it comes. The relay adds nothing a client could not do itself against the app;
# what it adds is the one address, the one token and the one reference.
#
#   my $relay = Hearth::API::Relay->new(app => $api_app);          # the API app: base_domain, the config, the log
#   $relay->relay($c, feature => 'drive', path => '/api/list', query => 'path=Photos');          # GET, the query as given
#   $relay->relay($c, feature => 'drive', path => '/mkdir', method => 'POST', form => { dir => '', name => 'New' });
#   $relay->relay($c, feature => 'drive', path => '/upload', method => 'POST', body => 1);        # the request's own body, as it came
#   $relay->relay($c, feature => 'drive', path => '/d/Photos/a.jpg', stream => 1);                # a download: the long timeout
#   $relay->fetch($c, feature => 'drive', path => '/i/57', max_bytes => 64 * 1048576);           # the answer whole, for the handler itself (fetch, below)
#
# Which node. The fleet overview a master keeps in the realm's database (Hearth::Fleet::Overview::load -- the row
# fleet.overview, else the file on a master; read again every overview_ttl seconds) says which nodes run the
# feature and answer; this node comes first when it runs the feature itself (127.0.0.1 -- its own nginx), the
# others in round robin per feature -- or, for a feature whose calls belong together per client (chat and billing by
# default; features.api.relay_sticky names others), in an order fixed by the client: rendezvous hashing of the
# caller's token (else its address) with each node's address, so one client's calls reach one node while the pool
# stays the same, a node that leaves moves only its own clients, and every API node picks the same one. With no overview yet and the feature not here: 503 {"error": "no node runs
# <feature> in this realm"}. A node whose connection fails before anything was answered is passed over for the
# next one (nothing reached it); when no node answers: 502 {"error": "<feature> is not reachable: <why>"}.
#
# How. The site's name is in the URL (https://<feature>.<bd>/...) so TLS carries it as SNI and the certificate
# is checked against it, while the TCP connection goes to the node's own address (socket_options => PeerAddrInfo:
# what curl --resolve does) -- never through DNS, never through the edges. The realm's CA (/etc/hearth/tls/ca.crt
# or /etc/hearth/ca/ca.crt) and the public CAs (/etc/ssl/certs) are both trusted, as the fleet client trusts
# them, so a realm on its own CA and one on Let's Encrypt work alike. Authorization passes through unchanged (the
# token is checked at every hop), Accept: application/json is sent (the apps answer JSON to it instead of a page or
# a redirect), Content-Type and the body as they came (a multipart upload keeps its parts and files), the client's
# address in X-Forwarded-For. Timeouts: 60 s, 600 s for a body in or out (stream => 1, body => 1). Every relayed
# request is one journal line: `relay drive -> 198.51.100.7 GET /api/list 200 in 12 ms`.

has app => undef;
has scheme => 'https';
has port => 443;
has ca_file => sub { my ($ca) = grep { -f } (($ENV{HEARTH_TLS_DIR} // '/etc/hearth/tls') . '/ca.crt', ($ENV{HEARTH_CA_DIR} // '/etc/hearth/ca') . '/ca.crt'); $ca };
has ca_path => '/etc/ssl/certs';
has connect_timeout => 10;
has timeout => 60;
has body_timeout => 600;
has overview_ttl => 30;
has nodes_for => undef;          # a code ref ($feature) -> [ { address, name, local } ] in place of candidates(): a test's nodes
use constant STICKY_DEFAULT => qw(chat billing);
has round => sub { {} };         # the round robin's position per feature
has sticky => sub ($self) {      # the features relayed sticky per client: chat and billing, and features.api.relay_sticky
    my $f = eval { $self->app->hearth->{features}{api} };
    my $more = ref $f eq 'HASH' ? $f->{relay_sticky} : undef;
    return { map { $_ => 1 } STICKY_DEFAULT, (ref $more eq 'ARRAY' ? grep { defined && !ref } @$more : ()) };
};

# the site a feature answers on: <feature>.<base_domain> (the daemon's site host is its name for these)
sub site_host ($self, $feature) { return $feature . '.' . $self->app->base_domain }
# the relayed request's site: the feature's own, or the one named (site => 'api': billing, which has no site of its own,
# answers in the API daemon of a node that runs it)
sub _site ($self, $o) { return $self->site_host($o->{site} // $o->{feature}) }

# ---- which node ------------------------------------------------------------------------------------------------------

sub overview ($self) {
    my $now = time;
    return $self->{ov} if $self->{ov} && $now - ($self->{ov_at} // 0) < $self->overview_ttl;
    my $store = eval { require Hearth::Fleet::Store; my $dbh = $self->app->identity->dbh; $dbh ? Hearth::Fleet::Store->new(dbh => $dbh) : undef };
    my $ov = eval { Hearth::Fleet::Overview::load(store => $store) };
    $self->app->log->warn('relay: the fleet overview could not be read: ' . errmsg($@)) if $@;
    $self->{ov_at} = $now;
    return $self->{ov} = (ref $ov eq 'HASH' ? $ov : {});
}
sub _short ($h) { return lc((split /\./, $h // '')[0] // '') }
sub this_host ($self) { return $self->{this_host} //= _short(Sys::Hostname::hostname()) }

# the nodes that run the feature: this one first when it does (its own nginx on the loopback), then every node of the
# overview that is reachable and has the feature enabled (ok or problem: a problem is the doctor's word, the daemon may
# well answer); each { address, name, local }
sub candidates ($self, $feature, $also = undef) {
    my @n;
    push @n, { address => '127.0.0.1', name => 'this node', local => 1 } if $self->app->on($feature) && (!defined $also || $self->app->on($also));
    my $ov = $self->overview;
    for my $row (@{ $ov->{nodes} // [] }) {
        next unless ref $row eq 'HASH' && $row->{reachable} && defined $row->{node};
        my $f = ref $row->{features} eq 'HASH' ? $row->{features}{$feature} : undef;
        next unless ref $f eq 'HASH' && ($f->{state} // 'off') =~ /^(?:ok|problem)$/;
        if (defined $also) { my $g = ref $row->{features} eq 'HASH' ? $row->{features}{$also} : undef; next unless ref $g eq 'HASH' && ($g->{state} // 'off') =~ /^(?:ok|problem)$/ }
        next if @n && $n[0]{local} && _short($row->{hostname}) eq $self->this_host;
        push @n, { address => $row->{node}, name => $row->{hostname} // $row->{node} };
    }
    return \@n;
}
# the order to try: the local node first, the others from where the round robin stands for this feature -- or, for a
# sticky feature with a client to stick to ($c: its token, else its address), by rendezvous hashing: each node scored by
# md5(client key, node address), highest first; the next ones are where the client goes when its node does not answer
sub order ($self, $feature, $c = undef, $also = undef) {
    my @all = @{ ($self->nodes_for // sub ($f, @) { $self->candidates($f, $also) })->($feature, (defined $also ? ($also) : ())) };
    my @local = grep { $_->{local} } @all;
    my @rest = grep { !$_->{local} } @all;
    my $key = @rest > 1 && $self->sticky->{$feature} ? client_key($c) : undef;
    if (defined $key) { @rest = map { $_->[1] } sort { $b->[0] cmp $a->[0] || $a->[1]{address} cmp $b->[1]{address} } map { [ Digest::MD5::md5_hex("$key\0$_->{address}"), $_ ] } @rest }
    elsif (@rest > 1) { my $i = $self->round->{$feature}++ % @rest; @rest = (@rest[$i .. $#rest], @rest[0 .. $i - 1]) }
    return (@local, @rest);
}
# what a client is known by for a sticky relay: a digest of its bearer token (one device, one token -- never the token
# itself, never logged), else its address; undef without a request
sub client_key ($c) {
    return undef unless $c && eval { $c->req };
    my $auth = $c->req->headers->authorization;
    return 't' . Digest::MD5::md5_hex($1) if defined $auth && $auth =~ /^Bearer\s+(\S+)/i;
    my $a = eval { $c->tx->remote_address };
    return defined $a && length $a ? "a$a" : undef;
}

# ---- the connection -----------------------------------------------------------------------------------------------------

# a user agent for one node: TLS with the site's name (from the URL) and the connection to the node's address
sub ua_for ($self, $node, $long) {
    my $ua = Mojo::UserAgent->new(max_redirects => 0, connect_timeout => $self->connect_timeout, inactivity_timeout => ($long ? $self->body_timeout : $self->timeout));
    $ua->transactor->compressed(0);      # no Accept-Encoding of our own: the bytes go through as the app sends them, headers and all
    if ($self->scheme eq 'https') {
        $ua->ca($self->ca_file) if defined $self->ca_file && -f $self->ca_file;
        $ua->tls_options({ SSL_ca_path => $self->ca_path }) if defined $self->ca_path && -d $self->ca_path;
    }
    # the TCP connection goes to the node's address whatever the URL's host says (curl --resolve): an address as it is,
    # a name through the resolver
    my ($err, @info) = getaddrinfo($node->{address}, $self->port, { socktype => SOCK_STREAM, protocol => IPPROTO_TCP, flags => AI_NUMERICHOST });
    ($err, @info) = getaddrinfo($node->{address}, $self->port, { socktype => SOCK_STREAM, protocol => IPPROTO_TCP }) if $err;
    die "cannot resolve $node->{address}: $err\n" if $err || !@info;
    $ua->socket_options({ PeerAddrInfo => [ $info[0] ] });
    return $ua;
}

# the request to the app: the site's URL, the headers that pass through, the body as the ability says
sub build_tx ($self, $ua, $c, $o) {
    my $host = $self->_site($o);
    my $default = $self->scheme eq 'https' ? 443 : 80;
    my $url = Mojo::URL->new($self->scheme . '://' . $host . ($self->port == $default ? '' : ':' . $self->port))->path($o->{path});
    $url->query($o->{query}) if defined $o->{query} && length $o->{query};
    my $method = uc($o->{method} // $c->req->method);
    my $in = $c->req->headers;
    my %h = (Accept => 'application/json', 'X-Forwarded-For' => $c->tx->remote_address);
    $h{Authorization} = $in->authorization if defined $in->authorization;
    %h = (%h, %{ $o->{headers} }) if ref $o->{headers} eq 'HASH';
    my $tx = $o->{form} ? $ua->build_tx($method => $url => \%h => form => $o->{form}) : $ua->build_tx($method => $url => \%h);
    if ($o->{body} && !$o->{form}) {
        # the request's own body, as it came: a multipart upload keeps its parts (each one's headers and file), anything else its asset
        my $content = $c->req->content;
        $tx->req->headers->content_type($in->content_type) if defined $in->content_type;
        if ($content->is_multipart) { $tx->req->content(Mojo::Content::MultiPart->new(headers => $tx->req->headers, parts => $content->parts)) }
        else { $tx->req->content->asset($content->asset) }
    }
    return $tx;
}

# ---- a fetch: the app's answer whole, for a handler that needs the bytes itself ---------------------------------------------------
# GET the app's route on a node that runs the feature and answer { code, headers, body } -- for a handler that works on the
# bytes rather than streaming them to the client (the mail abilities attaching a file of the drive to a message). Blocking:
# the handler holds its worker as the IMAP calls do, so a caller caps it (max_bytes: a body over it is the error "too big").
# A node whose connection fails is passed over for the next; when no node answers it dies with the relay's own words
# ("no node runs drive in this realm", "drive is not reachable: ..."); a node's own refusal (404, 503) comes back as its code.
sub fetch ($self, $c, %o) {
    my $feature = $o{feature} // die "fetch: feature is required\n";
    my @nodes = $self->order($feature, $c);
    die "no node runs $feature in this realm\n" unless @nodes;
    my $why = 'no answer';
    my $t0 = [ Time::HiRes::gettimeofday ];
    for my $node (@nodes) {
        my $ua = eval { $self->ua_for($node, 1) } or do { $why = errmsg($@); next };
        $ua->max_response_size($o{max_bytes}) if $o{max_bytes};
        my $tx = $self->build_tx($ua, $c, { %o, method => 'GET', body => 0, form => undef });
        $ua->start($tx);
        my $res = $tx->res;
        if (my $err = $tx->error) {
            $why = $err->{message} // 'no answer';
            if (!defined $res->code && $why =~ /Maximum message size/) { $self->_log($c, { %o, method => 'GET' }, $node, 413, $t0, 'too big'); return { code => 413, headers => $res->headers, body => '', too_big => 1 } }
            next unless defined $res->code;
        }
        $self->_log($c, { %o, method => 'GET' }, $node, $res->code // 502, $t0);
        return { code => $res->code, headers => $res->headers, body => $res->body };
    }
    $why =~ s/\s+$//;
    $self->_log($c, { %o, method => 'GET' }, $nodes[-1], 502, $t0, $why);
    die "$feature is not reachable: $why\n";
}

# fetch without holding the worker: a promise of { code, headers, body } (a GET of the app's route, the nodes in turn as
# fetch takes them), rejected with the relay's words when no node answers -- for a handler that reworks a JSON answer
# before it goes out (calendar-suggestions adding where each mail is). max_bytes as fetch.
sub fetch_p ($self, $c, %o) {
    require Mojo::Promise;
    my $feature = $o{feature} // die "fetch_p: feature is required\n";
    my @nodes = $self->order($feature, $c);
    return Mojo::Promise->reject("no node runs $feature in this realm\n") unless @nodes;
    my $t0 = [ Time::HiRes::gettimeofday ];
    my $p = Mojo::Promise->new;
    my $why = 'no answer';
    my $next; $next = sub {
        my $node = shift @nodes;
        unless ($node) { undef $next; $why =~ s/\s+$//; $self->_log($c, { %o, method => 'GET' }, { address => '-' }, 502, $t0, $why); return $p->reject("$feature is not reachable: $why\n") }
        my $ua = eval { $self->ua_for($node, 0) } or do { $why = errmsg($@); return $next->() };
        $ua->max_response_size($o{max_bytes}) if $o{max_bytes};
        my $tx = $self->build_tx($ua, $c, { %o, method => 'GET', body => 0, form => undef });
        $c->stash('relay.ua' => $ua);
        $ua->start($tx => sub ($ua, $tx) {
            my $res = $tx->res;
            if (my $err = $tx->error) { unless (defined $res->code) { $why = $err->{message} // 'no answer'; return $next->() } }
            $self->_log($c, { %o, method => 'GET' }, $node, $res->code // 502, $t0);
            undef $next;
            $p->resolve({ code => $res->code, headers => $res->headers, body => $res->body });
        });
    };
    $next->();
    return $p;
}

# ---- the relay ---------------------------------------------------------------------------------------------------------

# what the client never sees of the app's answer: the connection's own headers, the app's cookie (Mojolicious' flash), and the
# safety headers the app's site added (the api site's nginx adds its own: copied, a photo's GET said nosniff twice)
my %DROP = map { $_ => 1 } qw(connection transfer-encoding keep-alive server date set-cookie content-length upgrade trailer te
                               x-content-type-options x-frame-options referrer-policy strict-transport-security);

sub relay ($self, $c, %o) {
    my $feature = $o{feature} // die "relay: feature is required\n";
    my @nodes = $self->order($feature, $c, $o{also});
    return $c->api_error(503, "no node runs $feature in this realm") unless @nodes;
    my $long = ($o{body} || $o{stream} || $o{long}) ? 1 : 0;     # long => 1: an answer that may take minutes (a copy)
    $c->render_later;
    $c->inactivity_timeout($long ? $self->body_timeout : $self->timeout);
    $self->_try($c, \%o, \@nodes, $long, [ Time::HiRes::gettimeofday ]);
    return;
}

sub _try ($self, $c, $o, $nodes, $long, $t0) {
    my $node = shift @$nodes;
    my $ua = eval { $self->ua_for($node, $long) };
    if (!$ua) {
        my $why = errmsg($@);
        return @$nodes ? $self->_try($c, $o, $nodes, $long, $t0) : $self->_failed($c, $o, $node, $why, $t0);
    }
    my $tx = $self->build_tx($ua, $c, $o);
    my ($res, $started, $chunked) = ($tx->res, 0, 0);
    # the answer streamed through: the status and headers once they are in, then every piece of the body as it comes, exactly
    # as received (nothing inflated, nothing kept here)
    $res->content->auto_decompress(0)->unsubscribe('read');
    $res->content->on(body => sub ($content) {
        $started = 1;
        $c->res->code($res->code);
        $c->res->message($res->message) if defined $res->message;
        my $h = $res->headers;
        for my $name (@{ $h->names }) {
            next if $DROP{ lc $name };
            $c->res->headers->header($name => $h->every_header($name)->@*);
        }
        if (defined(my $len = $h->content_length)) { $c->res->headers->content_length($len) }
        else { $chunked = 1 }
        $c->res->headers->cache_control('no-store') unless defined $h->cache_control;
    });
    $res->content->on(read => sub ($content, $bytes) { return unless length $bytes; $chunked ? $c->write_chunk($bytes) : $c->write($bytes) });
    $c->stash('relay.ua' => $ua);      # alive until the answer is through
    $ua->start($tx => sub ($ua, $tx) {
        my $err = $tx->error;
        my $code = $tx->res->code;
        if ($err && !$started) {
            my $why = $err->{message} // 'no answer';
            # the connection never carried an answer: the next node, when there is one and nothing can have been done yet
            # (a connection that was never made; or a GET or HEAD, which changes nothing)
            my $fresh = $why =~ /^(?:Can't connect|Connect timeout|Connection refused|SSL connect|Network is unreachable|No route)/i || uc($o->{method} // $c->req->method) =~ /^(?:GET|HEAD)$/;
            if (@$nodes && $fresh) { $self->_log($c, $o, $node, 502, $t0, $why =~ s/\s+$//r); return $self->_try($c, $o, $nodes, $long, $t0) }
            return $self->_failed($c, $o, $node, $why, $t0);
        }
        if (!$started) {
            # an answer with no body (a 204, a 304, a HEAD): headers only
            $c->res->code($code // 502);
            my $h = $tx->res->headers;
            for my $name (@{ $h->names }) { next if $DROP{ lc $name }; $c->res->headers->header($name => $h->every_header($name)->@*) }
        }
        $self->_log($c, $o, $node, $code // 502, $t0);
        $c->finish;
    });
    return;
}
sub _failed ($self, $c, $o, $node, $why, $t0) {
    $why =~ s/\s+$//;
    $self->_log($c, $o, $node, 502, $t0, $why);
    return $c->api_error(502, "$o->{feature} is not reachable: $why");
}
sub _log ($self, $c, $o, $node, $status, $t0, $why = undef) {
    my $ms = int(Time::HiRes::tv_interval($t0) * 1000);
    my $path = $o->{path} . (defined $o->{query} && length $o->{query} ? "?$o->{query}" : '');
    $self->app->log->info(sprintf 'relay %s -> %s %s %s %s in %d ms%s', $o->{feature}, $node->{address}, uc($o->{method} // $c->req->method), $path, $status, $ms, (defined $why ? " ($why)" : ''));
    return;
}

1;
