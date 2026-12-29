package Hearth::Fleet::Client;
use v5.36;
use IO::Socket::SSL ();
use IO::Select ();
use JSON::PP ();
use YAML::XS ();
use File::Path qw(make_path);
use Fcntl qw(:flock);
use Hearth;
use Hearth::Fleet::Sign ();
use Hearth::Util qw(slurp spew_atomic errmsg cert_covers);

# The asking half of the fleet (docs/fleet.md): what `hearth fleet status|doctor|upgrade|apply|
# ask|run|nodes` -- and Hearth::Fleet->ask/doctor for the edge, the metrics server and the
# monitor -- use to reach a node's listener (Hearth::Fleet::App) at https://<node>:8470.
#
#   my $c = Hearth::Fleet::Client->for_cli($cli);          # the master key, the fleet's CA, base_domain, the pins
#   my $a = $c->ask($node, 'status');                      # { node, exit, %json } or { node, error }; 'security' waits longer for a bigger answer
#   my $j = $c->start_job($node, 'apply');                 # { node, job, what } or { node, error }
#   my $s = $c->job($node, $j->{job});                     # { node, job, state, rc, log, ... } or { node, error }
#   my $r = $c->run($node, 'apply', on_log => sub ($text) { print $text });   # start, follow, { node, job, state, rc, log }
#   my $v = $c->verb($node, [qw(mail quota x@example.com 5G)]);   # POST /verb: { node, rc, out, err } -- dies with the reason when it could not run
#   my $h = $c->healthz($node);                            # unsigned: { node, ok, hearthd, name } or { node, error }
#   $c->trust($node, 'node.other.example');                # pin a certificate name by hand (a node of another realm)
#   my $p = $c->dns_challenge($node, 'set', 'www.example.com', $validation);   # a DNS-01 proof published on the dns node
#   $c->dns_challenge($node, 'clear', 'www.example.com');                        # ... and removed (docs/fleet.md, "DNS-01 through the listener")
#   my $w = $c->dns_answers($node);                        # { node, ok, base_domain } or { node, error, refused | no_dns }
#   my $l = $c->cert_bundles($node);                      # the realm's bundles a dns node holds: { node, ok, bundles } (docs/certificates.md)
#   my $b = $c->cert_bundle($node, 'suite');           # one bundle, certificate chain and key: { node, ok, name, names, fullchain, key, ... }
#   $c->cert_refresh($node);                               # tell a node a bundle changed: it pulls now
#
# Every request is signed with /etc/hearth/fleet/master.key (Hearth::Fleet::Sign). The
# connection verifies the node's certificate chain against the Hearth CA when there is one
# here (/etc/hearth/tls/ca.crt or /etc/hearth/ca/ca.crt) AND against the system store
# (/etc/ssl/certs: Let's Encrypt) -- an estate with Let's Encrypt on some nodes and the Hearth
# CA on others works, and the name decides identity. A node is addressed by IP, so its
# certificate is not checked against the address: the listener names itself (X-Hearth-Node:
# <hostname>.<base_domain>), that name must be in the certificate and under .<base_domain>,
# and on first contact it is pinned for the node's address in /var/lib/hearth/fleet/nodes.yml
# -- afterwards the certificate must carry the pinned name before a request is sent, or the
# node is refused ("hearth fleet forget <node>" clears a pin). A pinned name wins over the
# base_domain rule: `hearth fleet trust <node> <name>` pins a name by hand (by_hand: 1) for a
# node of another realm this one asks (an edge in front of two realms). Errors are one line
# that says what to do: no listener there, refused with the listener's reason, a clock out
# of step, a certificate of another realm. A connect that fails for a moment (the handshake
# not answered while the listener was busy, a reset) is tried again, 1 s then 2 s later,
# before the node is called unreachable. A status or doctor answer the node served from its
# cache (docs/fleet.md) carries its age: ask() returns it as `age` (seconds; 0 when fresh).

use constant PORT => 8470;
use constant SECURITY_WAIT => 330;         # seconds a node may take over GET /security (hearth security facts runs up to 300 s cold)
use constant SECURITY_BODY => 16_000_000;  # bytes of a security document taken

sub new ($class, %o) {
    return bless {
        key_file    => $o{key_file} // (($ENV{HEARTH_FLEET_DIR} // '/etc/hearth/fleet') . '/master.key'),
        ca_file     => $o{ca_file},                        # the Hearth CA here, if any
        ca_path     => (exists $o{ca_path} ? $o{ca_path} : '/etc/ssl/certs'),   # and the system store, always
        base_domain => lc($o{base_domain} // 'example.com'),
        pins_file   => $o{pins_file} // (($ENV{HEARTH_FLEET_STATE} // '/var/lib/hearth/fleet') . '/nodes.yml'),
        port        => $o{port} // PORT,
        timeout     => $o{timeout} // 10,
        now         => $o{now} // sub { time },
        retries     => $o{retries} // 2,                   # a connect that failed for a moment is tried again this often (1 s, then 2 s later)
        sleep       => $o{sleep} // sub ($s) { sleep $s },
    }, $class;
}

# from a CLI: the CA the certificates feature uses here, if any
sub for_cli ($class, $cli, %o) {
    my $cfg = $cli->config->load;
    my ($ca) = grep { -f } (($ENV{HEARTH_TLS_DIR} // '/etc/hearth/tls') . '/ca.crt', ($ENV{HEARTH_CA_DIR} // '/etc/hearth/ca') . '/ca.crt');
    return $class->new(ca_file => $ca, base_domain => $cfg->{base_domain}, %o);
}

sub port ($self) { return $self->{port} }
sub key ($self) {
    return $self->{pk} //= do {
        die "no master key on this node (sudo hearth fleet key makes one)\n" unless -f $self->{key_file};
        Hearth::Fleet::Sign::load_private($self->{key_file});
    };
}
sub host_of ($node) { return ($node // '') =~ s/^[^@]+@//r }     # fleet.nodes entries may still read user@host

# ---- pins: the certificate name each node address showed on first contact -----------------------

sub pins ($self) {
    my $f = $self->{pins_file};
    my $d = -f $f ? eval { YAML::XS::Load(slurp($f)) } : undef;
    $d = {} unless ref $d eq 'HASH';
    $d->{nodes} = {} unless ref $d->{nodes} eq 'HASH';
    return $d;
}
sub pin ($self, $host) { my $p = $self->pins->{nodes}{$host}; return ref $p eq 'HASH' ? $p : undef }
sub _save_pins ($self, $d) {
    my $f = $self->{pins_file};
    $self->_pins_dir;
    spew_atomic($f, "# Hearth: the certificate name each node showed on first contact (hearth fleet nodes; hearth fleet forget <node> clears one). Not configuration.\n" . YAML::XS::Dump($d), 0600);
}
sub _pins_dir ($self) {
    my $dir = $self->{pins_file} =~ s{/[^/]+$}{}r;
    unless (-d $dir) { make_path($dir, { mode => 0700 }); chmod 0700, $dir }
    return $dir;
}
# every read-modify-write of the pins under one lock: the fleet overview asks the nodes in parallel
# (forked children, each recording its node), and two writers must not lose each other's pin
sub _pins_lock ($self) {
    my $lock = $self->{pins_file} . '.lock';
    $self->_pins_dir;
    open my $fh, '>>', $lock or die "open $lock: $!\n";
    flock($fh, LOCK_EX) or die "lock $lock: $!\n";
    return $fh;     # released when it goes out of scope
}
# a contact with the node: its name (and version) recorded, the file written only when a field changed
# or the last write is over a minute old (follow polls every 2 s; the file is not a heartbeat)
sub remember ($self, $host, %f) {
    my $lock = $self->_pins_lock;
    my $d = $self->pins;
    my $now = $self->{now}->();
    my $p = $d->{nodes}{$host};
    my $changed = !$p;
    $p = $d->{nodes}{$host} = { first_seen => $now } unless $p;
    for (grep { defined $f{$_} } keys %f) { $changed++ if ($p->{$_} // '') ne $f{$_}; $p->{$_} = $f{$_} }
    my $stale = !defined $p->{last_contact} || $now - $p->{last_contact} >= 60;
    $p->{last_contact} = $now;
    $self->_save_pins($d) if $changed || $stale;
    return $p;
}
# a name asserted by hand (hearth fleet trust): the pin, marked by_hand, replaces whatever was pinned
sub trust ($self, $host, $name) {
    my $lock = $self->_pins_lock;
    my $d = $self->pins;
    my $old = $d->{nodes}{$host};
    my $p = $d->{nodes}{$host} = { first_seen => $self->{now}->(), name => lc $name, by_hand => 1,
                                   (ref $old eq 'HASH' && ($old->{name} // '') eq lc $name ? (map { $_ => $old->{$_} } grep { defined $old->{$_} } qw(first_seen hearthd last_contact)) : ()) };
    $self->_save_pins($d);
    return $p;
}
sub forget ($self, $host) {
    my $lock = $self->_pins_lock;
    my $d = $self->pins;
    return 0 unless delete $d->{nodes}{$host};
    $self->_save_pins($d);
    return 1;
}

# ---- one request ------------------------------------------------------------------------------------

# { status, reason, headers, content, json, exit, name, names, error, refused }
#   error    one line: nothing could be asked (no listener, a certificate problem, a pin mismatch)
#   refused  the listener's reason (HTTP 401), with the error line set too
sub request ($self, $node, $method, $path, $body = undef, %o) {
    my $host = host_of($node);
    my $port = $self->port;
    my $pk;
    unless ($o{unsigned}) { $pk = eval { $self->key } or return { error => errmsg($@) } }
    my ($sock, $err) = $self->_connect_patiently($host, $port, verify => 1);
    return { error => $err } unless $sock;
    my @names = $self->_peer_names($sock);
    my $pin = $self->pin($host);
    if ($pin && !cert_covers(\@names, $pin->{name})) {
        close $sock;
        my $carries = join(', ', @names) || 'no name';
        return { error => $pin->{by_hand}
            ? "$host: the certificate does not carry $pin->{name}, the name trusted by hand; it carries $carries (sudo hearth fleet trust $host <the right name>, or hearth fleet forget $host)"
            : "$host: certificate name changed -- it was $pin->{name}, the certificate now carries $carries (if the node was rebuilt: sudo hearth fleet forget $host)" };
    }
    my $r = $self->_exchange($sock, $host, $port, $method, $path, $body, $pk ? { Hearth::Fleet::Sign::sign($pk, $method, $path, $body // '', $self->{now}->()) } : {});
    return $r if $r->{error};
    $r->{names} = \@names;
    my $claimed = lc($r->{headers}{'x-hearth-node'} // '');
    my $bd = $self->{base_domain};
    if ($pin) { $r->{name} = $pin->{name} }
    elsif (length $claimed && $claimed =~ /\.\Q$bd\E$/ && cert_covers(\@names, $claimed)) {
        $r->{name} = $claimed;
        $r->{pinned} = 1;
    }
    else {
        return { error => "$host: the certificate carries no name of this node under .$bd (" . (join(', ', @names) || 'no name') . ($claimed ? "; it calls itself $claimed" : '') . ") -- is that a Hearth node of this realm? (a node of another realm: sudo hearth fleet trust $host <its name>)" };
    }
    my $hearthd = ref $r->{json} eq 'HASH' ? ($r->{json}{hearthd} // $r->{json}{hearth}) : undef;
    eval { $self->remember($host, name => $r->{name}, (defined $hearthd ? (hearthd => $hearthd) : ())); 1 } or warn 'cannot record the node: ' . errmsg($@) . "\n";
    if ($r->{status} == 401) {
        $r->{refused} = (ref $r->{json} eq 'HASH' ? $r->{json}{error} : undef) // 'refused';
        $r->{refused} =~ s/^refused: //;
        $r->{error} = "$host refused: $r->{refused}" . ($r->{refused} =~ /stale time/ ? ' -- the clocks differ: check NTP on both nodes' : $r->{refused} =~ /unknown key|not allowed/ ? " -- on $host: hearth fleet allow \"<this node's line>\" --from <this node's address>" : '');
    }
    return $r;
}

# the one line for a node without a listener: what to do there, and then here
sub no_listener ($host, $port) { return "no listener on $host:$port (sudo hearth enable fleet there, then hearth fleet allow \"<this line>\" --from <this address>)" }

# a connect that failed for a moment -- the TLS handshake not answered in time (the listener was busy running a
# status for another master: "SSL wants a read first", EAGAIN), the connection reset -- is tried again, 1 s then
# 2 s later, before the node is called unreachable. Refused, no route, no answer at all: no second try. Nothing
# has been sent at this point, so a POST is as safe to retry as a GET. ($sock) or (undef, $why)
sub _transient ($err) { return ($err // '') =~ /wants a (?:read|write)|temporarily unavailable|connection reset|ECONNRESET|EAGAIN/i ? 1 : 0 }
sub _connect_patiently ($self, $host, $port, %o) {
    my $tries = ($self->{retries} // 0) + 1;
    my ($sock, $err, $n) = (undef, undef, 0);
    for my $try (1 .. $tries) {
        $n = $try;
        ($sock, $err) = $self->_connect($host, $port, %o);
        return ($sock) if $sock;
        last if $try == $tries || !_transient($err);
        $self->{sleep}->($try);     # 1 s, then 2 s
    }
    return (undef, $n > 1 && _transient($err) ? "$err (tried $n times)" : $err);     # a final error after a transient one stands as it is
}

# a TLS connection to the node, chain verified (or not: a liveness probe); the host name is not checked
# against the address -- the certificate's names are read and judged by the caller. ($sock) or (undef, $why)
sub _connect ($self, $host, $port, %o) {
    my $t = $self->{timeout};
    my %ssl = (PeerAddr => $host, PeerPort => $port, Proto => 'tcp', Timeout => $t, SSL_hostname => '', SSL_verifycn_scheme => 'none');
    if ($o{verify}) {
        # both roots at once (OpenSSL loads a file and a directory together): the Hearth CA when there is one, the system store always
        $ssl{SSL_verify_mode} = IO::Socket::SSL::SSL_VERIFY_PEER();
        $ssl{SSL_ca_file} = $self->{ca_file} if defined $self->{ca_file} && -f $self->{ca_file};
        $ssl{SSL_ca_path} = $self->{ca_path} if defined $self->{ca_path} && -d $self->{ca_path};
    }
    else { $ssl{SSL_verify_mode} = IO::Socket::SSL::SSL_VERIFY_NONE() }
    local $@;
    my $sock = IO::Socket::SSL->new(%ssl);
    return ($sock) if $sock;
    # what went wrong: the TCP connect (errno), or the TLS handshake (SSL_ERROR)
    my ($refused, $timeout) = ($!{ECONNREFUSED} ? 1 : 0, $!{ETIMEDOUT} ? 1 : 0);
    my $os = "$!";
    my $e = errmsg(($IO::Socket::SSL::SSL_ERROR // '') || ($@ // '') || $os || 'no answer');
    return (undef, "$host: certificate not trusted here ($e) -- the fleet's CA: sudo hearth cert ca export on a node that has it, sudo hearth cert ca import here") if $e =~ /certificate verify failed|unknown ca|self.signed/i;
    return (undef, no_listener($host, $port)) if $refused || "$e $os" =~ /Connection refused|ECONNREFUSED/i;
    return (undef, "no answer from $host:$port in $t s (is fleet enabled there, and its firewall open to this node?)") if $timeout || "$e $os" =~ /timed? ?out/i;
    return (undef, "$host: not a name this node resolves, and not a node of the fleet by name (hearth fleet nodes lists them)") if "$e $os" =~ /configuration failed|Name or service not known|nodename nor servname|Temporary failure in name resolution/i;
    return (undef, "no route to $host ($e)") if "$e $os" =~ /No route|unreachable/i;
    # the TCP connect went through and the TLS handshake did not finish within the timeout: a listener that is
    # there but busy (it runs one hearth status at a time) -- said as such, and tried again by the caller
    return (undef, "cannot connect to $host:$port: the listener did not finish the TLS handshake in $t s -- busy? ($e" . ($os && $e !~ /\Q$os\E/ ? "; $os" : '') . ')') if $e =~ /wants a (?:read|write)/i;
    return (undef, "cannot connect to $host:$port: $e" . ($os && $e !~ /\Q$os\E/ ? " ($os)" : ''));
}

# the DNS names in the peer certificate's subjectAltName, lower-cased
sub _peer_names ($self, $sock) { return _san_names($sock) }
sub _san_names ($sock) {
    my @alt = eval { $sock->peer_certificate('subjectAltNames') };
    my @dns;
    while (my ($type, $v) = splice @alt, 0, 2) { push @dns, lc $v if ($type // 0) == 2 && defined $v }
    return @dns;
}

# HTTP/1.1 over the open socket, Connection: close, the answer read to its end
sub _exchange ($self, $sock, $host, $port, $method, $path, $body, $sig) {
    my $req = "$method $path HTTP/1.1\r\nHost: $host:$port\r\nUser-Agent: hearth/$Hearth::VERSION\r\nAccept: application/json\r\nConnection: close\r\n";
    $req .= "$_: $sig->{$_}\r\n" for sort keys %$sig;
    $req .= "Content-Type: application/json\r\nContent-Length: " . length($body) . "\r\n" if defined $body && length $body;
    $req .= "\r\n" . ($body // '');
    print {$sock} $req or do { close $sock; return { error => "$host: cannot send: $!" } };
    my $buf = '';
    my $sel = IO::Select->new($sock);
    my $deadline = time + ($self->{read_deadline} // $self->{timeout} * 6);    # a status takes hearth a few seconds; a job's log can be long; a remote verb runs as long as it was given
    while (1) {
        last unless $sock->pending || $sel->can_read($self->{read_wait} // $self->{timeout});
        last if time > $deadline;
        my $n = $sock->sysread(my $chunk, 65536);
        last unless $n;
        $buf .= $chunk;
        last if length $buf > ($self->{max_body} // 4_000_000);
    }
    close $sock;
    my ($head, $content) = split /\r?\n\r?\n/, $buf, 2;
    my ($status, $reason) = ($head // '') =~ m{^HTTP/1\.[01] (\d{3}) ?(.*)} ? ($1 + 0, $2) : (0, '');
    return { error => "$host:$port did not answer HTTP (" . (length $buf ? 'garbled answer' : 'no answer') . ')' } unless $status;
    my %h;
    for (split /\r?\n/, $head) { $h{lc $1} = $2 if /^([^:\s]+):\s*(.*?)\s*$/ }
    $content //= '';
    $content = _dechunk($content) if ($h{'transfer-encoding'} // '') =~ /chunked/i;
    my $json = $content =~ /^\s*[\{\[]/ ? eval { JSON::PP->new->decode($content) } : undef;
    return { status => $status, reason => $reason, headers => \%h, content => $content, json => $json, exit => (($h{'x-hearth-exit'} // '') =~ /^\d+$/ ? $h{'x-hearth-exit'} + 0 : undef) };
}
sub _dechunk ($s) {
    my $out = '';
    while ($s =~ s/^([0-9a-fA-F]+)[^\r\n]*\r?\n//) {
        my $n = hex $1;
        last unless $n;
        $out .= substr($s, 0, $n, '');
        $s =~ s/^\r?\n//;
    }
    return $out;
}

# ---- what the verbs use ------------------------------------------------------------------------------

# `hearth --json <what>` on the node, as Hearth::Fleet::ask answers: { node, exit, %json }, or { node, error }
sub ask ($self, $node, $what) {
    die "ask: $what is not one of status, doctor, features, security\n" unless $what =~ /^(status|doctor|features|security)$/;
    # the security facts take a node up to two minutes cold and come back as a few hundred KB: wait for them, and take a big answer
    my $long = $what eq 'security' ? 1 : 0;
    local $self->{read_wait}     = $long ? SECURITY_WAIT : $self->{read_wait};
    local $self->{read_deadline} = $long ? SECURITY_WAIT : $self->{read_deadline};
    local $self->{max_body}      = $long ? SECURITY_BODY : $self->{max_body};
    my $r = $self->request($node, 'GET', "/$what");
    return { node => $node, error => $r->{error} } if $r->{error};
    return { node => $node, error => host_of($node) . " answered HTTP $r->{status}: " . ((ref $r->{json} eq 'HASH' ? $r->{json}{error} : undef) // $r->{reason}) } unless $r->{status} == 200 && defined $r->{json};
    my $j = $r->{json};
    my $age = $r->{headers}{'x-hearth-age'};     # how long ago the node ran the verb: 0 fresh, else served from its cache
    return { node => $node, exit => $r->{exit}, text => $r->{content}, (defined $age && $age =~ /^\d+$/ ? (age => $age + 0) : ()), (ref $j eq 'HASH' ? %$j : (features => $j)) };
}

sub start_job ($self, $node, $what) {
    die "start_job: $what is not apply or upgrade\n" unless $what =~ /^(apply|upgrade)$/;
    my $r = $self->request($node, 'POST', "/jobs/$what", '{}');
    return { node => $node, error => $r->{error} } if $r->{error};
    return { node => $node, busy => $r->{json}{job}, error => host_of($node) . ": $r->{json}{error}" } if $r->{status} == 409 && ref $r->{json} eq 'HASH';
    return { node => $node, error => host_of($node) . " answered HTTP $r->{status}: " . ((ref $r->{json} eq 'HASH' ? $r->{json}{error} : undef) // $r->{reason}) } unless $r->{status} == 202 && ref $r->{json} eq 'HASH' && $r->{json}{job};
    return { node => $node, %{ $r->{json} } };
}

sub job ($self, $node, $id) {
    die "job: '$id' is not a job id\n" unless ($id // '') =~ /^[0-9]{8}-[0-9]{6}-[0-9a-f]{6}$/;
    my $r = $self->request($node, 'GET', "/jobs/$id");
    return { node => $node, error => $r->{error} } if $r->{error};
    return { node => $node, error => host_of($node) . ': no such job ' . $id } if $r->{status} == 404;
    return { node => $node, error => host_of($node) . " answered HTTP $r->{status}: " . ((ref $r->{json} eq 'HASH' ? $r->{json}{error} : undef) // $r->{reason}) } unless $r->{status} == 200 && ref $r->{json} eq 'HASH';
    return { node => $node, %{ $r->{json} } };
}

# start a job and follow it to its end; on_log gets each new piece of the log as it appears
sub run ($self, $node, $what, %o) {
    my $j = $self->start_job($node, $what);
    return $j if $j->{error};
    return $self->follow($node, $j->{job}, %o);
}
sub follow ($self, $node, $id, %o) {
    my $poll = $o{poll} // 2;
    my $deadline = $self->{now}->() + ($o{timeout} // 3600);
    my ($seen, $away, $s) = (0, undef, undef);
    while (1) {
        $s = $self->job($node, $id);
        if ($s->{error}) {
            # the listener may be away for a moment: an upgrade of hearthd restarts it in the middle of the job
            return $s unless $s->{error} =~ /no listener|no answer|cannot connect|did not answer|cannot send/;
            $away //= $self->{now}->();
            return { %$s, error => "$s->{error} -- the listener went away while job $id ran; hearth fleet job " . host_of($node) . " $id looks again" } if $self->{now}->() - $away > ($o{grace} // 90);
            $o{sleep} ? $o{sleep}->($poll) : sleep $poll;
            next;
        }
        $away = undef;
        my $log = $s->{log} // '';
        if (length $log > $seen) { $o{on_log}->(substr($log, $seen)) if $o{on_log}; $seen = length $log }
        last if $s->{state} ne 'running';
        return { node => $node, job => $id, state => 'running', error => host_of($node) . ": job $id still running after " . ($o{timeout} // 3600) . ' s (hearth fleet job ' . host_of($node) . " $id to look again)" } if $self->{now}->() > $deadline;
        $o{sleep} ? $o{sleep}->($poll) : sleep $poll;
    }
    return $s;
}

# ---- a verb run on the node (docs/fleet.md, "One hearth") ----------------------------------------------

# POST /verb { argv, timeout }: `hearth <argv...>` run there as root, no stdin; { node, rc, out, err } -- the node's own exit
# code and output, whole. Dies with the reason when nothing could be run: the node cannot be reached, it refused the key, or it
# refused the verb (enable, apply, ... and any option are not run this way). Options: timeout (seconds the node lets it run,
# default 60, at most 600).
sub verb ($self, $node, $argv, %o) {
    die "verb: argv must be a list with a verb in it\n" unless ref $argv eq 'ARRAY' && @$argv;
    my $t = $o{timeout} // 60;
    local $self->{read_wait} = $t + 40;      # the node answers when the verb is over: wait for it, and for its output
    local $self->{read_deadline} = $t + 40;
    local $self->{max_body} = 16_000_000;
    my $r = $self->request($node, 'POST', '/verb', JSON::PP->new->canonical->encode({ argv => [ map { "$_" } @$argv ], timeout => $t + 0 }));
    my $host = host_of($node);
    die "$r->{error}\n" if $r->{error};
    my $said = ref $r->{json} eq 'HASH' ? $r->{json}{error} : undef;
    die "$host: " . ($said // 'refused') . "\n" if $r->{status} == 403;
    die "$host: " . ($said // 'does not run that feature') . "\n" if $r->{status} == 409;     # the asker's map was stale: Hearth::Fleet asks again
    die "$host answered HTTP $r->{status}: " . ($said // $r->{reason}) . ($r->{status} == 404 ? ' (a hearthd older than remote verbs?)' : '') . "\n" unless $r->{status} == 200 && ref $r->{json} eq 'HASH' && defined $r->{json}{rc};
    return { node => $node, rc => $r->{json}{rc} + 0, out => $r->{json}{out} // '', err => $r->{json}{err} // '' };
}

# ---- DNS-01 proofs through a dns node (docs/fleet.md, "DNS-01 through the listener") -----------------

# the one line for a node whose listener runs no dns feature (it answered 501)
sub _no_dns_line ($host, $text) { return "$host: $text" }

# POST /dns/challenge { name, value } or POST /dns/challenge/clear { name } on the dns node: the TXT record
# _acme-challenge.<name> published there, or removed. { node, ok, name, record, value, node_name } or { node, error }
sub dns_challenge ($self, $node, $what, $name, $value = undef) {
    die "dns_challenge: $what is not set or clear\n" unless ($what // '') =~ /^(set|clear)$/;
    die "dns_challenge: a name is needed\n" unless defined $name && length $name;
    die "dns_challenge: set needs a value\n" if $what eq 'set' && !(defined $value && length $value);
    my $path = $what eq 'set' ? '/dns/challenge' : '/dns/challenge/clear';
    my $body = JSON::PP->new->canonical->encode({ name => lc $name, ($what eq 'set' ? (value => $value) : ()) });
    my $r = $self->request($node, 'POST', $path, $body);
    return { node => $node, error => $r->{error} } if $r->{error};
    my $host = host_of($node);
    my $said = ref $r->{json} eq 'HASH' ? $r->{json}{error} : undef;
    return { node => $node, no_dns => 1, error => _no_dns_line($host, $said // 'this node runs no dns feature: fleet.dns must name one that does') } if $r->{status} == 501;
    return { node => $node, error => "$host refused the challenge: " . ($said // $r->{reason}) } if $r->{status} == 400;
    return { node => $node, error => "$host answered HTTP $r->{status}: " . ($said // $r->{reason}) } unless $r->{status} == 200 && ref $r->{json} eq 'HASH';
    my $j = $r->{json};
    return { node => $node, ok => 1, what => $what, name => $j->{name}, record => $j->{record}, value => $j->{value}, node_name => $j->{node} // $r->{name}, output => $j->{output} // [] };
}

# GET /dns/challenge: will the dns node publish proofs for this one? Tells a refused key (401) from a node
# without the dns feature (501) from one that answers: { node, ok, base_domain, zones, name } or { node, error, refused?,
# no_dns? } -- zones: every zone it publishes proofs for (base_domain and its features.dns.zones; a hearthd from before
# they travelled says base_domain alone)
sub dns_answers ($self, $node) {
    my $r = $self->request($node, 'GET', '/dns/challenge');
    return { node => $node, error => $r->{error}, (defined $r->{refused} ? (refused => $r->{refused}) : ()) } if $r->{error};
    my $host = host_of($node);
    my $said = ref $r->{json} eq 'HASH' ? $r->{json}{error} : undef;
    return { node => $node, no_dns => 1, error => _no_dns_line($host, $said // 'this node runs no dns feature: fleet.dns must name one that does') } if $r->{status} == 501;
    return { node => $node, error => "$host answered HTTP $r->{status}: " . ($said // $r->{reason}) } unless $r->{status} == 200 && ref $r->{json} eq 'HASH';
    my $j = $r->{json};
    my @zones = grep { defined && !ref && length } (ref $j->{zones} eq 'ARRAY' ? @{ $j->{zones} } : defined $j->{base_domain} ? ($j->{base_domain}) : ());
    return { node => $node, ok => 1, base_domain => $j->{base_domain}, zones => [ map { lc } @zones ], name => $r->{name} // $j->{node} };
}

# ---- the realm's certificate bundles (docs/certificates.md "Bundles for the whole realm") -------------------------------

# GET /cert/bundles on a dns node: { node, ok, bundles => [ { name, names, fingerprint, not_before, not_after, issued_by, issued_at } ] } or { node, error }
sub cert_bundles ($self, $node) {
    my $r = $self->request($node, 'GET', '/cert/bundles');
    return { node => $node, error => $r->{error} } if $r->{error};
    my $said = ref $r->{json} eq 'HASH' ? $r->{json}{error} : undef;
    return { node => $node, error => host_of($node) . " answered HTTP $r->{status}: " . ($said // $r->{reason}) . ' (a hearthd older than scope suite?)' } unless $r->{status} == 200 && ref $r->{json} eq 'HASH' && ref $r->{json}{bundles} eq 'ARRAY';
    return { node => $node, ok => 1, bundles => $r->{json}{bundles}, scope => $r->{json}{scope}, name => $r->{name} };
}

# GET /cert/bundle/<name>: the chain and the key of one bundle -- { node, ok, name, names, fullchain, key, fingerprint, issued_by, issued_at, ... } or { node, error }
sub cert_bundle ($self, $node, $name) {
    die "cert_bundle: '$name' is not a bundle name\n" unless ($name // '') =~ /^(?:suite|domains-[1-9][0-9]*)$/;
    my $r = $self->request($node, 'GET', "/cert/bundle/$name");
    return { node => $node, error => $r->{error} } if $r->{error};
    my $said = ref $r->{json} eq 'HASH' ? $r->{json}{error} : undef;
    return { node => $node, error => host_of($node) . ': ' . ($said // "holds no bundle $name") } if $r->{status} == 404;
    return { node => $node, error => host_of($node) . " answered HTTP $r->{status}: " . ($said // $r->{reason}) } unless $r->{status} == 200 && ref $r->{json} eq 'HASH' && defined $r->{json}{fullchain} && defined $r->{json}{key};
    return { node => $node, %{ $r->{json} } };
}

# POST /cert/refresh: tell a node a bundle changed -- it pulls now. { node, ok } or { node, error }
sub cert_refresh ($self, $node) {
    my $r = $self->request($node, 'POST', '/cert/refresh', '{}');
    return { node => $node, error => $r->{error} } if $r->{error};
    my $said = ref $r->{json} eq 'HASH' ? $r->{json}{error} : undef;
    return { node => $node, error => host_of($node) . " answered HTTP $r->{status}: " . ($said // $r->{reason}) } unless $r->{status} == 200 || $r->{status} == 202;
    return { node => $node, ok => 1, ignored => (ref $r->{json} eq 'HASH' ? $r->{json}{ignored} : undef) };
}

# unsigned: is a listener there, and whose
sub healthz ($self, $node) {
    my $r = $self->request($node, 'GET', '/healthz', undef, unsigned => 1);
    return { node => $node, error => $r->{error} } if $r->{error};
    return { node => $node, error => host_of($node) . " answered HTTP $r->{status} to /healthz" } unless $r->{status} == 200 && ref $r->{json} eq 'HASH';
    return { node => $node, ok => 1, hearthd => $r->{json}{hearthd}, name => $r->{name}, names => $r->{names} };
}

# the listener's own liveness probe (Hearth::Fleet::Listener->health): no chain check, no pin, no key;
# { up, answers, hearthd, node, names, error } as Hearth::Daemon expects
sub probe ($class, $host, %o) {
    my $self = ref $class ? $class : $class->new(%o);
    my ($sock, $err) = $self->_connect($host, $o{port} // $self->port, verify => 0);
    return { up => 0, answers => 0, error => $err } unless $sock;
    my @names = _san_names($sock);
    my $r = $self->_exchange($sock, $host, $o{port} // $self->port, 'GET', '/healthz', undef, {});
    return { up => 0, answers => 0, names => \@names, error => $r->{error} } if $r->{error};
    my $j = ref $r->{json} eq 'HASH' ? $r->{json} : {};
    return { up => ($r->{status} == 200 ? 1 : 0), answers => 1, hearthd => $j->{hearthd}, node => $j->{node}, names => \@names, error => ($r->{status} == 200 ? undef : "HTTP $r->{status} $r->{reason}") };
}

1;
