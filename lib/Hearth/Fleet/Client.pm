package Hearth::Fleet::Client;
use v5.36;
use IO::Socket::SSL ();
use IO::Select ();
use JSON::PP ();
use YAML::XS ();
use File::Path qw(make_path);
use Hearth;
use Hearth::Fleet::Sign ();
use Hearth::Util qw(slurp spew_atomic errmsg);

# The asking half of the fleet (docs/fleet.md): what `hearth fleet ask|run|nodes` -- and, in
# time, Hearth::Fleet->ask/run_on for the edge, the metrics server and the monitor -- use to
# reach a node's listener (Hearth::Fleet::App) at https://<node>:8470.
#
#   my $c = Hearth::Fleet::Client->for_cli($cli);          # the master key, the fleet's CA, base_domain, the pins
#   my $a = $c->ask($node, 'status');                      # { node, exit, %json } or { node, error }
#   my $j = $c->start_job($node, 'apply');                 # { node, job, what } or { node, error }
#   my $s = $c->job($node, $j->{job});                     # { node, job, state, rc, log, ... } or { node, error }
#   my $r = $c->run($node, 'apply', on_log => sub ($text) { print $text });   # start, follow, { node, job, state, rc, log }
#   my $h = $c->healthz($node);                            # unsigned: { node, ok, hearthd, name } or { node, error }
#
# Every request is signed with /etc/hearth/fleet/master.key (Hearth::Fleet::Sign). The
# connection verifies the node's certificate chain against the Hearth CA when the
# certificates feature runs one here (/etc/hearth/tls/ca.crt), else against the system
# store (Let's Encrypt). A node is addressed by IP, so its certificate is not checked
# against the address: the listener names itself (X-Hearth-Node: <hostname>.<base_domain>),
# that name must be in the certificate and under .<base_domain>, and on first contact it is
# pinned for the node's address in /var/lib/hearth/fleet/nodes.yml -- afterwards the
# certificate must carry the pinned name before a request is sent, or the node is refused
# ("hearth fleet forget <node>" clears a pin). Errors are one line that says what to do:
# no listener there, refused with the listener's reason, a clock out of step.

use constant PORT => 8470;

sub new ($class, %o) {
    return bless {
        key_file    => $o{key_file} // (($ENV{HEARTH_FLEET_DIR} // '/etc/hearth/fleet') . '/master.key'),
        ca_file     => $o{ca_file},                        # undef: the system store
        base_domain => lc($o{base_domain} // 'example.com'),
        pins_file   => $o{pins_file} // (($ENV{HEARTH_FLEET_STATE} // '/var/lib/hearth/fleet') . '/nodes.yml'),
        port        => $o{port} // PORT,
        timeout     => $o{timeout} // 10,
        now         => $o{now} // sub { time },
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
    my $dir = $f =~ s{/[^/]+$}{}r;
    unless (-d $dir) { make_path($dir, { mode => 0700 }); chmod 0700, $dir }
    spew_atomic($f, "# Hearth: the certificate name each node showed on first contact (hearth fleet nodes; hearth fleet forget <node> clears one). Not configuration.\n" . YAML::XS::Dump($d), 0600);
}
sub remember ($self, $host, %f) {
    my $d = $self->pins;
    my $p = $d->{nodes}{$host} //= { first_seen => $self->{now}->() };
    $p->{$_} = $f{$_} for grep { defined $f{$_} } keys %f;
    $p->{last_contact} = $self->{now}->();
    $self->_save_pins($d);
    return $p;
}
sub forget ($self, $host) {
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
    my ($sock, $err) = $self->_connect($host, $port, verify => 1);
    return { error => $err } unless $sock;
    my @names = _san_names($sock);
    my $pin = $self->pin($host);
    if ($pin && !grep { $_ eq $pin->{name} } @names) {
        close $sock;
        return { error => "$host: certificate name changed -- it was $pin->{name}, the certificate now carries " . (join(', ', @names) || 'no name') . " (if the node was rebuilt: sudo hearth fleet forget $host)" };
    }
    my $r = $self->_exchange($sock, $host, $port, $method, $path, $body, $pk ? { Hearth::Fleet::Sign::sign($pk, $method, $path, $body // '', $self->{now}->()) } : {});
    return $r if $r->{error};
    $r->{names} = \@names;
    my $claimed = lc($r->{headers}{'x-hearth-node'} // '');
    my $bd = $self->{base_domain};
    if ($pin) { $r->{name} = $pin->{name} }
    elsif (length $claimed && $claimed =~ /\.\Q$bd\E$/ && grep { $_ eq $claimed } @names) {
        $r->{name} = $claimed;
        $r->{pinned} = 1;
    }
    else {
        return { error => "$host: the certificate carries no name of this node under .$bd (" . (join(', ', @names) || 'no name') . ($claimed ? "; it calls itself $claimed" : '') . ') -- is that a Hearth node of this suite?' };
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

# a TLS connection to the node, chain verified (or not: a liveness probe); the host name is not checked
# against the address -- the certificate's names are read and judged by the caller. ($sock) or (undef, $why)
sub _connect ($self, $host, $port, %o) {
    my $t = $self->{timeout};
    my %ssl = (PeerAddr => $host, PeerPort => $port, Proto => 'tcp', Timeout => $t, SSL_hostname => '', SSL_verifycn_scheme => 'none');
    if ($o{verify}) { $ssl{SSL_verify_mode} = IO::Socket::SSL::SSL_VERIFY_PEER(); $ssl{SSL_ca_file} = $self->{ca_file} if defined $self->{ca_file} }
    else { $ssl{SSL_verify_mode} = IO::Socket::SSL::SSL_VERIFY_NONE() }
    local $@;
    my $sock = IO::Socket::SSL->new(%ssl);
    return ($sock) if $sock;
    # what went wrong: the TCP connect (errno), or the TLS handshake (SSL_ERROR)
    my ($refused, $timeout) = ($!{ECONNREFUSED} ? 1 : 0, $!{ETIMEDOUT} ? 1 : 0);
    my $os = "$!";
    my $e = errmsg(($IO::Socket::SSL::SSL_ERROR // '') || ($@ // '') || $os || 'no answer');
    return (undef, "$host: certificate not trusted here ($e) -- the fleet's CA: sudo hearth cert ca export on a node that has it, sudo hearth cert ca import here") if $e =~ /certificate verify failed|unknown ca|self.signed/i;
    return (undef, "no listener on $host:$port (sudo hearth enable fleet there)") if $refused || "$e $os" =~ /Connection refused|ECONNREFUSED/i;
    return (undef, "no answer from $host:$port in $t s (is fleet enabled there, and its firewall open to this node?)") if $timeout || "$e $os" =~ /timed? ?out/i;
    return (undef, "no route to $host ($e)") if "$e $os" =~ /No route|unreachable|Name or service/i;
    return (undef, "cannot connect to $host:$port: $e" . ($os && $e !~ /\Q$os\E/ ? " ($os)" : ''));
}

# the DNS names in the peer certificate's subjectAltName, lower-cased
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
    my $deadline = time + $self->{timeout} * 6;    # a status takes hearth a few seconds; a job's log can be long
    while (1) {
        last unless $sock->pending || $sel->can_read($self->{timeout});
        last if time > $deadline;
        my $n = $sock->sysread(my $chunk, 65536);
        last unless $n;
        $buf .= $chunk;
        last if length $buf > 4_000_000;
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
    die "ask: $what is not one of status, doctor, features\n" unless $what =~ /^(status|doctor|features)$/;
    my $r = $self->request($node, 'GET', "/$what");
    return { node => $node, error => $r->{error} } if $r->{error};
    return { node => $node, error => host_of($node) . " answered HTTP $r->{status}: " . ((ref $r->{json} eq 'HASH' ? $r->{json}{error} : undef) // $r->{reason}) } unless $r->{status} == 200 && defined $r->{json};
    my $j = $r->{json};
    return { node => $node, exit => $r->{exit}, text => $r->{content}, (ref $j eq 'HASH' ? %$j : (features => $j)) };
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
