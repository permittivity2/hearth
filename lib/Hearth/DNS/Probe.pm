package Hearth::DNS::Probe;
use v5.36;
use IO::Socket::INET;
use IO::Select;

# A small DNS client (UDP, one question) for `hearth dns test` and status:
# query($server, $name, $type) -> { rcode, aa, answers => [ { name, type, ttl, data } ] }
# or dies with a one-line message. Pure core Perl; A, AAAA, NS, SOA, CNAME, MX,
# TXT, PTR, SRV and CAA data are decoded, anything else is hex.

my %TYPE = (A => 1, NS => 2, CNAME => 5, SOA => 6, PTR => 12, MX => 15, TXT => 16, AAAA => 28, SRV => 33, CAA => 257, ANY => 255);
my %NAME = reverse %TYPE;
my %RCODE = (0 => 'NOERROR', 1 => 'FORMERR', 2 => 'SERVFAIL', 3 => 'NXDOMAIN', 4 => 'NOTIMP', 5 => 'REFUSED');

sub build ($name, $type, $id = int(rand 65535)) {
    my $t = $TYPE{ uc $type } // die "unknown record type '$type'\n";
    my $q = pack('n6', $id, 0x0100, 1, 0, 0, 0);          # id, RD, 1 question
    $q .= join('', map { pack('C/a*', $_) } grep { length } split /\./, $name) . "\0";
    $q .= pack('n2', $t, 1);
    return ($id, $q);
}

sub query ($server, $name, $type = 'A', $timeout = 2) {
    my ($host, $port) = $server =~ /^(.*?)(?::(\d+))?$/;
    $port //= 53;
    my ($id, $pkt) = build($name, $type);
    my $sock = IO::Socket::INET->new(Proto => 'udp', PeerAddr => $host, PeerPort => $port) or die "cannot reach $server: $@\n";
    $sock->send($pkt) or die "cannot send to $server: $!\n";
    my $sel = IO::Select->new($sock);
    $sel->can_read($timeout) or die "no answer from $server within ${timeout}s\n";
    $sock->recv(my $buf, 4096) // die "receive from $server failed: $!\n";
    return parse($buf, $id);
}

sub parse ($buf, $want_id = undef) {
    die "short answer\n" if length $buf < 12;
    my ($id, $flags, $qd, $an, $ns, $ar) = unpack 'n6', $buf;
    die "answer id mismatch\n" if defined $want_id && $id != $want_id;
    my $off = 12;
    for (1 .. $qd) { (undef, $off) = _name($buf, $off); $off += 4 }
    my @answers;
    for (1 .. $an) {
        my ($n, $o) = _name($buf, $off);
        my ($t, $class, $ttl, $len) = unpack 'n2 N n', substr($buf, $o, 10);
        my $rdata = substr($buf, $o + 10, $len);
        push @answers, { name => $n, type => ($NAME{$t} // $t), ttl => $ttl, data => _rdata($buf, $o + 10, $t, $rdata) };
        $off = $o + 10 + $len;
    }
    return { rcode => ($RCODE{ $flags & 0xF } // ($flags & 0xF)), aa => (($flags >> 10) & 1), answers => \@answers };
}

sub _name ($buf, $off) {
    my @labels;
    my $jumped;
    my $ret = $off;
    for (1 .. 128) {
        my $len = ord substr($buf, $off, 1);
        if ($len == 0) { $off++; last }
        if (($len & 0xC0) == 0xC0) {
            my $ptr = unpack('n', substr($buf, $off, 2)) & 0x3FFF;
            $ret = $off + 2 unless $jumped;
            $jumped = 1;
            $off = $ptr;
            next;
        }
        push @labels, substr($buf, $off + 1, $len);
        $off += 1 + $len;
    }
    return (join('.', @labels), ($jumped ? $ret : $off));
}

sub _rdata ($buf, $off, $t, $rd) {
    return join('.', unpack 'C4', $rd) if $t == 1;
    return join(':', unpack '(H4)8', $rd) =~ s/(^|:)0+(?=[0-9a-f])/$1/gr if $t == 28;
    return (_name($buf, $off))[0] if $t == 2 || $t == 5 || $t == 12;
    if ($t == 6) { my ($m, $o) = _name($buf, $off); my ($r, $o2) = _name($buf, $o); my @n = unpack 'N5', substr($buf, $o2, 20); return "$m $r @n" }
    if ($t == 15) { my ($pref) = unpack 'n', $rd; return "$pref " . (_name($buf, $off + 2))[0] }
    if ($t == 16) { my @s; my $p = 0; while ($p < length $rd) { my $l = ord substr($rd, $p, 1); push @s, substr($rd, $p + 1, $l); $p += 1 + $l } return join ' ', map { "\"$_\"" } @s }
    if ($t == 33) { my ($pr, $w, $po) = unpack 'n3', $rd; return "$pr $w $po " . (_name($buf, $off + 6))[0] }
    if ($t == 257) { my ($flags, $tl) = unpack 'C2', $rd; return "$flags " . substr($rd, 2, $tl) . ' "' . substr($rd, 2 + $tl) . '"' }     # flags, tag, value: 0 issue "ca.example"
    return unpack 'H*', $rd;
}

1;
