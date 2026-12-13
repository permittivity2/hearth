package Hearth::Fleet::Sign;
use v5.36;
use Crypt::PK::Ed25519 ();
use Crypt::Digest::SHA256 qw(sha256_hex);
use Crypt::Misc qw(encode_b64 decode_b64);
use File::Path qw(make_path);
use Hearth::Util qw(slurp spew_atomic valid_ipv4);

# How a fleet request proves who sent it (docs/fleet.md). A master node holds an
# ed25519 key, /etc/hearth/fleet/master.key (root only); its public half travels as
# one line,
#
#   hearth-key ed25519 <base64 of the 32 raw public bytes> <label>
#
# which `hearth fleet allow` puts into fleet.masters on every node the master may
# ask, together with the address(es) it asks from. Every request carries four
# headers:
#
#   X-Hearth-Key        the base64 public key itself (the listener matches it exactly)
#   X-Hearth-Time       unix seconds on the master
#   X-Hearth-Nonce      16 random bytes, base64 -- never reused
#   X-Hearth-Signature  base64 ed25519 over "<time>\n<nonce>\n<METHOD>\n<path>\n<sha256 hex of the body>"
#
# verify() accepts a request only when the key is trusted, the time is within
# WINDOW seconds of this node's clock (either way), the signature checks, the
# caller's address is one the key is allowed from, and the nonce has not been
# seen in the last NONCE_TTL seconds. Pure functions; the nonce memory is an
# object the daemon keeps for its life (one process, never prefork).

use constant WINDOW    => 60;
use constant NONCE_TTL => 300;
use constant ALGO      => 'ed25519';

# ---- keys ---------------------------------------------------------------------------------

# a new key pair: the private key written to $path (the directory 0700, the file 0600, root), the
# public line returned
sub keygen ($path, $label) {
    my $pk = Crypt::PK::Ed25519->new;
    $pk->generate_key;
    my $dir = $path =~ s{/[^/]+$}{}r;
    unless (-d $dir) { make_path($dir, { mode => 0700 }); chmod 0700, $dir }
    spew_atomic($path, ALGO . ' ' . encode_b64($pk->export_key_raw('private')) . "\n", 0600);
    return public_line($path, $label);
}

# the key pair from a private key file
sub load_private ($path) {
    my $text = slurp($path);
    my ($algo, $b64) = $text =~ /^(\S+)\s+(\S+)/ or die "$path is not a fleet key\n";
    die "$path: unknown key type '$algo'\n" unless $algo eq ALGO;
    my $raw = eval { decode_b64($b64) } // '';
    die "$path: the key is damaged\n" unless length $raw == 32;
    my $pk = Crypt::PK::Ed25519->new;
    $pk->import_key_raw($raw, 'private');
    return $pk;
}

sub public_b64 ($pk) { return encode_b64($pk->export_key_raw('public')) }
sub public_line ($path, $label) { return 'hearth-key ' . ALGO . ' ' . public_b64(load_private($path)) . ' ' . ($label =~ s/\s+/_/gr) }

# a public line parsed: { key => <base64>, label => <label> }, or undef when it is not one
sub parse_line ($line) {
    return undef unless defined $line;
    my ($algo, $b64, $label) = $line =~ /^\s*hearth-key\s+(\S+)\s+([A-Za-z0-9+\/=]+)\s*(\S*)\s*$/ or return undef;
    return undef unless $algo eq ALGO;
    my $raw = eval { decode_b64($b64) } // '';
    return undef unless length $raw == 32;
    return { key => $b64, label => (length $label ? $label : 'unnamed') };
}

# fleet.masters from the config (the `fleet` block), each entry { key: "<public line>", from: [addr, ...] }:
# (\@trusted, \@bad) -- the good entries as verify() wants them, { key, label, from }, and one line of
# words for each entry that is not one
sub parse_masters ($fleet) {
    my $m = ref $fleet eq 'HASH' ? $fleet->{masters} : undef;
    my (@good, @bad);
    my $i = 0;
    for my $e (ref $m eq 'ARRAY' ? @$m : defined $m ? ($m) : ()) {
        $i++;
        if (ref $e ne 'HASH') { push @bad, "entry $i is not a mapping with key and from"; next }
        my $p = parse_line($e->{key});
        unless ($p) { push @bad, "entry $i: key is not a 'hearth-key ed25519 <base64> <label>' line"; next }
        my $from = $e->{from};
        my @from = ref $from eq 'ARRAY' ? @$from : defined $from && length $from ? ($from) : ();
        my @badaddr = grep { !/^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?$/ } @from;
        if (@badaddr) { push @bad, "$p->{label}: from has an address that is not IPv4 (@badaddr)"; next }
        unless (@from) { push @bad, "$p->{label}: no from address -- it may ask from nowhere"; next }
        push @good, { %$p, from => \@from };
    }
    return (\@good, \@bad);
}

# ---- signing ------------------------------------------------------------------------------

sub new_nonce () {
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, 16 or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return encode_b64($bytes);
}

sub signing_string ($method, $path, $body, $time, $nonce) {
    return "$time\n$nonce\n" . uc($method) . "\n$path\n" . sha256_hex($body // '');
}

# the four headers for one request; $time and $nonce default to now and a fresh nonce
sub sign ($pk, $method, $path, $body = '', $time = undef, $nonce = undef) {
    $time //= time;
    $nonce //= new_nonce();
    my $sig = $pk->sign_message(signing_string($method, $path, $body, $time, $nonce));
    return ('X-Hearth-Key' => public_b64($pk), 'X-Hearth-Time' => "$time", 'X-Hearth-Nonce' => $nonce, 'X-Hearth-Signature' => encode_b64($sig));
}

# ---- verifying ----------------------------------------------------------------------------

# $trusted: [ { key => <base64>, label => ..., from => [addr, addr/bits, ...] }, ... ]
# $headers: { 'X-Hearth-Key' => ..., ... } (the four headers; case as given)
# returns (1, $entry) for a good request, (0, $reason) otherwise -- the reason is for the caller
# and the log, in words that say what is wrong
sub verify ($trusted, $headers, $method, $path, $body, $peer, $now, $nonces) {
    my %h = map { lc($_) => $headers->{$_} } keys %$headers;
    my ($key, $time, $nonce, $sig) = map { $h{"x-hearth-$_"} } qw(key time nonce signature);
    return (0, 'unsigned request') unless grep { defined && length } ($key, $time, $nonce, $sig);
    return (0, 'incomplete signature (one of X-Hearth-Key, -Time, -Nonce, -Signature is missing)') unless 4 == grep { defined && length } ($key, $time, $nonce, $sig);
    my ($entry) = grep { ($_->{key} // '') eq $key } @$trusted;
    return (0, 'unknown key') unless $entry;
    return (0, 'bad time header') unless $time =~ /^\d+$/;
    my $skew = $time - $now;
    if (abs($skew) > WINDOW) {
        return (0, sprintf('stale time: the request is %d s %s this node\'s clock (allowed %d s either way)', abs($skew), $skew < 0 ? 'behind' : 'ahead of', WINDOW));
    }
    my $raw = eval { decode_b64($key) } // '';
    return (0, 'the trusted key is damaged (fleet.masters)') unless length $raw == 32;
    my $pk = Crypt::PK::Ed25519->new;
    $pk->import_key_raw($raw, 'public');
    my $sigraw = eval { decode_b64($sig) } // '';
    return (0, 'bad signature') unless length $sigraw == 64 && $pk->verify_message($sigraw, signing_string($method, $path, $body, $time, $nonce));
    return (0, 'bad nonce (16 random bytes, base64)') unless $nonce =~ /^[A-Za-z0-9+\/=]{22,}$/;
    return (0, "address $peer not allowed for the key of $entry->{label}") unless address_allowed($peer, $entry->{from} // []);
    return (0, 'replayed nonce') if $nonces->seen($nonce, $now);
    return (1, $entry);
}

# is $addr one of the addresses or networks in @$from (IPv4 only, as the fleet's planes are)
sub address_allowed ($addr, $from) {
    return 0 unless valid_ipv4($addr // '');
    my $a = _ip($addr);
    for my $net (@$from) {
        my ($ip, $bits) = ($net // '') =~ m{^([\d.]+)(?:/(\d{1,2}))?$} or next;
        next unless valid_ipv4($ip);
        $bits //= 32;
        next if $bits > 32;
        my $mask = $bits == 0 ? 0 : (0xFFFFFFFF << (32 - $bits)) & 0xFFFFFFFF;
        return 1 if ($a & $mask) == (_ip($ip) & $mask);
    }
    return 0;
}
sub _ip ($s) { return unpack('N', pack('C4', split /\./, $s)) }

# ---- the nonce memory ----------------------------------------------------------------------

package Hearth::Fleet::Sign::Nonces;
use v5.36;

sub new ($class, %o) { return bless { ttl => $o{ttl} // Hearth::Fleet::Sign::NONCE_TTL, seen => {}, pruned => 0 }, $class }

# 1 when the nonce was used within ttl seconds; otherwise it is remembered and 0 is returned
sub seen ($self, $nonce, $now) {
    $self->prune($now) if $now - $self->{pruned} >= 60 || keys %{ $self->{seen} } > 10000;
    return 1 if ($self->{seen}{$nonce} // 0) > $now;
    $self->{seen}{$nonce} = $now + $self->{ttl};
    return 0;
}
sub prune ($self, $now) {
    my $s = $self->{seen};
    delete @{$s}{ grep { $s->{$_} <= $now } keys %$s };
    $self->{pruned} = $now;
    return scalar keys %$s;
}
sub count ($self) { return scalar keys %{ $self->{seen} } }

1;
