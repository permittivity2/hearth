package Hearth::Identity::TOTP;
use v5.36;
use Crypt::Mac::HMAC qw(hmac);
use Crypt::Misc qw(encode_b32r decode_b32r encode_b64 decode_b64);
use Crypt::KeyDerivation qw(hkdf);
use Crypt::AuthEnc::GCM qw(gcm_encrypt_authenticate gcm_decrypt_verify);
use Crypt::PRNG qw(random_bytes);
use Hearth::Util ();

# The arithmetic of the second factor (docs/login.md, "The second factor"): time-based one-time codes as the
# authenticator apps make them (RFC 6238 over RFC 4226 -- HMAC-SHA1 of the 30-second step, six digits), the
# key for the app (160 random bits as 32 base32 letters, the shape every app reads from a QR or typed in), the
# otpauth:// link the QR carries, the recovery codes, and the sealing of the app's key at rest. Pure functions;
# Hearth::Identity::Store keeps the rows. Everything here is CryptX (libcryptx-perl, which hearthd depends on
# already): no new package for the HMAC, the base32 or the cipher.
#
#   my $secret = new_secret();                       # 'JBSWY3DPEHPK3PXP...' (32 letters)
#   code($secret, time)                              # '492039'
#   my $step = verify($secret, '492039', time, $last_step)   # the step the code belongs to, or undef
#   otpauth($secret, 'you@example.com', 'example.com')
#   recovery_code()                                  # 'K7PQ2-XM4HC'
#   seal($secret, $login_secret) / unseal($sealed, $login_secret)

use constant STEP   => 30;      # seconds a code lives (what the apps assume)
use constant DIGITS => 6;
use constant DRIFT  => 1;       # steps either way a code is still taken: a phone's clock half a minute off

# the app's key: 20 random bytes (RFC 4226's recommended size) as base32 -- uppercase, no padding
sub new_secret () { return encode_b32r(random_bytes(20)) }

# the code for a time (RFC 6238); digits, step and hash may be set, as the RFC's test vectors need
sub code ($secret, $time = time, %o) {
    return counter_code(decode_b32r($secret), int($time / ($o{step} // STEP)), $o{digits} // DIGITS, $o{hash} // 'SHA1');
}
# the code for a counter (RFC 4226's dynamic truncation)
sub counter_code ($key, $counter, $digits = DIGITS, $hash = 'SHA1') {
    my $mac = hmac($hash, $key, pack('Q>', $counter));
    my $off = ord(substr($mac, -1)) & 0x0f;
    my $n = unpack('N', substr($mac, $off, 4)) & 0x7fffffff;
    return sprintf("%0${digits}d", $n % (10 ** $digits));
}
# what a person typed, as digits: spaces and dashes go (apps show codes as '492 039')
sub normalize ($code) { my $c = $code // ''; $c =~ s/[\s-]+//g; return $c }
# the step a code is good for -- this one, the one before, the one after -- or undef. Every candidate is compared, in
# constant time, so nothing is learned from how long it took; a step at or before $last is refused: a code is accepted
# once, and an attacker who saw it typed cannot replay it inside its half-minute
sub verify ($secret, $code, $time = time, $last = undef) {
    my $c = normalize($code);
    return undef unless $c =~ /^\d{6}$/;
    my $key = eval { decode_b32r($secret) } // return undef;
    my $now = int($time / STEP);
    my $hit;
    for my $s ($now - DRIFT .. $now + DRIFT) { $hit //= $s if Hearth::Util::same_string(counter_code($key, $s), $c) }
    return undef unless defined $hit;
    return undef if defined $last && $hit <= $last;
    return $hit;
}
# the link the QR carries: label 'issuer:account', the issuer again as a parameter (what the apps file the entry under)
sub otpauth ($secret, $email, $issuer) {
    return 'otpauth://totp/' . _esc("$issuer:$email") . "?secret=$secret&issuer=" . _esc($issuer) . '&algorithm=SHA1&digits=' . DIGITS . '&period=' . STEP;
}
sub _esc ($s) { return $s =~ s/([^A-Za-z0-9\-._~:@])/sprintf('%%%02X', ord $1)/ger }

# a recovery code: ten symbols from an alphabet without look-alikes (no 0/O, 1/I/L), in two groups -- fifty bits, typed
# once; case, spaces and dashes are ignored when it is typed back (normalize_recovery)
my @RC = split //, 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';     # 32 symbols: a byte modulo 32 has no bias
sub recovery_code () {
    my $s = join '', map { $RC[ ord($_) % @RC ] } split //, random_bytes(10);
    return substr($s, 0, 5) . '-' . substr($s, 5, 5);
}
sub normalize_recovery ($code) { my $c = uc($code // ''); $c =~ s/[\s-]+//g; return $c }

# The key at rest: AES-256-GCM under a key derived (HKDF-SHA256, a fixed label) from the suite's login secret, which
# every login and api node holds (/etc/hearth/secrets/login.secret, carried by hearth export | import), a fresh
# 12-byte nonce each time; stored as 'v1:' + base64(nonce . tag . ciphertext). A copy of the database alone gives up
# no keys; a login secret replaced by hand leaves every app key unreadable, and unseal says so.
sub seal ($plain, $kek) {
    my $iv = random_bytes(12);
    my ($ct, $tag) = gcm_encrypt_authenticate('AES', _key($kek), $iv, 'hearth second factor', $plain);
    return 'v1:' . encode_b64($iv . $tag . $ct);
}
sub unseal ($sealed, $kek) {
    my ($b64) = ($sealed // '') =~ /^v1:([A-Za-z0-9+\/=]+)$/ or die "the stored key is not in a form this hearthd reads\n";
    my $raw = decode_b64($b64);
    die "the stored key is too short to be one\n" unless length $raw > 28;
    my ($iv, $tag, $ct) = (substr($raw, 0, 12), substr($raw, 12, 16), substr($raw, 28));     # plain copies: the XS misreads a substr lvalue
    my $pt = gcm_decrypt_verify('AES', _key($kek), $iv, 'hearth second factor', $ct, $tag);
    die "the stored key does not open with this node's login secret (was /etc/hearth/secrets/login.secret replaced? hearth export | import carries the suite's)\n" unless defined $pt;
    return $pt;
}
sub _key ($kek) {
    die "no login secret to seal the second factor's key with (/etc/hearth/secrets/login.secret: hearth enable login makes it, hearth export | import carries it)\n" unless defined $kek && length $kek;
    return hkdf($kek, '', 'SHA256', 32, 'hearth second factor');
}

1;
