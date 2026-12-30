package Hearth::Registrar::Seal;
use v5.36;
use Crypt::Misc qw(encode_b64 decode_b64);
use Crypt::KeyDerivation qw(hkdf);
use Crypt::AuthEnc::GCM qw(gcm_encrypt_authenticate gcm_decrypt_verify);
use Crypt::PRNG qw(random_bytes);
use Hearth::Util ();

# A registrar account's key on its way from the API to the node that holds the domains vip (docs/domains.md "Registrar
# accounts"): the API holds no registrar key and asks no node directly, so the key travels inside the fleet request
# domains.registrar-add -- sealed, never in the clear: AES-256-GCM under a key derived (HKDF-SHA256, its own label) from the
# realm's login secret (/etc/hearth/secrets/login.secret, which hearth export | import carries to every node), bound to the
# account's name and the request's own reference (a sealed key opens for that account and that request only). The node
# opens it, writes the key file, and the request's sealed copy is removed from the queue the same minute
# (Hearth::Domains::scrub_sealed_keys). Nothing here prints or logs a key.
#
#   seal($plain, $kek, $name, $ref)   -> 'v1:<base64>'
#   open_sealed($sealed, $kek, $name, $ref) -> the plain text, or dies with a sentence (never the key)
#   login_secret()                    -> the realm's login secret, from its file (dies with the sentence)
#   new_ref()                         -> a fresh reference for a request (hex)

use constant LABEL => 'hearth registrar key';

sub login_secret () { return Hearth::Util::read_secret(($ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets') . '/login.secret') }
sub new_ref () { return unpack 'H*', random_bytes(16) }
sub _key ($kek) {
    die "no login secret to seal a registrar key with (/etc/hearth/secrets/login.secret: hearth export | import carries it)\n" unless defined $kek && length $kek;
    return hkdf($kek, '', 'SHA256', 32, LABEL);
}
sub _aad ($name, $ref) { return join "\0", LABEL, $name // '', $ref // '' }
sub seal ($plain, $kek, $name, $ref) {
    my $iv = random_bytes(12);
    my ($ct, $tag) = gcm_encrypt_authenticate('AES', _key($kek), $iv, _aad($name, $ref), $plain);
    return 'v1:' . encode_b64($iv . $tag . $ct);
}
sub open_sealed ($sealed, $kek, $name, $ref) {
    my ($b64) = ($sealed // '') =~ /^v1:([A-Za-z0-9+\/=]+)$/ or die "the sealed key is not in a form this hearthd reads\n";
    my $raw = decode_b64($b64);
    die "the sealed key is too short to be one\n" unless length $raw > 28;
    my ($iv, $tag, $ct) = (substr($raw, 0, 12), substr($raw, 12, 16), substr($raw, 28));
    my $pt = gcm_decrypt_verify('AES', _key($kek), $iv, _aad($name, $ref), $ct, $tag);
    die "the sealed key does not open here: this node's login secret is not the one the API sealed it with (hearth export | import carries the realm's), or the request was altered\n" unless defined $pt;
    return $pt;
}

1;
