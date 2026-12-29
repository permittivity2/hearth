package Hearth::Billing::Signature;
use v5.36;
use Digest::SHA ();

# Stripe's webhook signature (docs/billing.md "Webhooks"): the header `Stripe-Signature: t=<epoch>,v1=<hex>[,v1=<hex>...]`
# where each v1 is HMAC-SHA256 over "<t>.<the raw body>" with the endpoint's signing secret (whsec_..., the whole string
# as the key). Checked on the RAW body exactly as it arrived -- before any JSON decoding: a body decoded and encoded
# again is other bytes and fails -- compared in constant time, and refused when t is further than the tolerance (300 s)
# from now, so a recorded request cannot be replayed later. Several v1 entries (Stripe signs with the old and the new
# secret while a secret is rolled) pass when any one matches.
#
#   my ($ok, $why) = Hearth::Billing::Signature::verify($raw_body, $header, $secret, now => time, tolerance => 300);
#   my $header     = Hearth::Billing::Signature::header($raw_body, $secret, $t);   # what Stripe would send (tests, a replay)

use constant TOLERANCE => 300;

sub sign ($body, $secret, $t) { return Digest::SHA::hmac_sha256_hex("$t." . $body, $secret) }
sub header ($body, $secret, $t = time) { return "t=$t,v1=" . sign($body, $secret, $t) }

# the same length and every byte compared whatever the first difference: no timing says how much of a guess was right
sub equal_ct ($a, $b) {
    return 0 unless defined $a && defined $b && length($a) == length($b);
    my $d = 0;
    $d |= ord(substr($a, $_, 1)) ^ ord(substr($b, $_, 1)) for 0 .. length($a) - 1;
    return $d == 0 ? 1 : 0;
}

sub parse ($header) {
    my (%h, @v1);
    for my $part (split /,/, $header // '') {
        my ($k, $v) = $part =~ /^\s*([a-z0-9]+)=(\S*)\s*$/ or next;
        if ($k eq 'v1') { push @v1, lc $v } else { $h{$k} //= $v }
    }
    return ($h{t}, @v1);
}

# (1, undef) when the body is Stripe's, else (0, the reason in words)
sub verify ($body, $header, $secret, %o) {
    return (0, 'no signing secret here') unless defined $secret && length $secret;
    return (0, 'no Stripe-Signature header') unless defined $header && length $header;
    my ($t, @v1) = parse($header);
    return (0, 'the Stripe-Signature header has no timestamp') unless defined $t && $t =~ /^\d{1,12}$/;
    return (0, 'the Stripe-Signature header has no v1 signature') unless @v1;
    my $now = $o{now} // time;
    my $tol = $o{tolerance} // TOLERANCE;
    return (0, 'the signature is ' . abs($now - $t) . " s from now (more than $tol s): a replay, or a clock that is wrong") if abs($now - $t) > $tol;
    my $want = sign($body // '', $secret, $t);
    my $ok = 0;
    for my $v (@v1) { $ok |= equal_ct($want, $v) }
    return $ok ? (1, undef) : (0, 'the signature does not match the body (another secret, or a body changed on the way)');
}

1;
