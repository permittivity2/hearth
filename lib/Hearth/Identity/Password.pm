package Hearth::Identity::Password;
use v5.36;

# Password hashing for stored credentials: libc crypt(3) with SHA-512 and
# 100000 rounds ($6$). Verified with the stored string as the salt, so other
# schemes coexist: whatever prefix a stored hash has decides how it is checked
# (bcrypt and yescrypt through crypt(3), argon2 through Crypt::Argon2) -- accounts
# imported from another system keep their passwords.

use constant ROUNDS => 100_000;

sub hash ($pw) {
    die "password must not be empty\n" unless defined $pw && length $pw;
    my $salt = _salt(16);
    my $h = crypt($pw, '$6$rounds=' . ROUNDS . '$' . $salt . '$');
    die "crypt(3) did not produce a SHA-512 hash on this system\n" unless defined $h && $h =~ /^\$6\$/;
    return $h;
}

sub verify ($pw, $hash) {
    return 0 unless defined $pw && defined $hash && length $hash;
    if ($hash =~ /^\$argon2(id|i|d)\$/) {
        # imported from a system that hashed with argon2 (libcrypt-argon2-perl; the login feature installs it)
        return 0 unless eval { require Crypt::Argon2; 1 };
        my $v = $1 eq 'id' ? \&Crypt::Argon2::argon2id_verify : $1 eq 'i' ? \&Crypt::Argon2::argon2i_verify : \&Crypt::Argon2::argon2d_verify;
        return eval { $v->($hash, $pw) } ? 1 : 0;
    }
    my $h = crypt($pw, $hash);
    return (defined $h && length $h == length $hash && $h eq $hash) ? 1 : 0;
}

# verify, spending the same time when there is nothing to check against (an unknown address, a disabled account, an
# account without a password): the sign-in's answer time must not say whether an account exists (security review
# 2026-12-30, #10). The hash below is of a random string nobody knows; with no hash the answer is always 0.
use constant NOBODY => '$6$rounds=100000$3eO1karWTlgCxo15$a0XAQxPe9V774SEww72p6HnvO2E7cnX.qirQmjeASmBuqUrWBmmTeqktiF0qRWtuaXuoxH48/EDl2zyWZYIq30';
sub check ($pw, $hash) {
    return verify($pw, $hash) if defined $hash && length $hash;
    verify((defined $pw && length $pw) ? $pw : 'x', NOBODY);
    return 0;
}

# a stored hash another system made, as `hearth account import` takes it: the kinds crypt(3) or
# Crypt::Argon2 can check (and Dovecot, with the scheme prefix the mail feature adds for argon2)
sub kind_of ($hash) {
    return undef unless defined $hash && $hash =~ /^\S+$/;
    return 'sha512-crypt' if $hash =~ /^\$6\$/;
    return 'sha256-crypt' if $hash =~ /^\$5\$/;
    return 'bcrypt'       if $hash =~ /^\$2[abyx]\$/;
    return 'yescrypt'     if $hash =~ /^\$(y|7)\$/;
    return "argon2$1"     if $hash =~ /^\$argon2(id|i|d)\$/;
    return undef;
}

sub _salt ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9, '.', '/');
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

1;
