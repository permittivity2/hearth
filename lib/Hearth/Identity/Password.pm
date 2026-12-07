package Hearth::Identity::Password;
use v5.36;

# Password hashing for stored credentials: libc crypt(3) with SHA-512 and
# 100000 rounds ($6$). Verified with the stored string as the salt, so a
# later scheme (argon2 via libcrypt-argon2-perl) can coexist: whatever prefix a
# stored hash has decides how it is checked.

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
    my $h = crypt($pw, $hash);
    return (defined $h && length $h == length $hash && $h eq $hash) ? 1 : 0;
}

sub _salt ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9, '.', '/');
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

1;
