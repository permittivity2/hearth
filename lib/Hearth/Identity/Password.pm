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

# ---- a new password too easy to guess (docs/login.md "Passwords") ----
# Every door where a person or an administrator CHOOSES a password asks weak() after its own length check (10 or more):
# the account page, a reset or invitation link, the admin page, the API and `hearth account add|passwd`. Existing
# passwords are never re-checked. undef when the password is fine, else a short reason the door shows after "That
# password is too easy to guess: ". Rules, all local (no list is fetched, nothing leaves the node):
#   - one of the commonest passwords of 10 characters or more (the list below, lowercased);
#   - a common word or the person's own address, name or the realm's name with only digits or punctuation around it
#     ("Password123!", "P@ssw0rd2026", "ann1990!!" for ann@..., "example2026" in the realm example.com);
#   - a run along the keyboard or the digits, or one or two characters repeated ("1234567890", "qwertyuiop", "abababab12").
# context: email => the account's address, name => its display name, realm => the base domain
use constant COMMON => [qw(
    1234567890 0123456789 0987654321 9876543210 1111111111 0000000000 1234512345 1122334455 1234567891 12345678910
    qwertyuiop asdfghjkl; 1q2w3e4r5t 1qaz2wsx3edc qazwsxedcrfv zaq12wsxcde3 q1w2e3r4t5 1q2w3e4r5t6y qwerty12345 qwerty123456
    a123456789 abcd123456 abc1234567 123456789a 123456abcd 123qweasdzxc 1234qwerasdf qwer1234asdf zxcvbnm123 asdf1234qwer
    iloveyou12 iloveyou123 trustno1234 letmein123 welcome123 password12 password123 password1234 passw0rd123 changeme123
    football123 baseball123 sunshine123 princess123 superman123 starwars123 michael123 jennifer123 computer123 whatever123
    administrator admin12345 admin123456 rootroot12 testtest12 test123456 guest12345 default123 secret1234 monkey1234
)];
use constant WORDS => [qw(
    password passwort passwd pass word qwerty asdf zxcv letmein welcome iloveyou admin administrator root user guest test
    login logon secret default changeme master monkey dragon football baseball soccer hockey sunshine princess trustno
    superman batman starwars hello freedom whatever shadow michael jennifer computer internet abc abcd
    love lovely summer winter spring autumn
)];
my %COMMON = map { $_ => 1 } @{+COMMON};
my %WORDS  = map { $_ => 1 } @{+WORDS};
my @RUNS = ('01234567890', '09876543210', 'abcdefghijklmnopqrstuvwxyz', 'zyxwvutsrqponmlkjihgfedcba',
            'qwertyuiop', 'poiuytrewq', 'asdfghjkl', 'lkjhgfdsa', 'zxcvbnm', 'mnbvcxz', '1qaz2wsx3edc4rfv5tgb', '1q2w3e4r5t6y7u8i9o0p');
my %LEET = ('@' => 'a', '4' => 'a', '3' => 'e', '1' => 'i', '!' => 'i', '0' => 'o', '$' => 's', '5' => 's', '7' => 't', '+' => 't');

sub _run_or_repeat ($x) {
    return 0 unless length $x >= 4;
    return 1 if keys %{{ map { $_ => 1 } split //, $x }} <= 2;                         # aaaaaaaaaa, abababab, 1212121212
    for my $run (@RUNS) { return 1 if index($run x 3, $x) >= 0 }                       # 1234567890, qwertyuiop, 7890123456
    return 0;
}
sub weak ($pw, %ctx) {
    return undef unless defined $pw && length $pw;
    my $lc = lc $pw;
    return 'it is one of the commonest passwords' if $COMMON{$lc};
    return 'it is a run along the keyboard or a repeat' if _run_or_repeat($lc);
    # the middle once the digits and punctuation around it are taken off, also read with the usual swaps (@ for a, 0 for o)
    my $core = $lc =~ s/^[\W\d_]+//r =~ s/[\W\d_]+$//r;
    my $pcore = join '', map { $LEET{$_} // $_ } split //, $core;
    my %own;
    if (defined $ctx{email} && $ctx{email} =~ /^([^@\s]+)\@(\S+)$/) {
        my ($local, $domain) = (lc $1, lc $2);
        $own{$_} = 1 for grep { length >= 3 } ($local, $local =~ s/[\W\d_]+//gr, split(/[._+-]+/, $local));
        $own{$_} = 1 for grep { length >= 3 } split /\./, $domain =~ s/\.[^.]+$//r;
    }
    for my $d (grep { defined && length } $ctx{realm}, ($ctx{email} // '') =~ /\@(\S+)$/) {
        $own{$_} = 1 for grep { length >= 3 } (lc $d, lc($d) =~ s/[\W\d_]+//gr, split /\./, lc($d) =~ s/\.[^.]+$//r);
    }
    if (defined $ctx{name} && length $ctx{name}) { $own{$_} = 1 for grep { length >= 3 } split /[^a-z]+/, lc $ctx{name}; my $n = lc($ctx{name}) =~ s/[^a-z]+//gr; $own{$n} = 1 if length $n >= 3 }
    for my $c ($core, $pcore) {
        next unless length $c;
        return 'it is a common word with digits or symbols around it' if $WORDS{$c} || $WORDS{ $c =~ s/[\W\d_]+//gr };
        return 'it is built from your own address, name or the site\'s name' if $own{$c} || $own{ $c =~ s/[\W\d_]+//gr };
        return 'it is a run along the keyboard or a repeat' if _run_or_repeat($c);
    }
    # nothing but digits and a word of the lists or the person's own (2026annpassword, ann-ann-ann-1)
    my $letters = $pcore =~ s/[^a-z]+//gr;
    return 'it is a common word with digits or symbols around it' if length $letters && ($WORDS{$letters} || _repeat_of_words($letters, \%WORDS));
    return 'it is built from your own address, name or the site\'s name' if length $letters && ($own{$letters} || _repeat_of_words($letters, \%own));
    return undef;
}
# the letters are one listed word said twice or more (passwordpassword, annann)
sub _repeat_of_words ($x, $set) {
    for my $w (keys %$set) { next unless length $w && length($x) % length($w) == 0 && length($x) > length($w); return 1 if $x eq $w x (length($x) / length($w)) }
    return 0;
}
# the sentence a door shows: undef, or "That password is too easy to guess: <reason>. ..."
sub weak_words ($pw, %ctx) {
    my $why = weak($pw, %ctx) // return undef;
    return "That password is too easy to guess: $why. A few unrelated words make a strong one.";
}

sub _salt ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9, '.', '/');
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

1;
