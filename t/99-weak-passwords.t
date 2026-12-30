# A new password too easy to guess (docs/login.md "Passwords"; the security review of 2026-12-30, finding 5):
# Hearth::Identity::Password::weak -- the commonest passwords, a common word or the person's own address, name or the
# realm's name with digits or symbols around it (also with the usual swaps, @ for a, 0 for o), keyboard runs and
# repeats -- refused at every door where a password is chosen; ordinary long ones pass.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Identity::Password ();

my %ctx = (email => 'ann.lee@example.com', name => 'Ann Lee', realm => 'example.com');
my @weak = ('password12', 'Password123!', 'P@ssw0rd2026', 'passw0rd!!', '1234567890', '0987654321', 'qwertyuiop', 'QWERTYuiop12',
            '1q2w3e4r5t', 'aaaaaaaaaa', 'abababab12', '1212121212', 'iloveyou12', 'Welcome2026!', 'letmein!!!!', 'passwordpassword',
            'ann.lee2026', 'annlee12345', 'Example2026!', 'example.com1', 'Sunsh1ne!!2026', 'ANNANNANN1');
my @fine = ('ci-password', 'mon-password', 'user-password', 'admin-made-pass-1', 'a long test password', 'open sesame',
            'correct horse battery staple', 'new sesame pw!', 'a brand new one', 'Tr0ub4dor&3x', '7hX!q9zLp2', 'violet-canyon-42');
for my $p (@weak) { ok defined Hearth::Identity::Password::weak($p, %ctx), "refused: $p" }
for my $p (@fine) { is Hearth::Identity::Password::weak($p, %ctx), undef, "fine: $p" }
is Hearth::Identity::Password::weak('annlee12345'), undef, 'without the context the person\'s own name is not known';
like Hearth::Identity::Password::weak('ann.lee2026', %ctx), qr/own address, name or the site's name/, 'the reason names the person\'s own words';
like Hearth::Identity::Password::weak_words('password12', %ctx), qr/^That password is too easy to guess: it is one of the commonest passwords\. /, 'the sentence a page shows';
is Hearth::Identity::Password::weak_words('a long test password', %ctx), undef, '... none for a fine one';
is Hearth::Identity::Password::weak(undef), undef, 'nothing to say of no password (the length check speaks first)';
done_testing;
