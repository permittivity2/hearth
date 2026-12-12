# Random tokens: the alphabets, the length, and that a url token never begins with - or _
# (it would read as an option on a command line: hearth notes unshare <token>).
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Util qw(random_token);

like random_token(24, 'url'),   qr/^[A-Za-z0-9][A-Za-z0-9_-]{23}$/, 'url: 24 of 64, a letter or digit first';
like random_token(24, 'alnum'), qr/^[A-Za-z0-9]{24}$/, 'alnum';
like random_token(16, 'hex'),   qr/^[0-9a-f]{16}$/, 'hex';
my %first; $first{ substr(random_token(2, 'url'), 0, 1) }++ for 1 .. 2000;
ok !exists $first{'-'} && !exists $first{'_'}, 'never - or _ first (2000 draws)';
ok keys(%first) > 40, 'still spread over the letters and digits';
is length random_token(1, 'url'), 1; is random_token(0, 'url'), '', 'the empty token';
eval { random_token(4, 'nope') }; like $@, qr/unknown alphabet 'nope'/, 'an unknown alphabet dies';
done_testing;
