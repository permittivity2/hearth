# The duration parser (Hearth::Duration), the realm's name (Hearth::Realm::name: realm_name, else theme.product, else the base
# domain; the theme's product follows it) and the realm settings with their defaults (entry code timeouts, the Vault's default
# availability and grace), their problems and the doctor notes (docs/vault.md).
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Duration qw(parse_minutes minutes_words);
use Hearth::Realm ();

# ---- the parser: a table
my @ok = (
    [ '90' => 90 ], [ '1' => 1 ], [ '0' => 0, allow_zero => 1 ], [ '15m' => 15 ], [ '2d4h5m' => 2 * 1440 + 4 * 60 + 5 ], [ '1w' => 10080 ], [ '28d' => 40320 ], [ '4w' => 40320 ],
    [ '1y' => 525600 ], [ '6mo' => 259200 ], [ '1MO' => 43200 ], [ '1M' => 1 ], [ '90d' => 129600 ], [ '1y6mo2w3d4h5m' => 525600 + 259200 + 20160 + 4320 + 240 + 5 ], [ '1mo30m' => 43230 ], [ '2D4H5M' => 3125 ], [ ' 2d 4h 5m ' => 3125 ], [ '1w2d3h4m' => 10080 + 2880 + 180 + 4 ], [ '30d' => 43200 ], [ '12h' => 720 ], [ '0d' => 0, allow_zero => 1 ], [ '007' => 7 ],
    [ '40320' => 40320, max => 40320 ], [ '1m' => 1, min => 1 ],
);
for my $c (@ok) { my ($in, $want, %o) = @$c; is parse_minutes($in, %o), $want, "'$in' is $want minutes" }
is parse_minutes(90), 90, 'a number as a number too';
my @bad = (
    [ '' => qr/is empty/ ], [ '   ' => qr/is empty/ ], [ undef, => qr/is empty/ ], [ 'abc' => qr/is not a length of time/ ], [ '1z' => qr/is not a length of time/ ], [ '5mon' => qr/is not a length of time/ ], [ '1d1y' => qr/out of order/ ], [ '1m1mo' => qr/out of order/ ], [ '1mo1mo' => qr/twice or out of order/ ], [ '-5' => qr/is not a length of time/ ],
    [ '1.5h' => qr/is not a length of time/ ], [ '5x' => qr/is not a length of time/ ], [ '1h2d' => qr/out of order/ ], [ '1d1d' => qr/twice or out of order/ ], [ '0' => qr/cannot be zero/ ],
    [ '0m' => qr/cannot be zero/ ], [ '9999999999' => qr/is not a length of time/ ], [ '99999999w' => qr/too long/ ],
    [ '29d' => qr/longer than the longest allowed, 4 weeks/, max => 40320 ], [ '3' => qr/shorter than the smallest allowed, 5 minutes/, min => 5 ],
);
for my $c (@bad) { my ($in, $re, %o) = @$c; my $r = eval { parse_minutes($in, name => 'the x', %o); 1 }; ok !$r, "'" . ($in // 'undef') . "' is refused"; like $@, $re, '...with its reason' }
unlike $@, qr/ at \S+ line \d+/, 'no file and line in a message';
like eval { parse_minutes('abc'); 1 } ? '' : $@, qr/^the duration 'abc' is not a length of time: minutes \(90\) or units y mo w d h m \(1y, 6mo, 2d4h5m, 1w; m is minutes, mo is months\)$/, 'the default name and the way out are in the message';
is minutes_words(40320), '4 weeks'; is minutes_words(1500), '1 day 1 hour'; is minutes_words(0), 'no time'; is minutes_words(61), '1 hour 1 minute'; is minutes_words(15), '15 minutes';

# ---- the realm's name
is Hearth::Realm::name({ base_domain => 'mailmasker.org' }), 'mailmasker.org', 'nothing set: the base domain (an install is unchanged)';
is Hearth::Realm::name({ base_domain => 'mailmasker.org', theme => { product => 'Hearth Mail' } }), 'Hearth Mail', 'theme.product is the fallback';
is Hearth::Realm::name({ base_domain => 'mailmasker.org', theme => { product => 'Hearth Mail' }, realm_name => 'MailMasker' }), 'MailMasker', 'realm_name first';
is Hearth::Realm::name({ base_domain => 'x.org', realm_name => '  ' }), 'x.org', 'a blank one is nothing';
is Hearth::Realm::name({ base_domain => 'x.org', theme => { product => '' } }), 'x.org', 'an empty product is nothing';
is Hearth::Realm::name({ base_domain => 'x.org', realm_name => [ 1 ] }), 'x.org', 'a list is nothing';
is Hearth::Realm::name({}), 'Hearth', 'no domain either';
{
    require Hearth::Theme;
    my $th = Hearth::Theme->new(config => { base_domain => 'mailmasker.org', theme => { product => 'Old' }, realm_name => 'MailMasker' });
    is $th->product, 'MailMasker', 'the theme\'s product (pages, logo text, footers) follows the realm name';
    is(Hearth::Theme->new(config => { base_domain => 'mailmasker.org' })->product, 'mailmasker.org', 'and is the base domain as it was');
    is(Hearth::Theme->new(config => { base_domain => 'mailmasker.org', theme => { product => 'Old' } })->product, 'Old', 'or the product as it was');
}

# ---- the settings and their defaults
is_deeply Hearth::Realm::entry_code({}), { default_timeout_minutes => 15, max_timeout_minutes => 40320 }, 'the entry code: 15 minutes, at most 28 days';
is_deeply Hearth::Realm::entry_code({ features => { login => { app => { entry_code => { default_timeout => '1h', max_timeout => '7d' } } } } }), { default_timeout_minutes => 60, max_timeout_minutes => 10080 }, 'set in units';
is_deeply Hearth::Realm::entry_code({ features => { login => { app => { entry_code => { default_timeout => 30 } } } } }), { default_timeout_minutes => 30, max_timeout_minutes => 40320 }, 'a plain number is minutes';
is_deeply Hearth::Realm::entry_code({ features => { login => { app => { entry_code => { default_timeout => '2d', max_timeout => '1d' } } } } }), { default_timeout_minutes => 1440, max_timeout_minutes => 1440 }, 'a default over the maximum is cut to it';
is_deeply Hearth::Realm::entry_code({ features => { login => { app => { entry_code => { default_timeout => 'soon' } } } } }), { default_timeout_minutes => 15, max_timeout_minutes => 40320 }, 'nonsense: the default';
like ref \{ %{ Hearth::Realm::entry_code({}) } }, qr/^REF$/, 'a plain hash';
ok $_ =~ /^\d+$/, "a whole number: $_" for values %{ Hearth::Realm::entry_code({}) };
is_deeply Hearth::Realm::vault({}), { available_to_all => 0, grace_minutes => 43200 }, 'the Vault: not for everyone, a 30 day grace';
is_deeply Hearth::Realm::vault({ vault => { available_to_all => 'true', grace => '2w' } }), { available_to_all => 1, grace_minutes => 20160 }, 'set';
is_deeply Hearth::Realm::vault({ vault => { available_to_all => 0, grace => 0 } }), { available_to_all => 0, grace_minutes => 0 }, 'a grace of 0 is no grace';

# ---- the doctor
is_deeply [ Hearth::Realm::problems({ base_domain => 'x.org' }) ], [], 'nothing set: nothing wrong';
my @p = Hearth::Realm::problems({ realm_name => 'x' x 61, features => { login => { app => { entry_code => { default_timeout => '1z', max_timeout => 0, speed => 1 } } } }, vault => { available_to_all => 'maybe', grace => 'long', more => 1 } });
like join("\n", @p), qr/^realm_name must be a short text/m, 'a long realm name';
like join("\n", @p), qr/features\.login\.app\.entry_code\.default_timeout '1z' is not a length of time/, 'a bad default';
like join("\n", @p), qr/features\.login\.app\.entry_code\.max_timeout cannot be zero|max_timeout.*shorter/, 'a zero maximum';
like join("\n", @p), qr/entry_code: unknown key 'speed'/, 'a stray key';
like join("\n", @p), qr/vault\.available_to_all must be true or false \(got 'maybe'\)/; like join("\n", @p), qr/vault\.grace 'long' is not a length/; like join("\n", @p), qr/vault: unknown key 'more'/;
is_deeply [ Hearth::Realm::problems({ vault => 'yes' }) ], ['vault must be a mapping: available_to_all, grace'];
is_deeply [ Hearth::Realm::notes({}) ], [], 'no notes by default';
like join('', Hearth::Realm::notes({ features => { login => { app => { entry_code => { default_timeout => '2d', max_timeout => '1d' } } } } })), qr/default_timeout is longer than max_timeout \(2 days against 1 day\): phones use the maximum/, 'the doctor note for a default over the maximum';
is_deeply [ Hearth::Realm::problems({ features => { login => { app => { entry_code => { default_timeout => '2d', max_timeout => '1d' } } } } }) ], [], 'which is a note, not a problem';
like join('', Hearth::Realm::notes({ vault => { available_to_all => 1 } })), qr/available to every account/, 'a note when the Vault is for everyone';

# the login feature's own check takes the app block's new key without complaint
require Hearth::Login::Connect;
is_deeply [ Hearth::Login::Connect::setting_problems({ app => { entry_code => { default_timeout => '15m' } } }) ], [], 'features.login.app.entry_code is a known key';
done_testing;
