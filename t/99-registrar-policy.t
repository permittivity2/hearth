# The registrar accounts' rules (identity 027, Hearth::Domains::Policy; docs/domains.md "Registrar accounts: caps and who
# may buy") on a throwaway PostgreSQL:
#   - the migration: a new table, safe on a populated database and run twice;
#   - may_purchase($store, $account, $registrar): an administrator always; the defaults (allow none, deny all) refuse
#     everyone else; deny wins over allow; lists by address and by id; an account that is not active; before 027;
#   - parse_who: all, none, default, lists (words or arrays), refusals;
#   - the default registrar: the realm's choice, else the only candidate;
#   - the cap: not set = the default cap, $100 in any 7 days (a runaway's catch; before 0.135 $0.01 a day, off); the default
#     registrar's not set = the older guard where SET (the realm's setting, else the config file's max_usd; 0 = off), else
#     the default cap too; a cap of its own (0 = no limit); spent in the window counts sent and ordered
#     orders at that account only; the words a refusal has.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use Hearth::Util qw(slurp);

require Pg; no warnings "once";
my $pg = Pg::start(modules => [qw(identity fleet)]) or plan skip_all => $Pg::why;
require Hearth::Identity::Store; require Hearth::Domains::Policy;
sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }
my $dbh = $pg->{dbh};
my $ids = Hearth::Identity::Store->new(dbh => $dbh, key => 'k' x 32);
my $adm = $ids->create(email => 'adm@example.com', display_name => 'Adm', secret_hash => undef, roles => [qw(user admin)]);
my $ann = $ids->create(email => 'ann@example.com', display_name => 'Ann', secret_hash => undef, roles => [qw(user)]);
my $bob = $ids->create(email => 'bob@example.com', display_name => 'Bob', secret_hash => undef, roles => [qw(user)]);
my $P = 'Hearth::Domains::Policy';

# ---- the migration ------------------------------------------------------------------------------------------------------------
{
    ok Hearth::Domains::Policy::table_ok($dbh), 'identity 027: the table';
    my $sql = slurp("$FindBin::Bin/../schema/identity/027_registrar_policies.sql");
    $dbh->do(q{INSERT INTO identity.registrar_policies (registrar, max_cents, window_days) VALUES ('kept', 500, 7)});
    $dbh->do($sql) for 1 .. 2;
    is $dbh->selectrow_array(q{SELECT max_cents FROM identity.registrar_policies WHERE registrar = 'kept'}), 500, 'run again: the rows stay';
    like exception(sub { $dbh->do(q{INSERT INTO identity.registrar_policies (registrar) VALUES ('Bad Name')}) }), qr/check/i, 'a name like the config\'s only';
    $dbh->do(q{DELETE FROM identity.registrar_policies});
}

# ---- may_purchase ---------------------------------------------------------------------------------------------------------------
{
    my $may = sub (@a) { [ Hearth::Domains::Policy::may_purchase(@a) ] };
    is_deeply $may->($ids, $adm, 'pb'), [1], 'an administrator: always (by id)';
    is_deeply $may->($dbh, 'adm@example.com', 'pb'), [1], 'by address, with a plain DBI handle';
    my $r = $may->($ids, $ann, 'pb');
    is $r->[0], 0, 'an ordinary account: refused by the defaults';
    like $r->[1], qr/ann\@example\.com may not buy at the registrar account pb: its deny rule is "all" \(the default/, 'in words';
    like $may->($ids, { account_id => $ann }, 'pb')->[1], qr/deny rule/, 'a hash with the id';
    is_deeply $may->($ids, { account_id => $ann, email => 'ann@example.com', status => 'active', roles => ['admin'] }, 'pb'), [1], 'roles the caller gives are used';
    Hearth::Domains::Policy::set_rule($ids, 'pb', allow => 'ann@example.com');
    like $may->($ids, $ann, 'pb')->[1], qr/deny rule is "all"/, 'allowed but deny all: deny wins';
    Hearth::Domains::Policy::set_rule($ids, 'pb', deny => 'none');
    is_deeply $may->($ids, $ann, 'pb'), [1], 'allowed, deny none: may buy';
    my $b = $may->($ids, $bob, 'pb');
    is $b->[0], 0, 'bob is not on the allow list'; like $b->[1], qr/not on its allow list \(ann\@example\.com\)/;
    Hearth::Domains::Policy::set_rule($ids, 'pb', allow => 'all');
    is_deeply $may->($ids, $bob, 'pb'), [1], 'allow all: bob too';
    Hearth::Domains::Policy::set_rule($ids, 'pb', deny => [ "$bob" ]);
    like $may->($ids, $bob, 'pb')->[1], qr/bob\@example\.com may not buy at the registrar account pb: the account is on its deny list/, 'deny by id wins over allow all';
    is_deeply $may->($ids, 'ANN@example.com', 'pb'), [1], 'an address in any case';
    is_deeply $may->($ids, $adm, 'pb'), [1], 'the administrator whatever the lists say';
    is $may->($ids, $ann, 'other')->[0], 0, 'another account: its own (default) rules';
    Hearth::Domains::Policy::set_rule($ids, 'pb', deny => 'default');
    like $may->($ids, $ann, 'pb')->[1], qr/deny rule is "all" \(the default/, 'default: deny all again';
    is $may->($ids, 'nobody@example.com', 'pb')->[0], 0, 'no such account'; like $may->($ids, 'nobody@example.com', 'pb')->[1], qr/no such account/;
    like $may->($ids, $ann, 'Bad Name')->[1], qr/which registrar account/, 'a name that is no account name';
    # may_register: domains check and a lease of a name the realm does not hold -- no registrar named: the default; an
    # administrator always, even with no registrar account to name
    my $reg = sub (@a) { [ Hearth::Domains::Policy::may_register(@a) ] };
    is_deeply $reg->($ids, $adm, undef), [ 1, undef, undef ], 'may_register: an administrator with no registrar at all';
    is_deeply $reg->($ids, $adm, undef, candidates => ['pb']), [ 1, undef, 'pb' ], '... the default registrar named back';
    like $reg->($ids, $ann, undef)->[1], qr/no default registrar/, 'anyone else with no registrar to ask through: refused in words';
    like $reg->($ids, $ann, undef, candidates => ['pb'])->[1], qr/deny rule is "all"/, '... and with the default: its rules';
    $ids->disable('ann@example.com') if $ids->can('disable');
    $dbh->do(q{UPDATE identity.accounts SET status = 'disabled' WHERE account_id = ?}, undef, $ann);
    like $may->($ids, $ann, 'pb')->[1], qr/ann\@example\.com is not an active account/, 'a suspended account';
    $dbh->do(q{UPDATE identity.accounts SET status = 'active' WHERE account_id = ?}, undef, $ann);
    is_deeply $may->(undef, $ann, 'pb')->[0], 0, 'no database: refused';
    my $rules = Hearth::Domains::Policy::rules($ids, 'pb');
    is $rules->{allow}, 'all'; is $rules->{deny}, 'all'; is $rules->{from}{deny}, 'default'; is $rules->{from}{allow}, 'set';
}

# ---- parse_who ------------------------------------------------------------------------------------------------------------------
{
    my $pw = \&Hearth::Domains::Policy::parse_who;
    is $pw->('all'), 'all'; is $pw->('NONE'), 'none'; is $pw->('default'), undef; is $pw->(undef), undef, 'null: the default';
    is_deeply $pw->('b@example.com, A@example.com 12'), [ 12, 'a@example.com', 'b@example.com' ], 'words: lower-cased, sorted, ids as numbers';
    is_deeply $pw->([ 'a@example.com', 'a@example.com' ]), ['a@example.com'], 'an array, duplicates once';
    is $pw->([]), 'none', 'an empty list is nobody';
    like exception(sub { $pw->('all a@example.com') }), qr/stand alone/, 'all inside a list';
    like exception(sub { $pw->('nobody') }), qr/'nobody' is neither an address nor an account id/;
    like exception(sub { $pw->({}) }), qr/who is all, none, default/;
}

# ---- the default registrar ---------------------------------------------------------------------------------------------------
{
    my $dr = sub (%o) { [ Hearth::Domains::Policy::default_registrar($dbh, %o) ] };
    is_deeply $dr->(candidates => ['pb']), [ 'pb', 'only' ], 'the only account that buys';
    is_deeply $dr->(candidates => [qw(pb fk)]), [ undef, undef ], 'two: none until chosen';
    my @audit;
    Hearth::Domains::Policy::set_default($dbh, 'fk', candidates => [qw(pb fk)], by => { account_id => $adm, email => 'adm@example.com' }, via => 'api', audit => sub ($id, $e, $d) { push @audit, [ $id, $e, $d ] });
    is_deeply $dr->(candidates => [qw(pb fk)]), [ 'fk', 'realm' ], 'chosen: the realm\'s';
    is $audit[0][1], 'settings.changed'; is $audit[0][2]{name}, 'domains_default_registrar'; is $audit[0][2]{to}, 'fk'; is $audit[0][2]{by}, 'adm@example.com';
    like exception(sub { Hearth::Domains::Policy::set_default($dbh, 'Bad Name') }), qr/is not a registrar account's name/;
    Hearth::Domains::Policy::set_default($dbh, 'none', candidates => ['pb']);
    is_deeply $dr->(candidates => ['pb']), [ 'pb', 'only' ], 'none: back to the only one';
}

# ---- the cap --------------------------------------------------------------------------------------------------------------------
{
    my $cfg0 = { features => { domains => { buy => { max_usd => 0 } } } };      # the older guard SET to 0: off at the default registrar
    my $cfgnone = { features => {} };                                           # not set anywhere
    my $cfg20 = { features => { domains => { buy => { max_usd => 20 } } } };
    my $cap = sub ($cfg, $name, @o) { Hearth::Domains::Policy::cap($dbh, $cfg, $name, candidates => ['pb'], @o) };
    my $c = $cap->($cfg0, 'fk');
    is $c->{max_cents}, 10000, 'not set: $100'; is $c->{days}, 7, 'in any 7 days'; ok !$c->{off}, 'on: a catch, not the gate'; is $c->{from}, 'default';
    is Hearth::Domains::Policy::cap_refusal($dbh, $cfg0, 'fk', 973, cap => $c), undef, 'a registrar not the default: $9.73 within the default cap';
    like Hearth::Domains::Policy::cap_refusal($dbh, $cfg0, 'fk', 10001, cap => $c), qr/over the default cap of the registrar account fk \(\$100\.00 in any 7 days\)/, '$100.01 is not';
    is Hearth::Domains::Policy::cap_words($c), '$100.00 in any 7 days (the default cap)', 'in words';
    $c = $cap->($cfgnone, 'pb');
    ok !$c->{off}, 'the default registrar, the older guard set nowhere: the default cap'; is $c->{max_cents}, 10000; is $c->{days}, 7; is $c->{from}, 'default';
    $c = $cap->($cfg0, 'pb');
    ok $c->{off}, 'the default registrar, the older guard 0: off'; ok $c->{is_default};
    like Hearth::Domains::Policy::cap_refusal($dbh, $cfg0, 'pb', 973, candidates => ['pb']), qr/^buying is switched off: features\.domains\.buy\.max_usd is 0/, 'the words the older guard had';
    $c = $cap->($cfg20, 'pb');
    is $c->{max_cents}, 2000, 'the config file\'s max_usd: its cap'; is $c->{from}, 'config'; ok !$c->{off};
    is Hearth::Domains::Policy::cap_refusal($dbh, $cfg20, 'pb', 973, candidates => ['pb']), undef, 'under it: fine';
    like Hearth::Domains::Policy::cap_refusal($dbh, $cfg20, 'pb', 2001, candidates => ['pb'], typed => 1), qr/^\$20\.01 is over the ceiling features\.domains\.buy\.max_usd \(\$20\.00\)$/, 'over it: the older words';
    $dbh->do(q{INSERT INTO identity.settings (name, value) VALUES ('domains_buy_max_usd', '30.00')});
    is $cap->($cfg20, 'pb')->{max_cents}, 3000, 'the realm\'s setting before the config file'; is $cap->($cfg20, 'pb')->{from}, 'realm';
    $dbh->do(q{UPDATE identity.settings SET value = '0.00' WHERE name = 'domains_buy_max_usd'});
    ok $cap->($cfg20, 'pb')->{off}, 'the realm\'s 0: off (never "no limit")';
    $dbh->do(q{DELETE FROM identity.settings WHERE name = 'domains_buy_max_usd'});
    # spent in the window: sent and ordered orders at that account
    $dbh->do(q{INSERT INTO identity.domain_purchases (domain, registrar, cost_cents, idem_key, state) VALUES ('a.example', 'pb', 1200, 'k1', 'ordered'), ('b.example', 'pb', 500, 'k2', 'failed'), ('c.example', 'fk', 900, 'k3', 'ordered')});
    $dbh->do(q{INSERT INTO identity.domain_purchases (domain, registrar, cost_cents, idem_key, state, sent_at) VALUES ('d.example', 'pb', 700, 'k4', 'ordered', now() - interval '3 days')});
    is Hearth::Domains::Policy::spent_cents($dbh, 'pb', 1), 1200, 'one day: the ordered one (failed and other accounts not)';
    is Hearth::Domains::Policy::spent_cents($dbh, 'pb', 7), 1900, 'seven days: the older one too';
    is Hearth::Domains::Policy::spent_cents($dbh, 'pb', 1, except => 'a.example'), 0, 'its own order left out';
    like Hearth::Domains::Policy::cap_refusal($dbh, $cfg20, 'pb', 973, candidates => ['pb']), qr/with \$12\.00 spent at pb in the last day, is over the ceiling features\.domains\.buy\.max_usd \(\$20\.00 a day\)/, 'the day\'s spend counts';
    # a cap of its own
    my @audit;
    my $after = Hearth::Domains::Policy::set_cap($dbh, $cfg20, 'pb', max_usd => '25', days => 7, candidates => ['pb'], by => { account_id => $adm, email => 'adm@example.com' }, via => 'cli', audit => sub ($id, $e, $d) { push @audit, $d });
    is $after->{max_cents}, 2500; is $after->{days}, 7; is $after->{from}, 'registrar';
    is $audit[0]{name}, 'registrar_cap'; is $audit[0]{registrar}, 'pb'; is $audit[0]{from}, '$20.00 in any day'; is $audit[0]{to}, '$25.00 in any 7 days';
    like Hearth::Domains::Policy::cap_refusal($dbh, $cfg20, 'pb', 973, candidates => ['pb']), qr/^the price, \$9\.73, with \$19\.00 spent at pb in the last 7 days, is over the cap of the registrar account pb \(\$25\.00 in any 7 days\)$/, 'its own words';
    is Hearth::Domains::Policy::cap_refusal($dbh, $cfg20, 'pb', 600, candidates => ['pb']), undef, 'within it';
    Hearth::Domains::Policy::set_cap($dbh, $cfg20, 'pb', max_usd => 0);
    my $u = $cap->($cfg20, 'pb'); ok $u->{unlimited}, '0: no limit'; is Hearth::Domains::Policy::cap_refusal($dbh, $cfg20, 'pb', 9999999, candidates => ['pb']), undef, 'anything';
    Hearth::Domains::Policy::set_cap($dbh, $cfg20, 'fk', max_usd => '5.5');
    is $cap->($cfg0, 'fk')->{max_cents}, 550, 'a registrar not the default may have one too'; ok !$cap->($cfg0, 'fk')->{off};
    Hearth::Domains::Policy::set_cap($dbh, $cfg20, 'fk', max_usd => 'default', days => 'default');
    is $cap->($cfg0, 'fk')->{max_cents}, 10000, 'default: the default cap again'; ok !$cap->($cfg0, 'fk')->{off};
    like exception(sub { Hearth::Domains::Policy::set_cap($dbh, $cfg20, 'fk', max_usd => 'lots') }), qr/the cap is dollars, 0 to 100000/;
    like exception(sub { Hearth::Domains::Policy::set_cap($dbh, $cfg20, 'fk', days => 0) }), qr/days is a whole number, 1 to 3650/;
    like exception(sub { Hearth::Domains::Policy::set_cap($dbh, $cfg20, 'fk') }), qr/nothing to set/;
    my $v = Hearth::Domains::Policy::cap_view($dbh, $cfg20, 'pb', candidates => ['pb']);
    is $v->{max_usd}, '0.00'; ok $v->{unlimited}; ok $v->{on}; is $v->{left_usd}, undef, 'no limit: nothing "left"'; is $v->{spent_usd}, '19.00', 'spent in its window (7 days, kept)';
    $v = Hearth::Domains::Policy::cap_view($dbh, $cfg0, 'fk', candidates => ['pb']);
    ok $v->{on}; is $v->{max_usd}, '100.00'; is $v->{days}, 7; is $v->{left_usd}, '91.00', 'fk spent 9.00 of the default 100.00 in 7 days';
}

done_testing;
