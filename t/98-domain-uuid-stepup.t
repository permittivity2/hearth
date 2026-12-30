# A domain's id and the purchase quote (identity 025), and the fresh second factor for one action (Hearth::Identity::StepUp):
#   - the migration on a POPULATED table: every row gets its own uuid in one statement, unique, a new row gets one at its
#     insert, the migration runs twice harmlessly; the id stays through a removal and a restore;
#   - set-glue / remove confirmed with the name AND the id: no id, another domain's id, a malformed one -- refused, and the
#     refusal never names the id; the store's same_id (any case, braces); the item, the CSV's last column, q by the id's start;
#   - the quote: a dry run with nothing in the way mints one (15 minutes, one order); the order names it; used twice, for
#     another domain, another account, another price, after its time -- refused; spent by the order and linked to it;
#   - StepUp::check / confirm: no factor, no code, a wrong code, a code used already (the app's, a recovery code), a mailed
#     code that expired, too many tries (the sign-in's count), the app's code, a recovery code, a mailed code -- each
#     audited with the purpose; the API's set-domains-buy-settings and domain-set-glue's `uuid` name.
# On a throwaway PostgreSQL; the fake registrar only, no network.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Hearth::Util qw(spew_atomic slurp);

require Pg; no warnings "once";
my $pg = Pg::start(modules => [qw(identity fleet)]) or plan skip_all => $Pg::why;
require Hearth::Identity::Store; require Hearth::Domains::Store; require Hearth::Domains::Manage; require Hearth::Domains::Buy; require Hearth::Domains::Query;
require Hearth::Domains::Check; require Hearth::Identity::StepUp; require Hearth::Identity::TOTP; require Hearth::Registrar::Provider; require Hearth::Fleet::Requests;
sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }
my $dbh = $pg->{dbh};
my $ids = Hearth::Identity::Store->new(dbh => $dbh, key => 'k' x 32);
$ids->{key} = 'k' x 32;
my $ann = $ids->create(email => 'ann@example.com', display_name => 'Ann', secret_hash => undef, roles => [qw(user admin)]);
my $bob = $ids->create(email => 'bob@example.com', display_name => 'Bob', secret_hash => undef, roles => [qw(user admin)]);
my $st = Hearth::Domains::Store->new(dbh => $dbh);
my $UUID = qr/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
my $schema = "$FindBin::Bin/../schema/identity/025_domain_uuid_and_quotes.sql";

# ---- the migration on a populated table ---------------------------------------------------------------------------------------
{
    # the table as a release before 025 left it: rows, no uuid column
    $dbh->do('DROP INDEX identity.domains_uuid_idx'); $dbh->do('ALTER TABLE identity.domains DROP COLUMN uuid');
    $dbh->do('DROP TABLE identity.domain_quotes');
    delete $st->{has_025}; ok !$st->has_025, 'before 025: no id column';
    $st->add(domain => "old$_.example", state => 'active', added_by => 'import', serves => [qw(mail dns)]) for 1 .. 50;
    is $st->get('old1.example')->{uuid}, undef, 'a row read before 025: uuid null (the API answers null)';
    like exception(sub { Hearth::Domains::Manage::remove({ store => $st, identity => $ids, cfg => { base_domain => 'example.com' }, facts => [] }, 'old1.example', confirm => 'old1.example', id => 'x') }), qr/no ids yet \(identity 025\)/, 'a confirming change before 025: refused, saying why';
    my $sql = slurp($schema);
    $dbh->do($sql) for 1 .. 2;      # twice: IF NOT EXISTS everywhere
    delete $st->{has_025}; ok $st->has_025, 'after 025: the column';
    my ($rows, $distinct, $nulls) = $dbh->selectrow_array('SELECT count(*), count(DISTINCT uuid), count(*) FILTER (WHERE uuid IS NULL) FROM identity.domains');
    is $nulls, 0, 'every existing row has an id'; is $distinct, $rows, 'each its own';
    like exception(sub { $dbh->do("UPDATE identity.domains SET uuid = (SELECT uuid FROM identity.domains WHERE domain = 'old1.example') WHERE domain = 'old2.example'") }), qr/domains_uuid_idx|duplicate/, 'unique';
    $st->add(domain => 'new.example', registrar => 't', state => 'active', added_by => 'import', serves => [qw(mail dns)]);
    like $st->get('new.example')->{uuid}, $UUID, 'a new row gets one at its insert';
    ok Hearth::Domains::Buy::quotes_ok($dbh), 'and the quotes table';
}

# ---- set-glue and remove: the name and the id --------------------------------------------------------------------------------
my $x = { store => $st, identity => $ids, requests => undef, cfg => { base_domain => 'example.com' }, facts => [], by => 'ann@example.com', by_id => $ann, via => 'api', no_request => 1 };
{
    my $row = $st->get('new.example'); my $id = $row->{uuid};
    ok Hearth::Domains::Store::same_id($row, uc $id), 'same_id: any case'; ok Hearth::Domains::Store::same_id($row, "{$id}"), 'braces'; ok !Hearth::Domains::Store::same_id($row, 'nope'), 'a word: no';
    my $e = exception(sub { Hearth::Domains::Manage::set_glue($x, 'new.example', 'registrar', confirm => 'new.example') });
    like $e, qr/give new\.example's id as well to confirm handing its DNS back to the registrar \(--id <uuid>; the id is in hearth domains status new\.example/, 'no id: refused, saying where it is';
    unlike $e, qr/\Q$id\E/, 'and never naming it';
    $e = exception(sub { Hearth::Domains::Manage::set_glue($x, 'new.example', 'registrar', confirm => 'new.example', id => $st->get('old1.example')->{uuid}) });
    like $e, qr/that id is not new\.example's: nothing was changed/, 'another domain\'s id: refused'; unlike $e, qr/\Q$id\E/, 'not named';
    like exception(sub { Hearth::Domains::Manage::set_glue($x, 'new.example', 'registrar', confirm => 'old1.example', id => $id) }), qr/type the domain's name, new\.example/, 'the right id, the wrong name: refused';
    is $st->get('new.example')->{delegate}, 'suite', 'nothing changed by the refusals';
    my $r = Hearth::Domains::Manage::set_glue($x, 'new.example', 'registrar', confirm => 'New.Example', id => uc $id);
    is $r->{to}, 'registrar', 'both right: done'; is $st->get('new.example')->{delegate}, 'registrar';
    Hearth::Domains::Manage::set_glue($x, 'new.example', 'suite', confirm => 'new.example', id => $id);
    like exception(sub { Hearth::Domains::Manage::remove($x, 'new.example', confirm => 'new.example', id => '00000000-0000-4000-8000-000000000000') }), qr/that id is not new\.example's/, 'remove: a wrong id refused';
    $r = Hearth::Domains::Manage::remove($x, 'new.example', confirm => 'new.example', id => $id);
    like $r->{said}, qr/new\.example is being removed/, 'remove: both right';
    is $st->get('new.example')->{uuid}, $id, 'the removal keeps the id';
    Hearth::Domains::Manage::restore($x, 'new.example');
    is $st->get('new.example')->{uuid}, $id, 'and so does the restore';
    my $item = Hearth::Domains::Check::item($st->get('new.example'));
    is $item->{uuid}, $id, 'the item (API, --json) carries it';
    my $csv = Hearth::Domains::Query::csv([ $st->get('new.example') ], resolvers => [qw(8.8.8.8 1.1.1.1)]);
    my @l = split /\r\n/, $csv;
    like $l[0], qr/,headline,uuid$/, 'the CSV: uuid the last column'; like $l[1], qr/,\Q$id\E$/, 'its value';
    my @rows = $st->list;
    my $q = Hearth::Domains::Query::run(\@rows, (Hearth::Domains::Query::parse({ q => substr($id, 0, 8) }, api => 1))[0]);
    is_deeply [ map { $_->{domain} } @{ $q->{all} } ], ['new.example'], 'q: the start of the id finds it';
    $q = Hearth::Domains::Query::run(\@rows, (Hearth::Domains::Query::parse({ q => substr($id, 0, 3) }, api => 1))[0]);
    ok !(grep { $_->{domain} eq 'new.example' && index('new.example', substr($id, 0, 3)) < 0 } @{ $q->{all} }), 'fewer than eight characters: names only';
    # a domain added again after its tombstone is a new row: a new id
    Hearth::Domains::Manage::remove($x, 'new.example', confirm => 'new.example', id => $id);
    $st->delete('new.example'); $st->add(domain => 'new.example', state => 'added', added_by => 'test');
    isnt $st->get('new.example')->{uuid}, $id, 'a new row, a new id';
}

# ---- the quote ---------------------------------------------------------------------------------------------------------------
{
    my $d = tempdir(CLEANUP => 1);
    spew_atomic("$d/fake.json", JSON::PP->new->encode({ domains => {}, available => { 'cheap.example' => { price => '9.73' }, 'other.example' => { price => '9.73' } } }), 0640);
    my $fake = Hearth::Registrar::Provider->create('t', { type => 'fake', state_file => "$d/fake.json" });
    my @audit;
    my $bx = { dbh => $dbh, provider => $fake, registrar => 't', cfg => { features => { domains => { buy => { max_usd => 20, per_day => 9 } } } }, by => 'ann@example.com', node => 'test', audit => sub ($e, %d) { push @audit, { event => $e, %d } } };
    my $q = Hearth::Domains::Buy::quote($bx, 'cheap.example');
    like $q->{quote_id}, $UUID, 'a dry run with nothing in the way: a quote'; like $q->{quote_expires_at}, qr/^\d{4}-\d\d-\d\dT[\d:]+Z$/, 'with its end';
    like "@{ $q->{words} }", qr/To buy it: sudo hearth domains buy cheap\.example --registrar t --confirm cheap\.example --cost 9\.73 --quote \Q$q->{quote_id}\E/, 'the line that buys it names it';
    my $row = Hearth::Domains::Buy::quote_row($dbh, $q->{quote_id});
    is $row->{cost_cents}, 973, 'the price'; is $row->{registrar}, 't'; is $row->{domain}, 'cheap.example';
    my $off = Hearth::Domains::Buy::quote({ %$bx, cfg => { features => { domains => { buy => { max_usd => 0 } } } } }, 'cheap.example');
    is $off->{quote_id}, undef, 'buying off: no quote';
    like exception(sub { Hearth::Domains::Buy::buy($bx, 'cheap.example', confirm => 'cheap.example', cost => '9.73') }), qr/--quote is the quote id the dry run gave/, 'no quote: refused';
    like exception(sub { Hearth::Domains::Buy::buy($bx, 'cheap.example', confirm => 'cheap.example', cost => '9.73', quote => '00000000-0000-4000-8000-000000000000') }), qr/no such quote \(00000000-0000-4000-8000-000000000000\): run the dry run again for one/, 'an unknown quote';
    my $q2 = Hearth::Domains::Buy::quote($bx, 'other.example');
    like exception(sub { Hearth::Domains::Buy::buy($bx, 'cheap.example', confirm => 'cheap.example', cost => '9.73', quote => $q2->{quote_id}) }), qr/that quote is for other\.example, not cheap\.example/, 'another domain\'s quote';
    my $elsewhere = $dbh->selectrow_array(q{INSERT INTO identity.domain_quotes (domain, registrar, cost_cents) VALUES ('cheap.example', 'pb', 973) RETURNING quote_id::text});
    like exception(sub { Hearth::Domains::Buy::buy($bx, 'cheap.example', confirm => 'cheap.example', cost => '9.73', quote => $elsewhere) }), qr/that quote is at the registrar account pb, not t/, 'another account\'s quote';
    my $cheaper = $dbh->selectrow_array(q{INSERT INTO identity.domain_quotes (domain, registrar, cost_cents) VALUES ('cheap.example', 't', 500) RETURNING quote_id::text});
    like exception(sub { Hearth::Domains::Buy::buy($bx, 'cheap.example', confirm => 'cheap.example', cost => '9.73', quote => $cheaper) }), qr/the quote \Q$cheaper\E priced cheap\.example at \$5\.00, not \$9\.73: nothing was bought/, 'another price\'s quote';
    my $old = $dbh->selectrow_array(q{INSERT INTO identity.domain_quotes (domain, registrar, cost_cents, created_at, expires_at) VALUES ('cheap.example', 't', 973, now() - interval '20 minutes', now() - interval '5 minutes') RETURNING quote_id::text});
    like exception(sub { Hearth::Domains::Buy::buy($bx, 'cheap.example', confirm => 'cheap.example', cost => '9.73', quote => $old) }), qr/that quote expired .*good for 15 minutes -- run the dry run again/, 'a quote past its time';
    is $dbh->selectrow_array('SELECT count(*) FROM identity.domain_purchases'), 0, 'nothing ordered by any of them';
    my $r = Hearth::Domains::Buy::buy($bx, 'cheap.example', confirm => 'cheap.example', cost => '9.73', quote => uc $q->{quote_id});
    like $r->{said}, qr/cheap\.example is bought/, 'the quote of the dry run: the order';
    $row = Hearth::Domains::Buy::quote_row($dbh, $q->{quote_id});
    ok $row->{used}, 'the quote is spent'; is $row->{purchase_id}, $r->{purchase_id}, 'and linked to its order';
    is $audit[-2]{quote_id}, $q->{quote_id}, 'the order\'s audit names the quote';
    # bought already: the replay answers, never a second order -- whatever quote is named
    $r = Hearth::Domains::Buy::buy($bx, 'cheap.example', confirm => 'cheap.example', cost => '9.73', quote => $q->{quote_id});
    like $r->{said}, qr/was bought already/, 'again: the first order';
    # a quote used once is never used again (another domain at the same price: its own quote needed)
    $dbh->do(q{UPDATE identity.domain_quotes SET domain = 'other.example' WHERE quote_id = ?}, undef, $q->{quote_id});
    like exception(sub { Hearth::Domains::Buy::buy($bx, 'other.example', confirm => 'other.example', cost => '9.73', quote => $q->{quote_id}) }), qr/that quote was used already .*good for one order/, 'a spent quote: refused';
    is scalar(grep { $_->{call} eq 'buy' } @{ JSON::PP->new->decode(slurp("$d/fake.json"))->{writes} // [] }), 1, 'the registrar saw one order';
}

# ---- StepUp ------------------------------------------------------------------------------------------------------------------
my $sid = 'S' x 40;
$ids->create_session(session_id => $sid, account_id => $ann, client => '203.0.113.9');
my $events = sub ($event, $purpose = 'domains.buy-settings') { scalar $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = ? AND details->>'purpose' = ?}, undef, $event, $purpose) };
{
    my @r = Hearth::Identity::StepUp::confirm($ids, $ann, code => '123456', purpose => 'domains.buy-settings', via => 'api');
    is_deeply [ @r[0, 2] ], [ 0, 'no_factor' ], 'no factor enrolled: refused'; like $r[1], qr/no second factor is enrolled/, 'in words';
    is $events->('step_up.refused'), 1, 'audited with the purpose';
    my $e = $ids->enrol_totp($ann);
    my @rc = @{ $e->{recovery_codes} };
    $ids->confirm_totp($ann, Hearth::Identity::TOTP::code($e->{secret}, time - 60), time => time - 60) or BAIL_OUT('the factor was not confirmed');
    @r = Hearth::Identity::StepUp::confirm($ids, $ann, purpose => 'domains.buy-settings');
    is $r[2], 'missing', 'no code: missing'; like $r[1], qr/a code is required/;
    @r = Hearth::Identity::StepUp::confirm($ids, $ann, code => '000000', purpose => 'domains.buy-settings', via => 'api');
    is_deeply [ @r[0, 2] ], [ 0, 'wrong' ], 'a wrong code'; is $r[1], 'that code is not right';
    is $events->('second_factor.failed'), 1, 'a failure the throttle counts, with its purpose';
    my $now_code = Hearth::Identity::TOTP::code($e->{secret}, time);
    @r = Hearth::Identity::StepUp::confirm($ids, $ann, code => $now_code, purpose => 'domains.buy-settings', via => 'api');
    is_deeply \@r, [ 1, 'totp' ], 'the app\'s code: confirmed';
    is $events->('step_up.confirmed'), 1, 'audited';
    @r = Hearth::Identity::StepUp::confirm($ids, $ann, code => $now_code, purpose => 'domains.buy-settings');
    is $r[2], 'reused', 'the same code again: used already'; like $r[1], qr/used already/;
    @r = Hearth::Identity::StepUp::confirm($ids, $ann, recovery_code => $rc[0], purpose => 'domains.buy-settings', via => 'api');
    is_deeply \@r, [ 1, 'recovery' ], 'a recovery code';
    @r = Hearth::Identity::StepUp::confirm($ids, $ann, Hearth::Identity::StepUp::typed(lc $rc[0]), purpose => 'domains.buy-settings');
    is $r[2], 'reused', 'a spent recovery code: used already (typed into the one box)';
    is_deeply [ Hearth::Identity::StepUp::typed('123 456') ], [ code => '123 456' ], 'typed: six digits are a code'; is_deeply [ Hearth::Identity::StepUp::typed('ABCDE-FGHJK') ], [ recovery_code => 'ABCDE-FGHJK' ], 'anything else a recovery code';
    # the mail factor: a code mailed for the session; one that ran out
    $dbh->do(q{INSERT INTO identity.second_factors (account_id, kind, secret, enrolled_at, confirmed_at) VALUES (?, 'mail', 'ann@elsewhere.example', now(), now())}, undef, $ann);
    my $ch = $ids->create_challenge($ann, kind => 'step-up', session_id => $sid, client => '203.0.113.9');
    my $m = $ids->mail_code_for($ch->{challenge_id}, client => '203.0.113.9', via => 'api');
    @r = Hearth::Identity::StepUp::confirm($ids, $ann, code => $m->{code}, session_id => $sid, purpose => 'domains.buy-settings');
    is_deeply \@r, [ 1, 'mail' ], 'a mailed code for the session';
    $ch = $ids->create_challenge($ann, kind => 'step-up', session_id => $sid);
    $dbh->do(q{DELETE FROM identity.audit WHERE event = 'second_factor.mailed'});      # the mail limit is not this test's
    $m = $ids->mail_code_for($ch->{challenge_id}, via => 'api');
    $dbh->do('UPDATE identity.second_factor_challenges SET expires_at = now() - interval \'1 minute\' WHERE challenge_id = ?', undef, $ch->{challenge_id});
    @r = Hearth::Identity::StepUp::confirm($ids, $ann, code => $m->{code}, session_id => $sid, purpose => 'domains.buy-settings');
    is $r[2], 'expired', 'a mailed code past its ten minutes: expired'; like $r[1], qr/expired/;
    # too many: the sign-in's count of wrong codes (five in ten minutes) stops the next try before it is looked at
    Hearth::Identity::StepUp::confirm($ids, $ann, code => '000000', purpose => 'domains.buy-settings') for 1 .. 3;
    @r = Hearth::Identity::StepUp::confirm($ids, $ann, code => Hearth::Identity::TOTP::code($e->{secret}, time + 30), purpose => 'domains.buy-settings');
    is $r[2], 'too_many', 'too many wrong codes: refused, even a right one'; like $r[1], qr/wait ten minutes/;
    is $ids->second_factor_tries($ann, 10), Hearth::Identity::Store::SECOND_FACTOR_TRIES(), 'the count the sign-in reads';
    my $other = $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event LIKE 'step_up.%' AND details->>'purpose' IS NULL});
    is $other, 0, 'every step-up row names its purpose';
    $dbh->do(q{DELETE FROM identity.audit WHERE event = 'second_factor.failed'});
}

# ---- the API: set-domains-buy-settings asks for a fresh code; domain-set-glue takes `uuid` too ---------------------------------
SKIP: {
    skip 'Mojolicious is not installed', 1 unless eval { require Test::Mojo; 1 };
    $ENV{MOJO_REVERSE_PROXY} = 1; $ENV{MOJO_LOG_LEVEL} = $ENV{DBG} ? 'error' : 'fatal';
    require Hearth::API::App;
    my $t = Test::Mojo->new('Hearth::API::App');
    my $app = $t->app;
    $app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {} } });
    $app->identity($ids);
    $app->store_for('domains', 'Hearth::Domains::Store', $st);
    $app->store_for('requests', 'Hearth::Fleet::Requests', Hearth::Fleet::Requests->new(dbh => $dbh));
    my %tok = (ann => 'a' x 48, bob => 'b' x 48);
    no warnings 'redefine';
    local *Hearth::Identity::Store::api_token_resolve = sub ($self, $raw) {
        my $who = ($raw // '') eq $tok{ann} ? $ann : ($raw // '') eq $tok{bob} ? $bob : return undef;
        return { account_id => $who, email => ($who == $ann ? 'ann@example.com' : 'bob@example.com'), display_name => 'X', status => 'active', roles => [qw(admin user)], kind => 'admin', scope => 'admin', session_id => ($who == $ann ? $sid : undef), expires_at => '2099-01-01 00:00:00+00' };
    };
    my $H = { Authorization => "Bearer $tok{ann}" };
    my $confirmed_before = $events->('step_up.confirmed');
    my $f = $ids->second_factor_of($ann);
    my ($sec) = $dbh->selectrow_array(q{SELECT secret FROM identity.second_factors WHERE account_id = ? AND kind = 'totp'}, undef, $ann);
    $sec = Hearth::Identity::TOTP::unseal($sec, 'k' x 32);
    $t->put_ok('/api/v1/admin/settings/domains-buy' => $H => json => { max_usd => '25' })->status_is(400)->json_is('/reason', 'missing')->json_like('/error', qr/needs a fresh second-factor code: a code is required/);
    $t->put_ok('/api/v1/admin/settings/domains-buy' => $H => json => { max_usd => 'lots', code => '000000' })->status_is(400)->json_like('/error', qr/the ceiling is dollars/, 'a bad value: refused before the code is looked at');
    is $ids->second_factor_tries($ann, 10), 0, 'so no code was spent or counted';
    $t->put_ok('/api/v1/admin/settings/domains-buy' => $H => json => { max_usd => '25', code => '000000' })->status_is(403)->json_is('/reason', 'wrong')->json_like('/error', qr/that code is not right/);
    my $c = Hearth::Identity::TOTP::code($sec, time + 30);
    $t->put_ok('/api/v1/admin/settings/domains-buy' => $H => json => { max_usd => '25', code => $c })->status_is(200)->json_is('/max_usd', '25.00')->json_is('/from/max_usd', 'realm');
    $t->put_ok('/api/v1/admin/settings/domains-buy' => $H => json => { max_usd => '30', code => $c })->status_is(403)->json_is('/reason', 'reused')->json_like('/error', qr/used already/);
    is Hearth::Domains::Buy::settings({}, $dbh)->{max_cents}, 2500, 'the refused change changed nothing';
    my $rc = $ids->new_recovery_codes($ann)->[0];
    $t->put_ok('/api/v1/admin/settings/domains-buy' => $H => json => { per_day => 3, code => $rc })->status_is(200, 'a recovery code in the one field')->json_is('/per_day', 3);
    $t->put_ok('/api/v1/admin/settings/domains-buy' => { Authorization => "Bearer $tok{bob}" } => json => { max_usd => '1', code => '123456' })->status_is(403)->json_is('/reason', 'no_factor', 'an admin with no factor: refused in words');
    is $events->('step_up.confirmed') - $confirmed_before, 2, 'both changes\' codes audited';
    my $left = Hearth::Identity::Store::SECOND_FACTOR_TRIES() - $ids->second_factor_tries($ann, 10);
    ok $left > 0, 'the wrong and the reused code counted';
    $t->put_ok('/api/v1/admin/settings/domains-buy' => $H => json => { max_usd => '30', code => '111111' })->status_is(403) for 1 .. $left;
    $t->put_ok('/api/v1/admin/settings/domains-buy' => $H => json => { max_usd => '30', code => '111111' })->status_is(429)->json_is('/reason', 'too_many')->header_is('Retry-After', 600);
    # domain-set-glue: the id under either name; the answer of domains-list carries it
    $st->add(domain => 'api.example', registrar => 't', state => 'active', added_by => 'import', serves => [qw(mail dns)]);
    my $id = $st->get('api.example')->{uuid};
    $t->get_ok('/api/v1/admin/managed-domains/api.example' => $H)->status_is(200)->json_is('/uuid', $id);
    $t->get_ok('/api/v1/admin/managed-domains?q=api.example' => $H)->status_is(200)->json_is('/items/0/uuid', $id);
    $t->put_ok('/api/v1/admin/managed-domains/api.example/nameservers' => $H => json => { to => 'registrar', confirm => 'api.example' })->status_is(400)->json_like('/error', qr/give api\.example's id as well/);
    $t->put_ok('/api/v1/admin/managed-domains/api.example/nameservers' => $H => json => { to => 'registrar', confirm => 'api.example', uuid => $id })->status_is(202)->json_is('/item/delegate', 'registrar')->json_is('/item/uuid', $id);
    $t->delete_ok('/api/v1/admin/managed-domains/api.example' => $H => json => { confirm => 'api.example', id => 'not-an-id' })->status_is(400)->json_like('/error', qr/that id is not api\.example's/);
    $t->delete_ok('/api/v1/admin/managed-domains/api.example' => $H => json => { confirm => 'api.example', id => $id })->status_is(202)->json_is('/state', 'removing');
}

$pg->{stop}->();
done_testing;
