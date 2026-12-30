# Leasing domains (docs/domains.md "Leasing domains"; Hearth::Domains::Account, schema identity 028): the realm registers its
# domains and stays their registrant; an account leases a domain's mail from the realm for a term.
#   - the migration: new tables only, twice harmlessly, on a populated identity.domains (no existing column touched);
#   - the settings: defaults, the config, the realm's (identity.settings), refusals;
#   - list (the personal <local>.<bd> first, never removable), status, the limited regex search (what it refuses, the pool);
#   - lease (pool off/on, someone else's, max_leases, the standing, the owner and the catch-all moved, mailed, audited),
#     remove (confirm, back to no owner, the holder's own alias rows at it gone), give -> offer (stays with the giver),
#     accept / decline / withdraw, expiry, an offer void once the domain changed hands; request to an owner / to the
#     administrators, max open requests, approve (moves at once) / decline / withdraw; the admin's give, revoke, answer;
#   - two processes leasing one pool domain at once: exactly one wins (the row lock);
#   - the API: every ability through Test::Mojo, the code asked of an account with a second factor, hearth-cli's words.
# On a throwaway PostgreSQL; no registrar, no network (the mails go to a transport in memory).
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Hearth::Util qw(slurp spew_atomic);

require Pg; no warnings "once";
my $pg = Pg::start(modules => [qw(identity fleet)]) or plan skip_all => $Pg::why;
require Hearth::Identity::Store; require Hearth::Domains::Store; require Hearth::Domains::Account; require Hearth::Mailer; require Hearth::Fleet::Requests;
sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }
my $dbh = $pg->{dbh};
my $ids = Hearth::Identity::Store->new(dbh => $dbh);
my $adm   = $ids->create(email => 'admin@example.com', display_name => 'Admin', secret_hash => undef, roles => [qw(user admin)]);
my $ann   = $ids->create(email => 'ann@example.com',   display_name => 'Ann',   secret_hash => undef, roles => ['user']);
my $bob   = $ids->create(email => 'bob@example.com',   display_name => 'Bob',   secret_hash => undef, roles => ['user']);
my $carol = $ids->create(email => 'carol@example.com', display_name => 'Carol', secret_hash => undef, roles => ['user']);
my $st = Hearth::Domains::Store->new(dbh => $dbh);
$st->add(domain => 'example.com', base => 1, state => 'active', added_by => 'import', serves => [qw(mail dns)]);
$st->add(domain => "pool$_.example", registrar => 'main', state => 'active', added_by => 'import', serves => [qw(mail dns names)]) for 1 .. 6;
$st->add(domain => 'annshop.example', registrar => 'main', account_id => $ann, state => 'active', added_by => 'import', serves => [qw(mail dns names)]);
$dbh->do(q{INSERT INTO identity.aliases (address, account_id) VALUES ('@annshop.example', ?), ('sales@annshop.example', ?)}, undef, $ann, $ann);
my @sent;
my $mailer = Hearth::Mailer->new(from => 'noreply@example.com', transport => sub ($from, $to, $msg) { my ($subj) = $msg =~ /^Subject: (.*)$/m; push @sent, [ $to, $subj ]; 1 });
my %ME = map { my ($id, $e) = @$_; ($e =~ s/\@.*//r => { account_id => $id, email => $e, roles => [ $id == $adm ? qw(admin user) : 'user' ] }) } ([$adm, 'admin@example.com'], [$ann, 'ann@example.com'], [$bob, 'bob@example.com'], [$carol, 'carol@example.com']);
sub X (%o) { return { store => $st, identity => $ids, cfg => { base_domain => 'example.com' }, by => $o{by} // 'ann@example.com', by_id => $o{by_id}, via => 'test', mailer => $mailer, mail_domains => ['example.com'], %o } }
my $A = 'Hearth::Domains::Account';
sub owner ($d) { return scalar $dbh->selectrow_array('SELECT a.email FROM identity.domains d LEFT JOIN identity.accounts a USING (account_id) WHERE d.domain = ?', undef, $d) }
sub catchall ($d) { return scalar $dbh->selectrow_array(q{SELECT a.email FROM identity.aliases l JOIN identity.accounts a USING (account_id) WHERE lower(l.address) = '@' || ?}, undef, $d) }
sub mailed (@to) { my @got = map { $_->[0] } @sent; @sent = (); return is_deeply [ sort @got ], [ sort @to ], 'mailed: ' . (join(', ', @to) || 'nobody') }
sub code_of ($e) { return ($e // '') =~ /^(\d{3}) domains:/ ? $1 : 'none' }
# time passes: the offers and requests ended withdrawn or declined are a year old, and every one was made days ago (the
# limits of F1, the review of 2026-12-30: no new one for the same domain soon after, max_new_per_day a day)
sub cool () { for my $t (qw(domain_offers domain_requests)) { $dbh->do(qq{UPDATE identity.$t SET ended_at = ended_at - interval '400 days' WHERE state IN ('withdrawn', 'declined')}); $dbh->do(qq{UPDATE identity.$t SET created_at = created_at - interval '2 days'}) } }

# ---- the migration ---------------------------------------------------------------------------------------------------------
{
    ok $A->can('tables_ok') && Hearth::Domains::Account::tables_ok($dbh), 'identity 028: the three tables';
    my @before = @{ $dbh->selectall_arrayref(q{SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'domains' ORDER BY column_name}) };
    my $sql = slurp("$FindBin::Bin/../schema/identity/028_account_domains.sql");
    $dbh->do($sql) for 1 .. 2;
    is_deeply [ @{ $dbh->selectall_arrayref(q{SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'domains' ORDER BY column_name}) } ], \@before, 'twice, harmlessly, and no column of identity.domains touched';
    is $dbh->selectrow_array('SELECT count(*) FROM identity.domains'), 8, 'the populated table as it was';
}

# ---- settings ---------------------------------------------------------------------------------------------------------------
{
    my $s = Hearth::Domains::Account::settings($dbh, {});
    is_deeply [ @$s{qw(offer_days request_days max_open_requests max_leases pool max_new_per_day)} ], [ 14, 14, 5, 3, 'none', 10 ], 'the defaults: 14, 14, 5, 3, the pool off, 10 new a day';
    $s = Hearth::Domains::Account::settings($dbh, { features => { domains => { accounts => { offer_days => 7, pool => 'unassigned', max_leases => 'x' } } } });
    is_deeply [ @$s{qw(offer_days pool max_leases)} ], [ 7, 'unassigned', 3 ], 'the config over the defaults (a bad value ignored)';
    like exception(sub { Hearth::Domains::Account::set_settings($dbh, { pool => 'all' }) }), qr/^400 domains: pool is none or unassigned/, 'a bad pool refused';
    like exception(sub { Hearth::Domains::Account::set_settings($dbh, { offer_days => 0 }) }), qr/offer_days is a whole number from 1 to 365/, 'a number out of range refused';
    like exception(sub { Hearth::Domains::Account::set_settings($dbh, { nope => 1 }) }), qr/nope is not a setting/;
    Hearth::Domains::Account::set_settings($dbh, { offer_days => 10 }, by => 'admin@example.com');
    $s = Hearth::Domains::Account::settings($dbh, { features => { domains => { accounts => { offer_days => 7 } } } });
    is $s->{offer_days}, 10, 'the realm\'s over the config'; ok $s->{custom}{offer_days}; is Hearth::Domains::Account::settings_view($s, 'offer_days')->{updated_by}, 'admin@example.com';
    is_deeply [ @{ Hearth::Domains::Account::settings($dbh, {}) }{qw(lease_max_years lease_grace_days lease_reminder_days)} ], [ 10, 14, 30 ], 'the lease terms\' defaults: 10 years, 14 days of grace, a reminder 30 days before';
    like exception(sub { Hearth::Domains::Account::set_settings($dbh, { lease_max_years => 11 }) }), qr/lease_max_years is a whole number from 1 to 10/, 'never past what a registrar registers';
    like exception(sub { Hearth::Domains::Account::set_settings($dbh, { pool => 'none' }, names => [ Hearth::Domains::Account::LEASE_SETTINGS() ]) }), qr/pool is not a setting here/, 'the lease settings set only theirs';
    Hearth::Domains::Account::set_settings($dbh, { offer_days => 'default' });
    is Hearth::Domains::Account::settings($dbh, {})->{offer_days}, 14, 'default clears it';
}

# ---- list, status, search ----------------------------------------------------------------------------------------------------
{
    my $l = Hearth::Domains::Account::list(X(), $ME{ann});
    is $l->{personal_domain}, 'ann.example.com', 'the personal domain';
    is_deeply [ map { "$_->{domain}:$_->{kind}" } @{ $l->{items} } ], [ 'ann.example.com:personal', 'annshop.example:leased' ], 'the personal domain first, then the realm\'s domains she leases';
    ok !$l->{items}[0]{removable}, 'the personal domain is never removable'; ok $l->{items}[1]{removable};
    is $l->{items}[1]{lease}, undef, 'assigned by an administrator: no lease row';
    is code_of(exception(sub { Hearth::Domains::Account::remove(X(), $ME{ann}, 'ann.example.com', confirm => 'ann.example.com') })), 409, 'the personal domain cannot be removed';
    like exception(sub { Hearth::Domains::Account::give(X(), $ME{ann}, 'ann.example.com', 'bob@example.com') }), qr/your personal domain: it is yours for as long as the account is, and cannot be removed, given, renewed or requested/, '... or given';
    like exception(sub { Hearth::Domains::Account::request(X(), $ME{bob}, 'bob.example.com') }), qr/your personal domain/, '... or requested';
    is Hearth::Domains::Account::status(X(), $ME{ann}, 'ann.example.com')->{kind}, 'personal';
    my $s = Hearth::Domains::Account::status(X(), $ME{bob}, 'annshop.example');
    ok !$s->{yours} && $s->{held} && !$s->{available}, 'someone else\'s: held, not available';
    unlike JSON::PP->new->encode($s), qr/ann\@example\.com/, '... and whose is not said';
    is code_of(exception(sub { Hearth::Domains::Account::status(X(), $ME{bob}, 'example.com') })), 404, 'the realm\'s own domain: 404';
    is code_of(exception(sub { Hearth::Domains::Account::status(X(), $ME{bob}, 'nope.example') })), 404;
    $s = Hearth::Domains::Account::status(X(), $ME{bob}, 'pool1.example');
    ok !$s->{available}, 'the pool off: a domain with no owner is not available'; like $s->{said}, qr/asks the administrators/;

    # the regex
    for my $bad ('(a+)+', 'a{1,99}', '(?{1})', '\\1', 'a*?', 'a++', 'x' x 65, '[', '(', 'a*b*c*d*e*', 'a b', '(?i)a', '(a|b)*', '') {
        is code_of(exception(sub { Hearth::Domains::Account::search_regex($bad) })), 400, "refused: '$bad'";
    }
    for my $good ('^pool', 'pool[0-9]\.example$', '(ann|bob)shop', 'p.?o{2}l', '\d', '[^a-z]', 'a{2}', 'a{2,}') {
        ok !exception(sub { Hearth::Domains::Account::search_regex($good) }), "taken: '$good'";
    }
    my $r = Hearth::Domains::Account::search(X(), $ME{ann}, 'shop|pool');
    is_deeply [ map { $_->{domain} } @{ $r->{items} } ], ['annshop.example'], 'the pool off: only her own'; is $r->{pool}, 'none';
    Hearth::Domains::Account::set_settings($dbh, { pool => 'unassigned' });
    $r = Hearth::Domains::Account::search(X(), $ME{ann}, '^POOL[12]');
    is_deeply [ map { "$_->{domain}:" . ($_->{available} ? 'a' : '-') } @{ $r->{items} } ], [ 'pool1.example:a', 'pool2.example:a' ], 'the pool on: the domains with no owner, any case';
    $r = Hearth::Domains::Account::search(X(), $ME{bob}, 'annshop');
    is $r->{total}, 0, 'someone else\'s domain is never in a search';
}

# ---- lease and remove -----------------------------------------------------------------------------------------------------------
{
    Hearth::Domains::Account::set_settings($dbh, { pool => 'none' });
    is code_of(exception(sub { Hearth::Domains::Account::lease(X(), $ME{bob}, 'pool1.example') })), 403, 'the pool off: no lease';
    Hearth::Domains::Account::set_settings($dbh, { pool => 'unassigned', max_leases => 2 });
    is code_of(exception(sub { Hearth::Domains::Account::lease(X(), $ME{bob}, 'annshop.example') })), 409, 'someone else\'s: 409';
    is code_of(exception(sub { Hearth::Domains::Account::lease(X(), $ME{bob}, 'nope.example') })), 404, 'not the realm\'s: 404';
    like exception(sub { Hearth::Domains::Account::lease(X(), $ME{admin}, 'nope.example') }), qr/^409 domains: nope\.example is not one of the realm's domains: the realm registering a new domain for a lease is not built yet/, 'one the realm lets ask: 409, words';
    @sent = ();
    my $r = Hearth::Domains::Account::lease(X(by => 'bob@example.com', by_id => $bob), $ME{bob}, 'Pool1.Example');
    is $r->{holder}, 'bob@example.com'; is owner('pool1.example'), 'bob@example.com', 'the owner moved'; is catchall('pool1.example'), 'bob@example.com', 'and the catch-all with it';
    mailed('bob@example.com');
    my $l = $dbh->selectrow_hashref(q{SELECT * FROM identity.domain_leases WHERE domain = 'pool1.example' AND ended_at IS NULL});
    is $l->{how}, 'lease'; is $l->{term_years}, 1, 'a term of one year by default'; is $l->{price_cents}, 0, 'free';
    is $dbh->selectrow_array(q{SELECT expires_at = leased_at + interval '1 year' FROM identity.domain_leases WHERE domain = 'pool1.example' AND ended_at IS NULL}), 1, 'running a year';
    is $r->{lease}{state}, 'active'; like $r->{lease}{expires_at}, qr/Z$/;
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'domain.leased' AND details->>'domain' = 'pool1.example'}), 1, 'audited (domain.leased)';
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'domain.assigned' AND details->>'domain' = 'pool1.example'}), 1, '... through the assign (domain.assigned)';
    is code_of(exception(sub { Hearth::Domains::Account::lease(X(), $ME{bob}, 'pool1.example') })), 409, 'his already: 409';
    Hearth::Domains::Account::lease(X(), $ME{bob}, 'pool2.example');
    like exception(sub { Hearth::Domains::Account::lease(X(), $ME{bob}, 'pool3.example') }), qr/^409 domains: you lease 2 domains already: the realm lets an account lease at most 2/, 'max_leases';
    $dbh->do(q{UPDATE identity.accounts SET standing = 'limited' WHERE account_id = ?}, undef, $carol);
    is code_of(exception(sub { Hearth::Domains::Account::lease(X(), $ME{carol}, 'pool3.example') })), 403, 'a limited account takes no domain';
    $dbh->do(q{UPDATE identity.accounts SET standing = 'good' WHERE account_id = ?}, undef, $carol);
    # remove
    $dbh->do(q{INSERT INTO identity.aliases (address, account_id, enabled) VALUES ('shop@pool2.example', ?, false)}, undef, $bob);
    like exception(sub { Hearth::Domains::Account::remove(X(), $ME{bob}, 'pool2.example', confirm => 'pool1.example') }), qr/^400 domains: type the domain's name, pool2\.example/, 'the name typed again';
    is code_of(exception(sub { Hearth::Domains::Account::remove(X(), $ME{ann}, 'pool2.example', confirm => 'pool2.example') })), 403, 'not hers';
    @sent = ();
    $r = Hearth::Domains::Account::remove(X(), $ME{bob}, 'pool2.example', confirm => 'pool2.example');
    is owner('pool2.example'), undef, 'no owner'; is catchall('pool2.example'), undef, 'no catch-all: mail refused at RCPT';
    is $r->{aliases_removed}, 1, 'his own address rows at it gone';
    is $dbh->selectrow_array(q{SELECT ended_why FROM identity.domain_leases WHERE domain = 'pool2.example'}), 'removed', 'the lease ended: removed';
    mailed('bob@example.com');
    Hearth::Domains::Account::set_settings($dbh, { max_leases => 'default' });
}

# ---- offers ------------------------------------------------------------------------------------------------------------------------
{
    @sent = ();
    is code_of(exception(sub { Hearth::Domains::Account::give(X(), $ME{bob}, 'annshop.example', 'carol@example.com') })), 403, 'not his to give';
    # an unknown address and an account that is not active answer alike (F5: the answer never says which addresses are accounts)
    my $unknown = exception(sub { Hearth::Domains::Account::give(X(), $ME{ann}, 'annshop.example', 'nobody@example.com') });
    is code_of($unknown), 400, 'no such account: 400';
    $dbh->do(q{UPDATE identity.accounts SET status = 'disabled' WHERE account_id = ?}, undef, $carol);
    is exception(sub { Hearth::Domains::Account::give(X(), $ME{ann}, 'annshop.example', 'carol@example.com') }), $unknown, 'an account not active: the very same answer';
    $dbh->do(q{UPDATE identity.accounts SET status = 'active' WHERE account_id = ?}, undef, $carol);
    like $unknown, qr/^400 domains: the lease cannot be offered to that address$/, 'in words that name nothing';
    is code_of(exception(sub { Hearth::Domains::Account::give(X(), $ME{ann}, 'annshop.example', 'ann@example.com') })), 400, 'not to herself';
    my $o = Hearth::Domains::Account::give(X(), $ME{ann}, 'annshop.example', 'bob@example.com', note => 'for the shop');
    is $o->{state}, 'open'; is $o->{to}, 'bob@example.com'; is $o->{direction}, 'outgoing'; like $o->{expires_at}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'times in UTC, ISO 8601';
    mailed('ann@example.com', 'bob@example.com');
    is owner('annshop.example'), 'ann@example.com', 'offered: it stays with the giver';
    is code_of(exception(sub { Hearth::Domains::Account::give(X(), $ME{ann}, 'annshop.example', 'carol@example.com') })), 409, 'one open offer at a time';
    is code_of(exception(sub { Hearth::Domains::Account::lease(X(), $ME{carol}, 'annshop.example') })), 409;
    my $in = Hearth::Domains::Account::offers(X(), $ME{bob});
    is $in->{total}, 1; is $in->{items}[0]{direction}, 'incoming'; is $in->{items}[0]{note}, 'for the shop';
    is code_of(exception(sub { Hearth::Domains::Account::offer_answer(X(), $ME{carol}, 'annshop.example', 'accept') })), 404, 'not offered to carol';
    # declined, then again and withdrawn, then again and accepted
    Hearth::Domains::Account::offer_answer(X(), $ME{bob}, 'annshop.example', 'decline');
    mailed('ann@example.com');
    is owner('annshop.example'), 'ann@example.com', 'declined: stays';
    # F1: not offered to the same account again within offer_days of a decline (no mail goes)
    like exception(sub { Hearth::Domains::Account::give(X(), $ME{ann}, 'annshop.example', 'bob@example.com') }), qr/^429 domains: your last offer of it to that account for annshop\.example was withdrawn or declined: it may be made again from \d{4}-/, 'declined: not again so soon (429)';
    mailed();
    cool();
    Hearth::Domains::Account::give(X(), $ME{ann}, 'annshop.example', 'bob@example.com'); @sent = ();
    is code_of(exception(sub { Hearth::Domains::Account::offer_withdraw(X(), $ME{bob}, 'annshop.example') })), 404, 'only the giver withdraws';
    Hearth::Domains::Account::offer_withdraw(X(), $ME{ann}, 'annshop.example');
    mailed('bob@example.com');
    is code_of(exception(sub { Hearth::Domains::Account::offer_answer(X(), $ME{bob}, 'annshop.example', 'accept') })), 404, 'a withdrawn offer cannot be accepted';
    is code_of(exception(sub { Hearth::Domains::Account::give(X(), $ME{ann}, 'annshop.example', 'bob@example.com') })), 429, 'withdrawn: not again so soon either';
    cool();
    # expiry
    Hearth::Domains::Account::give(X(), $ME{ann}, 'annshop.example', 'bob@example.com'); @sent = ();
    $dbh->do(q{UPDATE identity.domain_offers SET expires_at = now() - interval '1 second' WHERE state = 'open'});
    is code_of(exception(sub { Hearth::Domains::Account::offer_answer(X(), $ME{bob}, 'annshop.example', 'accept') })), 404, 'an expired offer cannot be accepted';
    is $dbh->selectrow_array(q{SELECT state FROM identity.domain_offers ORDER BY offer_id DESC LIMIT 1}), 'expired', 'and reads as expired';
    # void: the domain changed hands since (an administrator assigned it to carol) -- the offer is void and nothing moves
    Hearth::Domains::Account::give(X(), $ME{ann}, 'annshop.example', 'bob@example.com'); @sent = ();
    $dbh->do(q{UPDATE identity.domains SET account_id = ? WHERE domain = 'annshop.example'}, undef, $carol);
    like exception(sub { Hearth::Domains::Account::offer_answer(X(), $ME{bob}, 'annshop.example', 'accept') }), qr/^409 domains: the offer no longer holds/, 'the domain changed hands: 409';
    is $dbh->selectrow_array(q{SELECT state FROM identity.domain_offers ORDER BY offer_id DESC LIMIT 1}), 'void', 'the offer is void';
    is owner('annshop.example'), 'carol@example.com', 'nothing moved';
    $dbh->do(q{UPDATE identity.domains SET account_id = ? WHERE domain = 'annshop.example'}, undef, $ann);
    # accepted
    Hearth::Domains::Account::give(X(), $ME{ann}, 'annshop.example', 'bob@example.com'); @sent = ();
    my $r = Hearth::Domains::Account::offer_answer(X(by => 'bob@example.com', by_id => $bob), $ME{bob}, 'annshop.example', 'accept');
    is $r->{holder}, 'bob@example.com'; is owner('annshop.example'), 'bob@example.com', 'accepted: his'; is catchall('annshop.example'), 'bob@example.com', 'the catch-all with it';
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.aliases WHERE address = 'sales@annshop.example'}), 0, 'the giver\'s own address rows at it gone';
    mailed('ann@example.com', 'bob@example.com');
    is code_of(exception(sub { Hearth::Domains::Account::offer_answer(X(), $ME{bob}, 'annshop.example', 'accept') })), 404, 'a second accept finds no open offer';
    is $dbh->selectrow_array(q{SELECT how FROM identity.domain_leases WHERE domain = 'annshop.example' AND ended_at IS NULL}), 'offer', 'the holding: by offer';
}

# ---- requests ----------------------------------------------------------------------------------------------------------------------
{
    Hearth::Domains::Account::set_settings($dbh, { max_open_requests => 2 });
    @sent = ();
    like exception(sub { Hearth::Domains::Account::request(X(), $ME{ann}, 'pool3.example') }), qr/^409 domains: pool3\.example is free to lease/, 'a pool domain is leased, not requested';
    my $q = Hearth::Domains::Account::request(X(), $ME{ann}, 'annshop.example', message => 'please, it was mine');
    is $q->{to}, 'the holder', 'the asker is not told who holds it'; unlike JSON::PP->new->encode($q), qr/bob\@example\.com/;
    ok $q->{notified}, 'the owner was told'; is_deeply $q->{mailed}, ['ann@example.com'], '... and the answer names only her own address';
    mailed('bob@example.com', 'ann@example.com');
    is code_of(exception(sub { Hearth::Domains::Account::request(X(), $ME{ann}, 'annshop.example') })), 409, 'one open request per domain';
    Hearth::Domains::Account::set_settings($dbh, { pool => 'none' });
    my $q2 = Hearth::Domains::Account::request(X(), $ME{ann}, 'pool4.example');
    is $q2->{to}, 'the administrators', 'no owner, no pool: the administrators'; mailed('admin@example.com', 'ann@example.com');
    like exception(sub { Hearth::Domains::Account::request(X(), $ME{ann}, 'pool5.example') }), qr/^409 domains: you have 2 open requests: the realm allows 2/, 'max_open_requests';
    my $in = Hearth::Domains::Account::requests(X(), $ME{bob});
    is $in->{total}, 1; is $in->{items}[0]{from}, 'ann@example.com', 'the owner sees who asks'; is $in->{items}[0]{direction}, 'incoming';
    is code_of(exception(sub { Hearth::Domains::Account::request_answer(X(), $ME{carol}, 'annshop.example', 'approve') })), 403, 'only the owner answers';
    Hearth::Domains::Account::request(X(), $ME{carol}, 'annshop.example'); @sent = ();
    like exception(sub { Hearth::Domains::Account::request_answer(X(), $ME{bob}, 'annshop.example', 'approve') }), qr/^400 domains: several accounts ask for annshop\.example/, 'several ask: name one';
    Hearth::Domains::Account::request_answer(X(), $ME{bob}, 'annshop.example', 'decline', account => 'carol@example.com');
    mailed('carol@example.com');
    my $r = Hearth::Domains::Account::request_answer(X(by => 'bob@example.com', by_id => $bob), $ME{bob}, 'annshop.example', 'approve');
    is $r->{holder}, 'ann@example.com', 'approved: moves at once'; is owner('annshop.example'), 'ann@example.com'; is catchall('annshop.example'), 'ann@example.com';
    mailed('ann@example.com', 'bob@example.com');
    is $dbh->selectrow_array(q{SELECT state FROM identity.domain_requests WHERE request_id = ?}, undef, $q->{request_id}), 'approved';
    Hearth::Domains::Account::request_withdraw(X(), $ME{ann}, 'pool4.example');
    is code_of(exception(sub { Hearth::Domains::Account::request_withdraw(X(), $ME{ann}, 'pool4.example') })), 404, 'withdrawn once';
    @sent = ();
    like exception(sub { Hearth::Domains::Account::request(X(), $ME{ann}, 'pool4.example') }), qr/^429 domains: your last request for pool4\.example was withdrawn or declined: it may be made again from /, 'F1: asked again right after a withdrawal: 429';
    is code_of(exception(sub { Hearth::Domains::Account::request(X(), $ME{carol}, 'annshop.example') })), 429, '... and right after a decline';
    mailed();
    # expiry
    my $q3 = Hearth::Domains::Account::request(X(), $ME{carol}, 'pool4.example'); @sent = ();
    $dbh->do(q{UPDATE identity.domain_requests SET expires_at = now() - interval '1 second' WHERE request_id = ?}, undef, $q3->{request_id});
    is Hearth::Domains::Account::requests(X(), $ME{carol})->{total}, 0, 'an expired request is not open';
    is $dbh->selectrow_array(q{SELECT state FROM identity.domain_requests WHERE request_id = ?}, undef, $q3->{request_id}), 'expired';
}

# ---- the administrators' ----------------------------------------------------------------------------------------------------------
{
    my $xa = X(by => 'admin@example.com', by_id => $adm);
    @sent = ();
    is code_of(exception(sub { Hearth::Domains::Account::admin_give($xa, 'annshop.example', 'bob@example.com') })), 409, 'an owned domain is its owner\'s to offer';
    my $o = Hearth::Domains::Account::admin_give($xa, 'pool5.example', 'carol@example.com');
    ok $o->{from_realm}; is $o->{from}, undef; mailed('carol@example.com');
    Hearth::Domains::Account::offer_answer(X(), $ME{carol}, 'pool5.example', 'accept');
    is owner('pool5.example'), 'carol@example.com', 'the realm\'s offer accepted';
    is $dbh->selectrow_array(q{SELECT how FROM identity.domain_leases WHERE domain = 'pool5.example' AND ended_at IS NULL}), 'admin';
    @sent = ();
    like exception(sub { Hearth::Domains::Account::admin_revoke($xa, 'pool5.example', confirm => 'x') }), qr/^400 domains: type the domain's name/;
    my $r = Hearth::Domains::Account::admin_revoke($xa, 'pool5.example', confirm => 'pool5.example', reason => 'a trial');
    is $r->{from}, 'carol@example.com'; is owner('pool5.example'), undef, 'revoked: no owner'; mailed('carol@example.com');
    is $dbh->selectrow_array(q{SELECT ended_why FROM identity.domain_leases WHERE domain = 'pool5.example' ORDER BY lease_id DESC LIMIT 1}), 'revoked';
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'domain.revoked'}), 1, 'audited';
    # a request to the administrators, answered
    my $q = Hearth::Domains::Account::request(X(), $ME{carol}, 'pool6.example'); @sent = ();
    is Hearth::Domains::Account::admin_requests($xa, state => 'open', domain => 'pool6.example')->{items}[0]{to}, 'the administrators';
    my $a = Hearth::Domains::Account::admin_request_answer($xa, $q->{request_id}, 'approve');
    is $a->{holder}, 'carol@example.com'; is owner('pool6.example'), 'carol@example.com'; mailed('carol@example.com');
    is code_of(exception(sub { Hearth::Domains::Account::admin_request_answer($xa, $q->{request_id}, 'approve') })), 409, 'answered once';
    my $q2 = Hearth::Domains::Account::request(X(), $ME{bob}, 'pool6.example');
    is code_of(exception(sub { Hearth::Domains::Account::admin_request_answer($xa, $q2->{request_id}, 'approve') })), 409, 'an owned domain\'s request is its owner\'s';
    ok Hearth::Domains::Account::admin_offers($xa)->{total} >= 5, 'every offer';
    is code_of(exception(sub { Hearth::Domains::Account::admin_offers($xa, state => 'nope') })), 400;
}

# ---- the term: lease years, renew, an offer carries the lease, the reminder, the grace, the end ---------------------------------
{
    Hearth::Domains::Account::set_settings($dbh, { pool => 'unassigned', max_leases => 50, lease_max_years => 5 });
    $st->add(domain => "term$_.example", registrar => 'main', state => 'active', added_by => 'import', serves => [qw(mail dns names)]) for 1 .. 3;
    my $xb = X(by => 'bob@example.com', by_id => $bob);
    is code_of(exception(sub { Hearth::Domains::Account::lease($xb, $ME{bob}, 'term1.example', years => 0) })), 400, 'years 0: refused';
    like exception(sub { Hearth::Domains::Account::lease($xb, $ME{bob}, 'term1.example', years => 6) }), qr/years is a whole number from 1 to 5/, 'past lease_max_years: refused';
    my $r = Hearth::Domains::Account::lease($xb, $ME{bob}, 'term1.example', years => 2);
    is $r->{lease}{term_years}, 2, 'a term of two years';
    is $dbh->selectrow_array(q{SELECT expires_at = leased_at + interval '2 years' FROM identity.domain_leases WHERE domain = 'term1.example' AND ended_at IS NULL}), 1, 'running two years';
    like exception(sub { Hearth::Domains::Account::renew($xb, $ME{bob}, 'term1.example', years => 4) }), qr/^409 domains: a lease runs at most 5 years ahead of today/, 'a renewal past lease_max_years ahead: refused';
    is code_of(exception(sub { Hearth::Domains::Account::renew(X(), $ME{carol}, 'term1.example') })), 403, 'only the holder renews';
    @sent = ();
    $r = Hearth::Domains::Account::renew($xb, $ME{bob}, 'term1.example', years => 2);
    is $r->{lease}{term_years}, 4, 'renewed: four years in all'; ok $r->{lease}{renewed_at};
    is $dbh->selectrow_array(q{SELECT expires_at = leased_at + interval '4 years' FROM identity.domain_leases WHERE domain = 'term1.example' AND ended_at IS NULL}), 1, 'extended from where it ended';
    mailed('bob@example.com');
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'domain.renewed'}), 1, 'audited (domain.renewed)';
    # an offer hands the lease on with what is left of it
    my $end = $dbh->selectrow_array(q{SELECT expires_at FROM identity.domain_leases WHERE domain = 'term1.example' AND ended_at IS NULL});
    my $o = Hearth::Domains::Account::give($xb, $ME{bob}, 'term1.example', 'carol@example.com');
    ok $o->{lease}{carried}, 'the offer carries the lease'; ok $o->{lease}{expires_at};
    Hearth::Domains::Account::offer_answer(X(), $ME{carol}, 'term1.example', 'accept'); @sent = ();
    my $l = $dbh->selectrow_hashref(q{SELECT * FROM identity.domain_leases WHERE domain = 'term1.example' AND ended_at IS NULL});
    is $l->{account_id}, $carol; is $l->{expires_at}, $end, 'the same end'; is $l->{term_years}, 4; is $l->{how}, 'offer';
    # the reminder, once
    $dbh->do(q{UPDATE identity.domain_leases SET expires_at = now() + interval '10 days' WHERE lease_id = ?}, undef, $l->{lease_id});
    my @lines = Hearth::Domains::Account::sweep(X());
    like "@lines", qr/reminded carol\@example\.com that term1\.example runs out/, 'the sweep reminds';
    mailed('carol@example.com');
    Hearth::Domains::Account::sweep(X()); mailed();
    # the grace: still hers, renewable
    $dbh->do(q{UPDATE identity.domain_leases SET expires_at = now() - interval '1 day' WHERE lease_id = ?}, undef, $l->{lease_id});
    my $s = Hearth::Domains::Account::status(X(), $ME{carol}, 'term1.example');
    is $s->{lease}{state}, 'grace', 'past its end: in its grace'; is $s->{lease_state}, 'grace'; like $s->{said}, qr/held for you until/;
    is owner('term1.example'), 'carol@example.com', 'still hers in the grace';
    # the end: back to the realm once the grace is over
    $dbh->do(q{UPDATE identity.domain_leases SET expires_at = now() - interval '15 days' WHERE lease_id = ?}, undef, $l->{lease_id});
    @sent = ();
    my $list = Hearth::Domains::Account::list(X(), $ME{carol});
    ok !(grep { $_->{domain} eq 'term1.example' } @{ $list->{items} }), 'the grace over: not hers any more (ended when read)';
    is owner('term1.example'), undef, 'leased to nobody'; is catchall('term1.example'), undef, 'mail refused, as remove';
    is $dbh->selectrow_array(q{SELECT ended_why FROM identity.domain_leases WHERE lease_id = ?}, undef, $l->{lease_id}), 'expired';
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'domain.lease-expired'}), 1, 'audited (domain.lease-expired)';
    mailed('carol@example.com');
    # a domain an administrator assigned (no lease row): no end, nothing to renew
    $dbh->do(q{UPDATE identity.domains SET account_id = ? WHERE domain = 'term2.example'}, undef, $bob);
    like exception(sub { Hearth::Domains::Account::renew($xb, $ME{bob}, 'term2.example') }), qr/^409 domains: you lease term2\.example with no end/;
    is Hearth::Domains::Account::status($xb, $ME{bob}, 'term2.example')->{lease_state}, 'active';
    # a request to the administrators asks a term; approved, a new lease of that term
    Hearth::Domains::Account::set_settings($dbh, { pool => 'none' });
    my $q = Hearth::Domains::Account::request(X(), $ME{carol}, 'term3.example', years => 3);
    is $q->{lease}{term_years}, 3, 'the term asked'; ok !$q->{lease}{carried};
    my $a = Hearth::Domains::Account::admin_request_answer(X(by => 'admin@example.com', by_id => $adm), $q->{request_id}, 'approve');
    is $a->{lease}{term_years}, 3, 'approved: a lease of three years'; is $a->{lease}{how}, 'admin';
    # the realm's offer of a term
    Hearth::Domains::Account::set_settings($dbh, { lease_max_years => 'default', pool => 'unassigned' });
    @sent = ();
}

# ---- the minute's runner: `hearth fleet requests run` -> Hearth::Domains::follow_domains -> follow_leases (the vip holder) ---------
{
    require Hearth::Domains; require Hearth::Config; require File::Temp;
    my $d = File::Temp::tempdir(CLEANUP => 1);
    Hearth::Util::spew_atomic("$d/hearth.conf", "base_domain: example.com\nfeatures:\n  domains:\n    enabled: true\n");
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err;
    my $cli = bless { out => $o, err => $e, opt => {}, config => $cfg }, 'Hearth::CLI';
    my $mk = sub ($holder) { Hearth::Domains->new(cli => $cli, name => 'domains', config => $cfg, fcfg => $cfg->feature('domains'), connect => sub ($c) { $dbh }, facts => [], mailer => $mailer, holder => $holder) };
    $dbh->do(q{UPDATE identity.domain_leases SET expires_at = now() - interval '30 days' WHERE domain = 'term3.example' AND ended_at IS NULL});
    @sent = ();
    is_deeply [ $mk->(0)->follow_domains ], [], 'not the vip holder: the clock is not run here';
    is owner('term3.example'), 'carol@example.com', 'still leased';
    my @l = $mk->(1)->follow_domains;
    like "@l", qr/leases: term3\.example: the lease of carol\@example\.com ran out: back to the realm/, 'the holder\'s minute ends the lease';
    is owner('term3.example'), undef; mailed('carol@example.com');
}

# ---- two processes leasing one pool domain at once: exactly one wins ---------------------------------------------------------------
{
    Hearth::Domains::Account::set_settings($dbh, { pool => 'unassigned', max_leases => 50 });
    $st->add(domain => 'race.example', registrar => 'main', state => 'active', added_by => 'import', serves => [qw(mail dns names)]);
    my @kids;
    for my $who (qw(bob carol)) {
        pipe(my $r, my $w) or die;
        my $pid = fork // die;
        if (!$pid) {
            close $r;
            my $h = $pg->{connect}->();
            my $x = { store => Hearth::Domains::Store->new(dbh => $h), identity => Hearth::Identity::Store->new(dbh => $h), cfg => { base_domain => 'example.com' }, by => "$who\@example.com", via => 'test', mail_domains => ['example.com'] };
            my $got = eval { Hearth::Domains::Account::lease($x, $ME{$who}, 'race.example'); 1 } ? 'won' : code_of($@);
            print $w "$got\n"; close $w; $h->disconnect; POSIX::_exit(0);
        }
        close $w; push @kids, [ $pid, $r ];
    }
    my @res = map { my $fh = $_->[1]; my $l = <$fh>; waitpid $_->[0], 0; chomp $l; $l } @kids;
    is_deeply [ sort @res ], [ '409', 'won' ], 'one lease wins, the other is refused';
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.domain_leases WHERE domain = 'race.example' AND ended_at IS NULL}), 1, 'one open lease';
}

# ---- F1 (the review of 2026-12-30): requests and offers are no stream of mail ----------------------------------------------------
{
    my $dave = $ids->create(email => 'dave@example.com', display_name => 'Dave', secret_hash => undef, roles => ['user']);
    my $me = { account_id => $dave, email => 'dave@example.com', roles => ['user'] };
    $st->add(domain => "f1$_.example", registrar => 'main', state => 'active', added_by => 'import', serves => [qw(mail dns names)]) for 'a' .. 'f';
    my $pool_was = Hearth::Domains::Account::settings($dbh, {})->{pool};
    Hearth::Domains::Account::set_settings($dbh, { max_open_requests => 10, max_new_per_day => 5, pool => 'none' });
    is Hearth::Domains::Account::settings($dbh, {})->{max_new_per_day}, 5, 'max_new_per_day is a setting';
    @sent = ();
    for my $l ('a' .. 'c') { my $q = Hearth::Domains::Account::request(X(), $me, "f1$l.example"); ok $q->{notified}, "request $l: the administrators are told" }
    mailed(('admin@example.com', 'dave@example.com') x 3);
    my $q4 = Hearth::Domains::Account::request(X(), $me, 'f1d.example');
    ok !$q4->{notified}, 'the fourth of the day: the administrators are not mailed again'; mailed('dave@example.com');
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.domain_requests WHERE account_id = ? AND state = 'open'}, undef, $dave), 4, '... though the request is made (admin-domain-requests lists it)';
    Hearth::Domains::Account::request(X(), $me, 'f1e.example'); @sent = ();
    like exception(sub { Hearth::Domains::Account::request(X(), $me, 'f1f.example') }), qr/^429 domains: you made 5 requests and offers of leases in the last day: the realm allows 5 a day/, 'the sixth of the day: 429';
    mailed();
    # withdrawing does not give one back, and an offer counts too
    Hearth::Domains::Account::request_withdraw(X(), $me, 'f1a.example');
    is code_of(exception(sub { Hearth::Domains::Account::request(X(), $me, 'f1f.example') })), 429, 'a withdrawal gives none back';
    $dbh->do(q{UPDATE identity.domains SET account_id = ? WHERE domain = 'f1f.example'}, undef, $dave);
    is code_of(exception(sub { Hearth::Domains::Account::give(X(), $me, 'f1f.example', 'bob@example.com') })), 429, 'an offer counts with the requests';
    mailed();
    $dbh->do(q{UPDATE identity.domains SET account_id = NULL WHERE domain = 'f1f.example'});
    $dbh->do(q{UPDATE identity.domain_requests SET state = 'withdrawn', ended_at = now() WHERE account_id = ? AND state = 'open'}, undef, $dave);
    cool();
    Hearth::Domains::Account::set_settings($dbh, { max_open_requests => 'default', max_new_per_day => 'default', pool => $pool_was });
}

# ---- the API ----------------------------------------------------------------------------------------------------------------------
SKIP: {
    skip 'Mojolicious is not installed', 1 unless eval { require Test::Mojo; 1 };
    $ENV{MOJO_REVERSE_PROXY} = 1; $ENV{MOJO_LOG_LEVEL} = 'fatal';
    require Hearth::API::App;
    my $t = Test::Mojo->new('Hearth::API::App');
    my $app = $t->app;
    $app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {} } });
    $app->identity($ids);
    $app->store_for('domains', 'Hearth::Domains::Store', $st);
    my $RQ = Hearth::Fleet::Requests->new(dbh => $dbh);
    $app->store_for('requests', 'Hearth::Fleet::Requests', $RQ);
    $app->{api_mailer} = $mailer;
    my %tok = (admin => 'm' x 48, ann => 'n' x 48, bob => 'b' x 48, carol => 'c' x 48, bobapp => 'a' x 48);
    no warnings 'redefine';
    my %FACTOR;
    local *Hearth::API::Auth::has_factor = sub ($c, $me) { return $FACTOR{ $me->{email} } ? 1 : 0 };
    local *Hearth::Identity::Store::api_token_resolve = sub ($self, $raw) {
        my ($who) = grep { $tok{$_} eq ($raw // '') } keys %tok or return undef;
        my $m = $ME{ $who eq 'bobapp' ? 'bob' : $who };
        return { account_id => $m->{account_id}, email => $m->{email}, display_name => ucfirst $who, status => 'active', roles => $m->{roles}, kind => ($who eq 'admin' ? 'admin' : $who eq 'bobapp' ? 'app' : 'session'), scope => ($who eq 'admin' ? 'admin' : 'write'), session_id => undef, expires_at => '2099-01-01 00:00:00+00' };
    };
    my $H = sub ($w) { { Authorization => "Bearer $tok{$w}" } };
    # F9 (the review of 2026-12-30): an app's token (OAuth) never hands a lease away, factor or not -- it may read and ask
    $t->get_ok('/api/v1/domains' => $H->('bobapp'))->status_is(200, 'an app reads the leases');
    $t->delete_ok('/api/v1/domains/pool1.example' => $H->('bobapp') => json => { confirm => 'pool1.example' })->status_is(403)->json_like('/error', qr/^an app's token may not do this: .*handing a leased domain away/);
    $t->post_ok('/api/v1/domains/pool1.example/offer' => $H->('bobapp') => json => { to => 'carol@example.com' })->status_is(403)->json_like('/error', qr/^an app's token may not do this/);
    $t->post_ok('/api/v1/domains/pool1.example/request/approve' => $H->('bobapp') => json => {})->status_is(403)->json_like('/error', qr/^an app's token may not do this/);
    ok Hearth::API::Abilities::not_for_apps($_), "$_->{id}: not for apps (the reference says so too)" for grep { $_->{id} =~ /^(?:domains-remove|domains-give|domains-request-approve)$/ } Hearth::API::Abilities::all();
    ok !Hearth::API::Abilities::not_for_apps($_), "$_->{id}: for apps too" for grep { $_->{id} =~ /^(?:domains-mine|domains-request|domains-offer-accept)$/ } Hearth::API::Abilities::all();
    $t->get_ok('/api/v1/domains' => $H->('bob'))->status_is(200)->json_is('/personal_domain', 'bob.example.com')->json_is('/items/0/kind', 'personal')->json_is('/items/0/removable', Mojo::JSON->false);
    $t->get_ok('/api/v1/domains/search?q=^pool3' => $H->('bob'))->status_is(200)->json_is('/items/0/domain', 'pool3.example')->json_is('/items/0/available', Mojo::JSON->true);
    $t->get_ok('/api/v1/domains/search?q=(a%2B)%2B' => $H->('bob'))->status_is(400)->json_like('/error', qr/quantifier after a group/);
    $t->get_ok('/api/v1/domains/offers' => $H->('bob'))->status_is(200)->json_has('/items');
    $t->get_ok('/api/v1/domains/requests' => $H->('bob'))->status_is(200)->json_has('/items');
    $t->get_ok('/api/v1/domains/pool3.example' => $H->('bob'))->status_is(200)->json_is('/available', Mojo::JSON->true);
    $t->post_ok('/api/v1/domains/pool3.example/lease' => $H->('bob') => json => { years => 99 })->status_is(400)->json_like('/error', qr/years is a whole number/);
    $t->post_ok('/api/v1/domains/pool3.example/lease' => $H->('bob') => json => { years => 2 })->status_is(201)->json_is('/holder', 'bob@example.com')->json_is('/lease/term_years', 2);
    $t->post_ok('/api/v1/domains/pool3.example/renew' => $H->('bob') => json => { years => 1 })->status_is(200)->json_is('/lease/term_years', 3)->json_like('/said', qr/runs until/);
    $t->get_ok('/api/v1/domains/pool3.example' => $H->('bob'))->status_is(200)->json_is('/lease/state', 'active')->json_like('/said', qr/You lease pool3\.example until/);
    $t->post_ok('/api/v1/domains/pool3.example/lease' => $H->('carol'))->status_is(409)->json_like('/error', qr/is leased to another account/);
    $t->post_ok('/api/v1/domains/pool3.example/offer' => $H->('bob') => json => { to => 'carol@example.com' })->status_is(201)->json_is('/state', 'open');
    $t->post_ok('/api/v1/domains/pool3.example/offer/accept' => $H->('carol'))->status_is(200)->json_is('/holder', 'carol@example.com');
    $t->post_ok('/api/v1/domains/pool3.example/offer/accept' => $H->('carol'))->status_is(404);
    $t->post_ok('/api/v1/domains/pool3.example/request' => $H->('bob') => json => { message => 'back please' })->status_is(201)->json_is('/to', 'the holder');
    $FACTOR{'carol@example.com'} = 1;
    $t->post_ok('/api/v1/domains/pool3.example/request/approve' => $H->('carol') => json => {})->status_is(400)->json_like('/error', qr/needs a current code/, 'a second factor: a code asked');
    $t->post_ok('/api/v1/domains/pool3.example/request/decline' => $H->('carol') => json => {})->status_is(200)->json_is('/state', 'declined', 'declining needs no code');
    $t->delete_ok('/api/v1/domains/pool3.example' => $H->('carol') => json => { confirm => 'nope.example' })->status_is(400)->json_like('/error', qr/type the domain's name/, 'the typo first: no code spent');
    $t->delete_ok('/api/v1/domains/pool3.example' => $H->('carol') => json => { confirm => 'pool3.example' })->status_is(400)->json_like('/error', qr/needs a current code/);
    delete $FACTOR{'carol@example.com'};
    $t->delete_ok('/api/v1/domains/pool3.example' => $H->('carol') => json => { confirm => 'pool3.example' })->status_is(200)->json_like('/said', qr/lease of pool3\.example has ended/);
    $t->post_ok('/api/v1/domains/check' => $H->('bob') => json => { name => 'example', tlds => ['org'] })->status_is(403, 'asking the realm to register: for accounts the registrar settings allow');
    $t->post_ok('/api/v1/domains/check' => $H->('admin') => json => { name => 'example', tlds => 'org net' })->status_is(202)->json_is('/names', [qw(example.org example.net)]);
    my $rid = $t->tx->res->json->{request_id};
    $t->get_ok("/api/v1/domains/check/$rid" => $H->('admin'))->status_is(200)->json_is('/state', 'queued');
    $t->get_ok("/api/v1/domains/check/$rid" => $H->('bob'))->status_is(404, 'another account\'s check');
    $RQ->{dbh}->do(q{UPDATE fleet.requests SET state = 'done', result = ? WHERE request_id = ?}, undef, "registrar: main\nexample.org: not available\nexample.net: available, \$11.98", $rid);
    $t->get_ok("/api/v1/domains/check/$rid" => $H->('admin'))->status_is(200)->json_is('/registrar', 'main')->json_is('/items/1/available', Mojo::JSON->true)->json_is('/items/1/price', '11.98')->json_is('/items/0/available', Mojo::JSON->false);
    $t->post_ok('/api/v1/domains/check' => $H->('admin') => json => { name => 'x', tlds => [ map { "t$_" } 1 .. 11 ] })->status_is(400)->json_like('/error', qr/at most 10 names/);
    # the administrator's
    $t->get_ok('/api/v1/admin/settings/domains-account' => $H->('admin'))->status_is(200)->json_is('/pool', 'unassigned');
    $t->get_ok('/api/v1/admin/settings/domains-lease' => $H->('admin'))->status_is(200)->json_is('/lease_max_years', 10)->json_is('/lease_grace_days', 14)->json_is('/lease_reminder_days', 30);
    $t->put_ok('/api/v1/admin/settings/domains-lease' => $H->('admin') => json => { pool => 'none' })->status_is(400)->json_like('/error', qr/not a setting here: pool/);
    $t->put_ok('/api/v1/admin/settings/domains-lease' => $H->('admin') => json => { lease_grace_days => 30 })->status_is(200)->json_is('/lease_grace_days', 30)->json_is('/custom', ['lease_grace_days']);
    $t->put_ok('/api/v1/admin/settings/domains-lease' => $H->('admin') => json => { lease_grace_days => 'default' })->status_is(200)->json_is('/lease_grace_days', 14);
    $t->get_ok('/api/v1/admin/settings/domains-account' => $H->('bob'))->status_is(403);
    $t->put_ok('/api/v1/admin/settings/domains-account' => $H->('admin') => json => { pool => 'none', nope => 1 })->status_is(400)->json_like('/error', qr/not a setting here: nope/);
    $t->put_ok('/api/v1/admin/settings/domains-account' => $H->('admin') => json => { pool => 'none' })->status_is(200)->json_is('/pool', 'none')->json_like('/said', qr/pool none/);
    $t->post_ok('/api/v1/admin/managed-domains/pool3.example/offer' => $H->('admin') => json => { to => 'ann@example.com' })->status_is(201)->json_is('/from_realm', Mojo::JSON->true);
    $t->get_ok('/api/v1/admin/domain-offers?state=open' => $H->('admin'))->status_is(200)->json_is('/items/0/domain', 'pool3.example');
    $t->post_ok('/api/v1/admin/managed-domains/pool3.example/revoke' => $H->('admin') => json => { confirm => 'pool3.example' })->status_is(200)->json_like('/said', qr/open offer of pool3\.example is withdrawn/);
    $t->get_ok('/api/v1/admin/domain-requests' => $H->('admin'))->status_is(200)->json_has('/items/0/request_id');
    $t->post_ok('/api/v1/admin/domain-requests/999999' => $H->('admin') => json => { answer => 'approve' })->status_is(404);
    $t->get_ok('/api/v1/admin/domain-offers' => $H->('bob'))->status_is(403, 'the admin\'s list: refused to an account');
}

# ---- hearth-cli's words for them (Hearth::API::CLI, the Python mapping's mirror; t/63 keeps the two equal) ---------------------------
{
    require Hearth::API::CLI; require Hearth::API::Abilities;
    my @all = Hearth::API::Abilities::all();
    my %u = %{ Hearth::API::CLI::usage_of(\@all) };
    is $u{'domains-mine'}, 'hearth-cli domains list';
    is $u{'domains-search'}, 'hearth-cli domains search <q>';
    like $u{'domains-give'}, qr/^hearth-cli domains give <domain> <to> \[--note <value>\]/;
    like $u{'domains-remove'}, qr/^hearth-cli domains remove <domain> --confirm <value>/;
    is $u{'domains-offer-accept'}, 'hearth-cli domains offer accept <domain>';
    like $u{'domains-request'}, qr/^hearth-cli domains request ask <domain>/;
    like $u{'domains-request-approve'}, qr/^hearth-cli domains request approve <domain> \[<account>\]/;
    like $u{'domains-check'}, qr/^hearth-cli domains check <name> \[<tlds>\.\.\.\]/;
    like $u{'admin-domain-revoke'}, qr/^hearth-cli admin domains revoke <domain> --confirm <value>/;
    is $u{'domains-account-settings'}, 'hearth-cli admin domains account-settings show';
}

done_testing;
