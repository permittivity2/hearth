# Domains of an account's own (docs/domains.md "Domains of your own"; Hearth::Domains::Account, schema identity 028):
#   - the migration: new tables only, twice harmlessly, on a populated identity.domains (no existing column touched);
#   - the settings: defaults, the config, the realm's (identity.settings), refusals;
#   - list (the own <local>.<bd> first, never removable), status, the limited regex search (what it refuses, the pool);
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
use Hearth::Util qw(slurp);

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
    is_deeply [ @$s{qw(offer_days request_days max_open_requests max_leases pool)} ], [ 14, 14, 5, 3, 'none' ], 'the defaults: 14, 14, 5, 3, the pool off';
    $s = Hearth::Domains::Account::settings($dbh, { features => { domains => { accounts => { offer_days => 7, pool => 'unassigned', max_leases => 'x' } } } });
    is_deeply [ @$s{qw(offer_days pool max_leases)} ], [ 7, 'unassigned', 3 ], 'the config over the defaults (a bad value ignored)';
    like exception(sub { Hearth::Domains::Account::set_settings($dbh, { pool => 'all' }) }), qr/^400 domains: pool is none or unassigned/, 'a bad pool refused';
    like exception(sub { Hearth::Domains::Account::set_settings($dbh, { offer_days => 0 }) }), qr/offer_days is a whole number from 1 to 365/, 'a number out of range refused';
    like exception(sub { Hearth::Domains::Account::set_settings($dbh, { nope => 1 }) }), qr/nope is not a setting/;
    Hearth::Domains::Account::set_settings($dbh, { offer_days => 10 }, by => 'admin@example.com');
    $s = Hearth::Domains::Account::settings($dbh, { features => { domains => { accounts => { offer_days => 7 } } } });
    is $s->{offer_days}, 10, 'the realm\'s over the config'; ok $s->{custom}{offer_days}; is $s->{updated_by}, 'admin@example.com';
    Hearth::Domains::Account::set_settings($dbh, { offer_days => 'default' });
    is Hearth::Domains::Account::settings($dbh, {})->{offer_days}, 14, 'default clears it';
}

# ---- list, status, search ----------------------------------------------------------------------------------------------------
{
    my $l = Hearth::Domains::Account::list(X(), $ME{ann});
    is $l->{own_domain}, 'ann.example.com', 'the own domain';
    is_deeply [ map { "$_->{domain}:$_->{kind}" } @{ $l->{items} } ], [ 'ann.example.com:own', 'annshop.example:domain' ], 'the own domain first, then the realm\'s domains that are hers';
    ok !$l->{items}[0]{removable}, 'the own domain is never removable'; ok $l->{items}[1]{removable};
    is $l->{items}[1]{lease}, undef, 'assigned by an administrator: no lease row';
    is code_of(exception(sub { Hearth::Domains::Account::remove(X(), $ME{ann}, 'ann.example.com', confirm => 'ann.example.com') })), 409, 'the own domain cannot be removed';
    like exception(sub { Hearth::Domains::Account::give(X(), $ME{ann}, 'ann.example.com', 'bob@example.com') }), qr/your own domain: it cannot be removed, given or requested/, '... or given';
    like exception(sub { Hearth::Domains::Account::request(X(), $ME{bob}, 'bob.example.com') }), qr/your own domain/, '... or requested';
    is Hearth::Domains::Account::status(X(), $ME{ann}, 'ann.example.com')->{kind}, 'own';
    my $s = Hearth::Domains::Account::status(X(), $ME{bob}, 'annshop.example');
    ok !$s->{yours} && $s->{owned} && !$s->{available}, 'someone else\'s: owned, not available';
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
    like exception(sub { Hearth::Domains::Account::lease(X(), $ME{admin}, 'nope.example') }), qr/^409 domains: nope\.example is not one of the realm's domains: buying one for an account is not built yet/, 'one allowed to buy: 409, words';
    @sent = ();
    my $r = Hearth::Domains::Account::lease(X(by => 'bob@example.com', by_id => $bob), $ME{bob}, 'Pool1.Example');
    is $r->{owner}, 'bob@example.com'; is owner('pool1.example'), 'bob@example.com', 'the owner moved'; is catchall('pool1.example'), 'bob@example.com', 'and the catch-all with it';
    mailed('bob@example.com');
    my $l = $dbh->selectrow_hashref(q{SELECT * FROM identity.domain_leases WHERE domain = 'pool1.example' AND ended_at IS NULL});
    is $l->{how}, 'lease'; is $l->{expires_at}, undef, 'no end'; is $l->{price_cents}, 0, 'free';
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'domain.leased' AND details->>'domain' = 'pool1.example'}), 1, 'audited (domain.leased)';
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'domain.assigned' AND details->>'domain' = 'pool1.example'}), 1, '... through the assign (domain.assigned)';
    is code_of(exception(sub { Hearth::Domains::Account::lease(X(), $ME{bob}, 'pool1.example') })), 409, 'his already: 409';
    Hearth::Domains::Account::lease(X(), $ME{bob}, 'pool2.example');
    like exception(sub { Hearth::Domains::Account::lease(X(), $ME{bob}, 'pool3.example') }), qr/^409 domains: you hold 2 domains already: the realm lets an account lease at most 2/, 'max_leases';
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
    is code_of(exception(sub { Hearth::Domains::Account::give(X(), $ME{ann}, 'annshop.example', 'nobody@example.com') })), 404, 'no such account';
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
    Hearth::Domains::Account::give(X(), $ME{ann}, 'annshop.example', 'bob@example.com'); @sent = ();
    is code_of(exception(sub { Hearth::Domains::Account::offer_withdraw(X(), $ME{bob}, 'annshop.example') })), 404, 'only the giver withdraws';
    Hearth::Domains::Account::offer_withdraw(X(), $ME{ann}, 'annshop.example');
    mailed('bob@example.com');
    is code_of(exception(sub { Hearth::Domains::Account::offer_answer(X(), $ME{bob}, 'annshop.example', 'accept') })), 404, 'a withdrawn offer cannot be accepted';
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
    is $r->{owner}, 'bob@example.com'; is owner('annshop.example'), 'bob@example.com', 'accepted: his'; is catchall('annshop.example'), 'bob@example.com', 'the catch-all with it';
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
    is $q->{to}, 'the owner', 'the asker is not told who owns it'; unlike JSON::PP->new->encode($q), qr/bob\@example\.com/;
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
    is $r->{owner}, 'ann@example.com', 'approved: moves at once'; is owner('annshop.example'), 'ann@example.com'; is catchall('annshop.example'), 'ann@example.com';
    mailed('ann@example.com', 'bob@example.com');
    is $dbh->selectrow_array(q{SELECT state FROM identity.domain_requests WHERE request_id = ?}, undef, $q->{request_id}), 'approved';
    Hearth::Domains::Account::request_withdraw(X(), $ME{ann}, 'pool4.example');
    is code_of(exception(sub { Hearth::Domains::Account::request_withdraw(X(), $ME{ann}, 'pool4.example') })), 404, 'withdrawn once';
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
    is $a->{owner}, 'carol@example.com'; is owner('pool6.example'), 'carol@example.com'; mailed('carol@example.com');
    is code_of(exception(sub { Hearth::Domains::Account::admin_request_answer($xa, $q->{request_id}, 'approve') })), 409, 'answered once';
    my $q2 = Hearth::Domains::Account::request(X(), $ME{bob}, 'pool6.example');
    is code_of(exception(sub { Hearth::Domains::Account::admin_request_answer($xa, $q2->{request_id}, 'approve') })), 409, 'an owned domain\'s request is its owner\'s';
    ok Hearth::Domains::Account::admin_offers($xa)->{total} >= 5, 'every offer';
    is code_of(exception(sub { Hearth::Domains::Account::admin_offers($xa, state => 'nope') })), 400;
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
    my %tok = (admin => 'm' x 48, ann => 'n' x 48, bob => 'b' x 48, carol => 'c' x 48);
    no warnings 'redefine';
    my %FACTOR;
    local *Hearth::API::Auth::has_factor = sub ($c, $me) { return $FACTOR{ $me->{email} } ? 1 : 0 };
    local *Hearth::Identity::Store::api_token_resolve = sub ($self, $raw) {
        my ($who) = grep { $tok{$_} eq ($raw // '') } keys %tok or return undef;
        my $m = $ME{$who};
        return { account_id => $m->{account_id}, email => $m->{email}, display_name => ucfirst $who, status => 'active', roles => $m->{roles}, kind => ($who eq 'admin' ? 'admin' : 'session'), scope => ($who eq 'admin' ? 'admin' : 'write'), session_id => undef, expires_at => '2099-01-01 00:00:00+00' };
    };
    my $H = sub ($w) { { Authorization => "Bearer $tok{$w}" } };
    $t->get_ok('/api/v1/domains' => $H->('bob'))->status_is(200)->json_is('/own_domain', 'bob.example.com')->json_is('/items/0/kind', 'own')->json_is('/items/0/removable', Mojo::JSON->false);
    $t->get_ok('/api/v1/domains/search?q=^pool3' => $H->('bob'))->status_is(200)->json_is('/items/0/domain', 'pool3.example')->json_is('/items/0/available', Mojo::JSON->true);
    $t->get_ok('/api/v1/domains/search?q=(a%2B)%2B' => $H->('bob'))->status_is(400)->json_like('/error', qr/quantifier after a group/);
    $t->get_ok('/api/v1/domains/offers' => $H->('bob'))->status_is(200)->json_has('/items');
    $t->get_ok('/api/v1/domains/requests' => $H->('bob'))->status_is(200)->json_has('/items');
    $t->get_ok('/api/v1/domains/pool3.example' => $H->('bob'))->status_is(200)->json_is('/available', Mojo::JSON->true);
    $t->post_ok('/api/v1/domains/pool3.example/lease' => $H->('bob'))->status_is(201)->json_is('/owner', 'bob@example.com');
    $t->post_ok('/api/v1/domains/pool3.example/lease' => $H->('carol'))->status_is(409)->json_like('/error', qr/belongs to another account/);
    $t->post_ok('/api/v1/domains/pool3.example/offer' => $H->('bob') => json => { to => 'carol@example.com' })->status_is(201)->json_is('/state', 'open');
    $t->post_ok('/api/v1/domains/pool3.example/offer/accept' => $H->('carol'))->status_is(200)->json_is('/owner', 'carol@example.com');
    $t->post_ok('/api/v1/domains/pool3.example/offer/accept' => $H->('carol'))->status_is(404);
    $t->post_ok('/api/v1/domains/pool3.example/request' => $H->('bob') => json => { message => 'back please' })->status_is(201)->json_is('/to', 'the owner');
    $FACTOR{'carol@example.com'} = 1;
    $t->post_ok('/api/v1/domains/pool3.example/request/approve' => $H->('carol') => json => {})->status_is(400)->json_like('/error', qr/needs a current code/, 'a second factor: a code asked');
    $t->post_ok('/api/v1/domains/pool3.example/request/decline' => $H->('carol') => json => {})->status_is(200)->json_is('/state', 'declined', 'declining needs no code');
    $t->delete_ok('/api/v1/domains/pool3.example' => $H->('carol') => json => { confirm => 'nope.example' })->status_is(400)->json_like('/error', qr/type the domain's name/, 'the typo first: no code spent');
    $t->delete_ok('/api/v1/domains/pool3.example' => $H->('carol') => json => { confirm => 'pool3.example' })->status_is(400)->json_like('/error', qr/needs a current code/);
    delete $FACTOR{'carol@example.com'};
    $t->delete_ok('/api/v1/domains/pool3.example' => $H->('carol') => json => { confirm => 'pool3.example' })->status_is(200)->json_like('/said', qr/no longer yours/);
    $t->post_ok('/api/v1/domains/check' => $H->('bob') => json => { name => 'example', tlds => ['org'] })->status_is(403, 'checking at a registrar: for accounts allowed to buy');
    $t->post_ok('/api/v1/domains/check' => $H->('admin') => json => { name => 'example', tlds => 'org net' })->status_is(202)->json_is('/names', [qw(example.org example.net)]);
    my $rid = $t->tx->res->json->{request_id};
    $t->get_ok("/api/v1/domains/check/$rid" => $H->('admin'))->status_is(200)->json_is('/state', 'queued');
    $t->get_ok("/api/v1/domains/check/$rid" => $H->('bob'))->status_is(404, 'another account\'s check');
    $RQ->{dbh}->do(q{UPDATE fleet.requests SET state = 'done', result = ? WHERE request_id = ?}, undef, "registrar: main\nexample.org: not available\nexample.net: available, \$11.98", $rid);
    $t->get_ok("/api/v1/domains/check/$rid" => $H->('admin'))->status_is(200)->json_is('/registrar', 'main')->json_is('/items/1/available', Mojo::JSON->true)->json_is('/items/1/price', '11.98')->json_is('/items/0/available', Mojo::JSON->false);
    $t->post_ok('/api/v1/domains/check' => $H->('admin') => json => { name => 'x', tlds => [ map { "t$_" } 1 .. 11 ] })->status_is(400)->json_like('/error', qr/at most 10 names/);
    # the administrator's
    $t->get_ok('/api/v1/admin/settings/domains-account' => $H->('admin'))->status_is(200)->json_is('/pool', 'unassigned');
    $t->get_ok('/api/v1/admin/settings/domains-account' => $H->('bob'))->status_is(403);
    $t->put_ok('/api/v1/admin/settings/domains-account' => $H->('admin') => json => { pool => 'none', nope => 1 })->status_is(400)->json_like('/error', qr/not a setting: nope/);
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
