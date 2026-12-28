# The addresses an account may write from (docs/webmail.md "Identities", docs/api.md "mail-identities"): the list in Perl
# (Hearth::Identity::Account::from_addresses) and in SQL (identity.from_addresses, schema identity 017) held to each other,
# identity.may_send_from held to Hearth::Identity::Store::address_kind line for line, the refusal in words, Roundcube's
# identities filled in by hearth_sync_identities (added once, never a duplicate, never over a person's edit, a deleted one
# not brought back, a gone alias's row dropped, idempotent), `hearth webmail sync-identities`' work (Hearth::Webmail::
# sync_identities), and the API's mail-identities with mail-send's refusal -- on a throwaway PostgreSQL (skipped where
# none can be made), with Roundcube's own two tables as its pgsql schema makes them.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use Hearth::Identity::Account;
use JSON::PP ();

# ---- the words, without a database ----------------------------------------------------------------------------------
is Hearth::Identity::Account::from_words({ address => 'ann@example.com' }), 'ann@example.com', 'one address: itself';
is Hearth::Identity::Account::from_words({ address => 'ann@example.com' }, { address => '*@ann.example.com' }), 'ann@example.com or any address at ann.example.com', 'two: "or"';
is Hearth::Identity::Account::from_words(map { { address => $_ } } 'ann@example.com', '*@ann.example.com', 'sales@example.net', '*@example.org'),
   'ann@example.com, any address at ann.example.com, sales@example.net or any address at example.org', 'four: commas, then "or"';

SKIP: {
    require Pg; no warnings 'once';
    my $pg = Pg::start() or skip $Pg::why, 1;
    my $dbh = $pg->{dbh};
    require Hearth::Identity::Store;
    my $store = Hearth::Identity::Store->new(dbh => $dbh);
    my $ann = $store->create(email => 'ann@example.com', display_name => 'Ann', roles => ['user']);
    my $bob = $store->create(email => 'bob@example.com', display_name => 'Bob', roles => ['user']);
    my $cat = $store->create(email => 'cat@example.net', roles => ['user']);              # an account at another mail domain, no display name
    $store->add_alias($ann, 'Sales@example.net');                                        # an alias on another domain
    $store->add_alias($ann, 'news@example.com');                                         # ...and on the base domain
    $store->add_alias($ann, '@example.org');                                             # a catch-all: ann@example.org suggested
    $store->add_alias($ann, '@example.edu');                                             # a catch-all whose ann@ is bob's alias
    $store->add_alias($bob, 'ann@example.edu');
    $store->add_alias($ann, '@example.info'); $store->set_alias_enabled('@example.info', 0);   # a paused catch-all
    $store->add_alias($ann, 'old@example.net'); $store->set_alias_enabled('old@example.net', 0);   # a blocked alias
    $store->add_alias($ann, 'fwd@example.net', 'someone@elsewhere.example');             # a forward: not her mailbox
    $store->add_alias($ann, 'shop@ann.example.com');                                     # a masked address with a row
    $store->add_alias($ann, '@ann.example.com');                                         # her own domain as a catch-all row
    $store->add_alias($ann, 'info@example.org');                                       # an alias her catch-all covers: no identity of its own
    $store->add_alias($bob, 'team@example.net');
    my $domains = [ 'example.com', 'example.net' ];

    # ---- the list
    my @perl = Hearth::Identity::Account::from_addresses($store, { account_id => $ann, email => 'Ann@Example.com', display_name => 'Ann' }, $domains);
    is_deeply [ map { [ @$_{qw(address kind default identity)} ] } @perl ], [
        [ 'ann@example.com', 'own', 1, 'ann@example.com' ],
        [ '*@ann.example.com', 'own-domain-pattern', 0, undef ],
        [ 'info@example.org', 'alias', 0, undef ],
        [ 'news@example.com', 'alias', 0, 'news@example.com' ],
        [ 'sales@example.net', 'alias', 0, 'sales@example.net' ],
        [ '*@example.edu', 'catch-all-domain', 0, undef ],
        [ '*@example.org', 'catch-all-domain', 0, 'ann@example.org' ],
    ], 'her address first (the default), her own domain as a pattern, the aliases delivering to her, the catch-all domains -- not the paused, the forward, the own-domain rows'
        or diag explain \@perl;
    is $perl[0]{name}, 'Ann', 'the display name on every row'; like $perl[1]{note}, qr/any address at ann\.example\.com/, 'a note in words';
    my $sql = sub ($email, $d = undef) { $dbh->selectall_arrayref('SELECT address, kind, is_default, identity, name FROM identity.from_addresses(?, ?)', { Slice => {} }, $email, $d) };
    is_deeply [ map { [ $_->{address}, $_->{kind}, $_->{is_default} ? 1 : 0, $_->{identity} ] } @{ $sql->('ANN@example.com', $domains) } ],
              [ map { [ @$_{qw(address kind default identity)} ] } @perl ], 'identity.from_addresses() answers the same list';
    is_deeply [ map { [ $_->{address}, $_->{kind}, $_->{is_default} ? 1 : 0, $_->{identity} ] } @{ $sql->('ann@example.com') } ],
              [ map { [ @$_{qw(address kind default identity)} ] } @perl ], 'no list of mail domains: her own domain counts as served';
    is $sql->('ann@example.com')->[0]{name}, 'Ann', 'with the name';
    my @off = Hearth::Identity::Account::from_addresses($store, { account_id => $cat, email => 'cat@example.net' }, [ 'example.com' ]);
    is_deeply [ map { $_->{address} } @off ], [ 'cat@example.net' ], 'an account whose domain is no mail domain has no own-domain pattern';
    is_deeply [ map { $_->{address} } @{ $sql->('cat@example.net', [ 'example.com' ]) } ], [ 'cat@example.net' ], '...in SQL too';
    is $sql->('cat@example.net')->[0]{name}, '', 'no display name: an empty name';
    is_deeply $sql->('nobody@example.com'), [], 'no such account: nothing';
    $dbh->do("UPDATE identity.accounts SET status = 'disabled' WHERE account_id = ?", undef, $cat);
    is_deeply $sql->('cat@example.net'), [], 'a disabled account: nothing';
    $dbh->do("UPDATE identity.accounts SET status = 'active' WHERE account_id = ?", undef, $cat);

    # ---- may_send_from is address_kind, line for line
    my @matrix = ('ann@example.com', 'ANN@example.com', 'shop@ann.example.com', 'anything@ann.example.com', 'sales@example.net', 'old@example.net', 'fwd@example.net',
                  'x@example.org', 'ann@example.org', 'ann@example.edu', 'y@example.edu', 'z@example.info', 'bob@example.com', 'team@example.net', 'x@bob.example.com',
                  'fuqoph@example.org', 'stranger@elsewhere.example', 'not-an-address', '', 'a@b');
    for my $addr (@matrix) {
        for my $d ($domains, undef) {
            my $perl_ok = $store->address_kind($ann, $addr, $d) ? 1 : 0;
            my ($sql_ok) = $dbh->selectrow_array('SELECT identity.may_send_from(?, ?, ?)', undef, 'ann@example.com', $addr, $d);
            is $sql_ok ? 1 : 0, $perl_ok, "may_send_from('$addr'" . ($d ? '' : ', no domains') . ") = address_kind: $perl_ok";
        }
    }
    my ($cat_own) = $dbh->selectrow_array('SELECT identity.may_send_from(?, ?, ?)', undef, 'cat@example.net', 'x@cat.example.net', [ 'example.com' ]);
    ok !$cat_own, 'the own domain only under a mail domain';
    my ($gone) = $dbh->selectrow_array('SELECT identity.may_send_from(?, ?)', undef, 'nobody@example.com', 'nobody@example.com');
    ok !$gone, 'no such account: never';

    # ---- the grants: nobody but the owner may call them until granted
    $dbh->do("CREATE ROLE rc LOGIN");
    my $rc_conn = $pg->{connect}->(user => 'rc');
    ok !eval { $rc_conn->selectrow_array("SELECT identity.may_send_from('ann\@example.com', 'ann\@example.com')"); 1 }, 'not callable by another role before the grant';
    $dbh->do("GRANT USAGE ON SCHEMA identity TO rc; GRANT EXECUTE ON FUNCTION identity.from_addresses(text, text[]) TO rc; GRANT EXECUTE ON FUNCTION identity.may_send_from(text, text, text[]) TO rc");
    is_deeply [ map { $_->[0] } @{ $rc_conn->selectall_arrayref("SELECT address FROM identity.from_addresses('ann\@example.com')") } ], [ map { $_->{address} } @perl ], 'granted: the role reads the list through the function';
    ok !eval { $rc_conn->selectall_arrayref('SELECT * FROM identity.aliases'); 1 }, 'and still not the table itself';
    $rc_conn->disconnect;

    # ---- Roundcube's side: its users and identities tables as its pgsql schema makes them, and Hearth's sync
    $dbh->do('CREATE DATABASE roundcube');
    (my $rdsn = $pg->{dsn}) =~ s/dbname=postgres/dbname=roundcube/;
    my $rc = DBI->connect($rdsn, 'postgres', '', { RaiseError => 1, PrintError => 0, AutoCommit => 1 });
    $rc->do('SET client_min_messages TO warning');
    $rc->do($_) for split /;\n/, <<'SQL';
CREATE SEQUENCE users_seq INCREMENT BY 1 NO MAXVALUE NO MINVALUE CACHE 1;
CREATE TABLE users (
    user_id integer DEFAULT nextval('users_seq'::text) PRIMARY KEY,
    username varchar(128) DEFAULT '' NOT NULL,
    mail_host varchar(128) DEFAULT '' NOT NULL,
    created timestamp with time zone DEFAULT now() NOT NULL,
    last_login timestamp with time zone DEFAULT NULL,
    failed_login timestamp with time zone DEFAULT NULL,
    failed_login_counter integer DEFAULT NULL,
    "language" varchar(16),
    preferences text DEFAULT ''::text NOT NULL,
    CONSTRAINT users_username_key UNIQUE (username, mail_host)
);
CREATE SEQUENCE identities_seq START WITH 1 INCREMENT BY 1 NO MAXVALUE NO MINVALUE CACHE 1;
CREATE TABLE identities (
    identity_id integer DEFAULT nextval('identities_seq'::text) PRIMARY KEY,
    user_id integer NOT NULL REFERENCES users (user_id) ON DELETE CASCADE ON UPDATE CASCADE,
    changed timestamp with time zone DEFAULT now() NOT NULL,
    del smallint DEFAULT 0 NOT NULL,
    standard smallint DEFAULT 0 NOT NULL,
    name varchar(128) NOT NULL,
    organization varchar(128),
    email varchar(128) NOT NULL,
    "reply-to" varchar(128),
    bcc varchar(128),
    signature text,
    html_signature integer DEFAULT 0 NOT NULL
)
SQL
    require Hearth::Webmail;
    $rc->do(Hearth::Webmail::roundcube_identities_sql());
    $rc->do(Hearth::Webmail::roundcube_identities_sql());    # applied twice: it holds
    ok +($rc->selectrow_array(Hearth::Webmail::roundcube_identities_probe()))[0], 'the probe finds this version of the function';
    # Roundcube's first sign-in: the user row and its own identity, the default
    my ($uid) = $rc->selectrow_array("INSERT INTO users (username, mail_host) VALUES ('ann\@example.com', 'tls://203.0.113.41') RETURNING user_id");
    $rc->do("INSERT INTO identities (user_id, standard, name, email) VALUES (?, 1, 'Ann', 'ann\@example.com')", undef, $uid);
    my $wm = bless { identity => $store, roundcube_dbh => $rc }, 'Hearth::Webmail';
    my $live = sub { $rc->selectall_arrayref('SELECT lower(email) AS email, name, standard, signature FROM identities WHERE user_id = ? AND del = 0 ORDER BY lower(email)', { Slice => {} }, $uid) };
    my $tagged = sub { $rc->selectcol_arrayref('SELECT address FROM hearth_identities WHERE user_id = ? ORDER BY address', undef, $uid) };
    is_deeply [ map { $_->{address} } @{ $wm->identity_rows('ann@example.com') } ], [ 'ann@example.com', 'news@example.com', 'sales@example.net', 'ann@example.org' ], 'the rows the sync takes: the ones with an identity address';
    is $wm->sync_identities('ann@example.com'), 3, 'the first sync adds three';
    is_deeply [ map { $_->{email} } @{ $live->() } ], [ 'ann@example.com', 'ann@example.org', 'news@example.com', 'sales@example.net' ], 'her own (Roundcube\'s) and one for each address of hers';
    is_deeply [ map { $_->{standard} } @{ $live->() } ], [ 1, 0, 0, 0 ], 'the default stays Roundcube\'s own row';
    is_deeply [ map { $_->{name} } @{ $live->() } ], [ ('Ann') x 4 ], 'named with her display name';
    is_deeply $tagged->(), [ 'ann@example.org', 'news@example.com', 'sales@example.net' ], 'what Hearth made is tagged; her own row is not';
    is $wm->sync_identities('ann@example.com'), 0, 'again: nothing (idempotent)';
    is scalar @{ $live->() }, 4, 'no duplicate';
    # the person's edits stay
    $rc->do("UPDATE identities SET name = 'Ann at work', signature = '-- Ann' WHERE user_id = ? AND email = 'sales\@example.net'", undef, $uid);
    $rc->do("UPDATE identities SET del = 1 WHERE user_id = ? AND email = 'news\@example.com'", undef, $uid);    # Roundcube's delete
    $rc->do("INSERT INTO identities (user_id, name, email) VALUES (?, 'Me', 'shop\@ann.example.com')", undef, $uid);   # one she made by hand
    $rc->do("INSERT INTO identities (user_id, name, email) VALUES (?, 'Twice', 'ANN\@example.org')", undef, $uid);     # and a second of an address Hearth made
    is $wm->sync_identities('ann@example.com'), 0, 'after her edits: nothing to do';
    my %by = map { ($_->{email} . ($_->{name} eq 'Twice' ? '#2' : '')) => $_ } @{ $live->() };
    is_deeply [ @{ $by{'sales@example.net'} }{qw(name signature)} ], [ 'Ann at work', '-- Ann' ], 'her name and signature on a row Hearth made are kept';
    ok !$by{'news@example.com'}, 'a row she deleted is not brought back';
    ok $by{'shop@ann.example.com'}, 'her own row is left alone';
    # an alias goes, a catch-all is paused: Hearth's rows for them are dropped, hers stay
    $dbh->do("DELETE FROM identity.aliases WHERE lower(address) = 'sales\@example.net'");
    $store->set_alias_enabled('@example.org', 0);
    $store->add_alias($ann, 'help@example.net');
    is $wm->sync_identities('ann@example.com'), 4, 'two added (the new alias; the alias the paused catch-all covered until now), two dropped';
    %by = map { ($_->{email} . ($_->{name} eq 'Twice' ? '#2' : '')) => $_ } @{ $live->() };
    ok !$by{'sales@example.net'}, 'the gone alias\'s row is dropped (Roundcube\'s soft delete), edits or not';
    ok !$by{'ann@example.org'}, 'the paused catch-all\'s row too';
    ok $by{'ann@example.org#2'}, '...but not the row of the same address she made';
    ok $by{'help@example.net'}, 'the new alias gets one';
    ok $by{'shop@ann.example.com'} && $by{'ann@example.com'}, 'her own rows stay';
    is_deeply $tagged->(), [ 'help@example.net', 'info@example.org', 'news@example.com' ], 'the tags of dropped rows go; the one she deleted stays (so it is not made again)';
    my ($soft) = $rc->selectrow_array("SELECT count(*) FROM identities WHERE user_id = ? AND del = 1 AND lower(email) IN ('sales\@example.net', 'ann\@example.org')", undef, $uid);
    is $soft, 2, 'dropped the way Roundcube deletes: del = 1';
    $store->set_alias_enabled('@example.org', 1);
    is $wm->sync_identities('ann@example.com'), 1, 'the catch-all back: no row made for it (she has one of that address herself), and the alias it covers again loses its own';
    # an account with no identity yet (its Roundcube rows made some other way): the own address becomes the default
    my ($bu) = $rc->selectrow_array("INSERT INTO users (username, mail_host) VALUES ('bob\@example.com', 'tls://203.0.113.41') RETURNING user_id");
    is $wm->sync_identities('Bob@Example.com'), 3, 'bob: his own and his two aliases';
    is_deeply $rc->selectall_arrayref('SELECT email, standard FROM identities WHERE user_id = ? ORDER BY email', undef, $bu), [ [ 'ann@example.edu', 0 ], [ 'bob@example.com', 1 ], [ 'team@example.net', 0 ] ], 'his own address is the default when he has none';
    # many aliases: at most IDENTITIES_CAP made by Hearth (the rest typed by hand, or picked through the API)
    my $dan = $store->create(email => 'dan@example.com', roles => ['user']);
    $store->add_alias($dan, sprintf('a%02d@example.net', $_)) for 1 .. 60;
    my ($du) = $rc->selectrow_array("INSERT INTO users (username, mail_host) VALUES ('dan\@example.com', 'tls://203.0.113.41') RETURNING user_id");
    is Hearth::Webmail::IDENTITIES_CAP(), 50, 'the cap is 50';
    is $wm->sync_identities('dan@example.com'), 50, 'sixty aliases: fifty identities made';
    is +($rc->selectrow_array('SELECT count(*) FROM identities WHERE user_id = ? AND del = 0', undef, $du))[0], 50, '...and no more';
    is $wm->sync_identities('dan@example.com'), 0, 'again: nothing';
    is scalar(Hearth::Identity::Account::from_addresses($store, { account_id => $dan, email => 'dan@example.com' }, $domains)), 62, 'the list (the API\'s) still has every one';
    is $wm->sync_identities('nobody@example.com'), 0, 'no such account: nothing';
    my ($none) = $rc->selectrow_array("SELECT hearth_sync_identities('ann\@example.com', '[]'::jsonb)");
    is $none, 0, 'an empty list drops nothing';
    is scalar(grep { $_->{email} eq 'help@example.net' } @{ $live->() }), 1, '...and her rows are all there';
    $rc->do('DELETE FROM users WHERE user_id = ?', undef, $bu);
    is +($rc->selectrow_array('SELECT count(*) FROM hearth_identities WHERE user_id = ?', undef, $bu))[0], 0, 'a user deleted (deprovision): the tags go by cascade';

    # ---- the API: mail-identities, and mail-send's refusal in words
    {
        package RealStoreApi;
        our @ISA = ('Hearth::Identity::Store');
        sub api_token_resolve ($self, $raw) { return $raw eq ('r' x 48) ? { account_id => $ann, email => 'ann@example.com', display_name => 'Ann', roles => ['user'], status => 'active', kind => 'personal', scope => 'read', name => 'phone', session_id => undef } : undef }
        sub count_sessions { 1 }
    }
    require Test::Mojo;
    my $t = Test::Mojo->new('Hearth::API::App');
    $t->app->hearth({ base_domain => 'example.com', features => { api => { enabled => 1 }, identity => {}, web => {}, mail => { enabled => 1, domains => [ 'example.net' ] } } });
    $t->app->identity(RealStoreApi->new(dbh => $dbh));
    my $R = { Authorization => 'Bearer ' . ('r' x 48) };
    $t->get_ok('/api/v1/mail/identities' => $R)->status_is(200)
      ->json_is('/default', 'ann@example.com')->json_is('/own_domain', '*@ann.example.com')->json_is('/total', 7)
      ->json_is('/items/0', { address => 'ann@example.com', kind => 'own', name => 'Ann', default => JSON::PP::true, note => 'your address', identity => 'ann@example.com' })
      ->json_is('/items/1/kind', 'own-domain-pattern')->json_is('/items/1/identity', undef)->json_is('/items/1/default', JSON::PP::false)
      ->json_is('/items/2/address', 'help@example.net')->json_is('/items/2/kind', 'alias')
      ->json_is('/items/3/address', 'info@example.org')->json_is('/items/3/identity', undef)->json_like('/items/3/note', qr/your catch-all at example.org covers it/)
      ->json_is('/items/6/address', '*@example.org')->json_is('/items/6/kind', 'catch-all-domain')->json_is('/items/6/identity', 'ann@example.org')
      ->json_is('/rule', 'you may send from ann@example.com, any address at ann.example.com, help@example.net, info@example.org, news@example.com, any address at example.edu or any address at example.org');
    $t->get_ok('/api/v1/mail/identities')->status_is(401);
    my $c = $t->app->build_controller;
    my $no = Hearth::API::Mail::not_own_sender($c, { account_id => $ann, email => 'ann@example.com', display_name => 'Ann' }, 'fuqoph@example.info');
    is $no, "'fuqoph\@example.info' is not one of your addresses: you may send only from ann\@example.com, any address at ann.example.com, help\@example.net, info\@example.org, news\@example.com, any address at example.edu or any address at example.org (mail-identities lists them)", 'mail-send\'s refusal names what is allowed';
    is Hearth::API::Mail::not_own_sender($c, { account_id => $ann, email => 'ann@example.com' }, 'fuqoph@example.org'), undef, 'an address her catch-all takes is hers';
    is Hearth::API::Mail::not_own_sender($c, { account_id => $ann, email => 'ann@example.com' }, 'deals@ann.example.com'), undef, 'a masked address is always hers';
    $rc->disconnect;
}

done_testing;
