# Recipient suggestions (the ability mail-recipients, Hearth::API::Recipients; docs/api.md "Recipient suggestions"): the
# account's contacts (relayed from the contacts app, one row per address, favorites marked) and the addresses it wrote to
# (the Sent folder's To/Cc/Bcc over IMAP as the person, frequency x recency), merged by address with the contact's name
# winning, ranked exact > prefix > word prefix, then favorites, then the score; case and accents ignored; the account's
# own addresses (its address, its own domain, its aliases blocked or not, its catch-all domains) never suggested; q over
# 100 characters 400, a bad kinds 400; ten calls a second per account, then 429; Cache-Control: no-store; each source
# cached a minute per account and never across accounts; a source that fails named in `unavailable`, both failing an error.
use v5.36;
use utf8;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use JSON::PP ();
use POSIX ();

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{MOJO_LOG_LEVEL} = 'fatal';
$ENV{HEARTH_TLS_DIR} = "$FindBin::Bin/no-such-dir"; $ENV{HEARTH_CA_DIR} = "$FindBin::Bin/no-such-dir";
$ENV{HEARTH_FLEET_OVERVIEW} = "$FindBin::Bin/no-such-dir/fleet-overview.json";
require Hearth::API::App;
require Hearth::API::Recipients;
my $R = 'Hearth::API::Recipients';

# ---- the pure parts ---------------------------------------------------------------------------------------------------
is Hearth::API::Recipients::fold("  Zoë  ÅSTRÖM "), 'zoe astrom', 'fold: accents gone, case folded, spaces squeezed';
is_deeply [ Hearth::API::Recipients::words('ann.other+x@example.com') ], [qw(ann other x example com)], 'words: runs of letters and digits';
{
    my $row = { name => 'Zoë Åström', address => 'zoe.astrom@example.org', organization => 'Acme Søftware' };
    my $m = sub ($q) { Hearth::API::Recipients::match_rank($row, Hearth::API::Recipients::fold($q)) };
    is $m->('zoe.astrom@example.org'), 0, 'the whole address: exact'; is $m->('ZOË ÅSTRÖM'), 0, 'the whole name, any case and accents: exact';
    is $m->('zoe'), 1, 'a prefix of the name'; is $m->('Zoe.as'), 1, 'a prefix of the address'; is $m->('acme s'), 1, 'a prefix of the company';
    is $m->('astr'), 2, 'a word of the name'; is $m->('ast zo'), 2, 'every word typed starts a word, in any order'; is $m->('example'), 2, 'a word of the address';
    is $m->('soft'), 2, 'a word of the company, the ø folded'; is $m->('stro'), undef, 'the middle of a word: no match'; is $m->('zoe bob'), undef, 'one word that starts nothing: no match';
    is $m->(''), 1, 'nothing typed matches everything';
}
is_deeply [ Hearth::API::Recipients::pairs('"Other, Ann" <Ann@Example.com>, bob@example.net, =?UTF-8?B?w4lsaXNl?= <elise@example.fr>') ],
          [ [ 'Other, Ann', 'ann@example.com' ], [ undef, 'bob@example.net' ], [ "\x{c9}lise", 'elise@example.fr' ] ], 'pairs: a quoted name with a comma, a bare address, an encoded name; addresses lower-cased';
is_deeply [ Hearth::API::Recipients::pairs(undef) ], [], 'no line, no pairs';
is_deeply [ Hearth::API::Recipients::pairs("\xc3\x89lodie <elodie\@example.fr>") ], [ [ "\x{c9}lodie", "elodie\@example.fr" ] ], "a header in raw UTF-8 (RFC 6532) is read as UTF-8";
is_deeply [ Hearth::API::Recipients::pairs("Caf\xe9 <c\@example.fr>") ], [ [ "Caf\x{e9}", "c\@example.fr" ] ], "bytes that are not UTF-8 stay as they are (Latin-1)";
{
    my $now = 1_800_000_000;
    my $day = 86400;
    my $date = sub ($days) { POSIX::strftime('%a, %d %b %Y %H:%M:%S +0000', gmtime($now - $days * $day)) };
    my $own = sub ($a) { $a =~ /\@ann\.example\.com$/ || $a eq 'ann@example.com' ? 1 : 0 };
    my $rows = Hearth::API::Recipients::recent_from([ { to => 'Bob <bob@example.net>', cc => 'ann@example.com, x@ann.example.com', date => $date->(0) },
                                                      { to => 'bob@example.net, Carol <carol@example.org>', bcc => 'dan@example.org', date => $date->(30) },
                                                      { to => 'Robert <BOB@example.net>, bob@example.net', date => $date->(60) },
                                                      { to => 'not an address', date => $date->(1) } ], $own, $now);
    is_deeply [ sort keys %$rows ], [qw(bob@example.net carol@example.org dan@example.org)], 'the recipients of To, Cc and Bcc; the own address and the own domain left out; a non-address skipped';
    is $rows->{'bob@example.net'}{times}, 3, 'one count a message, however often the address is on it';
    cmp_ok abs($rows->{'bob@example.net'}{score} - 1.75), '<', 1e-9, 'frequency x recency: 1 today + 1/2 a month ago + 1/4 two months ago';
    is $rows->{'bob@example.net'}{name}, 'Bob', 'the name from the newest message that gave one';
    is $rows->{'bob@example.net'}{last_used}, $now, 'last used: the newest';
    cmp_ok abs($rows->{'carol@example.org'}{score} - 0.5), '<', 1e-9, 'a month ago counts a half';
}
{
    my @c = ({ name => 'Ann Other', address => 'ann@example.com', contact_id => 'c1', label => 'work', favorite => 0, organization => undef },
             { name => 'Anna Fav', address => 'anna@example.org', contact_id => 'c2', label => undef, favorite => 1, organization => undef },
             { name => 'Ann Again', address => 'ann@example.com', contact_id => 'c3', label => undef, favorite => 1, organization => undef });
    my $recent = { 'ann@example.com' => { address => 'ann@example.com', name => 'A. Other', score => 2, times => 2, last_used => 100 },
                   'annie@example.net' => { address => 'annie@example.net', name => 'Annie', score => 5, times => 5, last_used => 200 },
                   'zed@example.net' => { address => 'zed@example.net', name => undef, score => 9, times => 9, last_used => 300 } };
    my ($rows, $total) = Hearth::API::Recipients::merge(\@c, $recent, 'ann', 10);
    is $total, 3, 'three rows match ann (zed does not)';
    is_deeply [ map { $_->{address} } @$rows ], [qw(ann@example.com anna@example.org annie@example.net)], 'ranked: the exact name match; then the prefixes, the favorite before the higher score';
    is $rows->[0]{name}, 'Ann Other', 'a contact wins the name'; is $rows->[0]{source}, 'contact'; is $rows->[0]{last_used}, 100, 'and keeps the recent row\'s last use';
    ok $rows->[0]{favorite}, 'two cards with one address: one row, a favorite when either is';
    ($rows, $total) = Hearth::API::Recipients::merge(\@c, $recent, '', 2);
    is $total, 4, 'nothing typed: every row counts'; is_deeply [ map { $_->{address} } @$rows ], [qw(ann@example.com anna@example.org)], 'the favorites first, then the score; limit cuts';
    ($rows) = Hearth::API::Recipients::merge(undef, $recent, '', 10);
    is_deeply [ map { $_->{address} } @$rows ], [qw(zed@example.net annie@example.net ann@example.com)], 'recent alone: by frequency x recency';
}
{
    Hearth::API::Recipients::forget();
    my $t0 = 1000;
    ok((grep { Hearth::API::Recipients::allow(7, $t0 + $_ / 100) } 0 .. 9) == 10, 'ten calls within a second are allowed');
    ok !Hearth::API::Recipients::allow(7, $t0 + 0.5), 'the eleventh is not';
    ok Hearth::API::Recipients::allow(8, $t0 + 0.5), 'another account counts apart';
    ok Hearth::API::Recipients::allow(7, $t0 + 1.01), 'a second later: allowed again';
}

# ---- the fakes ----------------------------------------------------------------------------------------------------------
{
    package FakeStore;
    my %ann = (account_id => 1, email => 'ann@example.com', display_name => 'Ann', roles => ['user'], status => 'active');
    my %bob = (account_id => 2, email => 'bob@example.com', display_name => 'Bob', roles => ['user'], status => 'active');
    sub new { bless { tokens => { ('r' x 48) => { %ann, kind => 'personal', scope => 'read', name => 'phone', session_id => undef }, ('b' x 48) => { %bob, kind => 'personal', scope => 'read', name => 'phone', session_id => undef } },
                      minted => [], dropped => [], aliases => { 1 => { 'news@example.com' => 1, 'old@example.com' => 0, '@catch.example.org' => 1 }, 2 => {} } }, shift }
    sub api_token_resolve ($self, $raw) { my $t = $self->{tokens}{$raw} or return undef; return { %$t } }
    sub find ($self, $email) { return undef }
    sub create_oauth_token ($self, %t) { push @{ $self->{minted} }, { %t }; 1 }
    sub delete_oauth_token ($self, $raw) { push @{ $self->{dropped} }, $raw; 1 }
    sub aliases_of ($self, $id) { my $a = $self->{aliases}{$id} // {}; return map { { address => $_, enabled => $a->{$_}, forward_to => undef } } sort keys %$a }
    sub count_sessions ($self) { 1 }
    sub dbh { undef }

    package FakeMail;
    sub new ($class, %o) { bless { log => [], %o }, $class }
    sub login ($s, $email, $tok) { push @{ $s->{log} }, "login $email"; die "could not sign in to the mail server\n" if $s->{bad_login}; $s->{who} = $email; 1 }
    sub logout ($s) { push @{ $s->{log} }, 'logout'; 1 }
    sub special ($s, $use) { return $s->{sent}{ $s->{who} } ? 'Sent' : undef }
    sub open ($s, $name) { push @{ $s->{log} }, "examine $name"; return scalar @{ $s->{sent}{ $s->{who} } // [] } }
    sub uids ($s, %o) { push @{ $s->{log} }, 'uids'; my $n = @{ $s->{sent}{ $s->{who} } }; return [ reverse 1 .. $n ] }
    sub summaries ($s, @uids) { push @{ $s->{log} }, 'summaries ' . scalar(@uids); my $m = $s->{sent}{ $s->{who} }; return map { { uid => $_, %{ $m->[ $_ - 1 ] } } } @uids }

    package FakeRelay;
    sub new ($class, %o) { bless { fetched => [], %o }, $class }
    sub overview ($self) { return {} }
    sub fetch ($self, $c, %o) {
        push @{ $self->{fetched} }, { %o, auth => $c->req->headers->authorization };
        die "no node runs contacts in this realm\n" if $self->{no_node};
        my ($who) = ($c->req->headers->authorization // '') =~ /^Bearer (.)/;
        my $cards = $self->{cards}{$who} // [];
        my ($limit, $offset) = $o{query} =~ /limit=(\d+)&offset=(\d+)/;
        my @page = grep { defined } @$cards[ $offset .. $offset + $limit - 1 ];
        my $next = $offset + $limit < @$cards ? $offset + $limit : undef;
        require Mojo::Headers;
        return { code => 200, headers => Mojo::Headers->new, body => JSON::PP->new->utf8->encode({ items => \@page, total => scalar @$cards, offset => $offset + 0, limit => $limit + 0, next => $next }) };
    }
}

my $now = time;
my $date = sub ($days) { POSIX::strftime('%a, %d %b %Y %H:%M:%S +0000', gmtime($now - $days * 86400)) };
my $store = FakeStore->new;
my $mail = FakeMail->new(sent => { 'ann@example.com' => [
    { to => 'Carl Example <carl@example.net>', cc => 'news@example.com, x7@ann.example.com', date => $date->(1) },          # her alias and her own domain: never suggested
    { to => 'carl@example.net, Old <old@example.com>, sales@catch.example.org', date => $date->(3) },                         # a blocked alias and her catch-all domain: never
    { to => '=?UTF-8?B?w4lsb2RpZQ==?= <elodie@example.fr>', date => $date->(2) },
    { to => 'Zoë Pal <zoe@example.org>', bcc => 'carl@example.net', date => $date->(40) },
] });
my $T = JSON::PP::true;
my $relay = FakeRelay->new(cards => { r => [
    { uid => 'u-zoe', name => 'Zoë Åström', emails => [ { value => 'zoe@example.org', type => 'home', pref => $T }, { value => 'Zoe@Work.example.com', type => 'work' } ], org => 'Acme', starred => JSON::PP::false },
    { uid => 'u-fav', name => 'Carla Fave', emails => [ { value => 'carla@example.com', type => undef } ], org => '', starred => $T },
    { uid => 'u-none', name => 'No Mail', emails => [], org => '', starred => $T },
    map { { uid => "u$_", name => "Person $_", emails => [ { value => "p$_\@example.com" } ], starred => JSON::PP::false } } 1 .. 520,       # two pages of the app
] });
my $t = Test::Mojo->new('Hearth::API::App');
my $app = $t->app;
$app->hearth({ base_domain => 'example.com', features => { api => { enabled => 1, mail_host => '198.51.100.141' }, identity => {}, web => {}, mail => { enabled => 1, domains => ['example.com'] } } });
$app->identity($store);
$app->mail_client(sub (%o) { return $mail });
$app->relay($relay);
my $A = { Authorization => 'Bearer ' . ('r' x 48) };
my $B = { Authorization => 'Bearer ' . ('b' x 48) };
Hearth::API::Recipients::forget();
$Hearth::API::Recipients::RATE_PER_SECOND = 1000;     # the calls below come faster than a person types; the rate is proved at the end

ok((grep { $_->{id} eq 'mail-recipients' && $_->{path} eq '/mail/recipients' && $_->{scope} eq 'read' && $_->{method} eq 'GET' } @{ $app->abilities }), 'mail-recipients is registered: GET, a read token');

# ---- a word typed
$t->get_ok('/api/v1/mail/recipients?q=car' => $A)->status_is(200)->header_is('Cache-Control' => 'no-store')
  ->json_is('/q', 'car')->json_is('/total', 2)->json_is('/unavailable', {})
  ->json_is('/items/0/address', 'carla@example.com')->json_is('/items/0/source', 'contact')->json_is('/items/0/favorite', $T)->json_is('/items/0/contact_id', 'u-fav')->json_is('/items/0/last_used', undef)->json_is('/items/0/label', undef)
  ->json_is('/items/1/address', 'carl@example.net')->json_is('/items/1/source', 'recent')->json_is('/items/1/name', 'Carl Example')->json_is('/items/1/contact_id', undef)->json_hasnt('/items/2')
  or diag $t->tx->res->body;
like $t->tx->res->json('/items/1/last_used'), qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'last_used in ISO 8601';
is scalar(grep { $_->{feature} eq 'contacts' } @{ $relay->{fetched} }), 2, 'the contacts read through the relay, page by page (520 cards: two pages of 500)';
is_deeply [ map { $_->{query} } @{ $relay->{fetched} } ], [ 'limit=500&offset=0', 'limit=500&offset=500' ], 'the query to the app: paging only, never the words typed';
is $relay->{fetched}[0]{path}, '/api/contacts'; is $relay->{fetched}[0]{auth}, 'Bearer ' . ('r' x 48), 'with the caller\'s token: the contacts answer as the person';
is_deeply [ grep { /^summaries/ } @{ $mail->{log} } ], [ 'summaries 4' ], 'the Sent folder read once';
is scalar @{ $store->{minted} }, 1, 'one two-minute token for the mailbox'; is scalar @{ $store->{dropped} }, 1, 'and dropped after';

# ---- accents, the contact winning, the cache
$t->get_ok('/api/v1/mail/recipients?q=ZOE' => $A)->status_is(200)->json_is('/total', 2)
  ->json_is('/items/0/address', 'zoe@example.org')->json_is('/items/0/name', "Zo\x{eb} \x{c5}str\x{f6}m")->json_is('/items/0/source', 'contact')->json_is('/items/0/label', 'home')->json_is('/items/0/contact_id', 'u-zoe')
  ->json_is('/items/1/address', 'zoe@work.example.com')->json_is('/items/1/label', 'work')->json_is('/items/1/last_used', undef);
ok defined $t->tx->res->json('/items/0/last_used'), 'the contact she wrote to carries the last use from Sent';
is scalar(grep { $_->{feature} eq 'contacts' } @{ $relay->{fetched} }), 2, 'within the minute: the contacts from the cache';
is_deeply [ grep { /^summaries/ } @{ $mail->{log} } ], [ 'summaries 4' ], 'and the Sent folder too';
$t->get_ok('/api/v1/mail/recipients?q=elo' => $A)->json_is('/items/0/address', 'elodie@example.fr')->json_is('/items/0/name', "\x{c9}lodie")->json_is('/total', 1);
$t->get_ok('/api/v1/mail/recipients?q=%C3%A9lo' => $A)->json_is('/items/0/address', 'elodie@example.fr', 'an accent typed matches without it too');

# ---- never her own addresses
for my $q (qw(news old sales x7 ann@)) {
    $t->get_ok("/api/v1/mail/recipients?q=$q&kinds=recent" => $A)->status_is(200)->json_is('/total', 0, "$q: her own (an alias, a blocked alias, her catch-all domain, her own domain, her address) is never suggested from Sent");
}

# ---- nothing typed: the top rows, favorites first then frequency x recency; limit
$t->get_ok('/api/v1/mail/recipients?limit=3' => $A)->status_is(200)->json_is('/q', '')->json_is('/items/0/address', 'carla@example.com')->json_is('/items/1/address', 'carl@example.net')
  ->json_is('/items/2/address', 'elodie@example.fr')->json_hasnt('/items/3');
is $t->tx->res->json('/total'), 3 + 2 + 520, 'total: every row (her four recent incl. zoe, the cards\' addresses)';
$t->get_ok('/api/v1/mail/recipients?limit=500' => $A)->status_is(200);
is scalar @{ $t->tx->res->json('/items') }, 25, 'limit: 25 at most';
$t->get_ok('/api/v1/mail/recipients' => $A)->status_is(200);
is scalar @{ $t->tx->res->json('/items') }, 8, 'limit: 8 by default';
$t->get_ok('/api/v1/mail/recipients?kinds=contacts&q=carl' => $A)->json_is('/total', 1)->json_is('/items/0/address', 'carla@example.com', 'kinds=contacts: the cards alone');
$t->get_ok('/api/v1/mail/recipients?kinds=recent&q=carl' => $A)->json_is('/total', 1)->json_is('/items/0/address', 'carl@example.net', 'kinds=recent: Sent alone');

# ---- what is refused
$t->get_ok('/api/v1/mail/recipients?q=' . ('a' x 101) => $A)->status_is(400)->json_like('/error', qr/at most 100/);
$t->get_ok('/api/v1/mail/recipients?q=' . ('a' x 100) => $A)->status_is(200, 'a hundred characters is allowed');
$t->get_ok('/api/v1/mail/recipients?kinds=friends' => $A)->status_is(400)->json_like('/error', qr/contacts, recent or both/);
$t->get_ok('/api/v1/mail/recipients')->status_is(401, 'no token: 401');

# ---- another account: its own lists, nothing of hers
$t->get_ok('/api/v1/mail/recipients?q=car' => $B)->status_is(200)->json_is('/total', 0)->json_is('/items', []);
is scalar(grep { ($_->{auth} // '') eq 'Bearer ' . ('b' x 48) } @{ $relay->{fetched} }), 1, 'bob\'s contacts read with bob\'s token, not from her cache';

# ---- a source that fails: the other still answers; both failing: the error
Hearth::API::Recipients::forget();
$relay->{no_node} = 1;
$t->get_ok('/api/v1/mail/recipients?q=carl' => $A)->status_is(200)->json_is('/items/0/address', 'carl@example.net')->json_like('/unavailable/contacts', qr/no node runs contacts/)->json_hasnt('/unavailable/recent');
Hearth::API::Recipients::forget();
$mail->{bad_login} = 1;
$t->get_ok('/api/v1/mail/recipients?q=carl' => $A)->status_is(503)->json_like('/error', qr/no node runs contacts/);
$t->get_ok('/api/v1/mail/recipients?q=carl&kinds=recent' => $A)->status_is(502)->json_like('/error', qr/could not open your mailbox/);
$relay->{no_node} = 0; $mail->{bad_login} = 0;

# ---- ten a second per account
Hearth::API::Recipients::forget();
$Hearth::API::Recipients::RATE_PER_SECOND = 10;
my @codes = map { $t->get_ok('/api/v1/mail/recipients?q=c' => $A)->tx->res->code } 1 .. 12;
ok((grep { $_ == 429 } @codes) >= 1, 'past ten calls in a second: 429') or diag "@codes";
is $t->get_ok('/api/v1/mail/recipients?q=c' => $A)->tx->res->headers->header('Retry-After'), 1, 'with Retry-After' if $codes[-1] == 429;

done_testing;
