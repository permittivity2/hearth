# The contacts with thousands of cards (docs/contacts.md "Thousands of contacts"): the duplicate rules near-linear (a key many
# cards share is not evidence, Hearth::Contacts::Duplicates::CROWD), the daemon's cache of the books (Hearth::Contacts::Cache:
# a sync-collection delta parsed card by card, nothing parsed twice, the pairs worked out once per change, the event loop
# turning between slices, bounded), the sync-collection client (Hearth::Contacts::DAV: the answer read, a forgotten token
# starting over, the non-blocking form), the page's rows never changed in place by a request; and the AI tier's diagnosis
# (Hearth::Contacts::AI::diagnose, the page's sentence for an administrator, `hearth contacts ai`, the doctor's note).
use v5.36;
use utf8;
use Test::More;
use FindBin ();
use File::Temp qw(tempdir);
use Time::HiRes ();
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use Hearth::Util qw(spew_atomic);
use Hearth::Calendar::DAV ();
use Hearth::Contacts::VCard ();
use Hearth::Contacts::Rows ();
use Hearth::Contacts::Duplicates ();
use Hearth::Contacts::Cache ();
use Hearth::Contacts::DAV ();
use ContactsFixture;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
require Mojo::IOLoop; require Mojo::Promise;

sub vcf (@lines) { return join '', map { "$_\r\n" } 'BEGIN:VCARD', 'VERSION:3.0', @lines, 'END:VCARD' }
sub fixture_rows ($n, %o) {
    my $raw = ContactsFixture::vcf(cards => $n, uids => 1, dups => $o{dups} // 0.05); utf8::decode($raw);
    return [ map { my $c = Hearth::Contacts::VCard->parse($_); Hearth::Contacts::Rows::row({ card => $c, uid => $c->uid, href => '/x/' . $c->uid . '.vcf', file => $c->uid . '.vcf', etag => '"e"', book => { slug => 'contacts', name => 'Contacts' } }) } $raw =~ /(BEGIN:VCARD.*?END:VCARD\r\n)/gs ];
}

# ================================================================================================================
# (1) the rules: a crowded key is no evidence; the work grows with the cards, not their square
# ================================================================================================================
{
    my @office = map { Hearth::Contacts::Rows::row({ card => Hearth::Contacts::VCard->parse(vcf("UID:o$_", "FN:Person $_", 'TEL:+1 816 555 0100')), uid => "o$_", href => "/x/o$_.vcf", file => "o$_.vcf", etag => '"e"', book => {} }) } 1 .. 12;
    my %st;
    is scalar(Hearth::Contacts::Duplicates::pairs(\@office, stats => \%st)), 0, 'twelve people with the office\'s number are not one person (no 66 pairs)';
    is $st{crowded}{phone}, 1, 'the crowded bucket counted'; is Hearth::Contacts::Duplicates::CROWD, 8;
    my @few = @office[0 .. 2];
    is scalar(Hearth::Contacts::Duplicates::pairs(\@few)), 3, 'three cards with one number: the three pairs, as always';
    my %t;
    for my $n (1000, 5000, 10000) {
        my $rows = fixture_rows($n);
        my $t0 = Time::HiRes::time;
        my @p = Hearth::Contacts::Duplicates::pairs($rows);
        $t{$n} = Time::HiRes::time - $t0;
        my %tier; $tier{ $_->{tier} }++ for @p;
        # every planted duplicate found; sure = the ones planted with the same email address (their names agree), the ones
        # planted with only the phone number are likely (a shared number is a household's as often as one person's)
        my @planted = grep { "$_->{a}{uid}$_->{b}{uid}" =~ /fixture-dup-/ } @p;
        my $raw = ContactsFixture::dups(cards => $n, uids => 1, dups => 0.05);
        my $by_email = () = $raw =~ /UID:fixture-dup-\d+\r\nFN:[^\r]*\r\n(?:TEL[^\r]*\r\n)?EMAIL/g;
        is scalar(@planted), $n / 20, "$n cards: every planted duplicate is a pair";
        is scalar(grep { $_->{tier} eq 'sure' } @planted), $by_email, "$n cards: the ones sharing an email address are sure";
        is $tier{sure}, $by_email, sprintf('%d cards (+5%% duplicates): %d sure pairs, the planted ones by email, in %.2f s', $n, $tier{sure} // 0, $t{$n});
    }
    cmp_ok $t{10000}, '<', 25 * $t{1000} + 0.5, sprintf('ten times the cards, at most ~ten times the time (%.2f s / %.2f s), not a hundred', $t{10000}, $t{1000});
}

# ================================================================================================================
# (2) the sync-collection client
# ================================================================================================================
my $SYNC = <<'XML';
<?xml version='1.0' encoding='utf-8'?>
<multistatus xmlns="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav"><response><href>/ann%40home.test/contacts/a.vcf</href><propstat><prop><getetag>"1"</getetag><CR:address-data>BEGIN:VCARD
VERSION:3.0
UID:a
FN:Ann
END:VCARD
</CR:address-data></prop><status>HTTP/1.1 200 OK</status></propstat></response><response><href>/ann%40home.test/contacts/gone.vcf</href><status>HTTP/1.1 404 Not Found</status></response><sync-token>http://radicale.org/ns/sync/abc</sync-token></multistatus>
XML
{
    my $s = Hearth::Contacts::DAV::parse_sync($SYNC);
    is $s->{token}, 'http://radicale.org/ns/sync/abc'; is_deeply $s->{removed}, [ '/ann%40home.test/contacts/gone.vcf' ];
    is scalar @{ $s->{changed} }, 1; is $s->{changed}[0]{etag}, '"1"'; like $s->{changed}[0]{vcf}, qr/UID:a/;
    my @asked;
    my $http = sub ($m, $url, $h, $body) { push @asked, $body; return ($body =~ /<D:sync-token>old/) ? { status => 403, content => '<error xmlns="DAV:"><valid-sync-token/></error>' } : { status => 207, content => $SYNC } };
    my $dav = Hearth::Contacts::DAV->new(base => 'http://r', http => $http, http_p => sub (@a) { Mojo::Promise->resolve($http->(@a)) });
    my $r = $dav->sync('ann@home.test', '/ann%40home.test/contacts/', 'old');
    is $r->{full}, 1, 'a token Radicale forgot: everything again'; is scalar @asked, 2; like $asked[1], qr{<D:sync-token/>}, 'the second time without a token';
    is $dav->sync('ann@home.test', '/ann%40home.test/contacts/', 'http://radicale.org/ns/sync/x')->{full}, 0, 'a known token: a delta';
    my $got; $dav->sync_p('ann@home.test', '/ann%40home.test/contacts/', 'old')->then(sub ($s) { $got = $s })->wait;
    is $got->{full}, 1, 'the same without blocking';
    my $b; $dav->books_p('ann@home.test')->then(sub ($x) { $b = $x }, sub ($e) { $b = $e })->wait;
    like "$b", qr/answered 207|ARRAY|not XML/, 'books_p asks the PROPFIND';
}

# ================================================================================================================
# (3) the cache
# ================================================================================================================
{
    # Radicale in a hash, with sync tokens: each write bumps the collection's version, a delta lists what changed since
    package SyncDAV;
    use v5.36;
    sub new { bless { items => {}, ver => 0, log => {}, syncs => [], parses => 0 }, shift }
    sub put_card ($self, $file, $vcf) { $self->{ver}++; $self->{items}{$file} = { vcf => $vcf, etag => '"' . $self->{ver} . '"' }; $self->{log}{$file} = $self->{ver} }
    sub drop ($self, $file) { $self->{ver}++; delete $self->{items}{$file}; $self->{log}{$file} = $self->{ver} }
    sub sync ($self, $email, $href, $token = undef) {
        my $since = defined $token && $token =~ /^v(\d+)$/ ? $1 : undef;
        $since = undef if defined $since && $since < ($self->{forgot} // 0);
        push @{ $self->{syncs} }, $since // 'full';
        my @ch = map { { href => "$href$_", etag => $self->{items}{$_}{etag}, vcf => $self->{items}{$_}{vcf} } } grep { $self->{items}{$_} && (!defined $since || $self->{log}{$_} > $since) } sort keys %{ $self->{items} };
        my @rm = defined $since ? (map { "$href$_" } grep { !$self->{items}{$_} && $self->{log}{$_} > $since } sort keys %{ $self->{log} }) : ();
        return { token => "v$self->{ver}", full => defined $since ? 0 : 1, changed => \@ch, removed => \@rm };
    }
    sub sync_p ($self, @a) { return Mojo::Promise->resolve($self->sync(@a)) }
}
my $book = { href => '/ann%40home.test/contacts/', slug => 'contacts', name => 'Contacts' };
my $E = 'ann@home.test';
{
    my $dav = SyncDAV->new;
    $dav->put_card("c$_.vcf", vcf("UID:c$_", "FN:Card $_", ($_ <= 2 ? 'EMAIL:same@example.com' : "EMAIL:c$_\@example.com"))) for 1 .. 5;
    my $cache = Hearth::Contacts::Cache->new;
    my $st = $cache->refresh($dav, $E, $book);
    is scalar keys %{ $st->{items} }, 5, 'five cards'; is $st->{token}, 'v5';
    my $rows = $cache->rows($E, [$book]);
    is_deeply [ map { $_->{uid} } @$rows ], [qw(c1 c2 c3 c4 c5)], 'in the list\'s order';
    my $pairs = $cache->pairs($E, [$book]);
    is scalar @$pairs, 1, 'the one pair';
    $cache->refresh($dav, $E, $book);
    is $dav->{syncs}[-1], 5, 'the next look asks what changed since v5';
    is $cache->rows($E, [$book]), $rows, 'nothing changed: the same list'; is $cache->pairs($E, [$book]), $pairs, 'and the same pairs, not worked out again';
    my $c3 = $st->{items}{"$book->{href}c3.vcf"};
    $dav->put_card('c4.vcf', vcf('UID:c4', 'FN:Card Four', 'EMAIL:same@example.com'));
    $dav->drop('c5.vcf');
    $cache->refresh($dav, $E, $book);
    is $st->{items}{"$book->{href}c3.vcf"}, $c3, 'an unchanged card is the same row (not parsed again)';
    is_deeply [ map { $_->{uid} } @{ $cache->rows($E, [$book]) } ], [qw(c1 c2 c3 c4)], 'c4 renamed (Card Four, after Card 3), c5 gone';
    is scalar @{ $cache->pairs($E, [$book]) }, 3, 'the pairs worked out again: c1, c2, c4 share an email';
    # a token Radicale forgot (its history cleaned): a full read, the missing cards dropped
    $dav->drop('c1.vcf'); $dav->{forgot} = 99;
    $cache->refresh($dav, $E, $book);
    is $dav->{syncs}[-1], 'full'; is_deeply [ sort map { $_->{uid} } @{ $cache->rows($E, [$book]) } ], [qw(c2 c3 c4)];
    # a DAV without sync (a test's fake): read whole, still parsed only where the etag changed
    my $plain = bless { items => { %{ $dav->{items} } } }, 'PlainDAV';
    { no strict 'refs'; *{'PlainDAV::cards'} = sub ($self, $email, $href) { return [ map { { href => "$href$_", etag => $self->{items}{$_}{etag}, vcf => $self->{items}{$_}{vcf} } } sort keys %{ $self->{items} } ] } }
    my $c2 = $cache->_book($E, $book)->{items}{"$book->{href}c2.vcf"};
    $cache->refresh($plain, $E, $book);
    is $cache->_book($E, $book)->{items}{"$book->{href}c2.vcf"}, $c2, 'a whole read: an unchanged etag keeps its row';
}
# the event loop turns between slices: a timer fires while 5,000 cards are parsed
{
    my $dav = SyncDAV->new;
    my $raw = ContactsFixture::vcf(cards => 5000, uids => 1); utf8::decode($raw);
    my $i = 0; $dav->put_card('f' . $i++ . '.vcf', $_) for $raw =~ /(BEGIN:VCARD.*?END:VCARD\r\n)/gs;
    my $cache = Hearth::Contacts::Cache->new(slice => 250);
    my ($ticks, $done) = (0, 0);
    my $timer = Mojo::IOLoop->recurring(0 => sub { $ticks++ unless $done });
    my $t0 = Time::HiRes::time;
    $cache->refresh_p($dav, $E, $book)->then(sub (@) { $done = 1 })->wait;
    my $took = Time::HiRes::time - $t0;
    Mojo::IOLoop->remove($timer);
    ok $done, sprintf('5,000 cards in %.2f s', $took); cmp_ok $ticks, '>=', 15, "the loop turned $ticks times meanwhile (20 slices of 250)";
    is scalar @{ $cache->rows($E, [$book]) }, 5000;
    # two refreshes at once: the second waits for the first, then asks for what changed after it
    $dav->put_card('f0.vcf', vcf('UID:fixture-0', 'FN:Zz Renamed'));
    my @order;
    my $p1 = $cache->refresh_p($dav, $E, $book)->then(sub (@) { push @order, 1 });
    my $p2 = $cache->refresh_p($dav, $E, $book)->then(sub (@) { push @order, 2 });
    Mojo::Promise->all($p1, $p2)->wait;
    is_deeply \@order, [ 1, 2 ], 'one refresh of a book at a time'; is +(grep { $_->{uid} eq 'fixture-0' } @{ $cache->rows($E, [$book]) })[0]{name}, 'Zz Renamed', 'the second asked after the change';
    # bounded: another account's book pushes the least recently used out
    my $small = Hearth::Contacts::Cache->new(max_cards => 6000);
    $small->refresh($dav, $E, $book);
    my $d2 = SyncDAV->new; $d2->put_card("b$_.vcf", vcf("UID:b$_", "FN:B $_")) for 1 .. 2000;
    $small->refresh($d2, 'bob@home.test', { %$book, href => '/bob%40home.test/contacts/' });
    is $small->accounts, 1, 'over the bound: ann\'s 5,000 cards left, bob\'s are kept'; ok !$small->loaded($E, $book);
}

# ================================================================================================================
# (4) the page: rows from the cache, never changed in place; the AI tier's sentence
# ================================================================================================================
require Hearth::Contacts::App; require Hearth::Contacts::AI;
{
    package FakeDAV;
    use v5.36;
    sub new { bless { items => {}, seq => 0, reports => 0 }, shift }
    sub base { 'http://fake:5232' }
    sub ping { 1 }
    sub addressbooks ($self, $email) { return [ { href => '/' . Hearth::Calendar::DAV::esc(lc $email) . '/contacts/', slug => 'contacts', name => 'Contacts' } ] }
    sub add ($self, $file, $vcf) { $self->{items}{$file} = { vcf => $vcf, etag => '"e' . ++$self->{seq} . '"' } }
    sub cards ($self, $email, $href) { $self->{reports}++; return [ map { { href => "$href$_", etag => $self->{items}{$_}{etag}, vcf => $self->{items}{$_}{vcf} } } sort keys %{ $self->{items} } ] }
    sub get ($self, $email, $href) { my ($f) = $href =~ m{([^/]+)$}; my $it = $self->{items}{ Hearth::Calendar::DAV::unesc($f) } or return undef; return { etag => $it->{etag}, ics => $it->{vcf} } }
    sub put ($self, $email, $href, $vcf, %o) {
        my ($f) = $href =~ m{([^/]+)$}; $f = Hearth::Calendar::DAV::unesc($f);
        my $it = $self->{items}{$f};
        return { status => 412, stale => 1 } if defined $o{etag} && (!$it || $it->{etag} ne $o{etag});
        $self->add($f, $vcf); return { status => 204, etag => $self->{items}{$f}{etag} };
    }
}
my $dav = FakeDAV->new;
$dav->add("p$_.vcf", vcf("UID:p$_", "FN:Person $_", "EMAIL:p$_\@example.com")) for 1 .. 3;
sub fresh (%o) {
    my $t = Test::Mojo->new('Hearth::Contacts::App');
    $t->app->hearth({ base_domain => 'home.test', features => { contacts => { %{ $o{fcfg} // {} } }, calendar => { enabled => 1 }, login => { enabled => 1 } } });
    $t->app->dav($dav);
    $t->app->ai($o{ai}) if $o{ai};
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->header(Host => 'contacts.home.test'); $tx->req->headers->header('X-Hearth-Email' => 'ann@home.test'); $tx->req->headers->header('X-Hearth-Account' => 7); $tx->req->headers->header('X-Hearth-Roles' => $o{roles}) if $o{roles} });
    return $t;
}
my %origin = (Origin => 'https://contacts.home.test');
my $t = fresh();
$t->get_ok('/')->status_is(200);
my $st = $t->app->cache->_book('ann@home.test', $dav->addressbooks('ann@home.test')->[0]);
my $row = $st->{items}{'/ann%40home.test/contacts/p1.vcf'};
# a star whose etag is stale: refused, and the cached card is untouched (the request worked on its own copy)
$t->post_ok('/c/p1/star' => \%origin => form => { on => 1, etag => '"stale"' })->status_is(302);
ok !$row->{card}->starred, 'the cache\'s card was not changed by the refused write';
is $st->{items}{'/ann%40home.test/contacts/p1.vcf'}, $row, 'nor replaced';
$t->post_ok('/c/p1/star' => \%origin => form => { on => 1, etag => $row->{etag} })->status_is(302);
$t->get_ok('/c/p1')->status_is(200);
ok $st->{items}{'/ann%40home.test/contacts/p1.vcf'}{card}->starred, 'the write that went through comes back by the next look';
# the AI tier: the short sentence for a person, why and what to do for an administrator
{
    package NoAI; sub new { bless {}, shift } sub configured { 0 } sub nodes { () } sub secrets_dir { '/nonexistent' } sub token { undef }
}
my $ai = Hearth::Contacts::AI->new(client => NoAI->new);
fresh(ai => $ai)->get_ok('/merge')->status_is(200)->text_like('section#ai .ai-off' => qr/^The AI is not set up on this server/)->element_exists_not('.ai-why', 'a person is not shown the setup');
fresh(ai => $ai, roles => 'user,admin')->get_ok('/merge')->status_is(200)->element_exists('.ai-why')
    ->text_like('.ai-why p' => qr/this node knows no AI service: fleet\.ai is not set and the ai feature is not enabled here; there is no AI token on this node \(\/nonexistent\/ai\.token\)/)
    ->content_like(qr{sudo hearth contacts ai});
fresh(ai => $ai, roles => 'admin')->get_ok('/api/ai/consent')->json_is('/mode' => 'unconfigured')->json_like('/why/0' => qr/knows no AI service/)->json_like('/fix/0' => qr/fleet\.ai/);
fresh(ai => $ai)->get_ok('/api/ai/consent')->json_is('/mode' => 'unconfigured')->json_hasnt('/why');

# ---- the diagnosis, the verb and the doctor's note ------------------------------------------------------------------------
{
    my $d = Hearth::Contacts::AI::diagnose(cfg => { features => { contacts => { ai => { enabled => 'false' } } } }, client => NoAI->new);
    is $d->{enabled}, 0; is_deeply $d->{why}, [ 'features.contacts.ai.enabled is false on this node' ];
    my $sec = tempdir(CLEANUP => 1);
    { package SomeAI; sub new { bless { s => $_[1] }, $_[0] } sub nodes { ('https://10.0.0.67:8475') } sub secrets_dir { $_[0]{s} } sub token { undef } }
    $d = Hearth::Contacts::AI::diagnose(cfg => {}, client => SomeAI->new($sec), token_state => 'missing');
    is_deeply [ @$d{qw(enabled configured token model)} ], [ 1, 0, 'missing', 'claude-sonnet-5-5' ]; like $d->{fix}[0], qr/hearth export there, sudo hearth import here/;
    $d = Hearth::Contacts::AI::diagnose(cfg => { features => { contacts => { ai => { model => 'claude-haiku-5-5' } } } }, client => SomeAI->new($sec), token_state => 'readable');
    is_deeply [ @$d{qw(configured model)} ], [ 1, 'claude-haiku-5-5' ]; is_deeply $d->{why}, [];
    $d = Hearth::Contacts::AI::diagnose(cfg => {}, client => SomeAI->new($sec), token_state => 'unreadable');
    like $d->{why}[0], qr/cannot read the AI token/; like $d->{fix}[0], qr/chown root:hearth .*chmod 0640/;
}
{
    require Hearth::Contacts; require Hearth::CLI; require Hearth::Config;
    my $cfgd = tempdir(CLEANUP => 1);
    my $mod = sub ($yaml) {
        spew_atomic("$cfgd/hearth.conf", "base_domain: home.test\n$yaml");
        my $cfg = Hearth::Config->new(conf_path => "$cfgd/hearth.conf");
        my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
        my $m = Hearth::Contacts->new(cli => $cli, name => 'contacts', config => $cfg, fcfg => { enabled => 1 }, runner => sub { (0, '', '') }, http => sub { {} }, dav => $dav, migrate => sub { () });
        $m->{ai_client} = NoAI->new;
        return $m;
    };
    local $ENV{HEARTH_SECRETS_DIR} = '/nonexistent';
    ok !defined $mod->("features: { contacts: { enabled: true } }\n")->ai_note, 'a realm without any AI: no note';
    like $mod->("features: { contacts: { enabled: true }, calendar: { enabled: true, ai: { enabled: true } } }\n")->ai_note,
        qr/^Merge & fix's AI tier is off on this node: this node knows no AI service: .* -- list the nodes that run the ai feature in fleet\.ai .* \(hearth contacts ai\)$/, 'the calendar\'s AI on, the contacts\' not reachable: a note saying why';
    ok !defined $mod->("features: { contacts: { enabled: true, ai: { enabled: false } }, calendar: { enabled: true, ai: { enabled: true } } }\n")->ai_note, 'turned off on purpose: no note';
    my $m = $mod->("features: { contacts: { enabled: true }, calendar: { enabled: true, ai: { enabled: true } } }\n");
    my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = $m->run('ai'); close $o;
    is $rc, 1, 'hearth contacts ai: not set up'; like $out, qr/^contacts AI \(Merge & fix's third tier\): NOT set up\n  model:     claude-sonnet-5-5\n  service:   none known/;
    like $out, qr/  to fix:    list the nodes that run the ai feature in fleet\.ai/;
}

done_testing;
