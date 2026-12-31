# Merge & fix in tiers (Hearth::Contacts::Duplicates, ::AI, ::AI::Consent and the contacts app's merge routes and JSON family):
# every rule of the sure and likely tiers with a case, the not-duplicates memory in every tier, the kept card the older; the
# page's three sections; Merge all sure pairs (a card in two pairs merged into the survivor, the counts); the AI tier against a
# fake Hearth::AI::Client -- nothing sent before the account agreed, only the fields the notice names sent, the answer checked
# against the cards (ids it was shown, the memory, a number for the confidence), the verdicts on the rules' pairs, the merged
# card suggested with made-up values dropped, the batches and the cap; the consent recorded by the notice's hash and withdrawn;
# the JSON routes the API relays to, with their sentences (503 no AI, 409 consent needed, 400, 502 the budget).
use v5.36;
use utf8;
use Test::More;
use FindBin ();
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Contacts::VCard ();
use Hearth::Contacts::Duplicates;
use JSON::PP ();

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
require Hearth::Contacts::App;
require Hearth::Contacts::AI;
require Hearth::Contacts::AI::Consent;
require Hearth::Calendar::DAV;
require Mojo::Promise;
require Mojo::JSON;

sub vcf (@lines) { return join '', map { "$_\r\n" } 'BEGIN:VCARD', @lines, 'END:VCARD' }
# a row as the app makes one from a card's lines
sub row ($uid, @lines) {
    my $card = Hearth::Contacts::VCard->parse(vcf('VERSION:3.0', "UID:$uid", @lines));
    return Hearth::Contacts::App::Controller::Main::_row({ card => $card, uid => $uid, href => "/ann%40home.test/contacts/$uid.vcf", file => "$uid.vcf", etag => '"e"', book => { slug => 'contacts', name => 'Contacts' } });
}
sub pairs_of (@rows) { return map { [ $_->{a}{uid}, $_->{b}{uid}, $_->{tier}, $_->{confidence}, join('; ', @{ $_->{why} }) ] } Hearth::Contacts::Duplicates::pairs(\@rows) }

# ---- the rules, one case each ---------------------------------------------------------------------------------------------
{
    is_deeply [ pairs_of(row('a1', 'FN:Ann Other', 'EMAIL:Ann@Example.com', 'REV:2020-01-01T00:00:00Z'), row('a2', 'FN:Other, Ann', 'EMAIL:ann@example.com', 'REV:2021-01-01T00:00:00Z')) ],
        [ [ 'a2', 'a1', 'sure', 1, 'the same email address, ann@example.com; the same words of the name in another order' ] ], 'sure: the same email address, whatever the case, names that agree (the swapped name noticed); the card updated most recently (the later REV) is kept';
    is_deeply [ pairs_of(row('p1', 'FN:Pat One', 'TEL:(816) 204-5705'), row('p2', 'FN:Pat Uno', 'TEL:+1 816 204 5705')) ],
        [ [ 'p1', 'p2', 'likely', 0.6, 'the same phone number once the punctuation and a country code are set aside, though the names differ' ] ], 'likely, never sure: the same phone by its last ten digits, a country code tolerated, under two names (a household line); no REV, the same size: by uid';
    is_deeply [ pairs_of(row('p3', 'FN:A', 'TEL:555 0100 200'), row('p4', 'FN:B', 'TEL:555 0100 200')) ], [ [ 'p3', 'p4', 'likely', 0.6, 'the same phone number, though the names differ' ] ], 'written the same way: said plainly';
    is_deeply [ pairs_of(row('n1', 'FN:Kristine Kelly'), row('n2', 'FN:kristine  kelly.')) ], [ [ 'n1', 'n2', 'likely', 0.9, 'the same name' ] ], 'likely, never sure: the same name, case and punctuation aside (two people share a name)';
    is_deeply [ pairs_of(row('f1', 'FN:Zoë Example'), row('f2', 'FN:Zoe Example')) ], [ [ 'f1', 'f2', 'likely', 0.8, 'the same name once accents and punctuation are set aside' ] ], 'likely: accents set aside';
    is_deeply [ pairs_of(row('s1', 'FN:Kelly Kristine'), row('s2', 'FN:Kristine Kelly', 'N:Kelly;Kristine;;;')) ], [ [ 's2', 's1', 'likely', 0.7, 'the same words of the name in another order' ] ], 'likely: given and family swapped';
    is_deeply [ pairs_of(row('i1', 'FN:A. Becker', 'REV:2020-01-01T00:00:00Z'), row('i2', 'FN:Aaron Becker', 'N:Becker;Aaron;;;', 'REV:2021-01-01T00:00:00Z')) ],
        [ [ 'i2', 'i1', 'likely', 0.6, 'the initial A. Becker could stand for Aaron, with the same last name' ] ], 'likely: an initial against a first name, the same last name';
    is_deeply [ pairs_of(row('i3', 'FN:A. Becker'), row('i4', 'FN:Bruno Becker')) ], [], 'an initial that does not match the first name: nothing';
    is_deeply [ pairs_of(row('k1', 'FN:William Jones', 'N:Jones;William;;;'), row('k2', 'FN:Bill Jones', 'N:Jones;Bill;;;')) ], [ [ 'k1', 'k2', 'likely', 0.7, 'Bill is a short form of William, with the same last name' ] ], 'likely: a short form of the first name';
    is_deeply [ pairs_of(row('k3', 'FN:Harry Smith'), row('k4', 'FN:Henry Smith')) ], [ [ 'k3', 'k4', 'likely', 0.7, 'Harry is a short form of Henry, with the same last name' ] ], 'a short form that stands for two names';
    is_deeply [ pairs_of(row('k9', 'FN:Hal Smith'), row('k10', 'FN:Harry Smith')) ], [ [ 'k10', 'k9', 'likely', 0.7, 'Hal and Harry are both short forms of Harold, with the same last name' ] ], 'two short forms of one name';
    is_deeply [ pairs_of(row('k5', 'FN:Bill Jones'), row('k6', 'FN:William Brown')) ], [], 'the short form with another last name: nothing';
    is_deeply [ pairs_of(row('k7', 'FN:Anne Lee'), row('k8', 'FN:Ann Lee')) ], [], 'two first names the table does not know: nothing (Anne is no short form of Ann)';
    is_deeply [ pairs_of(row('l1', 'FN:Local One', 'TEL:555-0100'), row('l2', 'FN:Local Two', 'TEL:+1 816 555 0100')) ], [ [ 'l1', 'l2', 'likely', 0.6, 'the same phone number without the area code' ] ], 'likely: a seven-digit number against the tail of a longer one';
    is_deeply [ pairs_of(row('e1', 'FN:Pat Email', 'EMAIL:pat.one@example.com'), row('e2', 'FN:Patricia E.', 'EMAIL:pat.one@example.org')) ], [ [ 'e1', 'e2', 'likely', 0.5, 'the same email name, pat.one@, at different domains' ] ], 'likely: the same email name at another domain';
    is_deeply [ pairs_of(row('e3', 'FN:Shop One', 'EMAIL:info@example.com'), row('e4', 'FN:Shop Two', 'EMAIL:info@example.org')) ], [], 'a role name (info@) says nothing';
    is_deeply [ pairs_of(row('b1', 'FN:Lee Brown', 'BDAY:1990-04-12'), row('b2', 'FN:Max Brown', 'N:Brown;Max;;;', 'BDAY:--04-12')) ], [ [ 'b2', 'b1', 'likely', 0.7, 'the same last name and the same birthday' ] ], 'likely: the last name and the birthday (the year may be missing)';
    is_deeply [ pairs_of(row('b3', 'FN:Lee Brown', 'BDAY:1990-04-12'), row('b4', 'FN:Max Brown', 'BDAY:1990-05-12')) ], [], 'another birthday: nothing';
    is_deeply [ pairs_of(row('o1', 'FN:Sam Hill', 'ORG:Example Ltd'), row('o2', 'FN:Sam Dale', 'ORG:example ltd.')) ], [ [ 'o1', 'o2', 'likely', 0.5, 'the same first name at the same company, Example Ltd' ] ], 'likely: the first name at the company';
    is_deeply [ pairs_of(row('o3', 'FN:Sam Hill', 'ORG:Example Ltd'), row('o4', 'FN:Sam Hill', 'ORG:Example Ltd')) ], [ [ 'o3', 'o4', 'likely', 0.9, 'the same name' ] ], 'the same full name at the company: the name rule alone says so (likely)';
    # several reasons: the tier of the strongest, every reason listed in reading order, the confidence the strongest's
    is_deeply [ pairs_of(row('m1', 'FN:William Jones', 'EMAIL:wj@example.com'), row('m2', 'FN:Bill Jones', 'EMAIL:wj@example.com')) ],
        [ [ 'm1', 'm2', 'sure', 1, 'the same email address, wj@example.com; Bill is a short form of William, with the same last name' ] ], 'a sure and a likely reason: sure, both said';
    my @rows = (row('m1', 'FN:William Jones', 'EMAIL:wj@example.com'), row('m2', 'FN:Bill Jones', 'EMAIL:wj@example.com'), row('f1', 'FN:Zoë Example'), row('f2', 'FN:Zoe Example'));
    is_deeply [ map { $_->{a}{uid} } Hearth::Contacts::Duplicates::pairs(\@rows, tiers => ['sure']) ], ['m1'], 'tiers => sure: the sure pair alone';
    is_deeply [ map { $_->{a}{uid} } Hearth::Contacts::Duplicates::pairs(\@rows, tiers => ['likely']) ], ['f1'], 'tiers => likely: the likely pair alone -- the pair with a sure reason is sure, not likely';
    # the not-duplicates memory, on one card, in every tier
    is_deeply [ pairs_of(row('a1', 'FN:Ann Other', 'EMAIL:ann@example.com', 'X-HEARTH-NOT-DUP:a2'), row('a2', 'FN:Other, Ann', 'EMAIL:ann@example.com')) ], [], 'marked not duplicates: the sure pair is gone';
    is_deeply [ pairs_of(row('k1', 'FN:William Jones'), row('k2', 'FN:Bill Jones', 'X-HEARTH-NOT-DUP:k1')) ], [], 'and the likely pair, with the memory on the other card';
    is_deeply [ pairs_of(row('t1', 'FN:Pat One', 'EMAIL:s@example.com', 'X-HEARTH-NOT-DUP:t2'), row('t2', 'FN:Pat Two', 'EMAIL:s@example.com'), row('t3', 'FN:Pat Three', 'EMAIL:s@example.com')) ],
        [ [ 't1', 't3', 'likely', 0.8, 'the same email address, s@example.com, though the names differ' ], [ 't2', 't3', 'likely', 0.8, 'the same email address, s@example.com, though the names differ' ] ], 'a third card is still proposed with each -- likely: one address under three names is a shared mailbox';
    # a card without a name, a card with nothing to compare: no noise
    is_deeply [ pairs_of(row('z1', 'TEL:+1 555 0100'), row('z2', 'ORG:Shop'), row('z3', 'FN:X')) ], [], 'nameless and lonely cards pair with nothing';
    # the helpers
    is scalar Hearth::Contacts::Duplicates::nickname_root('Bill'), 'william'; is_deeply [ Hearth::Contacts::Duplicates::nickname_root('harry') ], [ 'harold', 'henry' ], 'a short form of two names';
    is Hearth::Contacts::Duplicates::nickname_root('Zelda'), undef; ok Hearth::Contacts::Duplicates::same_root('Liz', 'Elizabeth'); ok !Hearth::Contacts::Duplicates::same_root('Liz', 'Liz'), 'the same word is no short form of itself';
    is Hearth::Contacts::Duplicates::fold('Dr. Zoë  Q. Example'), 'dr zoe q example', 'folded: lowercase, no accents, no punctuation, one space';
}

# ---- the fakes: Radicale in a hash, the AI client as the contract describes it, the consent table ----------------------------
{
    package FakeDAV;
    sub new { bless { acct => {}, calls => [], seq => 0 }, shift }
    sub base ($self) { 'http://fake:5232' }
    sub ping ($self) { 1 }
    sub _log ($self, @c) { push @{ $self->{calls} }, [@c] }
    sub add_book ($self, $email, $slug, %o) { $self->{acct}{$email}{$slug} = { name => $o{name} // ucfirst $slug, items => {} } }
    sub add ($self, $email, $slug, $file, $vcf) { $self->{acct}{$email}{$slug}{items}{$file} = { vcf => $vcf, etag => '"e' . ++$self->{seq} . '"' }; return $self->{acct}{$email}{$slug}{items}{$file}{etag} }
    sub item ($self, $email, $slug, $file) { return $self->{acct}{$email}{$slug}{items}{$file} }
    sub files ($self, $email, $slug) { return sort keys %{ $self->{acct}{$email}{$slug}{items} // {} } }
    sub _href ($email, $slug, $file = undef) { return '/' . Hearth::Calendar::DAV::esc($email) . "/$slug/" . (defined $file ? Hearth::Calendar::DAV::esc($file) : '') }
    sub _split ($self, $email, $href) { my ($u, $slug, $file) = $href =~ m{^/([^/]+)/([^/]+)/([^/]*)$} or return (); return () unless Hearth::Calendar::DAV::unesc($u) eq lc $email; return ($slug, Hearth::Calendar::DAV::unesc($file)) }
    sub addressbooks ($self, $email) { $self->_log('PROPFIND', $email); my $acct = $self->{acct}{ lc $email } // {}; return [ sort { lc $a->{name} cmp lc $b->{name} } map { { href => _href(lc $email, $_), slug => $_, name => $acct->{$_}{name} } } keys %$acct ] }
    sub cards ($self, $email, $href) {
        $self->_log('REPORT', $email, $href);
        my ($slug) = $self->_split($email, $href) or die "no such address book\n";
        my $b = $self->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to REPORT\n";
        return [ map { { href => _href(lc $email, $slug, $_), etag => $b->{items}{$_}{etag}, vcf => $b->{items}{$_}{vcf} } } sort keys %{ $b->{items} } ];
    }
    sub get ($self, $email, $href) { my ($slug, $file) = $self->_split($email, $href) or return undef; my $it = $self->{acct}{ lc $email }{$slug}{items}{$file} or return undef; return { etag => $it->{etag}, ics => $it->{vcf} } }
    sub put ($self, $email, $href, $vcf, %o) {
        $self->_log('PUT', $email, $href, $vcf, \%o);
        my ($slug, $file) = $self->_split($email, $href) or die "the calendar server answered 403 to PUT\n";
        my $b = $self->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to PUT\n";
        my $it = $b->{items}{$file};
        return { status => 412, stale => 1 } if $o{create} && $it;
        return { status => 412, stale => 1 } if defined $o{etag} && (!$it || $it->{etag} ne $o{etag});
        $b->{items}{$file} = { vcf => $vcf, etag => '"e' . ++$self->{seq} . '"' };
        return { status => ($it ? 204 : 201), etag => $b->{items}{$file}{etag} };
    }
    sub delete ($self, $email, $href, %o) {
        $self->_log('DELETE', $email, $href, \%o);
        my ($slug, $file) = $self->_split($email, $href) or die "the calendar server answered 403 to DELETE\n";
        my $it = $self->{acct}{ lc $email }{$slug}{items}{$file};
        return { status => 404, gone => 1 } unless $it;
        return { status => 412, stale => 1 } if defined $o{etag} && $it->{etag} ne $o{etag};
        delete $self->{acct}{ lc $email }{$slug}{items}{$file};
        return { status => 200 };
    }
    sub mkaddressbook ($self, $email, $href, $name) { $self->_log('MKCOL', $email, $href, $name); my ($slug) = $href =~ m{/([^/]+)/$}; return { status => 405, exists => 1 } if $self->{acct}{ lc $email }{$slug}; $self->add_book(lc $email, $slug, name => $name); return { status => 201 } }

    package FakeClient;
    sub new { bless { calls => [], queue => [], configured => 1 }, shift }
    sub configured ($self) { $self->{configured} }
    sub answer ($self, $res) { push @{ $self->{queue} }, $res; return $self }
    sub text ($self, $t) { return $self->answer({ status => 200, headers => {}, body => '', json => { model => 'fake', content => [ { type => 'text', text => (ref $t ? JSON::PP->new->canonical->encode($t) : $t) } ], usage => { input_tokens => 1 } } }) }
    sub messages ($self, $req, %o) {
        push @{ $self->{calls} }, { req => $req, %o };
        my $r = shift @{ $self->{queue} } // die "no answer scripted\n";
        die "$r->{die}\n" if ref $r eq 'HASH' && $r->{die};
        return $r;
    }
    sub messages_p ($self, $req, %o) { my $r = eval { $self->messages($req, %o) }; return $@ ? Mojo::Promise->reject($@) : Mojo::Promise->resolve($r) }

    package FakeDBH;
    sub new { bless { rows => {}, log => [] }, shift }
    sub ping { 1 }
    sub selectrow_hashref ($self, $sql, $attr, @b) { push @{ $self->{log} }, $sql; return exists $self->{rows}{ $b[0] } ? { consent => $self->{rows}{ $b[0] } } : undef }
    sub do ($self, $sql, $attr, @b) { push @{ $self->{log} }, $sql; if ($sql =~ /^INSERT/) { $self->{rows}{ $b[0] } = $b[1] } elsif ($sql =~ /^DELETE/) { delete $self->{rows}{ $b[0] } } return 1 }
}

# ---- the consent: today's words by hash, withdrawn by deleting the row, the tag -------------------------------------------------
my $sha = Hearth::Contacts::AI::Consent::notice_sha256();
{
    like Hearth::Contacts::AI::Consent::notice_body(), qr/sends, for every contact you have, the name, the nickname, the email\naddresses, the phone numbers, the company and the birthday/, 'the notice says what is sent';
    like Hearth::Contacts::AI::Consent::notice_body(), qr/Notes, postal addresses, photos, labels and websites are never sent/, '... and what is not';
    like Hearth::Contacts::AI::Consent::notice_body(), qr/nothing is merged by the AI: every merge happens\nwhen you press Merge/, '... and that it merges nothing';
    like Hearth::Contacts::AI::Consent::notice_body(), qr/Anthropic, a third party/; like $sha, qr/^[0-9a-f]{64}$/;
    is Hearth::Contacts::AI::Consent::tag('merge'), 'contacts:merge:' . substr($sha, 0, 16); is Hearth::Contacts::AI::Consent::tag('suggest'), 'contacts:suggest:' . substr($sha, 0, 16); is Hearth::Contacts::AI::Consent::tag('x!'), 'contacts:other:' . substr($sha, 0, 16);
    my $db = FakeDBH->new; my $cons = Hearth::Contacts::AI::Consent->new(dbh => $db);
    is_deeply $cons->state(7), { agreed => 0, current => 0, consent => undef }, 'nobody has agreed';
    is $cons->record(7, 'f' x 64), 0, 'other words: refused'; is $cons->record(7, $sha), 1, 'agreed to today\'s words'; is $cons->state(7)->{agreed}, 1;
    like $db->{log}[-2], qr/INSERT INTO contacts\.ai_consent \(account_id, consent, agreed_at\)/, 'one row per account, the hash as the consent';
    $db->{rows}{7} = 'old wording hash'; is_deeply $cons->state(7), { agreed => 0, current => 0, consent => 'old wording hash' }, 'a changed notice asks again';
    is $cons->withdraw(7), 1; is_deeply $db->{rows}, {}, 'withdrawn: the row is gone'; is $cons->record('x', $sha), 0, 'no account: nothing recorded';
}

# ---- the AI module on its own: the request, the answer checked, the batches, the suggestion ----------------------------------------
{
    my $c = FakeClient->new; my $ai = Hearth::Contacts::AI->new(client => $c, batch => 10, max_cards => 25);
    ok $ai->configured; ok !Hearth::Contacts::AI->new(client => undef)->configured, 'no client: not configured';
    is_deeply Hearth::Contacts::AI->new(client => FakeClient->new)->find_pairs(cards => [ { uid => 'a', name => 'A' } ]), { ok => 1, pairs => [], verdicts => [], considered => 1, truncated => 0, batches => 0 }, 'one card: nothing to ask';
    my @cards = map { { uid => "c$_", name => "Name $_", nickname => '', emails => ["n$_\@example.com"], tels => ['+1 555 0100'], org => 'Example Ltd', birthday => '1990-01-01' } } 1 .. 4;
    $c->text({ pairs => [ { a => 1, b => 2, confidence => '0.8', why => 'alike' }, { a => 2, b => 1, confidence => 0.9, why => 'again' }, { a => 1, b => 9, confidence => 1, why => 'not shown' }, { a => 3, b => 3, why => 'self' }, { a => 3, b => 4, confidence => 7, why => 'the rules knew' } ],
               verdicts => [ { a => 3, b => 4, verdict => 'DIFFERENT', why => 'two people' }, { a => 1, b => 3, verdict => 'same', why => 'not a known pair' } ] });
    my $r = $ai->find_pairs(cards => \@cards, known => [ { a => 'c3', b => 'c4', why => 'the same phone number' } ], account_key => 12);
    is_deeply $r, { ok => 1, pairs => [ { a => 'c1', b => 'c2', confidence => 0.8, why => 'alike' } ], verdicts => [ { a => 'c3', b => 'c4', verdict => 'same', why => 'the rules knew' } ], considered => 4, truncated => 0, batches => 1 },
        'the answer checked: ids it was shown, once each, never a card with itself; a known pair listed as a pair is a verdict (same), the later verdict for it not twice, a verdict on an unknown pair dropped';
    my $call = $c->{calls}[0];
    is $call->{client}, 'contacts'; like $call->{consent}, qr/^contacts:merge:[0-9a-f]{16}$/, 'the consent tag'; like $call->{account}, qr/^[0-9a-f]{64}$/, 'an opaque account key';
    is $call->{req}{model}, 'claude-sonnet-5-5'; is $call->{req}{max_tokens}, 2048; is $call->{req}{system}[0]{cache_control}{type}, 'ephemeral', 'the system prompt is the cached prefix';
    like $call->{req}{messages}[0]{content}, qr/^Contacts \(id \| name \| nickname \| emails \| phones \| company \| birthday\):\n1 \| Name 1 \|  \| n1\@example\.com \| \+1 555 0100 \| Example Ltd \| 1990-01-01\n2 \| Name 2/, 'one line per card, the fields the notice names';
    like $call->{req}{messages}[0]{content}, qr/\n\nAlready found by rules \(give a verdict for each\):\n3 & 4: the same phone number\n$/, 'the rules\' pairs of the batch, by the ids shown';
    # a card's notes and addresses never go: the module takes only the fields it is given, and the app gives it those six (tested below)
    # the batches: 25 cards in batches of 10, sorted by name so alike ones share one; the 26th is cut off
    my @many = map { { uid => sprintf('m%02d', $_), name => sprintf('Person %02d', $_), emails => [], tels => [] } } 1 .. 26;
    $c->text({ pairs => [ { a => 1, b => 2, confidence => 0.6, why => 'batch one' } ], verdicts => [] }) for 1 .. 3;
    $r = $ai->find_pairs(cards => \@many);
    is scalar @{ $c->{calls} }, 4, 'three more calls'; is $r->{batches}, 3; is $r->{considered}, 25; is $r->{truncated}, 1, 'the 26th card was cut (max_cards)';
    is_deeply [ map { "$_->{a} $_->{b}" } @{ $r->{pairs} } ], [ 'm01 m02', 'm11 m12', 'm21 m22' ], 'ids are per batch and come back as the batch\'s uids';
    like $c->{calls}[1]{req}{messages}[0]{content}, qr/\n10 \| Person 10 \|/; unlike $c->{calls}[1]{req}{messages}[0]{content}, qr/Person 11/, 'ten per batch';
    # the service's words
    $c->answer({ status => 429, json => { error => 'daily budget' } }); is_deeply $ai->find_pairs(cards => \@cards), { ok => 0, error => 'the AI budget for today is used up' }, 'a 429 is the budget';
    $c->answer({ status => 500, json => {} }); is $ai->find_pairs(cards => \@cards)->{error}, 'the AI service answered with an error';
    $c->text('not json at all'); is $ai->find_pairs(cards => \@cards)->{error}, 'the AI answer was not usable';
    $c->answer({ die => 'connection refused' }); like $ai->find_pairs(cards => \@cards)->{error}, qr/^the AI service could not be reached: connection refused/;
    $c->{configured} = 0; is $ai->find_pairs(cards => \@cards)->{error}, 'the AI is not set up on this server'; $c->{configured} = 1;
    # the promise form gives the same
    $c->text({ pairs => [ { a => 1, b => 2, confidence => 0.5, why => 'p' } ], verdicts => [] });
    my $got; $ai->find_pairs_p(cards => \@cards)->then(sub ($x) { $got = $x })->wait;
    is_deeply $got->{pairs}, [ { a => 'c1', b => 'c2', confidence => 0.5, why => 'p' } ], 'the promise form';
    # the suggestion: only values that are on one of the cards
    my ($A, $B) = ({ uid => 'x', name => 'Ann Other', nickname => '', emails => ['ann@example.com'], tels => ['+1 555 0100'], org => 'Example Ltd', birthday => '1990-04-12' },
                   { uid => 'y', name => 'A. Other', nickname => 'Annie', emails => ['a.other@example.com'], tels => ['+1 (555) 0100'], org => '', birthday => '' });
    $c->text({ name => 'Ann Other', nickname => 'annie', emails => [ 'ANN@example.com', 'a.other@example.com', 'made.up@example.com' ], tels => [ '+1 (555) 0100', '+1 555 0100', '+1 555 9999' ], org => 'Example Ltd', birthday => '1990-04-12', why => 'Card A has the full name.' });
    my $s = $ai->suggest(a => $A, b => $B, account_key => 12);
    is_deeply $s->{suggestion}, { name => 'Ann Other', nickname => 'Annie', emails => [ 'ann@example.com', 'a.other@example.com' ], tels => [ '+1 555 0100' ], org => 'Example Ltd', birthday => '1990-04-12', why => 'Card A has the full name.' },
        'the made-up email and number dropped, the first card\'s spelling kept, the second card\'s nickname taken, the same number once';
    like $c->{calls}[-1]{consent}, qr/^contacts:suggest:/, 'its own consent kind'; like $c->{calls}[-1]{req}{messages}[0]{content}, qr/^Card A:\nA \| Ann Other \|  \| ann\@example\.com \| \+1 555 0100 \| Example Ltd \| 1990-04-12\nCard B:\nB \| A\. Other \| Annie \|/;
    $c->text({ emails => [] }); is $ai->suggest(a => $A, b => $B)->{error}, 'the AI answer was not usable', 'no name: not usable';
}

# ---- the app ----------------------------------------------------------------------------------------------------------------------
my $dav = FakeDAV->new;
my $client = FakeClient->new;
my $db = FakeDBH->new;
sub fresh (%o) {
    my $t = Test::Mojo->new('Hearth::Contacts::App');
    $t->app->hearth({ base_domain => 'home.test', features => { contacts => { %{ $o{fcfg} // {} } }, calendar => { enabled => 1 }, login => { enabled => 1 } } });
    $t->app->dav($dav);
    $t->app->ai(Hearth::Contacts::AI->new(client => $o{client} // $client, batch => 50));
    $t->app->store_for('contacts_ai', undef, Hearth::Contacts::AI::Consent->new(dbh => $o{db} // $db));
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->header(Host => 'contacts.home.test'); $tx->req->headers->header('X-Hearth-Email' => $o{as}) if $o{as}; $tx->req->headers->header('X-Hearth-Account' => $o{account} // 7) if $o{as} });
    return $t;
}
my %origin = (Origin => 'https://contacts.home.test');
my %bearer = (Authorization => 'Bearer ' . ('t' x 48));
sub head ($t) { my $h = $t->tx->res->dom->at('h2.hd') or return 'no heading'; return $h->all_text =~ s/\s+/ /gr =~ s/^ | $//gr }
sub tier_count ($t, $tier) { my $e = $t->tx->res->dom->at("section#$tier h3 small") or return undef; return $e->text }
$dav->add_book('ann@home.test', 'contacts', name => 'Contacts');
$dav->add('ann@home.test', 'contacts', 'ann.vcf', vcf('VERSION:3.0', 'UID:ann', 'FN:Ann Other', 'N:Other;Ann;;;', 'EMAIL:ann@example.com', 'TEL:+1 555 0100', 'ORG:Example Ltd', 'BDAY:1990-04-12', 'NOTE:secret note', 'ADR:;;1 Main St;Springfield;;12345;', 'REV:2021-01-01T00:00:00Z'));
$dav->add('ann@home.test', 'contacts', 'ann2.vcf', vcf('VERSION:3.0', 'UID:ann2', 'FN:A. Other', 'EMAIL:ann@example.com', 'REV:2020-01-01T00:00:00Z'));
$dav->add('ann@home.test', 'contacts', 'bill.vcf', vcf('VERSION:3.0', 'UID:bill', 'FN:Bill Jones', 'N:Jones;Bill;;;', 'TEL:816-555-0199', 'EMAIL:wj@example.com', 'REV:2020-06-01T00:00:00Z'));
$dav->add('ann@home.test', 'contacts', 'will.vcf', vcf('VERSION:3.0', 'UID:will', 'FN:William Jones', 'N:Jones;William;;;', 'TEL:+1 816 555 0199', 'EMAIL:WJ@example.com', 'REV:2021-01-01T00:00:00Z'));
$dav->add('ann@home.test', 'contacts', 'zoe1.vcf', vcf('VERSION:3.0', 'UID:zoe1', 'FN:Zoë Example', 'REV:2022-01-01T00:00:00Z'));
$dav->add('ann@home.test', 'contacts', 'zoe2.vcf', vcf('VERSION:3.0', 'UID:zoe2', 'FN:Zoe Example', 'REV:2020-01-01T00:00:00Z'));
$dav->add('ann@home.test', 'contacts', 'pat1.vcf', vcf('VERSION:3.0', 'UID:pat1', 'FN:Pat One', 'EMAIL:pat@example.com', 'X-HEARTH-NOT-DUP:pat2', 'REV:2020-01-01T00:00:00Z'));
$dav->add('ann@home.test', 'contacts', 'pat2.vcf', vcf('VERSION:3.0', 'UID:pat2', 'FN:Pat Two', 'EMAIL:pat@example.com', 'REV:2021-01-01T00:00:00Z'));
$dav->add('ann@home.test', 'contacts', 'lone.vcf', vcf('VERSION:3.0', 'UID:lone', 'FN:Lone Card', 'EMAIL:lone@example.com'));

# the page: three sections, the why, the merge-all form for several sure pairs, the AI section in its modes
my $ann = fresh(as => 'ann@home.test');
$ann->get_ok('/merge')->status_is(200); is head($ann), 'Merge & fix (3)', 'two sure pairs and one likely (the marked pair left out)';
is tier_count($ann, 'sure'), '(2)'; is tier_count($ann, 'likely'), '(1)';
$ann->element_exists('section#sure ul.pairs li[data-a=ann][data-b=ann2]')->text_like('section#sure li[data-a=ann] .why' => qr/^Why: the same email address, ann\@example\.com; the initial A\. Other could stand for Ann, with the same last name\.$/)
    ->element_exists('section#sure li[data-a=will][data-b=bill]', 'the William updated most recently kept')->text_like('section#sure li[data-a=will] .why' => qr/^Why: the same email address, wj\@example\.com; the same phone number once the punctuation and a country code are set aside; Bill is a short form of William, with the same last name\.$/)
    ->element_exists('section#likely li[data-a=zoe1][data-b=zoe2]')->text_like('section#likely .why' => qr/accents and punctuation/)
    ->element_exists('section#sure form.all input[name=tier][value=sure]')->element_exists('section#sure form.all input[name=confirm][value=yes]')->text_is('section#sure form.all button' => 'Merge all 2 sure pairs')
    ->element_exists_not('section#likely form.all', 'no bulk button for the likely tier on the page')
    ->element_exists('section#sure li[data-a=ann] form[action="/merge"] input[name=keep][value=ann]')->element_exists('section#sure li[data-a=ann] form[action="/merge/not"] input[name=b][value=ann2]')
    ->element_exists('section#sure li .why.verdict[hidden]', 'a place for the AI\'s verdict')
    ->element_exists('section#ai pre.ai-notice', 'the AI is configured, not agreed: the notice')->element_exists(qq{section#ai form[action="/ai/consent"] input[name=sha][value="$sha"]})->text_is('section#ai form.ai-agree button' => 'Agree')
    ->element_exists_not('#ai-go')->element_exists_not('button.suggest', 'no AI buttons before agreeing')->content_unlike(qr{/api/duplicates\?tier=ai}, 'and no script asking the AI');
$ann->get_ok('/')->text_is('nav.sidenav a[href="/merge"] .badge' => '3', 'the badge counts both rule tiers');
# the modes: off, unconfigured, unavailable
{
    my $off = fresh(as => 'ann@home.test', fcfg => { ai => { enabled => 'false' } });
    $off->get_ok('/merge')->status_is(200)->element_exists_not('section#ai', 'enabled: false: no AI section at all')->element_exists('section#sure');
    my $unconf = FakeClient->new; $unconf->{configured} = 0;
    my $u = fresh(as => 'ann@home.test', client => $unconf);
    $u->get_ok('/merge')->status_is(200)->text_like('section#ai .ai-off' => qr/not set up on this server/)->element_exists_not('pre.ai-notice');
    $u->get_ok('/api/duplicates?tier=ai')->status_is(503)->json_like('/error' => qr/^no AI here/); $u->get_ok('/api/duplicates?tier=all')->status_is(503);
    $u->get_ok('/api/duplicates?tier=sure')->status_is(200)->json_is('/tiers/sure' => 2, 'the rules answer without an AI');
    $u->get_ok('/api/ai/consent')->status_is(200)->json_is('/available' => Mojo::JSON->false)->json_is('/mode' => 'unconfigured');
    $u->post_ok('/api/ai/consent' => \%bearer => json => { sha => $sha })->status_is(503)->json_like('/error' => qr/^no AI here/);
    is scalar @{ $unconf->{calls} }, 0, 'nothing asked';
    { package BrokenConsent; sub dbh { return bless {}, 'BrokenDBH' } sub state { die "connection refused\n" } package BrokenDBH; sub ping { 1 } }
    my $b = fresh(as => 'ann@home.test'); $b->app->store_for('contacts_ai', undef, bless {}, 'BrokenConsent');
    $b->get_ok('/merge')->status_is(200)->text_like('section#ai .ai-off' => qr/not available right now/);
    $b->get_ok('/api/duplicates?tier=ai')->status_is(503)->json_like('/error' => qr/database that keeps your agreement did not answer/);
    my $noacct = Test::Mojo->new('Hearth::Contacts::App'); $noacct->app->hearth({ base_domain => 'home.test', features => { contacts => {}, calendar => { enabled => 1 }, login => { enabled => 1 } } }); $noacct->app->dav($dav); $noacct->app->ai(Hearth::Contacts::AI->new(client => $client));
    $noacct->ua->on(start => sub ($ua, $tx) { $tx->req->headers->header(Host => 'contacts.home.test'); $tx->req->headers->header('X-Hearth-Email' => 'ann@home.test') });
    $noacct->get_ok('/merge')->status_is(200)->text_like('section#ai .ai-off' => qr/not available right now/, 'no account id: unavailable');
}

# the consent on the page and over JSON: nothing sent before, the ai tier refused with the notice and its sha
$ann->get_ok('/api/duplicates?tier=ai')->status_is(409)->json_is('/consent_required' => Mojo::JSON->true)->json_is('/sha' => $sha)->json_like('/notice' => qr/Anthropic/)->json_like('/error' => qr/^consent needed/);
$ann->post_ok('/api/merge/suggest' => \%bearer => json => { a => 'ann', b => 'ann2' })->status_is(409)->json_is('/consent_required' => Mojo::JSON->true);
is scalar @{ $client->{calls} }, 0, 'nothing was sent';
$ann->get_ok('/api/ai/consent')->status_is(200)->json_is('/available' => Mojo::JSON->true)->json_is('/agreed' => Mojo::JSON->false)->json_is('/mode' => 'consent')->json_is('/sha' => $sha)->json_like('/notice' => qr/^The contacts' AI sends/);
$ann->post_ok('/ai/consent' => form => { sha => $sha })->status_is(403, 'a POST needs our Origin');
$ann->post_ok('/ai/consent' => \%origin => form => { sha => 'e' x 64 })->status_is(302)->header_is(Location => '/merge'); is_deeply $db->{rows}, {}, 'a wrong notice records nothing';
$ann->get_ok('/merge')->content_like(qr/The notice has changed: read it again before agreeing\./);
$ann->post_ok('/ai/consent' => \%origin => form => { sha => $sha })->status_is(302)->header_is(Location => '/merge'); is $db->{rows}{7}, $sha, 'agreed: the notice\'s hash for account 7';
$ann->get_ok('/merge')->status_is(200)->content_like(qr/You agreed to the notice\. Ask the AI is ready\./)->element_exists('#ai-go')->element_exists('#ai-pairs[hidden]')->element_exists_not('pre.ai-notice', 'the notice is gone once agreed')
    ->element_exists('section#ai form[action="/ai/consent"] input[name=action][value=withdraw]', 'and can be turned off')->element_count_is('button.suggest', 3, 'Suggest the merged card on every rule pair')->content_like(qr{/api/duplicates\?tier=ai}, 'the script that asks');
my $bob = fresh(as => 'bob@home.test', account => 8);
$dav->add_book('bob@home.test', 'contacts', name => 'Contacts');
$bob->get_ok('/api/ai/consent')->status_is(200)->json_is('/agreed' => Mojo::JSON->false, 'Bob has not agreed');
$bob->get_ok('/api/duplicates?tier=ai')->status_is(409); is scalar @{ $client->{calls} }, 0, 'Bob: nothing sent';
$bob->post_ok('/api/ai/consent' => \%bearer => json => { sha => 'e' x 64 })->status_is(400)->json_like('/error' => qr/notice has changed/)->json_is('/sha' => $sha, 'the right sha rides along');
$bob->post_ok('/api/ai/consent' => \%bearer => json => { sha => $sha })->status_is(200)->json_is('/agreed' => Mojo::JSON->true)->json_is('/mode' => 'on'); is $db->{rows}{8}, $sha;
$bob->delete_ok('/api/ai/consent' => \%bearer)->status_is(200)->json_is('/agreed' => Mojo::JSON->false)->json_is('/mode' => 'consent'); ok !exists $db->{rows}{8}, 'withdrawn over JSON';
$bob->post_ok('/api/ai/consent' => json => { sha => $sha })->status_is(403, 'a JSON POST without a bearer needs our Origin');

# the AI tier: the cards sent are the six fields; the answer checked against the cards and the memory; verdicts on the rules' pairs
$client->text({ pairs => [ { a => 'bad', b => 'ids' }, { a => 1, b => 1, confidence => 1, why => 'self' } ], verdicts => [] });
# ids are per batch, sorted by folded name: a other(1) ann other(2) bill jones(3) lone card(4) pat one(5) pat two(6) william jones(7) zoe example(8) zoe example(9)
$client->{queue} = [];
$client->text({ pairs => [ { a => 4, b => 9, confidence => 0.66, why => 'a guess the rules cannot make' }, { a => 5, b => 6, confidence => 0.9, why => 'marked not duplicates: must not show' }, { a => 1, b => 2, confidence => 1, why => 'the rules knew' }, { a => 4, b => 40, why => 'not shown' } ],
                verdicts => [ { a => 7, b => 3, verdict => 'same', why => 'one number, one man' }, { a => 8, b => 9, verdict => 'unsure', why => 'could be sisters' } ] });
$ann->get_ok('/api/duplicates?tier=ai')->status_is(200)->json_is('/ai/asked' => Mojo::JSON->true)->json_is('/ai/considered' => 9)->json_is('/ai/batches' => 1)->json_is('/ai/truncated' => Mojo::JSON->false)
    ->json_is('/tiers' => { sure => 0, likely => 0, ai => 1 }, 'tier=ai alone: the AI\'s pairs')->json_is('/total' => 1)
    ->json_is('/items/0/tier' => 'ai')->json_is('/items/0/keep' => 'lone', 'the card without a REV counts as older')->json_is('/items/0/drop' => 'zoe2')->json_is('/items/0/confidence' => 0.66)->json_is('/items/0/why' => ['a guess the rules cannot make'])->json_is('/items/0/keep_name' => 'Lone Card');
my $sent = $client->{calls}[-1];
like $sent->{req}{messages}[0]{content}, qr/^Contacts \(id \| name \| nickname \| emails \| phones \| company \| birthday\):\n1 \| A\. Other \|  \| ann\@example\.com \|  \|  \| \n2 \| Ann Other \|  \| ann\@example\.com \| \+1 555 0100 \| Example Ltd \| 1990-04-12\n3 \| Bill Jones/, 'the six fields, sorted by name';
unlike $sent->{req}{messages}[0]{content}, qr/secret note|Main St|Springfield/, 'the note and the address never go';
like $sent->{req}{messages}[0]{content}, qr/Already found by rules \(give a verdict for each\):\n2 & 1: the same email address, ann\@example\.com; the initial A\. Other could stand for Ann, with the same last name\n7 & 3: /, 'the rules\' pairs went along for a verdict (the marked pair not among them)';
unlike $sent->{req}{messages}[0]{content}, qr/5 & 6/, 'the marked pair is not asked about';
is $sent->{client}, 'contacts'; like $sent->{consent}, qr/^contacts:merge:/; like $sent->{account}, qr/^[0-9a-f]{64}$/;
# tier=all: the rule pairs with the verdicts, the AI pair after them
$client->text({ pairs => [ { a => 4, b => 9, confidence => 0.66, why => 'a guess' } ], verdicts => [ { a => 7, b => 3, verdict => 'same', why => 'one number, one man' } ] });
$ann->get_ok('/api/duplicates?tier=all')->status_is(200)->json_is('/tiers' => { sure => 2, likely => 1, ai => 1 })->json_is('/total' => 4)
    ->json_is('/items/1/keep' => 'will')->json_is('/items/1/ai_verdict' => { verdict => 'same', why => 'one number, one man' }, 'the verdict rides on the rules\' pair')->json_hasnt('/items/0/ai_verdict', 'none for a pair the model said nothing about')
    ->json_is('/items/3/tier' => 'ai');
$ann->get_ok('/api/duplicates')->status_is(200)->json_is('/tiers' => { sure => 2, likely => 1, ai => 0 })->json_is('/ai/asked' => Mojo::JSON->false)->json_hasnt('/items/1/ai_verdict', 'without the AI: the rules alone, no verdicts kept from before')
    ->json_is('/items/0/a/name' => 'Ann Other')->json_is('/items/0/b/uid' => 'ann2')->json_is('/items/0/confidence' => 1)->json_is('/items/2/tier' => 'likely');
$ann->get_ok('/api/duplicates?tier=likely')->status_is(200)->json_is('/total' => 1)->json_is('/items/0/keep' => 'zoe1');
$ann->get_ok('/api/duplicates?tier=sure&tier=likely')->status_is(200)->json_is('/total' => 3, 'repeated');
$ann->get_ok('/api/duplicates?tier=maybe')->status_is(400)->json_like('/error' => qr/^tier is sure, likely, ai or all/);
is scalar @{ $client->{calls} }, 2, 'two calls in all';
$client->answer({ status => 429, json => { error => 'daily budget' } });
$ann->get_ok('/api/duplicates?tier=ai')->status_is(502)->json_is('/error' => 'the AI budget for today is used up');
$client->text('garbage'); $ann->get_ok('/api/duplicates?tier=ai')->status_is(502)->json_is('/error' => 'the AI answer was not usable');
$client->answer({ die => 'connection refused' }); $ann->get_ok('/api/duplicates?tier=ai')->status_is(502)->json_like('/error' => qr/could not be reached/);

# the suggestion: shown, never applied; a marked pair refused; bad uids
my $n = scalar @{ $dav->{calls} };
$client->text({ name => 'Ann Other', emails => [ 'ann@example.com', 'nope@example.com' ], tels => ['+1 555 0100'], org => 'Example Ltd', birthday => '1990-04-12', why => 'Card A is fuller.' });
$ann->post_ok('/api/merge/suggest' => \%bearer => json => { a => 'ann2', b => 'ann' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/a' => 'ann2')->json_is('/b' => 'ann')
    ->json_is('/suggestion' => { name => 'Ann Other', nickname => undef, emails => ['ann@example.com'], tels => ['+1 555 0100'], org => 'Example Ltd', birthday => '1990-04-12', why => 'Card A is fuller.' });
like $client->{calls}[-1]{consent}, qr/^contacts:suggest:/; like $client->{calls}[-1]{req}{messages}[0]{content}, qr/^Card A:\nA \| A\. Other/; unlike $client->{calls}[-1]{req}{messages}[0]{content}, qr/secret note/;
is scalar(grep { $_->[0] eq 'PUT' } @{ $dav->{calls} }[ $n .. $#{ $dav->{calls} } ]), 0, 'nothing written';
$ann->post_ok('/api/merge/suggest' => \%bearer => json => { a => 'pat1', b => 'pat2' })->status_is(409)->json_like('/error' => qr/marked Not duplicates/);
$ann->post_ok('/api/merge/suggest' => \%bearer => json => { a => 'ann', b => 'nope' })->status_is(400)->json_like('/error' => qr/^a and b must name two of your contacts/);
$ann->post_ok('/api/merge/suggest' => \%bearer => json => { a => 'ann', b => 'ann' })->status_is(400)->json_like('/error' => qr/name the same contact/);

# a merge and not-duplicates over JSON
$ann->post_ok('/api/merge' => \%bearer => json => { keep => 'will', drop => 'nope' })->status_is(400)->json_like('/error' => qr/^keep and drop must name two/);
$ann->post_ok('/api/merge' => \%bearer => json => { keep => 'will', drop => 'bill' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/dropped' => 'bill')->json_is('/trashed' => Mojo::JSON->true)->json_is('/days' => 30)
    ->json_is('/kept/uid' => 'will')->json_is('/kept/name' => 'William Jones')->json_is('/kept/tels' => [ { value => '+1 816 555 0199', type => 'other', pref => Mojo::JSON->false } ], 'the same number once');
ok !$dav->item('ann@home.test', 'contacts', 'bill.vcf'), 'Bill left the book'; ok $dav->item('ann@home.test', 'trash', 'bill.vcf'), 'and is in the trash';
$ann->post_ok('/api/not-duplicates' => \%bearer => json => { a => 'zoe1', b => 'zoe2' })->status_is(200)->json_is('/a' => 'zoe1')->json_is('/b' => 'zoe2');
like $dav->item('ann@home.test', 'contacts', 'zoe1.vcf')->{vcf}, qr/\r\nX-HEARTH-NOT-DUP:zoe2\r\n/; like $dav->item('ann@home.test', 'contacts', 'zoe2.vcf')->{vcf}, qr/\r\nX-HEARTH-NOT-DUP:zoe1\r\n/, 'both cards remember';
$ann->get_ok('/api/duplicates')->status_is(200)->json_is('/tiers' => { sure => 1, likely => 0, ai => 0 }, 'one pair left');
$ann->post_ok('/api/not-duplicates' => \%bearer => json => { a => 'zoe1' })->status_is(400);

# merge all: three cards sharing an address make three pairs; the third is one card already after two merges; a changed card skipped
$dav->add('ann@home.test', 'contacts', 'trio1.vcf', vcf('VERSION:3.0', 'UID:trio1', 'FN:Pat Trio', 'EMAIL:trio@example.com', 'REV:2022-01-01T00:00:00Z'));
$dav->add('ann@home.test', 'contacts', 'trio2.vcf', vcf('VERSION:3.0', 'UID:trio2', 'FN:P. Trio', 'EMAIL:trio@example.com', 'TEL:+1 555 0177', 'REV:2021-01-01T00:00:00Z'));
$dav->add('ann@home.test', 'contacts', 'trio3.vcf', vcf('VERSION:3.0', 'UID:trio3', 'FN:Patricia Trio', 'EMAIL:trio@example.com', 'ORG:Trio Ltd', 'REV:2020-01-01T00:00:00Z'));
$ann->get_ok('/api/duplicates?tier=sure')->status_is(200)->json_is('/total' => 4, 'ann/ann2 and the trio\'s three');
$ann->post_ok('/api/merge/all' => \%bearer => json => { tier => 'ai' })->status_is(400)->json_like('/error' => qr/never merged in bulk/);
$ann->post_ok('/api/merge/all' => \%bearer => json => { tier => 'likely' })->status_is(200)->json_is('/merged' => 0)->json_is('/skipped' => 0)->json_is('/tier' => 'likely')->json_is('/pairs' => [], 'no likely pair left: nothing done');
$ann->post_ok('/merge/all' => \%origin => form => { tier => 'sure' })->status_is(400, 'the page needs the confirm');
$ann->post_ok('/merge/all' => \%origin => form => { tier => 'sure', confirm => 'yes' })->status_is(302)->header_is(Location => '/merge');
$ann->get_ok('/merge')->status_is(200)->content_like(qr/Merged 3 pairs of the sure tier; skipped 1 pair: Patricia Trio into Pat Trio: one card already \(merged earlier in this run\)\./, 'the pairs in the list\'s order: Patricia into P., P. into Pat, then Patricia into Pat is one card already'); is head($ann), 'Merge & fix (0)';
is_deeply [ $dav->files('ann@home.test', 'contacts') ], [qw(ann.vcf lone.vcf pat1.vcf pat2.vcf trio1.vcf will.vcf zoe1.vcf zoe2.vcf)], 'ann2, trio2 and trio3 folded away';
is_deeply [ $dav->files('ann@home.test', 'trash') ], [qw(ann2.vcf bill.vcf trio2.vcf trio3.vcf)], 'and in the trash';
like $dav->item('ann@home.test', 'contacts', 'trio1.vcf')->{vcf}, qr/\r\nORG:Trio Ltd\r\n/, 'the third card\'s company reached the survivor (merged into trio1 after trio2 had)'; like $dav->item('ann@home.test', 'contacts', 'trio1.vcf')->{vcf}, qr/TEL:\+1 555 0177/;
like $dav->item('ann@home.test', 'contacts', 'ann.vcf')->{vcf}, qr/\r\nNOTE:secret note\r\n/, 'the kept card keeps its note';
# the JSON form of merge all, with a pair whose card changes under it
$dav->add('ann@home.test', 'contacts', 'dup1.vcf', vcf('VERSION:3.0', 'UID:dup1', 'FN:Dana Dup', 'EMAIL:dup@example.com', 'REV:2021-01-01T00:00:00Z'));
$dav->add('ann@home.test', 'contacts', 'dup2.vcf', vcf('VERSION:3.0', 'UID:dup2', 'FN:Dana Dup', 'EMAIL:dup@example.com', 'REV:2020-01-01T00:00:00Z'));
$dav->add('ann@home.test', 'contacts', 'oth1.vcf', vcf('VERSION:3.0', 'UID:oth1', 'FN:Oth One', 'EMAIL:oth@example.com', 'TEL:+1 555 0188', 'REV:2021-01-01T00:00:00Z'));
$dav->add('ann@home.test', 'contacts', 'oth2.vcf', vcf('VERSION:3.0', 'UID:oth2', 'FN:O. One', 'EMAIL:oth@example.com', 'TEL:+1 555 0188', 'REV:2020-01-01T00:00:00Z'));
{
    # a phone writes oth1 while the run is on (right after the first merge ends): the second merge's PUT with If-Match fails, the
    # pair is skipped with its reason, the rest goes on
    no warnings 'redefine';
    my $orig = \&FakeDAV::delete;
    local *FakeDAV::delete = sub ($self, $email, $href, %o) { my $r = $orig->($self, $email, $href, %o); $self->{acct}{'ann@home.test'}{contacts}{items}{'oth1.vcf'}{etag} = '"phone"' if $href =~ m{/contacts/dup2\.vcf$}; return $r };
    $ann->post_ok('/api/merge/all' => \%bearer => json => {})->status_is(200)->json_is('/tier' => 'sure')->json_is('/merged' => 1)->json_is('/skipped' => 1)
        ->json_like('/reasons/0' => qr/^O\. One into Oth One: Oth One was changed somewhere else meanwhile/)->json_is('/pairs/0' => { keep => 'dup1', drop => 'dup2', result => 'merged', why => 'the same name; the same email address, dup@example.com' })->json_is('/pairs/1/result' => 'skipped');
}
ok $dav->item('ann@home.test', 'trash', 'dup2.vcf'); ok $dav->item('ann@home.test', 'contacts', 'oth2.vcf'), 'the skipped pair\'s cards are both still there';

# the page's merge and not-duplicates still work as before (the forms the tiers render)
$ann->post_ok('/merge' => \%origin => form => { keep => 'oth1', drop => 'oth2' })->status_is(302); $ann->get_ok('/merge')->content_like(qr/Merged O\. One into Oth One; O\. One is in the trash\./);
$ann->post_ok('/merge' => \%origin => form => { keep => 'oth1', drop => 'oth1' })->status_is(400);
# withdraw on the page: the notice is back, the AI refused again
$ann->post_ok('/ai/consent' => \%origin => form => { action => 'withdraw' })->status_is(302); ok !exists $db->{rows}{7}, 'the agreement is gone';
$ann->get_ok('/merge')->status_is(200)->content_like(qr/The AI is off for you: nothing more is sent\./)->element_exists('pre.ai-notice')->element_exists_not('#ai-go');
$n = scalar @{ $client->{calls} };
$ann->get_ok('/api/duplicates?tier=ai')->status_is(409); is scalar @{ $client->{calls} }, $n, 'nothing sent after withdrawing';

done_testing;
