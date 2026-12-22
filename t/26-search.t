# The search: the sources (notes through a fake database handle, files in a temp
# folder, calendar and contacts through canned Radicale answers), the page
# (Hearth::Search::App under Test::Mojo with fake sources) and the CLI module.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic);
use Hearth::Search::Sources;
use Hearth::Search::AI;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
require Hearth::Search::App;
require Hearth::Search;
require Hearth::CLI;
require Mojo::JSON;

my $d = tempdir(CLEANUP => 1);
my $ann = { account_id => 1, email => 'ann@home.test', display_name => 'Ann', roles => 'user', status => 'active' };

# ---- notes: the SQL and the shape of a hit
{
    package FakeDbh;
    sub new { bless { rows => [], sql => [] }, shift }
    sub selectall_arrayref ($self, $sql, $attr, @bind) { push @{ $self->{sql} }, [ $sql, @bind ]; return [ map { { %$_ } } @{ $self->{rows} } ] }
}
my $dbh = FakeDbh->new;
$dbh->{rows} = [ { note_id => 7, title => 'Shopping', body => "milk\nbutter", snippet => 'milk <b>butter</b>', rank => 0.5, updated_at => '2026-12-09 10:11:12+00' },
                 { note_id => 8, title => '', body => "Butter prices\nrising", snippet => 'Butter prices rising', rank => 0.1, updated_at => '2026-12-08 00:00:00+00' } ];
my $src = Hearth::Search::Sources->new(dbh => $dbh, urls => { notes => 'https://notes.home.test' });
is_deeply [ $src->kinds ], ['notes'], 'only notes here';
my $r = $src->notes($ann, 'butter');
is $r->{total}, 2; ok !$r->{more}; ok !$r->{error};
is_deeply $r->{hits}[0], { kind => 'note', title => 'Shopping', snippet => 'milk <b>butter</b>', snippet_html => 1, when => '2026-12-09 10:11', url => 'https://notes.home.test/n/7' }, 'a hit with a highlighted snippet';
is $r->{hits}[1]{title}, 'Butter prices', 'the first line stands in for a missing title'; is $r->{hits}[1]{snippet_html}, 0, 'no highlight: the body start, plain';
like $dbh->{sql}[0][0], qr/FROM notes\.notes\s+WHERE account_id = \? AND deleted_at IS NULL AND \(search @@ websearch_to_tsquery\('simple', \?\) OR title ILIKE \?\)/, 'scoped to the account, trash left out';
like $dbh->{sql}[0][0], qr/ts_headline\('simple', replace\(replace\(replace\(left\(body, 20000\), '&', '&amp;'\), '<', '&lt;'\), '>', '&gt;'\)/, 'the body is escaped before the <b> markers go in: a note cannot put HTML on the search page';
is $dbh->{sql}[0][3], 1, 'the account id is bound'; is $dbh->{sql}[0][5], '%butter%', 'the title pattern'; is $dbh->{sql}[0][7], 21, 'one more than the limit, to know there are more';
$dbh->{rows} = [ map { { note_id => $_, title => "n$_", body => '', snippet => '', rank => 0, updated_at => '2026-12-09 00:00:00+00' } } 1 .. 25 ];
$r = Hearth::Search::Sources->new(dbh => $dbh)->notes($ann, 'n');
is scalar @{ $r->{hits} }, 20, 'cut to the limit'; is $r->{total}, 25; ok $r->{more}, 'and says there are more'; ok !defined $r->{hits}[0]{url}, 'no notes app known: no link';

# ---- files: names under the account's folder
make_path("$d/drive/1/Photos/2026", "$d/drive/1/Docs", "$d/drive/2");
spew_atomic("$d/drive/1/Photos/2026/holiday.jpg", 'x' x 2048); spew_atomic("$d/drive/1/Docs/Holiday plans.txt", 'y'); spew_atomic("$d/drive/1/budget.ods", 'z'); spew_atomic("$d/drive/1/.hidden-holiday", 'h');
spew_atomic("$d/drive/2/holiday-of-bob.txt", 'b'); symlink "$d/drive/2", "$d/drive/1/link";
$src = Hearth::Search::Sources->new(drive_root => "$d/drive", urls => { drive => 'https://drive.home.test' });
is_deeply [ $src->kinds ], ['files'];
$r = $src->files($ann, 'holiday');
is $r->{total}, 2, "ann's two holiday files, not bob's, not the dot file, not through the symlink";
is_deeply [ sort map { $_->{title} } @{ $r->{hits} } ], [ 'Holiday plans.txt', 'holiday.jpg' ], 'case-insensitive';
my ($h) = grep { $_->{title} eq 'holiday.jpg' } @{ $r->{hits} };
is $h->{kind}, 'file'; is $h->{snippet}, 'in Photos/2026'; is $h->{size}, 2048; is $h->{url}, 'https://drive.home.test/d/Photos/2026/holiday.jpg', 'a download link'; like $h->{when}, qr/^\d{4}-\d\d-\d\d \d\d:\d\d$/;
$r = $src->files($ann, 'photos 2026');
is $r->{total}, 2, 'every word must appear somewhere in the path'; is_deeply [ sort map { $_->{kind} } @{ $r->{hits} } ], [ 'file', 'folder' ], 'folders are hits too';
my ($f) = grep { $_->{kind} eq 'folder' } @{ $r->{hits} }; is $f->{url}, 'https://drive.home.test/f/Photos/2026', 'a folder link'; ok !defined $f->{size};
is $src->files($ann, 'nothing-like-this')->{total}, 0; is $src->files($ann, '  ')->{total}, 0, 'no words, no hits';
is $src->files({ account_id => 9 }, 'holiday')->{total}, 0, 'no folder yet: nothing';
ok !$r->{truncated}, 'a small folder is searched to the end';

# ---- calendar and contacts: canned Radicale answers
my (@dav, %answer);
my $http = sub ($method, $url, $headers, $body) { push @dav, { method => $method, url => $url, user => $headers->{'X-Remote-User'}, body => $body }; my $a = $answer{"$method $url"} // $answer{$method} // { status => 404, content => '' }; return $a };
my $ms = sub (@resp) { return { status => 207, content => '<?xml version="1.0"?><D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:CR="urn:ietf:params:xml:ns:carddav">' . join('', @resp) . '</D:multistatus>' } };
$answer{PROPFIND} = $ms->(
    '<D:response><D:href>/ann%40home.test/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/><D:principal/></D:resourcetype></D:prop></D:propstat></D:response>',
    '<D:response><D:href>/ann%40home.test/home/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/><C:calendar/></D:resourcetype><D:displayname>Home</D:displayname></D:prop></D:propstat></D:response>',
    '<D:response><D:href>/ann%40home.test/book/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/><CR:addressbook/></D:resourcetype><D:displayname>People</D:displayname></D:prop></D:propstat></D:response>');
my $event = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:e1\r\nDTSTART;TZID=America/Chicago:20261224T180000\r\nSUMMARY:Christmas dinner\\, with\r\n  everyone\r\nLOCATION:Mom's\r\nDESCRIPTION:Bring the\\npie\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
$answer{'REPORT http://radicale.test/ann%40home.test/home/'} = $ms->("<D:response><D:href>/ann%40home.test/home/e1.ics</D:href><D:propstat><D:prop><C:calendar-data>$event</C:calendar-data></D:prop></D:propstat></D:response>");
my $card = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Mom\r\nEMAIL;TYPE=HOME:mom\@example.org\r\nEMAIL:mom2\@example.org\r\nTEL:+1 555 0100\r\nORG:Family\r\nEND:VCARD\r\n";
$answer{'REPORT http://radicale.test/ann%40home.test/book/'} = $ms->("<D:response><D:href>/ann%40home.test/book/c1.vcf</D:href><D:propstat><D:prop><CR:address-data>$card</CR:address-data></D:prop></D:propstat></D:response>");
$src = Hearth::Search::Sources->new(radicale => 'http://radicale.test', http => $http, urls => { calendar => 'https://calendar.home.test' });
is_deeply [ $src->kinds ], [ 'calendar', 'contacts' ];
is_deeply [ $src->collections('ann@home.test') ], [ { href => '/ann%40home.test/home/', kind => 'calendar', name => 'Home' }, { href => '/ann%40home.test/book/', kind => 'addressbook', name => 'People' } ], 'the collections, the principal itself left out';
is $dav[0]{method}, 'PROPFIND'; is $dav[0]{url}, 'http://radicale.test/ann%40home.test/'; is $dav[0]{user}, 'ann@home.test', 'asked as the person';
@dav = ();
$r = $src->calendar($ann, 'dinner & more');
is $r->{total}, 1, 'one event (three reports, one href)'; ok !$r->{error};
is_deeply $r->{hits}[0], { kind => 'event', title => 'Christmas dinner, with everyone', snippet => "Mom's - Bring the pie", calendar => 'Home', when => '2026-12-24 18:00', url => 'https://calendar.home.test/ann%40home.test/home/e1.ics' }, 'the event, unfolded and unescaped';
is scalar(grep { $_->{method} eq 'REPORT' } @dav), 3, 'summary, description, location'; like $dav[1]{body}, qr/<C:prop-filter name="SUMMARY"><C:text-match collation="i;unicode-casemap">dinner &amp; more<\/C:text-match>/, 'the words, escaped for XML';
@dav = ();
$r = $src->contacts($ann, 'mom');
is $r->{total}, 1; is_deeply $r->{hits}[0], { kind => 'contact', title => 'Mom', snippet => 'mom@example.org - mom2@example.org - +1 555 0100 - Family', book => 'People', when => '', url => 'https://calendar.home.test/ann%40home.test/book/c1.vcf' }, 'the contact with every email and phone';
is scalar(grep { $_->{method} eq 'REPORT' } @dav), 5, 'name, email, org, tel, nickname';
# with the contacts app on, a card that has a UID is linked to its page there; one without (this card) stays the calendar site's
my $with = Hearth::Search::Sources->new(radicale => 'http://radicale.test', http => $http, urls => { calendar => 'https://calendar.home.test', contacts => 'https://contacts.home.test' });
is $with->contacts($ann, 'mom')->{hits}[0]{url}, 'https://calendar.home.test/ann%40home.test/book/c1.vcf', 'no UID: the card itself';
$answer{'REPORT http://radicale.test/ann%40home.test/book/'} = $ms->("<D:response><D:href>/ann%40home.test/book/c1.vcf</D:href><D:propstat><D:prop><CR:address-data>" . ($card =~ s/FN:Mom/UID:c 1\r\nFN:Mom/r) . "</CR:address-data></D:prop></D:propstat></D:response>");
is $with->contacts($ann, 'mom')->{hits}[0]{url}, 'https://contacts.home.test/c/c%201', 'with a UID: the contacts app\'s card, the UID escaped';
is $src->contacts($ann, 'mom')->{hits}[0]{url}, 'https://calendar.home.test/ann%40home.test/book/c1.vcf', 'without the contacts app: as before';
$answer{PROPFIND} = { status => 500, content => 'boom' };
$r = $src->all($ann, 'x');
like $r->{calendar}{error}, qr/calendar server answered 500/, 'a failing source reports, the rest goes on'; like $r->{contacts}{error}, qr/answered 500/;
is_deeply $r->{calendar}{hits}, [];
# all: every source asked for, each on its own
$answer{PROPFIND} = $ms->('<D:response><D:href>/ann%40home.test/home/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/><C:calendar/></D:resourcetype><D:displayname>Home</D:displayname></D:prop></D:propstat></D:response>');
$src = Hearth::Search::Sources->new(dbh => $dbh, drive_root => "$d/drive", radicale => 'http://radicale.test', http => $http);
is_deeply [ sort keys %{ $src->all($ann, 'holiday') } ], [ 'calendar', 'contacts', 'files', 'notes' ], 'all four';
is_deeply [ sort keys %{ $src->all($ann, 'holiday', 'files', 'notes', 'nope') } ], [ 'files', 'notes' ], 'only the ones asked for, unknown kinds ignored';

# ---- the page
{
    package FakeIdentity;
    sub new { bless { sessions => { ('a' x 48) => $ann }, touched => {} }, shift }
    sub session ($self, $id) { my $a = $self->{sessions}{$id} or return undef; return { session_id => $id, %$a, expires_at => '2027-01-01' } }
    sub touch_session ($self, $id) { $self->{touched}{$id}++; 1 }
    sub find ($self, $email) { return lc $email eq 'ann@home.test' ? $ann : undef }
    sub count_sessions ($self) { die "db gone\n" if $self->{dead}; return 1 }
    package FakeSources;
    sub new ($class, %o) { bless { asked => [], %o }, $class }
    sub kinds ($self) { return @{ $self->{kinds} // [qw(notes files)] } }
    sub has ($self, $k) { return scalar grep { $_ eq $k } $self->kinds }
    sub all ($self, $acct, $q, @kinds) { push @{ $self->{asked} }, [ $acct->{email}, $q, [@kinds] ];
        return { map { $_ => $self->{answers}{$_} // { hits => [], total => 0, error => undef } } grep { $self->has($_) } (@kinds ? @kinds : $self->kinds) } }
}
my $ids = FakeIdentity->new;
my $fake = FakeSources->new(answers => {
    notes => { hits => [ { kind => 'note', title => 'Shopping', snippet => 'milk <b>butter</b>', snippet_html => 1, when => '2026-12-09 10:11', url => 'https://notes.home.test/n/7' } ], total => 1, error => undef },
    files => { hits => [ { kind => 'file', title => 'butter.jpg', snippet => 'in Photos', size => 2048, when => '2026-12-01 09:00', url => 'https://drive.home.test/d/Photos/butter.jpg' },
                         { kind => 'folder', title => 'Butter', snippet => 'in the top folder', when => '2026-11-01 09:00', url => 'https://drive.home.test/f/Butter' } ], total => 22, more => 1, error => undef } });
sub fresh (%o) {
    my $t = Test::Mojo->new('Hearth::Search::App');
    $t->app->hearth({ base_domain => 'home.test', features => { search => {}, login => {} } });
    $t->app->identity($ids); $t->app->sources('https', $o{sources} // $fake);
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->cookie(join '; ', grep { length } ($tx->req->headers->cookie // ''), 'hearth_session=' . $o{as}) if $o{as}; $tx->req->headers->header(Host => 'search.home.test') });
    return $t;
}
my $t = fresh();
$t->get_ok('/healthz')->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/hearthd' => $Hearth::VERSION)->json_is('/sources' => [qw(notes files)]);
$ids->{dead} = 1; $t->get_ok('/healthz')->status_is(503); $ids->{dead} = 0;
$t->get_ok('/?q=butter')->status_is(302)->header_like(Location => qr{^http://login\.home\.test/login\?next=http%3A%2F%2Fsearch\.home\.test%2F%3Fq%3Dbutter$}, 'a stranger goes to sign in and comes back with the question');
$t->get_ok('/api/search?q=x')->status_is(401)->json_is('/error' => 'not signed in');
my $a = fresh(as => 'a' x 48);
$a->get_ok('/')->status_is(200)->text_like('title' => qr/^Search .{1,2} home\.test$/)->content_like(qr/in one box: notes, files\./)->element_exists('input[name=q][autofocus]')->element_count_is('input[name=in]', 2)->element_count_is('input[name=in][checked]', 2);
is_deeply $fake->{asked}, [], 'no question, nothing asked';
$a->get_ok('/?q=+butter++now+')->status_is(200)->text_like('title' => qr/^butter now .{1,2} home\.test$/)->content_like(qr/23 results for "butter now"/)
    ->content_like(qr{<h2>Notes <small>1</small></h2>})->content_like(qr{<h2>Files <small>22, the newest 2 shown</small></h2>})
    ->element_exists('ul.hits li .t a[href="https://notes.home.test/n/7"]')->content_like(qr{<div class="s">milk <b>butter</b></div>}, 'a highlighted snippet is HTML')
    ->content_like(qr{<small>\(folder\)</small>})->content_like(qr{2026-12-01 09:00 .* 2 KB});
is_deeply $fake->{asked}[-1], [ 'ann@home.test', 'butter now', [qw(notes files)] ], 'the question, trimmed, every source';
$a->get_ok('/?q=butter&in=files&in=nope')->status_is(200)->element_count_is('input[name=in][checked]', 1)->content_unlike(qr/<h2>Notes/);
is_deeply $fake->{asked}[-1][2], ['files'], 'only the source asked for';
my $broken = FakeSources->new(kinds => [qw(notes calendar)], answers => { calendar => { hits => [], total => 0, error => 'the calendar server answered 500' } });
my $b = fresh(as => 'a' x 48, sources => $broken);
$b->get_ok('/?q=x')->status_is(200)->text_like('p.err' => qr/Could not ask: the calendar server answered 500/)->content_like(qr/<h2>Notes <small>0<\/small><\/h2>\s*<p class="none">Nothing\./);
my $none = fresh(as => 'a' x 48, sources => FakeSources->new(kinds => []));
$none->get_ok('/?q=x')->status_is(200)->content_like(qr/Nothing to search here yet/);
$a->get_ok('/api/search?q=butter')->status_is(200)->json_is('/q' => 'butter')->json_is('/sources' => [qw(notes files)])->json_is('/results/notes/total' => 1)->json_is('/results/files/hits/1/kind' => 'folder');
$a->get_ok('/api/search')->status_is(400)->json_is('/error' => 'q is required');
my $t2 = fresh(); $t2->get_ok('/api/search?q=x' => { Authorization => 'Bearer ' . ('a' x 48) })->status_is(200, 'a bearer token works for the API');
ok $ids->{touched}{ 'a' x 48 }, 'sessions are touched';
my $long = fresh(as => 'a' x 48); $long->get_ok('/?q=' . ('x' x 300))->status_is(200); is length $fake->{asked}[-1][1], 200, 'a question is at most 200 characters';


# ---- Ask mode: a fake AI client and store; consent first, the gate chooses, the answer cites
{
    package FakeClient;
    sub new ($class, %o) { bless { configured => 1, reqs => [], opts => [], %o }, $class }
    sub configured ($self) { $self->{configured} }
    sub messages ($self, $req, %o) {
        push @{ $self->{reqs} }, $req; push @{ $self->{opts} }, {%o};
        die "the AI service is unreachable\n" if $self->{die};
        my $gate = $req->{model} eq 'claude-haiku-5-5';
        my $text = $gate ? $self->{gate} : $self->{answer};
        return { status => ($gate ? ($self->{gate_status} // 200) : ($self->{answer_status} // 200)), json => { content => [ { type => 'text', text => $text } ] }, body => '', headers => {} };
    }
    package FakeStore;
    sub new { bless { tag => {}, used => {} }, shift }
    sub consented ($self, $id, $tag) { return (($self->{tag}{$id} // '') eq $tag) ? 1 : 0 }
    sub agree ($self, $id, $tag) { $self->{tag}{$id} = $tag; 1 }
    sub withdraw ($self, $id) { delete $self->{tag}{$id}; 1 }
    sub take ($self, $id, $cap) { return 0 if ($self->{used}{$id} // 0) >= $cap; $self->{used}{$id}++; 1 }
}
my $tag = Hearth::Search::AI::consent_tag();
like $tag, qr/^search:[0-9a-f]{64}$/, 'the consent tag is the sha256 of the notice, in the characters the service allows'; is length($tag) <= 120, 1;
is Hearth::Search::AI::notice_sha256(), substr($tag, 7), 'the page and the tag agree'; like Hearth::Search::AI::notice_text(), qr/sends your data to an AI service/, 'the notice says what happens';
my $fclient = FakeClient->new(
    gate   => 'Sure: {"on_topic": true, "sources": ["notes", "mail", "files"], "queries": ["butter", "<b>milk</b>"]}',
    answer => '```json{"answer": "Your shopping note <script>x()</script> lists butter, see [it](https://evil.example/x).", "cited": [1, 99, 1, "x"]}```');
my $fstore = FakeStore->new;
sub ai_for (%o) { return Hearth::Search::AI->new(client => $o{client} // $fclient, store => $o{store} // $fstore, config => { enabled => 1, per_account_per_day => 2, %{ $o{config} // {} } }) }
sub asking (%o) {
    my $t = fresh(as => 'a' x 48);
    $t->app->ai($o{ai} // ai_for(%o));
    return $t;
}
# without the config: no Ask box, ?ask=1 changes nothing
$a->get_ok('/?q=butter&ask=1')->status_is(200)->element_count_is('input[name=ask]', 0)->content_unlike(qr/<div class="ask-box/);
# enabled, not consented: the notice and an Agree button, nothing sent
my $k = asking();
$k->get_ok('/')->element_count_is('input[name=ask]', 1)->content_unlike(qr/<div class="ask-box/, 'no question, no notice');
$k->get_ok('/?q=butter&ask=1')->status_is(200)->element_exists('.ask-consent form[action="/ai/consent"] input[name=notice_sha256]')->content_like(qr/sends your data to an AI service/)->content_like(qr/Nothing has been sent/)->content_like(qr/23 results/, 'the normal search is shown');
is scalar @{ $fclient->{reqs} }, 0, 'nothing is sent before the person agrees';
# a stale notice is refused; agreeing records the tag and goes back to the question
$k->post_ok('/ai/consent' => { Origin => 'http://search.home.test' } => form => { granted => 1, notice_sha256 => 'a' x 64, q => 'butter' })->status_is(302)->header_like(Location => qr{ai_notice=stale});
ok !$fstore->consented(1, $tag), 'not recorded';
$k->post_ok('/ai/consent' => { Origin => 'https://evil.test' } => form => { granted => 1, notice_sha256 => Hearth::Search::AI::notice_sha256() })->status_is(403, 'a post from elsewhere is refused');
$k->post_ok('/ai/consent' => { Origin => 'http://search.home.test' } => form => { granted => 1, notice_sha256 => Hearth::Search::AI::notice_sha256(), q => 'butter & milk' })->status_is(302)->header_is(Location => '/?q=butter%20%26%20milk&ask=1');
ok $fstore->consented(1, $tag), 'agreement recorded for the account';
# agreed: gate -> live sources -> answer, shown above the results with the cited source linked
$k->get_ok('/?q=where+is+my+butter&ask=1')->status_is(200)->element_exists('.ask-answer .answer')
    ->text_like('.ask-answer .answer' => qr/^Your shopping note x\(\) lists butter, see it\.$/)
    ->element_exists('.ask-answer ol.sources li a[href="https://notes.home.test/n/7"]')->element_count_is('.ask-answer ol.sources li', 1, 'an unknown or repeated number is dropped')
    ->content_unlike(qr/<script>x|evil\.example/)->content_like(qr/Searched for: butter, milk in notes, files/)->content_like(qr/Withdraw my agreement/);
is_deeply [ map { $_->{model} } @{ $fclient->{reqs} } ], [ 'claude-haiku-5-5', 'claude-opus-5-5' ], 'the gate model, then the answer model';
is_deeply $fclient->{opts}[0]{client}, 'search'; is $fclient->{opts}[0]{consent}, $tag, 'every call carries the consent tag'; like $fclient->{opts}[0]{account}, qr/^search:[0-9a-f]{24}$/, 'an opaque account key, no address';
unlike Mojo::JSON::encode_json($fclient->{reqs}), qr/ann\@home\.test/, 'the address is not sent';
like $fclient->{reqs}[1]{messages}[0]{content}, qr/\[1\] notes \| Shopping \| 2026-12-09 10:11 \| milk butter\n\[2\] files \| butter\.jpg/, 'the results sent are numbered and tag-free';
unlike $fclient->{reqs}[1]{messages}[0]{content}, qr/https:\/\/|<b>/, 'no links and no markup go to the model';
is_deeply $fake->{asked}[-1], [ 'ann@home.test', 'milk', [qw(notes files)] ], 'the gate\'s queries ran on the live sources, the mail source it invented was dropped';
is $fclient->{reqs}[0]{system}[0]{cache_control}{type}, 'ephemeral', 'the fixed instructions are cacheable';
is Hearth::Search::AI::canonical({ b => 1, a => [ { d => 1, c => 2 } ] }), '{"a":[{"c":2,"d":1}],"b":1}', 'canonical JSON';
# the cap: two a day (the first Ask above was the first; this is the second; the third is refused)
$k->get_ok('/?q=butter&ask=1')->status_is(200)->element_exists('.ask-answer');
my $before = @{ $fclient->{reqs} };
$k->get_ok('/?q=butter&ask=1')->status_is(200)->element_exists('.ask-capped')->content_like(qr/used today's 2 Ask questions/)->content_like(qr/23 results/, 'search still works');
is scalar @{ $fclient->{reqs} }, $before, 'a refused question sends nothing';
# off topic, a failing service, the service's own limit, not configured
my $off = FakeClient->new(gate => '{"on_topic": false, "sources": [], "queries": []}', answer => '');
asking(client => $off, store => FakeStore->new)->tap(sub ($t) { $t->app->ai->store->agree(1, $tag) })->get_ok('/?q=capital+of+france&ask=1')->status_is(200)->element_exists('.ask-off')->content_like(qr/Ask answers questions about your own/);
is scalar @{ $off->{reqs} }, 1, 'an off-topic question costs the gate call only';
my $dead = FakeClient->new(die => 1); my $ds = FakeStore->new; $ds->agree(1, $tag);
asking(client => $dead, store => $ds)->get_ok('/?q=butter&ask=1')->status_is(200)->element_exists('.ask-error')->content_like(qr/Ask could not answer just now: the AI service is unreachable/)->content_like(qr/23 results/);
my $lim = FakeClient->new(gate_status => 429, gate => '{}'); my $ls = FakeStore->new; $ls->agree(1, $tag);
asking(client => $lim, store => $ls)->get_ok('/?q=butter&ask=1')->element_exists('.ask-busy');
my $nc = FakeClient->new(configured => 0);
my $ncs = FakeStore->new; $ncs->agree(1, $tag);
asking(client => $nc, store => $ncs)->get_ok('/?q=butter&ask=1')->status_is(200)->element_exists('.ask-off')->content_like(qr/no AI service is set up/)->content_like(qr/23 results/);
is scalar @{ $nc->{reqs} }, 0;
# withdrawing
$k->post_ok('/ai/consent' => { Origin => 'http://search.home.test' } => form => { granted => 0 })->status_is(302);
ok !$fstore->consented(1, $tag), 'withdrawn';
# the answer model's text is only ever text
is Hearth::Search::AI::clean_text("a <i>b</i>\x00 c\n\n d https://x.test/y"), 'a b c d', 'markup, control characters and links are gone';
like Hearth::Search::AI::clean_text('x' x 5000), qr/^x{1197}\.\.\.$/, 'cut to length';
# the store's SQL
{
    package SqlDbh; sub new { bless { sql => [], ret => [] }, shift }
    sub selectrow_array ($s, $sql, $a, @b) { push @{ $s->{sql} }, [ $sql, @b ]; return @{ shift @{ $s->{ret} } // [] } }
    sub do ($s, $sql, $a, @b) { push @{ $s->{sql} }, [ $sql, @b ]; 1 }
}
my $sd = SqlDbh->new; my $st = Hearth::Search::AI::Store->new(dbh => $sd);
$sd->{ret} = [ [$tag], ['search:old'] ]; is $st->consented(5, $tag), 1; is $st->consented(5, $tag), 0, 'an older notice is not consent';
$st->agree(5, $tag); like $sd->{sql}[-1][0], qr/INSERT INTO search\.ai_consent .* ON CONFLICT \(account_id\) DO UPDATE/;
$sd->{ret} = [ [1], [] ]; is $st->take(5, 3), 1; is $st->take(5, 3), 0, 'the cap holds (no row returned)'; like $sd->{sql}[-1][0], qr/WHERE search\.ai_usage\.asks < \?/; is $st->take(5, 0), 0, 'a cap of 0 refuses';

# ---- the CLI-side module
mkdir "$d/secrets"; chmod 0700, "$d/secrets"; spew_atomic("$d/secrets/db.password", "pw\n", 0600); $ENV{HEARTH_SECRETS_DIR} = "$d/secrets";
my (%health);
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; return (0, '', '') };
my $httpd = sub ($url) { return $health{res} // { success => 0, status => 599, reason => 'Internal Exception', content => 'Connection refused' } };
require Hearth::Config;
spew_atomic("$d/hearth.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { search: { enabled: true }, drive: { enabled: true }, calendar: { enabled: true } }\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
{ package ProbeDbh; sub new { bless {}, shift } sub selectrow_array ($self, @a) { return (1) } }
sub mod (%o) { my $m = Hearth::Search->new(cli => $cli, name => 'search', config => $cfg, fcfg => { enabled => 1, %{ $o{fcfg} // {} } }, runner => $runner, http => $httpd, sources => $o{sources}, connect => sub { ProbeDbh->new }); $m->{wait_tries} = 1; $m->{identity} = $ids; return $m }
sub run_verb ($m, @argv) { my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; $m->{cli}{out} = \*STDOUT; return ($rc, $out, $x) }
my $m = mod(sources => $fake);
is_deeply [ $m->http_sites ], [ { name => 'search', host => 'search', proxy => 'http://127.0.0.1:8084', metrics => 'http://127.0.0.1:8084', auth => 1 } ], 'the site, behind the login (and where /metrics goes)';
is_deeply [ $m->service_groups ], ['www-data'], 'reads the drive folders'; is $m->service_user, 'hearth-search'; is $m->unit, 'hearth-search.service';
is_deeply [ $m->sources_here ], [qw(notes files calendar contacts)], 'what is here to ask (the notes table, drive, calendar)';
is_deeply $m->check->{notes}, [], 'something to search: no note';
$health{res} = { success => 1, status => 200, reason => 'OK', content => qq({"ok":true,"hearthd":"$Hearth::VERSION","db":"ok"}) };
is $m->status_text, 'answering on 127.0.0.1:8084; asks notes, files, calendar, contacts', 'status text names the sources';
is_deeply [ $m->data ], [ { what => 'the Ask consents and daily counts (schema search)', db => 1 } ], 'the consents are the database\'s';
my ($rc, $out, $x) = run_verb($m, 'probe', 'ann@home.test', 'butter', 'now'); is $rc, 0, 'probe ok' or diag $x;
like $out, qr/^SOURCE\s+ANSWERS\s+ERROR\nnotes\s+1\nfiles\s+22\n$/, 'counts, never the hits'; unlike $out, qr/Shopping|butter\.jpg/;
is_deeply $fake->{asked}[-1], [ 'ann@home.test', 'butter now', [] ], 'every source';
($rc, $out, $x) = run_verb(mod(sources => $broken), 'probe', 'ann@home.test', 'x'); is $rc, 1, 'a failing source: exit 1'; like $out, qr/calendar\s+FAILED\s+the calendar server answered 500/;
($rc, $out, $x) = run_verb($m, 'probe', 'nobody@home.test', 'x'); like $x, qr/no account nobody/;
($rc, $out, $x) = run_verb($m, 'probe', 'ann@home.test'); like $x, qr/^usage: hearth search probe/;
spew_atomic("$d/hearth.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { search: { enabled: true } }\n");
{ package NoNotesDbh; sub new { bless {}, shift } sub selectrow_array ($self, @a) { return (0) } }
my $bare = Hearth::Search->new(cli => $cli, name => 'search', config => Hearth::Config->new(conf_path => "$d/hearth.conf"), fcfg => { enabled => 1 }, runner => $runner, http => $httpd, connect => sub { NoNotesDbh->new });
is_deeply [ $bare->sources_here ], [], 'nothing enabled: nothing to ask'; like join("\n", @{ $bare->check->{notes} }), qr/nothing to search here yet/, 'and check says so';

done_testing;
