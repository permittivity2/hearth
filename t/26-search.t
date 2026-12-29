# The search: the sources (notes through a fake database handle, files through a canned drive
# daemon, calendar and contacts through canned Radicale answers), the page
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
use Time::Local ();
use Hearth::Mail::Client;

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
is_deeply $r->{hits}[0], { kind => 'note', id => 7, title => 'Shopping', snippet => 'milk <b>butter</b>', snippet_html => 1, when => '2026-12-09 10:11', url => 'https://notes.home.test/n/7' }, 'a hit with a highlighted snippet';
is $r->{hits}[1]{title}, 'Butter prices', 'the first line stands in for a missing title'; is $r->{hits}[1]{snippet_html}, 0, 'no highlight: the body start, plain';
like $dbh->{sql}[0][0], qr/FROM notes\.notes\s+WHERE account_id = \? AND deleted_at IS NULL AND \(search @@ websearch_to_tsquery\('simple', \?\) OR title ILIKE \?\)/, 'scoped to the account, trash left out';
like $dbh->{sql}[0][0], qr/ts_headline\('simple', replace\(replace\(replace\(left\(body, 20000\), '&', '&amp;'\), '<', '&lt;'\), '>', '&gt;'\)/, 'the body is escaped before the <b> markers go in: a note cannot put HTML on the search page';
is $dbh->{sql}[0][3], 1, 'the account id is bound'; is $dbh->{sql}[0][5], '%butter%', 'the title pattern'; is $dbh->{sql}[0][7], 21, 'one more than the limit, to know there are more';
$dbh->{rows} = [ map { { note_id => $_, title => "n$_", body => '', snippet => '', rank => 0, updated_at => '2026-12-09 00:00:00+00' } } 1 .. 25 ];
$r = Hearth::Search::Sources->new(dbh => $dbh)->notes($ann, 'n');
is scalar @{ $r->{hits} }, 20, 'cut to the limit'; is $r->{total}, 25; ok $r->{more}, 'and says there are more'; ok !defined $r->{hits}[0]{url}, 'no notes app known: no link';

# ---- files: the drive daemon's rows, asked as the person (a canned /api/find here; the daemon itself is t/25-drive.t's)
my %drive_hits = (holiday => [ { id => 57, name => 'holiday.jpg', rel => 'Photos/2026/holiday.jpg', is_dir => 0, size => 2048, mtime => 1_765_000_000 }, { name => 'Holiday plans.txt', rel => 'Docs/Holiday plans.txt', is_dir => 0, size => 1, mtime => 1_765_100_000 } ],
                  'photos 2026' => [ { name => '2026', rel => 'Photos/2026', is_dir => 1, size => undef, mtime => 1_765_000_000 }, { name => 'holiday.jpg', rel => 'Photos/2026/holiday.jpg', is_dir => 0, size => 2048, mtime => 1_765_000_000 } ]);
my @drive_asked;
my $drive_http = sub ($method, $url, $headers, $body) {
    push @drive_asked, $url;
    return { status => 404, content => '' } unless $url =~ m{/api/find\?q=([^&]*)};
    my $q = Mojo::Util::url_unescape($1); utf8::decode($q);
    my $hits = $drive_hits{$q} // [];
    return { status => 200, content => Mojo::JSON::encode_json({ total => scalar @$hits, more => 0, truncated => 0, indexed => 1, hits => $hits }) };
};
my $drive_token = sub ($a) { return ('onetoken', sub { }) };
$src = Hearth::Search::Sources->new(drive_url => 'http://127.0.0.1:8083', http => $drive_http, token => $drive_token, urls => { drive => 'https://drive.home.test' });
is_deeply [ $src->kinds ], ['files'];
my $acct0 = { %$ann, session_id => 's' x 48 };
$r = $src->files($acct0, 'holiday');
is $r->{total}, 2, "ann's two holiday files, as the daemon answered them";
is_deeply [ sort map { $_->{title} } @{ $r->{hits} } ], [ 'Holiday plans.txt', 'holiday.jpg' ];
my ($h) = grep { $_->{title} eq 'holiday.jpg' } @{ $r->{hits} };
is $h->{kind}, 'file'; is $h->{snippet}, 'in Photos/2026'; is $h->{size}, 2048; is $h->{url}, 'https://drive.home.test/d/57', 'a download link, by the row\'s id (no name in it)'; like $h->{when}, qr/^\d{4}-\d\d-\d\d \d\d:\d\d$/;
$r = $src->files($acct0, 'photos 2026');
is $r->{total}, 2; is_deeply [ sort map { $_->{kind} } @{ $r->{hits} } ], [ 'file', 'folder' ], 'folders are hits too';
my ($f) = grep { $_->{kind} eq 'folder' } @{ $r->{hits} }; is $f->{url}, 'https://drive.home.test/f/Photos/2026', 'a folder link (a hit without an id: by its path)'; ok !defined $f->{size};
is $src->files($acct0, 'nothing-like-this')->{total}, 0; is $src->files($acct0, '  ')->{total}, 0, 'no words, no hits (and the daemon not asked)';
ok !$r->{truncated};
is_deeply [ Hearth::Search::Sources->new(urls => { drive => 'https://drive.home.test' })->kinds ], [], 'no drive daemon address: no files source (nothing is walked here any more)';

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
is_deeply $r->{hits}[0], { kind => 'event', title => 'Christmas dinner, with everyone', snippet => "Mom's - Bring the pie", calendar => 'Home', when => '2026-12-24 18:00', url => 'https://calendar.home.test/ann%40home.test/home/e1.ics',
                          id => 'e1', uid => 'e1', calendar_id => 'home', file => 'e1.ics' }, 'the event, unfolded and unescaped, with the handles calendar-event takes (calendar_id, file) and its uid';
is scalar(grep { $_->{method} eq 'REPORT' } @dav), 3, 'summary, description, location'; like $dav[1]{body}, qr/<C:prop-filter name="SUMMARY"><C:text-match collation="i;unicode-casemap">dinner &amp; more<\/C:text-match>/, 'the words, escaped for XML';
@dav = ();
$r = $src->contacts($ann, 'mom');
is $r->{total}, 1; is_deeply $r->{hits}[0], { kind => 'contact', title => 'Mom', snippet => 'mom@example.org - mom2@example.org - +1 555 0100 - Family', book => 'People', when => '', url => 'https://calendar.home.test/ann%40home.test/book/c1.vcf',
                                             id => undef, uid => undef, book_id => 'book' }, 'the contact with every email and phone (no UID on the card: no id)';
is scalar(grep { $_->{method} eq 'REPORT' } @dav), 5, 'name, email, org, tel, nickname';
# with the contacts app on, a card that has a UID is linked to its page there; one without (this card) stays the calendar site's
my $with = Hearth::Search::Sources->new(radicale => 'http://radicale.test', http => $http, urls => { calendar => 'https://calendar.home.test', contacts => 'https://contacts.home.test' });
is $with->contacts($ann, 'mom')->{hits}[0]{url}, 'https://calendar.home.test/ann%40home.test/book/c1.vcf', 'no UID: the card itself';
$answer{'REPORT http://radicale.test/ann%40home.test/book/'} = $ms->("<D:response><D:href>/ann%40home.test/book/c1.vcf</D:href><D:propstat><D:prop><CR:address-data>" . ($card =~ s/FN:Mom/UID:c 1\r\nFN:Mom/r) . "</CR:address-data></D:prop></D:propstat></D:response>");
is $with->contacts($ann, 'mom')->{hits}[0]{url}, 'https://contacts.home.test/c/c%201', 'with a UID: the contacts app\'s card, the UID escaped';
is $with->contacts($ann, 'mom')->{hits}[0]{id}, 'c 1', 'the id is the UID contacts-get takes'; is $with->contacts($ann, 'mom')->{hits}[0]{book_id}, 'book', 'and the address book\'s slug';
is $src->contacts($ann, 'mom')->{hits}[0]{url}, 'https://calendar.home.test/ann%40home.test/book/c1.vcf', 'without the contacts app: as before';
$answer{PROPFIND} = { status => 500, content => 'boom' };
$r = $src->all($ann, 'x');
like $r->{calendar}{error}, qr/calendar server answered 500/, 'a failing source reports, the rest goes on'; like $r->{contacts}{error}, qr/answered 500/;
is_deeply $r->{calendar}{hits}, [];
# all: every source asked for, each on its own
$answer{PROPFIND} = $ms->('<D:response><D:href>/ann%40home.test/home/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/><C:calendar/></D:resourcetype><D:displayname>Home</D:displayname></D:prop></D:propstat></D:response>');
my $both_http = sub ($method, $url, $headers, $body) { return $url =~ m{/api/find} ? $drive_http->($method, $url, $headers, $body) : $http->($method, $url, $headers, $body) };
$src = Hearth::Search::Sources->new(dbh => $dbh, drive_url => 'http://127.0.0.1:8083', token => $drive_token, radicale => 'http://radicale.test', http => $both_http);
is_deeply [ sort keys %{ $src->all($acct0, 'holiday') } ], [ 'calendar', 'contacts', 'files', 'notes' ], 'all four';
is_deeply [ sort keys %{ $src->all($acct0, 'holiday', 'files', 'notes', 'nope') } ], [ 'files', 'notes' ], 'only the ones asked for, unknown kinds ignored';

# ---- the page
{
    package FakeIdentity;
    sub new { bless { sessions => { ('a' x 48) => $ann }, touched => {} }, shift }
    sub session ($self, $id) { my $a = $self->{sessions}{$id} or return undef; return { session_id => $id, %$a, expires_at => '2027-01-01' } }
    sub touch_session ($self, $id) { $self->{touched}{$id}++; 1 }
    # the API's tokens (docs/api.md): a personal read token of ann, as api_token_resolve answers it
    sub api_token_resolve ($self, $raw) { return ($raw // '') eq ('r' x 48) ? { %$ann, kind => 'personal', scope => 'read', name => 'phone', session_id => undef, roles => ['user'], expires_at => '2027-06-01' } : undef }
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
$a->get_ok('/api/search?q=butter')->status_is(200)->json_is('/q' => 'butter')->json_is('/sources' => [qw(notes files)])->json_is('/results/notes/total' => 1)->json_is('/results/files/hits/1/kind' => 'folder')->json_is('/results/notes/hits/0/snippet_html' => Mojo::JSON->true, 'the flags are JSON booleans in the API answer (snippet_html; this fixture carries no more/truncated)');
# an API token in place of the session (docs/api.md "One token everywhere"): a personal read token searches as the account
fresh()->get_ok('/api/search?q=butter' => { Authorization => 'Bearer ' . ('r' x 48) })->status_is(200)->json_is('/q' => 'butter')->json_is('/results/notes/total' => 1, 'a read token searches');
fresh()->get_ok('/api/search?q=butter' => { Authorization => 'Bearer ' . ('z' x 48) })->status_is(401, 'an unknown token: a stranger');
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


# ---- the date range
is_deeply Hearth::Search::Sources::parse_range('2026-11-01', '2026-12-01'), { from => '2026-11-01', to => '2026-12-01' }, 'a range';
is_deeply Hearth::Search::Sources::parse_range('2026-12-01', '2026-11-01'), { from => '2026-11-01', to => '2026-12-01' }, 'from after to: swapped';
is_deeply Hearth::Search::Sources::parse_range('2026-02-30', 'soon'), {}, 'a bad date (no 30 February, not a date) is ignored';
is_deeply Hearth::Search::Sources::parse_range('', '2026-12-01'), { to => '2026-12-01' }, 'either end may be missing';
is_deeply Hearth::Search::Sources::parse_range(undef, undef), {};
{
    my $db = FakeDbh->new; $db->{rows} = [];
    my $rs = Hearth::Search::Sources->new(dbh => $db, range => { from => '2026-11-01', to => '2026-12-01' });
    $rs->notes($ann, 'butter');
    like $db->{sql}[0][0], qr/\(search @@ websearch_to_tsquery\('simple', \?\) OR title ILIKE \?\) AND updated_at::date BETWEEN \? AND \?\s+ORDER BY/, 'notes: updated_at within the range';
    is_deeply [ @{ $db->{sql}[0] }[1 .. 9] ], [ 'butter', 'butter', 1, 'butter', '%butter%', '2026-11-01', '2026-12-01', 'butter', 21 ], 'the dates are bound, in place';
    $rs->range({ from => '2026-11-01' }); $rs->notes($ann, 'b');
    like $db->{sql}[1][0], qr/ILIKE \?\) AND updated_at::date >= \?\s+ORDER BY/, 'one end: >=';
    $rs->range({ to => '2026-12-01' }); $rs->notes($ann, 'b');
    like $db->{sql}[2][0], qr/ILIKE \?\) AND updated_at::date <= \?\s+ORDER BY/, 'the other: <=';
    $rs->range({}); $rs->notes($ann, 'b');
    unlike $db->{sql}[3][0], qr/updated_at::date/, 'no range: no clause';
    is_deeply $rs->range, {}, 'the range is readable';
    $rs->range({ from => 'x', to => '2026-12-01' }); is_deeply $rs->range, { to => '2026-12-01' }, 'the setter validates';
}
{
    my @sent;
    my $h = sub ($method, $url, $headers, $body) { push @sent, { method => $method, body => $body }; return $method eq 'PROPFIND' ? $ms->('<D:response><D:href>/ann%40home.test/home/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/><C:calendar/></D:resourcetype><D:displayname>Home</D:displayname></D:prop></D:propstat></D:response>') : $ms->() };
    my $cs = Hearth::Search::Sources->new(radicale => 'http://radicale.test', http => $h, range => { from => '2026-11-01', to => '2026-12-01' });
    $cs->calendar($ann, 'dinner');
    my ($rep) = grep { $_->{method} eq 'REPORT' } @sent;
    like $rep->{body}, qr{<C:comp-filter name="VEVENT"><C:time-range start="20261101T000000Z" end="20261201T235959Z"/><C:prop-filter name="SUMMARY">}, 'calendar: a time-range in the VEVENT filter, before the text match';
    @sent = (); $cs->range({ to => '2026-12-01' }); $cs->calendar($ann, 'dinner');
    ($rep) = grep { $_->{method} eq 'REPORT' } @sent;
    like $rep->{body}, qr{<C:time-range end="20261201T235959Z"/>}, 'one end only'; unlike $rep->{body}, qr/start=/;
    @sent = (); $cs->range({}); $cs->calendar($ann, 'dinner');
    ($rep) = grep { $_->{method} eq 'REPORT' } @sent;
    unlike $rep->{body}, qr/time-range/, 'no range: none';
    @sent = (); $cs->range({ from => '2026-11-01' }); $cs->contacts($ann, 'mom');
    unlike join('', map { $_->{body} // '' } @sent), qr/time-range/, 'contacts ignore the range';
}

# ---- mail: the IMAP search words and dates
is Hearth::Search::Sources::mail_criteria('pumpkin', body => 0), 'OR OR SUBJECT "pumpkin" FROM "pumpkin" TO "pumpkin"', 'a word: subject, sender or recipient';
is Hearth::Search::Sources::mail_criteria('pumpkin', body => 1), 'OR OR OR SUBJECT "pumpkin" FROM "pumpkin" TO "pumpkin" BODY "pumpkin"', 'with the text: or the body';
is Hearth::Search::Sources::mail_criteria('a "b\\c', body => 0), 'OR OR SUBJECT "a" FROM "a" TO "a" OR OR SUBJECT "\"b\\\\c" FROM "\"b\\\\c" TO "\"b\\\\c"', 'every word must match somewhere; quotes and backslashes escaped';
is Hearth::Search::Sources::mail_criteria('x', range => { from => '2026-12-01', to => '2026-12-31' }), 'OR OR SUBJECT "x" FROM "x" TO "x" SINCE 1-Dec-2026 BEFORE 1-Jan-2027', 'SINCE the first day, BEFORE the day after the last (IMAP dates)';
is Hearth::Search::Sources::mail_criteria('x', range => { to => '2026-02-28' }), 'OR OR SUBJECT "x" FROM "x" TO "x" BEFORE 1-Mar-2026';
is Hearth::Search::Sources::mail_criteria("caf\x{e9}"), "OR OR SUBJECT {5}\r\ncaf\xc3\xa9 FROM {5}\r\ncaf\xc3\xa9 TO {5}\r\ncaf\xc3\xa9", 'a word that is not ASCII goes as a literal of its UTF-8 bytes';
is_deeply [ Hearth::Mail::Client::IMAP::split_literals("1 SEARCH SUBJECT {5}\r\ncaf\xc3\xa9 FROM {5}\r\ncaf\xc3\xa9\r\n") ], [ "1 SEARCH SUBJECT {5}\r\n", "caf\xc3\xa9 FROM {5}\r\n", "caf\xc3\xa9\r\n" ], 'a command with several literals is cut after each marker';
is_deeply [ Hearth::Mail::Client::IMAP::split_literals("1 SEARCH SUBJECT {3}\r\n{9}\r\n z\r\n") ], [ "1 SEARCH SUBJECT {3}\r\n", "{9}\r\n z\r\n" ], 'what looks like a marker inside a literal is not one';
is Hearth::Search::Sources::_utf7('Sent &- Items &AOk-t&AOk-'), "Sent & Items \x{e9}t\x{e9}", 'folder names: modified UTF-7';
{ my %h = Hearth::Mail::Client::parse_headers("Subject: a\r\n b\r\nFrom: Ann <a\@x>\r\nTo: z\r\n\r\n"); is_deeply \%h, { subject => 'a b', from => 'Ann <a@x>', to => 'z' }, 'a header block, unfolded' }

# ---- mail: where it is
{
    my $c = { base_domain => 'home.test', features => { search => {}, mail => { enabled => 1, vip => '10.0.0.241' } } };
    my $m = Hearth::Search::Sources::mail_settings($c);
    is $m->{host}, '10.0.0.241', 'the mail feature\'s vip is the default'; is $m->{name}, 'imap.home.test', 'an address: imap.<base_domain> is the certificate name';
    is $m->{webmail_url}, 'https://webmail.home.test'; is $m->{body_max}, 5000; is $m->{fts}, 1, 'mail_fts defaults on';
    is Hearth::Search::Sources::mail_settings({ base_domain => 'home.test', features => { search => {}, mail => { vip => '10.0.0.241' } } }), undef, 'mail not enabled here: no mail source';
    is Hearth::Search::Sources::mail_settings({ base_domain => 'home.test', features => { search => {}, mail => { enabled => 1 } } }), undef, 'enabled without a vip: none';
    $m = Hearth::Search::Sources::mail_settings({ base_domain => 'home.test', features => { search => { mail_host => 'Mail.Pool.Test', mail_body_max => 100, webmail_url => 'https://wm.test/' } } });
    is Hearth::Search::Sources::mail_settings({ base_domain => 'home.test', features => { search => { mail_host => 'm.test', mail_fts => 0 } } })->{fts}, 0, 'mail_fts: false is the old cap';
    is $m->{host}, 'mail.pool.test', 'named host'; is $m->{name}, 'mail.pool.test', 'a host name is its own certificate name'; is $m->{webmail_url}, 'https://wm.test'; is $m->{body_max}, 100;
    $m = Hearth::Search::Sources::mail_settings({ base_domain => 'home.test', features => { search => { mail_host => '10.1.1.1', mail_name => 'IMAP.other.test' }, mail => { enabled => 1, vip => '10.0.0.241' } } });
    is $m->{host}, '10.1.1.1', 'an explicit mail_host wins over the vip'; is $m->{name}, 'imap.other.test';
}

# ---- mail: the search itself, through a fake IMAP and a fake token
{
    package FakeImap;
    sub new ($class, %o) { bless { log => [], folders => [], count => {}, found => {}, summary => {}, sort => 1, %o }, $class }
    sub login ($s, $email, $tok) { push @{ $s->{log} }, "login $email $tok"; die "could not sign in to the mail server\n" if $s->{bad_login}; 1 }
    sub folders ($s) { return @{ $s->{folders} } }
    sub has_sort ($s) { $s->{sort} }
    sub open ($s, $f) { push @{ $s->{log} }, "open $f"; $s->{cur} = $f; return $s->{count}{$f} // 0 }
    sub find ($s, $crit, %o) { push @{ $s->{log} }, "find $o{sort}: $crit"; die "the mail server did not answer\n" if $s->{die_in} && $s->{die_in} eq $s->{cur}; return [ @{ $s->{found}{ $s->{cur} } // [] } ] }
    sub summaries ($s, @uids) { push @{ $s->{log} }, "fetch @uids"; return map { { uid => $_, %{ $s->{summary}{ $s->{cur} }{$_} } } } @uids }
    sub probe ($s) { return { tls => 1, xoauth2 => $s->{xoauth2} // 1 } }
    sub logout ($s) { push @{ $s->{log} }, 'logout'; 1 }
}
my $imap = FakeImap->new(
    folders => [ { name => 'Trash', attrs => ['\trash'] }, { name => 'Sent Items', attrs => ['\sent'] }, { name => 'Zeta', attrs => [] }, { name => 'INBOX', attrs => [] }, { name => 'Junk', attrs => ['\junk'] },
                 { name => 'Old.Spam', attrs => [] }, { name => 'Big', attrs => [] }, { name => 'Gone', attrs => ['\noselect'] }, { name => 'Archive', attrs => ['\archive'] } ],
    count => { INBOX => 40, 'Sent Items' => 10, Zeta => 0, Big => 9000, Archive => 5 },
    found => { INBOX => [ 12, 11 ], 'Sent Items' => [ 7 ], Big => [ 3 ], Archive => [] },
    summary => {
        INBOX => { 12 => { internal => '22-Dec-2026 03:04:05 +0000', size => 2048, subject => '=?UTF-8?B?UGllIHRpbWUgPQ==?=', from => 'Ann <ann@home.test>', to => 'tester@home.test' },
                   11 => { internal => '20-Dec-2026 10:00:00 +0000', size => 100, subject => undef, from => 'bob@x.test', to => 'tester@home.test' } },
        'Sent Items' => { 7 => { internal => '21-Dec-2026 09:00:00 +0000', size => 5, subject => 'Re: pumpkin pie', from => 'tester@home.test', to => 'ann@home.test' } },
        Big => { 3 => { internal => '01-Jan-2020 00:00:00 +0000', size => 1, subject => 'old pumpkin', from => 'c@x.test', to => 'd@x.test' } },
    });
my (@minted, $cleaned);
my $mail_cfg = { host => '10.0.0.241', name => 'imap.home.test', webmail_url => 'https://webmail.home.test', body_max => 5000, ca_file => undef, ca_path => '/etc/ssl/certs' };
my @opts;
sub mail_src (%o) { my $use = delete $o{imap}; return Hearth::Search::Sources->new(mail => $mail_cfg, imap => sub (%x) { @opts = %x; ref $use eq 'CODE' ? $use->(%x) : ($use // $imap) }, token => sub ($acct) { push @minted, $acct->{session_id}; return ('tok123', sub { $cleaned++ }) }, %o) }
my $ms1 = mail_src();
is_deeply [ $ms1->kinds ], ['mail'], 'mail is a source when it is configured'; ok $ms1->has('mail'); ok !Hearth::Search::Sources->new->has('mail');
my $acct = { %$ann, session_id => 's' x 48 };
my $mr = $ms1->all($acct, 'pumpkin pie')->{mail};
ok !$mr->{error}, 'no error' or diag $mr->{error};
my %fo = @opts; is $fo{host}, '10.0.0.241', 'the factory is given where the mail is'; is $fo{name}, 'imap.home.test'; is $fo{timeout}, 8;
is_deeply \@minted, [ 's' x 48 ], 'a token is minted for the signed-in session'; is $cleaned, 1, 'and deleted afterwards';
is $imap->{log}[0], 'login ann@home.test tok123', 'signed in as the person with the token';
is_deeply [ map { /^open (.*)/ ? $1 : () } @{ $imap->{log} } ], [ 'INBOX', 'Sent Items', 'Archive', 'Big', 'Zeta' ], 'INBOX first, then Sent and Archive, then the rest; Trash, Junk, Spam and unselectable folders left out';
my ($f1) = grep { /^find/ } @{ $imap->{log} };
is $f1, 'find 1: OR OR OR SUBJECT "pumpkin" FROM "pumpkin" TO "pumpkin" BODY "pumpkin" OR OR OR SUBJECT "pie" FROM "pie" TO "pie" BODY "pie"', 'SORT where the server has it, the words and the body of a small folder';
my ($fbig) = grep { /^find/ && !/BODY/ } @{ $imap->{log} };
like $fbig, qr/^find 1: OR OR SUBJECT "pumpkin" FROM "pumpkin" TO "pumpkin" OR OR SUBJECT "pie"/, 'the big folder: headers only';
is $imap->{log}[-1], 'logout', 'the connection is closed';
is $mr->{total}, 4, 'the total is the sum of the folders\' counts'; ok !$mr->{more}; ok !$mr->{truncated};
is_deeply [ map { $_->{title} } @{ $mr->{hits} } ], [ 'Pie time =', 'Re: pumpkin pie', '(no subject)', 'old pumpkin' ], 'newest first across folders, a MIME subject decoded, a missing one named';
is_deeply $mr->{hits}[0], { kind => 'mail', title => 'Pie time =', snippet => "From Ann <ann\@home.test> \x{b7} To tester\@home.test", when => Hearth::Search::Sources::_stamp(Time::Local::timegm(5, 4, 3, 22, 11, 2026)), folder => 'INBOX', size => 2048,
                            uid => 12, url => 'https://webmail.home.test/?_task=mail&_mbox=INBOX&_uid=12&_action=show' }, 'a hit with its uid, and the link into Roundcube';
is $mr->{hits}[1]{url}, 'https://webmail.home.test/?_task=mail&_mbox=Sent%20Items&_uid=7&_action=show', 'the folder name is escaped';
like $mr->{note}, qr/^searched 5 folders in \d+\.\d s\. Big is large: searched by subject, sender and recipients only, not the text$/, 'the section says a folder was searched by headers only, and the time taken';
is $mr->{folders}, 5, 'the folders searched are counted'; ok defined $mr->{seconds}, 'and the time kept';
{   # mail_fts: the server has a full-text index: the text of every folder, whatever its size
    my $fi = FakeImap->new(%$imap, log => []);
    my $fr = Hearth::Search::Sources->new(mail => { %$mail_cfg, fts => 1 }, imap => sub (%x) { $fi }, token => sub ($acct) { ('tok123', sub { }) })->all($acct, 'pumpkin pie')->{mail};
    is scalar(grep { /^find/ && /BODY/ } @{ $fi->{log} }), scalar(grep { /^find/ } @{ $fi->{log} }), 'fts: the body is searched in every folder, the big one too'; is scalar(grep { /^find/ && !/BODY/ } @{ $fi->{log} }), 0, 'no headers-only search';
    like $fr->{note}, qr/^searched 5 folders in \d+\.\d s, through the full-text index$/, 'the section names the index and the time'; unlike $fr->{note}, qr/large/, 'no cap note';
}
# without SORT: SEARCH, newest = highest UID; a range goes in as SINCE/BEFORE
$imap = FakeImap->new(%$imap, log => [], sort => 0, found => { INBOX => [ 12, 11 ] });
$mr = mail_src(imap => $imap, range => { from => '2026-12-01', to => '2026-12-31' })->mail($acct, 'pie');
($f1) = grep { /^find/ } @{ $imap->{log} };
like $f1, qr/^find 0: OR OR OR SUBJECT "pie" FROM "pie" TO "pie" BODY "pie" SINCE 1-Dec-2026 BEFORE 1-Jan-2027$/, 'no SORT: the plain search, with the dates';
# a cut: more than the limit in a folder
$imap = FakeImap->new(folders => [ { name => 'INBOX', attrs => [] } ], count => { INBOX => 50 }, found => { INBOX => [ reverse 1 .. 30 ] },
    summary => { INBOX => { map { $_ => { internal => sprintf('%02d-Dec-2026 10:00:00 +0000', $_), size => 1, subject => "m$_", from => 'a@x', to => 'b@x' } } 1 .. 30 } });
$mr = mail_src(imap => $imap)->mail($acct, 'm');
is scalar @{ $mr->{hits} }, 20, 'cut to the limit'; is $mr->{total}, 30; ok $mr->{more}, 'and says there are more'; like $imap->{log}[-2], qr/^fetch 30 29 /, 'only the newest 20 are fetched';
# the time budget: the folders it did not reach are named
{
    my $t = 0;
    $imap = FakeImap->new(folders => [ { name => 'INBOX', attrs => [] }, { name => 'Sent', attrs => ['\sent'] }, { name => 'Other', attrs => [] } ], count => { INBOX => 1, Sent => 1, Other => 1 }, found => {}, summary => {});
    $mr = mail_src(imap => $imap, now => sub { $t += 6 }, budget => 10)->mail($acct, 'x');
    ok $mr->{truncated}, 'out of time: truncated'; is $mr->{note}, 'searched INBOX; the other folders were not reached', 'and says which folders were searched';
    is scalar(grep { /^open/ } @{ $imap->{log} }), 1, 'the rest were not opened'; is $imap->{log}[-1], 'logout';
}
# failures are sections' errors, the token always goes, the connection always closes
$cleaned = 0;
$imap = FakeImap->new(bad_login => 1);
my $er = mail_src(imap => $imap)->all($acct, 'x');
is $er->{mail}{error}, 'could not sign in to the mail server', 'a refused sign-in'; is $cleaned, 1, 'the token is deleted'; is $imap->{log}[-1], 'logout';
$cleaned = 0;
$imap = FakeImap->new(folders => [ { name => 'INBOX', attrs => [] } ], count => { INBOX => 3 }, die_in => 'INBOX');
$er = mail_src(imap => $imap)->all($acct, 'x');
is $er->{mail}{error}, 'the mail server did not answer', 'every folder failing: the server did not answer'; is $cleaned, 1, 'the token is deleted when the search dies'; is $imap->{log}[-1], 'logout';
$cleaned = 0;
$er = mail_src(imap => sub { die "the mail server did not answer\n" })->all($acct, 'x');
is $er->{mail}{error}, 'the mail server did not answer', 'no connection'; is $cleaned, 1;
$er = Hearth::Search::Sources->new(mail => $mail_cfg, imap => sub { $imap }, token => sub { die "no database\n" })->all($acct, 'x');
is $er->{mail}{error}, 'could not sign in to the mail server', 'no token, no sign-in';
$er = Hearth::Search::Sources->new(mail => $mail_cfg, imap => sub { $imap })->all($acct, 'x');
is $er->{mail}{error}, 'could not sign in to the mail server', 'no way to make a token';
is_deeply mail_src()->mail($acct, '   '), { hits => [], total => 0, error => undef }, 'no words, nothing asked';

# the token: identity.oauth_tokens through the store, bound to the session, two minutes, then deleted
{
    package FakeOauth;
    sub new { bless { clients => {}, tokens => {}, ok => 1 }, shift }
    sub oauth_table_ok ($s) { $s->{ok} }
    sub oauth_client ($s, $id) { $s->{clients}{$id} }
    sub set_oauth_client ($s, %c) { $s->{clients}{ $c{client_id} } = { %c }; 1 }
    sub create_oauth_token ($s, %t) { $s->{tokens}{ $t{token} } = { %t }; 1 }
    sub delete_oauth_token ($s, $raw) { delete $s->{tokens}{$raw} ? 1 : 0 }
}
{
    my $os = FakeOauth->new;
    my $mint = Hearth::Search::Sources::store_token($os, redirect_uri => 'https://search.home.test/');
    my ($raw, $done) = $mint->($acct);
    like $raw, qr/^[A-Za-z0-9]{48}$/, 'a 48 character token';
    is_deeply $os->{tokens}{$raw}, { token => $raw, kind => 'access', client_id => 'hearth-search', session_id => 's' x 48, account_id => 1, seconds => 120 }, 'bound to the session, for two minutes';
    is_deeply [ @{ $os->{clients}{'hearth-search'} }{qw(name redirect_uri)} ], [ 'Hearth search', 'https://search.home.test/' ], 'the OAuth client is made when missing';
    like $os->{clients}{'hearth-search'}{secret}, qr/^[A-Za-z0-9]{48}$/, 'with a secret nobody keeps';
    $done->(); ok !$os->{tokens}{$raw}, 'the cleanup deletes it';
    my $keep = $os->{clients}{'hearth-search'}; $os->{clients}{'hearth-search'} = { client_id => 'hearth-search', name => 'Mine', redirect_uri => 'https://elsewhere/' };
    is(Hearth::Search::Sources::ensure_oauth_client($os, redirect_uri => 'x'), 0, 'an existing client is never overwritten'); is $os->{clients}{'hearth-search'}{name}, 'Mine';
    my $no = FakeOauth->new; $no->{ok} = 0; is(Hearth::Search::Sources::ensure_oauth_client($no, redirect_uri => 'x'), 0, 'no OAuth tables: nothing made'); ok !$no->{clients}{'hearth-search'};
    { my ($r2, $d2) = $mint->({ account_id => 1 }); like $r2, qr/^[A-Za-z0-9]{48}$/, 'no session (an app\'s or personal token): a token all the same'; is $os->{tokens}{$r2}{session_id}, undef, 'bound to no session'; $d2->(); ok !$os->{tokens}{$r2}, 'and deleted afterwards' }
}

# the page: the Mail section, the form, the range, the API
{
    package RangeSources; our @ISA = ('FakeSources');
    sub range ($s, @r) { if (@r) { $s->{range} = Hearth::Search::Sources::parse_range(@{ $r[0] }{qw(from to)}); return $s } return $s->{range} }
}
my $msrc = RangeSources->new(kinds => [qw(notes contacts mail)], answers => { mail => { hits => [ { kind => 'mail', title => 'Pie time', snippet => 'From Ann', when => '2026-12-22 03:04', folder => 'INBOX', size => 2048, url => 'https://webmail.home.test/?_task=mail&_mbox=INBOX&_uid=12&_action=show' } ],
        total => 1, more => 0, truncated => 1, note => 'searched INBOX; the other folders were not reached', error => undef } });
my $mp = fresh(as => 'a' x 48, sources => $msrc);
$mp->get_ok('/')->status_is(200)->element_count_is('input[name=in]', 3)->element_exists('input[name=in][value=mail]')->content_like(qr/> Mail<\/label>/)
   ->element_exists('input[type=date][name=from]')->element_exists('input[type=date][name=to]')->content_like(qr/\(not contacts\)/)->element_exists('input[name=q][placeholder$="mail"]')->content_like(qr/in one box: notes, contacts, mail\./);
$mp->get_ok('/?q=pie&in=mail&from=2026-12-01&to=2026-11-01&in=nope')->status_is(200)
   ->content_like(qr/1 result for "pie" between 2026-11-01 and 2026-12-01/, 'the range is on the results line (swapped when backwards)')
   ->element_exists('input[name=from][value="2026-11-01"]')->element_exists('input[name=to][value="2026-12-01"]')
   ->content_like(qr{<h2>Mail <small>1</small></h2>\s*<p class="none">searched INBOX; the other folders were not reached\.</p>})
   ->element_exists('ul.hits li .t a[href="https://webmail.home.test/?_task=mail&_mbox=INBOX&_uid=12&_action=show"]')->content_like(qr{2026-12-22 03:04 \x{b7} INBOX \x{b7} 2 KB});
is_deeply $msrc->{asked}[-1][2], ['mail'], 'only mail asked'; is_deeply $msrc->range, { from => '2026-11-01', to => '2026-12-01' }, 'the sources were given the range';
$mp->get_ok('/?q=pie&to=nonsense&from=2026-12-01')->content_like(qr/results? for "pie" since 2026-12-01/);
$mp->get_ok('/api/search?q=pie&from=2026-11-01&to=2026-12-31&in=mail')->status_is(200)->json_is('/range' => { from => '2026-11-01', to => '2026-12-31' })->json_is('/sources' => ['mail'])->json_is('/results/mail/hits/0/url' => 'https://webmail.home.test/?_task=mail&_mbox=INBOX&_uid=12&_action=show')->json_is('/results/mail/truncated' => 1);
$mp->get_ok('/api/search?q=pie')->json_is('/range' => {});
$mp->get_ok('/healthz')->json_is('/sources' => [qw(notes contacts mail)]);
# the real Sources behind the page: the token is bound to this very session, and gone when the page is
{
    my $os = FakeOauth->new; my $im = FakeImap->new(folders => [ { name => 'INBOX', attrs => [] } ], count => { INBOX => 1 }, found => { INBOX => [4] },
        summary => { INBOX => { 4 => { internal => '22-Dec-2026 03:04:05 +0000', size => 9, subject => 'pumpkin', from => 'a@x', to => 'b@x' } } });
    my $seen;
    my $real = Hearth::Search::Sources->new(mail => $mail_cfg, imap => sub { $im }, store => $os, redirect_uri => 'https://search.home.test/');
    my $rp = fresh(as => 'a' x 48, sources => $real);
    $rp->get_ok('/?q=pumpkin')->status_is(200)->content_like(qr/<h2>Mail <small>1<\/small><\/h2>/)->element_exists('ul.hits li .t a[href$="_uid=4&_action=show"]');
    like $im->{log}[0], qr/^login ann\@home\.test [A-Za-z0-9]{48}$/, 'signed in with a minted token'; is scalar(keys %{ $os->{tokens} }), 0, 'no token left behind';
    $rp->get_ok('/api/search?q=pumpkin' => { Authorization => 'Bearer ' . ('a' x 48) })->status_is(200)->json_is('/results/mail/total' => 1);
}

# Ask mode with mail: the notice says what leaves, the gate may pick mail, the model gets subject, sender and date
like Hearth::Search::AI::notice_text(), qr/subjects, senders and dates of your messages --\nnever the text of a message/, 'the notice names mail, and says never the text';
{
    my $gc = FakeClient->new(gate => '{"on_topic": true, "sources": ["mail"], "queries": ["pie"]}', answer => '{"answer": "Ann wrote about pie.", "cited": [1]}');
    my $gs = FakeStore->new; $gs->agree(1, Hearth::Search::AI::consent_tag());
    my $gai = Hearth::Search::AI->new(client => $gc, store => $gs, config => { enabled => 1 });
    my $r = $gai->ask($acct, 'what did Ann say about pie?', $msrc, 'mail');
    is $r->{state}, 'answered', 'Ask answers from mail' or diag $r->{error};
    like $gc->{reqs}[0]{messages}[0]{content}, qr/Sources that exist: mail\b/, 'the gate is offered mail'; like $gc->{reqs}[0]{system}[0]{text}, qr/mail/;
    like $gc->{reqs}[1]{messages}[0]{content}, qr/\[1\] mail \| Pie time \| 2026-12-22 03:04 \| From Ann/, 'the answer model gets the mail hit\'s title, date and snippet';
    is $r->{cited}[0]{source}, 'mail', 'the cited result is the mail one'; is $r->{cited}[0]{url}, 'https://webmail.home.test/?_task=mail&_mbox=INBOX&_uid=12&_action=show';
}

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
is_deeply [ $m->service_groups ], [], 'no groups: the drive daemon reads the folders'; is $m->service_user, 'hearth-search'; is $m->unit, 'hearth-search.service';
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

# ---- the CLI-side module with mail
{
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { search: { enabled: true, mail_host: 10.0.0.241 } }\n");
    my $mcfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $im = FakeImap->new;
    my $msources = Hearth::Search::Sources->new(mail => Hearth::Search::Sources::mail_settings($mcfg->load), imap => sub { $im });
    my $mm = Hearth::Search->new(cli => $cli, name => 'search', config => $mcfg, fcfg => { enabled => 1, mail_host => '10.0.0.241' }, runner => $runner, http => $httpd, sources => $msources, connect => sub { NoNotesDbh->new });
    $mm->{identity} = $ids;
    is_deeply [ $mm->sources_here ], ['mail'], 'mail is here when mail_host is set';
    $health{res} = { success => 1, status => 200, reason => 'OK', content => qq({"ok":true,"hearthd":"$Hearth::VERSION","db":"ok"}) };
    is $mm->status_text, 'answering on 127.0.0.1:8084; asks mail (10.0.0.241)', 'status names the mail server';
    unlike join("\n", @{ $mm->check->{notes} }), qr/nothing to search here yet/, 'mail counts as something to search';
    my ($rc, $out, $x) = run_verb($mm, 'probe', 'ann@home.test', 'pumpkin');
    is $rc, 0, 'probe ok' or diag $x; like $out, qr/^mail\s+connects: TLS ok, XOAUTH2 offered$/m, 'probe only connects to the mail server'; is_deeply $im->{log}, [], 'nobody is signed in from the command line';
    $im->{xoauth2} = 0; ($rc, $out, $x) = run_verb($mm, 'probe', 'ann@home.test', 'pumpkin'); like $out, qr/XOAUTH2 NOT offered/;
    my $dead = Hearth::Search::Sources->new(mail => { host => 'x' }, imap => sub { die "the mail server did not answer\n" });
    my $dm = Hearth::Search->new(cli => $cli, name => 'search', config => $mcfg, fcfg => { enabled => 1 }, runner => $runner, http => $httpd, sources => $dead, connect => sub { NoNotesDbh->new }); $dm->{identity} = $ids;
    ($rc, $out, $x) = run_verb($dm, 'probe', 'ann@home.test', 'x');
    is $rc, 1, 'a mail server that does not answer: exit 1'; like $out, qr/mail\s+FAILED\s+the mail server did not answer/;
    # check: the shapes
    for my $bad ([ mail_host => 'not a host!' ], [ mail_name => '-x' ], [ webmail_url => 'ftp://x' ], [ mail_body_max => 'lots' ]) {
        my $cm = Hearth::Search->new(cli => $cli, name => 'search', config => $mcfg, fcfg => { enabled => 1, @$bad }, runner => $runner, http => $httpd, connect => sub { NoNotesDbh->new });
        like join("\n", @{ $cm->check->{problems} }), qr/features\.search\.$bad->[0]/, "check: a bad $bad->[0]";
    }
    my $okm = Hearth::Search->new(cli => $cli, name => 'search', config => $mcfg, fcfg => { enabled => 1, mail_host => 'mail.pool.test', mail_name => 'imap.home.test', webmail_url => 'https://webmail.home.test', mail_body_max => 100 }, runner => $runner, http => $httpd, connect => sub { NoNotesDbh->new });
    is_deeply $okm->check->{problems}, [], 'good shapes pass';
    # prepare: the OAuth client is registered (once, never overwritten)
    my $os = FakeOauth->new;
    my $rm = Hearth::Search->new(cli => $cli, name => 'search', config => $mcfg, fcfg => { enabled => 1 }, runner => $runner, http => $httpd, connect => sub { NoNotesDbh->new });
    $rm->{identity} = $os;
    is_deeply [ $rm->register_client ], ['registered the OAuth client hearth-search with the login service (mail search)'], 'registered';
    is $os->{clients}{'hearth-search'}{redirect_uri}, 'https://search.home.test/', 'its redirect URI is the search site';
    is_deeply [ $rm->register_client ], [], 'and left alone the second time';
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { search: { enabled: true } }\n");
    my $nm = Hearth::Search->new(cli => $cli, name => 'search', config => Hearth::Config->new(conf_path => "$d/hearth.conf"), fcfg => { enabled => 1 }, runner => $runner, http => $httpd, connect => sub { NoNotesDbh->new });
    $nm->{identity} = FakeOauth->new;
    is_deeply [ $nm->register_client ], [], 'no mail here: no client';
}

# ---- files: asked of the drive daemon as the person (one token for mail and files); without its address there is no files source
{
    my (@req, $mint, $gone);
    my $find = { total => 22, more => 1, truncated => 1, hits => [ { name => 'findme-report.txt', rel => 'Docs/findme-report.txt', is_dir => 0, size => 2048, mtime => 1_766_000_000 },
                                                                     { name => "Caf\x{e9}", rel => "Caf\x{e9}", is_dir => 1, size => undef, mtime => 1_765_000_000 } ] };
    my $dhttp = sub ($method, $url, $headers, $body) { push @req, { method => $method, url => $url, auth => $headers->{Authorization} }; return { status => 200, content => Mojo::JSON::encode_json($find) } if $url =~ m{/api/find}; return { status => 200, content => '{"ok":true}' } if $url =~ m{/healthz}; return { status => 404, content => '' } };
    my $tok = sub ($a) { $mint++; return ('onetoken', sub { $gone++ }) };
    my $ds = sub (%o) { Hearth::Search::Sources->new(drive_url => 'http://127.0.0.1:8083', urls => { drive => 'https://drive.home.test' }, http => $dhttp, token => $tok, %o) };
    my $acct = { %$ann, session_id => 's' x 48 };
    is_deeply [ $ds->()->kinds ], ['files'], 'a drive address is a files source';
    ($mint, $gone) = (0, 0);
    my $r = $ds->()->all($acct, 'find me', 'files');
    is $req[0]{method}, 'GET'; like $req[0]{url}, qr{^http://127\.0\.0\.1:8083/api/find\?q=find%20me&limit=20$}, 'the drive daemon, the words, the limit'; is $req[0]{auth}, 'Bearer onetoken', 'as the person: the bearer token';
    is "$mint/$gone", '1/1', 'one token, deleted after';
    my $f = $r->{files}; ok !$f->{error}, "no error" or diag $f->{error}; is $f->{total}, 22; ok $f->{more}; ok $f->{truncated}; is scalar @{ $f->{hits} }, 2;
    my ($h, $fo) = @{ $f->{hits} };
    is_deeply [ @$h{qw(kind title snippet size url)} ], [ 'file', 'findme-report.txt', 'in Docs', 2048, 'https://drive.home.test/d/Docs/findme-report.txt' ], 'the hit as the page has always had it';
    like $h->{when}, qr/^\d{4}-\d\d-\d\d \d\d:\d\d$/;
    is_deeply [ @$fo{qw(kind title snippet url)} ], [ 'folder', "Caf\x{e9}", 'in the top folder', 'https://drive.home.test/f/Caf%C3%A9' ], 'a folder, its name escaped as UTF-8'; ok !defined $fo->{size};
    # the range goes along as epochs
    # the filters on what the files say: validated, sent along, and filters alone (no words) still ask
    { my $fs = $ds->(); $fs->file_filters({ kind => 'image', camera => 'acme  x1', person => 'Ada', tag => 'Utah', nonsense => 'x' }); is_deeply $fs->file_filters, { kind => 'image', camera => 'acme x1', person => 'Ada', tag => 'Utah' }, 'the four filters, tidied';
      $mint = 0; $fs->all($acct, 'lake', 'files'); like $req[-1]{url}, qr/&camera=acme%20x1&kind=image&person=Ada&tag=Utah$/, 'sent to the drive';
      $fs->file_filters({ kind => 'nonsense', camera => '   ' }); is_deeply $fs->file_filters, {}, 'a kind that is none, and an empty value, are dropped';
      my $fo = $ds->(); $fo->file_filters({ camera => 'acme' }); my $n0 = @req; $mint = 0; my $ro = $fo->all($acct, '', 'files'); is scalar(@req), $n0 + 1, 'filters without words still ask the drive'; like $req[-1]{url}, qr/q=&limit=20&camera=acme$/; is $mint, 1, 'with a token';
      my $none = $ds->(); $n0 = @req; $none->all($acct, '', 'files'); is scalar(@req), $n0, 'no words and no filters: nothing asked'; }
    # a photo hit: the day it was taken, the camera; never a place
    { my $h = $ds->()->_file_hit({ name => 'a.jpg', rel => 'Trip/a.jpg', is_dir => 0, size => 5, mtime => 1_700_000_000, taken => '2026-08-03 09:37', facts => { 'image.camera_model' => 'X1', 'gps.latitude' => 40.5, 'gps.longitude' => -111.25 } });
      is $h->{when}, 'taken 2026-08-03', 'a photo says when it was taken'; is $h->{snippet}, "in Trip \x{b7} X1", 'and with what'; unlike join(' ', values %$h), qr/40\.5|111\.25/, 'no coordinates in a hit, whatever the drive sent'; }
    my $rs = $ds->(); $rs->range({ from => '2026-11-01', to => '2026-12-01' }); $mint = 0; $rs->all($acct, 'x', 'files'); like $req[-1]{url}, qr/&taken_from=\d+&taken_to=\d+$/, 'the date range as taken_from/taken_to (the photo day, else the file day)';
    # mail and files in one request share one token
    ($mint, $gone, @req) = (0, 0);
    my $imap2 = FakeImap->new(folders => [ { name => 'INBOX', attrs => [] } ], count => { INBOX => 0 });
    my $both = $ds->(mail => $mail_cfg, imap => sub { $imap2 })->all($acct, 'x');
    is_deeply [ sort keys %$both ], [ 'files', 'mail' ]; is "$mint/$gone", '1/1', 'mail and files: one token minted, deleted once at the end'; is $imap2->{log}[0], 'login ann@home.test onetoken', 'mail used it'; is $req[0]{auth}, 'Bearer onetoken', 'and so did the drive';
    # failures: the section's error, the token still goes
    ($mint, $gone) = (0, 0);
    my $bad = $ds->(http => sub { return { status => 500, content => 'no' } })->all($acct, 'x', 'files');
    is $bad->{files}{error}, 'could not ask the drive', 'a non-200'; is "$mint/$gone", '1/1', 'the token is deleted on failure';
    $bad = $ds->(http => sub { die "connection refused\n" })->all($acct, 'x', 'files'); is $bad->{files}{error}, 'could not ask the drive', 'an unreachable daemon';
    $bad = $ds->(http => sub { return { status => 200, content => 'not json' } })->all($acct, 'x', 'files'); is $bad->{files}{error}, 'the drive gave no answer', 'nonsense';
    $bad = $ds->(token => sub { die "no database\n" })->all($acct, 'x', 'files'); is $bad->{files}{error}, 'could not ask the drive', 'no token, no ask';
    $bad = $ds->(token => undef)->all($acct, 'x', 'files'); is $bad->{files}{error}, 'could not ask the drive', 'no way to make a token';
    is_deeply $ds->()->files($acct, '  '), { hits => [], total => 0, error => undef }, 'no words, nothing asked';
    # no address: no files source, and the probe says so
    my $fb = Hearth::Search::Sources->new(urls => { drive => 'https://drive.home.test' });
    is_deeply [ $fb->kinds ], [], 'no drive address: files are not a source here'; eval { $fb->files_probe }; like $@, qr/^no drive daemon address: the files are not searched here/, 'the probe says why';
    # the probe text
    like $ds->()->files_probe, qr{^asks the drive daemon at http://127\.0\.0\.1:8083 \(a signed-in session does the search\); /healthz answers$}, 'probe: where, and that it is alive';
    eval { $ds->(http => sub { return { status => 502, content => '' } })->files_probe }; like $@, qr/drive daemon at http:\/\/127\.0\.0\.1:8083 does not answer/, 'probe: a dead daemon';
}

# ---- the CLI-side probe with the drive daemon: it only checks /healthz (no session on the command line)
{
    my @asked;
    my $ps = Hearth::Search::Sources->new(drive_url => 'http://127.0.0.1:8083', http => sub ($m, $u, $h, $b) { push @asked, $u; return { status => 200, content => '{"ok":true}' } }, token => sub { die "a probe mints no token\n" });
    my $pm = Hearth::Search->new(cli => $cli, name => 'search', config => $cfg, fcfg => { enabled => 1 }, runner => $runner, http => $httpd, sources => $ps, connect => sub { NoNotesDbh->new });
    $pm->{identity} = $ids;
    my ($rc, $out, $x) = run_verb($pm, 'probe', 'ann@home.test', 'pumpkin');
    is $rc, 0, 'probe ok' or diag $x; like $out, qr{^files\s+asks the drive daemon at http://127\.0\.0\.1:8083 \(a signed-in session does the search\)}m, 'files: the drive daemon, not a count'; is_deeply \@asked, ['http://127.0.0.1:8083/healthz'], 'only its /healthz';
    my $dead = Hearth::Search::Sources->new(drive_url => 'http://127.0.0.1:8083', http => sub { return { status => 599, content => '' } });
    $pm = Hearth::Search->new(cli => $cli, name => 'search', config => $cfg, fcfg => { enabled => 1 }, runner => $runner, http => $httpd, sources => $dead, connect => sub { NoNotesDbh->new }); $pm->{identity} = $ids;
    ($rc, $out, $x) = run_verb($pm, 'probe', 'ann@home.test', 'pumpkin'); is $rc, 1, 'a dead drive daemon: exit 1'; like $out, qr/files\s+FAILED\s+the drive daemon at http:\/\/127\.0\.0\.1:8083 does not answer \/healthz/;
}

done_testing;
