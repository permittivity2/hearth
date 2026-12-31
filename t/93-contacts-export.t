# The contacts' export in three formats (docs/contacts.md "Exporting"; Hearth::Contacts::Export): (1) the module -- vCard as
# stored, Google-shaped CSV with numbered columns, the formula guard and a BOM on request, a Markdown table with its cells
# escaped, the file names (ASCII + filename*), the list's filters; (2) the round trips -- the .vcf parsed back card for card, the
# CSV read back by the importer (Hearth::Contacts::Import, VCard::google_csv_card) with the same fields and the same UIDs; (3)
# the page (GET /export?format=, /export/choose, the list's "Export these") and the JSON family's /api/export over a fake
# CardDAV, streamed in chunks; (4) the API's contacts-export relayed to /api/export with its query, the file passed through;
# (5) 5,000 cards in each format, timed; (6) the export read from the daemon's card cache (Hearth::Contacts::Cache): a warm
# book asked only what changed, the changed cards parsed in slices, the same bytes as a fresh read, the filters and the count.
use v5.36;
use utf8;
use Test::More;
use FindBin ();
use Time::HiRes ();
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib";
use IO::Socket::IP;
use Hearth;
use Hearth::Util qw(csv_cell);
use Hearth::Contacts::VCard qw(parse_vcards);
use Hearth::Contacts::Export;
use Hearth::Contacts::Import;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{MOJO_LOG_LEVEL} = 'fatal';
require Hearth::Contacts::App;
require Hearth::Calendar::DAV;
require Hearth::API::App;
require Hearth::API::Relay;
require Mojo::IOLoop;
require Mojo::Server::Daemon;
require Mojo::Util;

sub vcf (@lines) { return join '', map { "$_\r\n" } 'BEGIN:VCARD', @lines, 'END:VCARD' }
sub row ($text, $book = 'contacts') {
    my $card = Hearth::Contacts::VCard->parse($text) or die "no card\n";
    return Hearth::Contacts::App::Controller::Main::_row({ card => $card, uid => $card->uid // '', book => { slug => $book, name => ucfirst $book }, href => "/x/$book/", file => 'f.vcf', etag => '"1"' });
}
sub sorted (@rows) { return [ sort { $a->{sort} cmp $b->{sort} || $a->{uid} cmp $b->{uid} } @rows ] }

# the cards of the tests: non-ASCII names, several emails, phones, addresses and websites, labels, a favorite, hostile cells
my @cards = (
    vcf('VERSION:3.0', 'UID:zoe-1', 'N:Exämple;Zoë;Q.;Dr.;Jr.', 'FN:Dr. Zoë Q. Exämple Jr.', 'NICKNAME:Zo', 'ORG:Acme\, Inc.;Sales;EMEA', 'TITLE:Engineer',
        'EMAIL;TYPE=INTERNET,HOME,pref:zoe@example.org', 'EMAIL;TYPE=WORK:z@work.example', 'EMAIL:third@example.net', 'TEL;TYPE=CELL:+1 (555) 010-0100', 'TEL;TYPE=HOME:555 0101', 'TEL;TYPE=WORK,FAX:555 0102',
        'ADR;TYPE=HOME:;;1 Main St\nApt 2;Springfield;IL;62701;USA', 'ADR;TYPE=WORK:PO 9;Floor 3;2 Side Rd;Ottawa;ON;K1A;Canada', 'URL;TYPE=WORK:https://zoe.example/',
        'BDAY:1985-04-12', 'NOTE:Line one\nLine two\, with a comma | and a pipe', 'CATEGORIES:Friends,Família,Starred', 'PHOTO;ENCODING=b;TYPE=JPEG:/9j/4AAQ'),
    vcf('VERSION:3.0', 'UID:hostile-2', 'N:=cmd|\' /C calc\'!A0;@SUM(1+1);;;', 'FN:=cmd|\' /C calc\'!A0', 'ORG:+Plus Corp', 'TITLE:-minus', 'EMAIL:@at@example.com', 'TEL:+44 20 7946 0000',
        'NOTE:<script>alert(1)</script> & ok', 'CATEGORIES:Work'),
    vcf('VERSION:4.0', 'UID:urn:uuid:5a3b-4', 'FN:Bob Four', 'N:Four;Bob;;;', 'EMAIL;TYPE=work;PREF=1:bob@four.example', 'TEL;VALUE=uri;TYPE="voice,cell":tel:+15550199', 'BDAY:--0304', 'CATEGORIES:Work'),
    vcf('VERSION:3.0', 'UID:org-5', 'ORG:Just A Shop', 'TEL;TYPE=MAIN:555 0500'),
    vcf('VERSION:3.0', 'UID:王-6', 'FN:王小明', 'N:王;小明;;;', 'EMAIL:wang@example.cn'),
);
my @rows = map { row($_) } @cards;
my $rows = sorted(@rows);
my $now = 1798675200;   # 2026-12-31 (UTC) -- the date in the names, local time

# ---- (1) the module: the formats, the names, the filters
{
    ok Hearth::Contacts::Export::valid_format($_), "$_ is a format" for qw(vcf csv md);
    ok !Hearth::Contacts::Export::valid_format($_), "'" . ($_ // 'undef') . "' is not" for '', 'json', 'VCF ', undef;
    eval { Hearth::Contacts::Export->new(format => 'xml') }; like $@, qr/format is vcf, csv or md/;
    my $x = Hearth::Contacts::Export->new(rows => $rows, now => $now);
    is $x->format, 'vcf', 'vCard by default'; is $x->content_type, 'text/vcard; charset=utf-8'; is $x->count, 5;
    like $x->filename, qr/^contacts-\d{4}-\d\d-\d\d\.vcf$/; like $x->disposition, qr/^attachment; filename="contacts-\d{4}-\d\d-\d\d\.vcf"$/, 'an ASCII name: no filename*';
    my $date = $x->date;
    my $l = Hearth::Contacts::Export->new(rows => $rows, now => $now, format => 'csv', title => 'Família / "x"');
    is $l->filename, "contacts-Família-x-$date.csv", 'the label in the name, / and quotes as -';
    is $l->disposition, qq{attachment; filename="contacts-Fam_lia-x-$date.csv"; filename*=UTF-8''contacts-Fam%C3%ADlia-x-$date.csv}, 'ASCII in filename, the real name in filename*';
    is Hearth::Contacts::Export->new(format => 'md', title => '王')->filename, "contacts-王-" . Hearth::Contacts::Export->new->date . ".md";
    is Hearth::Contacts::Export->new(format => 'md', title => '../../etc')->filename =~ s/-\d{4}-\d\d-\d\d\.md$//r, 'contacts-etc', 'no path in a name';
    is Hearth::Contacts::Export->new(format => 'csv')->content_type, 'text/csv; charset=utf-8; header=present';
    is Hearth::Contacts::Export->new(format => 'md')->content_type, 'text/markdown; charset=utf-8';

    # the filters: the list's rules
    my $f = sub (%o) { [ map { $_->{uid} } @{ Hearth::Contacts::Export::filter($rows, %o) } ] };
    is_deeply $f->(label => 'work'), [ 'hostile-2', 'urn:uuid:5a3b-4' ], 'a label, any case (in the list\'s order: by name)';
    is_deeply $f->(label => 'Família'), ['zoe-1'];
    is_deeply $f->(starred => 1), ['zoe-1'], 'the favorites';
    is_deeply $f->(q => 'acme'), ['zoe-1'], 'q looks at the company';
    is_deeply $f->(q => '0101'), ['zoe-1'], 'digits inside a phone number';
    is_deeply $f->(q => 'pipe'), ['zoe-1'], 'and the note';
    is_deeply $f->(book => 'other'), [], 'another book: none';
    is scalar @{ $f->() }, 5, 'no filter: all';

    # vCard: the cards as stored, back to back, the not-duplicates memory out
    my $v = $x->bytes;
    my $want = join '', map { $_->{card}->export_string } @$rows; utf8::encode($want);
    is $v, $want, 'the .vcf is every card\'s export_string, in the list\'s order, as UTF-8 bytes';
    my $text = Mojo::Util::decode('UTF-8', $v);
    my @back = parse_vcards($text);
    is scalar @back, 5, 'five cards back';
    is_deeply [ map { $_->to_string } @back ], [ map { $_->{card}->export_string } @$rows ], 'round trip: each card parses back to itself (photo and X- lines included)';
    my $more = row(vcf('VERSION:3.0', 'UID:nd-1', 'FN:Pat', 'X-HEARTH-NOT-DUP:nd-2'));
    unlike Hearth::Contacts::Export->new(rows => [$more])->bytes, qr/X-HEARTH-NOT-DUP/, 'Hearth\'s own memory stays home';

    # chunks: pieces of at most `per` cards, the same bytes in the end
    my $next = $x->chunks(per => 2); my @pieces; while (defined(my $b = $next->())) { push @pieces, $b }
    is scalar @pieces, 3, 'five cards in pieces of two: three'; is join('', @pieces), $v, 'the same file';
    my $empty = Hearth::Contacts::Export->new(rows => [], format => 'csv');
    my $en = $empty->chunks; my $first = $en->(); like $first, qr/^Name,First Name,/, 'no contact: the header row alone'; ok !defined $en->(), 'then the end';

    # CSV: Google's columns, as many numbered ones as needed, the formula guard, CRLF, no BOM unless asked
    my $csv = Hearth::Contacts::Export->new(rows => $rows, format => 'csv')->bytes;
    unlike $csv, qr/^\xEF\xBB\xBF/, 'no BOM by default';
    like Hearth::Contacts::Export->new(rows => $rows, format => 'csv', bom => 1)->bytes, qr/^\xEF\xBB\xBFName,/, 'bom=1: the BOM first';
    my $ct = Mojo::Util::decode('UTF-8', $csv);
    my @lines = split /\r\n/, $ct;
    my @head = split /,/, $lines[0];
    is_deeply [ @head[0 .. 12] ], [ 'Name', 'First Name', 'Middle Name', 'Last Name', 'Name Prefix', 'Name Suffix', 'Nickname', 'Organization Name', 'Organization Title', 'Organization Department', 'Birthday', 'Notes', 'Labels' ], 'the name columns first';
    is scalar(grep { /^E-mail \d - Value$/ } @head), 3, 'three email columns: the most any card has';
    is scalar(grep { /^Phone \d - Value$/ } @head), 3; is scalar(grep { /^Address \d - Street$/ } @head), 2; is scalar(grep { /^Website \d - Value$/ } @head), 1;
    is $head[-1], 'UID', 'the UID last';
    my $csv_rows = Hearth::Contacts::VCard::csv_rows(\$ct);
    my $h = $csv_rows->(); my @all; while (my $r = $csv_rows->()) { my %m; @m{@$h} = @$r; push @all, \%m }
    is scalar @all, 5, 'one row per contact';
    my ($zoe) = grep { $_->{UID} eq 'zoe-1' } @all;
    is $zoe->{'Name'}, 'Dr. Zoë Q. Exämple Jr.'; is $zoe->{'First Name'}, 'Zoë'; is $zoe->{'Last Name'}, 'Exämple'; is $zoe->{'Organization Name'}, 'Acme, Inc.'; is $zoe->{'Organization Department'}, 'Sales, EMEA';
    is $zoe->{'E-mail 1 - Label'}, '* Home', 'the preferred one marked as Google marks it'; is $zoe->{'E-mail 2 - Label'}, 'Work'; is $zoe->{'E-mail 3 - Label'}, 'Other';
    is $zoe->{'Phone 1 - Label'}, 'Mobile'; is $zoe->{'Phone 3 - Label'}, 'Work', 'a work fax is Work (the first type that names it)';
    is $zoe->{'Address 1 - Street'}, "1 Main St\nApt 2", 'a street keeps its line break (quoted)'; is $zoe->{'Address 2 - PO Box'}, 'PO 9';
    is $zoe->{'Labels'}, '* myContacts ::: * starred ::: Friends ::: Família', 'Google\'s labels: every contact in myContacts, the favorite starred';
    is $zoe->{'Birthday'}, '1985-04-12'; is $zoe->{'Notes'}, "Line one\nLine two, with a comma | and a pipe";
    my ($bob) = grep { $_->{UID} eq 'urn:uuid:5a3b-4' } @all; is $bob->{'Birthday'}, "'--03-04", 'no year: --MM-DD, guarded like any cell that starts with - (the import takes the \' off)'; is $bob->{'E-mail 2 - Value'}, '', 'an unused column empty';
    my ($bad) = grep { $_->{UID} eq 'hostile-2' } @all;
    is $bad->{'Name'}, q{'=cmd|' /C calc'!A0}, '= gets a \' in front'; is $bad->{'Organization Name'}, "'+Plus Corp", '+ too'; is $bad->{'Organization Title'}, "'-minus", '- too';
    is $bad->{'E-mail 1 - Value'}, "'\@at\@example.com", '@ too'; is $bad->{'Phone 1 - Value'}, "'+44 20 7946 0000", 'a phone with a + is text, not a sum';
    like $ct, qr/^'=cmd\|' \/C calc'!A0,'\@SUM\(1\+1\),/m, 'a cell with no comma, quote or line break is not quoted';
    like $ct, qr/,"Acme, Inc\.",/, 'one with a comma is';
    is csv_cell("a,b"), '"a,b"'; is csv_cell('say "hi"'), '"say ""hi"""'; is csv_cell("\tx"), "'\tx"; is csv_cell(undef), ''; is csv_cell('plain'), 'plain';
    require Hearth::Domains::Query; is Hearth::Domains::Query::cell('=1+1'), "'=1+1", 'the domains\' CSV writes with the same helper';

    # (2) the CSV round trip: the importer reads it as Google's CSV and makes the same cards, with the same UIDs
    my $scan = Hearth::Contacts::Import::scan(bytes => $csv, name => 'contacts-2026-12-31.csv');
    is $scan->{kind}, 'csv'; is $scan->{cards}, 5, 'the import\'s look finds five'; is $scan->{problem_count}, 0, 'and no problem';
    my $bscan = Hearth::Contacts::Import::scan(bytes => Hearth::Contacts::Export->new(rows => $rows, format => 'csv', bom => 1)->bytes, name => 'x.csv');
    is $bscan->{cards}, 5, 'the Excel copy (with its BOM) reads the same';
    my $txt = Hearth::Contacts::Import::decode_text($csv);
    my $it = Hearth::Contacts::Import::cards(text => \$txt, kind => 'csv');
    my %got; while (my ($n, $card) = $it->()) { $got{ $card->uid } = $card }
    is_deeply [ sort keys %got ], [ sort map { $_->{uid} } @$rows ], 'every UID kept: importing your own export again adds nothing';
    my $same = sub ($c) {
        return { fn => $c->fn, n => $c->n, nickname => $c->nickname, org => $c->org, title => $c->title, bday => $c->bday, note => $c->note, labels => [ sort $c->labels ], starred => $c->starred,
                 emails => [ map { [ $_->{value}, $_->{type} ] } $c->emails ], tels => [ map { [ $_->{value}, $_->{type} ] } $c->tels ],
                 adrs => [ map { [ @$_{qw(type pobox ext street city region code country)} ] } $c->adrs ], urls => [ map { $_->{value} } $c->urls ] };
    };
    for my $r (@$rows) { is_deeply $same->($got{ $r->{uid} }), $same->($r->{card}), "round trip: $r->{name} comes back with the same fields" }

    # Markdown: the table, escaped
    my $md = Mojo::Util::decode('UTF-8', Hearth::Contacts::Export->new(rows => $rows, format => 'md', now => $now)->bytes);
    like $md, qr/^# Contacts\n\n5 contacts, exported \d{4}-\d\d-\d\d\.\n\n\| Name \| Email \| Phone \| Organisation \| Birthday \| Notes \|\n\| --- \| --- \| --- \| --- \| --- \| --- \|\n/, 'the head: a title, the count and the date, the table\'s head';
    my @md = grep { /^\| (?!Name |---)/ } split /\n/, $md;
    is scalar @md, 5, 'one line per contact';
    my ($zl) = grep { /Zoë/ } @md;
    is $zl, "| \x{2605} Dr. Zoë Q. Exämple Jr. | zoe\@example.org<br>z\@work.example<br>third\@example.net | +1 (555) 010-0100<br>555 0101<br>555 0102 | Engineer, Acme, Inc. | 1985-04-12 | Line one<br>Line two, with a comma \\| and a pipe |", 'several values with <br>, the pipe escaped, the line break a <br>, the favorite starred';
    my ($hl) = grep { /cmd/ } @md;
    like $hl, qr/^\| =cmd\\\|' \/C calc'!A0 \| /, 'a pipe in a name escaped (no formula guard: it is no spreadsheet)';
    like $hl, qr/\| &lt;script&gt;alert\(1\)&lt;\/script&gt; & ok \|$/, 'markup in a note is text';
    is scalar(() = $hl =~ /(?<!\\)\|/g), 7, 'still six cells';
    is Hearth::Contacts::Export::md_cell("a\\|b\r\nc&amp;"), 'a\\\\\\|b<br>c&amp;amp;', 'a backslash before a pipe cannot unescape it; an entity is shown, not used';
    like Hearth::Contacts::Export->new(rows => [ row(vcf('VERSION:3.0', 'UID:n', 'FN:N', 'NOTE:' . ('x' x 300))) ], format => 'md')->bytes, qr/\| x{200}\x{e2}\x{80}\x{a6} \|\n$/, 'a long note cut at 200 characters';
    like Hearth::Contacts::Export->new(rows => [ $rows->[0] ], format => 'md')->bytes, qr/^1 contact, exported/m, 'one contact';
    unlike $md, qr/9j\/4AAQ/, 'no photos';
}

# ---- (3) the page and the JSON family over a fake CardDAV
{
    package FakeDAV;
    sub new { bless { acct => {}, calls => [], seq => 0 }, shift }
    sub base ($self) { 'http://fake:5232' }
    sub ping ($self) { 1 }
    sub add_book ($self, $email, $slug, %o) { $self->{acct}{$email}{$slug} = { name => $o{name} // ucfirst $slug, items => {} } }
    sub add ($self, $email, $slug, $file, $vcf) { $self->{acct}{$email}{$slug}{items}{$file} = { vcf => $vcf, etag => '"e' . ++$self->{seq} . '"' } }
    sub _href ($email, $slug, $file = undef) { return '/' . Hearth::Calendar::DAV::esc($email) . "/$slug/" . (defined $file ? Hearth::Calendar::DAV::esc($file) : '') }
    sub addressbooks ($self, $email) { my $acct = $self->{acct}{ lc $email } // {}; return [ sort { lc $a->{name} cmp lc $b->{name} } map { { href => _href(lc $email, $_), slug => $_, name => $acct->{$_}{name} } } keys %$acct ] }
    sub cards ($self, $email, $href) {
        push @{ $self->{calls} }, [ 'REPORT', $href ];
        my ($slug) = $href =~ m{/([^/]+)/$};
        my $b = $self->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to REPORT\n";
        return [ map { { href => _href(lc $email, $slug, $_), etag => $b->{items}{$_}{etag}, vcf => $b->{items}{$_}{vcf} } } sort keys %{ $b->{items} } ];
    }
}
my $dav = FakeDAV->new;
$dav->add_book('ann@home.test', 'contacts', name => 'Contacts');
$dav->add_book('ann@home.test', 'family', name => 'Família');
$dav->add_book('ann@home.test', 'trash', name => 'Trash');
my $i = 0;
for my $v (@cards) { $dav->add('ann@home.test', ($i++ == 4 ? 'family' : 'contacts'), "c$i.vcf", $v) }
$dav->add('ann@home.test', 'trash', 'gone.vcf', vcf('VERSION:3.0', 'UID:gone', 'FN:Gone Person', 'X-HEARTH-TRASHED:2026-12-01T00:00:00Z'));
sub app_as ($email, $d = $dav) {
    my $t = Test::Mojo->new('Hearth::Contacts::App');
    $t->app->hearth({ base_domain => 'home.test', features => { contacts => {}, calendar => { enabled => 1 }, login => { enabled => 1 } } });
    $t->app->dav($d);
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->header(Host => 'contacts.home.test'); $tx->req->headers->header('X-Hearth-Email' => $email); $tx->req->headers->header('X-Hearth-Account' => 1) });
    return $t;
}
my $ann = app_as('ann@home.test');
$ann->get_ok('/export')->status_is(200)->header_is('Content-Type' => 'text/vcard; charset=utf-8')->header_like('Content-Disposition' => qr/^attachment; filename="contacts-\d{4}-\d\d-\d\d\.vcf"$/)
    ->header_is('Cache-Control' => 'no-store')->header_is('X-Hearth-Contacts' => 5);
{
    my $n = 0; no warnings 'redefine'; my $orig = \&Mojolicious::Controller::write_chunk;
    local *Mojolicious::Controller::write_chunk = sub { $n++; goto &$orig };
    $ann->get_ok('/export')->status_is(200);
    is $n, 2, 'streamed with write_chunk: the cards (fewer than 250: one piece), then the end';
}
my $body = $ann->tx->res->body;
is scalar(() = $body =~ /BEGIN:VCARD/g), 5, 'GET /export: still vCard by default, every live card'; unlike $body, qr/Gone Person/, 'not the trash';
like Mojo::Util::decode('UTF-8', $body), qr/FN:王小明/, 'UTF-8 on the wire';
$ann->get_ok('/export?format=vcf')->status_is(200)->header_is('X-Hearth-Contacts' => 5);
$ann->get_ok('/export?format=vcard')->status_is(200)->header_is('Content-Type' => 'text/vcard; charset=utf-8', 'vcard is vcf');
$ann->get_ok('/export?format=csv')->status_is(200)->header_is('Content-Type' => 'text/csv; charset=utf-8; header=present')->header_like('Content-Disposition' => qr/filename="contacts-\d{4}-\d\d-\d\d\.csv"$/)
    ->content_like(qr/^Name,First Name,Middle Name,/);
unlike $ann->tx->res->body, qr/^\xEF\xBB\xBF/, 'no BOM';
$ann->get_ok('/export?format=csv&bom=1')->status_is(200); like $ann->tx->res->body, qr/^\xEF\xBB\xBFName,/, 'bom=1';
$ann->get_ok('/export?format=md')->status_is(200)->header_is('Content-Type' => 'text/markdown; charset=utf-8')->header_like('Content-Disposition' => qr/\.md"$/)->content_like(qr/^# Contacts\n\n5 contacts, exported/);
$ann->get_ok('/export?format=markdown')->status_is(200)->header_like('Content-Disposition' => qr/\.md"$/);
$ann->get_ok('/export?format=xml')->status_is(400)->content_is("format is vcf, csv or md\n");
$ann->get_ok('/export?book=nope')->status_is(404)->content_is("No such address book.\n");
$ann->get_ok('/export?book=trash')->status_is(404, 'the trash is no book to export');
$ann->get_ok('/export?format=csv&book=family')->status_is(200)->header_is('X-Hearth-Contacts' => 1)
    ->header_like('Content-Disposition' => qr/^attachment; filename="contacts-Fam_lia-\d{4}-\d\d-\d\d\.csv"; filename\*=UTF-8''contacts-Fam%C3%ADlia-\d{4}-\d\d-\d\d\.csv$/, 'the book\'s name in the file\'s, filename* for the accent');
$ann->get_ok('/export?format=md&label=Work')->status_is(200)->header_is('X-Hearth-Contacts' => 2)->content_like(qr/^# Contacts \(Work\)\n\n2 contacts/);
$ann->get_ok('/export?format=csv&q=acme')->status_is(200)->header_is('X-Hearth-Contacts' => 1)->header_like('Content-Disposition' => qr/contacts-acme-/);
$ann->get_ok('/export?starred=1')->status_is(200)->header_is('X-Hearth-Contacts' => 1);
$ann->get_ok('/export?label=nobody')->status_is(200)->header_is('X-Hearth-Contacts' => 0)->content_is('', 'nobody: an empty .vcf');

# the page: three buttons, the filters carried
$ann->get_ok('/export/choose')->status_is(200)->text_is('h2.hd' => 'Export')->text_like('main p.hint' => qr/^5 contacts, as a file/)
    ->element_exists('nav.sidenav a.is-active[href="/export/choose"]', 'the menu item, lit')
    ->element_exists('a.btn-primary[href="/export?format=vcf"][download]', 'vCard first, the default')->element_exists('a[href="/export?format=csv"]')->element_exists('a[href="/export?format=md"]')
    ->element_exists('a[href="/export?format=csv&bom=1"]', 'the Excel copy')->element_exists('select#book option[value="family"]', 'two books: a choice');
$ann->get_ok('/export/choose?label=Work&q=bob')->status_is(200)->text_like('main p.hint' => qr/^1 contact -- the label "Work", contacts matching "bob"/)
    ->element_exists('a[href="/export?format=md&label=Work&q=bob"]')->element_exists('input[type=hidden][name=label][value=Work]');
$ann->get_ok('/?label=Work')->status_is(200)->element_exists('a.export-these[href="/export/choose?label=Work"]', 'the list of a label offers its export');
$ann->get_ok('/')->status_is(200)->element_exists_not('a.export-these', 'the whole list: the menu does');
$ann->get_ok('/?label=Fam%C3%ADlia')->status_is(200)->element_exists('a.export-these[href="/export/choose?label=Fam%C3%ADlia"]', 'a label outside ASCII: escaped as UTF-8');
$ann->get_ok('/export/choose?label=Fam%C3%ADlia&q=z')->status_is(200)->element_exists('a[href="/export?format=csv&label=Fam%C3%ADlia&q=z"]', 'and so are the buttons');

# the JSON family: the same file, errors as JSON
$ann->get_ok('/api/export?format=csv&label=Work')->status_is(200)->header_is('Content-Type' => 'text/csv; charset=utf-8; header=present')->header_is('X-Hearth-Contacts' => 2);
$ann->get_ok('/api/export')->status_is(200)->header_is('Content-Type' => 'text/vcard; charset=utf-8');
$ann->get_ok('/api/export?format=pdf')->status_is(400)->json_is('/error' => 'format is vcf, csv or md');
$ann->get_ok('/api/export?book=nope')->status_is(404)->json_is('/error' => 'No such address book.');
{
    package DownDAV; our @ISA = ('FakeDAV'); sub addressbooks { die "the calendar server answered 500 to PROPFIND\n" }
}
my $down = app_as('ann@home.test', bless({ acct => {} }, 'DownDAV'));
$down->get_ok('/api/export')->status_is(503)->json_like('/error' => qr/did not answer/);
$down->get_ok('/export')->status_is(503);

# the full round trip through the page: export as CSV, import it into another account, export that as CSV again -- the same file
{
    my $csv = do { $ann->get_ok('/export?format=csv'); $ann->tx->res->body };
    $dav->add_book('bea@home.test', 'contacts', name => 'Contacts');
    my $w = Hearth::Contacts::Import->new(dav => (bless { inner => $dav }, 'PutDAV'), email => 'bea@home.test')->prepare;
    my $text = Hearth::Contacts::Import::decode_text($csv);
    my $st = $w->run(next => Hearth::Contacts::Import::cards(text => \$text, kind => 'csv'));
    is $st->{added}, 5, 'imported into a fresh book: five';
    my $bea = app_as('bea@home.test');
    $bea->get_ok('/export?format=csv')->status_is(200);
    is $bea->tx->res->body, $csv, 'exported again: byte for byte the same CSV';
    $st = Hearth::Contacts::Import->new(dav => (bless { inner => $dav }, 'PutDAV'), email => 'bea@home.test')->prepare->run(next => Hearth::Contacts::Import::cards(text => \$text, kind => 'csv'));
    is_deeply [ @$st{qw(added skipped)} ], [ 0, 5 ], 'and the same file imported twice adds nothing';
    package PutDAV;
    our $AUTOLOAD;
    sub put ($self, $email, $href, $vcf, %o) { my ($slug, $file) = $href =~ m{/([^/]+)/([^/]+)$}; my $b = $self->{inner}{acct}{ lc $email }{$slug}; return { stale => 1 } if $b->{items}{$file}; $self->{inner}->add(lc $email, $slug, $file, $vcf); return { etag => '"x"' } }
    sub AUTOLOAD { my $self = shift; my $m = $AUTOLOAD =~ s/.*:://r; return if $m eq 'DESTROY'; return $self->{inner}->$m(@_) }
    sub can ($self, $m) { return $m eq 'warm' ? undef : $self->SUPER::can($m) // FakeDAV->can($m) }
}

# ---- (4) the API: contacts-export relayed to /api/export, the query along, the file passed through
{
    package FakeStore;
    my %ann = (account_id => 1, email => 'ann@example.com', display_name => 'Ann', roles => ['user'], status => 'active', expires_at => '2027-01-01 00:00:00+00');
    sub new { bless { tokens => { ('r' x 48) => { %ann, kind => 'personal', scope => 'read', name => 'phone', session_id => undef } } }, shift }
    sub api_token_resolve ($self, $raw) { my $t = $self->{tokens}{$raw} or return undef; return { %$t } }
    sub _audit { 1 } sub count_sessions { 1 } sub dbh { undef } sub token_refused { 1 }
    package FakeApps;
    use Mojo::Base 'Mojolicious', -signatures;
    our @SEEN;
    sub startup ($self) {
        $self->mode('production');
        $self->routes->any('/*whatever' => { whatever => '' } => sub ($c) {
            push @SEEN, { path => $c->req->url->path->to_string, query => $c->req->url->query->to_string };
            $c->res->headers->content_type('text/csv; charset=utf-8; header=present');
            $c->res->headers->content_disposition(q{attachment; filename="contacts-Fam_lia-2026-12-31.csv"; filename*=UTF-8''contacts-Fam%C3%ADlia-2026-12-31.csv});
            $c->res->headers->header('X-Hearth-Contacts' => 1);
            $c->res->headers->header('X-Content-Type-Options' => 'nosniff');
            return $c->render(data => "Name,UID\r\nAnn,a1\r\n");
        });
    }
}
sub free_port () { my $s = IO::Socket::IP->new(LocalHost => '127.0.0.1', LocalPort => 0, Listen => 1, ReuseAddr => 1) or die "no port: $@"; my $p = $s->sockport; close $s; return $p }
my $port = free_port();
my $fake = Mojo::Server::Daemon->new(app => FakeApps->new, listen => [ "http://127.0.0.1:$port" ], silent => 1)->start;
my $t = Test::Mojo->new('Hearth::API::App');
$t->ua->ioloop(Mojo::IOLoop->singleton); $t->ua->server->ioloop(Mojo::IOLoop->singleton);
$t->app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {} } });
$t->app->identity(FakeStore->new);
$t->app->relay(Hearth::API::Relay->new(app => $t->app, scheme => 'http', port => $port, nodes_for => sub ($f) { [ { address => '127.0.0.1', name => 'node-a' } ] }));
my %read = (Authorization => 'Bearer ' . ('r' x 48));
$t->get_ok('/api/v1' => \%read)->status_is(200);
my ($rec) = grep { $_->{id} eq 'contacts-export' } @{ $t->tx->res->json->{abilities} };
ok $rec, 'contacts-export is in a plain account\'s index'; is $rec->{path}, '/api/v1/contacts/export'; is $rec->{scope}, 'read'; is $rec->{method}, 'GET';
$t->get_ok('/api/v1/contacts/export?format=csv&book=family&bom=1' => \%read)->status_is(200)->header_is('Content-Type' => 'text/csv; charset=utf-8; header=present')
    ->header_like('Content-Disposition' => qr/filename\*=UTF-8''contacts-Fam%C3%ADlia/)->header_is('X-Hearth-Contacts' => 1)->content_is("Name,UID\r\nAnn,a1\r\n", 'the file passed through');
is $FakeApps::SEEN[-1]{path}, '/api/export', 'relayed to the app\'s /api/export'; is $FakeApps::SEEN[-1]{query}, 'format=csv&book=family&bom=1', 'with the query as it came';
$t->get_ok('/api/v1/contacts/export' => \%read)->status_is(200); is $FakeApps::SEEN[-1]{query}, '', 'no query: the app\'s default (vcf)';
$t->get_ok('/api/v1/contacts/export')->status_is(401, 'no token: refused before anything is relayed');
require Hearth::API::CLI;
like Hearth::API::CLI::usage($rec), qr/^hearth-cli contacts export \[--format <value>\].*\[-o <file>\]$/, 'hearth-cli contacts export [--format ...] [-o <file>]';
$fake->stop;

# ---- (5) 5,000 cards: the page's three formats, timed
{
    my $big = FakeDAV->new;
    $big->add_book('cy@home.test', 'contacts', name => 'Contacts');
    for my $n (1 .. 5000) {
        $big->add('cy@home.test', 'contacts', "b$n.vcf", vcf('VERSION:3.0', "UID:big-$n", "N:Nüñez$n;Zoë;;;", "FN:Zoë Nüñez$n", "EMAIL;TYPE=HOME:z$n\@example.org", "EMAIL;TYPE=WORK:w$n\@work.example",
                                                         "TEL;TYPE=CELL:+1 555 01$n", "ORG:Acme $n", "NOTE:note $n", ($n % 3 ? 'CATEGORIES:Friends' : 'CATEGORIES:Work,Starred')));
    }
    my $cy = app_as('cy@home.test', $big);
    for my $f (qw(vcf csv md)) {
        my $t0 = Time::HiRes::time;
        $cy->get_ok("/export?format=$f")->status_is(200)->header_is('X-Hearth-Contacts' => 5000);
        my $s = Time::HiRes::time - $t0;
        my $len = length $cy->tx->res->body;
        diag sprintf('5,000 contacts as %s: %.2f s, %.1f MB', $f, $s, $len / 1048576);
        cmp_ok $s, '<', 60, "5,000 contacts as $f well inside a minute";
    }
    like Mojo::Util::decode('UTF-8', $cy->tx->res->body), qr/\n\| Zoë Nüñez1 \|[^\n]*\n\| Zoë Nüñez10 \|/, 'the table sorted by name';
}

# ---- (6) the export reads the daemon's cache (Hearth::Contacts::Cache): a warm book is asked only what changed, the changed
# cards are parsed a slice at a time on the event loop, and the file is the same bytes as one made from the cards read afresh
{
    package SyncDAV; our @ISA = ('FakeDAV');
    # sync-collection as Radicale answers it: no token (or one it forgot) = every card; a known token = what changed since
    sub sync ($self, $email, $href, $token = undef) {
        my ($slug) = $href =~ m{/([^/]+)/$};
        my $b = $self->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to REPORT\n";
        my %now = map { (FakeDAV::_href(lc $email, $slug, $_) => $b->{items}{$_}) } keys %{ $b->{items} };
        my $then = defined $token ? $self->{snap}{$token} : undef;
        my $new = 'tok' . ++$self->{tok};
        $self->{snap}{$new} = { map { ($_ => $now{$_}{etag}) } keys %now };
        my $full = $then ? 0 : 1;
        push @{ $self->{calls} }, [ $full ? 'SYNC-FULL' : 'SYNC-DELTA', $href ];
        my @changed = map { { href => $_, etag => $now{$_}{etag}, vcf => $now{$_}{vcf} } } grep { $full || ($then->{$_} // '') ne $now{$_}{etag} } sort keys %now;
        return { full => $full, token => $new, changed => \@changed, removed => ($full ? [] : [ grep { !$now{$_} } sort keys %$then ]) };
    }
    sub cards ($self, @a) { die "a warm cache never reads a whole book\n" }
}
my $sd = SyncDAV->new;
$sd->add_book('dee@home.test', 'contacts', name => 'Contacts');
$sd->add_book('dee@home.test', 'family', name => 'Família');
my $j = 0;
for my $v (@cards) { $sd->add('dee@home.test', ($j++ == 4 ? 'family' : 'contacts'), "c$j.vcf", $v) }
my $dee = app_as('dee@home.test', $sd);
require Hearth::Contacts::Cache;
$dee->app->cache(Hearth::Contacts::Cache->new(slice => 2));
my $slices = 0;
{ no warnings 'redefine'; my $orig = \&Hearth::Contacts::Cache::_apply; *Hearth::Contacts::Cache::_apply = sub { $slices++ if $_[4] > $_[3]; goto &$orig } }
my $ref = sub ($f, @v) { Hearth::Contacts::Export->new(format => $f, rows => sorted(map { row($_) } @v), now => time)->bytes };
my %first;
for my $f (qw(vcf csv md)) { $dee->get_ok("/export?format=$f")->status_is(200)->header_is('X-Hearth-Contacts' => 5); $first{$f} = $dee->tx->res->body }
is scalar(grep { $_->[0] eq 'SYNC-FULL' } @{ $sd->{calls} }), 2, 'the first export read each book once in full (a sync without a token)';
is scalar(grep { $_->[0] eq 'SYNC-DELTA' } @{ $sd->{calls} }), 4, 'the next two asked each book only what changed';
is $slices, 3, 'the four cards of the first book parsed two at a time (two slices, a turn of the loop between), the second book\'s one in one';
is $first{vcf}, $ref->('vcf', @cards), 'the .vcf from the cache: the same bytes as from the cards read afresh';
is $first{csv}, $ref->('csv', @cards), 'the CSV too';
$dee->get_ok('/export?format=csv')->status_is(200); is $dee->tx->res->body, $first{csv}, 'exported again from the warm cache: byte for byte the same';
is $slices, 3, 'nothing changed: nothing parsed again';
# a card changed, one deleted, one added on the server (a phone's sync): the next export carries exactly that
my @now = @cards;
$now[2] = vcf('VERSION:4.0', 'UID:urn:uuid:5a3b-4', 'FN:Bob Four-Changed', 'N:Four-Changed;Bob;;;', 'EMAIL;TYPE=work;PREF=1:bob@four.example', 'CATEGORIES:Work,Starred');
$sd->add('dee@home.test', 'contacts', 'c3.vcf', $now[2]);
delete $sd->{acct}{'dee@home.test'}{contacts}{items}{'c4.vcf'}; splice @now, 3, 1;
my $added = vcf('VERSION:3.0', 'UID:new-7', 'FN:Neu Person', 'EMAIL:neu@example.de', 'CATEGORIES:Work');
$sd->add('dee@home.test', 'contacts', 'c7.vcf', $added); push @now, $added;
my $calls = scalar @{ $sd->{calls} };
$dee->get_ok('/export?format=csv')->status_is(200)->header_is('X-Hearth-Contacts' => 5);
is $dee->tx->res->body, $ref->('csv', @now), 'after the change: the same bytes as a fresh read of the server';
is_deeply [ map { $_->[0] } @{ $sd->{calls} }[ $calls .. $#{ $sd->{calls} } ] ], [qw(SYNC-DELTA SYNC-DELTA)], 'still only the changes asked for';
is $slices, 4, 'the two changed cards: one slice';
# the filters and the count over the cached rows
$dee->get_ok('/export?format=md&label=Work')->status_is(200)->header_is('X-Hearth-Contacts' => 3)->content_like(qr/^# Contacts \(Work\)\n\n3 contacts/, 'the label: hostile-2, the changed Bob, the new card');
$dee->get_ok('/export?starred=1')->status_is(200)->header_is('X-Hearth-Contacts' => 2, 'favorites: Zoë and the changed Bob');
$dee->get_ok('/export?q=four-changed')->status_is(200)->header_is('X-Hearth-Contacts' => 1)->content_like(qr/FN:Bob Four-Changed/);
$dee->get_ok('/export?q=just+a+shop')->status_is(200)->header_is('X-Hearth-Contacts' => 0, 'the deleted card is gone from the cache too');
$dee->get_ok('/export?format=csv&book=family')->status_is(200)->header_is('X-Hearth-Contacts' => 1);
$dee->get_ok('/api/export?format=md&q=neu')->status_is(200)->header_is('X-Hearth-Contacts' => 1);
# the CSV round trip from the cache: imported into an empty account, exported again, the same file
{
    my $csv = $ref->('csv', @now);
    my $rt = SyncDAV->new; $rt->add_book('eve@home.test', 'contacts', name => 'Contacts');
    my $txt = Hearth::Contacts::Import::decode_text($csv);
    my $it = Hearth::Contacts::Import::cards(text => \$txt, kind => 'csv');
    my $k = 0; while (my ($n, $card) = $it->()) { $rt->add('eve@home.test', 'contacts', 'r' . ++$k . '.vcf', $card->to_string) }
    is $k, 5, 'five cards back from the CSV';
    my $eve = app_as('eve@home.test', $rt);
    $eve->get_ok('/export?format=csv')->status_is(200)->header_is('X-Hearth-Contacts' => 5);
    is $eve->tx->res->body, $csv, 'the CSV imported into a fresh account exports as the same bytes (through the cache)';
    $eve->get_ok('/export?format=csv')->status_is(200); is $eve->tx->res->body, $csv, 'and again from the warm cache';
}
# cards as Google's vCard export writes them (found on hearth-sb53 with 3,000 of them): CATEGORIES:myContacts on every card and
# a phone's custom label as item1.X-ABLabel -- exported as CSV, imported, exported again: the same file, the label kept
{
    my @g = (vcf('VERSION:3.0', 'UID:g-1', 'FN:Anna Brontë', 'N:Brontë;Anna;;;', 'EMAIL;TYPE=INTERNET;TYPE=HOME:anna@example.org', 'TEL;TYPE=CELL:+1 555 110 0110',
                 'item1.TEL:+44 20 7946 0110', 'item1.X-ABLabel:Büro', 'item2.EMAIL;TYPE=INTERNET:a@verein.example', 'item2.X-ABLabel:Verein', 'CATEGORIES:myContacts,Friends,starred'),
             vcf('VERSION:3.0', 'UID:g-2', 'FN:Bob Plain', 'TEL;TYPE=CELL,pref:+1 555 000 0002', 'item1.TEL:+1 555 000 0003', 'item1.X-ABLabel:_$!<Other>!$_', 'CATEGORIES:myContacts'));
    my $csv = $ref->('csv', @g);
    my ($anna) = grep { /^Anna/ } split /\r\n/, Mojo::Util::decode('UTF-8', $csv);
    like $anna, qr/,\* myContacts ::: \* starred ::: Friends,/, 'myContacts written once, as Google does (the card\'s own CATEGORIES:myContacts not again)';
    like $anna, qr/,Büro,'\+44 20 7946 0110,/, 'the custom label as the phone\'s label';
    my $txt = Hearth::Contacts::Import::decode_text($csv);
    my $it = Hearth::Contacts::Import::cards(text => \$txt, kind => 'csv');
    my %back; while (my ($n, $card) = $it->()) { $back{ $card->uid } = $card }
    my ($bt) = grep { $_->{value} eq '+44 20 7946 0110' } $back{'g-1'}->tels; is $bt->{label}, 'Büro', 'imported: the label kept (itemN.X-ABLabel)';
    my ($be) = grep { $_->{value} eq 'a@verein.example' } $back{'g-1'}->emails; is $be->{label}, 'Verein', 'an email\'s too';
    unlike $back{'g-2'}->to_string, qr/X-ABLABEL/i, 'Other is no label';
    is Hearth::Contacts::Export->new(format => 'csv', rows => sorted(map { row($_->to_string) } values %back), now => time)->bytes, $csv, 'exported again: byte for byte the same file';
}
# a person who leaves while Radicale is still answering (nginx gives up after 30 s; found on hearth-sb53 after a big import):
# the sync finishes into the cache, nothing is answered, nothing dies unhandled, and the next look is served from the cache
{
    package SlowDAV; our @ISA = ('SyncDAV');
    sub sync_p ($self, @a) { my $s = $self->sync(@a); my $p = Mojo::Promise->new; Mojo::IOLoop->timer(0.6 => sub { $p->resolve($s) }); return $p }
}
{
    require Mojo::Promise;
    my $sl = SlowDAV->new; $sl->add_book('fay@home.test', 'contacts', name => 'Contacts');
    my $k = 0; $sl->add('fay@home.test', 'contacts', 'f' . ++$k . '.vcf', $_) for @cards;
    my $fay = app_as('fay@home.test', $sl);
    my @logged; $fay->app->log->level('info'); $fay->app->log->unsubscribe('message'); $fay->app->log->on(message => sub ($l, $level, @m) { push @logged, [ $level, "@m" ] });
    my @warned; local $SIG{__WARN__} = sub { push @warned, "@_" };
    for my $path ('/export?format=csv', '/api/export?format=csv', '/') {
        $fay->ua->request_timeout(0.2);
        my $tx = $fay->ua->get($path);
        like $tx->error && $tx->error->{message}, qr/timeout/i, "$path: the client gave up first";
        $fay->ua->request_timeout(0);
        Mojo::Promise->timer(0.8)->wait;     # the sync comes back to a request that is gone
    }
    is_deeply [ grep { $_->[0] eq 'error' || $_->[0] eq 'fatal' } @logged ], [], 'nothing logged as an error';
    is_deeply [ grep { /Unhandled rejected promise|already destroyed/ } @warned ], [], 'no unhandled rejection';
    $fay->get_ok('/export?format=csv')->status_is(200)->header_is('X-Hearth-Contacts' => 5);
    is $fay->tx->res->body, $ref->('csv', @cards), 'the next look: the file, from what the cache kept';
}

done_testing;
