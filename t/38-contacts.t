# The contacts app (Hearth::Contacts::App under Test::Mojo with a fake CardDAV client): the vCard
# round trips (3.0, 4.0, folding, a photo, unknown X- properties kept), Google's CSV, the list (Favorites
# first, then alphabetical), search, labels with counts, the card, create / edit / star / trash / restore /
# merge / import / export over CardDAV (PUT bodies, If-Match, a stale edit refused), Merge & fix's "not duplicates"
# memory on the cards, a photo that is a link (http(s) only), the birthdays page (next occurrence, the year wrap,
# 29 February, the age only with a year, the badge), and the CLI module (verbs, the site, accounts, import, export,
# purge, the launcher tile, the manifest).
use v5.36;
use utf8;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic);
use Hearth::Contacts::VCard qw(parse_vcards from_google_csv normal_phone);
use Hearth::Calendar::ICal ();
use Hearth::Storage;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
require Hearth::Contacts::App;
require Hearth::Contacts;
require Hearth::CLI;
require Mojo::JSON;
require Hearth::Calendar::DAV;

sub vcf (@lines) { return join '', map { "$_\r\n" } 'BEGIN:VCARD', @lines, 'END:VCARD' }

# ---- the vCard module: 3.0 as a phone writes it, 4.0, folding, the photo, what the page does not know kept
{
    my $apple = vcf('VERSION:3.0', 'PRODID:-//Apple Inc.//iOS 17.0//EN', 'N:Example;Zoë;Q.;Dr.;Jr.', 'FN:Dr. Zoë Q. Example Jr.', 'ORG:Acme\, Inc.;Sales', 'TITLE:Engineer',
                    'item1.EMAIL;type=INTERNET;type=pref:zoe@example.org', 'item1.X-ABLabel:_$!<Other>!$_', 'EMAIL;type=INTERNET;type=WORK:z@work.example', 'TEL;type=CELL;type=VOICE;type=pref:+1 (555) 010-0100', 'TEL;HOME:555 0101',
                    'ADR;type=HOME:;;1 Main St\nApt 2;Springfield;IL;62701;USA', 'BDAY;X-APPLE-OMIT-YEAR=1604:1604-04-12', 'NOTE:Line one\nLine two\, with a comma', 'CATEGORIES:Friends,Starred', 'URL;type=pref:https://zoe.example/',
                    'X-ANDROID-CUSTOM:vnd.android.cursor.item/nickname;Zo;1;;;;;;;;;;;;;', 'PHOTO;ENCODING=b;TYPE=JPEG:' . ('/9j/' x 30), ' ' . ('/9j/' x 10), 'UID:abc-123', 'REV:2026-01-02T03:04:05Z');
    my ($c) = parse_vcards($apple);
    is $c->version, '3.0'; is $c->uid, 'abc-123'; is $c->fn, 'Dr. Zoë Q. Example Jr.'; is_deeply $c->n, { family => 'Example', given => 'Zoë', additional => 'Q.', prefix => 'Dr.', suffix => 'Jr.' }, 'N split, unescaped';
    is $c->org, 'Acme, Inc.'; is_deeply [ $c->org_units ], ['Sales']; is $c->title, 'Engineer'; is $c->display_name, 'Dr. Zoë Q. Example Jr.'; is $c->initial, 'D';
    is_deeply [ map { [ @$_{qw(value type pref label)} ] } $c->emails ], [ [ 'zoe@example.org', 'other', 1, 'Other' ], [ 'z@work.example', 'work', 0, '' ] ], 'emails with type, pref and the Apple label of the group';
    is_deeply [ map { [ @$_{qw(value type pref)} ] } $c->tels ], [ [ '+1 (555) 010-0100', 'cell', 1 ], [ '555 0101', 'home', 0 ] ], 'phones as typed, the v2.1-style bare HOME understood';
    is_deeply [ map { [ $_->{type}, $_->{text} ] } $c->adrs ], [ [ 'home', "1 Main St\nApt 2\nSpringfield IL 62701\nUSA" ] ], 'the address laid out';
    is $c->bday, '--04-12', 'Apple\'s placeholder year is no year'; is $c->note, "Line one\nLine two, with a comma"; is_deeply [ $c->categories ], [ 'Friends', 'Starred' ]; is_deeply [ $c->labels ], ['Friends']; ok $c->starred;
    is_deeply [ map { $_->{value} } $c->urls ], ['https://zoe.example/'];
    is $c->photo->{mime}, 'image/jpeg'; is length($c->photo->{data}), 120, 'the folded photo decoded';
    is $c->to_string, join('', map { Hearth::Calendar::ICal::fold($_) . "\r\n" } split /\r\n/, $apple =~ s/\r\n //gr), 'written back as it came (refolded at 75 characters)';
    $c->set_fn('Zoe Example'); $c->set_emails([ { value => 'new@example.org', type => 'home', pref => 1 } ]); $c->set_starred(0); $c->set_bday('1985-04-12'); $c->set_adrs([]); $c->touch;
    my $out = $c->to_string;
    like $out, qr/\r\nFN:Zoe Example\r\nORG:Acme\\, Inc\.;Sales\r\nTITLE:Engineer\r\nEMAIL;TYPE=home,pref:new\@example\.org\r\nitem1\.X-ABLabel:_\$!<Other>!\$_\r\nTEL;type=CELL;type=VOICE;type=pref:\+1 \(555\) 010-0100\r\nTEL;HOME:555 0101\r\nBDAY:1985-04-12\r\nNOTE:/, 'the edited properties in place of the old ones, the rest byte for byte';
    like $out, qr/\r\nCATEGORIES:Friends\r\n/, 'Starred taken off, the label kept'; like $out, qr/\r\nX-ANDROID-CUSTOM:vnd\.android\.cursor\.item\/nickname;Zo;1;;;;;;;;;;;;;\r\nPHOTO;ENCODING=b;TYPE=JPEG:/, 'the X- property and the photo untouched';
    like $out, qr/\r\nREV:\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\r\nEND:VCARD\r\n$/, 'REV now, in 3.0\'s form'; unlike $out, qr/ADR/, 'an emptied list goes';
    is_deeply [ map { $_->{value} } $c->emails ], ['new@example.org'];
    # 4.0: PREF=1, a data: photo, BDAY without dashes, KIND and a URL photo
    my $v4 = vcf('VERSION:4.0', 'UID:urn:uuid:5a3b', 'FN:Bob Four', 'N:Four;Bob;;;', 'EMAIL;TYPE=work;PREF=1:bob@four.example', 'TEL;VALUE=uri;TYPE="voice,cell":tel:+15550199', 'BDAY:19900102', 'PHOTO:data:image/png;base64,iVBORw0KGgo=', 'KIND:individual', 'CATEGORIES:Work');
    my ($d) = parse_vcards($v4);
    is $d->version, '4.0'; is_deeply [ map { [ @$_{qw(value type pref)} ] } $d->emails ], [ [ 'bob@four.example', 'work', 1 ] ], 'PREF=1'; is_deeply [ map { [ @$_{qw(value type)} ] } $d->tels ], [ [ 'tel:+15550199', 'cell' ] ], 'a quoted TYPE list';
    is $d->bday, '1990-01-02'; is $d->photo->{mime}, 'image/png'; is $d->photo->{data}, "\x89PNG\r\n\x1a\n", 'a data: URI photo';
    $d->set_bday('--03-04'); $d->set_tels([ { value => '+1 555 0199', type => 'cell', pref => 1 } ]); $d->set_photo('image/gif', 'GIF89a');
    like $d->to_string, qr/\r\nTEL;PREF=1;TYPE=cell:\+1 555 0199\r\nBDAY:--0304\r\nPHOTO:data:image\/gif;base64,R0lGODlh\r\nKIND:individual\r\n/, '4.0 forms: PREF=1, --MMDD, a data: photo';
    is Hearth::Contacts::VCard->new(uid => 'x1')->to_string, "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:x1\r\nPRODID:-//Hearth//contacts//EN\r\nEND:VCARD\r\n", 'a new card is 3.0';
    my ($e) = parse_vcards("BEGIN:VCARD\nVERSION:3.0\nFN:Long Name " . ('x' x 100) . "\nTEL:1\nEND:VCARD\n");
    like $e->to_string, qr/^FN:Long Name x{62}\r\n x{38}\r\n/m, 'LF input; a long line folded on the way out';
    is $e->display_name, 'Long Name ' . ('x' x 100);
    my ($nameless) = parse_vcards(vcf('VERSION:3.0', 'TEL:+1 555 0100')); is $nameless->display_name, '+1 555 0100', 'no name: the number stands in'; is $nameless->initial, '1';
    my ($org) = parse_vcards(vcf('VERSION:3.0', 'ORG:Shop', 'N:;;;;')); is $org->display_name, 'Shop', 'no name: the company';
    is_deeply [ parse_vcards("nothing here") ], [], 'no VCARD: no cards';
    is scalar(() = parse_vcards(vcf('VERSION:3.0', 'FN:A') . vcf('VERSION:3.0', 'FN:B'))), 2, 'two cards in one file';
    is normal_phone('+1 (816) 204-5705'), '8162045705'; is normal_phone('816 204 5705'), '8162045705', 'a phone compares by its last ten digits';
    # Google's CSV, both shapes
    my $old = qq{Name,Given Name,Additional Name,Family Name,Nickname,Birthday,Notes,Group Membership,E-mail 1 - Type,E-mail 1 - Value,E-mail 2 - Type,E-mail 2 - Value,Phone 1 - Type,Phone 1 - Value,Address 1 - Type,Address 1 - Formatted,Address 1 - Street,Address 1 - City,Address 1 - PO Box,Address 1 - Region,Address 1 - Postal Code,Address 1 - Country,Address 1 - Extended Address,Organization 1 - Type,Organization 1 - Name,Organization 1 - Yomi Name,Organization 1 - Title,Organization 1 - Department,Website 1 - Type,Website 1 - Value\r\n}
           . qq{Aaron Becker,Aaron,,Becker,,1985-04-12,"Met at the fair, ""twice""",* myContacts ::: * starred ::: * Friends,* Home,aaron\@example.org,Work,ab\@work.example,Mobile,+1 816 204 5705,Home,"1 Main St\nSpringfield, IL 62701",1 Main St,Springfield,,IL,62701,USA,,,Acme,,Engineer,,Profile,https://aaron.example/\r\n}
           . qq{10 10 Taxi,,,,,,,* myContacts,,,,,Main,+1 913 647 0010,,,,,,,,,,,,,,,,\r\n,,,,,,,,,,,,,,,,,,,,,,,,,,,,,\r\n};
    my @g = from_google_csv($old);
    is scalar @g, 2, 'two rows with something in them';
    my $t = $g[0]->to_string;
    like $t, qr/^BEGIN:VCARD\r\nVERSION:3\.0\r\nUID:hearth-[0-9a-f]{32}\r\nPRODID:-\/\/Hearth\/\/contacts\/\/EN\r\nFN:Aaron Becker\r\nN:Becker;Aaron;;;\r\nORG:Acme\r\nTITLE:Engineer\r\nBDAY:1985-04-12\r\nNOTE:Met at the fair\\, "twice"\r\nEMAIL;TYPE=home,pref:aaron\@example\.org\r\nEMAIL;TYPE=work:ab\@work\.example\r\nTEL;TYPE=cell:\+1 816 204 5705\r\nADR;TYPE=home:;;1 Main St;Springfield;IL;62701;USA\r\nURL:https:\/\/aaron\.example\/\r\nCATEGORIES:Starred,Friends\r\nREV:/, 'the old shape mapped: name parts, types (Google\'s * marks the primary one), address, labels (myContacts dropped, starred is Starred)';
    is $g[1]->fn, '10 10 Taxi'; is_deeply [ map { [ @$_{qw(value type)} ] } $g[1]->tels ], [ [ '+1 913 647 0010', 'main' ] ];
    is_deeply [ from_google_csv($old) ]->[0]->uid, $g[0]->uid, 'the UID comes from the row: the same export twice finds its cards';
    my $new = qq{First Name,Middle Name,Last Name,Phonetic First Name,Phonetic Middle Name,Phonetic Last Name,Name Prefix,Name Suffix,Nickname,File As,Organization Name,Organization Title,Organization Department,Birthday,Notes,Photo,Labels,E-mail 1 - Label,E-mail 1 - Value,Phone 1 - Label,Phone 1 - Value,Address 1 - Label,Address 1 - Formatted,Address 1 - Street,Address 1 - City,Address 1 - PO Box,Address 1 - Region,Address 1 - Postal Code,Address 1 - Country,Address 1 - Extended Address\r\n}
           . qq{Kristine,,Kelly,,,,,,Kris,,,,, --04-12,,https://photo.example/x.jpg,* starred ::: * myContacts,* Home,kristine.kelly\@example.org,Mobile,+14068616129,,,,,,,,,\r\n};
    my ($k) = from_google_csv($new);
    is $k->fn, 'Kristine Kelly'; is $k->nickname, 'Kris'; is $k->bday, '--04-12'; ok $k->starred, 'the 2023 shape: Labels, - Label columns'; ok !$k->photo, 'a photo URL is not carried';
    is_deeply [ map { [ @$_{qw(value type)} ] } $k->emails ], [ [ 'kristine.kelly@example.org', 'home' ] ];
    ok Hearth::Contacts::VCard::is_google_csv($new); ok !Hearth::Contacts::VCard::is_google_csv("a,b\n1,2\n");
    my ($cards, $kind) = Hearth::Contacts::Book::parse_import($old, 'export.csv'); is scalar @$cards, 2; like $kind, qr/Google CSV/;
    ($cards) = Hearth::Contacts::Book::parse_import($apple, 'phone.vcf'); is scalar @$cards, 1;
    ($cards) = Hearth::Contacts::Book::parse_import($new); is scalar @$cards, 1, 'without a name, told by the content';
    is Hearth::Contacts::Book::card_file('abc-123'), 'abc-123.vcf'; like Hearth::Contacts::Book::card_file('urn:uuid:5a3b'), qr/^urn_uuid_5a3b-[0-9a-f]{8}\.vcf$/, 'a UID that is not a plain file name is made one, kept apart';
    # a photo that is a link: http(s) is one, nothing else is
    is_deeply Hearth::Contacts::VCard->parse(vcf('VERSION:4.0', 'PHOTO;VALUE=URI:HTTPS://photos.example/a.jpg'))->photo, { uri => 'HTTPS://photos.example/a.jpg' }, 'an https: link, whatever the case';
    is_deeply Hearth::Contacts::VCard->parse(vcf('VERSION:3.0', 'PHOTO;VALUE=uri:http://photos.example/a.jpg'))->photo, { uri => 'http://photos.example/a.jpg' }, 'an http: one';
    for my $bad ('javascript:alert(1)', 'data:text/html,<b>x</b>', 'file:///etc/passwd', 'ftp://photos.example/a.png', 'https:no-slashes', '//photos.example/a.jpg') {
        ok !Hearth::Contacts::VCard->parse(vcf('VERSION:3.0', "PHOTO;VALUE=URI:$bad"))->photo, "'$bad' is no photo";
    }
    # the not-duplicate memory: one X-HEARTH-NOT-DUP line per other card, never twice, left out of an export
    my $nd = Hearth::Contacts::VCard->new(uid => 'nd1'); $nd->set_fn('Pat');
    is_deeply [ $nd->not_dups ], [], 'none yet';
    $nd->add_not_dup('nd2'); $nd->add_not_dup('nd3'); $nd->add_not_dup('nd2');
    is_deeply [ $nd->not_dups ], [ 'nd2', 'nd3' ], 'two others remembered, the repeat not twice';
    like $nd->to_string, qr/\r\nFN:Pat\r\nX-HEARTH-NOT-DUP:nd2\r\nX-HEARTH-NOT-DUP:nd3\r\nEND:VCARD\r\n$/, 'stored as one line each';
    is $nd->export_string, "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:nd1\r\nPRODID:-//Hearth//contacts//EN\r\nFN:Pat\r\nEND:VCARD\r\n", 'the export leaves them out';
    is_deeply [ $nd->not_dups ], [ 'nd2', 'nd3' ], 'and the card itself keeps them';
    is_deeply [ Hearth::Contacts::VCard->parse(vcf('VERSION:3.0', 'FN:X', 'X-HEARTH-NOT-DUP: nd9 ', 'X-HEARTH-NOT-DUP:'))->not_dups ], ['nd9'], 'read back trimmed, an empty one ignored';
}

# ---- the next time a birthday comes round: the year wrap, 29 February, the age only with a year
{
    my $next = \&Hearth::Contacts::App::Controller::Main::next_birthday;
    my $day = sub (@ymd) { Hearth::Calendar::ICal::days_from_ymd(@ymd) };
    my $dec12 = $day->(2026, 12, 12);
    is_deeply $next->('1985-04-12', $dec12), { days => $day->(2027, 4, 12), ymd => [ 2027, 4, 12 ], age => 42 }, 'past this year: next year, the age turned then';
    is_deeply $next->('--12-12', $dec12), { days => $dec12, ymd => [ 2026, 12, 12 ], age => undef }, 'today counts as coming; no year, no age';
    is_deeply $next->('1990-12-31', $dec12), { days => $day->(2026, 12, 31), ymd => [ 2026, 12, 31 ], age => 36 }, 'later this year';
    is_deeply $next->('2026-12-20', $dec12)->{age}, undef, 'born this year: no age 0 shown';
    is_deeply $next->('2026-06-01', $dec12), { days => $day->(2027, 6, 1), ymd => [ 2027, 6, 1 ], age => 1 }, 'the first birthday is next year';
    is_deeply $next->('2000-02-29', $day->(2028, 2, 29)), { days => $day->(2028, 2, 29), ymd => [ 2028, 2, 29 ], age => 28 }, '29 February in a leap year, today';
    is_deeply $next->('2000-02-29', $day->(2027, 2, 1)), { days => $day->(2027, 2, 28), ymd => [ 2027, 2, 28 ], age => 27 }, '29 February in a year without one: the 28th';
    is_deeply $next->('2000-02-29', $day->(2027, 3, 1)), { days => $day->(2028, 2, 29), ymd => [ 2028, 2, 29 ], age => 28 }, 'past it: the real day next year';
    is_deeply $next->('--02-29', $day->(2027, 2, 28)), { days => $day->(2027, 2, 28), ymd => [ 2027, 2, 28 ], age => undef }, 'the 28th is today, so today';
    ok !defined $next->($_, $dec12), "'$_' is not a birthday" for '', '2000-13-01', '2000-01-00', 'nonsense', '1985-4-12';
    ok !Hearth::Contacts::App::Controller::Main::_photo_link({ uri => 'javascript:alert(1)' }), 'the page would not link a javascript: photo even if the parser passed one';
    is Hearth::Contacts::App::Controller::Main::_photo_link({ uri => 'https://photos.example/a.jpg' }), 'https://photos.example/a.jpg';
}

{
    # Radicale in a hash: per account, address books with cards; etags change on every write; every call recorded
    package FakeDAV;
    sub new { bless { acct => {}, calls => [], seq => 0, down => 0 }, shift }
    sub base ($self) { 'http://fake:5232' }
    sub ping ($self) { return $self->{down} ? 0 : 1 }
    sub _log ($self, @c) { push @{ $self->{calls} }, [@c] }
    sub add_book ($self, $email, $slug, %o) { $self->{acct}{$email}{$slug} = { name => $o{name} // ucfirst $slug, items => {} } }
    sub add ($self, $email, $slug, $file, $vcf) { $self->{acct}{$email}{$slug}{items}{$file} = { vcf => $vcf, etag => '"e' . ++$self->{seq} . '"' }; return $self->{acct}{$email}{$slug}{items}{$file}{etag} }
    sub item ($self, $email, $slug, $file) { return $self->{acct}{$email}{$slug}{items}{$file} }
    sub files ($self, $email, $slug) { return sort keys %{ $self->{acct}{$email}{$slug}{items} // {} } }
    sub _href ($email, $slug, $file = undef) { return '/' . Hearth::Calendar::DAV::esc($email) . "/$slug/" . (defined $file ? Hearth::Calendar::DAV::esc($file) : '') }
    sub _split ($self, $email, $href) { my ($u, $slug, $file) = $href =~ m{^/([^/]+)/([^/]+)/([^/]*)$} or return (); return () unless Hearth::Calendar::DAV::unesc($u) eq lc $email; return ($slug, Hearth::Calendar::DAV::unesc($file)) }
    sub addressbooks ($self, $email) {
        $self->_log('PROPFIND', $email);
        die "the calendar server answered 500 to PROPFIND\n" if $self->{down};
        my $acct = $self->{acct}{ lc $email } // {};
        return [ sort { lc $a->{name} cmp lc $b->{name} } map { { href => _href(lc $email, $_), slug => $_, name => $acct->{$_}{name} } } keys %$acct ];
    }
    sub cards ($self, $email, $href) {
        $self->_log('REPORT', $email, $href);
        my ($slug) = $self->_split($email, $href) or die "no such address book\n";
        my $b = $self->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to REPORT\n";
        return [ map { { href => _href(lc $email, $slug, $_), etag => $b->{items}{$_}{etag}, vcf => $b->{items}{$_}{vcf} } } sort keys %{ $b->{items} } ];
    }
    sub get ($self, $email, $href) {
        $self->_log('GET', $email, $href);
        my ($slug, $file) = $self->_split($email, $href) or return undef;
        my $it = $self->{acct}{ lc $email }{$slug}{items}{$file} or return undef;
        return { etag => $it->{etag}, ics => $it->{vcf} };
    }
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
    sub mkaddressbook ($self, $email, $href, $name) {
        $self->_log('MKCOL', $email, $href, $name);
        my ($slug) = $href =~ m{/([^/]+)/$};
        return { status => 405, exists => 1 } if $self->{acct}{ lc $email }{$slug};
        $self->add_book(lc $email, $slug, name => $name);
        return { status => 201 };
    }
}

my $dav = FakeDAV->new;
sub fresh (%o) {
    my $t = Test::Mojo->new('Hearth::Contacts::App');
    $t->app->hearth({ base_domain => 'home.test', features => { contacts => { %{ $o{fcfg} // {} } }, calendar => { enabled => 1, %{ $o{cal} // {} } }, login => { enabled => 1 } } });
    $t->app->dav($dav);
    $t->app->clock(sub { $o{now} }) if defined $o{now};
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->header(Host => 'contacts.home.test'); $tx->req->headers->header('X-Hearth-Email' => $o{as}) if $o{as}; $tx->req->headers->header('X-Hearth-Account' => 1) if $o{as} });
    return $t;
}
my %origin = (Origin => 'https://contacts.home.test');
# the names in the list, in order, with the group heads
sub listed ($t) { return map { $_->all_text =~ s/^\s+|\s+$//gr } $t->tx->res->dom->find('table.contacts tr.grp td, table.contacts td.nm span.n')->each }
sub head ($t) { my $h = $t->tx->res->dom->at('h2.hd') or return 'no heading'; return $h->all_text =~ s/\s+/ /gr =~ s/^ | $//gr }
sub calls_since ($n, $kind = undef) { return grep { !$kind || $_->[0] eq $kind } @{ $dav->{calls} }[$n .. $#{ $dav->{calls} }] }

# ---- nobody, the health, no address book yet
my $t = fresh();
$t->get_ok('/healthz')->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/hearthd' => $Hearth::VERSION)->json_is('/radicale' => 'ok');
$dav->{down} = 1;
$t->get_ok('/healthz')->status_is(200, 'the daemon is up whatever Radicale does')->json_is('/radicale' => 'error');
$t->get_ok('/')->status_is(302)->header_like(Location => qr{^http://login\.home\.test/login\?next=http%3A%2F%2Fcontacts\.home\.test%2F$}, 'no X-Hearth-Email: off to the login (nginx normally does this first)');
my $ann = fresh(as => 'Ann@home.test');
$ann->get_ok('/')->status_is(503)->text_like('.error' => qr/The contacts server did not answer: the calendar server answered 500 to PROPFIND/);
$dav->{down} = 0;
$ann->get_ok('/')->status_is(200)->text_like('title' => qr/^Contacts .{1,2} home\.test$/)->header_is('Cache-Control' => 'no-store')->text_is('.empty__title' => 'No contacts yet.')->element_exists('nav.sidenav a.create[href="/new"]')
    ->text_is('nav.sidenav a[href="/"] .badge' => '0')->element_exists('nav.sidenav a[href="/merge"]')->element_exists_not('nav.sidenav a[href="/merge"] .badge', 'no duplicates, no badge')->element_exists('nav.sidenav a[href="/import"]')->element_exists('nav.sidenav a[href="/export/choose"]')->element_exists('nav.sidenav a[href="/trash"]')
    ->element_exists('nav.sidenav a[href="/"] + a[href="/birthdays"]', 'Birthdays right under the list')->element_exists_not('nav.sidenav a[href="/birthdays"] .badge', 'none coming, no badge')
    ->element_exists('nav.sidenav details.pop form[action="/labels"] input[name=action][value=new]', 'the + makes a label')->element_exists('.menu a[href="http://account.home.test/"]', 'the account menu')->element_exists('a.launcher__tile[href="//calendar.home.test/app/"]', 'the launcher');
is $dav->{calls}[-1][1], 'ann@home.test', 'asked as the account, lowercased (Radicale\'s folder is named that way)';

# ---- the first contact: the form, the PUT, the address book made on the way
$ann->get_ok('/new')->status_is(200)->text_like('title' => qr/^New contact/)->element_exists('form#contact[action="/new"][enctype="multipart/form-data"] input[name=given][autofocus]')->element_exists('form#contact select[name=email_type] option[value=home]')
    ->element_exists('form#contact select[name=tel_type] option[value=cell]')->element_exists('form#contact textarea[name=adr_street]')->element_exists('form#contact input[name=bday]')->element_exists('form#contact input[name=labels_new]')->element_exists_not('input[name=etag]');
$ann->post_ok('/new' => form => { given => 'Aaron', family => 'Becker' })->status_is(403, 'a POST needs our Origin');
$ann->post_ok('/new' => \%origin => form => { given => '', family => '' })->status_is(400)->text_like('.error' => qr/A name, a company, an email address or a phone number is needed/);
$ann->post_ok('/new' => \%origin => form => { given => 'A', email => 'not an address' })->status_is(400)->text_like('.error' => qr/email address does not look like one/);
$ann->post_ok('/new' => \%origin => form => { given => 'A', bday => '12/04' })->status_is(400)->text_like('.error' => qr/birthday is not a date/);
$ann->post_ok('/new' => \%origin => form => { given => 'A', photo => { content => 'not an image', filename => 'x.jpg' } })->status_is(400)->text_like('.error' => qr/photo must be a JPEG, PNG, GIF or WebP/);
my $n = @{ $dav->{calls} };
$ann->post_ok('/new' => \%origin => form => { prefix => '', given => ' Aaron ', additional => '', family => 'Becker', nickname => '', org => 'Acme', title => 'Engineer', email => [ 'aaron@example.org', 'ab@work.example', '' ], email_type => [ 'home', 'work', 'home' ],
                                               tel => [ '+1 816 204 5705', '' ], tel_type => [ 'cell', 'cell' ], adr_street => [ "1 Main St\r\nApt 2", '' ], adr_city => [ 'Springfield', '' ], adr_region => [ 'IL', '' ], adr_code => [ '62701', '' ], adr_country => [ 'USA', '' ], adr_type => [ 'home', 'home' ],
                                               bday => '1985-04-12', url => [ 'https://aaron.example/', '' ], url_type => [ 'other', 'other' ], note => "Met at the fair\r\ntwice", labels_new => 'Friends, Work' })
    ->status_is(302)->header_like(Location => qr{^/c/[0-9a-f]{32}$});
my ($mk) = calls_since($n, 'MKCOL'); is_deeply [ @$mk[1, 2, 3] ], [ 'ann@home.test', '/ann%40home.test/contacts/', 'Contacts' ], 'no address book yet: one is made as the account, named Contacts';
my ($put) = calls_since($n, 'PUT');
is $put->[1], 'ann@home.test', 'PUT as the account'; like $put->[2], qr{^/ann%40home\.test/contacts/[0-9a-f]{32}\.vcf$}, 'a new file named by a random UID, in the book just made'; is_deeply $put->[4], { create => 1 }, 'If-None-Match: *, never over something';
my $body = $put->[3];
like $body, qr/^BEGIN:VCARD\r\nVERSION:3\.0\r\nUID:([0-9a-f]{32})\r\nPRODID:-\/\/Hearth\/\/contacts\/\/EN\r\nFN:Aaron Becker\r\nN:Becker;Aaron;;;\r\nORG:Acme\r\nTITLE:Engineer\r\nBDAY:1985-04-12\r\nNOTE:Met at the fair\\ntwice\r\nEMAIL;TYPE=home,pref:aaron\@example\.org\r\nEMAIL;TYPE=work:ab\@work\.example\r\nTEL;TYPE=cell,pref:\+1 816 204 5705\r\nADR;TYPE=home:;;1 Main St\\nApt 2;Springfield;IL;62701;USA\r\nURL:https:\/\/aaron\.example\/\r\nCATEGORIES:Friends,Work\r\nREV:\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\r\nEND:VCARD\r\n$/,
    'a 3.0 card, CRLF: the name parts, the first email and phone preferred, empty rows dropped, the address as components, labels as categories';
ok $body =~ /UID:([0-9a-f]{32})/ && $put->[2] =~ /\Q$1\E\.vcf$/, 'the file is named after the UID';
my ($aaron_uid) = $body =~ /UID:([0-9a-f]{32})/;
$ann->get_ok("/c/$aaron_uid")->status_is(200)->content_like(qr/Added Aaron Becker\./)->text_like('title' => qr/^Aaron Becker/)->text_is('.card__head h2' => 'Aaron Becker')->text_is('.card__head .sub' => 'Engineer, Acme')
    ->element_exists('.card__head .av[style^="--c:#"]', 'the initial on a colour from the name')->text_is('.card__head .av' => 'A')->element_exists('.chips a.pill[href="/?label=Friends"]')->element_exists('.chips a.pill[href="/?label=Work"]')
    ->text_is('dl.kv dd:nth-of-type(1) a[href="mailto:aaron@example.org"]' => 'aaron@example.org')->text_is('dl.kv dd:nth-of-type(1) .t' => 'Home')->text_is('dl.kv dd:nth-of-type(3) a[href="tel:+18162045705"]' => '+1 816 204 5705')->text_is('dl.kv dd:nth-of-type(3) .t' => 'Mobile')
    ->text_like('dl.kv dd.note' => qr/^1 Main St\nApt 2\nSpringfield IL 62701\nUSA/)->content_like(qr/<dt>Birthday<\/dt><dd>1985-04-12<\/dd>/)->content_like(qr/<dt>Notes<\/dt><dd class="note">Met at the fair\ntwice<\/dd>/)
    ->element_exists(qq{a.btn[href="/c/$aaron_uid/edit?back=%2F"]})->element_exists(qq{form[action="/c/$aaron_uid/star"] input[name=on][value=1]})->element_exists(qq{details.pop form[action="/c/$aaron_uid/labels"] input[name=label][value=Friends][checked]})->element_exists(qq{form[action="/c/$aaron_uid/delete"]})
    ->element_exists(qq{a[href="/c/$aaron_uid.vcf"]})->content_like(qr/in Contacts/);
$ann->get_ok("/c/$aaron_uid.vcf")->status_is(200)->header_like('Content-Type' => qr{^text/vcard})->header_is('Content-Disposition' => 'attachment; filename="aaron-becker.vcf"')->content_like(qr/^BEGIN:VCARD\r\nVERSION:3\.0\r\nUID:$aaron_uid\r\n/);
$ann->get_ok('/c/nope')->status_is(404)->content_like(qr/No such contact/);

# ---- the list: favorites first, then alphabetical; the columns; search; labels
$dav->add('ann@home.test', 'contacts', 'taxi.vcf', vcf('VERSION:3.0', 'UID:taxi', 'FN:10 10 Taxi', 'TEL;TYPE=MAIN:+1 913 647 0010'));
$dav->add('ann@home.test', 'contacts', 'kris.vcf', vcf('VERSION:3.0', 'UID:kris', 'FN:Kristine Kelly', 'N:Kelly;Kristine;;;', 'EMAIL;TYPE=HOME:kristine.kelly@example.org', 'TEL;TYPE=CELL:+14068616129', 'CATEGORIES:Starred,Friends', 'PHOTO;ENCODING=b;TYPE=PNG:iVBORw0KGgo='));
$dav->add('ann@home.test', 'contacts', 'aj.vcf', vcf('VERSION:4.0', 'UID:aj', 'FN:A.J. Henry', 'N:Henry;A.J.;;;', 'TEL;TYPE=cell:+18165175354', 'ORG:Henry & Sons', 'CATEGORIES:Work', 'X-FAVORITE:no'));
$dav->add('ann@home.test', 'contacts', 'adrian.vcf', vcf('VERSION:3.0', 'UID:adrian', 'FN:Adrian Milner', 'EMAIL:demetry07@example.org', 'TEL:+19132204468', 'NOTE:plays chess'));
$dav->add('ann@home.test', 'contacts', 'nameless.vcf', vcf('VERSION:3.0', 'UID:nameless', 'TEL:(913) 938-9918'));
$dav->add('ann@home.test', 'contacts', 'todo.vcf', "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:todo\r\nSUMMARY:not a card\r\nEND:VTODO\r\nEND:VCALENDAR\r\n");
$dav->add_book('ann@home.test', 'work', name => 'Work book');
$dav->add('ann@home.test', 'work', 'boss.vcf', vcf('VERSION:3.0', 'UID:boss', 'FN:Boss Person', 'EMAIL:boss@work.example', 'ORG:Acme', 'TITLE:CEO'));
$n = @{ $dav->{calls} };
$ann->get_ok('/')->status_is(200); is head($ann), 'Contacts (7)'; $ann->text_is('nav.sidenav a[href="/"] .badge' => '7')->element_count_is('table.contacts tbody tr:not(.grp)', 7)->text_is('table.contacts th:nth-child(1)' => 'Name')->text_is('table.contacts th:nth-child(2)' => 'Email')
    ->text_is('table.contacts th:nth-child(3)' => 'Phone number')->text_is('table.contacts th:nth-child(4)' => 'Job title & company')->element_exists('table.contacts th:nth-child(2).hide-sm')->element_exists('table.contacts th:nth-child(4).hide-md')->element_exists('table.table--sticky');
is_deeply [ listed($ann) ], [ '★ Favorites (1)', 'Kristine Kelly', 'Contacts (6)', '(913) 938-9918', '10 10 Taxi', 'A.J. Henry', 'Aaron Becker', 'Adrian Milner', 'Boss Person' ], 'the starred one first, then everyone alphabetically; a nameless card by its number; both books; a VTODO left out';
is scalar(grep { $_->[0] eq 'REPORT' } calls_since($n)), 2, 'one REPORT per address book';
$ann->element_exists('table.contacts td.nm a[href="/c/kris?back=%2F"] img.av[src="/p/contacts/kris.vcf"]', 'a photo in the list comes from the card, by its place')->text_is('table.contacts td.nm a[href="/c/aj?back=%2F"] .av' => 'A')
    ->text_is('table.contacts tr:nth-child(7) td.em' => 'aaron@example.org', 'the first email')->text_is('table.contacts tr:nth-child(7) td.ph' => '+1 816 204 5705')->text_is('table.contacts tr:nth-child(7) td.jb' => 'Engineer, Acme')->text_is('table.contacts tr:nth-child(6) td.jb' => 'Henry & Sons')
    ->element_exists('table.contacts tr:nth-child(2) form[action="/c/kris/star"] input[name=on][value=0]')->text_is('table.contacts tr:nth-child(2) button.star.on' => '★')->element_exists('table.contacts tr:nth-child(6) form[action="/c/aj/star"] input[name=on][value=1]')
    ->text_is('nav.sidenav a[href="/?label=Friends"] .badge' => '2', 'labels with counts')->text_is('nav.sidenav a[href="/?label=Work"] .badge' => '2')->element_exists_not('nav.sidenav a[href="/?label=Starred"]', 'Starred is the Favorites group, not a label');
$ann->get_ok('/p/contacts/kris.vcf')->status_is(200)->header_is('Content-Type' => 'image/png')->content_is("\x89PNG\r\n\x1a\n", 'the photo bytes'); $ann->get_ok('/p/contacts/aj.vcf')->status_is(404, 'no photo'); $ann->get_ok('/p/contacts/..')->status_is(404);
# search: a name, an email, a company, a note, digits across the punctuation
$ann->get_ok('/?q=kelly')->status_is(200); is head($ann), 'Search: kelly (1)'; is_deeply [ listed($ann) ], [ '★ Favorites (1)', 'Kristine Kelly' ];
$ann->get_ok('/?q=work.example')->status_is(200); is_deeply [ listed($ann) ], [ 'Contacts (2)', 'Aaron Becker', 'Boss Person' ], 'an email domain';
$ann->get_ok('/?q=acme')->status_is(200); is_deeply [ listed($ann) ], [ 'Contacts (2)', 'Aaron Becker', 'Boss Person' ], 'a company';
$ann->get_ok('/?q=chess')->status_is(200); is_deeply [ listed($ann) ], [ 'Contacts (1)', 'Adrian Milner' ], 'a note';
$ann->get_ok('/?q=9389918')->status_is(200); is_deeply [ listed($ann) ], [ 'Contacts (1)', '(913) 938-9918' ], 'digits find a number however it was typed';
$ann->get_ok('/?q=zzz')->status_is(200)->text_is('.empty__title' => 'Nothing matches.')->element_exists('a[href="/"]', 'clear the search');
$ann->get_ok('/?label=Friends')->status_is(200); is head($ann), 'Friends (2)'; $ann->element_exists('nav.sidenav a.is-active[href="/?label=Friends"]'); is_deeply [ listed($ann) ], [ '★ Favorites (1)', 'Kristine Kelly', 'Contacts (1)', 'Aaron Becker' ];
$ann->get_ok('/?label=Friends&q=becker')->status_is(200)->element_exists('form.search input[name=label][value=Friends]', 'the search stays in the label'); is_deeply [ listed($ann) ], [ 'Contacts (1)', 'Aaron Becker' ];
$ann->get_ok('/?label=Nobody')->status_is(200)->text_like('.empty__title' => qr/No contact carries the label "Nobody"/)->element_exists('a[href="/new?label=Nobody"]');
$ann->get_ok('/new?label=Nobody')->status_is(200)->element_exists('form#contact input[name=label][value=Nobody][checked]', 'a new contact from a label page carries it');

# ---- edit: the form from the stored card, the PUT with If-Match keeping what the form does not know, the stale one refused
my $aj_etag = $dav->item('ann@home.test', 'contacts', 'aj.vcf')->{etag};
$ann->get_ok('/c/aj/edit?back=/?label=Work')->status_is(200)->text_like('title' => qr/^A\.J\. Henry/)->element_exists('form#contact[action="/c/aj"]')->element_exists(qq{input[name=etag][value='$aj_etag']})->element_exists('input[name=given][value="A.J."]')->element_exists('input[name=family][value=Henry]')
    ->element_exists('input[name=org][value="Henry & Sons"]')->element_exists('input[name=tel][value="+18165175354"]')->element_exists('select[name=tel_type] option[value=cell][selected]')->element_count_is('#tels > div', 2, 'the phone and an empty row')->element_count_is('#emails > div', 1, 'no email: one empty row')
    ->element_exists('input[name=label][value=Work][checked]')->element_exists('input[name=label][value=Friends]:not([checked])')->element_exists('input[name=back][value="/?label=Work"]');
$ann->get_ok('/c/nope/edit')->status_is(404);
$ann->post_ok('/c/aj' => \%origin => form => { given => 'A.J.', family => 'Henry', org => 'Henry & Sons', title => 'Owner', tel => [ '+18165175354', '+1 816 555 0000' ], tel_type => [ 'cell', 'work' ], email => 'aj@henry.example', email_type => 'work', label => 'Work', labels_new => 'VIP', etag => $aj_etag, back => '/?label=Work' })
    ->status_is(302)->header_is(Location => '/c/aj');
$put = $dav->{calls}[-1];
is $put->[2], '/ann%40home.test/contacts/aj.vcf', 'the same file'; is_deeply $put->[4], { etag => $aj_etag }, 'If-Match: what the form carried';
$body = $put->[3];
like $body, qr/^BEGIN:VCARD\r\nVERSION:4\.0\r\nUID:aj\r\nFN:A\.J\. Henry\r\nN:Henry;A\.J\.;;;\r\nTEL;PREF=1;TYPE=cell:\+18165175354\r\nTEL;TYPE=work:\+1 816 555 0000\r\nORG:Henry & Sons\r\nCATEGORIES:Work,VIP\r\nX-FAVORITE:no\r\nTITLE:Owner\r\nEMAIL;PREF=1;TYPE=work:aj\@henry\.example\r\nREV:\d{8}T\d{6}Z\r\nEND:VCARD\r\n$/,
    'a 4.0 card stays 4.0 (PREF=1, REV basic): the edited properties where the old ones stood, the new ones after, X-FAVORITE kept';
$ann->get_ok('/c/aj')->status_is(200)->content_like(qr/Saved A\.J\. Henry\./)->text_is('.card__head .sub' => 'Owner, Henry & Sons');
# stale: the phone changed it after the form was opened
$ann->post_ok('/c/aj' => \%origin => form => { given => 'A.J.', family => 'Henry', etag => $aj_etag })->status_is(409)->text_like('.error' => qr/changed somewhere else after you opened it/)->element_exists('input[name=given][value="A.J."]', 'what was typed is in the form')
    ->text_is('.conflict strong' => 'A.J. Henry', 'the saved version below')->text_like('.conflict p' => qr/Owner, Henry & Sons/)->element_exists_not(qq{input[name=etag][value='$aj_etag']}, 'the form now carries the current ETag');
like $dav->item('ann@home.test', 'contacts', 'aj.vcf')->{vcf}, qr/TITLE:Owner/, 'nothing overwritten';
my ($cur) = $ann->tx->res->dom->at('input[name=etag]')->attr('value');
$ann->post_ok('/c/aj' => \%origin => form => { given => 'A.J.', family => 'Henry', etag => $cur })->status_is(302, 'saving again with the current ETag keeps mine');
unlike $dav->item('ann@home.test', 'contacts', 'aj.vcf')->{vcf}, qr/TITLE|EMAIL|ORG/, 'emptied fields go'; like $dav->item('ann@home.test', 'contacts', 'aj.vcf')->{vcf}, qr/X-FAVORITE:no/, 'the unknown property stays';
# a photo uploaded, shown, removed
$ann->post_ok('/c/adrian' => \%origin => form => { given => 'Adrian', family => 'Milner', email => 'demetry07@example.org', tel => '+19132204468', note => 'plays chess', etag => $dav->item('ann@home.test', 'contacts', 'adrian.vcf')->{etag}, photo => { content => "\xFF\xD8\xFF\xE0jpegbytes", filename => 'me.jpg' } })->status_is(302);
like $dav->item('ann@home.test', 'contacts', 'adrian.vcf')->{vcf}, qr/\r\nPHOTO;ENCODING=b;TYPE=JPEG:\/9j\/4GpwZWdieXRlcw==\r\n/, 'the photo written the 3.0 way';
$ann->get_ok('/c/adrian')->status_is(200)->element_exists('.card__head img.av--big[src^="data:image/jpeg;base64,"]', 'shown inline on the card');
$ann->get_ok('/')->element_exists('td.nm a[href="/c/adrian?back=%2F"] img.av[src="/p/contacts/adrian.vcf"]');
$ann->get_ok('/c/adrian/edit')->element_exists('input[name=photo_remove]');
$ann->post_ok('/c/adrian' => \%origin => form => { given => 'Adrian', family => 'Milner', photo_remove => 1, etag => $dav->item('ann@home.test', 'contacts', 'adrian.vcf')->{etag} })->status_is(302);
unlike $dav->item('ann@home.test', 'contacts', 'adrian.vcf')->{vcf}, qr/PHOTO/, 'removed';

# ---- star and labels from the list and the card
$ann->post_ok('/c/aj/star' => \%origin => form => { on => 1, etag => $dav->item('ann@home.test', 'contacts', 'aj.vcf')->{etag}, back => '/?q=henry' })->status_is(302)->header_is(Location => '/?q=henry');
like $dav->item('ann@home.test', 'contacts', 'aj.vcf')->{vcf}, qr/\r\nCATEGORIES:Starred\r\n/, 'starred: the category'; is_deeply $dav->{calls}[-1][4], { etag => $dav->{calls}[-1][4]{etag} }, 'with If-Match';
$ann->get_ok('/?q=henry')->content_like(qr/A\.J\. Henry is a favorite\./); is_deeply [ listed($ann) ], [ '★ Favorites (1)', 'A.J. Henry' ];
$ann->post_ok('/c/aj/star' => \%origin => form => { on => 0, etag => '"old"' })->status_is(302)->header_is(Location => '/c/aj');
$ann->get_ok('/c/aj')->text_like('.error' => qr/was changed somewhere else after this page was opened/); like $dav->item('ann@home.test', 'contacts', 'aj.vcf')->{vcf}, qr/CATEGORIES:Starred/, 'a stale star changes nothing';
$ann->post_ok('/c/aj/star' => \%origin => form => { on => 0, etag => $dav->item('ann@home.test', 'contacts', 'aj.vcf')->{etag} })->status_is(302); unlike $dav->item('ann@home.test', 'contacts', 'aj.vcf')->{vcf}, qr/CATEGORIES/, 'unstarred, no categories left';
$ann->post_ok('/c/kris/labels' => \%origin => form => { label => [ 'Friends', 'Work' ], new => 'Family, ', etag => $dav->item('ann@home.test', 'contacts', 'kris.vcf')->{etag} })->status_is(302)->header_is(Location => '/c/kris');
like $dav->item('ann@home.test', 'contacts', 'kris.vcf')->{vcf}, qr/\r\nCATEGORIES:Friends,Work,Family,Starred\r\n/, 'the labels ticked and typed, Starred kept';
$ann->get_ok('/c/kris')->content_like(qr/Labels saved\./)->element_exists('.chips a.pill[href="/?label=Family"]')->text_like('.card__head h2' => qr/Kristine Kelly ★$/);
# the labels page: rename and remove across cards
$ann->get_ok('/labels')->status_is(200); is head($ann), 'Labels (3)'; $ann->element_exists('form[action="/labels"] input[name=action][value=rename]')->text_is('table tbody tr:nth-child(1) td:nth-child(1) a' => 'Family')->text_is('table tbody tr:nth-child(2) td.num' => '2');
$ann->post_ok('/labels' => \%origin => form => { action => 'rename', name => 'Work', to => 'Office' })->status_is(302)->header_is(Location => '/?label=Office');
like $dav->item('ann@home.test', 'contacts', 'kris.vcf')->{vcf}, qr/CATEGORIES:Friends,Office,Family,Starred/, 'renamed on one card'; like $dav->item('ann@home.test', 'contacts', $aaron_uid . '.vcf')->{vcf}, qr/CATEGORIES:Friends,Office/, 'and the other';
$ann->get_ok('/?label=Office')->content_like(qr/Renamed the label &quot;Work&quot; to &quot;Office&quot; \(2 contacts\)\./);
$ann->post_ok('/labels' => \%origin => form => { action => 'delete', name => 'Office' })->status_is(302)->header_is(Location => '/labels');
unlike $dav->item('ann@home.test', 'contacts', 'kris.vcf')->{vcf}, qr/Office/, 'removed'; like $dav->item('ann@home.test', 'contacts', 'kris.vcf')->{vcf}, qr/CATEGORIES:Friends,Family,Starred/, 'the rest kept';
$ann->post_ok('/labels' => \%origin => form => { action => 'new', name => 'Clients' })->status_is(302)->header_is(Location => '/?label=Clients');
$ann->get_ok('/?label=Clients')->content_like(qr/shows in the list once a contact carries it/);
$ann->post_ok('/labels' => \%origin => form => { action => 'rename', name => 'Family', to => 'Starred' })->status_is(400); $ann->post_ok('/labels' => \%origin => form => { action => 'delete', name => '' })->status_is(400);

# ---- the trash: a card moves to the Trash address book (made on demand), comes back, or goes for good
$n = @{ $dav->{calls} };
my $taxi_etag = $dav->item('ann@home.test', 'contacts', 'taxi.vcf')->{etag};
$ann->post_ok('/c/taxi/delete' => \%origin => form => { back => '/' })->status_is(302)->header_is(Location => '/');
($mk) = calls_since($n, 'MKCOL'); is_deeply [ @$mk[2, 3] ], [ '/ann%40home.test/trash/', 'Trash' ], 'the first delete makes the Trash address book';
($put) = calls_since($n, 'PUT'); is $put->[2], '/ann%40home.test/trash/taxi.vcf', 'the card put into it under its name'; like $put->[3], qr/\r\nX-HEARTH-TRASHED:\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\r\n/, 'stamped with when'; is_deeply $put->[4], { create => 1 };
my ($del) = calls_since($n, 'DELETE'); is_deeply [ @$del[2, 3] ], [ '/ann%40home.test/contacts/taxi.vcf', { etag => $taxi_etag } ], 'then deleted from its book, If-Match';
ok !$dav->item('ann@home.test', 'contacts', 'taxi.vcf'), 'gone from the book'; ok $dav->item('ann@home.test', 'trash', 'taxi.vcf'), 'in the trash';
$ann->get_ok('/')->content_like(qr/10 10 Taxi is in the trash\./)->text_is('nav.sidenav a[href="/"] .badge' => '6'); unlike join('', listed($ann)), qr/Taxi/, 'not listed';
$ann->get_ok('/trash')->status_is(200); is head($ann), 'Trash (1)'; $ann->text_is('table.contacts td.nm span.n' => '10 10 Taxi')->element_exists('form[action="/trash/restore"] input[name=uid][value=taxi]')->element_exists('form[action="/trash/destroy"] input[name=uid][value=taxi]')->element_exists('form[action="/trash/empty"]')->content_like(qr/after 30 days/);
$ann->get_ok('/c/taxi?back=/trash')->status_is(200, 'a trashed card can be looked at')->text_like('.banner--warn' => qr/This contact is in the trash since \d{4}-\d\d-\d\d/)->element_exists('form[action="/trash/restore"]')->element_exists_not('a[href^="/c/taxi/edit"]', 'not edited');
$ann->get_ok('/?q=taxi')->text_is('.empty__title' => 'Nothing matches.', 'the trash is not searched');
$ann->post_ok('/trash/restore' => \%origin => form => { uid => 'nope' })->status_is(404);
$ann->post_ok('/trash/restore' => \%origin => form => { uid => 'taxi' })->status_is(302)->header_is(Location => '/c/taxi');
ok $dav->item('ann@home.test', 'contacts', 'taxi.vcf'), 'back in the book'; ok !$dav->item('ann@home.test', 'trash', 'taxi.vcf'), 'out of the trash'; unlike $dav->item('ann@home.test', 'contacts', 'taxi.vcf')->{vcf}, qr/X-HEARTH-TRASHED/, 'the stamp taken off';
$ann->get_ok('/c/taxi')->content_like(qr/10 10 Taxi is back\./);
$ann->post_ok('/c/nameless/delete' => \%origin => form => {})->status_is(302); $ann->post_ok('/c/adrian/delete' => \%origin => form => {})->status_is(302);
$ann->post_ok('/trash/destroy' => \%origin => form => { uid => 'nameless' })->status_is(302)->header_is(Location => '/trash'); ok !$dav->item('ann@home.test', 'trash', 'nameless.vcf'), 'deleted for good';
$ann->get_ok('/trash')->content_like(qr/\(913\) 938-9918 is deleted for good\./)->status_is(200); is head($ann), 'Trash (1)';
$ann->post_ok('/trash/empty' => \%origin => form => {})->status_is(302); $ann->get_ok('/trash')->content_like(qr/1 contact deleted for good\./)->text_is('.empty__title' => 'The trash is empty.');
is_deeply [ $dav->files('ann@home.test', 'trash') ], [], 'empty';
is scalar(grep { $_->[0] eq 'MKCOL' } @{ $dav->{calls} }), 2, 'the Trash book was made once';

# ---- merge & fix: pairs by email, phone, name; the merge keeps the older card and trashes the other
$dav->add('ann@home.test', 'contacts', 'kris2.vcf', vcf('VERSION:3.0', 'UID:kris2', 'FN:Kristine Kelly', 'N:Kelly;Kristine;;;', 'EMAIL;TYPE=WORK:kk@work.example', 'TEL:406-861-6129', 'ORG:Kelly Co', 'NOTE:second card', 'REV:20260101T000000Z', 'X-OTHER:kept'));
$dav->add('ann@home.test', 'contacts', 'aaron2.vcf', vcf('VERSION:3.0', 'UID:aaron2', 'FN:A. Becker', 'EMAIL:AARON@example.org', 'REV:20200101T000000Z'));
$ann->get_ok('/')->text_is('nav.sidenav a[href="/merge"] .badge' => '2', 'two pairs flagged');
$ann->get_ok('/merge')->status_is(200); is head($ann), 'Merge & fix (2)'; $ann->element_count_is('ul.pairs > li', 2)
    ->text_like('section#sure ul.pairs li:nth-child(1) .why' => qr/^Why: the same email address, aaron\@example\.org; the initial A\. Becker could stand for Aaron, with the same last name\.$/, 'sure: one email address, names that agree')->text_is('section#sure ul.pairs li:nth-child(1) .two > div:nth-child(1) a' => 'Aaron Becker', 'the card updated most recently is kept (the label edits above stamped it; A. Becker\'s REV is older)')->content_like(qr/Aaron Becker<\/a> \(kept\)/)
    ->element_exists(qq{section#sure ul.pairs li:nth-child(1) form[action="/merge"] input[name=keep][value=$aaron_uid]})->element_exists('section#sure ul.pairs li:nth-child(1) form[action="/merge"] input[name=drop][value=aaron2]')
    ->text_like('section#likely ul.pairs li:nth-child(1) .why' => qr/^Why: the same name; the same phone number once the punctuation and a country code are set aside\.$/, 'the name, and the phone despite the punctuation: likely, never sure (a shared name and line can be two people)')->element_exists('section#likely ul.pairs li:nth-child(1) input[name=keep][value=kris]')->element_exists('section#likely ul.pairs li:nth-child(1) input[name=drop][value=kris2]');
$ann->post_ok('/merge' => \%origin => form => { keep => 'kris', drop => 'kris' })->status_is(400);
$ann->post_ok('/merge' => \%origin => form => { keep => 'kris', drop => 'kris2' })->status_is(302)->header_is(Location => '/merge');
my $merged = $dav->item('ann@home.test', 'contacts', 'kris.vcf')->{vcf};
like $merged, qr/\r\nEMAIL;TYPE=HOME:kristine\.kelly\@example\.org\r\nTEL;TYPE=CELL:\+14068616129\r\n/, 'the kept card\'s own lines as they were'; like $merged, qr/\r\nEMAIL;TYPE=WORK:kk\@work\.example\r\n/, 'the other card\'s email added as its own line'; is scalar(() = $merged =~ /\nTEL/g), 1, 'its phone (the same number) not'; like $merged, qr/\r\nORG:Kelly Co\r\n/, 'a missing company filled in'; like $merged, qr/\r\nNOTE:second card\r\n/, 'the note taken over';
like $merged, qr/\r\nX-OTHER:kept\r\n/, 'the other card\'s unknown properties are carried'; ok !$dav->item('ann@home.test', 'contacts', 'kris2.vcf'), 'the other card left the book'; ok $dav->item('ann@home.test', 'trash', 'kris2.vcf'), 'and is in the trash';
$ann->get_ok('/merge')->content_like(qr/Merged Kristine Kelly into Kristine Kelly; Kristine Kelly is in the trash\./)->status_is(200); is head($ann), 'Merge & fix (1)';
$ann->post_ok('/merge' => \%origin => form => { keep => 'aaron2', drop => $aaron_uid })->status_is(302);
like $dav->item('ann@home.test', 'contacts', 'aaron2.vcf')->{vcf}, qr/\r\nN:Becker;Aaron;;;\r\nORG:Acme\r\nTITLE:Engineer\r\nBDAY:1985-04-12\r\n/, 'name parts, company, title, birthday filled into the kept card';
$ann->get_ok('/merge')->text_is('section#sure .empty-tier' => 'Nothing in this tier.')->text_is('section#likely .empty-tier' => 'Nothing in this tier.', 'both tiers empty');

# ---- not duplicates: the decision is written on both cards (If-Match), the pair is not proposed again, a third card still is
$dav->add('ann@home.test', 'contacts', 'trio1.vcf', vcf('VERSION:3.0', 'UID:trio1', 'FN:Pat One', 'EMAIL:shared@example.org', 'REV:2020-01-01T00:00:00Z'));
$dav->add('ann@home.test', 'contacts', 'trio2.vcf', vcf('VERSION:3.0', 'UID:trio2', 'FN:Pat Two', 'EMAIL:shared@example.org', 'REV:2021-01-01T00:00:00Z'));
$dav->add('ann@home.test', 'contacts', 'trio3.vcf', vcf('VERSION:3.0', 'UID:trio3', 'FN:Pat Three', 'EMAIL:shared@example.org', 'REV:2022-01-01T00:00:00Z'));
$ann->get_ok('/merge')->status_is(200); is head($ann), 'Merge & fix (3)';
$ann->element_count_is('ul.pairs > li', 3)->element_count_is('ul.pairs form[action="/merge/not"]', 3, 'every pair has the action')->text_is('ul.pairs li:nth-child(1) form[action="/merge/not"] button' => 'Not duplicates')
    ->element_exists('ul.pairs li:nth-child(1) form[action="/merge"] + form[action="/merge/not"]', 'next to Merge');
is_deeply [ map { $_->attr('value') } $ann->tx->res->dom->find('form[action="/merge/not"] input')->each ], [qw(trio3 trio1 trio3 trio2 trio2 trio1)], 'the three pairs, the card updated most recently first in each, in a steady order';
my ($e1, $e2) = map { $dav->item('ann@home.test', 'contacts', "$_.vcf")->{etag} } qw(trio1 trio2);
$n = @{ $dav->{calls} };
$ann->post_ok('/merge/not' => \%origin => form => { a => 'trio1', b => 'trio2' })->status_is(302)->header_is(Location => '/merge');
my @nd = calls_since($n, 'PUT'); is scalar @nd, 2, 'both cards written';
is $nd[0][2], '/ann%40home.test/contacts/trio1.vcf'; is_deeply $nd[0][4], { etag => $e1 }, 'the first with If-Match'; like $nd[0][3], qr/\r\nEMAIL:shared\@example\.org\r\nREV:\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\r\nX-HEARTH-NOT-DUP:trio2\r\nEND:VCARD\r\n$/, 'it names the other card';
is $nd[1][2], '/ann%40home.test/contacts/trio2.vcf'; is_deeply $nd[1][4], { etag => $e2 }, 'the second with If-Match'; like $nd[1][3], qr/\r\nX-HEARTH-NOT-DUP:trio1\r\n/, 'and the other names it';
$ann->get_ok('/merge')->status_is(200)->content_like(qr/Pat One and Pat Two are not the same person; they will not be proposed again\./); is head($ann), 'Merge & fix (2)';
is_deeply [ map { $_->attr('value') } $ann->tx->res->dom->find('form[action="/merge/not"] input')->each ], [qw(trio1 trio3 trio2 trio3)], 'the marked pair is gone; the third card is still proposed with each -- and dropped, now the older by REV (the marking revised the other two)';
$ann->get_ok('/')->text_is('nav.sidenav a[href="/merge"] .badge' => '2', 'the badge agrees');
$ann->post_ok('/merge/not' => \%origin => form => { a => 'trio1', b => 'trio2' })->status_is(302, 'marking again');
is scalar(() = $dav->item('ann@home.test', 'contacts', 'trio1.vcf')->{vcf} =~ /X-HEARTH-NOT-DUP/g), 1, 'does not write the line twice';
$ann->post_ok('/merge/not' => \%origin => form => { a => 'trio1', b => 'trio1' })->status_is(400); $ann->post_ok('/merge/not' => \%origin => form => { a => 'trio1', b => 'nope' })->status_is(400); $ann->post_ok('/merge/not' => form => { a => 'trio1', b => 'trio3' })->status_is(403, 'our Origin needed');
# one card naming the other is enough: a phone that strips X- lines from one of them does not bring the pair back
$dav->add('ann@home.test', 'contacts', 'trio2.vcf', vcf('VERSION:3.0', 'UID:trio2', 'FN:Pat Two', 'EMAIL:shared@example.org'));
$ann->get_ok('/merge'); is head($ann), 'Merge & fix (2)', 'still skipped with the memory on one card only';
# the memory survives an edit of the card (a property the form does not know, kept as it was) and leaves with no export
$ann->post_ok('/c/trio1' => \%origin => form => { given => 'Pat', family => 'One', email => 'shared@example.org', etag => $dav->item('ann@home.test', 'contacts', 'trio1.vcf')->{etag} })->status_is(302);
like $dav->item('ann@home.test', 'contacts', 'trio1.vcf')->{vcf}, qr/\r\nX-HEARTH-NOT-DUP:trio2\r\n/, 'kept through an edit';
$ann->get_ok('/c/trio1.vcf')->status_is(200)->content_like(qr/FN:Pat One/)->content_unlike(qr/X-HEARTH-NOT-DUP/, 'the download leaves it out');
$ann->get_ok('/export')->status_is(200)->content_unlike(qr/X-HEARTH-NOT-DUP/, 'so does the export')->content_like(qr/FN:Pat One\r\n.*FN:Pat Two/s, 'with both cards in it');
# merging the pair that is left: the kept card does not inherit the other's memory (absorb takes the fields it knows)
$ann->post_ok('/merge' => \%origin => form => { keep => 'trio2', drop => 'trio3' })->status_is(302); $ann->get_ok('/merge'); is head($ann), 'Merge & fix (0)'; ok $dav->item('ann@home.test', 'trash', 'trio3.vcf'), 'the third card in the trash';
$ann->text_like('section#sure .empty-tier' => qr/pairs marked Not duplicates are left alone/);

# ---- a photo that is a link: shown for http(s) only, the browser fetches it (never Hearth), without a referrer
$dav->add('ann@home.test', 'contacts', 'linked.vcf', vcf('VERSION:4.0', 'UID:linked', 'FN:Linked Photo', 'PHOTO;VALUE=URI:https://photos.example/linked.jpg'));
$dav->add('ann@home.test', 'contacts', 'scripty.vcf', vcf('VERSION:3.0', 'UID:scripty', 'FN:Scripty Photo', 'PHOTO;VALUE=URI:javascript:alert(1)'));
$ann->get_ok('/')->status_is(200)->element_exists('td.nm a[href="/c/linked?back=%2F"] img.av[src="https://photos.example/linked.jpg"][referrerpolicy=no-referrer][loading=lazy]', 'the list shows the linked photo, fetched by the browser without a referrer')
    ->text_is('td.nm a[href="/c/scripty?back=%2F"] span.av' => 'S', 'a javascript: link is no photo: the initial')->element_exists_not('img[src^="javascript"]');
$ann->get_ok('/c/linked')->status_is(200)->element_exists('.card__head img.av--big[src="https://photos.example/linked.jpg"][referrerpolicy=no-referrer]')->element_exists_not('.card__head span.av');
$ann->get_ok('/c/scripty')->status_is(200)->element_exists_not('img.av')->text_is('.card__head span.av' => 'S');
$ann->get_ok('/p/contacts/linked.vcf')->status_is(404, 'nothing to proxy: the picture is not here');
$ann->get_ok('/c/linked/edit')->status_is(200)->element_exists('form#contact img.av--big[src="https://photos.example/linked.jpg"][referrerpolicy=no-referrer]')->element_exists('input[name=photo_remove]', 'the form shows it and can take it off');
$ann->post_ok('/c/linked' => \%origin => form => { given => 'Linked', family => 'Photo', photo_remove => 1, etag => $dav->item('ann@home.test', 'contacts', 'linked.vcf')->{etag} })->status_is(302);
unlike $dav->item('ann@home.test', 'contacts', 'linked.vcf')->{vcf}, qr/PHOTO/, 'taken off';
$dav->add('ann@home.test', 'contacts', 'linked.vcf', vcf('VERSION:4.0', 'UID:linked', 'FN:Linked Photo', 'PHOTO;VALUE=URI:https://photos.example/linked.jpg'));

# ---- birthdays: next occurrence first, grouped; the year wraps; 29 February; the age only with a year; the badge counts 30 days
$dav->add('ann@home.test', 'contacts', 'bd-today.vcf', vcf('VERSION:3.0', 'UID:bd-today', 'FN:Birthday Today', 'BDAY:1990-12-12'));
$dav->add('ann@home.test', 'contacts', 'bd-tomorrow.vcf', vcf('VERSION:3.0', 'UID:bd-tomorrow', 'FN:Birthday Tomorrow', 'BDAY;X-APPLE-OMIT-YEAR=1604:1604-12-13'));
$dav->add('ann@home.test', 'contacts', 'bd-week.vcf', vcf('VERSION:4.0', 'UID:bd-week', 'FN:Birthday Week', 'BDAY:--1215'));
$dav->add('ann@home.test', 'contacts', 'bd-month.vcf', vcf('VERSION:3.0', 'UID:bd-month', 'FN:Birthday Month', 'BDAY:2001-12-28', 'PHOTO;VALUE=URI:https://photos.example/month.jpg'));
$dav->add('ann@home.test', 'contacts', 'bd-ny.vcf', vcf('VERSION:3.0', 'UID:bd-ny', 'FN:New Year', 'BDAY:1970-01-02'));
$dav->add('ann@home.test', 'contacts', 'bd-leap.vcf', vcf('VERSION:3.0', 'UID:bd-leap', 'FN:Leap Day', 'BDAY:1992-02-29'));
my $noon = Hearth::Calendar::ICal::local_epoch('UTC', 2026, 12, 12, 12);    # a Saturday
my $dec = fresh(as => 'ann@home.test', now => $noon, cal => { timezone => 'UTC' });
$dec->get_ok('/')->status_is(200)->text_is('nav.sidenav a[href="/birthdays"] .badge' => '5', 'five birthdays within 30 days (Aaron\'s April one is not)')->element_exists('nav.sidenav a[href="/birthdays"] .badge[title="5 birthdays in the next 30 days"]');
$dec->get_ok('/birthdays')->status_is(200)->text_like('title' => qr/^Birthdays/)->element_exists('nav.sidenav a.is-active[href="/birthdays"]'); is head($dec), 'Birthdays (7)';
$dec->text_is('table.bdays th:nth-child(1)' => 'Name')->text_is('table.bdays th:nth-child(2)' => 'Birthday')->text_is('table.bdays th:nth-child(3)' => 'Turns')->element_exists('table.bdays th:nth-child(4).hide-sm');
is_deeply [ map { $_->all_text =~ s/^\s+|\s+$//gr } $dec->tx->res->dom->find('table.bdays tr.grp td, table.bdays td.nm span.n')->each ],
    [ 'Today (1)', 'Birthday Today', 'This week (2)', 'Birthday Tomorrow', 'Birthday Week', 'This month (1)', 'Birthday Month', 'Later (3)', 'New Year', 'Leap Day', 'A. Becker' ],
    'next occurrence first: today, the week, the rest of the month, then on past New Year (January before February before April)';
is_deeply [ map { [ map { $_->text } $_->find('td.dt, td.age, td.in')->each ] } $dec->tx->res->dom->find('table.bdays tbody tr:not(.grp)')->each ],
    [ [ '12 Dec', '36', 'today' ], [ '13 Dec', '', 'tomorrow' ], [ '15 Dec', '', 'in 3 days' ], [ '28 Dec', '25', 'in 16 days' ], [ '2 Jan', '57', 'in 21 days' ], [ '28 Feb', '35', 'in 78 days' ], [ '12 Apr', '42', 'in 121 days' ] ],
    'the date as "12 Dec", the age turned only when the year is known (Apple\'s omitted year and v4\'s --MMDD show none), 29 February on the 28th in 2027';
$dec->element_exists('table.bdays td.nm a[href="/c/bd-today?back=%2Fbirthdays"] span.av', 'the row links to the card')->element_exists('table.bdays td.nm a[href="/c/bd-month?back=%2Fbirthdays"] img.av[src="https://photos.example/month.jpg"][referrerpolicy=no-referrer]', 'with the avatar as in the list');
$dec->get_ok('/c/bd-leap')->status_is(200)->content_like(qr/<dt>Birthday<\/dt><dd>1992-02-29<\/dd>/, 'the card still shows the birthday as stored');
# the day is read in the calendar feature's zone: far enough east it is already the 13th
SKIP: {
    skip 'no tzdata for Pacific/Kiritimati here', 2 unless Hearth::Calendar::ICal::valid_timezone('Pacific/Kiritimati');
    my $east = fresh(as => 'ann@home.test', now => $noon, cal => { timezone => 'Pacific/Kiritimati' });
    $east->get_ok('/birthdays')->status_is(200);
    is_deeply [ map { $_->all_text =~ s/^\s+|\s+$//gr } $east->tx->res->dom->find('table.bdays tr.grp td, table.bdays td.nm span.n')->each ],
        [ 'Today (1)', 'Birthday Tomorrow', 'This week (1)', 'Birthday Week', 'This month (1)', 'Birthday Month', 'Later (4)', 'New Year', 'Leap Day', 'A. Becker', 'Birthday Today' ], 'noon UTC is the 13th there: the 12 December birthday has wrapped to next year';
}
my $none = fresh(as => 'bob@home.test', now => $noon);
$none->get_ok('/birthdays')->status_is(200)->text_is('.empty__title' => 'No birthdays yet.');
$dav->{down} = 1; $dec->get_ok('/birthdays')->status_is(503)->text_like('.error' => qr/did not answer/); $dav->{down} = 0;

# ---- import: a .vcf and Google's CSV through the page; export
$ann->get_ok('/import')->status_is(200)->element_exists('form[action="/import"][enctype="multipart/form-data"] input[type=file][name=file]')->element_exists('select[name=book] option[value=work]', 'two books: a choice');
$ann->post_ok('/import' => \%origin => form => { file => { content => 'nothing', filename => 'x.vcf' } })->status_is(302); $ann->get_ok('/import')->text_like('.error' => qr/Nothing to import/);
$n = @{ $dav->{calls} };
$ann->post_ok('/import' => \%origin => form => { book => 'work', file => { content => vcf('VERSION:3.0', 'UID:imp-1', 'FN:Imported One', 'EMAIL:one@imported.example') . vcf('VERSION:3.0', 'FN:Imported Two') . vcf('VERSION:3.0', 'UID:aj', 'FN:Already'), filename => 'phone.vcf' } })->status_is(302)->header_is(Location => '/');
my @puts = calls_since($n, 'PUT'); is scalar @puts, 2, 'two cards written'; is $puts[0][2], '/ann%40home.test/work/imp-1.vcf', 'into the chosen book'; like $puts[1][2], qr{^/ann%40home\.test/work/hearth-[0-9a-f]{32}\.vcf$}, 'a card without a UID gets one'; is_deeply $puts[0][4], { create => 1 };
$ann->get_ok('/')->content_like(qr/Imported 2 contacts into Work book \(1 already there\)\./);
$ann->post_ok('/import' => \%origin => form => { file => { content => qq{Name,E-mail 1 - Value,Phone 1 - Value,Group Membership\r\nCsv Person,csv\@example.org,555 0100,* myContacts ::: * starred\r\n}, filename => 'contacts.csv' } })->status_is(302);
$ann->get_ok('/')->content_like(qr/Imported 1 contact into Contacts\./); is_deeply [ (listed($ann))[0 .. 2] ], [ '★ Favorites (2)', 'Csv Person', 'Kristine Kelly' ], 'the starred CSV row is a favorite';
$ann->post_ok('/import' => \%origin => form => { file => { content => qq{Name,E-mail 1 - Value,Phone 1 - Value,Group Membership\r\nCsv Person,csv\@example.org,555 0100,* myContacts ::: * starred\r\n}, filename => 'contacts.csv' } })->status_is(302);
$ann->get_ok('/')->content_like(qr/Imported 0 contacts into Contacts \(1 already there\)\./, 'the same CSV again adds nothing');
$ann->get_ok('/export')->status_is(200)->header_like('Content-Type' => qr{^text/vcard})->header_like('Content-Disposition' => qr/^attachment; filename="contacts-\d{4}-\d\d-\d\d\.vcf"$/);
is scalar(() = $ann->tx->res->body =~ /BEGIN:VCARD/g), 18, 'every live card, the trash left out'; like $ann->tx->res->body, qr/FN:Imported One/; unlike $ann->tx->res->body, qr/X-HEARTH-NOT-DUP/, 'the not-duplicate memory stays home';

# ---- Bob sees none of it; odd paths
my $bob = fresh(as => 'bob@home.test');
$bob->get_ok('/')->status_is(200)->text_is('.empty__title' => 'No contacts yet.');
$bob->get_ok('/c/kris')->status_is(404, "ann's card is not bob's");
$bob->post_ok('/c/kris' => \%origin => form => { given => 'mine', etag => 'x' })->status_is(404);
like $dav->item('ann@home.test', 'contacts', 'kris.vcf')->{vcf}, qr/FN:Kristine Kelly/, "ann's untouched";
$ann->get_ok('/c/..%2F..%2Fbob%40home.test')->status_is(404);
my $narrow = fresh(as => 'ann@home.test');
$narrow->get_ok('/')->element_exists('input#nav.sidenav-toggle')->element_exists('label.sidenav-btn[for=nav]')->element_exists('nav.sidenav--tree')->element_exists('a.only-md[href="/new"]', 'the phone layout: the menu behind a label, a create button in the toolbar');

# ---- the CLI side: the module, the site, accounts, import, export, purge
my $d = tempdir(CLEANUP => 1);
mkdir "$d/secrets"; chmod 0700, "$d/secrets"; spew_atomic("$d/secrets/db.password", "pw\n", 0600);
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets"; $ENV{HEARTH_RADICALE_DIR} = "$d/collections";
my (@cmds, %health);
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; push @cmds, join ' ', @cmd; return (0, '', '') };
my $http = sub ($url) { return $health{$url} // { success => 0, status => 599, reason => 'Internal Exception', content => 'Connection refused' } };
require Hearth::Config;
spew_atomic("$d/hearth.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { contacts: { enabled: true }, calendar: { enabled: true, listen: 'http://127.0.0.1:5232' }, login: { enabled: true } }\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
{
    package FakeIdentity;
    sub new { bless {}, shift }
    sub find ($self, $email) { return { 'ann@home.test' => { account_id => 1, email => 'ann@home.test', status => 'active' }, 'old@home.test' => { account_id => 2, email => 'old@home.test', status => 'deleted' } }->{ lc $email } }
}
sub mod (%o) { my $m = Hearth::Contacts->new(cli => $cli, name => 'contacts', config => $cfg, fcfg => { enabled => 1, %{ $o{fcfg} // {} } }, runner => $runner, http => $http, dav => $dav); $m->{wait_tries} = 1; $m->{identity} = FakeIdentity->new; return $m }
sub run_verb ($m, @argv) { my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; $m->{cli}{out} = \*STDOUT; utf8::decode($out); return ($rc, $out, $x) }
my $m = mod();
is_deeply [ map { $_->{name} } $m->verbs ], [qw(status url accounts import export purge verify ai)], 'the verbs'; is_deeply [ map { $_->{name} } grep { $_->{read} } $m->verbs ], [qw(status url accounts export verify ai)], 'the read-only ones marked (status and url from the base)';
is $m->unit, 'hearth-contacts.service'; is $m->service_user, 'hearth-contacts'; is $m->listen, 'http://127.0.0.1:8086', 'the default port'; is $m->url, 'http://contacts.home.test'; is $m->radicale, 'http://127.0.0.1:5232', 'Radicale where the calendar feature put it'; is $m->trash_days, 30;
is_deeply [ $m->http_sites ], [ { name => 'contacts', host => 'contacts', proxy => 'http://127.0.0.1:8086', metrics => 'http://127.0.0.1:8086', auth => 1, extra => "    client_max_body_size 50m;\n" } ], 'the site, behind the login (and where /metrics goes), taking an import of 50 MB (nginx\'s default is 1 MB)';
is_deeply [ $m->data ], [], 'no data of its own: the cards are the calendar feature\'s';
ok !$m->can('account_objects'), 'deprovision is the calendar module\'s job';
like join("\n", @{ mod(fcfg => { listen => 'nope', trash_days => 'soon' })->check->{problems} }), qr/listen must be http:\/\/host:port.*\ntrash_days must be a whole number/, 'config problems';
my $manifest = Hearth::Features->new(dir => "$FindBin::Bin/../features")->get('contacts');
is_deeply $manifest->{requires}, [qw(calendar login web)], 'the manifest needs the calendar (Radicale), the login and the web'; is_deeply $manifest->{units}, [qw(hearth-contacts.service hearth-contacts-purge.timer)]; is_deeply $manifest->{ports}, [8086];
require Hearth::Theme;
is_deeply [ map { "$_->{label} $_->{href} $_->{icon}" } grep { $_->{label} eq 'Contacts' } @{ Hearth::Theme->new(config => { base_domain => 'home.test', features => { contacts => { enabled => 1 } } })->sites } ], [ 'Contacts //contacts.home.test/ contacts' ], 'the launcher tile';
like Hearth::Theme::icon_svg('contacts'), qr/^<svg class="launcher__icon"/, 'with an icon of its own';
# status
$health{'http://127.0.0.1:8086/healthz'} = { success => 1, status => 200, reason => 'OK', content => qq({"ok":true,"hearthd":"$Hearth::VERSION","radicale":"ok"}) };
my ($rc, $out, $x) = run_verb($m, 'status'); is $rc, 0, 'status ok' or diag $x;
like $out, qr/^contacts: answering on http:\/\/127\.0\.0\.1:8086 \(hearthd \Q$Hearth::VERSION\E, radicale ok\)\n  nothing stored yet\n  at http:\/\/contacts\.home\.test\/\n$/, 'the status' or diag $out;
is $m->status_text, 'answering on 127.0.0.1:8086';
$health{'http://127.0.0.1:8086/healthz'} = { success => 1, status => 200, reason => 'OK', content => qq({"ok":true,"hearthd":"$Hearth::VERSION","radicale":"error"}) };
($rc, $out) = run_verb($m, 'status'); is $rc, 1, 'Radicale down behind a daemon that answers: exit 1'; like $out, qr/but Radicale is not/; like join("\n", @{ $m->check->{problems} }), qr/the contacts daemon answers but Radicale does not/;
is $m->status_text, 'answering, Radicale is not';
delete $health{'http://127.0.0.1:8086/healthz'}; ($rc, $out) = run_verb($m, 'status'); is $rc, 1; like $out, qr/not answering on http:\/\/127\.0\.0\.1:8086 \(HTTP 599/;
is_deeply $m->check->{problems}, [], 'a daemon that is simply down is the unit check\'s business';
# accounts, from Radicale's directory
my $root = "$d/collections/collection-root";
File::Path::make_path("$root/ann\@home.test/contacts", "$root/ann\@home.test/trash", "$root/ann\@home.test/family", "$root/bob\@home.test/work");
spew_atomic("$root/ann\@home.test/contacts/.Radicale.props", '{"tag":"VADDRESSBOOK","D:displayname":"Contacts"}'); spew_atomic("$root/ann\@home.test/trash/.Radicale.props", '{"tag":"VADDRESSBOOK","D:displayname":"Trash"}');
spew_atomic("$root/ann\@home.test/family/.Radicale.props", '{"tag":"VCALENDAR"}'); spew_atomic("$root/bob\@home.test/work/.Radicale.props", '{"tag":"VADDRESSBOOK","D:displayname":"Work"}');
spew_atomic("$root/ann\@home.test/contacts/$_.vcf", "x") for qw(a b c); spew_atomic("$root/ann\@home.test/trash/old.vcf", "x"); spew_atomic("$root/ann\@home.test/family/e.ics", "x");
($rc, $out) = run_verb($m, 'accounts'); is $rc, 0;
like $out, qr/^ACCOUNT\s+BOOKS\s+CONTACTS\s+TRASH\nann\@home\.test\s+1\s+3\s+1\nbob\@home\.test\s+1\s+0\s+0\n$/, 'per account: books (the trash not among them), cards, in the trash; the calendar ignored' or diag $out;
$cli->{opt}{json} = 1; ($rc, $out) = run_verb($m, 'accounts'); like $out, qr/"books" : 1,\n\s+"cards" : 3,\n\s+"email" : "ann\@home\.test",\n\s+"trash" : 1/, 'json'; delete $cli->{opt}{json};
($rc, $out) = run_verb($m, 'status'); like $out, qr/2 accounts with an address book/;
# import: over CardDAV as the account, into the first book, by UID
spew_atomic("$d/new.vcf", vcf('VERSION:3.0', 'UID:cli-1', 'FN:From the CLI', 'EMAIL:cli@example.org') . vcf('VERSION:3.0', 'UID:kris', 'FN:Already there') . vcf('VERSION:3.0', 'FN:No UID'));
($rc, $out, $x) = run_verb($m, 'import', 'ann@home.test', "$d/new.vcf"); is $rc, 0, 'import ok' or diag $x;
like $out, qr/^ann\@home\.test: address book "Contacts" \(exists\)\n  added 2 contacts, 1 already there\n$/, 'the report: counts, never a name' or diag $out;
like $dav->item('ann@home.test', 'contacts', 'cli-1.vcf')->{vcf}, qr/FN:From the CLI/, 'written as the account'; ok((grep { /^hearth-[0-9a-f]{32}\.vcf$/ } $dav->files('ann@home.test', 'contacts')), 'the card without a UID got one');
($rc, $out) = run_verb($m, 'import', 'ann@home.test', "$d/new.vcf"); like $out, qr/added 0 contacts, 3 already there/, 'again: nothing added';
spew_atomic("$d/google.csv", qq{Name,E-mail 1 - Value,Phone 1 - Value,Group Membership\r\nCli Csv,clicsv\@example.org,555 0199,* myContacts\r\n});
($rc, $out) = run_verb($m, 'import', 'ann@home.test', "$d/google.csv", '--book', 'Work book'); is $rc, 0; like $out, qr/^ann\@home\.test: Google CSV into address book "Work book" \(exists\)\n  added 1 contact, 0 already there\n$/ or diag $out;
ok((grep { $dav->item('ann@home.test', 'work', $_)->{vcf} =~ /FN:Cli Csv/ } $dav->files('ann@home.test', 'work')), 'into the named book');
$cli->{opt}{'dry-run'} = 1; ($rc, $out, $x) = run_verb($m, 'import', 'carol@home.test', "$d/new.vcf"); like $x, qr/no account carol/, 'the account must exist';
($rc, $out, $x) = run_verb(mod(), 'import', 'bob@home.test', "$d/new.vcf"); is $rc, undef; like $x, qr/no account bob\@home\.test/;
my $before = @{ $dav->{calls} };
($rc, $out, $x) = run_verb(mod(), 'import', 'ann@home.test', "$d/google.csv"); like $out, qr/would add 0 contacts, 1 already there/, 'dry run'; is scalar(grep { $_->[0] eq 'PUT' } calls_since($before)), 0, 'writes nothing';
delete $cli->{opt}{'dry-run'};
($rc, $out, $x) = run_verb($m, 'import', 'old@home.test', "$d/new.vcf"); like $x, qr/is deleted/; ($rc, $out, $x) = run_verb($m, 'import', 'ann@home.test', "$d/nope.vcf"); like $x, qr/not a file/;
spew_atomic("$d/empty.vcf", "hello\n"); ($rc, $out, $x) = run_verb($m, 'import', 'ann@home.test', "$d/empty.vcf"); like $x, qr/nothing to import/;
# export: to a file, or stdout
($rc, $out) = run_verb($m, 'export', 'ann@home.test', "$d/out.vcf"); is $rc, 0; like $out, qr/^wrote 21 contacts of ann\@home\.test to \Q$d\E\/out\.vcf\n$/ or diag $out;
my $exported = do { local (@ARGV, $/) = "$d/out.vcf"; <> }; is scalar(() = $exported =~ /BEGIN:VCARD/g), 21, 'every live card'; unlike $exported, qr/X-HEARTH-TRASHED/, 'not the trash'; unlike $exported, qr/X-HEARTH-NOT-DUP/, 'nor the not-duplicate memory'; like $exported, qr/FN:Pat One/, 'the card that carries it is there';
($rc, $out) = run_verb($m, 'export', 'ann@home.test'); like $out, qr/^BEGIN:VCARD\r\n/, 'to stdout without a file';
# purge: the trash, by the stamp, over CardDAV as each account that has one
$dav->add('ann@home.test', 'trash', 'old.vcf', vcf('VERSION:3.0', 'UID:old', 'FN:Old', 'X-HEARTH-TRASHED:2020-01-01T00:00:00Z'));
$dav->add('ann@home.test', 'trash', 'new.vcf', vcf('VERSION:3.0', 'UID:new', 'FN:New', 'X-HEARTH-TRASHED:' . Hearth::Contacts::now_stamp()));
$dav->add('ann@home.test', 'trash', 'nostamp.vcf', vcf('VERSION:3.0', 'UID:nostamp', 'FN:Put here by a phone'));
$cli->{opt}{'dry-run'} = 1; ($rc, $out) = run_verb($m, 'purge'); like $out, qr/^would drop 1 contact from the trash \(older than 30 days\), 4 newer kept, 1 without a date stamped today\n$/, 'dry run' or diag $out;
ok $dav->item('ann@home.test', 'trash', 'old.vcf'), 'still there'; unlike $dav->item('ann@home.test', 'trash', 'nostamp.vcf')->{vcf}, qr/X-HEARTH-TRASHED/, 'not stamped yet';
delete $cli->{opt}{'dry-run'};
($rc, $out) = run_verb($m, 'purge'); is $rc, 0; like $out, qr/^dropped 1 contact from the trash \(older than 30 days\), 4 newer kept, 1 without a date stamped today\n$/ or diag $out;
ok !$dav->item('ann@home.test', 'trash', 'old.vcf'), 'the old one gone'; ok $dav->item('ann@home.test', 'trash', 'new.vcf'), 'the new one kept'; like $dav->item('ann@home.test', 'trash', 'nostamp.vcf')->{vcf}, qr/X-HEARTH-TRASHED:\d{4}-/, 'the unstamped one stamped now';
($rc, $out) = run_verb(mod(fcfg => { trash_days => 0 }), 'purge'); like $out, qr/^dropped 5 contacts from the trash \(older than 0 days\)\n$/, 'trash_days 0: everything';
SKIP: {
    skip 'the hearth group exists on this machine', 2 if getgrnam('hearth');
    my @ch = $m->prepare;
    like "@ch", qr/created group hearth/, 'prepare makes the group'; like "@ch", qr/created user hearth-contacts/, 'and the daemon\'s user';
}

# ---- once per pool: with a vip on the calendar feature, only the node that holds it purges (Radicale is one writer at a time)
ok !defined $m->calendar_vip, 'no vip on the calendar: the pool of one'; ok $m->calendar_held, 'which holds everything';
{
    local $ENV{HEARTH_VIP_DIR} = "$d/vip";
    spew_atomic("$d/hearth-vip.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { contacts: { enabled: true }, calendar: { enabled: true, listen: 'http://127.0.0.1:5232', vip: 203.0.113.50 }, login: { enabled: true } }\n");
    my $vcfg = Hearth::Config->new(conf_path => "$d/hearth-vip.conf");
    my $vm = Hearth::Contacts->new(cli => bless({ out => \*STDOUT, err => \*STDERR, opt => {}, config => $vcfg }, 'Hearth::CLI'), name => 'contacts', config => $vcfg, fcfg => { enabled => 1 }, runner => $runner, http => $http, dav => $dav);
    $vm->{identity} = FakeIdentity->new;
    is $vm->calendar_vip, '203.0.113.50', 'the calendar\'s vip'; ok !$vm->calendar_held, 'not held here';
    ($rc, $out) = run_verb($vm, 'purge'); is $rc, 0, 'exit 0'; is $out, "contacts: this node does not hold the calendar vip 203.0.113.50; the node that does purges\n", 'not the holder: nothing done';
    mkdir "$d/vip"; spew_atomic("$d/vip/calendar", '');
    ok $vm->calendar_held, 'held once keepalived\'s flag is there'; ($rc, $out) = run_verb($vm, 'purge'); like $out, qr/^dropped 0 contacts from the trash/, 'the holder purges';
}

done_testing;
