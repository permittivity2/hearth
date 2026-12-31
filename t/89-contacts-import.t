# A person's contact import in the background (docs/contacts.md "Importing"): the reader (Hearth::Contacts::Import: the
# quick scan, the card iterator, the UIDs a card without one gets, Google's CSV rows), the writer into Radicale's files
# (Hearth::Contacts::Files) and over CardDAV, the store's SQL (Hearth::Contacts::Imports, schema contacts/002) on a
# throwaway PostgreSQL, the worker (the kind contacts.import: batches, the next batch queued, a stopped worker's import
# queued again by the minute's housekeeping and resumed without a card twice, a cancel, the same file twice, a Google CSV,
# a file that is not one), the requests runner end to end, and the page and the JSON routes (a small file at once with
# the answer it always had, a big one answered at once and queued, the status page, the list, the cancel, the failed
# cards, another account's imports). Fixtures: t/lib/ContactsFixture.pm (a Google-style export of 5,000 cards without
# UIDs, names outside ASCII, photos). Skipped where no PostgreSQL can be made.
use v5.36;
use utf8;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
use Time::HiRes ();
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use JSON::PP ();
use Hearth;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Contacts::Import;
use Hearth::Contacts::Files;
use Hearth::Contacts::VCard ();
use ContactsFixture;
use Pg;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
my $coll = "$d/collections";
make_path("$coll/collection-root");
spew_atomic("$coll/.Radicale.lock", '');
$ENV{HEARTH_RADICALE_DIR} = $coll;
my %T;      # timings for the report

my $V5000 = ContactsFixture::vcf(cards => 5000, photos => 250);
my $V500  = ContactsFixture::vcf(cards => 500, photos => 25);
my $CSV   = ContactsFixture::csv(rows => 300);
# what the fixture's cards carry (t/lib/ContactsFixture.pm: an email unless i % 5 == 4, a second one when i % 3 == 0; a phone unless i % 4 == 3, an office one when i % 11 == 0)
my $EM = grep { $_ % 5 != 4 || $_ % 3 == 0 } 0 .. 4999;
my $TEL = grep { $_ % 4 != 3 || $_ % 11 == 0 } 0 .. 4999;

# ================================================================================================================
# (1) the reader
# ================================================================================================================
my $t0 = Time::HiRes::time;
my $scan = Hearth::Contacts::Import::scan(bytes => $V5000, name => 'contacts.vcf');
$T{scan_5000} = Time::HiRes::time - $t0;
is_deeply [ @$scan{qw(kind cards with_email with_phone problem_count)} ], [ 'vcard', 5000, $EM, $TEL, 0 ], "the scan: 5000 cards, $EM with an email, $TEL with a phone, nothing wrong" or diag explain $scan;
cmp_ok $T{scan_5000}, '<', 5, sprintf('the scan of %.1f MB is quick (%.2f s)', length($V5000) / 1048576, $T{scan_5000});
my $cs = Hearth::Contacts::Import::scan(bytes => $CSV, name => 'contacts.csv');
is_deeply [ @$cs{qw(kind cards with_email with_phone)} ], [ 'csv', 300, 240, 225 ], 'a Google CSV: 300 rows' or diag explain $cs;
is Hearth::Contacts::Import::scan(bytes => $CSV, name => 'export')->{kind}, 'csv', 'a CSV told by its header when the name says nothing';
my $broken = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Lost One\r\n" . ContactsFixture::card(1) . "BEGIN:VCARD\r\nVERSION:3.0\r\nNOTE:only a note\r\nEND:VCARD\r\nBEGIN:VCARD\r\nFN:At the end\r\n";
my $bs = Hearth::Contacts::Import::scan(bytes => $broken, name => 'x.vcf');
is $bs->{cards}, 2, 'two whole cards'; is $bs->{problem_count}, 3, 'three problems';
is_deeply $bs->{problems}, [ 'line 1: BEGIN:VCARD without END:VCARD -- that card is left out', 'card 2: no FN, N, EMAIL, TEL or ORG line', 'line 18: BEGIN:VCARD without END:VCARD -- that card is left out' ], 'said with their places' or diag explain $bs->{problems};
for my $bad ([ '', 'nothing to import: the file is empty' ], [ "hello\n", 'nothing to import: the file holds no vCard' ], [ "BEGIN:VCARD\r\nFN:x\r\n", 'nothing to import: line 1: BEGIN:VCARD without END:VCARD' ],
             [ "Foo,Bar\r\n1,2\r\n", 'nothing to import: the file is neither vCards' ]) {
    eval { Hearth::Contacts::Import::scan(bytes => $bad->[0], name => ($bad->[0] =~ /,/ ? 'x.csv' : 'x.vcf')) };
    like $@, qr/^\Q$bad->[1]\E/, "refused: $bad->[1]";
}
eval { Hearth::Contacts::Import::scan(bytes => 'x' x 101, max_bytes => 100) }; like $@, qr/^the file is bigger than/, 'over the cap';
# the cards one at a time; skip passes the first ones by
{
    my $text = Hearth::Contacts::Import::decode_text($V5000);
    my $next = Hearth::Contacts::Import::cards(text => \$text, kind => 'vcard');
    my ($n, $first) = (0, undef);
    while (my ($i, $card) = $next->()) { $n++; $first //= $card }
    is $n, 5000, 'every card read'; is $first->display_name, 'José Müller', 'characters, not bytes';
    my $skip = Hearth::Contacts::Import::cards(text => \$text, kind => 'vcard', skip => 4998);
    my @rest; while (my ($i) = $skip->()) { push @rest, $i }
    is_deeply \@rest, [ 4999, 5000 ], 'skip: the numbers go on from there';
    my $ctext = Hearth::Contacts::Import::decode_text($CSV);
    my $cn = Hearth::Contacts::Import::cards(text => \$ctext, kind => 'csv');
    my @c; while (my ($i, $card) = $cn->()) { push @c, $card }
    is scalar @c, 300, 'the CSV: a card a row'; like $c[0]->uid, qr/^hearth-[0-9a-f]{32}$/, 'a UID from the row';
    is_deeply [ map { $_->uid } Hearth::Contacts::VCard::from_google_csv($ctext) ], [ map { $_->uid } @c ], 'the same cards as from_google_csv, the same UIDs';
    like $c[8]->note, qr/^Line one, "quoted"\s+line two$/, 'a quoted field with a comma, a quote and a line break';
}
# the CSV reader keeps the old one's ways
is_deeply [ Hearth::Contacts::VCard::parse_csv(qq{\x{FEFF}a,b\r\n"x,1","he said ""hi"""\r\n\r\n,\r\nlast,"open\nquote}) ], [ [ 'a', 'b' ], [ 'x,1', 'he said "hi"' ], [ 'last', "open\nquote" ] ], 'BOM, quotes, an empty row passed over, an unclosed quote to the end';
ok Hearth::Contacts::VCard::is_google_csv("Name,E-mail 1 - Value\r\nAnn,a\@b\r\n"), 'a Google header'; ok !Hearth::Contacts::VCard::is_google_csv("a,b\r\n"), 'not one';
# the UID of a card without one: stable, the REV and PRODID left out, the 0.138 one beside it
{
    my ($c1) = Hearth::Contacts::VCard::parse_vcards("BEGIN:VCARD\r\nVERSION:3.0\r\nPRODID:-//Exporter 1//EN\r\nREV:2026-01-01T00:00:00Z\r\nFN:Ann Other\r\nEMAIL:ann\@example.org\r\nEND:VCARD\r\n");
    my ($c2) = Hearth::Contacts::VCard::parse_vcards("BEGIN:VCARD\nVERSION:3.0\nPRODID:-//Exporter 2//EN\nREV:2026-12-31T00:00:00Z\nFN:Ann\n  Other\nEMAIL:ann\@example.org   \nEND:VCARD\n");
    my ($u1, $made1, $legacy1) = Hearth::Contacts::Import::uid_of($c1);
    my ($u2) = Hearth::Contacts::Import::uid_of($c2);
    like $u1, qr/^hearth-[0-9a-f]{32}$/; is $made1, 1, 'made'; is $u2, $u1, 'tomorrow\'s export of the same card (another REV, PRODID, folding, line ends): the same UID';
    my $old = 'hearth-' . substr(Digest::SHA::sha1_hex(do { my $t = $c1->to_string; utf8::encode($t); $t }), 0, 32);
    is $legacy1, $old, 'the 0.138 UID is known too';
    my ($c3) = Hearth::Contacts::VCard::parse_vcards("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:urn:uuid:1234\r\nFN:Has one\r\nEND:VCARD\r\n");
    is_deeply [ Hearth::Contacts::Import::uid_of($c3) ], [ 'urn:uuid:1234', 0, undef ], 'a card with a UID keeps it';
}

# ================================================================================================================
# (2) the writer: Radicale's files, and a CardDAV that is the same directory (so both ways see one store)
# ================================================================================================================
{
    package DirDAV;    # Radicale over the test's collections directory: address books are directories with .Radicale.props, cards .vcf files
    use v5.36;
    sub new ($class, %o) { bless { dir => $o{dir}, puts => 0, calls => [] }, $class }
    sub base ($self) { 'http://fake:5232' }
    sub ping ($self) { 1 }
    sub _udir ($self, $email) { return "$self->{dir}/collection-root/" . lc $email }
    sub _href ($email, $slug, $file = '') { return '/' . Hearth::Calendar::DAV::esc(lc $email) . "/$slug/" . ($file eq '' ? '' : Hearth::Calendar::DAV::esc($file)) }
    sub _split ($self, $href) { my ($u, $slug, $file) = $href =~ m{^/([^/]+)/([^/]+)/([^/]*)$} or return (); return (Hearth::Calendar::DAV::unesc($u), $slug, Hearth::Calendar::DAV::unesc($file)) }
    sub addressbooks ($self, $email) {
        push @{ $self->{calls} }, 'PROPFIND';
        my $u = $self->_udir($email);
        opendir my $dh, $u or return [];
        my @b;
        for my $c (sort grep { !/^\./ && -d "$u/$_" } readdir $dh) {
            my $p = eval { JSON::PP->new->decode(Hearth::Util::slurp("$u/$c/.Radicale.props")) } // next;
            push @b, { href => _href($email, $c), slug => $c, name => $p->{'D:displayname'} // $c } if ($p->{tag} // '') eq 'VADDRESSBOOK';
        }
        return [ sort { lc $a->{name} cmp lc $b->{name} } @b ];
    }
    sub cards ($self, $email, $href) {
        push @{ $self->{calls} }, 'REPORT';
        my (undef, $slug) = $self->_split($href);
        my $dir = $self->_udir($email) . "/$slug";
        opendir my $dh, $dir or die "the calendar server answered 404 to REPORT\n";
        return [ map { my $t = Hearth::Util::slurp("$dir/$_"); utf8::decode($t); { href => _href($email, $slug, $_), etag => '"' . length($t) . '"', vcf => $t } } sort grep { /\.vcf$/ && !/^\./ } readdir $dh ];
    }
    sub put ($self, $email, $href, $vcf, %o) {
        $self->{puts}++;
        my ($u, $slug, $file) = $self->_split($href);
        my $path = $self->_udir($email) . "/$slug/$file";
        die "the calendar server answered 500 to PUT\n" if $self->{refuse} && $vcf =~ $self->{refuse};
        return { status => 412, stale => 1 } if $o{create} && -e $path;
        my $b = $vcf; utf8::encode($b) if utf8::is_utf8($b);
        Hearth::Util::spew_atomic($path, $b, 0640);
        return { status => 201, etag => '"' . length($b) . '"' };
    }
    sub warm ($self, $email, $href, %o) { push @{ $self->{warms} }, [ lc $email, $href, $o{timeout} ]; return 0.25 }
    sub mkaddressbook ($self, $email, $href, $name) {
        my (undef, $slug) = $self->_split($href);
        my $dir = $self->_udir($email) . "/$slug";
        return { status => 405, exists => 1 } if -d $dir;
        File::Path::make_path($dir);
        Hearth::Util::spew_atomic("$dir/.Radicale.props", JSON::PP->new->encode({ tag => 'VADDRESSBOOK', 'D:displayname' => $name }), 0640);
        return { status => 201 };
    }
}
sub vcf_files ($email, $slug = 'contacts') { opendir my $dh, "$coll/collection-root/$email/$slug" or return wantarray ? () : 0; my @f = sort grep { /\.vcf$/ && !/^\./ } readdir $dh; return wantarray ? @f : scalar @f }
sub file_uids ($email, $slug = 'contacts') { my %u; for my $f (vcf_files($email, $slug)) { my ($u) = slurp("$coll/collection-root/$email/$slug/$f") =~ /^UID:(.*?)\r?$/m; $u{$u}++ } return \%u }
my $dav = DirDAV->new(dir => $coll);
my $files = Hearth::Contacts::Files->new(dir => $coll, user => 'radicale', as_root => 0);
{
    my $text = Hearth::Contacts::Import::decode_text($V5000);
    my $w = Hearth::Contacts::Import->new(dav => $dav, files => $files, email => 'Writer@Home.test');
    $w->prepare;
    is $w->book->{name}, 'Contacts', 'no book: "Contacts" made'; ok $w->writes_files, 'the files are writable: the fast way';
    my $saves = 0;
    $t0 = Time::HiRes::time;
    my $st = $w->run(next => Hearth::Contacts::Import::cards(text => \$text, kind => 'vcard'), save => sub ($s) { $saves++; 1 });
    $T{files_5000} = Time::HiRes::time - $t0;
    is_deeply [ @$st{qw(position added skipped failed finished stopped)} ], [ 5000, 5000, 0, 0, 1, 0 ], '5000 cards written into the files' or diag explain { %$st, failed_cards => undef };
    cmp_ok $saves, '>=', 50, "the place saved as it went ($saves times)";
    my @f = vcf_files('writer@home.test');
    is scalar @f, 5000, '5000 files'; ok !(grep { !/^hearth-[0-9a-f]{32}\.vcf$/ } @f), 'each named by its derived UID';
    my $u = file_uids('writer@home.test'); is scalar(keys %$u), 5000, '5000 distinct UIDs'; ok !(grep { $_ > 1 } values %$u), 'no UID twice';
    my $one = slurp("$coll/collection-root/writer\@home.test/contacts/$f[0]"); like $one, qr/^BEGIN:VCARD\r\nVERSION:3\.0\r\n/; like $one, qr/\r\nUID:hearth-[0-9a-f]{32}\r\nEND:VCARD\r\n$/, 'the UID added at the end';
    is sprintf('%o', (stat "$coll/collection-root/writer\@home.test/contacts/$f[0]")[2] & 07777), '640', 'mode 0640, as Radicale writes';
    ok !(grep { /^\.hearth-import/ } do { opendir my $dh, "$coll/collection-root/writer\@home.test/contacts"; readdir $dh }), 'no temporary file left';
    is $dav->{puts}, 0, 'not one PUT';
    my $photo = grep { /PHOTO;ENCODING=b/ } map { slurp("$coll/collection-root/writer\@home.test/contacts/$_") } @f[0 .. 99]; ok $photo, 'photos came along';
    # again: everything there already, by the derived UIDs
    my $w2 = Hearth::Contacts::Import->new(dav => $dav, files => $files, email => 'writer@home.test')->prepare;
    is scalar(keys %{ $w2->have }), 5000, 'the UIDs read from the files';
    $t0 = Time::HiRes::time;
    my $st2 = $w2->run(next => Hearth::Contacts::Import::cards(text => \$text, kind => 'vcard'));
    $T{files_5000_again} = Time::HiRes::time - $t0;
    is_deeply [ @$st2{qw(added skipped failed)} ], [ 0, 5000, 0 ], 'the same file twice adds nothing'; is scalar(vcf_files('writer@home.test')), 5000, 'still 5000';
    # Files' own refusals: no directory, a bad name; an existing file is never written over
    eval { $files->write('writer@home.test', '../x', []) }; like $@, qr/^not an address book/;
    eval { $files->write('writer@home.test', 'contacts', [ [ '../evil.vcf', 'x' ] ]) }; like $@, qr/^not a card's file name/;
    is_deeply $files->write('writer@home.test', 'contacts', [ [ $f[0], 'other' ], [ 'new-one.vcf', "BEGIN:VCARD\r\nEND:VCARD\r\n" ] ]), [ 'exists', 'ok' ], 'a file there is never written over';
    eval { $files->write('nobody@home.test', 'contacts', [ [ 'a.vcf', 'x' ] ]) }; like $@, qr/^the address book's directory is not there/;
    ok !$files->usable('nobody@home.test'), 'not usable without the account\'s directory';
}
# the warm-up's request: a sync-collection of the book's ETags as the account -- the page's own request, so Radicale's first
# sync (a history entry per card: 48 s for 3,000 on hearth-sb53) is paid here, not by the page; a server that will not sync: a PROPFIND
{
    require Hearth::Contacts::DAV;
    my $real = Hearth::Contacts::DAV->new(base => 'http://127.0.0.1:5232');
    my @seen; $real->{warm_http} = sub (@r) { push @seen, \@r; return { status => 207 } };
    ok defined $real->warm('Ann@Home.test', '/ann%40home.test/contacts/', timeout => 5), 'warmed';
    is scalar @seen, 1, 'one request';
    is_deeply [ @{ $seen[0] }[0, 1] ], [ 'REPORT', 'http://127.0.0.1:5232/ann%40home.test/contacts/' ]; is_deeply [ @{ $seen[0][2] }{qw(X-Remote-User Depth)} ], [ 'ann@home.test', 0 ];
    like $seen[0][3], qr/<D:sync-collection .*<D:sync-token\/>.*<D:getetag\/>/s, 'a sync-collection from no token, the ETags only'; unlike $seen[0][3], qr/address-data/, 'not the cards';
    @seen = (); $real->{warm_http} = sub (@r) { push @seen, \@r; return { status => $r[0] eq 'REPORT' ? 403 : 207 } };
    ok defined $real->warm('ann@home.test', '/x/', timeout => 5), 'no sync-collection: warmed by the PROPFIND';
    is_deeply [ map { $_->[0] } @seen ], [qw(REPORT PROPFIND)]; is $seen[1][2]{Depth}, 1; like $seen[1][3], qr/<D:propfind.*<D:getetag\/>/s;
    $real->{warm_http} = sub (@r) { return { status => 500 } }; eval { $real->warm('ann@home.test', '/x/', timeout => 5) }; like $@, qr/answered 500 to PROPFIND/;
}
# the cards imported by hearthd 0.138 (its UID): not imported again
{
    my ($c) = Hearth::Contacts::VCard::parse_vcards(ContactsFixture::card(7));
    my (undef, undef, $legacy) = Hearth::Contacts::Import::uid_of($c);
    $dav->mkaddressbook('legacy@home.test', '/legacy%40home.test/contacts/', 'Contacts');
    my $c2 = Hearth::Contacts::VCard->parse(ContactsFixture::card(7)); $c2->add('UID', $legacy);
    spew_atomic("$coll/collection-root/legacy\@home.test/contacts/$legacy.vcf", do { my $t = $c2->to_string; utf8::encode($t); $t });
    my $w = Hearth::Contacts::Import->new(dav => $dav, files => $files, email => 'legacy@home.test')->prepare;
    my $text = Hearth::Contacts::Import::decode_text(ContactsFixture::vcf(cards => 10));
    my $st = $w->run(next => Hearth::Contacts::Import::cards(text => \$text, kind => 'vcard'));
    is_deeply [ @$st{qw(added skipped)} ], [ 9, 1 ], 'the card 0.138 imported (its UID) is not imported twice';
}
# over CardDAV (no files): the same counts, one PUT a card; a refused card is counted, named and kept for the download
{
    local $dav->{refuse} = qr/FN:Zoë Müller\r/;
    my $text = Hearth::Contacts::Import::decode_text($V500);
    my $w = Hearth::Contacts::Import->new(dav => $dav, email => 'puts@home.test')->prepare;
    ok !$w->writes_files, 'no files given: CardDAV';
    $dav->{puts} = 0;
    $t0 = Time::HiRes::time;
    my $st = $w->run(next => Hearth::Contacts::Import::cards(text => \$text, kind => 'vcard'));
    $T{dav_500_fake} = Time::HiRes::time - $t0;
    is $st->{failed}, 1, 'one refused'; is $st->{added}, 499; is $dav->{puts}, 500, 'one PUT a card';
    is_deeply $st->{errors}, [ { card => 2, name => 'Zoë Müller', why => 'the contacts server refused it: the calendar server answered 500 to PUT' } ], 'the failure: the card, its name, why';
    like $st->{failed_cards}, qr/^BEGIN:VCARD\r\nVERSION:3\.0\r\nFN:Zoë Müller\r\n/, 'the card as the file had it, for the download'; unlike $st->{failed_cards}, qr/UID:/, 'as it came: no UID of ours';
}

# ================================================================================================================
# (3) the store and the worker, on a throwaway PostgreSQL
# ================================================================================================================
my $pg = Pg::start(modules => [qw(identity fleet contacts)]);
unless ($pg) { diag "no PostgreSQL here: $Pg::why"; diag sprintf('timings: %s', join ', ', map { sprintf('%s %.2f s', $_, $T{$_}) } sort keys %T); done_testing; exit }
my $dbh = $pg->{dbh};
my %acct;
for my $e (qw(ann@home.test bob@home.test carol@home.test)) { ($acct{$e}) = $dbh->selectrow_array("INSERT INTO identity.accounts (email, display_name) VALUES (?, ?) RETURNING account_id", undef, $e, $e) }
require Hearth::Contacts::Imports; require Hearth::Fleet::Requests; require Hearth::Contacts; require Hearth::CLI; require Hearth::Config;
my $store = Hearth::Contacts::Imports->new(dbh => $dbh);
my $rq = Hearth::Fleet::Requests->new(dbh => $dbh);
ok $store->tables_ok, 'contacts.imports is there (schema contacts/002)';
my @cols = map { $_->[0] } @{ $dbh->selectall_arrayref("SELECT column_name FROM information_schema.columns WHERE table_schema = 'contacts' AND table_name = 'imports' ORDER BY ordinal_position") };
is_deeply [ grep { /^(?:import_id|account_id|email|file_name|size|cards_found|book|state|added|skipped|updated|failed|started_at|ended_at|error|request_id)$/ } @cols ],
    [ qw(import_id account_id email request_id file_name size cards_found book state added skipped updated failed error started_at ended_at) ], 'the columns asked for';
eval { $dbh->do("UPDATE contacts.imports SET state = 'lost'") }; ok !$@, 'an update of nothing is fine';
eval { $dbh->do("INSERT INTO contacts.imports (account_id, email, file_name, size, state) VALUES (?, 'ann\@home.test', 'x', 1, 'lost')", undef, $acct{'ann@home.test'}) }; like $@, qr/check constraint/, 'the states are checked';

my $cfgd = tempdir(CLEANUP => 1);
spew_atomic("$cfgd/hearth.conf", "base_domain: home.test\nfeatures: { contacts: { enabled: true, import_budget: 5 }, calendar: { enabled: true } }\n");
my $cfg = Hearth::Config->new(conf_path => "$cfgd/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
sub worker (%o) {
    my $m = Hearth::Contacts->new(cli => $cli, name => 'contacts', config => $cfg, fcfg => { enabled => 1, import_budget => 5, %{ $o{fcfg} // {} } }, runner => sub { (0, '', '') }, http => sub { {} }, dav => $dav, migrate => sub { () });
    $m->{dbh} = $dbh; $m->{files} = exists $o{files} ? $o{files} : $files;
    my $tick = 0; $m->{import_clock} = $o{clock} // sub { $tick += 0.004 };     # 5 s of budget = 1250 cards a batch
    return $m;
}
sub queue ($email, $bytes, $name, %o) {
    my $s = Hearth::Contacts::Import::scan(bytes => $bytes, name => $name);
    my $id = $store->add(account_id => $acct{$email}, email => $email, file_name => $name, size => length $bytes, kind => $s->{kind}, cards_found => $s->{cards},
                         with_email => $s->{with_email}, with_phone => $s->{with_phone}, book => $o{book}, bytes => $bytes);
    my $rid = $rq->add(kind => 'contacts.import', args => { import_id => $id, account_id => $acct{$email} }, asked_by => $email);
    $store->set_request($id, $rid);
    return ($id, $rid);
}
my $w = worker();
is_deeply [ sort keys %{ { $w->admin_requests } } ], [ 'contacts.import', 'contacts.merge' ], 'the kinds contacts.import and contacts.merge (t/107)'; is { $w->admin_requests }->{'contacts.import'}{code}, 'request_import';
is { $w->admin_requests }->{'contacts.import'}{serves}, 'serves_import', 'served where the calendar\'s Radicale is live'; is $w->serves_import, 1, 'a node of its own: here';
# ann's 5000 cards: four batches of 1250, each queueing the next
my ($id1, $rid1) = queue('ann@home.test', $V5000, 'contacts.vcf');
my $row = $store->get($id1, $acct{'ann@home.test'});
is_deeply [ @$row{qw(state cards_found with_email with_phone position has_bytes kind)} ], [ 'queued', 5000, $EM, $TEL, 0, 1, 'vcard' ], 'queued with the scan\'s counts and the bytes';
is $store->get($id1, $acct{'bob@home.test'}), undef, 'bob does not see it';
is $rq->claim(node => 'node-a', kinds => ['contacts.import'])->{request_id}, $rid1, 'the runner claims the request';
my @lines = $w->request_import({ import_id => $id1 });
$rq->finish($rid1, ok => 1, result => $lines[0]);
like $lines[0], qr/^import #$id1 for ann\@home\.test \(contacts\.vcf\): (12\d\d) of 5000 cards so far \(\1 added, 0 already there, 0 failed\); goes on as request #(\d+)$/, 'the first batch (five seconds\' worth), the next queued' or diag explain \@lines;
my ($p1, $rid2) = $lines[0] =~ /: (\d+) of 5000 .* request #(\d+)$/;
$row = $store->get_any($id1);
is_deeply [ @$row{qw(state position added request_id has_bytes)} ], [ 'running', $p1, $p1, $rid2, 1 ], 'running, its place saved, the bytes kept, the next request on the row';
is $row->{lease_until}, undef, 'the lease let go between batches'; is $row->{book}, 'contacts'; is $row->{book_name}, 'Contacts';
is $rq->get($rid2)->{kind}, 'contacts.import'; is_deeply $rq->get($rid2)->{args}, { import_id => $id1, account_id => $acct{'ann@home.test'} };
is_deeply [ $w->minutely ], [], 'the minute\'s housekeeping leaves it: its next request waits';
# the worker stops mid-batch (taken, a few hundred cards written, nothing saved): the lease runs out, the minute queues it again
$rq->claim(node => 'node-a', kinds => ['contacts.import']);    # the request the stopped worker had claimed
ok $store->take($id1, node => 'node-a', lease => 120), 'taken';
{
    my $text = Hearth::Contacts::Import::decode_text($V5000);
    my $wr = Hearth::Contacts::Import->new(dav => $dav, files => $files, email => 'ann@home.test', book => 'contacts')->prepare;
    my $next = Hearth::Contacts::Import::cards(text => \$text, kind => 'vcard', skip => $p1);
    my $n = 0; my $partial = sub { return () if $n++ >= 300; return $next->() };
    $wr->run(next => $partial);      # written, never saved: the crash
}
is scalar(vcf_files('ann@home.test')), $p1 + 300, 'the 300 of the stopped batch are there';
is_deeply [ $store->stalled(minutes => 2) ], [], 'not stalled while its lease holds';
$dbh->do("UPDATE contacts.imports SET lease_until = now() - interval '3 minutes', touched_at = now() - interval '5 minutes' WHERE import_id = ?", undef, $id1);
my @m = $w->minutely;
like $m[0] // '', qr/^import #$id1 for ann\@home\.test stopped at card $p1 of 5000: queued again as request #(\d+)$/, 'queued again where it stopped' or diag explain \@m;
my ($rid3) = $m[0] =~ /request #(\d+)$/;
is $rq->get($rid2)->{state}, 'failed', 'the stopped worker\'s request closed'; like $rq->get($rid2)->{result}, qr/the worker stopped during import #$id1; queued again/;
is $store->get_any($id1)->{attempts}, 1, 'counted'; is_deeply [ $w->minutely ], [], 'once';
# the rest, batch by batch, as the runner would take them
my $guard = 0;
my $rid = $rid3;
while ($guard++ < 10) {
    $rq->claim(node => 'node-a', kinds => ['contacts.import']);
    my @l = $w->request_import({ import_id => $id1 });
    $rq->finish($rid, ok => 1, result => $l[0]);
    last unless $l[0] =~ /goes on as request #(\d+)$/;
    $rid = $1;
}
$row = $store->get_any($id1);
is_deeply [ @$row{qw(state position added skipped failed has_bytes)} ], [ 'done', 5000, 4700, 300, 0, 0 ], 'done: the 300 the stopped batch wrote counted as there already, the bytes gone' or diag explain $row;
my $u = file_uids('ann@home.test'); is scalar(keys %$u), 5000, '5000 cards'; ok !(grep { $_ > 1 } values %$u), 'not one twice';
like join("\n", $w->request_import({ import_id => $id1 })), qr/^import #$id1 for ann\@home\.test is done already$/, 'a finished import is left alone';
# the same file again: nothing added
my ($id2) = queue('ann@home.test', $V5000, 'contacts-again.vcf');
my $wbig = worker(clock => sub { 0 });    # no budget spent: one batch
@lines = $wbig->request_import({ import_id => $id2 });
like $lines[0], qr/^import #$id2 for ann\@home\.test \(contacts-again\.vcf\): 0 added, 5000 already there, 0 failed \(5000 cards in \d+ s\)$/, 'the same file twice: nothing added' or diag explain \@lines;
# a Google CSV into a book named
$dav->mkaddressbook('bob@home.test', '/bob%40home.test/work/', 'Work');
my ($id3) = queue('bob@home.test', $CSV, 'contacts.csv', book => 'work');
@lines = $wbig->request_import({ import_id => $id3 });
like $lines[0], qr/300 added, 0 already there, 0 failed \(300 cards in \d+ s; Radicale read the book in 0\.2 s\)$/, 'the CSV, and Radicale asked to read the new cards once' or diag explain \@lines;
is_deeply $dav->{warms}[-1], [ 'bob@home.test', '/bob%40home.test/work/', 600 ], 'the warm-up: the book, as the account, with a long timeout'; is scalar(vcf_files('bob@home.test', 'work')), 300, 'into Work';
is $store->get_any($id3)->{book_name}, 'Work';
# a book that is not there any more: the import fails, said why, the bytes go
my ($id4) = queue('bob@home.test', $CSV, 'gone.csv', book => 'gone');
eval { $wbig->request_import({ import_id => $id4 }) }; like $@, qr/^import #$id4 for bob\@home\.test \(gone\.csv\): No such address book\./;
is_deeply [ @{ $store->get_any($id4) }{qw(state error has_bytes)} ], [ 'failed', 'No such address book.', 0 ];
# a cancel between batches, and one in the middle of a batch
my ($id5) = queue('carol@home.test', $V500, 'carol.vcf');
my $wsmall = worker(clock => do { my $t = 0; sub { $t += 0.02 } });     # 250 cards a batch
@lines = $wsmall->request_import({ import_id => $id5 }); like $lines[0], qr/(2[45]\d) of 500 cards so far/; my ($p5) = $lines[0] =~ /(\d+) of 500/;
ok $store->cancel($id5, $acct{'carol@home.test'}), 'cancelled'; ok !$store->cancel($id5, $acct{'carol@home.test'}), 'once';
like join('', $wsmall->request_import({ import_id => $id5 })), qr/is cancelled already$/, 'the next batch does nothing';
is_deeply [ @{ $store->get_any($id5) }{qw(state position added has_bytes)} ], [ 'cancelled', $p5, $p5, 0 ], 'the cards written so far stay counted; the bytes go';
my ($id6) = queue('carol@home.test', ContactsFixture::vcf(cards => 400, uids => 1), 'mid.vcf');
{
    no warnings 'redefine';
    my $orig = \&Hearth::Contacts::Imports::save; my $n = 0;
    local *Hearth::Contacts::Imports::save = sub ($s, $id, %o) { $s->cancel($id, $acct{'carol@home.test'}) if defined $o{position} && ++$n == 2; return $orig->($s, $id, %o) };
    @lines = worker(clock => sub { 0 })->request_import({ import_id => $id6 });
}
like $lines[0], qr/^import #$id6 for carol\@home\.test \(mid\.vcf\): cancelled at card \d+ of 400/, 'a cancel stops a running import at its next save' or diag explain \@lines;
cmp_ok $store->get_any($id6)->{position}, '<', 400;
is $store->in_flight($acct{'carol@home.test'}), 0, 'nothing in flight';
# failures kept: the first 20 named, the cards for the download
{
    local $dav->{refuse} = qr/FN:/;
    my ($id7) = queue('carol@home.test', ContactsFixture::vcf(cards => 30, uids => 1) =~ s/UID:fixture-/UID:refused-/gr, 'refused.vcf');
    @lines = worker(files => undef, clock => sub { 0 })->request_import({ import_id => $id7 });
    my $r7 = $store->get($id7, $acct{'carol@home.test'});
    is_deeply [ @$r7{qw(state added failed has_failed_cards)} ], [ 'done', 0, 30, 1 ], 'done, 30 failed';
    is scalar @{ $r7->{errors} }, 20, 'the first 20 named'; is $r7->{errors}[0]{name}, 'José Müller';
    is scalar(() = $store->failed_cards($id7, $acct{'carol@home.test'}) =~ /BEGIN:VCARD/g), 30, 'all 30 kept for the download';
    is $store->failed_cards($id7, $acct{'bob@home.test'}), undef, 'not for another account';
}
# the purge keeps the young, drops the old
$dbh->do("UPDATE contacts.imports SET ended_at = now() - interval '31 days' WHERE import_id = ?", undef, $id5);
is $store->purge(days => 30), 1, 'one finished import over 30 days old purged'; is $store->get_any($id5), undef;
# an import nobody took for long (its request failed by the hour's expiry): queued again, 5 times at most
my ($id8, $rid8) = queue('carol@home.test', $V500, 'nobody.vcf');
$dbh->do("UPDATE fleet.requests SET state = 'failed' WHERE request_id = ?", undef, $rid8);
$dbh->do("UPDATE contacts.imports SET asked_at = now() - interval '61 minutes' WHERE import_id = ?", undef, $id8);
like(($w->minutely)[0], qr/^import #$id8 .* queued again/, 'its request ended without anybody: queued again');
$dbh->do("UPDATE contacts.imports SET attempts = 5, touched_at = now() - interval '61 minutes' WHERE import_id = ?", undef, $id8);
$dbh->do("UPDATE fleet.requests SET state = 'failed' WHERE request_id = (SELECT request_id FROM contacts.imports WHERE import_id = ?)", undef, $id8);
is_deeply [ $w->minutely ], [], 'the sixth time: no';
is_deeply [ @{ $store->get_any($id8) }{qw(state has_bytes)} ], [ 'failed', 0 ]; like $store->get_any($id8)->{error}, qr/^the import stopped 5 times without finishing/;

# ---- the requests runner end to end: Hearth::Fleet takes the request, the batches follow in the same run
$dbh->do("UPDATE fleet.requests SET state = 'done' WHERE state IN ('queued', 'running')");     # the requests the worker was handed directly above
{
    require Hearth::Fleet;
    my $fd = tempdir(CLEANUP => 1);
    mkdir "$fd/$_" for qw(config.d etc proc proc/sys proc/sys/kernel);
    spew_atomic("$fd/proc/sys/kernel/hostname", "cal-node-a\n"); spew_atomic("$fd/proc/uptime", "100.0 200.0\n");
    spew_atomic("$fd/hearth.conf", "base_domain: home.test\ninclude: $fd/config.d/\ndatabase:\n  host: 10.0.0.9\n  name: hearth\n  user: hearth\n");
    spew_atomic("$fd/config.d/on.yml", "features:\n  contacts:\n    enabled: true\n    import_budget: 5\n  calendar:\n    enabled: true\n");
    local $ENV{HEARTH_CONF} = "$fd/hearth.conf"; local $ENV{HEARTH_FEATURES_DIR} = "$root/features"; local $ENV{HEARTH_STATE} = "$fd/state.yml";
    local $ENV{HEARTH_SYSTEMD_ETC} = "$fd/etc"; local $ENV{HEARTH_PROC} = "$fd/proc"; local $ENV{HEARTH_LOCK} = "$fd/lock"; local $ENV{HEARTH_FLEET_DIR} = "$fd/fleet";
    my $tick = 0;
    no warnings qw(redefine once);
    local *Hearth::Contacts::dbh = sub ($self) { $dbh }; local *Hearth::Contacts::dav = sub ($self) { $dav }; local *Hearth::Contacts::import_files = sub ($self) { $files };
    local *Hearth::Contacts::Import::new = do { my $o = \&Hearth::Contacts::Import::new; sub ($c, %a) { return $o->($c, %a, clock => sub { $tick += 0.004 }) } };
    local $Hearth::Fleet::JOURNAL = 0;
    my $fcli = Hearth::CLI->new(opt => {});
    my $fleet = Hearth::Fleet->new(cli => $fcli, requests => $rq, runner => sub (@cmd) { return (0, "hearthd:\n  Installed: 0.138.0\n  Candidate: 0.138.0\n", '') });
    my ($served) = $fleet->request_kinds;
    ok $served->{'contacts.import'}, 'a contacts node serves contacts.import' or diag explain $served;
    $dav->mkaddressbook('bob@home.test', '/bob%40home.test/home/', 'Home');
    my ($idr) = queue('bob@home.test', ContactsFixture::vcf(cards => 3000, photos => 300), 'google.vcf', book => 'home');
    $t0 = Time::HiRes::time;
    my $run = $fleet->requests_run;
    $T{runner_3000} = Time::HiRes::time - $t0;
    my @mine = grep { $_->{kind} eq 'contacts.import' } @{ $run->{requests} };
    is scalar @mine, 3, 'three batches of 1250 in one run' or diag explain $run->{requests};
    is_deeply [ map { $_->{state} } @mine ], [ ('done') x 3 ]; like $mine[-1]{result}, qr/^import #$idr for bob\@home\.test \(google\.vcf\): 3000 added, 0 already there, 0 failed/;
    is $store->get_any($idr)->{state}, 'done'; is scalar(vcf_files('bob@home.test', 'home')), 3000;
}

# ================================================================================================================
# (4) the page and the JSON routes
# ================================================================================================================
require Hearth::Contacts::App;
sub app_as ($email) {
    my $t = Test::Mojo->new('Hearth::Contacts::App');
    $t->app->hearth({ base_domain => 'home.test', features => { contacts => {}, calendar => { enabled => 1 }, login => { enabled => 1 } } });
    $t->app->dav($dav);
    $t->app->store_for('contacts_imports', 'Hearth::Contacts::Imports', $store);
    $t->app->store_for('requests', 'Hearth::Fleet::Requests', $rq);
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->header(Host => 'contacts.home.test'); if ($email) { $tx->req->headers->header('X-Hearth-Email' => $email); $tx->req->headers->header('X-Hearth-Account' => $acct{$email}) } });
    return $t;
}
my %origin = (Origin => 'https://contacts.home.test');
my %bearer = (Authorization => 'Bearer ' . ('t' x 48));
$dbh->do('DELETE FROM contacts.imports');
my $dan = do { ($acct{'dan@home.test'}) = $dbh->selectrow_array("INSERT INTO identity.accounts (email, display_name) VALUES ('dan\@home.test', 'Dan') RETURNING account_id"); app_as('dan@home.test') };
is $dan->app->max_request_size, 0, 'the daemon caps no upload itself: nginx\'s client_max_body_size (50m) does';
# a small file: at once, as before; the row says done
$dan->post_ok('/import' => \%origin => form => { file => { content => ContactsFixture::vcf(cards => 12), filename => 'phone.vcf' } })->status_is(302)->header_is(Location => '/');
$dan->get_ok('/')->content_like(qr/Imported 12 contacts into Contacts\./);
my @rows = $store->list($acct{'dan@home.test'});
is_deeply [ @{ $rows[0] }{qw(state cards_found added position node has_bytes book_name)} ], [ 'done', 12, 12, 12, 'web', 0, 'Contacts' ], 'a small import recorded done' or diag explain $rows[0];
# the API's door: 200 with the answer it always had, the new fields beside
$dan->post_ok('/api/import' => \%bearer => form => { file => { content => ContactsFixture::vcf(cards => 14), filename => 'phone.vcf' } })->status_is(200)
    ->json_is('/ok' => Mojo::JSON->true)->json_is('/cards' => 14)->json_is('/added' => 2)->json_is('/existed' => 12)->json_is('/failed' => 0)->json_is('/book' => { slug => 'contacts', name => 'Contacts' })
    ->json_is('/state' => 'done')->json_is('/cards_found' => 14)->json_like('/import_id' => qr/^\d+$/)->json_like('/status_path' => qr{^/api/v1/contacts/imports/\d+$});
$dan->post_ok('/api/import' => { %bearer, 'Content-Type' => 'application/json' } => json => { text => ContactsFixture::vcf(cards => 1) =~ s/José/Josie/r })->status_is(200)->json_is('/added' => 1, 'JSON { text } still');
# a big file: scanned and answered at once, queued
$t0 = Time::HiRes::time;
$dan->post_ok('/import' => \%origin => form => { file => { content => $V5000, filename => 'google.vcf' } })->status_is(302)->header_like(Location => qr{^/import/(\d+)$});
$T{page_answer_5000} = Time::HiRes::time - $t0;
cmp_ok $T{page_answer_5000}, '<', 10, sprintf('the page answers a 5000-card upload in %.2f s', $T{page_answer_5000});
my ($pid) = $dan->tx->res->headers->location =~ /(\d+)$/;
my $prow = $store->get_any($pid);
is_deeply [ @$prow{qw(state cards_found has_bytes)} ], [ 'queued', 5000, 1 ]; ok $prow->{request_id}, 'a fleet request';
is_deeply [ @{ $rq->get($prow->{request_id}) }{qw(kind state asked_by)} ], [ 'contacts.import', 'queued', 'dan@home.test' ];
$dan->get_ok("/import/$pid")->status_is(200)->text_like('.banner--ok' => qr/^5000 contacts found in google\.vcf \(\d+(?:\.\d)? MB\): importing in the background\./)
    ->text_is('.import-card .import-state' => 'waiting to start')->text_like('.import-found' => qr/^5000 contacts found: $EM with an email, $TEL with a phone\.$/)
    ->element_exists("form[action=\"/import/$pid/cancel\"]", 'a Cancel button')->content_like(qr{fetch\('/api/imports/$pid'}, 'the card polls its JSON');
$dan->get_ok("/api/imports/$pid")->status_is(200)->header_is('Cache-Control' => 'no-store')->json_is('/state' => 'queued')->json_is('/cards_found' => 5000)->json_is('/progress' => { done => 0, total => 5000 })
    ->json_is('/book' => undef)->json_is('/status_path' => "/api/v1/contacts/imports/$pid")->json_is('/failed_cards_path' => undef)->json_is('/kind' => 'vcard')->json_is('/updated' => 0)->json_is('/errors' => []);
# the API: 202 with the row
$t0 = Time::HiRes::time;
$dan->post_ok('/api/import' => { %bearer, 'Content-Type' => 'text/vcard' } => $V5000)->status_is(202)->json_is('/ok' => Mojo::JSON->true)->json_is('/state' => 'queued')
    ->json_is('/cards' => 5000)->json_is('/cards_found' => 5000)->json_is('/file' => 'contacts.vcf', 'the raw body with no name: contacts.vcf')->json_like('/status_path' => qr{^/api/v1/contacts/imports/\d+$});
$T{api_answer_5000} = Time::HiRes::time - $t0;
my $aid = $dan->tx->res->json->{import_id};
$dan->post_ok('/api/import?name=g.csv' => { %bearer, 'Content-Type' => 'text/csv' } => $CSV)->status_is(202)->json_is('/kind' => 'csv')->json_is('/file' => 'g.csv');
$dan->post_ok('/api/import' => { %bearer, 'Content-Type' => 'text/vcard' } => $V5000)->status_is(429)->json_like('/error' => qr/^You have 3 imports waiting or running already/);
# a bigger book makes even a small file go to the background (a PUT costs Radicale a look at every card)
{
    my $book = Hearth::Contacts::Book::books($dav, 'ann@home.test')->{live}[0];
    is scalar(vcf_files('ann@home.test')), 5000, 'ann has 5000 cards';
    my $ann = app_as('ann@home.test');
    $ann->post_ok('/api/import' => { %bearer, 'Content-Type' => 'text/vcard' } => ContactsFixture::vcf(cards => 150, uids => 1))->status_is(202, '150 cards into a book of 5000: queued')->json_is('/state' => 'queued');
    $ann->post_ok('/api/import' => { %bearer, 'Content-Type' => 'text/vcard' } => ContactsFixture::vcf(cards => 1, uids => 1))->status_is(200, 'one card: at once still');
}
# what will not do
$dan->post_ok('/import' => \%origin => form => { file => { content => "hello\n", filename => 'x.vcf' } })->status_is(302)->header_is(Location => '/import');
$dan->get_ok('/import')->text_like('.error' => qr/^Nothing to import: the file holds no vCard/);
$dan->post_ok('/import' => \%origin => form => { file => { content => "BEGIN:VCARD\r\nFN:x\r\n", filename => 'x.vcf' } })->status_is(302);
$dan->get_ok('/import')->text_like('.error' => qr/^Nothing to import: line 1: BEGIN:VCARD without END:VCARD/, 'a malformed file, said where');
$dan->post_ok('/api/import' => \%bearer => form => { file => { content => "nope\n", filename => 'x.vcf' } })->status_is(400)->json_is('/error' => 'Nothing to import: the text holds no vCard and is not a Google Contacts CSV export.', 'the API\'s sentence as before');
$dan->post_ok('/api/import' => \%bearer => form => { file => { content => ContactsFixture::vcf(cards => 2), filename => 'x.vcf' }, book => 'nope' })->status_is(404)->json_is('/error' => 'No such address book.');
$dan->post_ok('/import' => \%origin => form => { file => { content => 'x' x (50 * 1048576 + 1), filename => 'huge.vcf' } })->status_is(302);
$dan->get_ok('/import')->text_like('.error' => qr/^The file is too big \(50 MB at most\)\.$/);
# the list, the status, the cancel, another account
$dan->get_ok('/import')->status_is(200)->content_like(qr/Your imports/)->element_count_is('.import-card', 6)->content_unlike(qr{fetch\(}, 'the list does not poll');
$dan->get_ok('/api/imports')->status_is(200)->json_is('/total' => 6)->json_is('/items/0/import_id' => $dan->tx->res->json->{items}[0]{import_id});
$dan->get_ok('/api/imports?limit=2')->json_is('/total' => 2);
$dan->post_ok("/api/imports/$aid/cancel" => \%bearer)->status_is(200)->json_is('/state' => 'cancelled');
$dan->post_ok("/api/imports/$aid/cancel" => \%bearer)->status_is(409)->json_is('/state' => 'cancelled')->json_like('/error' => qr/^The import is cancelled already/);
$dan->post_ok("/import/$pid/cancel" => \%origin)->status_is(302)->header_is(Location => "/import/$pid");
$dan->get_ok("/import/$pid")->text_is('.import-card .import-state' => 'cancelled')->text_like('.banner--ok' => qr/^Import cancelled/);
my $bob = app_as('bob@home.test');
$bob->get_ok("/api/imports/$pid")->status_is(404); $bob->get_ok("/import/$pid")->status_is(404); $bob->post_ok("/api/imports/$pid/cancel" => \%bearer)->status_is(404);
$bob->get_ok('/api/imports')->json_is('/total' => 0);
$dan->get_ok('/api/imports/999999')->status_is(404)->json_is('/error' => 'No such import.');
# the failed cards: a download
{
    local $dav->{refuse} = qr/FN:Zoë/;
    $dan->post_ok('/import' => \%origin => form => { file => { content => ContactsFixture::vcf(cards => 3, uids => 1) =~ s/fixture-/other-/gr, filename => 'zoe.vcf' } })->status_is(302)->header_like(Location => qr{^/import/(\d+)$}, 'a failure shows the card');
    my ($fid) = $dan->tx->res->headers->location =~ /(\d+)$/;
    $dan->get_ok("/import/$fid")->content_like(qr/Zoë Müller/)->element_exists("a[href=\"/import/$fid/failed\"]", 'the download link');
    $dan->get_ok("/import/$fid/failed")->status_is(200)->header_like('Content-Type' => qr{^text/vcard})->header_is('Content-Disposition' => "attachment; filename=\"import-$fid-failed.vcf\"")->content_like(qr/FN:Zoë Müller/);
    $dan->get_ok("/api/imports/$fid")->json_is('/failed' => 1)->json_is('/errors/0/name' => 'Zoë Müller')->json_is('/failed_cards_path' => "/api/v1/contacts/imports/$fid/failed");
    $dan->get_ok("/api/imports/$fid/failed")->status_is(200); $bob->get_ok("/api/imports/$fid/failed")->status_is(404);
}

diag sprintf('timings: %s', join ', ', map { sprintf('%s %.2f s', $_, $T{$_}) } sort keys %T);
$pg->{stop}->();
done_testing;
