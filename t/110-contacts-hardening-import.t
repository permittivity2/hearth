# Fable review 3 (tracker open/2026-12-31_infra_fable-reviews/fable-3-contacts-safety.md), the import half:
#   F1  a files import counted "added" cards Radicale never shows (its parser refused them; skip_broken_item): now the files
#       a run wrote are compared with Radicale's listing after the warm-up -- a card it does not list is counted failed, kept
#       for the download and hidden as .hearth-broken-<file> (its UID free again); a vCard 2.1 export (Android, Outlook) is
#       smoothed to 3.0 so it imports whole; `hearth contacts verify` lists what Radicale does not show; the doctor's note
#   F5  a regenerated export (a new REV / PRODID) of cards an earlier import named hearth-... is "already there"
#   L5  leftover temporary files of a killed write are swept; L6 a card at an href without .vcf counts
# Against a REAL Radicale 3.x (t/lib/RadicaleRun.pm, Hearth's own settings: http_x_remote_user, owner_only, multifilesystem,
# skip_broken_item left at its default True) where one can be started -- the system's python3-radicale, or
# RADICALE_PYTHONPATH=<dir> (a python3-radicale + python3-vobject extracted with dpkg -x); the parts that need none run anyway.
use v5.36;
use utf8;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use Hearth;
use Hearth::Config;
use Hearth::CLI;
use Hearth::Util qw(slurp spew_atomic);
use Hearth::Contacts;
use Hearth::Contacts::VCard ();
use Hearth::Contacts::Import;
use Hearth::Contacts::Files;
use Hearth::Contacts::Book;
use Hearth::Contacts::DAV;
use RadicaleRun;
use MIME::Base64 ();

$ENV{HEARTH_NO_ROOT_CHECK} = 1;

# ================================================================================================================
# (1) vCard 2.1 read as 3.0 (no Radicale needed)
# ================================================================================================================
my $V21 = join '', map { "$_\r\n" } 'BEGIN:VCARD', 'VERSION:2.1',
    'N;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:M=C3=BCller;J=C3=B6rg;;;', 'FN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:J=C3=B6rg M=C3=BCller',
    'TEL;CELL:+49 170 1234567', 'TEL;HOME;VOICE:+49 30 1234567', 'EMAIL;HOME:joerg@example.de',
    'NOTE;ENCODING=QUOTED-PRINTABLE:Line one, with a comma=0D=0ALine two =', 'and its soft break',    # a soft line break: '=' at the end
    'PHOTO;ENCODING=BASE64;JPEG:/9j/4AAQSkZJRgABAQ', '', 'END:VCARD';
{
    my ($c) = Hearth::Contacts::VCard::parse_vcards($V21);
    my $out = $c->to_string;
    like $out, qr/\r\nVERSION:3\.0\r\n/, '2.1 written as 3.0';
    like $out, qr/\r\nN:Müller;Jörg;;;\r\n/, 'a quoted-printable name decoded (its CHARSET honoured), the structure kept';
    like $out, qr/\r\nFN:Jörg Müller\r\n/, 'FN decoded';
    like $out, qr/\r\nTEL;TYPE=CELL:\+49 170 1234567\r\n/, 'a bare-word type as TYPE=';
    like $out, qr/\r\nNOTE:Line one\\, with a comma\\nLine two and its soft break\r\n/, 'a QP note: CRLF as \n, the comma escaped the 3.0 way, the soft break joined';
    like $out, qr/\r\nPHOTO;ENCODING=b;TYPE=JPEG:\/9j\/4AAQSkZJRgABAQ\r\n/, 'BASE64 as ENCODING=b';
    unlike $out, qr/CHARSET|QUOTED-PRINTABLE|BASE64/, 'no 2.1 parameter left';
    is $c->display_name, 'Jörg Müller', 'the name reads right';
    my ($u) = Hearth::Contacts::Import::uid_of($c);
    my $u_again = (Hearth::Contacts::Import::uid_of((Hearth::Contacts::VCard::parse_vcards($V21))[0]))[0];
    is $u, $u_again, 'the derived UID is steady';
    my ($e) = Hearth::Contacts::VCard::parse_vcards("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Empty Param\r\nEMAIL;TYPE=INTERNET,PREF;X-FOO=;:x\@example.test\r\nEND:VCARD\r\n");
    like $e->to_string, qr/\r\nEMAIL;TYPE=INTERNET,PREF:x\@example\.test\r\n/, 'an empty parameter dropped from the line';
    my ($plain) = Hearth::Contacts::VCard::parse_vcards("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Plain\r\nitem1.TEL;type=pref:+1 555\r\nEND:VCARD\r\n");
    like $plain->to_string, qr/\r\nitem1\.TEL;type=pref:\+1 555\r\n/, 'a 3.0 card\'s lines are left byte for byte';
}

# ================================================================================================================
# (2) against a real Radicale
# ================================================================================================================
my $rad = RadicaleRun->start;
SKIP: {
    skip 'no Radicale: ' . RadicaleRun->why, 1 unless $rad;
    my $dav = Hearth::Contacts::DAV->new(base => $rad->base);
    my $files = Hearth::Contacts::Files->new(dir => $rad->dir, user => 'radicale', as_root => 0);
    my $n = 0;
    my $book_of = sub ($email) { my $b = Hearth::Contacts::Book::books($dav, $email); return $b->{live}[0] // Hearth::Contacts::Book::make_book($dav, $email, 'Contacts', $b) };
    my $import = sub ($email, $text, %o) {
        my $book = $book_of->($email);
        my $w = Hearth::Contacts::Import->new(dav => $dav, email => $email, files => ($o{dav} ? undef : $files), book => $book->{slug}, (defined $o{manifest} ? (manifest => $o{manifest}) : ()));
        $w->prepare;
        my $st = $w->run(next => Hearth::Contacts::Import::cards(text => \$text, kind => 'vcard', skip => $o{skip} // 0), (defined $o{state} ? (state => $o{state}) : ()));
        if (defined $o{stop_at}) { return ($w, $st) }
        $w->warm(timeout => 60) if $w->writes_files;
        my $v = $o{no_verify} ? { broken => 0 } : $w->verify(state => $st);
        return ($w, $st, $v, $book);
    };
    my $listed = sub ($email) { my $book = $book_of->($email); return { map { my ($f) = m{([^/]+)/?$}; (Hearth::Calendar::DAV::unesc($f) => 1) } @{ $dav->hrefs($email, $book->{href}) } } };
    my $shown = sub ($email) { my $book = $book_of->($email); return [ sort map { Hearth::Contacts::VCard->parse($_->{vcf})->display_name } @{ $dav->cards($email, $book->{href}) } ] };

    # ---- F1, PoC D: an Android vCard 2.1 export of ten cards, five with a photo (the blank line after the BASE64 value)
    my $android = join '', map {
        my $i = $_;
        join('', map { "$_\r\n" } 'BEGIN:VCARD', 'VERSION:2.1', "N:Person;$i;;;", "FN:Person $i", "TEL;CELL:+1 555 01$i$i",
             ($i % 2 ? ('PHOTO;ENCODING=BASE64;JPEG:' . MIME::Base64::encode_base64("\xff\xd8\xff\xe0JFIF photo $i " x 6, ''), '') : ()), 'END:VCARD')
    } 0 .. 9;
    {
        my ($w, $st, $v) = $import->('android@example.test', $android);
        is_deeply [ @$st{qw(added skipped failed)}, $v->{broken} ], [ 10, 0, 0, 0 ], 'Android 2.1 export via the files: 10 added, none broken (before: 10 "added", Radicale showed 5)';
        is scalar(keys %{ $listed->('android@example.test') }), 10, 'Radicale lists all ten';
        is scalar(@{ $shown->('android@example.test') }), 10, 'and serves all ten';
        my (undef, $st2) = $import->('android@example.test', $android);
        is_deeply [ @$st2{qw(added skipped failed)} ], [ 0, 10, 0 ], 'the same file again: already there';
        unlike $rad->log, qr/Skip broken item/, 'Radicale skipped nothing';
    }
    # ---- F1: cards Radicale's parser refuses even so -- counted failed, hidden, downloadable, their UIDs free again
    my $broken = join '', map { join('', map { "$_\r\n" } @$_) }
        [ 'BEGIN:VCARD', 'VERSION:3.0', 'UID:good-1', 'FN:Good One', 'EMAIL:good1@example.test', 'END:VCARD' ],
        [ 'BEGIN:VCARD', 'VERSION:3.0', 'UID:bad-eq', 'FN:Bad Eq', 'TEL;=cell:+1 555 0101', 'END:VCARD' ],
        [ 'BEGIN:VCARD', 'VERSION:3.0', 'UID:bad-space', 'FN:Bad Space', 'EMAIL;X FOO=1:bs@example.test', 'END:VCARD' ],
        [ 'BEGIN:VCARD', 'VERSION:3.0', 'UID:good-2', 'FN:Good Two', 'END:VCARD' ],
        [ 'BEGIN:VCARD', 'VERSION:3.0', 'UID:bad-quote', 'FN:Bad Quote', 'NOTE;"x":y', 'END:VCARD' ];
    {
        my $E = 'broken@example.test';
        my ($w, $st, $v, $book) = $import->($E, $broken);
        is_deeply [ @$st{qw(added skipped failed)}, $v->{broken} ], [ 2, 0, 3, 3 ], 'five cards, three Radicale cannot read: 2 added, 3 failed (before: 5 added, 2 shown)';
        is_deeply [ sort map { $_->{why} } @{ $st->{errors} } ], [ ('Radicale could not read this card') x 3 ], 'each said why';
        is_deeply [ sort map { $_->{name} } @{ $st->{errors} } ], [ 'Bad Eq', 'Bad Quote', 'Bad Space' ], 'by name';
        like $st->{failed_cards}, qr/UID:bad-eq\r\n.*UID:bad-quote\r\n.*UID:bad-space\r\n/s, 'kept for "Download the cards that failed"';
        is_deeply [ sort keys %{ $listed->($E) } ], [ 'good-1.vcf', 'good-2.vcf' ], 'Radicale lists the two';
        my $l = $files->listing($E, $book->{slug});
        is_deeply $l->{files}, [ 'good-1.vcf', 'good-2.vcf' ], 'no unreadable file is left where Radicale looks';
        is_deeply $l->{broken}, [ '.hearth-broken-bad-eq.vcf', '.hearth-broken-bad-quote.vcf', '.hearth-broken-bad-space.vcf' ], 'they are hidden beside them';
        ok !grep({ /^bad-/ } @{ $files->uids($E)->{uids} }), 'their UIDs are free: not "already there"';
        my $fixed = $broken =~ s/TEL;=cell/TEL;TYPE=cell/r =~ s/EMAIL;X FOO=1/EMAIL;X-FOO=1/r =~ s/NOTE;"x":y/NOTE:y/r;
        my (undef, $st2, $v2) = $import->($E, $fixed);
        is_deeply [ @$st2{qw(added skipped failed)}, $v2->{broken} ], [ 3, 2, 0, 0 ], 'the corrected file: the three added now, the two good ones already there';
        is scalar(keys %{ $listed->($E) }), 5, 'Radicale lists five';
        # the verb: nothing wrong now but the hidden ones; a file Radicale does not show (written by hearthd 0.140-0.143) is named
        spew_atomic($files->user_dir($E) . "/$book->{slug}/old-broken.vcf", "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:old-broken\r\nFN:Old\r\nTEL;=x:1\r\nEND:VCARD\r\n", 0640);
        my $cfgdir = tempdir(CLEANUP => 1);
        spew_atomic("$cfgdir/hearth.conf", "base_domain: home.test\nfeatures:\n  contacts:\n    enabled: true\n  calendar:\n    enabled: true\n");
        my $cfg = Hearth::Config->new(conf_path => "$cfgdir/hearth.conf");
        my $out = '';
        open my $o, '>', \$out;
        my $cli = bless { out => $o, err => $o, opt => {}, config => $cfg }, 'Hearth::CLI';
        my $m = Hearth::Contacts->new(cli => $cli, name => 'contacts', config => $cfg, fcfg => { enabled => 1 }, dav => $dav);
        $m->{files} = $files;
        my $rc = eval { $m->run('verify', $E) } // do { diag $@; -1 };
        close $o; utf8::decode($out);
        is $rc, 1, 'hearth contacts verify: exit 1 when anything is found';
        like $out, qr/^broken\@example\.test "Contacts": 6 files on disk, 5 listed by Radicale$/m, 'the counts';
        like $out, qr/^  not shown by Radicale \(its parser refused it; journalctl -u radicale says why\): old-broken\.vcf$/m, 'the file Radicale does not show, by name';
        like $out, qr/^  hidden by an import as \.hearth-broken-\* \(in that import's failed-cards download\): bad-eq\.vcf$/m, 'and the hidden ones';
        unlike $out, qr/Good One|Bad Eq/, 'file names, never a contact\'s name';
        # the doctor's note, from Radicale's own log lines
        my $log = $rad->log;
        my $runner = sub (@cmd) { return (0, $log, '') };
        my $doc = Hearth::Contacts->new(cli => $cli, name => 'contacts', config => $cfg, fcfg => { enabled => 1 }, dav => $dav, runner => $runner);
        no warnings 'redefine';
        local *Hearth::Contacts::calendar_held = sub { 1 };
        like $doc->broken_cards_note // '', qr/^Radicale skipped 4 items \(a card or an event\) it could not read in the last 24 h, in 1 account \(journalctl -u radicale/, 'the doctor notes Radicale\'s "Skip broken item" lines, by file and account';
        local *Hearth::Contacts::calendar_held = sub { 0 };
        is $doc->broken_cards_note, undef, 'only on the node whose Radicale is live';
    }
    # ---- F1 across batches: the batches' list (the manifest) lets the last batch check what the first wrote
    {
        my $E = 'batches@example.test';
        my $st = { position => 0, added => 0, skipped => 0, failed => 0, errors => [], failed_cards => '' };
        my ($w1, $s1) = $import->($E, $broken, manifest => 41, stop_at => 3, state => $st);
        is $s1->{added}, 5, 'the first batch wrote all five (unchecked yet)';
        my $book = $book_of->($E);
        ok -f $files->user_dir($E) . "/$book->{slug}/.hearth-import-41.list", 'the list of what it wrote, hidden beside the cards';
        my $w2 = Hearth::Contacts::Import->new(dav => $dav, email => $E, files => $files, book => $book->{slug}, manifest => 41);
        $w2->prepare; $w2->warm(timeout => 60);
        my $v = $w2->verify(state => $s1);
        is_deeply [ @$s1{qw(added failed)}, $v->{broken} ], [ 2, 3, 3 ], 'the last batch\'s check covers the first batch\'s files';
        ok !-e $files->user_dir($E) . "/$book->{slug}/.hearth-import-41.list", 'the list goes when the import is checked';
    }
    # ---- F5: a regenerated export of cards an earlier import named (a new REV and PRODID) is already there
    {
        my $E = 'regen@example.test';
        my $card = sub ($rev, $prodid) { join '', map { "$_\r\n" } 'BEGIN:VCARD', 'VERSION:3.0', "PRODID:$prodid", 'FN:Ann Other', 'N:Other;Ann;;;', 'EMAIL;TYPE=INTERNET:ann@example.org', "REV:$rev", 'END:VCARD' };
        my $first = $card->('2025-01-01T00:00:00Z', '-//Apple Inc.//iPhone OS 17//EN');
        my (undef, $s1) = $import->($E, $first);
        is $s1->{added}, 1, 'imported once';
        my (undef, $s2) = $import->($E, $card->('2026-12-30T10:00:00Z', '-//Apple Inc.//iPhone OS 18//EN'));
        is_deeply [ @$s2{qw(added skipped)} ], [ 0, 1 ], 'the same contact exported again with a new REV and PRODID: already there';
        # a card 0.138 stored under its older derived UID (a hash of the card as Hearth wrote it) -- found by its content
        my $book = $book_of->($E);
        my ($old) = Hearth::Contacts::VCard::parse_vcards($card->('2024-01-01T00:00:00Z', '-//Outlook//EN') =~ s/Ann Other/Bob Other/r =~ s/ann\@/bob\@/r =~ s/Other;Ann/Other;Bob/r);
        my (undef, undef, $legacy) = Hearth::Contacts::Import::uid_of($old);
        $old->replace('UID', { group => undef, name => 'UID', params => {}, value => $legacy });
        my $bytes = $old->to_string; utf8::encode($bytes);
        is_deeply $files->write($E, $book->{slug}, [ [ "$legacy.vcf", $bytes ] ]), ['ok'], 'a card as hearthd 0.138 left it';
        my (undef, $s3) = $import->($E, $card->('2026-12-31T00:00:00Z', '-//Outlook 2//EN') =~ s/Ann Other/Bob Other/r =~ s/ann\@/bob\@/r =~ s/Other;Ann/Other;Bob/r);
        is_deeply [ @$s3{qw(added skipped)} ], [ 0, 1 ], 'its regenerated export (new REV, new PRODID): already there -- before: imported again as a duplicate';
        my (undef, $s4) = $import->($E, $card->('2026-12-31T00:00:00Z', 'x') =~ s/ann\@example\.org/ann\@example.net/r);
        is $s4->{added}, 1, 'a changed line is a new card';
        # over CardDAV (the web daemon's small imports) the same
        my (undef, $s5) = $import->($E, $card->('2027-01-01T00:00:00Z', 'y'), dav => 1);
        is_deeply [ @$s5{qw(added skipped)} ], [ 0, 1 ], 'over CardDAV too';
    }
    # ---- L5 / L6: a leftover temp file is swept; a card at an href without .vcf is seen
    {
        my $E = 'sweep@example.test';
        my $book = $book_of->($E);
        my $dir = $files->user_dir($E) . "/$book->{slug}";
        spew_atomic("$dir/.hearth-import-999-1", "partial", 0640);
        spew_atomic("$dir/.hearth-import-999-2", "fresh", 0640);
        utime time - 7200, time - 7200, "$dir/.hearth-import-999-1";
        is $files->sweep_all, 1, 'the minute\'s sweep: the hour-old leftover goes';
        ok !-e "$dir/.hearth-import-999-1" && -e "$dir/.hearth-import-999-2", 'a fresh one (a write going on) stays';
        $dav->put($E, $book->{href} . 'no-extension', "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:no-ext\r\nFN:No Ext\r\nEND:VCARD\r\n", create => 1);
        ok grep({ $_ eq 'no-ext' } @{ $files->uids($E)->{uids} }), 'a card a client PUT without .vcf is in the import\'s "have" set';
        my (undef, $s) = $import->($E, "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:no-ext\r\nFN:No Ext\r\nEND:VCARD\r\n");
        is $s->{skipped}, 1, 'so it is not written a second time';
    }
}
$rad->stop if $rad;

done_testing;
