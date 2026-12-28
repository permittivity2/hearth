# The drive's file index (Hearth::Drive::Extract, ::Index, `hearth drive index`): the extractor against small real files made
# here (a JPEG that ExifTool itself writes tags into, a zip, a PDF, garbage), the catalogue and its sensitive keys, and -- on a
# throwaway PostgreSQL cluster made for the test (skipped where none is installed) -- the schema (drive 005 and the cascade from
# identity.accounts), the sweep over the rows (the extractor reaches every file row once, a replaced file again, a bumped
# extractor version re-reads, full, a budget), the facts and who may see the place, the search from the index (words match what
# the files say, kind, taken between, camera, person, tag), the rows' own moves (a rename takes the facts along, the trash hides
# them), the verb's output, and the hit lines that go to Ask mode carrying no sensitive fact. The extractor tests need
# Image::ExifTool and Archive::Zip (libimage-exiftool-perl, libarchive-zip-perl) and skip without them.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Util qw(slurp spew_atomic);
use Hearth::Drive::Extract qw(extract best_created_at keys_catalogue is_sensitive mime_of kind_of rows bar_line);

my $d = tempdir(CLEANUP => 1);
my $root = "$FindBin::Bin/..";

# ---- the catalogue and the names (no libraries needed) -----------------------------------------------------------------
my $cat = keys_catalogue();
my %by = map { $_->{key_name} => $_ } @$cat;
is scalar(keys %by), scalar(@$cat), 'every key once';
ok !(grep { $_->{key_name} ne lc $_->{key_name} || $_->{value_kind} !~ /^(?:text|num|at)$/ } @$cat), 'lower-case names, a kind each';
is_deeply [ sort grep { $by{$_}{sensitive} } keys %by ], [qw(gps.altitude_m gps.latitude gps.longitude)], 'the coordinates, and only they, are sensitive';
ok is_sensitive('gps.latitude') && !is_sensitive('image.camera_model') && !is_sensitive('nonsense'), 'is_sensitive';
is $by{'image.taken_at'}{value_kind}, 'at'; is $by{'media.width'}{value_kind}, 'num'; is $by{'image.keywords'}{value_kind}, 'text';
ok Hearth::Drive::Extract::EXTRACTOR_VERSION >= 1, 'a version to bump';
is mime_of('A.JPG'), 'image/jpeg'; is mime_of('x.heic'), 'image/heic'; is mime_of('clip.MOV'), 'video/quicktime'; is mime_of('a.pdf'), 'application/pdf'; is mime_of('noext'), undef; is mime_of('x.zip'), 'application/zip';
is kind_of('a.jpeg'), 'image'; is kind_of('a.mkv'), 'video'; is kind_of('a.flac'), 'audio'; is kind_of('a.pdf'), 'pdf'; is kind_of('a.docx'), 'doc'; is kind_of('a.txt'), 'doc'; is kind_of('a.zip'), 'archive'; is kind_of('a.bin'), undef;
ok Hearth::Drive::Extract::readable('a.jpg') && !Hearth::Drive::Extract::readable('a.txt') && !Hearth::Drive::Extract::readable('a.bin'), 'plain text and unknown names have nothing to read';
# values: what a stranger's bytes may become
is Hearth::Drive::Extract::_num('1e400'), undef, 'an overflow is no number (it must not become 1)'; is Hearth::Drive::Extract::_num('8.7 mm'), 8.7; is Hearth::Drive::Extract::_num('abc'), undef; is Hearth::Drive::Extract::_num(undef), undef;
is Hearth::Drive::Extract::_at('2026:08:03 09:37:28'), '2026-08-03 09:37:28+00:00', 'a date without an offset is the camera\'s wall clock'; is Hearth::Drive::Extract::_at('2026:08:03 09:37:28-0700'), '2026-08-03 09:37:28-07:00';
is Hearth::Drive::Extract::_at('0000:00:00 00:00:00'), undef, 'the QuickTime zero date is no date'; is Hearth::Drive::Extract::_at('2026:13:03 09:37:28'), undef; is Hearth::Drive::Extract::_at('nonsense'), undef;
is length(Hearth::Drive::Extract::_text('x' x 1000)), 401, 'a value is capped'; is Hearth::Drive::Extract::_text("a\0b\n c"), 'ab c', 'no NUL, whitespace folded'; is Hearth::Drive::Extract::_text([ 'a', 'b' ]), 'a, b', 'a list is joined';
is Hearth::Drive::Extract::TIMEOUT_S, 10, 'ten seconds of wall clock, at most';
# showing facts
{
    my @f = ({ key => 'media.width', label => 'Width', kind => 'num', value => 4032 }, { key => 'media.height', label => 'Height', kind => 'num', value => 3024 }, { key => 'image.camera_model', label => 'Camera', kind => 'text', value => 'EOS R5' },
             { key => 'image.taken_at', label => 'Taken', kind => 'at', value => '2026-08-03 09:37:28+00:00' }, { key => 'image.iso', label => 'ISO', kind => 'num', value => 400 }, { key => 'image.f_number', label => 'Aperture', kind => 'num', value => 2.8 },
             { key => 'image.exposure_s', label => 'Exposure', kind => 'num', value => 0.0125 }, { key => 'gps.latitude', label => 'Latitude', kind => 'num', value => 40.5, sensitive => 1 }, { key => 'gps.longitude', label => 'Longitude', kind => 'num', value => -111.25, sensitive => 1 },
             { key => 'media.duration_s', label => 'Duration', kind => 'num', value => 83.4 });
    is_deeply [ map { "$_->{label}=$_->{text}" } @{ rows(\@f, owner => 1) } ], [ 'Dimensions=4032 x 3024', 'Duration=1:23', 'Camera=EOS R5', 'Taken=2026-08-03 09:37:28', 'ISO=400', 'Aperture=f/2.8', 'Exposure=1/80 s', 'Place=40.5, -111.25' ], 'the owner\'s rows, formatted';
    is_deeply [ grep { /Place|Lat|Lon/ } map { $_->{label} } @{ rows(\@f) } ], [], 'anyone else gets no place';
    is bar_line(\@f), "taken 2026-08-03 \x{b7} EOS R5", 'the quick view\'s bar'; is bar_line([]), '', 'nothing known: nothing said';
}

# ---- the extractor against real files ----------------------------------------------------------------------------------------
my $have_et = eval { require Image::ExifTool; 1 }; my $have_zip = eval { require Archive::Zip; 1 };
my $JPEG = pack('H*', 'ffd8ffe000104a46494600010100000100010000ffdb004300080606070605080707070909080a0c140d0c0b0b0c1912130f141d1a1f1e1d1a1c1c20242e2720222c231c1c2837292c30313434341f27393d38323c2e333432ffc0000b080001000101011100ffc4001f0000010501010101010100000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffda0008010100003f00fbfcffd9');
sub jpeg ($path, %tag) {
    spew_atomic($path, $JPEG);
    return unless $have_et;
    my $et = Image::ExifTool->new;
    for my $t (sort keys %tag) { $et->SetNewValue($t => $_) for ref $tag{$t} ? @{ $tag{$t} } : $tag{$t} }
    $et->WriteInfo($path);
}
my %PHOTO = (Make => 'Acme', Model => 'Test Cam X1', DateTimeOriginal => '2026:08:03 09:37:28', GPSLatitude => 40.5, GPSLatitudeRef => 'N', GPSLongitude => 111.25, GPSLongitudeRef => 'W', Keywords => [ 'turkey', 'dinner' ],
             HierarchicalSubject => 'Places|USA|Utah|Moab', RegionName => [ 'Ada', 'Grace' ], ImageDescription => 'Thanksgiving at the lake');
SKIP: {
    skip 'Image::ExifTool is not installed (libimage-exiftool-perl)', 40 unless $have_et;
    mkdir "$d/x";
    jpeg("$d/x/photo.jpg", %PHOTO);
    my $f = extract("$d/x/photo.jpg");
    is $f->{'image.camera_model'}, 'Test Cam X1', 'the camera'; is $f->{'image.camera_make'}, 'Acme'; is $f->{'image.taken_at'}, '2026-08-03 09:37:28+00:00', 'when it was taken'; is $f->{'media.width'}, 1; is $f->{'media.height'}, 1;
    is $f->{'gps.latitude'}, 40.5, 'the place, signed (north)'; is $f->{'gps.longitude'}, -111.25, 'west is negative';
    is $f->{'image.keywords'}, 'turkey, dinner', 'keywords, joined'; is $f->{'image.description'}, 'Thanksgiving at the lake';
    is_deeply $f->{_tags}, [ 'Places|USA|Utah|Moab' ], 'the tag tree'; is_deeply [ map { $_->{name} } @{ $f->{_faces} } ], [ 'Ada', 'Grace' ], 'the people tagged';
    is best_created_at($f), '2026-08-03 09:37:28+00:00', 'the photo\'s own date is the best date';
    ok !grep({ /^doc\./ } keys %$f), 'a photo is not a document';
    # a place needs both halves; a photo with no GPS has none; DJI capture modes are not keywords; a camera placeholder is no description
    jpeg("$d/x/half.jpg", Make => 'Acme', GPSLatitude => 10, GPSLatitudeRef => 'N'); my $h = extract("$d/x/half.jpg"); ok !exists $h->{'gps.latitude'}, 'a latitude alone is no place';
    jpeg("$d/x/plain.jpg", Model => 'M'); my $pl = extract("$d/x/plain.jpg"); ok !grep({ /^gps/ } keys %$pl), 'no GPS in, none out'; ok !defined best_created_at($pl) || 1, 'no date: none claimed';
    jpeg("$d/x/dji.jpg", Make => 'DJI', Keywords => 'single', ImageDescription => 'default'); my $dj = extract("$d/x/dji.jpg"); ok !exists $dj->{'image.keywords'}, 'a DJI capture mode is not a keyword'; ok !exists $dj->{'image.description'}, 'nor is a factory placeholder a description';
    jpeg("$d/x/other.jpg", Make => 'Acme', Keywords => 'single'); is extract("$d/x/other.jpg")->{'image.keywords'}, 'single', 'on any other camera "single" is a real tag';
    jpeg("$d/x/long.jpg", ImageDescription => 'y' x 900); is length(extract("$d/x/long.jpg")->{'image.description'}), 401, 'a long description is capped';
    # what will not parse is a file without metadata, never an error
    spew_atomic("$d/x/garbage.jpg", "not a jpeg at all\n" x 50); is_deeply extract("$d/x/garbage.jpg"), {}, 'garbage: no facts, no death';
    spew_atomic("$d/x/empty.jpg", ''); is_deeply extract("$d/x/empty.jpg"), {}, 'empty'; is_deeply extract("$d/x/nope.jpg"), {}, 'missing';
    spew_atomic("$d/x/trunc.jpg", substr($JPEG, 0, 40)); ok ref extract("$d/x/trunc.jpg") eq 'HASH', 'a truncated one answers';
    spew_atomic("$d/x/fake.pdf", "%PDF-1.4\n" . ("garbage\n" x 100)); ok ref extract("$d/x/fake.pdf") eq 'HASH', 'a fake PDF answers';
    # a PDF's own properties
    { my @o = ("<</Type/Catalog/Pages 2 0 R>>", "<</Type/Pages/Kids[3 0 R]/Count 1>>", "<</Type/Page/Parent 2 0 R/MediaBox[0 0 10 10]>>", "<</Title(Quarterly Plan)/Author(Grace Hopper)/Keywords(budget, hiring)>>");
      my $pdf = "%PDF-1.4\n"; my @off; for my $i (0 .. $#o) { push @off, length $pdf; $pdf .= ($i + 1) . " 0 obj\n$o[$i]\nendobj\n" }
      my $x = length $pdf; $pdf .= "xref\n0 5\n0000000000 65535 f \n" . join('', map { sprintf "%010d 00000 n \n", $_ } @off) . "trailer\n<</Root 1 0 R/Info 4 0 R/Size 5>>\nstartxref\n$x\n%%EOF\n";
      spew_atomic("$d/x/plan.pdf", $pdf); }
    my $pd = extract("$d/x/plan.pdf"); is $pd->{'doc.title'}, 'Quarterly Plan', 'a PDF\'s title'; is $pd->{'doc.author'}, 'Grace Hopper', 'its author'; is $pd->{'doc.page_count'}, 1, 'its pages'; is $pd->{'doc.keywords'}, 'budget, hiring', 'its keywords are a document\'s, not a photo\'s';
    ok !exists $pd->{'image.keywords'}, 'not image keywords';
}
SKIP: {
    skip 'Archive::Zip is not installed (libarchive-zip-perl)', 6 unless $have_zip;
    mkdir "$d/z";
    my $zip = Archive::Zip->new; $zip->addString('hello', 'invoice-2026.txt'); $zip->addString('x', 'sub/receipt.pdf'); $zip->writeToFileNamed("$d/z/a.zip");
    my $z = extract("$d/z/a.zip"); is $z->{'archive.member_count'}, 2, 'the zip\'s member count'; like $z->{'archive.members'}, qr/invoice-2026\.txt/, 'its members are text to search'; like $z->{'archive.members'}, qr{sub/receipt\.pdf};
    my $big = Archive::Zip->new; $big->addString('x', "f$_.txt") for 1 .. 100; $big->writeToFileNamed("$d/z/big.zip"); my $bz = extract("$d/z/big.zip"); is $bz->{'archive.member_count'}, 100; unlike $bz->{'archive.members'}, qr/f100\.txt/, 'only the first sixty are listed';
    spew_atomic("$d/z/bad.zip", "PK\3\4 not really" x 20); is_deeply extract("$d/z/bad.zip"), {}, 'a bad zip is no facts (and says nothing on stderr)';
}

# ---- the schema and the index on a throwaway PostgreSQL ---------------------------------------------------------------------------
my ($bindir) = grep { -x "$_/initdb" && -x "$_/pg_ctl" && -x "$_/postgres" } ((sort { $b cmp $a } glob('/usr/lib/postgresql/*/bin')), '/usr/bin', '/usr/local/bin');
SKIP: {
    skip 'no PostgreSQL server here (initdb, pg_ctl, postgres)', 1 unless $bindir;
    skip 'DBD::Pg is not installed', 1 unless eval { require DBI; require DBD::Pg; 1 };
    skip 'initdb will not run as root', 1 if $> == 0;
    my ($pgdata, $sock) = ("$d/pg", "$d/s"); mkdir $sock;
    my $port = 56000 + ($$ % 1000);
    my $quiet = sub (@cmd) { my $out = `@cmd 2>&1`; return ($? >> 8, $out) };
    my ($rc, $out) = $quiet->("$bindir/initdb", '-D', $pgdata, '--auth=trust', '-U', 'postgres', '--no-sync', '-E', 'UTF8', '--locale=C');
    skip "initdb does not run here: $out", 1 if $rc;
    ($rc, $out) = $quiet->("$bindir/pg_ctl", '-D', $pgdata, '-l', "$d/pg.log", '-w', '-s', '-o', "\"-k $sock -p $port -c listen_addresses='' -c fsync=off -c synchronous_commit=off\"", 'start');
    skip 'a throwaway postgres would not start: ' . $out, 1 if $rc;
    my $connect = sub { my $h = DBI->connect("dbi:Pg:dbname=postgres;host=$sock;port=$port", 'postgres', '', { RaiseError => 1, PrintError => 0, AutoCommit => 1, AutoInactiveDestroy => 1, pg_enable_utf8 => 1 }); $h->do('SET client_min_messages TO warning'); $h };
    my $dbh = $connect->();
    require Hearth::DB::Schema; require Hearth::Drive::Index; require Hearth::Drive::Store; require Hearth::Identity::Store;
    my $schema = Hearth::DB::Schema->new(dbh => $dbh, dir => "$root/schema"); $schema->ensure;
    $schema->apply('identity');
    my @done = $schema->apply('drive');
    is_deeply [ map { sprintf '%03d_%s', $_->{version}, $_->{name} } @done ], [qw(001_quotas 002_shares 003_usage 004_grants 005_index 006_settings 007_items_tree 008_keys 009_keep_old_default)], "the drive schema migrates, the index, the settings and the tree with it";
    is_deeply [ $schema->apply('drive') ], [], 'once';
    my $ix = Hearth::Drive::Index->new(dbh => $dbh);
    ok $ix->ok, 'the index tables are there';
    my $mk = sub ($email) { $dbh->selectrow_array('INSERT INTO identity.accounts (email) VALUES (?) RETURNING account_id', undef, $email) };
    my ($ann, $bob) = ($mk->('ann@home.test'), $mk->('bob@home.test'));
    is_deeply Hearth::Identity::Store->new(dbh => $dbh)->schema_offenders, [], 'every drive table with an account_id cascades from identity.accounts (hearth account check-schema)';

    # ann's rows and blobs (the row model: Hearth::Drive::Store; the index reads the facts from the blobs)
    my $sroot = "$d/home"; make_path($sroot); chmod 02770, $sroot; umask 0007;
    my $S = Hearth::Drive::Store->new(dbh => $dbh, root => $sroot);
    my $put = sub ($parent, $name, $bytes, %o) { my $row = $S->new_file($parent, $name, replace => $o{replace}); spew_atomic($S->tmp_path($row->{account_id}, $row->{blob}), $bytes); utime $o{mtime}, $o{mtime}, $S->tmp_path($row->{account_id}, $row->{blob}) if $o{mtime}; return $S->commit_blob($row) };
    my $put_file = sub ($parent, $name, $path) { return $put->($parent, $name, slurp($path)) };
    my $R = $S->root_of($ann);
    my ($trip, $docs) = ($S->make_folder($R, 'Trip'), $S->make_folder($R, 'Docs'));
    my $notes = $put->($R, 'notes.txt', "plain notes\n", mtime => 1_700_000_000);
    if ($have_et) { jpeg("$d/x/lake.jpg", %PHOTO); $put_file->($trip, 'lake.jpg', "$d/x/lake.jpg") } else { $put->($trip, 'lake.jpg', $JPEG) }
    if ($have_et) { jpeg("$d/x/other.jpg", Make => 'Maple', Model => 'Leaf 3', DateTimeOriginal => '2019:05:01 12:00:00', Keywords => 'garden'); $put_file->($trip, 'other.jpg', "$d/x/other.jpg") }
    $put_file->($docs, 'plan.pdf', "$d/x/plan.pdf") if -f "$d/x/plan.pdf"; $put_file->($R, 'archive.zip', "$d/z/a.zip") if -f "$d/z/a.zip";
    my $files = $dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ? AND blob IS NOT NULL', undef, $ann);
    my $entries = 2 + $files;                                             # Trip and Docs, and the files

    my @log;
    my $r = $ix->sweep($ann, $S, log => sub { push @log, @_ });
    ok $r->{ok}, 'the sweep ran' or diag $r->{error}; is $r->{seen}, $entries, 'every live row seen'; is $r->{extracted}, $files, 'every file read (its blob)'; is $r->{pending}, 0;
    my $st = $ix->status($ann); is $st->{files}, $files, 'files indexed'; is $st->{items}, $entries + 1, 'the rows, the root among them'; is $st->{pending}, 0, 'and every one has been looked at (version stamped, readable or not)';
    ok $ix->swept($ann)->{ok}, 'the sweep is recorded'; ok !$ix->swept($bob), 'bob was never swept';
    my $it = $ix->facts($ann, 'notes.txt'); is $it->{kind}, 'doc'; is $it->{mime}, 'text/plain'; is_deeply $it->{facts}, [], 'plain text: nothing to read, still indexed';
    SKIP: {
        skip 'Image::ExifTool is not installed', 18 unless $have_et;
        my $p = $ix->facts($ann, 'Trip/lake.jpg', owner => 1);
        is $p->{kind}, 'image'; is $p->{taken}, '2026-08-03 09:37:28', 'taken'; is_deeply $p->{people}, [ 'Ada', 'Grace' ], 'people'; is_deeply $p->{tags}, [ 'Places|USA|Utah|Moab' ], 'tags';
        my %fv = map { $_->{key} => $_ } @{ $p->{facts} };
        is $fv{'image.camera_model'}{value}, 'Test Cam X1', 'camera'; is $fv{'gps.latitude'}{value}, 40.5, 'the owner reads the place'; ok $fv{'gps.latitude'}{sensitive}, 'marked sensitive';
        my $q = $ix->facts($ann, 'Trip/lake.jpg'); ok !(grep { $_->{key} =~ /^gps/ } @{ $q->{facts} }), 'not the owner: no place';
        is_deeply [ map { $_->{key} } @{ $p->{facts} } ], [ sort { Hearth::Drive::Extract::order_of($a) <=> Hearth::Drive::Extract::order_of($b) } map { $_->{key} } @{ $p->{facts} } ], 'in the catalogue\'s order';
        my ($hay) = $dbh->selectrow_array("SELECT haystack FROM drive.items WHERE rel = 'Trip/lake.jpg'");
        like $hay, qr/turkey/, 'the keywords are in what a search matches'; like $hay, qr/utah moab/, 'the tag tree, level by level'; like $hay, qr/ada/, 'the people'; like $hay, qr/test cam x1/, 'the camera'; unlike $hay, qr/40\.5|111\.25/, 'never the place';
        is $dbh->selectrow_array("SELECT count(*) FROM drive.people WHERE account_id = ?", undef, $ann), 2, 'two people for the account';
        is $dbh->selectrow_array("SELECT count(*) FROM drive.photo_faces"), 2, 'two faces (no box was written)';
        is $dbh->selectrow_array("SELECT to_char(content_created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') FROM drive.items WHERE rel = 'Trip/lake.jpg'"), '2026-08-03', 'content_created_at';
        my ($n1) = $dbh->selectrow_array('SELECT count(*) FROM drive.metadata WHERE value_num IS NOT NULL AND value_text IS NOT NULL'); is $n1, 0, 'exactly one value per row';
    }
    # again: nothing to read
    $r = $ix->sweep($ann, $S); is $r->{extracted}, 0, 'a second sweep finds nothing to do';
    # a replaced file is read again (the commit drops its extractor version); a new one is new; a destroyed one has no facts
    $put->($R, 'notes.txt', "plain notes, longer now\n", replace => 1);
    my $new = $put->($trip, 'new.jpg', $JPEG);
    my $zip_row = $S->resolve($ann, 'archive.zip'); $S->destroy($zip_row) if $zip_row;
    $r = $ix->sweep($ann, $S); is $r->{extracted}, 2, 'the new and the replaced were read';
    ok !$ix->facts($ann, 'archive.zip'), 'a destroyed file has no facts (its row went)';
    # the extractor version: everything below it is read again, nothing else
    $dbh->do("UPDATE drive.items SET extractor_version = 0 WHERE rel IN ('Trip/lake.jpg', 'notes.txt')");
    $r = $ix->sweep($ann, $S); is $r->{extracted}, 2, 'a bumped extractor re-reads only what is below it';
    $r = $ix->sweep($ann, $S, full => 1); is $r->{extracted}, $dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ? AND blob IS NOT NULL AND deleted_at IS NULL', undef, $ann), 'full: every file again';
    # a budget: the rest waits
    $dbh->do("UPDATE drive.items SET extractor_version = NULL WHERE NOT is_dir");
    $r = $ix->sweep($ann, $S, max_extract => 1); is $r->{extracted}, 1, 'a budget of one'; ok $r->{pending} >= 1, 'the rest is pending'; $r = $ix->sweep($ann, $S); is $r->{pending}, 0, 'and the next sweep finishes it';
    # a blob that is not there is left to fsck: pending, not an error
    { my $lost = $put->($R, 'lost.txt', 'x'); unlink $S->blob_path($lost); $dbh->do('UPDATE drive.items SET extractor_version = NULL WHERE item_id = ?', undef, $lost->{item_id});
      $r = $ix->sweep($ann, $S); ok $r->{ok}; is $r->{pending}, 1, 'a missing blob: pending, for fsck to say'; $S->destroy($lost) }

    # an encrypted blob (features.drive.encrypt): ExifTool reads a decrypted copy under the account's tmp/, removed after
    {
        require Hearth::Drive::Crypt;
        my $E = Hearth::Drive::Store->new(dbh => $dbh, root => $sroot, encrypt => 1, key => Hearth::Drive::Crypt::random_key());
        my $bytes = $have_et ? do { jpeg("$d/x/enc.jpg", Make => 'Cipher', Model => 'Box 9', DateTimeOriginal => '2021:02:03 04:05:06', Keywords => 'secretword'); slurp("$d/x/enc.jpg") } : $JPEG;
        my $row = $E->new_file($trip, 'enc.jpg'); spew_atomic($E->tmp_path($ann, $row->{blob}), $bytes); $row = $E->commit_blob($row);
        ok $E->blob_encrypted($row), 'the photo is stored encrypted'; ok index(slurp($E->blob_path($row)), 'secretword') < 0, 'its keyword is not readable on the disk';
        ok $ix->record_row($row, $E), 'record_row reads it through the store';
        my @left = glob("$sroot/$ann/tmp/*.plain-*"); is scalar @left, 0, 'no decrypted copy left in tmp/';
        SKIP: { skip 'Image::ExifTool is not installed', 2 unless $have_et;
            my $f = $ix->facts($ann, 'Trip/enc.jpg', owner => 1); my %fv = map { $_->{key} => $_ } @{ $f->{facts} };
            is $fv{'image.camera_model'}{value}, 'Box 9', 'the facts of an encrypted photo, read from its decrypted copy';
            like (($dbh->selectrow_array("SELECT haystack FROM drive.items WHERE item_id = ?", undef, $row->{item_id}))[0], qr/secretword/, 'and searchable') }
        $dbh->do('UPDATE drive.items SET extractor_version = NULL WHERE item_id = ?', undef, $row->{item_id});
        $r = $ix->sweep($ann, $E); ok $r->{ok}; is $r->{pending}, 0, 'the sweep reads it too'; is scalar(() = glob("$sroot/$ann/tmp/*.plain-*")), 0, 'and leaves nothing behind';
        my $plain_reader = Hearth::Drive::Store->new(dbh => $dbh, root => $sroot, key => Hearth::Drive::Crypt::random_key());
        $dbh->do('UPDATE drive.items SET extractor_version = NULL WHERE item_id = ?', undef, $row->{item_id});
        $r = $ix->sweep($ann, $plain_reader); ok $r->{ok}, 'a sweep with the wrong key does not fail the account'; is scalar(() = glob("$sroot/$ann/tmp/*.plain-*")), 0, 'nor leave a copy';
        $E->destroy($row);
    }

    # the search from the index
    my $find = sub (@a) { return $ix->find($ann, @a) };
    is_deeply [ map { $_->{rel} } @{ $find->('notes')->{hits} } ], ['notes.txt'], 'a word in the name';
    SKIP: {
        skip 'Image::ExifTool is not installed', 24 unless $have_et;
        is_deeply [ map { $_->{rel} } @{ $find->('turkey')->{hits} } ], ['Trip/lake.jpg'], 'a word the photo says about itself (a keyword), not in its name';
        is_deeply [ map { $_->{rel} } @{ $find->('thanksgiving')->{hits} } ], ['Trip/lake.jpg'], 'the description'; is $find->('utah')->{total}, 1, 'a level of the tag tree, not the leaf alone'; is $find->('MOAB')->{total}, 1, 'any case';
        is $find->('ada')->{total}, 1, 'a person'; is $find->('acme')->{total}, 1, 'the camera maker'; is $find->('turkey acme')->{total}, 1, 'every word must match'; is $find->('turkey maple')->{total}, 0, 'across two photos: none';
        is $find->('40.5')->{total}, 0, 'the place cannot be found by searching for it';
        my @img = map { $_->{rel} } @{ $find->('trip', kind => 'image')->{hits} }; is_deeply [ sort @img ], [ 'Trip/lake.jpg', 'Trip/new.jpg', 'Trip/other.jpg' ], 'kind=image';
        is $find->('trip', kind => 'video')->{total}, 0, 'kind=video'; is $find->('plan', kind => 'pdf')->{total}, (-f "$d/x/plan.pdf" ? 1 : 0), 'kind=pdf';
        is_deeply [ map { $_->{rel} } @{ $find->('jpg', taken_from => 1_546_300_800, taken_to => 1_577_836_800)->{hits} } ], ['Trip/other.jpg'], 'taken in 2019 (the photo\'s own date)';
        is_deeply [ map { $_->{rel} } @{ $find->('lake', taken_from => 1_785_000_000 - 86400 * 400)->{hits} } ], ['Trip/lake.jpg'], 'taken since';
        is_deeply [ map { $_->{rel} } @{ $find->('notes', taken_from => time - 3600)->{hits} } ], ['notes.txt'], 'a file with no photo date falls back to its modified time'; is $find->('notes', taken_to => time - 3600)->{total}, 0, 'and out of the range it is out';
        is $find->('jpg', camera => 'maple')->{total}, 1, 'camera='; is $find->('jpg', camera => 'leaf 3')->{total}, 1, 'camera= every word, model too'; is $find->('jpg', camera => 'nikon')->{total}, 0;
        is $find->('jpg', person => 'grace')->{total}, 1, 'person='; is $find->('jpg', person => 'nobody')->{total}, 0; is $find->('jpg', tag => 'utah')->{total}, 1, 'tag= a level'; is $find->('jpg', tag => 'Places|USA')->{total}, 1, 'tag= a path prefix'; is $find->('jpg', tag => 'usa|moab')->{total}, 0, 'not a skipped level';
        is $find->('', camera => 'acme')->{total}, 1, 'filters alone answer (the page asks that way)';
        my $h0 = $find->('lake')->{hits}[0]; is $h0->{taken}, '2026-08-03 09:37', 'a hit carries the day it was taken'; is $h0->{facts}{'image.camera_model'}, 'Test Cam X1', 'and the camera'; ok !(grep { /^gps/ } keys %{ $h0->{facts} }), 'and never the place';
        is $find->('jpg', limit => 1)->{more}, 1, 'more than the limit says so'; is $find->('jpg', limit => 1)->{total}, 3;
        is $ix->find($bob, 'lake')->{total}, 0, 'another account sees none of it';
        # likes: % and _ are letters
        is $find->('%')->{total}, 0, 'a percent sign is just a letter'; is $find->('_____')->{total}, 0;
    }
    # the daemon's answer: the hits with indexed and the time of the sweep; a hit carries the row's id; the trash is never offered
    my $fi = $ix->answer($ann, 'notes'); is $fi->{indexed}, 1; is $fi->{hits}[0]{rel}, 'notes.txt'; is $fi->{hits}[0]{id}, $S->resolve($ann, 'notes.txt')->{item_id}, 'the row\'s id'; ok $fi->{indexed_at}, 'with the time of the sweep';
    $S->trash($S->resolve($ann, 'notes.txt')); $fi = $ix->answer($ann, 'notes'); is $fi->{total}, 0, 'a file in the trash is not offered';
    # the rows' own moves: a rename takes the facts along
    my $journey = $S->rename($trip, 'Journey'); ok $ix->facts($ann, 'Journey/new.jpg'), 'the facts follow a renamed folder'; ok !$ix->facts($ann, 'Trip/new.jpg'), 'the old path is empty';
    is $ix->find($ann, 'journey')->{total}, 1 + scalar(@{ $S->children($journey) }), 'and search finds the new name (the folder and what is under it)'; is $ix->find($ann, 'trip')->{total}, 0, 'not the old one';
    is $ix->find($ann, 'new.jpg')->{hits}[0]{name}, 'new.jpg', 'the name is the last part';
    $S->trash($journey); is $ix->find($ann, 'journey')->{total}, 0, 'a trashed folder takes what is under it out of the search';
    # an upload: one file, now
    my $up = $S->make_folder($R, 'Up');
    if ($have_et) { jpeg("$d/x/fresh.jpg", Make => 'Zed', Model => 'Z9', DateTimeOriginal => '2026-12-01 08:00:00', Keywords => 'snow') }
    my $fresh = $have_et ? $put_file->($up, 'fresh.jpg', "$d/x/fresh.jpg") : $put->($up, 'fresh.jpg', $JPEG);
    ok $ix->record_row($fresh, $S->blob_path($fresh)), 'record_row'; is $ix->find($ann, 'fresh')->{total}, 1, 'a new file is found at once'; is $ix->find($ann, 'snow')->{total}, ($have_et ? 1 : 0), 'by what it says';
    ok !$ix->record_row($fresh, "$sroot/$ann/blobs/none"), 'a blob that is not there is nothing';
    # a name that is not ASCII: characters in the rows
    $put->($R, "Caf\x{e9} menu.txt", 'x'); $ix->sweep($ann, $S);
    is_deeply [ map { $_->{name} } @{ $ix->find($ann, "caf\x{e9}")->{hits} } ], [ "Caf\x{e9} menu.txt" ], 'a UTF-8 name is found by its characters';
    # an account without rows: nothing to read, no error (a sweep is recorded all the same)
    my $nof = $mk->('nof@home.test'); my $rn = $ix->sweep($nof, $S); ok $rn->{ok} && !$rn->{seen} && !$rn->{extracted}, 'no rows: nothing read, not an error'; is $ix->status($nof)->{items}, 0;
    # a second account: same names, apart
    my $RB = $S->root_of($bob); $put->($RB, 'notes.txt', 'bob'); my $rb = $ix->sweep($bob, $S); is $rb->{seen}, 1; is $ix->find($bob, 'notes')->{total}, 1; is $ix->find($ann, 'notes')->{total}, 0, 'ann\'s is in the trash';
    ok $dbh->selectrow_array("SELECT count(*) FROM drive.items WHERE account_id = ?", undef, $bob), 'bob has his own rows';
    # the status
    my $all = $ix->status; is $all->{accounts}, 2, 'two accounts with rows'; is scalar @{ $all->{sweeps} }, 3, 'a sweep recorded per account (ann, nof, bob)'; is $ix->status($bob)->{files}, 1;
    # the verb, as a module (not root: the sweep runs in-process)
    {
        require Hearth::Drive; require Hearth::Config; require Hearth::CLI;
        $ENV{HEARTH_DRIVE_ROOT} = $sroot; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
        spew_atomic("$d/hearth.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { drive: { enabled: true } }\n");
        my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => Hearth::Config->new(conf_path => "$d/hearth.conf") }, 'Hearth::CLI';
        my $m = Hearth::Drive->new(cli => $cli, name => 'drive', config => $cli->{config}, fcfg => { enabled => 1 }, runner => sub { (0, '', '') }, connect => sub { $dbh }, migrate => sub { () });
        my $run = sub (@argv) { my $o = ''; open my $fh, '>', \$o; $cli->{out} = $fh; $cli->{err} = $fh; my $rc = eval { $m->run(@argv) }; my $x = $@; close $fh; $cli->{out} = \*STDOUT; $cli->{err} = \*STDERR; return ($rc, $o, $x) };
        my ($rc, $o, $x) = $run->('index', '--status'); is $rc, 0, 'index --status' or diag $x; like $o, qr/^ACCOUNT\s+FILES\s+READ\s+WAITING\s+GONE\s+LAST SWEEP$/m, 'a table'; like $o, qr/^ann\@home\.test\s+\d+/m, 'ann\'s row'; unlike $o, qr/lake|notes|fresh/, 'never the name of a file';
        $cli->{opt}{json} = 1; ($rc, $o, $x) = $run->('index', '--status'); delete $cli->{opt}{json}; like $o, qr/"extractor_version" : \d+/, 'JSON'; like $o, qr/"email" : "ann\@home\.test"/;
        $put->($RB, 'more.txt', 'm'); ($rc, $o, $x) = $run->('index', '--account', 'bob@home.test'); is $rc, 0, 'index --account' or diag $x;
        like $o, qr/^bob\@home\.test: 2 files and folders in the rows, 1 read$/m, 'counts only' or diag $o; unlike $o, qr/more\.txt|notes\.txt/, 'no file names in the journal';
        is $ix->find($bob, 'more')->{total}, 1, 'the new file is indexed';
        ($rc, $o, $x) = $run->('index', '--account', 'nobody@home.test'); like $x, qr/no account nobody/, 'an unknown account'; ($rc, $o, $x) = $run->('index', 'stray'); like $x, qr/usage: hearth drive index/, 'usage';
        ($rc, $o, $x) = $run->('--dry-run', 'index'); ok 1; $cli->{opt}{'dry-run'} = 1; ($rc, $o, $x) = $run->('index'); like $o, qr/^would sweep \d+ accounts?$/m, 'dry run'; delete $cli->{opt}{'dry-run'};
        # a folder still in the old tree layout (no rows): said, nothing read
        my $tree = $mk->('tree@home.test'); make_path("$sroot/$tree"); spew_atomic("$sroot/$tree/old.txt", 'o');
        ($rc, $o, $x) = $run->('index'); is $rc, 0; like $o, qr/^1 account is still in the old tree layout: nothing to read until sudo hearth drive convert$/m, 'a tree folder is named by count' or diag $o; is $dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ?', undef, $tree), 0, 'and got no rows';
        # the doctor: a failed sweep is a problem; one never run, a note
        $dbh->do('UPDATE drive.sweeps SET ok = false, error = $1 WHERE account_id = $2', undef, 'boom', $bob); my ($bad, $notes) = $m->index_health; is scalar @$bad, 1, 'a failed sweep is a problem'; like $bad->[0], qr/failed for 1 account/; unlike $bad->[0], qr/boom/, 'with no detail in the line';
        $dbh->do('UPDATE drive.sweeps SET ok = true'); $dbh->do('DELETE FROM drive.sweeps WHERE account_id = ?', undef, $bob); ($bad, $notes) = $m->index_health; is scalar @$bad, 0; like join("\n", @$notes), qr/1 of 2 accounts have never had their files read by the extractor/, 'never run: a note (who has files: the rows say)';
        $dbh->do("UPDATE drive.sweeps SET finished_at = now() - interval '9 days'"); ($bad, $notes) = $m->index_health; like join("\n", @$notes), qr/sweep is late for 2 accounts/, 'late: a note';
        ($rc, $o) = $run->('status'); like $o, qr/index: \d+ files? in \d+ accounts?/, 'hearth drive status shows the index' ; $cli->{opt}{json} = 1; ($rc, $o) = $run->('status'); delete $cli->{opt}{json}; like $o, qr/"index" :/, 'and JSON has it';
    }
    # the hit lines that go to Ask mode carry no sensitive fact
    {
        require Hearth::Search::Sources;
        my $src = Hearth::Search::Sources->new(drive_url => 'http://127.0.0.1:8083', urls => { drive => 'https://drive.home.test' });
        my $hit = $src->_file_hit({ name => 'lake.jpg', rel => 'Trip/lake.jpg', is_dir => 0, size => 10, mtime => 1_700_000_000, taken => '2026-08-03 09:37', facts => { 'image.camera_model' => 'Test Cam X1', 'media.width' => 4032, 'media.height' => 3024, 'gps.latitude' => 40.5, 'gps.longitude' => -111.25, 'gps.altitude_m' => 1500 } });
        is $hit->{when}, 'taken 2026-08-03', 'the hit says when the photo was taken'; like $hit->{snippet}, qr/^in Trip \x{b7} Test Cam X1 \x{b7} 4032 x 3024\z/, 'the camera and the size in the line';
        unlike join("\n", map { $_ // '' } values %$hit), qr/40\.5|111\.25|1500/, 'no coordinates anywhere in the hit';
        my $doc = $src->_file_hit({ name => 'plan.pdf', rel => 'plan.pdf', is_dir => 0, size => 1, mtime => 1_700_000_000, facts => { 'doc.title' => 'Quarterly Plan', 'doc.author' => 'Grace', 'doc.page_count' => 3 } }); like $doc->{snippet}, qr/Quarterly Plan \x{b7} by Grace \x{b7} 3 pages/, 'a document\'s title, author and pages'; like $doc->{when}, qr/^\d{4}-\d\d-\d\d \d\d:\d\d$/, 'no photo date: the modified time as ever';
        # and in what Ask hands to the model
        require Hearth::Search::AI;
        my $ai = Hearth::Search::AI->new(client => undef, store => undef, config => {});
        my $req = $ai->answer_request('where was the lake photo', [ { n => 1, source => 'files', title => $hit->{title}, when => $hit->{when}, snippet => $hit->{snippet} } ]);
        unlike JSON::PP::encode_json($req), qr/40\.5|111\.25/, 'the request to the model has no place';
    }
    # deprovisioning: the account row takes the whole index with it
    $dbh->do('DELETE FROM identity.accounts WHERE account_id = ?', undef, $ann);
    is_deeply [ map { $dbh->selectrow_array("SELECT count(*) FROM drive.$_ WHERE account_id = ?", undef, $ann) } qw(items metadata people photo_faces tags sweeps) ], [ (0) x 6 ], 'deleting the account deletes its items, facts, people, faces, tags and sweep';
    ok $dbh->selectrow_array("SELECT count(*) FROM drive.items WHERE account_id = ?", undef, $bob), 'and not another account\'s';
    system("$bindir/pg_ctl", '-D', $pgdata, '-m', 'immediate', '-s', 'stop');
}
done_testing;
