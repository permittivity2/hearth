# The drive's tree in the database (schema drive 007, Hearth::Drive::Store's tree half, Hearth::Drive::Convert and the
# verbs convert | maintenance | fsck | export | import) on a throwaway PostgreSQL cluster made for the test (skipped where
# none is installed): the row model, make/child/children/resolve/path_to, names unique without regard to case and in NFC,
# rename, move (with overwrite), trash/restore/destroy, copy, blobs written through tmp and committed (and their modes),
# usage and find, locks (depth, inherited, expiry, unlock), the layout (the key, the marker, a folder born converted), the
# conversion of a seeded old-layout tree (dry-run changes nothing; the index's rows and their facts survive; fsck is clean;
# export equals the original tree; a run cut short is finished by the next), fsck's findings and fixes, the import of a
# tree into the rows, and the daemon's maintenance answer (503, Retry-After).
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use File::Find ();
use Encode qw(encode decode);
use Unicode::Normalize qw(NFC NFD);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Util qw(slurp spew_atomic);
use Digest::SHA ();

my $d = tempdir(CLEANUP => 1);
my $root = "$FindBin::Bin/..";

# ---- the maintenance answer needs no database: the daemon under Test::Mojo with a store that says "on" --------------------
SKIP: {
    skip 'Mojolicious is not installed', 1 unless eval { require Test::Mojo; 1 };
    $ENV{MOJO_REVERSE_PROXY} = 1; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
    local $ENV{HEARTH_DRIVE_ROOT} = "$d/mroot"; make_path("$d/mroot");
    require Hearth::Drive::App;
    { package MaintStore; our @ISA = ('Hearth::Drive::Store'); my $on = 1; sub new { bless {}, shift } sub dbh { undef } sub table_ok { 1 } sub maintenance_on { $on } sub set ($self, $v) { $on = $v } }
    { package MaintIdentity; sub new { bless {}, shift } sub session { undef } sub count_sessions { 0 } sub touch_session { 1 } }
    my $t = Test::Mojo->new('Hearth::Drive::App');
    $t->app->hearth({ base_domain => 'home.test', features => { drive => {}, login => {} } });
    my $ms = MaintStore->new; $t->app->identity(MaintIdentity->new); $t->app->store($ms);
    $t->get_ok('/')->status_is(503)->header_is('Retry-After' => 120)->content_like(qr/Drive is being upgraded, back in a few minutes/, 'the page answers 503 while the store is being converted');
    $t->get_ok('/api/list?path=' => { Accept => 'application/json' })->status_is(503)->header_is('Retry-After' => 120)->json_is('/error' => 'Drive is being upgraded, back in a few minutes', 'and the API form says it in JSON');
    $t->get_ok('/healthz')->status_is(200, 'healthz keeps answering (the daemon is alive, only the files are away)');
    $ms->set(0); $t->app->{maintenance_at} = 0;
    $t->get_ok('/')->status_is(302, 'off: the usual answer (a stranger is sent to sign in)');
}

# ---- the format of an encrypted blob (Hearth::Drive::Crypt), no database: round trip, ranges, a tampered tag, the wrong key -----------
{
    require Hearth::Drive::Crypt;
    my $C = 'Hearth::Drive::Crypt';
    my $key = Hearth::Drive::Crypt::random_key(); my $other = Hearth::Drive::Crypt::random_key();
    is length $key, 32, 'a key is 32 bytes'; is Hearth::Drive::Crypt::key_from_text(Hearth::Drive::Crypt::key_to_text($key) . "\n"), $key, 'and travels as 64 hexadecimal characters';
    ok !eval { Hearth::Drive::Crypt::key_from_text('xyz'); 1 }, 'a file that is no key is refused';
    my $w = Hearth::Drive::Crypt::wrap($key, 7, $other); is length $w, 60, 'a wrapped account key: nonce, key, tag';
    is Hearth::Drive::Crypt::unwrap($key, 7, $w), $other, 'unwrapped by the suite key';
    ok !eval { Hearth::Drive::Crypt::unwrap($key, 8, $w); 1 }, 'not as another account (the account id is the associated data)'; like $@, qr/does not open with this suite's drive key/;
    ok !eval { Hearth::Drive::Crypt::unwrap($other, 7, $w); 1 }, 'nor with another suite key';
    isnt Hearth::Drive::Crypt::blob_key($key, 'a-uuid'), Hearth::Drive::Crypt::blob_key($key, 'b-uuid'), 'a key per blob, from its uuid';
    is Hearth::Drive::Crypt::stored_size(0), 23, 'an empty file: the header alone'; is Hearth::Drive::Crypt::stored_size(65536), 23 + 65536 + 16, 'one whole chunk'; is Hearth::Drive::Crypt::stored_size(65537), 23 + 65537 + 32, 'and a byte more: two';
    is Hearth::Drive::Crypt::plain_size(Hearth::Drive::Crypt::stored_size($_)), $_, "the arithmetic back for $_" for 0, 1, 65535, 65536, 65537, 204800, 3 * 65536;
    ok !defined Hearth::Drive::Crypt::plain_size(23 + 10), 'a size no plaintext gives (a chunk without its tag)';
    my $plain = join '', map { chr(($_ * 7 + 3) % 256) } 0 .. 204799;          # 200 KiB: three whole chunks and a part
    my $bk = Hearth::Drive::Crypt::blob_key($key, 'blob-1');
    my $wr = Hearth::Drive::Crypt::Writer->new(path => "$d/enc.bin", key => $bk, key_id => 42);
    $wr->write(substr($plain, $_ * 10000, 10000)) for 0 .. 19; $wr->write(substr($plain, 200000));     # pieces that never line up with a chunk
    is $wr->close, 204800, 'the writer counts the plaintext'; is -s "$d/enc.bin", Hearth::Drive::Crypt::stored_size(204800), 'header + 4 chunks with their tags';
    my $disk = slurp("$d/enc.bin");
    is substr($disk, 0, 11), 'HEARTHBLOB1', 'the magic'; is unpack('N', substr($disk, 11, 4)), 42, 'the key id'; is unpack('N', substr($disk, 15, 4)), 65536, 'the chunk size';
    ok index($disk, substr($plain, 1000, 64)) < 0, 'no plaintext on the disk';
    ok Hearth::Drive::Crypt::is_encrypted("$d/enc.bin", 204800), 'told apart by the header and the size'; ok !Hearth::Drive::Crypt::is_encrypted("$d/enc.bin", 204799), 'not with another size';
    spew_atomic("$d/plain.bin", 'HEARTHBLOB1' . ("\0" x 50)); ok !Hearth::Drive::Crypt::is_encrypted("$d/plain.bin", 61), 'a plain file that begins with the magic is still plain (its size is the row\'s)';
    my $rd = Hearth::Drive::Crypt::Reader->new(path => "$d/enc.bin", key => $bk, name => 'blob-1', size => 204800);
    is $rd->size, 204800; is $rd->read(300000), $plain, 'read back whole';
    for my $r ([0, 10], [70000, 140001], [65530, 65542], [65536, 65536], [65535, 1], [131072, 65536], [204790, 100], [100, 65536 * 3]) {
        my ($at, $len) = @$r; $rd->seek_to($at);
        is $rd->read($len), substr($plain, $at, $len), "the range at $at, $len bytes (" . ($at % 65536 ? 'inside a chunk' : 'on a boundary') . ')';
    }
    $rd->seek_to(204800); is $rd->read(10), '', 'at the end: nothing'; $rd->close;
    ok !eval { Hearth::Drive::Crypt::Reader->new(path => "$d/enc.bin", key => $bk, name => 'blob-1', size => 5); 1 }, 'a row whose size does not add up'; like $@, qr/the file blob-1 is cut short or damaged/;
    # the wrong key and a tampered tag: an error that names the blob, never a wrong byte
    my $wrong = Hearth::Drive::Crypt::Reader->new(path => "$d/enc.bin", key => Hearth::Drive::Crypt::blob_key($other, 'blob-1'), name => 'blob-1');
    ok !eval { $wrong->read(10); 1 }, 'the wrong key reads nothing'; like $@, qr/^the file blob-1 cannot be read: chunk 0 fails its check \(damaged, or not this suite's key\)/;
    my $t = $disk; substr($t, 23 + 65536 + 16 + 65536 + 5, 1) ^.= "\x01"; spew_atomic("$d/tag.bin", $t);   # a byte of chunk 1's tag
    my $tr = Hearth::Drive::Crypt::Reader->new(path => "$d/tag.bin", key => $bk, name => 'blob-1', size => 204800);
    is $tr->read(1000), substr($plain, 0, 1000), 'chunk 0 is whole';
    $tr->seek_to(65536 + 10); ok !eval { $tr->read(10); 1 }, 'a tampered tag'; like $@, qr/^the file blob-1 cannot be read: chunk 1 fails its check/, 'says which blob and which chunk';
    my $sw = $disk; substr($sw, 23, 65552, substr($disk, 23 + 65552, 65552)) ; spew_atomic("$d/swap.bin", $sw);
    ok !eval { Hearth::Drive::Crypt::Reader->new(path => "$d/swap.bin", key => $bk, name => 'blob-1')->read(10); 1 }, 'a chunk moved to another place fails (the index is in the associated data)';
    my $empty = Hearth::Drive::Crypt::Writer->new(path => "$d/empty.bin", key => $bk, key_id => 1); is $empty->close, 0; is -s "$d/empty.bin", 23, 'an empty file';
    is Hearth::Drive::Crypt::Reader->new(path => "$d/empty.bin", key => $bk)->read(10), '', 'reads as nothing';
}

my ($bindir) = grep { -x "$_/initdb" && -x "$_/pg_ctl" && -x "$_/postgres" } ((sort { $b cmp $a } glob('/usr/lib/postgresql/*/bin')), '/usr/bin', '/usr/local/bin');
plan skip_all => 'no PostgreSQL server here (initdb, pg_ctl, postgres)' unless $bindir;
plan skip_all => 'DBD::Pg is not installed' unless eval { require DBI; require DBD::Pg; 1 };
plan skip_all => 'initdb will not run as root' if $> == 0;
my ($pgdata, $sock) = ("$d/pg", "$d/s"); mkdir $sock;
my $port = 56000 + ($$ % 1000);
my $quiet = sub (@cmd) { my $out = `@cmd 2>&1`; return ($? >> 8, $out) };
my ($rc, $out) = $quiet->("$bindir/initdb", '-D', $pgdata, '--auth=trust', '-U', 'postgres', '--no-sync', '-E', 'UTF8', '--locale=C.UTF-8');
($rc, $out) = $quiet->("$bindir/initdb", '-D', $pgdata, '--auth=trust', '-U', 'postgres', '--no-sync', '-E', 'UTF8', '--locale=C') if $rc;
plan skip_all => "initdb does not run here: $out" if $rc;
END { system("$bindir/pg_ctl", '-D', $pgdata, '-m', 'immediate', '-s', 'stop') if defined $pgdata && -f "$pgdata/postmaster.pid" }
($rc, $out) = $quiet->("$bindir/pg_ctl", '-D', $pgdata, '-l', "$d/pg.log", '-w', '-s', '-o', "\"-k $sock -p $port -c listen_addresses='' -c fsync=off -c synchronous_commit=off\"", 'start');
plan skip_all => 'a throwaway postgres would not start: ' . $out if $rc;
my $connect = sub { my $h = DBI->connect("dbi:Pg:dbname=postgres;host=$sock;port=$port", 'postgres', '', { RaiseError => 1, PrintError => 0, AutoCommit => 1, AutoInactiveDestroy => 1, pg_enable_utf8 => 1 }); $h->do('SET client_min_messages TO warning'); $h };
my $dbh = $connect->();
require Hearth::DB::Schema; require Hearth::Drive::Store; require Hearth::Drive::Index; require Hearth::Identity::Store;
my $schema = Hearth::DB::Schema->new(dbh => $dbh, dir => "$root/schema"); $schema->ensure;
$schema->apply('identity');
my @done = $schema->apply('drive');
is_deeply [ map { sprintf '%03d_%s', $_->{version}, $_->{name} } @done ], [qw(001_quotas 002_shares 003_usage 004_grants 005_index 006_settings 007_items_tree 008_keys 009_keep_old_default)], 'the drive schema migrates to 009';
is_deeply Hearth::Identity::Store->new(dbh => $dbh)->schema_offenders, [], 'every drive table with an account_id cascades from identity.accounts (drive.locks too)';
my $mk = sub ($email) { $dbh->selectrow_array('INSERT INTO identity.accounts (email) VALUES (?) RETURNING account_id', undef, $email) };
my ($ann, $bob) = ($mk->('ann@home.test'), $mk->('bob@home.test'));
my $sroot = "$d/store"; make_path($sroot); chmod 02770, $sroot; umask 0007;
my $S = Hearth::Drive::Store->new(dbh => $dbh, root => $sroot);
make_path("$sroot/$ann"); make_path("$sroot/$bob");

# ---- the row model -------------------------------------------------------------------------------------------
my $r = $S->root_of($ann);
ok $r && $r->{is_dir} && !defined $r->{parent_id} && $r->{name} eq '' && $r->{rel} eq '', 'the root row: is_dir, no parent, no name';
is $S->root_of($ann)->{item_id}, $r->{item_id}, 'made once';
isnt $S->root_of($bob)->{item_id}, $r->{item_id}, 'one per account';
is_deeply [ sort keys %$r ], [ sort qw(item_id account_id parent_id name is_dir blob size mtime kind mime_type mime_subtype deleted_at deleted_from created_at rel) ], 'the row\'s keys';
ok Hearth::Drive::Store::user_name_ok($_), "a person may call something '$_'" for 'Work', 'q3 (2).pdf', "Caf\x{e9}", 'x' x 255;
ok !Hearth::Drive::Store::user_name_ok($_), "but not '$_'" for '.hidden', '.Trash', 'a/b', 'a\\b', '..', '', "x\x01", 'x' x 256;
ok Hearth::Drive::Store::name_ok('.DS_Store'), 'the store itself keeps a dot name (a synced device wrote it)';
like Hearth::Drive::Store::blob_location('/srv/x'), qr{^    location \^~ /_hearth/blob/ \{\n\s+internal;\n\s+alias /srv/x/;\n\s+etag off;\n.*add_header ETag \$upstream_http_etag;\n.*\n    \}\n\z}s, 'the one internal nginx location both sites render';
is Hearth::Drive::Store::accel_uri({ account_id => 7, blob => 'ab12cd34-0000-4000-8000-000000000000' }), '/_hearth/blob/7/blobs/ab/ab12cd34-0000-4000-8000-000000000000', 'and the redirect into it';
is $S->resolve($ann, '')->{item_id}, $r->{item_id}, "'' is the root"; is $S->resolve($ann, '/')->{item_id}, $r->{item_id}, "'/' too";
my $work = $S->make_folder($r, 'Work');
ok $work->{is_dir} && $work->{parent_id} == $r->{item_id} && $work->{rel} eq 'Work' && $work->{name} eq 'Work', 'a folder under the root';
my $rep = $S->make_folder($work->{item_id}, 'Reports');
is $rep->{rel}, 'Work/Reports', 'rel follows the parent (an id names the parent too)';
is $S->path_to($rep), 'Work/Reports', 'path_to from the parent chain'; is $S->path_to($r), '', 'the root has no path';
eval { $S->make_folder($r, 'work') }; is $@, "exists\n", 'a name differing only by case is taken (Finder and Explorer semantics)';
eval { $S->make_folder($r, 'a/b') }; is $@, "bad name\n", 'no slash in a name'; eval { $S->make_folder($r, '..') }; is $@, "bad name\n"; eval { $S->make_folder($r, "x\x01") }; is $@, "bad name\n", 'no control characters'; eval { $S->make_folder($r, 'y' x 1025) }; is $@, "bad name\n", 'at most 1024 characters';
my $dot = $S->make_folder($r, '.hidden'); ok $dot, 'a dot name is a name (the page hides them; the Store stores them)'; $S->destroy($dot);
# NFC: a decomposed name is stored composed and found either way
my $cafe = $S->make_folder($r, NFD("Caf\x{e9}"));
is $cafe->{name}, "Caf\x{e9}", 'stored in NFC'; is $S->child($r, NFD("Caf\x{e9}"))->{item_id}, $cafe->{item_id}, 'found by the decomposed form'; is $S->child($r, "Caf\x{e9}")->{item_id}, $cafe->{item_id}, 'and the composed';
is $S->resolve($ann, 'Work/Reports')->{item_id}, $rep->{item_id}, 'resolve a path'; is $S->resolve($ann, 'work/REPORTS')->{item_id}, $rep->{item_id}, 'in any case';
is $S->resolve($ann, 'Work/Nope'), undef, 'a missing path is undef'; is $S->resolve($ann, 'Work/../x'), undef, "'..' refused"; is $S->resolve($ann, 'Work//Reports'), undef, 'an empty segment refused'; is $S->resolve($ann, "Work/\x01"), undef, 'a control character refused';
is $S->child($r, 'Nope'), undef, 'no such child';

# ---- files: tmp, commit, abandon, replace ----------------------------------------------------------------------
sub put ($parent, $name, $bytes, %o) { my $row = $S->new_file($parent, $name, %o); spew_atomic($S->tmp_path($row->{account_id}, $row->{blob}), $bytes); utime $o{mtime}, $o{mtime}, $S->tmp_path($row->{account_id}, $row->{blob}) if $o{mtime}; return $S->commit_blob($row) }
my $q3 = put($rep, 'q3.pdf', 'PDF' x 10, mtime => 1_700_000_000);
ok !$q3->{is_dir} && $q3->{blob} =~ /^[0-9a-f-]{36}$/, 'a file row with a uuid blob'; is $q3->{size}, 30, 'size from the file'; is $q3->{mtime}, 1_700_000_000, 'mtime from the file'; is $q3->{kind}, 'pdf', 'kind from the name'; is $q3->{mime_type}, 'application'; is $q3->{rel}, 'Work/Reports/q3.pdf';
is $S->blob_path($q3), "$sroot/$ann/blobs/" . substr($q3->{blob}, 0, 2) . "/$q3->{blob}", 'the blob path: two hex characters of bucket, then the uuid';
is slurp($S->blob_path($q3)), 'PDF' x 10, 'the bytes are there'; ok !-e $S->tmp_path($ann, $q3->{blob}), 'and no longer in tmp';
is $S->blob_path($rep), undef, 'a folder has no blob';
ok -d "$sroot/$ann/tmp" && -d "$sroot/$ann/blobs", 'tmp/ and blobs/ under the account folder';
is((stat $S->blob_path($q3))[2] & 0777, 0640, 'a blob: the daemon\'s, readable by nginx\'s group, written by nobody else'); is((stat "$sroot/$ann/blobs")[2] & 0777, 0750, 'blobs/ 0750'); is((stat($S->blob_path($q3) =~ s{/[^/]+$}{}r))[2] & 0777, 0750, 'a bucket 0750');
is((stat "$sroot/$ann/tmp")[2] & 0777, 0700, 'tmp/ is the daemon\'s alone'); is((stat $S->lost_dir($ann))[2] & 0777, 0700, 'lost/ too');
# ---- uploads in parts: a manifest under tmp/uploads, parts in any order (one twice), finish into a blob with the sha256, cancel, the purge --
{
    require Digest::SHA;
    my $bytes = join '', map { chr($_ % 251) } 1 .. 2_500_000;     # 2.5 MB: three parts of a megabyte, the last 402,848 bytes
    my $sha = Digest::SHA::sha256_hex($bytes);
    my $m = $S->upload_start($rep, 'big.bin', length $bytes, part_size => 1048576, sha256 => uc $sha);
    like $m->{upload_id}, qr/^[A-Za-z0-9]{24}$/, 'an upload id'; is $m->{parts}, 3, 'three parts'; is $m->{part_size}, 1048576; is $m->{expires} - $m->{created}, 86400, 'kept a day'; is $m->{sha256}, $sha, 'the sha lower-cased';
    ok -d "$sroot/$ann/tmp/uploads/$m->{upload_id}", 'its directory under tmp/uploads'; is((stat "$sroot/$ann/tmp/uploads")[2] & 0777, 0700, 'the daemon\'s alone'); is((stat "$sroot/$ann/tmp/uploads/$m->{upload_id}/manifest.json")[2] & 0777, 0600, 'the manifest too');
    my $got = $S->upload($ann, $m->{upload_id}); is $got->{name}, 'big.bin'; is $got->{expired}, 0; is $got->{parent_id}, $rep->{item_id};
    ok !$S->upload($bob, $m->{upload_id}), 'another account sees nothing of it'; ok !$S->upload($ann, 'x' x 24), 'an unknown id is nothing'; ok !$S->upload($ann, 'short'), 'a bad id too';
    my $part = sub ($n) { my $p = "$d/part.$n"; spew_atomic($p, substr($bytes, ($n - 1) * 1048576, 1048576)); return $p };
    is_deeply $S->upload_missing($got), [1, 2, 3], 'nothing yet';
    ok $S->upload_part($got, 3, $part->(3)), 'the last part first'; is_deeply $S->upload_received($got), [3]; is_deeply $S->upload_missing($got), [1, 2];
    ok $S->upload_part($got, 1, $part->(1)); ok $S->upload_part($got, 1, $part->(1)), 'a part sent twice is the same part'; is_deeply $S->upload_received($got), [1, 3];
    eval { $S->upload_part($got, 4, $part->(1)) }; is $@, "no part 4: the upload has 3\n", 'a part number out of range';
    eval { $S->upload_part($got, 2, $part->(3)) }; is $@, "part 2 is 1048576 bytes, got 402848\n", 'a part of the wrong length is refused'; is_deeply $S->upload_received($got), [1, 3], 'and not kept';
    eval { $S->upload_finish($got) }; is $@, "missing parts: 2\n", 'finish names what is missing';
    ok $S->upload_part($got, 2, $part->(2));
    my $row = $S->upload_finish($got);
    ok $row->{item_id} && !$row->{is_dir}, 'the file row'; is $row->{size}, 2_500_000; is $row->{rel}, 'Work/Reports/big.bin'; is $row->{sha256}, $sha, 'the sha256 computed on the way';
    is slurp($S->blob_path($row)), $bytes, 'the bytes whole, in order'; ok !-d "$sroot/$ann/tmp/uploads/$m->{upload_id}", 'the parts gone'; ok !-e $S->tmp_path($ann, $row->{blob}), 'nothing left in tmp';
    is(($dbh->selectrow_array('SELECT encode(sha256, \'hex\') FROM drive.items WHERE item_id = ?', undef, $row->{item_id})), $sha, 'and the sha kept on the row');
    # a sha that does not match: refused, the upload stays for another try, the file as it was
    my $m2 = $S->upload_start($rep, 'big.bin', 3, sha256 => 'ab' x 32); spew_atomic("$d/p3", 'xyz'); $S->upload_part($m2, 1, "$d/p3");
    eval { $S->upload_finish($S->upload($ann, $m2->{upload_id})) }; is $@, "the bytes do not match the sha256 given\n", 'a sha that does not match';
    ok $S->upload($ann, $m2->{upload_id}), 'the upload stays'; is slurp($S->blob_path($S->resolve($ann, 'Work/Reports/big.bin'))), $bytes, 'the file as it was';
    ok $S->upload_cancel($S->upload($ann, $m2->{upload_id})); ok !$S->upload($ann, $m2->{upload_id}), 'cancelled: gone';
    # a finish over a file of the name replaces it and keeps the row; a folder in the way, a bad size or sha are refused at the start
    my $old_blob = $S->blob_path($row);
    my $m3 = $S->upload_start($rep, 'big.bin', 3); $S->upload_part($S->upload($ann, $m3->{upload_id}), 1, "$d/p3"); my $r3 = $S->upload_finish($S->upload($ann, $m3->{upload_id}));
    is $r3->{item_id}, $row->{item_id}, 'the same row'; is slurp($S->blob_path($r3)), 'xyz', 'the new bytes'; ok !-e $old_blob, 'the old blob gone'; ok !-d "$sroot/$bob/tmp", 'a look at an upload of another account made no directory there';
    my $sub = $S->make_folder($rep, 'Sub');
    eval { $S->upload_start($rep, 'Sub', 3) }; is $@, "a folder stands where the file would go\n"; eval { $S->upload_start($rep, 'x', 0) }; is $@, "bad size\n"; eval { $S->upload_start($rep, 'x', 3, sha256 => 'zz') }; is $@, "bad sha256\n"; eval { $S->upload_start($rep, 'a/b', 3) }; is $@, "bad name\n";
    # the purge: one run out, one fresh; the sweep over the root
    my $old = $S->upload_start($rep, 'old.bin', 3, now => time - 90000); my $fresh = $S->upload_start($rep, 'fresh.bin', 3);
    is $S->upload($ann, $old->{upload_id})->{expired}, 1, 'run out';
    is $S->purge_uploads($ann), 1, 'the purge drops the run-out one'; ok !$S->upload($ann, $old->{upload_id}); ok $S->upload($ann, $fresh->{upload_id}), 'the fresh one stays';
    is $S->sweep_uploads(now => time + 90000), 1, 'the sweep over every folder: the fresh one is old by then'; ok !$S->upload($ann, $fresh->{upload_id});
    $S->destroy($S->trash($r3)); $S->destroy($sub);     # tidy, so the counts below stand
}
{   # check_modes: what is loose, and tightened with fix
    chmod 0660, $S->blob_path($q3); chmod 0770, "$sroot/$ann/blobs";
    is_deeply [ $S->check_modes($ann) ], [ 3, 0 ], 'three loose modes (the home made 0770 by the test, as an upgrade finds it), nothing fixed without fix';
    is_deeply [ $S->check_modes($ann, fix => 1) ], [ 3, 3 ], 'fixed'; is_deeply [ $S->check_modes($ann) ], [ 0, 0 ], 'and tight';
    is((stat $S->blob_path($q3))[2] & 0777, 0640); is((stat "$sroot/$ann/blobs")[2] & 0777, 0750);
    chmod 02770, "$sroot/$ann"; $S->check_modes($ann, fix => 1); is((stat "$sroot/$ann")[2] & 07777, 02750, 'the home: tightened, the setgid bit kept');
}
eval { $S->new_file($rep, 'Q3.PDF', ) }; is $@, "exists\n", 'the same name in another case is taken';
my $q3b = $S->new_file($rep, 'Q3.PDF', replace => 1);
is $q3b->{item_id}, $q3->{item_id}, 'replace => 1 keeps the row (its id, its shares)'; isnt $q3b->{blob}, $q3->{blob}, 'with a fresh blob pending';
is $S->item($q3->{item_id})->{blob}, $q3->{blob}, 'the row still points at the old bytes until the commit';
spew_atomic($S->tmp_path($ann, $q3b->{blob}), 'new bytes'); my $q3c = $S->commit_blob($q3b);
is $q3c->{blob}, $q3b->{blob}, 'the new blob'; is $q3c->{size}, 9; ok !-e $S->blob_path_of($ann, $q3->{blob}), "the old blob is unlinked after the commit"; is slurp($S->blob_path($q3c)), 'new bytes';
my $ab = $S->new_file($rep, 'half.txt'); spew_atomic($S->tmp_path($ann, $ab->{blob}), 'x'); $S->abandon_blob($ab);
ok !$S->item($ab->{item_id}) && !-e $S->tmp_path($ann, $ab->{blob}), 'abandoned: the row and the tmp file are gone';
my $keep = $S->new_file($rep, 'q3.pdf', replace => 1); spew_atomic($S->tmp_path($ann, $keep->{blob}), 'x'); $S->abandon_blob($keep);
is $S->item($q3->{item_id})->{blob}, $q3c->{blob}, 'an abandoned replace leaves the file as it was';
eval { $S->new_file($q3c, 'x') }; is $@, "not a folder\n", 'a file is not a folder';
my $readme = put($work, 'README', "hi\n"); is $readme->{kind}, undef, 'a name without an extension has no kind';
my $pic = put($r, 'photo.JPG', 'jpg'); is $pic->{kind}, 'image'; is $pic->{mime_type}, 'image';

# ---- children, order, paging ----------------------------------------------------------------------------------
put($work, 'b.txt', 'b'); put($work, 'A.txt', 'a'); $S->make_folder($work, 'zeta'); $S->make_folder($work, 'Alpha');
is_deeply [ map { $_->{name} } @{ $S->children($work) } ], [qw(Alpha Reports zeta A.txt b.txt README)], 'folders first, then files, each by name regardless of case';
is_deeply [ map { $_->{name} } @{ $S->children($work, kinds => 'folders') } ], [qw(Alpha Reports zeta)], 'kinds => folders'; is_deeply [ map { $_->{name} } @{ $S->children($work, kinds => 'files') } ], [qw(A.txt b.txt README)], 'kinds => files';
is_deeply [ map { $_->{name} } @{ $S->children($work, offset => 1, limit => 2) } ], [qw(Reports zeta)], 'offset and limit'; is $S->count_children($work), 6; is $S->count_children($work, kinds => 'files'), 3;
is_deeply $S->children($ann, trashed => 1), [], 'nothing in the trash yet';

# ---- rename, move ----------------------------------------------------------------------------------------------
my $ren = $S->rename($rep, 'Reports 2026');
is $ren->{name}, 'Reports 2026'; is $ren->{rel}, 'Work/Reports 2026', 'rel follows'; is $S->item($q3->{item_id})->{rel}, 'Work/Reports 2026/q3.pdf', 'and the subtree\'s rel too';
is $dbh->selectrow_array('SELECT haystack FROM drive.items WHERE item_id = ?', undef, $q3->{item_id}), 'work/reports 2026/q3.pdf', 'the haystack with it';
eval { $S->rename($ren, 'alpha') }; is $@, "exists\n", 'a sibling has the name (in another case)';
is $S->rename($ren, 'REPORTS 2026')->{name}, 'REPORTS 2026', 'a case-only rename of the item itself is allowed'; $ren = $S->rename($ren, 'Reports');
eval { $S->rename($r, 'x') }; like $@, qr/root/, 'the root has no name';
my $moved = $S->move($q3c, $work);
is $moved->{parent_id}, $work->{item_id}; is $moved->{rel}, 'Work/q3.pdf', 'moved: rel follows';
my $other = put($ren, 'q3.pdf', 'other'); eval { $S->move($moved, $ren) }; is $@, "exists\n", 'something is in the way';
my $back = $S->move($moved, $ren, overwrite => 1); is $back->{rel}, 'Work/Reports/q3.pdf', 'overwrite => 1';
my $tr = $S->item($other->{item_id}); ok defined $tr->{deleted_at}, 'what was in the way went to the trash'; is $tr->{deleted_from}, $ren->{item_id}, 'remembering where from'; is $tr->{parent_id}, undef, 'detached'; like $tr->{rel}, qr{^\.Trash/\d+/q3\.pdf$}, 'its rel out of the way';
eval { $S->move($work, $ren) }; like $@, qr/into itself/, 'a folder cannot go under itself'; eval { $S->move($work, $work) }; like $@, qr/into itself/;
my $ren2 = $S->move($back, $work, name => 'quarter.pdf'); is $ren2->{rel}, 'Work/quarter.pdf', 'a move may rename on the way'; $S->move($ren2, $ren, name => 'q3.pdf');
eval { $S->move($pic, $S->root_of($bob)) }; is $@, "not the same account\n", 'never to another account';

# ---- trash, restore, destroy ---------------------------------------------------------------------------------
my $alpha = $S->child($work, 'Alpha'); my $deep = put($alpha, 'deep.txt', 'deep');
my $t_alpha = $S->trash($alpha);
ok defined $t_alpha->{deleted_at} && $t_alpha->{deleted_from} == $work->{item_id}, 'a folder in the trash';
is $S->item($deep->{item_id})->{parent_id}, $alpha->{item_id}, 'its child stays attached'; is $S->item($deep->{item_id})->{deleted_at}, undef, 'and carries no mark of its own'; like $S->item($deep->{item_id})->{rel}, qr{^\.Trash/\d+/Alpha/deep\.txt$}, 'its rel hangs under the trashed folder';
is_deeply [ map { $_->{name} } @{ $S->children($ann, trashed => 1) } ], [ 'Alpha', 'q3.pdf' ], 'the trash: newest first';
is_deeply [ map { $_->{name} } @{ $S->children($work, kinds => 'folders') } ], [qw(Reports zeta)], 'out of its folder\'s listing';
is_deeply [ map { $_->{name} } @{ $S->find($ann, 'deep') } ], [], 'find skips what hangs under a trashed folder';
put($work, 'Alpha', 'a file where the folder was');
my $rest = $S->restore($t_alpha); is $rest->{name}, 'Alpha (2)', 'restored beside a file that took its name'; is $rest->{parent_id}, $work->{item_id}, 'back where it came from'; is $S->item($deep->{item_id})->{rel}, 'Work/Alpha (2)/deep.txt', 'the subtree\'s rel back too';
$S->destroy($S->child($work, 'Alpha')); $rest = $S->rename($rest, 'Alpha');
my $t_q3 = $S->item($other->{item_id}); $S->destroy($ren); my $rest2 = $S->restore($t_q3); is $rest2->{parent_id}, $r->{item_id}, 'its folder is gone: restored to the root'; is $rest2->{rel}, 'q3.pdf';
eval { $S->restore($rest2) }; is $@, "not in the trash\n";
my ($nf, $nb) = $S->destroy($rest2); is_deeply [ $nf, $nb ], [ 1, 5 ], 'destroy returns what went'; ok !-e $S->blob_path_of($ann, $other->{blob}), 'the blob is gone'; ok !$S->item($other->{item_id}), 'the row too';
eval { $S->trash($r) }; like $@, qr/root/; eval { $S->destroy($r) }; like $@, qr/root/;
ok !$S->resolve($ann, 'Work/Reports'), 'Reports is gone'; ok !$S->item($q3->{item_id}), 'with its file (by cascade)';

# ---- copy, usage, find -----------------------------------------------------------------------------------------
my $cp = $S->copy($rest, $r, 'Alpha copy'); is $cp->{rel}, 'Alpha copy'; my $cdeep = $S->resolve($ann, 'Alpha copy/deep.txt'); ok $cdeep, 'the subtree is copied'; isnt $cdeep->{blob}, $deep->{blob}, 'a file gets a fresh blob'; is slurp($S->blob_path($cdeep)), 'deep', 'with the same bytes'; is $cdeep->{mtime}, $deep->{mtime}, 'and mtime';
my $cp2 = $S->copy($pic, $work); is $cp2->{rel}, 'Work/photo.JPG', 'a file copied under its own name';
eval { $S->copy($pic, $work) }; is $@, "exists\n";
$S->trash($cp);
my ($bytes, $files) = $S->usage($ann);
is $files, $dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ? AND blob IS NOT NULL', undef, $ann), 'usage counts every file row, the trash included'; is $bytes, $dbh->selectrow_array('SELECT sum(size) FROM drive.items WHERE account_id = ? AND blob IS NOT NULL', undef, $ann);
is_deeply [ map { $_->{rel} } @{ $S->find($ann, 'a.txt') } ], [ 'Work/A.txt' ], 'find by name, any case'; is_deeply [ map { $_->{rel} } @{ $S->find($ann, 'alpha') } ], [ 'Work/Alpha' ], 'folders too; the trashed copy is not offered';
is scalar @{ $S->find($ann, '.', limit => 2) }, 2, 'limit'; is_deeply $S->find($ann, '%'), [], 'a wildcard is a character';
is_deeply $S->find($bob, 'a'), [], 'another account sees nothing';

# ---- locks -----------------------------------------------------------------------------------------------------
my $a_txt = $S->resolve($ann, 'Work/A.txt');
my $l = $S->lock($a_txt, owner => '<href>mailto:ann</href>', timeout => 60);
like $l->{token}, qr/^urn:uuid:[0-9a-f-]{36}$/, 'a lock token'; ok $l->{expires_at} > time + 50 && $l->{expires_at} <= time + 61, 'expires in 60 s';
is_deeply [ map { $_->{token} } @{ $S->locks_on($a_txt) } ], [ $l->{token} ], 'the lock is on the item'; is $S->locks_on($a_txt)->[0]{owner}, '<href>mailto:ann</href>'; is $S->locks_on($a_txt)->[0]{depth}, '0';
eval { $S->lock($a_txt) }; is $@, "locked\n", 'a second lock is refused';
eval { $S->lock($work, depth => 'infinity') }; is $@, "locked\n", 'a deep lock over a locked file is refused';
ok $S->unlock($l->{token}), 'unlock'; ok !$S->unlock($l->{token}), 'once'; is_deeply $S->locks_on($a_txt), [], 'gone';
my $deepl = $S->lock($work, depth => 'infinity'); is $deepl->{timeout}, 600, 'the default timeout';
is_deeply $S->locks_on($a_txt), [], 'a lock on the folder is not on the file...'; is_deeply [ map { [ $_->{token}, $_->{inherited} ] } @{ $S->locks_on($a_txt, inherited => 1) } ], [ [ $deepl->{token}, 1 ] ], '...unless inherited ones are asked for';
eval { $S->lock($a_txt) }; is $@, "locked\n", 'a file under a deep lock cannot be locked';
is $S->lock($pic, timeout => 9999)->{timeout}, 3600, 'an hour at most'; is $S->refresh_lock($deepl->{token}, 120)->{expires_at} <= time + 121, 1, 'refreshed';
ok !$S->refresh_lock('urn:uuid:nope'), 'an unknown token refreshes nothing'; is $S->lock_by_token($deepl->{token})->{item_id}, $work->{item_id}, 'a lock by its token';
$dbh->do("UPDATE drive.locks SET expires_at = now() - interval '1 second' WHERE token = ?", undef, $deepl->{token});
is_deeply $S->locks_on($a_txt, inherited => 1), [], 'an expired lock is ignored'; ok !$S->lock_by_token($deepl->{token}); ok $S->lock($a_txt), 'and no longer in the way (swept)'; is $dbh->selectrow_array('SELECT count(*) FROM drive.locks WHERE token = ?', undef, $deepl->{token}), 0, 'swept away';
$S->trash($a_txt); is $dbh->selectrow_array('SELECT count(*) FROM drive.locks WHERE item_id = ?', undef, $a_txt->{item_id}), 0, 'the trash drops the locks on an item'; $S->restore($a_txt);

# ---- the layout marker ---------------------------------------------------------------------------------------------
is $S->layout_of($ann), 'tree', 'a folder without the marker or the key: the old tree layout (made by make_path above, as an upgrade finds it)'; $S->set_layout($ann, 'blobs-v1'); is $S->layout_of($ann), 'blobs-v1'; is slurp("$sroot/$ann/.hearth-layout"), "blobs-v1\n"; is((stat "$sroot/$ann/.hearth-layout")[2] & 0777, 0640, 'the marker 0640'); $S->set_layout($ann, 'tree'); ok !-e "$sroot/$ann/.hearth-layout", 'tree: no marker';
eval { $S->set_layout($ann, 'nope') }; like $@, qr/unknown layout/;
$S->set_layout($ann, 'blobs-v1');     # which is the truth about ann's folder from here on

# ==== the conversion ==============================================================================================================
require Hearth::Drive::Convert; require Hearth::Drive; require Hearth::Config; require Hearth::CLI; require JSON::PP;
# the old layout, as 0.98 and before left it: names on the disk, the page's trash under .Trash/ with its record, the index's rows
sub seed_tree ($home) {
    make_path("$home/Work/Reports", "$home/Photos", "$home/tmp", "$home/Gone", "$home/.Trash");       # 'tmp': a person's folder with one of the store's names
    spew_atomic("$home/Work/Reports/q3.pdf", 'Q3' x 100); utime 1_600_000_000, 1_600_000_000, "$home/Work/Reports/q3.pdf";
    spew_atomic("$home/Work/notes.txt", "notes\n"); spew_atomic("$home/Work/A.txt", 'A'); spew_atomic("$home/Work/a.txt", 'a');   # a pair differing only by case
    spew_atomic("$home/Photos/" . encode('UTF-8', NFD("Caf\x{e9}.jpg")), 'jpg');                                                   # a decomposed name on the disk (what macOS writes)
    spew_atomic("$home/tmp/scratch.txt", 's'); spew_atomic("$home/top.txt", 'top'); spew_atomic("$home/Gone/g.txt", 'g');
    symlink '/etc/hostname', "$home/Work/link";                                                                                      # never shown, never followed: set aside
    spew_atomic("$home/.Trash/old.pdf", 'old'); rename "$home/Gone", "$home/.Trash/Gone";
    spew_atomic("$home/.Trash/.meta.json", JSON::PP->new->canonical->encode({ 'old.pdf' => { name => 'old.pdf', from => 'Work/Reports', at => time - 100 }, Gone => { name => 'Gone', from => '', at => time - 50 } }));
    return $home;
}
# the 0.84.0 index's rows for a tree: one per file and folder, by rel, no parent (what the conversion matches and keeps)
sub index_tree ($id, $home) {
    File::Find::find({ no_chdir => 1, wanted => sub {
        return if $_ eq $home || -l $_; my $rel = NFC(decode('UTF-8', substr($_, length($home) + 1))); return if $rel =~ /^\./;
        my @st = stat $_; my $name = $rel =~ s{.*/}{}r;
        $dbh->do('INSERT INTO drive.items (account_id, rel, name, is_dir, kind, size, mtime, haystack) VALUES (?, ?, ?, ?, ?, ?, ?, lower(?))', undef, $id, $rel, $name, (-d $_ ? 't' : 'f'), (-d $_ ? undef : Hearth::Drive::Extract::kind_of($name)), (-d $_ ? undef : $st[7]), $st[9], $rel);
    } }, $home);
}
my $carol = $mk->('carol@home.test');
my $home = seed_tree("$sroot/$carol");
my $ix = Hearth::Drive::Index->new(dbh => $dbh); $ix->catalogue;
index_tree($carol, $home);
my ($q3id) = $dbh->selectrow_array("SELECT item_id FROM drive.items WHERE account_id = ? AND rel = 'Work/Reports/q3.pdf'", undef, $carol);
ok $q3id, 'the tree is indexed the old way first';
$dbh->do("UPDATE drive.items SET extractor_version = 1, haystack = 'work/reports/q3.pdf quarterly' WHERE item_id = ?", undef, $q3id);
$dbh->do("INSERT INTO drive.metadata (item_id, account_id, key_id, value_text) SELECT ?, ?, key_id, 'Quarterly Plan' FROM drive.metadata_keys WHERE key_name = 'doc.title'", undef, $q3id, $carol);
my $rows_before = $dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ?', undef, $carol);
my $sh_q3 = $S->create_share($carol, 'Work/Reports/q3.pdf', 'file'); my $sh_gone = $S->create_share($carol, 'Nope/gone.txt', 'file'); my $gr = $S->create_grant($carol, 'Work', 'folder', $bob, 'bob@home.test');
# a picture of the tree: path (NFC characters) => bytes, or 'DIR'; .Trash's record left out, the trash as Trash/
sub snapshot ($dir, %o) {
    my %s;
    File::Find::find({ no_chdir => 1, wanted => sub {
        return if $_ eq $dir;
        my $rel = NFC(decode('UTF-8', substr($_, length($dir) + 1)));
        return if $rel eq '.Trash/.meta.json' || $rel eq '.hearth-layout' || $rel =~ m{^(?:blobs|tmp|lost)(?:/|$)} && $o{store};
        if (-l $_) { $s{$rel} = 'LINK'; return }
        $rel =~ s{^\.Trash}{Trash};
        $s{$rel} = -d $_ ? 'DIR' : slurp($_);
    } }, $dir);
    return \%s;
}
my $orig = snapshot($home);
is $orig->{'Trash/old.pdf'}, 'old', 'the seed: a trashed file'; is $orig->{'Trash/Gone/g.txt'}, 'g', 'and a trashed folder'; is $orig->{'Work/link'}, 'LINK';
# what the tree looks like after the conversion's renames: the case pair's second, the folder with the store's name; the symlink set aside
my %expect = %$orig; delete $expect{'Work/link'}; $expect{'Work/a (2).txt'} = delete $expect{'Work/a.txt'}; $expect{'tmp (2)'} = delete $expect{'tmp'}; $expect{'tmp (2)/scratch.txt'} = delete $expect{'tmp/scratch.txt'};

# the verb, as a module (not root: the work runs in-process, with a connection of its own beside the one holding the lock)
$ENV{HEARTH_DRIVE_ROOT} = $sroot; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
spew_atomic("$d/hearth.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { drive: { enabled: true, trash_days: 30 } }\n");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => Hearth::Config->new(conf_path => "$d/hearth.conf") }, 'Hearth::CLI';
my $m = Hearth::Drive->new(cli => $cli, name => 'drive', config => $cli->{config}, fcfg => { enabled => 1, trash_days => 30 }, runner => sub { (0, '', '') }, connect => sub { $connect->() }, migrate => sub { () });
my $run = sub (@argv) { my $o = ''; open my $fh, '>', \$o; $cli->{out} = $fh; $cli->{err} = $fh; my $rc = eval { $m->run(@argv) }; my $x = $@; close $fh; $cli->{out} = \*STDOUT; $cli->{err} = \*STDERR; return ($rc, $o, $x) };
is_deeply [ map { $_->{name} } grep { $_->{name} =~ /^(?:convert|maintenance|fsck|export)$/ } $m->verbs ], [qw(convert maintenance fsck export)], 'the four verbs';

# ---- dry run: the report, and nothing changed
$cli->{opt}{'dry-run'} = 1;
my ($o, $x); ($rc, $o, $x) = $run->('convert', '--account', 'carol@home.test'); delete $cli->{opt}{'dry-run'};
is $rc, 0, 'convert --dry-run' or diag $x;
like $o, qr/^carol\@home\.test: would convert 5 folders, 9 files \(0\.0 MB\), 2 trash entries, 2 renames, 1 set aside under lost\/$/m, 'the dry run\'s report: folders, files, bytes, trash, renames' or diag $o;
like $o, qr/would rename tmp -> tmp \(2\) \(the name is the store's\)/, 'a folder with the store\'s name is listed'; like $o, qr/would rename Work\/a\.txt -> a \(2\)\.txt \(a name differing only by case/, 'the case pair\'s second is listed';
is_deeply snapshot($home), $orig, 'a dry run changes nothing on the disk'; ok !-e "$home/.hearth-layout" && !-d "$home/blobs", 'no marker, no store';
is $dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ? AND parent_id IS NOT NULL', undef, $carol), 0, 'and nothing in the rows';

# ---- the conversion
($rc, $o, $x) = $run->('convert', '--account', 'carol@home.test');
is $rc, 0, 'convert' or diag "$x\n$o";
like $o, qr/^carol\@home\.test: converted 5 folders, 9 files \(0\.0 MB\), 2 trash entries, 2 renames, 1 set aside under lost\/, 1 link dropped, [\d.]+ s$/m, 'the report' or diag $o;
like $o, qr/maintenance is off/, 'it says when maintenance is off';
is $S->layout_of($carol), 'blobs-v1', 'the marker is written'; ok !-e "$home/Work" && !-e "$home/.Trash" && !-e "$home/Photos", 'no names on the disk any more';
is_deeply snapshot($home, store => 1), {}, 'nothing but the store under the folder';
my @blobs = glob("$home/blobs/*/*"); is scalar @blobs, 9, 'nine blobs'; ok !grep({ m{/[^/]*[^0-9a-f/-][^/]*$} } @blobs), 'named by uuid alone';
my $q3r = $S->resolve($carol, 'Work/Reports/q3.pdf'); ok $q3r, 'the file is a row at its path';
is $q3r->{item_id}, $q3id, 'the index\'s row was kept'; is $q3r->{mtime}, 1_600_000_000, 'with its mtime'; is $q3r->{size}, 200; is slurp($S->blob_path($q3r)), 'Q3' x 100, 'and its bytes under the blob';
is_deeply [ $dbh->selectrow_array('SELECT extractor_version, haystack FROM drive.items WHERE item_id = ?', undef, $q3id) ], [ 1, 'work/reports/q3.pdf quarterly' ], 'the extractor version and the haystack survive';
is $dbh->selectrow_array('SELECT value_text FROM drive.metadata WHERE item_id = ?', undef, $q3id), 'Quarterly Plan', 'the facts survive (no re-extraction)';
is $dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ? AND parent_id IS NULL AND deleted_at IS NULL AND name <> ?', undef, $carol, ''), 0, 'no index-only row is left';
ok $S->resolve($carol, 'Work/A.txt') && $S->resolve($carol, 'Work/a (2).txt'), 'the case pair: A.txt and a (2).txt'; ok !$S->resolve($carol, 'Work/a.txt') || $S->resolve($carol, 'Work/a.txt')->{name} eq 'A.txt', 'a.txt resolves to A.txt now';
is slurp($S->blob_path($S->resolve($carol, 'Work/a (2).txt'))), 'a', 'the renamed one kept its bytes';
my $cafe2 = $S->resolve($carol, "Photos/Caf\x{e9}.jpg"); ok $cafe2, 'the decomposed name is a row in NFC'; is $cafe2->{name}, NFC("Caf\x{e9}.jpg"); ok $S->resolve($carol, NFD("Photos/Caf\x{e9}.jpg")), 'found by the decomposed form too';
ok $S->resolve($carol, 'tmp (2)/scratch.txt'), 'the person\'s tmp folder lives on as tmp (2)';
my $trash = $S->children($carol, trashed => 1); is scalar @$trash, 2, 'two trash entries'; my ($t_old) = grep { $_->{name} eq 'old.pdf' } @$trash; my ($t_gone) = grep { $_->{name} eq 'Gone' } @$trash;
ok $t_old && $t_old->{deleted_from} == $S->resolve($carol, 'Work/Reports')->{item_id}, 'the trashed file remembers its folder'; is slurp($S->blob_path($t_old)), 'old';
ok $t_gone && $t_gone->{is_dir}, 'the trashed folder'; is_deeply [ map { $_->{name} } @{ $S->children($t_gone) } ], ['g.txt'], 'with its child attached'; is $S->path_to($S->children($t_gone)->[0]), 'Gone/g.txt';
is $dbh->selectrow_array('SELECT item_id FROM drive.shares WHERE token = ?', undef, $sh_q3), $q3id, 'the share names its row now'; ok !$S->share($sh_gone), 'the share of a path that is gone was dropped';
is $dbh->selectrow_array('SELECT item_id FROM drive.grants WHERE grant_id = ?', undef, $gr), $S->resolve($carol, 'Work')->{item_id}, 'the grant too';
my @lost = glob("$home/lost/*"); is scalar @lost, 1, 'the symlink was set aside under lost/'; ok -l $lost[0], 'as it was';
is_deeply [ $S->usage($carol) ], [ 200 + 6 + 1 + 1 + 3 + 1 + 3 + 1 + 3, 9 ], 'usage: nine files, the trash included';
is((stat $S->blob_path($q3r))[2] & 0777, 0640, 'a moved file is 0640 now (it was 0660 in the tree)'); is((stat $home)[2] & 07777, 02750, 'the home 2750 (it was 2770)'); is_deeply [ $S->check_modes($carol) ], [ 0, 0 ], 'every mode tight after the conversion';
($rc, $o, $x) = $run->('convert', '--account', 'carol@home.test'); like $o, qr/already in the blobs-v1 layout/, 'a second convert has nothing to do';
# fsck is clean; the sweep walks nothing; the search's hits are kept
($rc, $o, $x) = $run->('fsck', '--account', 'carol@home.test'); is $rc, 0, 'fsck' or diag "$x\n$o"; like $o, qr/^carol\@home\.test: 9 files checked, 0 missing, 0 size mismatches, 0 orphan blobs, 0 stale tmp writes, 0 stray entries, 1 under lost\/ -- ok$/m, 'clean' or diag $o;
($rc, $o, $x) = $run->('index', '--account', 'carol@home.test'); is $rc, 0, 'index on a converted account' or diag $x; like $o, qr/^carol\@home\.test: 11 files and folders in the rows, \d+ read$/m, 'the sweep reads the rows, walks nothing' or diag $o; is $dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ? AND gone_at IS NOT NULL', undef, $carol), 0, 'and marks nothing gone';
is $ix->find($carol, 'q3')->{total}, 1, 'the index finds by the kept haystack'; is $ix->find($carol, 'old')->{total}, 0, 'never the trash'; is scalar @{ $ix->answer($carol, 'q3')->{hits} }, 1, 'the search keeps the hit: the rows are the truth, no name is on the disk to check';
# export: the tree as it was, by names and bytes, the trash under Trash/
($rc, $o, $x) = $run->('export', 'carol@home.test', "$d/export"); is $rc, 0, 'export' or diag "$x\n$o";
like $o, qr/^exported 9 files \(0\.0 MB\) in 5 folders and 2 trash entries from carol\@home\.test \(blobs-v1 layout\) to /m, 'the export\'s report' or diag $o;
is_deeply snapshot("$d/export"), \%expect, 'the exported tree equals the original (minus the symlink, with the two renames)';
is((stat "$d/export/Work/Reports/q3.pdf")[9], 1_600_000_000, 'with the mtimes');
($rc, $o, $x) = $run->('export', 'carol@home.test', "$d/export"); like $x, qr/is not empty/, 'an export needs an empty directory';

# ---- a conversion cut short is finished by the next (dave: the same tree)
my $dave = $mk->('dave@home.test'); my $dhome = seed_tree("$sroot/$dave"); index_tree($dave, $dhome);
$Hearth::Drive::Convert::ABORT_AFTER = 3;
($rc, $o, $x) = $run->('convert', '--account', 'dave@home.test'); is $rc, 1, 'it stopped'; like $o, qr/the conversion stopped: aborted after 3 files .* run it again: it goes on where it stopped/, 'and says to run it again' or diag $o;
$Hearth::Drive::Convert::ABORT_AFTER = undef;
is $S->layout_of($dave), 'tree', 'no marker yet'; ok((grep { -f } glob("$dhome/blobs/*/*")) == 3, 'three blobs so far'); ok -e "$dhome/Work" || -e "$dhome/Photos" || -e "$dhome/top.txt", 'part of the tree is still there';
($rc, $o, $x) = $run->('convert', '--account', 'dave@home.test'); is $rc, 0, 'the second run finishes it' or diag "$x\n$o";
like $o, qr/^dave\@home\.test: converted \d+ folders, (\d+) files/m, 'a report'; my ($moved_now) = $o =~ /converted \d+ folders, (\d+) files/; ok $moved_now < 9 && $moved_now >= 6, "the rest of the files ($moved_now) were moved, not all nine again";
is $S->layout_of($dave), 'blobs-v1'; is scalar(grep { -f } glob("$dhome/blobs/*/*")), 9, 'nine blobs in all'; is $dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ? AND blob IS NOT NULL', undef, $dave), 9, 'nine file rows, each once';
($rc, $o, $x) = $run->('fsck', '--account', 'dave@home.test'); is $rc, 0, 'fsck clean after the resumed run' or diag $o;
system('rm', '-rf', "$d/export"); ($rc, $o, $x) = $run->('export', 'dave@home.test', "$d/export"); is_deeply snapshot("$d/export"), \%expect, 'and the export equals the original again';

# ---- fsck finds and fixes; the purge drops old trash by rows
my $orphan = "$home/blobs/ab/abababab-0000-4000-8000-000000000000"; make_path("$home/blobs/ab"); spew_atomic($orphan, 'orphan');
chmod 0770, "$home/blobs/ab"; chmod 0644, $orphan;    # said outright: make_path and spew follow the umask, and a runner with umask 027 would write the orphan 0640 (not loose)
spew_atomic("$home/tmp/stale", 'x'); utime time - 90000, time - 90000, "$home/tmp/stale"; spew_atomic("$home/tmp/fresh", 'y');
my $top = $S->resolve($carol, 'top.txt'); spew_atomic($S->blob_path($top), 'top and more');
chmod 0660, $S->blob_path($top);
($rc, $o, $x) = $run->('fsck', '--account', 'carol@home.test'); is $rc, 1, 'problems: exit 1'; like $o, qr/9 files checked, 0 missing, 1 size mismatch, 1 orphan blob, 1 stale tmp write, 0 stray entries, 3 loose modes, 1 under lost\/ -- --fix/, 'named by count (the orphan written 0644, its bucket made 0770 and the blob made 0660 are the loose modes)' or diag $o;
($rc, $o, $x) = $run->('fsck', '--fix', '--account', 'carol@home.test'); like $o, qr/2 under lost\/, 5 fixed/, 'fixed: the size, the orphan (to lost/ before the modes were looked at), the stale write, the bucket\'s and the blob\'s modes' or diag $o;
ok !-e $orphan && -e "$home/lost/abababab-0000-4000-8000-000000000000", 'the orphan blob was set aside, never deleted'; ok !-e "$home/tmp/stale" && -e "$home/tmp/fresh", 'the stale write is gone, the fresh one stays'; is $S->item($top->{item_id})->{size}, 12, 'the size set right from the bytes'; is((stat $S->blob_path($top))[2] & 0777, 0640, 'and its mode');
($rc, $o, $x) = $run->('fsck', '--account', 'carol@home.test'); is $rc, 0, 'clean again' or diag $o; unlink "$home/tmp/fresh";
$cli->{opt}{json} = 1; ($rc, $o, $x) = $run->('fsck', '--account', 'carol@home.test'); delete $cli->{opt}{json}; like $o, qr/"orphans" : 0/, 'fsck --json';
$dbh->do("UPDATE drive.items SET deleted_at = now() - interval '40 days' WHERE account_id = ? AND deleted_at IS NOT NULL AND name = 'Gone'", undef, $carol);
my $gone_blob = $S->blob_path($S->children($S->resolve($carol, 'Work') // $t_gone)->[0]) if 0;
my ($g_blob) = map { $S->blob_path($_) } @{ $S->children((grep { $_->{name} eq 'Gone' } @{ $S->children($carol, trashed => 1) })[0]) };
($rc, $o, $x) = $run->('purge'); is $rc, 0, 'purge' or diag $x; like $o, qr/dropped 1 item \(0\.0 MB\) from the trash of 1 account/, 'the old trash entry went' or diag $o;
is scalar @{ $S->children($carol, trashed => 1) }, 1, 'one trash entry left (the young one)'; ok !-e $g_blob, 'the trashed folder\'s file blob is gone too';
# maintenance
($rc, $o, $x) = $run->('maintenance', 'status'); like $o, qr/^drive maintenance is off$/m; ($rc, $o, $x) = $run->('maintenance', 'on'); like $o, qr/^drive maintenance is on: the page and the API answer 503/m, 'on'; ok $S->maintenance_on;
is $dbh->selectrow_array("SELECT value FROM drive.settings WHERE key = 'maintenance'"), 'on', 'a row every node reads'; like join("\n", @{ $m->check->{notes} }), qr/in maintenance/, 'the doctor notes it';
($rc, $o, $x) = $run->('maintenance', 'off'); like $o, qr/^drive maintenance is off$/m; ok !$S->maintenance_on; ($rc, $o, $x) = $run->('maintenance', 'nope'); like $x, qr/^usage: hearth drive maintenance/;
# everyone at once: a converted account is skipped, an empty folder gets its marker, and the summary line
($rc, $o, $x) = $run->('convert'); is $rc, 0, 'convert for every account' or diag "$x\n$o"; like $o, qr/ann\@home\.test: already in the blobs-v1 layout/; like $o, qr/bob\@home\.test: converted 0 folders, 0 files/; like $o, qr/^\d+ accounts?: /m, "the summary"; is $S->layout_of($bob), 'blobs-v1';
($rc, $o, $x) = $run->('convert', '--back'); like $x, qr/unknown option '--back'/, '--back is gone: nothing serves a tree any more (export is the readable path)';
# a lock in the way (erin: a tree folder nobody converted yet)
my $erin = $mk->('erin@home.test'); make_path("$sroot/$erin"); spew_atomic("$sroot/$erin/e.txt", 'e');
{ my $other = $connect->(); $other->begin_work; $other->do("SELECT pg_advisory_xact_lock(hashtext('hearth.drive.convert'))");
  my $m2 = Hearth::Drive->new(cli => $cli, name => 'drive', config => Hearth::Config->new(conf_path => "$d/hearth.conf"), fcfg => { enabled => 1 }, runner => sub { (0, '', '') }, connect => sub { $connect->() }, migrate => sub { () });
  spew_atomic("$d/hearth2.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { drive: { enabled: true }, db: { lock_wait_seconds: 1 } }\n"); $m2->{config} = Hearth::Config->new(conf_path => "$d/hearth2.conf");
  my $o2 = ''; open my $fh, '>', \$o2; local $cli->{out} = $fh; local $cli->{err} = $fh; my $rc2 = eval { $m2->run('convert', '--account', 'erin@home.test') }; my $x2 = $@; close $fh;
  like $x2, qr/waited 5 s: another node's hearth drive convert holds the lock/, 'a second convert waits its deadline and says who holds the lock'; $other->rollback; }
is $S->layout_of($erin), 'tree', 'and did nothing';

# ---- the layout from the database, and a new account's folder born converted ----------------------------------------------
{   my $dora = $mk->('dora@home.test');
    ok !$S->has_home($dora), 'dora has no folder'; is $S->layout_of($dora), 'blobs-v1', 'no folder: born converted, whatever the rest of the suite is in';
    is $S->layout_of($erin), 'tree', 'erin\'s existing tree folder is a tree until hearth drive convert';
    my $root = $S->root_of($dora); ok $root->{item_id}, 'the root row'; ok -d "$sroot/$dora" && -f "$sroot/$dora/.hearth-layout", 'root_of made the folder with the marker';
    is((stat "$sroot/$dora")[2] & 0777, 0750, 'the folder 0750 (the setgid bit comes from the root, not asked for here)');
    is $S->layout_key($dora), 'blobs-v1', 'and the database key'; ok $S->has_root_row($dora); is $S->layout_of($dora), 'blobs-v1';
    unlink "$sroot/$dora/.hearth-layout"; is $S->layout_of($dora), 'blobs-v1', 'the key decides even when the marker cannot be read';
    $S->set_layout($dora, 'tree'); is $S->layout_key($dora), '', 'set_layout tree drops the key'; is $S->layout_of($dora), 'tree', 'a folder without key or marker is a tree';
    $S->set_layout($dora, 'blobs-v1');
    ok !$S->can('suite_layout') && !$S->can('set_suite_layout'), 'no suite-wide layout any more: blobs-v1 is the layout';
}

# ---- import: a directory tree from another system into the rows and blobs (the verb; as the owner) ---------------------------
{
    my $src = "$d/src"; make_path("$src/Photos/2025", "$src/.Trash", "$src/Docs");
    spew_atomic("$src/readme.txt", "hello\n"); spew_atomic("$src/Photos/2025/one.jpg", 'x' x 3000); spew_atomic("$src/Docs/a.txt", 'a'); spew_atomic("$src/.Trash/old.txt", 'old'); spew_atomic("$src/.hidden", 'h');
    utime 1_600_000_000, 1_600_000_000, "$src/readme.txt";
    symlink '/etc/hostname', "$src/Docs/hn"; symlink $sroot, "$src/out";
    my $fay = $mk->('fay@home.test'); $S->set_quota($fay, 1);
    $cli->{opt}{'dry-run'} = 1; ($rc, $o, $x) = $run->('import', 'fay@home.test', $src, '--into', 'Old files'); delete $cli->{opt}{'dry-run'};
    is $rc, 1, 'dry run: exit 1, something would be skipped' or diag $x;
    is $o, "skipped .hidden (not a usable name)\nskipped out (a symlink: not followed)\nskipped .Trash (the page's trash)\nskipped Docs/hn (a symlink: not followed)\nwould copy 3 files (0.0 MB) and 4 folders from $src into fay\@home.test's drive (Old files), 4 skipped\n", 'dry run says what would happen (a folder\'s files first, then its folders, each in name order)' or diag $o;
    ok !$S->has_root_row($fay) && !-d "$sroot/$fay", 'and writes nothing: no rows, no folder';
    ($rc, $o, $x) = $run->('import', 'fay@home.test', $src, '--into', 'Old files'); is $rc, 1, 'imported, exit 1 for the skipped ones' or diag $x;
    like $o, qr/\ncopied 3 files \(0\.0 MB\) and 4 folders from \Q$src\E into fay\@home\.test's drive \(Old files\), 4 skipped\nfay\@home\.test: now using 0\.0 MB of 1 MB in 3 files\n$/, 'the report and the usage against the quota' or diag $o;
    my $rd = $S->resolve($fay, 'Old files/readme.txt'); ok $rd, 'a row'; is slurp($S->blob_path($rd)), "hello\n", 'with its bytes'; is $rd->{mtime}, 1_600_000_000, 'mtime kept'; is((stat $S->blob_path($rd))[2] & 0777, 0640, 'the blob 0640');
    is slurp($S->blob_path($S->resolve($fay, 'Old files/Photos/2025/one.jpg'))), 'x' x 3000, 'with its path'; ok $S->resolve($fay, 'Old files/Docs')->{is_dir}, 'the folders are rows';
    ok !$S->resolve($fay, 'Old files/.hidden') && !$S->resolve($fay, 'Old files/Docs/hn') && !$S->resolve($fay, 'Old files/out') && !$S->resolve($fay, 'Old files/.Trash'), 'nothing hidden, no symlink, no trash';
    is $S->layout_of($fay), 'blobs-v1', 'born converted'; is_deeply [ $S->check_modes($fay) ], [ 0, 0 ], 'tight modes';
    spew_atomic("$src/readme.txt", "changed\n");
    ($rc, $o, $x) = $run->('import', 'fay@home.test', $src, '--into', 'Old files'); is $rc, 1;
    like $o, qr/^left alone readme\.txt \(there already; --replace overwrites\)\n/m, 'a second run leaves what is there'; like $o, qr/copied 0 files \(0\.0 MB\) and 0 folders from .*, 3 left alone, 4 skipped\n/, 'and says so'; is slurp($S->blob_path($S->item($rd->{item_id}))), "hello\n", 'untouched';
    $cli->{opt}{verbose} = 1; ($rc, $o, $x) = $run->('import', 'fay@home.test', $src, '--into', 'Old files', '--replace'); delete $cli->{opt}{verbose};
    like $o, qr/^copied readme\.txt$/m, 'verbose lists the files'; like $o, qr/copied 3 files .*, 4 skipped\n/, '--replace copies over'; my $rd2 = $S->item($rd->{item_id}); is slurp($S->blob_path($rd2)), "changed\n", 'replaced: the same row'; isnt $rd2->{blob}, $rd->{blob}, 'a new blob';
    unlink "$src/Docs/hn", "$src/out", "$src/.hidden"; system('rm', '-rf', "$src/.Trash");
    ($rc, $o, $x) = $run->('import', 'fay@home.test', $src); is $rc, 0, 'nothing skipped: exit 0' or diag $x; like $o, qr/^copied 3 files .* into fay\@home\.test's drive\nfay\@home\.test: now using 0\.0 MB of 1 MB in 6 files\n$/, 'into the top of the drive'; ok $S->resolve($fay, 'readme.txt');
    spew_atomic("$src/Docs/a.txt/x", 'x') if 0;
    $S->set_quota($fay, 0); spew_atomic("$src/big.bin", 'b' x 1100000); $S->set_quota($fay, 1);
    ($rc, $o, $x) = $run->('import', 'fay@home.test', $src, '--into', 'More'); like $o, qr/now using 1\.1 MB of 1 MB in 10 files -- OVER THE QUOTA/, 'over the quota: said, not refused'; unlink "$src/big.bin"; $S->clear_quota($fay);
    ($rc, $o, $x) = $run->('import', 'fay@home.test', $src, '--into', '../x'); like $x, qr/^usage: hearth drive import: --into must name a folder/, 'no climbing out with --into';
    ($rc, $o, $x) = $run->('import', 'fay@home.test', $src, '--into', '.Trash/x'); like $x, qr/^usage: hearth drive import: --into/, 'nor into the trash';
    ($rc, $o, $x) = $run->('import', 'nobody@home.test', $src); like $x, qr/no account nobody/, 'unknown account';
    ($rc, $o, $x) = $run->('import', 'erin@home.test', $src); like $x, qr/erin\@home\.test's folder is still in the old tree layout: sudo hearth drive convert --account erin\@home\.test first/, 'a tree folder takes nothing until it is converted';
    ($rc, $o, $x) = $run->('import', 'fay@home.test', "$d/nope"); like $x, qr/is not a directory/, 'the source must be a directory';
    ($rc, $o, $x) = $run->('import', 'fay@home.test'); like $x, qr/^usage: hearth drive import <email> <dir>/, 'usage';
    # a file where a folder would go, and the other way round
    spew_atomic("$src/Docs/a.txt", 'a'); make_path("$src/readme.txt.d"); rename "$src/readme.txt.d", "$src/clash" ; spew_atomic("$src/clash/inside.txt", 'i');
    { my $r = $S->resolve($fay, 'readme.txt'); $S->rename($r, 'clash') }
    ($rc, $o, $x) = $run->('import', 'fay@home.test', $src); like $o, qr/^skipped clash \(a file stands where the folder would go\)$/m, 'a file where a folder would go: skipped, with what is under it' or diag $o;
}

# ---- encryption at rest over the store: keys, writes, reads, plain and encrypted side by side, the migration, fsck --verify, the doctor --
{
    my $sec = "$d/secrets"; make_path($sec); chmod 0700, $sec;
    local $ENV{HEARTH_SECRETS_DIR} = $sec;
    require Hearth::Drive::Crypt;
    my $suite = Hearth::Drive::Crypt::random_key();
    spew_atomic("$sec/drive.key", Hearth::Drive::Crypt::key_to_text($suite) . "\n", 0600);
    my $E = Hearth::Drive::Store->new(dbh => $dbh, root => $sroot, encrypt => 1);        # the key from the file
    my $P = Hearth::Drive::Store->new(dbh => $dbh, root => $sroot);                      # a plain writer on the same rows (encryption off)
    my $gina = $mk->('gina@home.test');
    my $groot = $E->root_of($gina);
    ok $E->encrypted_flag($gina), 'a new account with encryption on is born encrypted (encrypted:<id>)'; ok !$E->encrypted_flag($ann), 'an older one is not';
    my $plain = join '', map { chr(($_ * 13 + 1) % 256) } 0 .. 204799;
    my $new = $E->new_file($groot, 'big.bin'); my $w = $E->blob_writer($new); $w->write(substr($plain, 0, 100000)); $w->write(substr($plain, 100000));
    my $big = $E->commit_blob($new);
    is $big->{size}, 204800, 'the row keeps the plaintext\'s size';
    my $bp = $E->blob_path($big); is -s $bp, Hearth::Drive::Crypt::stored_size(204800), 'the blob is header + chunks + tags';
    is substr(slurp($bp), 0, 11), 'HEARTHBLOB1', 'the blob begins with the magic'; ok slurp($bp) ne $plain && index(slurp($bp), substr($plain, 5000, 100)) < 0, 'and is not the plaintext';
    is((stat $bp)[2] & 0777, 0640, 'the blob 0640');
    my ($kid) = $dbh->selectrow_array('SELECT key_id FROM drive.keys WHERE account_id = ?', undef, $gina); ok $kid, 'the account\'s key: a row of drive.keys';
    is unpack('N', substr(slurp($bp), 11, 4)), $kid, 'its id in the header';
    my $wrapped = ($dbh->selectrow_array('SELECT wrapped FROM drive.keys WHERE account_id = ?', undef, $gina))[0]; is length $wrapped, 60, 'kept wrapped (60 bytes), never plain';
    ok $E->blob_encrypted($big), 'blob_encrypted says so';
    my $rd = $E->open_blob($big); ok $rd->encrypted; is $rd->size, 204800; is $rd->read(1 << 20), $plain, 'read back through the store';
    $rd->seek_to(70000); is $rd->read(70001), substr($plain, 70000, 70001), 'a range across a chunk boundary'; $rd->close;
    # the same account written plain (encryption turned off): both kinds side by side, each read right
    my $pn = $P->new_file($groot, 'plain.txt'); spew_atomic($P->tmp_path($gina, $pn->{blob}), 'just text'); my $pr = $P->commit_blob($pn);
    is slurp($P->blob_path($pr)), 'just text', 'a plain write stays plain'; ok !$E->blob_encrypted($pr), 'and is told apart';
    is $E->open_blob($pr)->read(100), 'just text', 'read by the encrypting store too'; is $P->open_blob($big)->read(5), substr($plain, 0, 5), 'and the encrypted one by a store that does not encrypt (the key is all it needs)';
    # a caller that wrote plain bytes at tmp_path: the commit encrypts them in one pass
    my $cn = $E->new_file($groot, 'late.txt'); spew_atomic($E->tmp_path($gina, $cn->{blob}), 'late bytes'); utime 1_500_000_000, 1_500_000_000, $E->tmp_path($gina, $cn->{blob});
    my $late = $E->commit_blob($cn); is $late->{size}, 10, 'the plaintext size'; ok $E->blob_encrypted($late), 'encrypted at the commit'; is $late->{mtime}, 1_500_000_000, 'the mtime kept'; ok !-e $E->tmp_path($gina, $cn->{blob}) . '.enc', 'nothing left in tmp/';
    # copy, the upload in parts, with_plain_file
    my $cp = $E->copy($big, $groot, 'copy.bin'); ok $E->blob_encrypted($cp), 'a copy is encrypted'; isnt $cp->{blob}, $big->{blob}; is $E->open_blob($cp)->read(1 << 20), $plain, 'with the same bytes';
    my $m0 = $E->upload_start($groot, 'parts.bin', 204800, part_size => 1048576); $m0->{part_size} = 100000; $m0->{parts} = 3; Hearth::Drive::Store::_write_manifest($m0->{dir}, { map { $_ => $m0->{$_} } grep { !/^(?:dir|expired)$/ } keys %$m0 });
    spew_atomic("$d/p$_", substr($plain, ($_ - 1) * 100000, 100000)) for 1 .. 3; $E->upload_part($E->upload($gina, $m0->{upload_id}), $_, "$d/p$_") for 1 .. 3;
    my $fin = $E->upload_finish($E->upload($gina, $m0->{upload_id})); ok $E->blob_encrypted($fin), 'the upload in parts: encrypted as it is put together';
    is $fin->{sha256}, Digest::SHA::sha256_hex($plain), 'its sha256 is the plaintext\'s'; is $E->open_blob($fin)->read(1 << 20), $plain;
    my $seen; my $got = $E->with_plain_file($big, sub ($path) { $seen = $path; return slurp($path) });
    is $got, $plain, 'with_plain_file hands a decrypted copy'; like $seen, qr{/$gina/tmp/[0-9a-f-]+\.plain-\d+$}, 'under the account\'s tmp/'; ok !-e $seen, 'gone after';
    ok !eval { $E->with_plain_file($big, sub ($path) { die "boom\n" }); 1 }, 'a reader that dies'; ok !-e $seen, 'still gone';
    is $E->with_plain_file($pr, sub ($path) { $path }), $P->blob_path($pr), 'a plain blob is read where it lies';
    # the wrong suite key, a tampered blob: an error naming the blob
    my $W = Hearth::Drive::Store->new(dbh => $dbh, root => $sroot, key => Hearth::Drive::Crypt::random_key());
    ok !eval { $W->open_blob($big); 1 }, 'another suite key opens nothing'; like $@, qr/^the file \Q$big->{blob}\E cannot be read: the key of account $gina does not open with this suite's drive key/;
    { my $bytes = slurp($bp); substr($bytes, 23 + 65552 + 100, 1) ^.= "\x80"; spew_atomic($bp, $bytes) }
    my $tr = $E->open_blob($big); is $tr->read(10), substr($plain, 0, 10), 'chunk 0 is fine';
    $tr->seek_to(65536); ok !eval { $tr->read(10); 1 }, 'a flipped byte in chunk 1'; like $@, qr/^the file \Q$big->{blob}\E cannot be read: chunk 1 fails its check/, 'is an error naming the blob, never a wrong byte';
    # ---- the verbs: hearth drive encrypt [--back], fsck --verify, status, the doctor
    spew_atomic("$d/hearth-enc.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { drive: { enabled: true, encrypt: true } }\n");
    my $ecli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => Hearth::Config->new(conf_path => "$d/hearth-enc.conf") }, 'Hearth::CLI';
    my $me = Hearth::Drive->new(cli => $ecli, name => 'drive', config => $ecli->{config}, fcfg => { enabled => 1, encrypt => 1 }, runner => sub { (0, '', '') }, connect => sub { $connect->() }, migrate => sub { () });
    my $erun = sub (@argv) { my $o = ''; open my $fh, '>', \$o; $ecli->{out} = $fh; $ecli->{err} = $fh; my $rc = eval { $me->run(@argv) }; my $x = $@; close $fh; $ecli->{out} = \*STDOUT; $ecli->{err} = \*STDERR; return ($rc, $o, $x) };
    # hank: files written plain before the switch
    my $hank = $mk->('hank@home.test'); my $hroot = $P->root_of($hank); my %hb;
    for my $i (1 .. 5) { my $r = $P->new_file($hroot, "f$i.txt"); spew_atomic($P->tmp_path($hank, $r->{blob}), "file $i " x ($i * 3000)); $hb{$i} = $P->commit_blob($r) }
    $dbh->do("UPDATE drive.items SET sha256 = decode(?, 'hex') WHERE item_id = ?", undef, Digest::SHA::sha256_hex("file 1 " x 3000), $hb{1}{item_id});
    my ($rc2, $o2, $x2) = $erun->('encrypt', '--account', 'hank@home.test'); like $x2, qr/^hearth drive encrypt runs under maintenance only/, 'refused outside maintenance';
    $ecli->{opt}{'dry-run'} = 1; ($rc2, $o2, $x2) = $erun->('encrypt', '--account', 'hank@home.test'); delete $ecli->{opt}{'dry-run'};
    is $rc2, 0, 'a dry run needs no maintenance' or diag $x2; like $o2, qr/^hank\@home\.test: would have encrypted 5 files \(0\.\d MB\), 0 encrypted already$/m or diag $o2; ok !$P->blob_encrypted($hb{1}), 'and changes nothing';
    $S->set_maintenance(1);
    { local $Hearth::Drive::Convert::ABORT_AFTER = 2; ($rc2, $o2, $x2) = $erun->('encrypt', '--account', 'hank@home.test') }
    is $rc2, 1, 'a run cut short (killed half way)' or diag $o2; like $o2, qr/hank\@home\.test: stopped: stopped after 2 files \(a test\) -- run it again: it goes on where it stopped/;
    is scalar(grep { $P->blob_encrypted($_) } values %hb), 2, 'two blobs encrypted, three still plain'; ok !$E->encrypted_flag($hank), 'not flagged yet';
    is $P->open_blob($hb{$_})->read(20), substr("file $_ " x 3, 0, 20), "f$_ reads right half way, encrypted or not" for 1 .. 5;
    ($rc2, $o2, $x2) = $erun->('encrypt', '--account', 'hank@home.test'); is $rc2, 0, 'run again' or diag "$x2 $o2";
    like $o2, qr/^hank\@home\.test: encrypted 3 files \(0\.\d MB\), 2 encrypted already, [\d.]+ s$/m, 'it goes on where it stopped' or diag $o2; like $o2, qr/next: sudo hearth drive fsck --verify/;
    is scalar(grep { $P->blob_encrypted($_) } values %hb), 5, 'all five encrypted'; ok $E->encrypted_flag($hank), 'and the account flagged';
    is $P->open_blob($hb{$_})->read(1 << 20), "file $_ " x ($_ * 3000), "f$_ whole" for 1 .. 5;
    is((stat $P->blob_path($hb{3}))[2] & 0777, 0640, 'the mode kept'); is((stat $P->blob_path($hb{3}))[9], $hb{3}{mtime}, 'the mtime kept');
    ($rc2, $o2, $x2) = $erun->('fsck', '--verify', '--account', 'hank@home.test'); is $rc2, 0, 'fsck --verify' or diag "$x2 $o2";
    like $o2, qr/^  5 encrypted, 0 plain; --verify: 5 read back whole$/m, 'every byte read back, the sha256 compared where kept' or diag $o2;
    { my $bytes = slurp($P->blob_path($hb{2})); substr($bytes, 40, 1) ^.= "\x01"; spew_atomic($P->blob_path($hb{2}), $bytes) }
    my $b2 = $hb{2}{blob};
    ($rc2, $o2, $x2) = $erun->('fsck', '--verify', '--account', 'hank@home.test'); is $rc2, 1, 'a damaged blob fails the check';
    like $o2, qr/1 UNREADABLE \(\Q$b2\E\)/, 'named by its uuid' or diag $o2;
    ($rc2, $o2, $x2) = $erun->('fsck', '--account', 'hank@home.test'); like $o2, qr/^  5 encrypted, 0 plain$/m, 'without --verify only the header and the size are looked at';
    ($rc2, $o2, $x2) = $erun->('encrypt', '--back', '--account', 'hank@home.test'); is $rc2, 1, '--back with one unreadable blob: exit 1';
    like $o2, qr/decrypted 4 files .*, 1 COULD NOT BE READ \(\Q$b2\E\)/, 'the others decrypted, the bad one named' or diag $o2;
    ok $E->encrypted_flag($hank), 'not unflagged while one failed';
    $E->destroy($hb{2});
    ($rc2, $o2, $x2) = $erun->('encrypt', '--back', '--account', 'hank@home.test'); is $rc2, 0 or diag $o2; ok !$E->encrypted_flag($hank), '--back unflags the account';
    is slurp($P->blob_path($hb{$_})), "file $_ " x ($_ * 3000), "f$_ plain again on the disk" for 1, 3, 4, 5;
    ($rc2, $o2, $x2) = $erun->('encrypt', '--account', 'hank@home.test'); is $rc2, 0; ok $P->blob_encrypted($hb{4}), 'and forth again';
    { my $other = $connect->(); $other->do("SELECT pg_advisory_lock(hashtext('hearth.drive.encrypt.account'), ?::int)", undef, $hank);
      spew_atomic("$d/hearth-enc.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { drive: { enabled: true, encrypt: true }, db: { lock_wait_seconds: 1 } }\n"); $me->{config} = Hearth::Config->new(conf_path => "$d/hearth-enc.conf");
      ($rc2, $o2, $x2) = $erun->('encrypt', '--account', 'hank@home.test'); is $rc2, 1, 'another run holds the account: this one waits, then stops';
      like $o2, qr/hank\@home\.test: stopped: another hearth drive encrypt is turning this account's files over \(waited 5 s\): let it finish/, 'and says why' or diag $o2;
      $other->disconnect; ($rc2, $o2, $x2) = $erun->('encrypt', '--account', 'hank@home.test'); is $rc2, 0, 'free again: it runs' or diag $o2 }
    ($rc2, $o2, $x2) = $erun->('status'); like $o2, qr/^  encryption: on \(new files are written encrypted\); \d+ accounts? encrypted, \d+ with a key/m, 'hearth drive status counts them' or diag $o2;
    $S->set_maintenance(0);
    { my $off = Hearth::Drive->new(cli => $ecli, name => 'drive', config => $ecli->{config}, fcfg => { enabled => 1 }, runner => sub { (0, '', '') }, connect => sub { $connect->() }, migrate => sub { () });
      my $o3 = ''; open my $fh, '>', \$o3; local $ecli->{out} = $fh; local $ecli->{err} = $fh; eval { $off->run('encrypt') }; like $@, qr/^features\.drive\.encrypt is off: turn it on first/, 'encrypt refuses while the feature is off' }
    # the doctor: the key missing, loose, wrong
    my @p = @{ $me->key_problems }; like "@p", qr/the drive key \Q$sec\E\/drive\.key is mode 0600/, 'a key not 0640 root:hearth-drive is a problem';
    rename "$sec/drive.key", "$sec/drive.key.away"; delete $me->{suite_key};
    @p = @{ $me->key_problems }; is scalar @p, 1; like $p[0], qr/^features\.drive\.encrypt is on but the drive key \Q$sec\E\/drive\.key is missing: the encrypted files cannot be read .* hearth export on a drive node \| sudo hearth import here, or restore \/etc\/hearth from the backup/, 'the key moved away: a problem that says what it means';
    like join("\n", @{ $me->check->{problems} }), qr/drive key .* is missing/, 'in the doctor\'s problems';
    { my $off = Hearth::Drive->new(cli => $ecli, name => 'drive', config => $ecli->{config}, fcfg => { enabled => 1 }, connect => sub { $connect->() }, migrate => sub { () });
      like join("\n", @{ $off->key_problems }), qr/^\d+ accounts have encrypted files but the drive key/, 'with the feature off but keys in the database: still a problem' }
    spew_atomic("$sec/drive.key", Hearth::Drive::Crypt::key_to_text(Hearth::Drive::Crypt::random_key()) . "\n", 0640);
    like join("\n", @{ $me->key_problems }), qr/is not the one the suite's account keys were made with/, 'a different key: a problem';
    rename "$sec/drive.key.away", "$sec/drive.key";
    unlike join("\n", @{ $me->key_problems }), qr/missing|not the one/, 'the key back: only the mode is left to say (a test cannot chown to root)';
    # the apply's part: the key made when none is anywhere, never when the database holds account keys
    { local $ENV{HEARTH_SECRETS_DIR} = "$d/sec2"; make_path("$d/sec2");
      my @c = Hearth::Drive::ensure_key($me, 1, sub { 3 }); like "@c", qr/MISSING, while 3 account keys were made with the suite's drive key: not making a new one/, 'account keys in the database: no new key'; ok !-e "$d/sec2/drive.key";
      @c = Hearth::Drive::ensure_key($me, 0, sub { 0 }); is_deeply \@c, [], 'encryption off: no key made';
      @c = Hearth::Drive::ensure_key($me, 1, sub { 0 }); like "@c", qr/^made the drive key \(\Q$d\E\/sec2\/drive\.key; hearth export carries it/, 'a new suite: the key made'; like slurp("$d/sec2/drive.key"), qr/^[0-9a-f]{64}\n$/, '64 hexadecimal characters';
      is((stat "$d/sec2/drive.key")[2] & 0777, defined getgrnam('hearth-drive') ? 0640 : 0600, 'written 0600, made 0640 (root:hearth-drive) where the group exists');
      @c = Hearth::Drive::ensure_key($me, 1, sub { 0 }); unlike "@c", qr/made/, 'made once' }
}

done_testing;
