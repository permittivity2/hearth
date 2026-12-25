# The drive's tree in the database (schema drive 007, Hearth::Drive::Store's tree half, Hearth::Drive::Convert and the
# verbs convert | maintenance | fsck | export) on a throwaway PostgreSQL cluster made for the test (skipped where none
# is installed): the row model, make/child/children/resolve/path_to, names unique without regard to case and in NFC,
# rename, move (with overwrite), trash/restore/destroy, copy, blobs written through tmp and committed, usage and find,
# locks (depth, inherited, expiry, unlock), the conversion of a seeded tree (dry-run changes nothing; the index's rows
# and their facts survive; fsck is clean; export equals the original tree; --back restores it exactly; a run cut short
# is finished by the next), and the daemon's maintenance answer (503, Retry-After).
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
is_deeply [ map { sprintf '%03d_%s', $_->{version}, $_->{name} } @done ], [qw(001_quotas 002_shares 003_usage 004_grants 005_index 006_settings 007_items_tree)], 'the drive schema migrates to 007';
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
is_deeply [ sort keys %$r ], [ sort qw(item_id account_id parent_id name is_dir blob size mtime kind mime_type deleted_at deleted_from created_at rel) ], 'the row\'s keys';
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
is $S->layout_of($ann), 'tree', 'no marker: the tree layout'; $S->set_layout($ann, 'blobs-v1'); is $S->layout_of($ann), 'blobs-v1'; is slurp("$sroot/$ann/.hearth-layout"), "blobs-v1\n"; $S->set_layout($ann, 'tree'); ok !-e "$sroot/$ann/.hearth-layout", 'tree: no marker';
eval { $S->set_layout($ann, 'nope') }; like $@, qr/unknown layout/;

done_testing;
