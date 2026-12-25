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
is_deeply [ sort keys %$r ], [ sort qw(item_id account_id parent_id name is_dir blob size mtime kind mime_type mime_subtype deleted_at deleted_from created_at rel) ], 'the row\'s keys';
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
$S->set_layout($ann, 'blobs-v1');     # which is the truth about ann's folder from here on

# ==== the conversion ==============================================================================================================
require Hearth::Drive::Convert; require Hearth::Drive::Trash; require Hearth::Drive::Find; require Hearth::Drive; require Hearth::Config; require Hearth::CLI;
my $carol = $mk->('carol@home.test');
my $home = "$sroot/$carol";
make_path("$home/Work/Reports", "$home/Photos", "$home/tmp", "$home/Gone");       # 'tmp': a person's folder with one of the store's names
spew_atomic("$home/Work/Reports/q3.pdf", 'Q3' x 100); utime 1_600_000_000, 1_600_000_000, "$home/Work/Reports/q3.pdf";
spew_atomic("$home/Work/notes.txt", "notes\n"); spew_atomic("$home/Work/A.txt", 'A'); spew_atomic("$home/Work/a.txt", 'a');   # a pair differing only by case
spew_atomic("$home/Photos/" . encode('UTF-8', NFD("Caf\x{e9}.jpg")), 'jpg');                                                   # a decomposed name on the disk (what macOS writes)
spew_atomic("$home/tmp/scratch.txt", 's'); spew_atomic("$home/top.txt", 'top'); spew_atomic("$home/Gone/g.txt", 'g'); spew_atomic("$home/Work/Reports/old.pdf", 'old');
symlink '/etc/hostname', "$home/Work/link";                                                                                      # never shown, never followed: set aside
my $T = Hearth::Drive::Trash->new(home => $home); $T->add('Work/Reports/old.pdf'); $T->add('Gone');
# the index knows the tree (0.84.0), with a fact and a haystack the conversion must keep
my $ix = Hearth::Drive::Index->new(dbh => $dbh); $ix->catalogue;
ok $ix->sweep($carol, $home, extract => 0)->{ok}, 'the tree is indexed the old way first';
my ($q3id) = $dbh->selectrow_array("SELECT item_id FROM drive.items WHERE account_id = ? AND rel = 'Work/Reports/q3.pdf'", undef, $carol);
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
is_deeply [ $S->usage($carol) ], [ 200 + 6 + 1 + 1 + 3 + 1 + 3 + 1 + 3, 9 ], 'usage: nine files, the trash included'; is $S->usage_for($carol)->{files}, 9, 'the running total was written';
($rc, $o, $x) = $run->('convert', '--account', 'carol@home.test'); like $o, qr/already in the blobs-v1 layout/, 'a second convert has nothing to do';
# fsck is clean; the sweep walks nothing; the search's hits are kept
($rc, $o, $x) = $run->('fsck', '--account', 'carol@home.test'); is $rc, 0, 'fsck' or diag "$x\n$o"; like $o, qr/^carol\@home\.test: 9 files checked, 0 missing, 0 size mismatches, 0 orphan blobs, 0 stale tmp writes, 0 stray entries, 1 under lost\/ -- ok$/m, 'clean' or diag $o;
($rc, $o, $x) = $run->('index', '--account', 'carol@home.test'); is $rc, 0, 'index on a converted account' or diag $x; like $o, qr/in the rows \(blobs-v1: nothing to walk\)/, 'the sweep does not walk'; is $dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ? AND gone_at IS NOT NULL', undef, $carol), 0, 'and marks nothing gone';
is $ix->find($carol, 'q3')->{total}, 1, 'the index finds by the kept haystack'; is $ix->find($carol, 'old')->{total}, 0, 'never the trash'; is scalar @{ Hearth::Drive::Find::from_index($ix, $carol, $home, 'q3')->{hits} }, 1, 'the search keeps the hit: the rows are the truth, no name is on the disk to check';
# export: the tree as it was, by names and bytes, the trash under Trash/
($rc, $o, $x) = $run->('export', 'carol@home.test', "$d/export"); is $rc, 0, 'export' or diag "$x\n$o";
like $o, qr/^exported 9 files \(0\.0 MB\) in 5 folders and 2 trash entries from carol\@home\.test \(blobs-v1 layout\) to /m, 'the export\'s report' or diag $o;
is_deeply snapshot("$d/export"), \%expect, 'the exported tree equals the original (minus the symlink, with the two renames)';
is((stat "$d/export/Work/Reports/q3.pdf")[9], 1_600_000_000, 'with the mtimes');
($rc, $o, $x) = $run->('export', 'carol@home.test', "$d/export"); like $x, qr/is not empty/, 'an export needs an empty directory';

# ---- --back: the tree restored exactly
($rc, $o, $x) = $run->('convert', '--back', '--account', 'carol@home.test'); is $rc, 0, 'convert --back' or diag "$x\n$o";
like $o, qr/^carol\@home\.test: moved back 5 folders, 9 files \(0\.0 MB\), 2 trash entries, [\d.]+ s$/m, 'the report' or diag $o;
is $S->layout_of($carol), 'tree', 'the marker is gone'; ok !-d "$home/blobs" && !-d "$home/tmp", 'the store\'s directories are gone'; ok -d "$home/lost", 'lost/ stays while it holds something';
my $after = snapshot($home); delete @$after{ grep { m{^lost(?:/|$)} } keys %$after };      # lost/ (the set-aside symlink) stays, marked as the store's
is_deeply $after, \%expect, 'the tree is back: every name and every byte';
is((stat "$home/Work/Reports/q3.pdf")[9], 1_600_000_000, 'mtimes kept (a rename keeps them)');
my $T2 = Hearth::Drive::Trash->new(home => $home); my %tr = map { $_->{name} => $_ } @{ $T2->list };
is $tr{'old.pdf'}{from}, 'Work/Reports', 'the trash\'s record says where old.pdf came from'; is $tr{'Gone'}{from}, '', 'the folder came from the top'; ok $tr{'old.pdf'}{at} > time - 60, 'and when';
is $dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ? AND (parent_id IS NOT NULL OR deleted_at IS NOT NULL OR blob IS NOT NULL)', undef, $carol), 0, 'the rows are the index\'s again: no parent, no blob, no trash';
is $dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ? AND name = ?', undef, $carol, ''), 0, 'the root row is gone';
is_deeply [ $dbh->selectrow_array('SELECT extractor_version, haystack FROM drive.items WHERE item_id = ?', undef, $q3id) ], [ 1, 'work/reports/q3.pdf quarterly' ], 'the index\'s row and its facts are still there';
is $dbh->selectrow_array('SELECT item_id FROM drive.shares WHERE token = ?', undef, $sh_q3), undef, 'a share names a path again';
my $sw2 = $ix->sweep($carol, $home, extract => 0); is_deeply [ @$sw2{qw(new gone)} ], [ 1, 0 ], 'the old sweep finds the tree as its rows say (the one new thing: the lost/ folder)' or diag explain $sw2;
($rc, $o, $x) = $run->('fsck', '--account', 'carol@home.test'); like $o, qr/the tree layout, nothing to check/, 'fsck on a tree account';

# ---- a conversion cut short is finished by the next
$Hearth::Drive::Convert::ABORT_AFTER = 3;
($rc, $o, $x) = $run->('convert', '--account', 'carol@home.test'); is $rc, 1, 'it stopped'; like $o, qr/the conversion stopped: aborted after 3 files .* run it again: it goes on where it stopped/, 'and says to run it again' or diag $o;
$Hearth::Drive::Convert::ABORT_AFTER = undef;
is $S->layout_of($carol), 'tree', 'no marker yet'; ok((grep { -f } glob("$home/blobs/*/*")) == 3, 'three blobs so far'); ok -e "$home/Work" || -e "$home/Photos" || -e "$home/top.txt", 'part of the tree is still there';
($rc, $o, $x) = $run->('convert', '--account', 'carol@home.test'); is $rc, 0, 'the second run finishes it' or diag "$x\n$o";
like $o, qr/^carol\@home\.test: converted \d+ folders, (\d+) files/m, 'a report'; my ($moved_now) = $o =~ /converted \d+ folders, (\d+) files/; ok $moved_now < 9 && $moved_now >= 6, "the rest of the files ($moved_now) were moved, not all nine again";
is $S->layout_of($carol), 'blobs-v1'; is scalar(grep { -f } glob("$home/blobs/*/*")), 9, 'nine blobs in all'; is $dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ? AND blob IS NOT NULL', undef, $carol), 9, 'nine file rows, each once';
($rc, $o, $x) = $run->('fsck', '--account', 'carol@home.test'); is $rc, 0, 'fsck clean after the resumed run' or diag $o;
system('rm', '-rf', "$d/export"); ($rc, $o, $x) = $run->('export', 'carol@home.test', "$d/export"); is_deeply snapshot("$d/export"), \%expect, 'and the export equals the original again';

# ---- fsck finds and fixes; the purge drops old trash by rows
my $orphan = "$home/blobs/ab/abababab-0000-4000-8000-000000000000"; make_path("$home/blobs/ab"); spew_atomic($orphan, 'orphan');
spew_atomic("$home/tmp/stale", 'x'); utime time - 90000, time - 90000, "$home/tmp/stale"; spew_atomic("$home/tmp/fresh", 'y');
my $top = $S->resolve($carol, 'top.txt'); spew_atomic($S->blob_path($top), 'top and more');
($rc, $o, $x) = $run->('fsck', '--account', 'carol@home.test'); is $rc, 1, 'problems: exit 1'; like $o, qr/9 files checked, 0 missing, 1 size mismatch, 1 orphan blob, 1 stale tmp write, 0 stray entries, 1 under lost\/ -- --fix/, 'named by count' or diag $o;
($rc, $o, $x) = $run->('fsck', '--fix', '--account', 'carol@home.test'); like $o, qr/3 fixed/, 'fixed' or diag $o;
ok !-e $orphan && -e "$home/lost/abababab-0000-4000-8000-000000000000", 'the orphan blob was set aside, never deleted'; ok !-e "$home/tmp/stale" && -e "$home/tmp/fresh", 'the stale write is gone, the fresh one stays'; is $S->item($top->{item_id})->{size}, 12, 'the size set right from the bytes';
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
($rc, $o, $x) = $run->('convert', '--back'); is $rc, 0, '--back for every account' or diag "$x\n$o"; is $S->layout_of($carol), 'tree'; is $S->layout_of($bob), 'tree';
# a lock in the way
{ my $other = $connect->(); $other->begin_work; $other->do("SELECT pg_advisory_xact_lock(hashtext('hearth.drive.convert'))");
  my $m2 = Hearth::Drive->new(cli => $cli, name => 'drive', config => Hearth::Config->new(conf_path => "$d/hearth.conf"), fcfg => { enabled => 1 }, runner => sub { (0, '', '') }, connect => sub { $connect->() }, migrate => sub { () });
  spew_atomic("$d/hearth2.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { drive: { enabled: true }, db: { lock_wait_seconds: 1 } }\n"); $m2->{config} = Hearth::Config->new(conf_path => "$d/hearth2.conf");
  my $o2 = ''; open my $fh, '>', \$o2; local $cli->{out} = $fh; local $cli->{err} = $fh; my $rc2 = eval { $m2->run('convert', '--account', 'bob@home.test') }; my $x2 = $@; close $fh;
  like $x2, qr/waited 5 s: another node's hearth drive convert holds the lock/, 'a second convert waits its deadline and says who holds the lock'; $other->rollback; }
is $S->layout_of($bob), 'tree', 'and did nothing';

# ---- the layout from the database, and a new account's folder born in the suite's layout -------------------------------
{   my $dora = $mk->('dora@home.test');
    is $S->suite_layout, 'tree', 'after the --back for everyone the suite\'s layout is tree again';
    ok !$S->has_home($dora), 'dora has no folder'; is $S->layout_of($dora), 'tree', 'no folder, suite tree: tree';
    $S->set_suite_layout('blobs-v1'); is $S->suite_layout, 'blobs-v1'; is $S->layout_of($dora), 'blobs-v1', 'no folder, suite blobs-v1: born converted';
    is $S->layout_of($bob), 'tree', 'bob\'s existing tree folder stays a tree whatever the suite says';
    my $root = $S->root_of($dora); ok $root->{item_id}, 'the root row'; ok -d "$sroot/$dora" && -f "$sroot/$dora/.hearth-layout", 'root_of made the folder with the marker';
    is $S->layout_key($dora), 'blobs-v1', 'and the database key'; ok $S->has_root_row($dora); is $S->layout_of($dora), 'blobs-v1';
    unlink "$sroot/$dora/.hearth-layout"; is $S->layout_of($dora), 'blobs-v1', 'the key decides even when the marker cannot be read';
    $S->set_layout($dora, 'tree'); is $S->layout_key($dora), '', 'set_layout tree drops the key'; is $S->layout_of($dora), 'tree', 'a folder without key or marker is a tree';
    $S->set_suite_layout('tree'); is $S->suite_layout, 'tree';
    eval { $S->set_suite_layout('nope') }; like $@, qr/unknown layout/;
}

done_testing;
