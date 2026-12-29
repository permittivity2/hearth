# The drive page over the row model (Hearth::Drive::App; docs/drive.md "The layout on disk"): a tree is seeded for an account
# and converted to blobs-v1 on a throwaway PostgreSQL cluster made for the test (skipped where none is installed), then every
# door of the page is tried over the rows under Test::Mojo -- browse (folders first, breadcrumbs, paging), the quick view's
# list, the tree's arrows, search and /api/find, /api/item with the extractor on a fresh upload, uploads (one, several, a
# dropped folder, a replace that keeps the id), downloads (the real name, the bytes, ETag "<uuid>-<mtime>", 304, Range, inline
# with the policy; X-Accel-Redirect when the request came through nginx), mkdir / rename / move / trash / restore / destroy /
# empty, a link and a grant that follow a rename, the zip under the rows' names, dot names hidden unless ?all=1, an account
# still in the old tree layout answered 503 everywhere, the sync page, the Storage bar from the rows after every write, the
# maintenance 503, the daemon's fsck gauges -- the API's drive abilities through Hearth::API::App relayed to this real drive
# app with id= -- and the verbs accounts, status and fsck. t/25-drive.t has the rest of the page (the file manager, sharing in
# full, the CLI module); nothing of it is repeated here.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(slurp spew_atomic);

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
my ($bindir) = grep { -x "$_/initdb" && -x "$_/pg_ctl" && -x "$_/postgres" } ((sort { $b cmp $a } glob('/usr/lib/postgresql/*/bin')), '/usr/bin', '/usr/local/bin');
plan skip_all => 'no PostgreSQL server here (initdb, pg_ctl, postgres)' unless $bindir;
plan skip_all => 'DBD::Pg is not installed' unless eval { require DBI; require DBD::Pg; 1 };
plan skip_all => 'initdb will not run as root' if $> == 0;
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;

my $d = tempdir(CLEANUP => 1);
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

require Hearth::DB::Schema; require Hearth::Drive::Store; require Hearth::Drive::Index; require Hearth::Drive::Convert; require Hearth::Drive::App; require Hearth::Drive;
require Hearth::Identity::Store; require Hearth::CLI; require Hearth::Config; require Hearth::Quotas; require Mojo::JSON; require IO::Uncompress::Unzip;
my $schema = Hearth::DB::Schema->new(dbh => $dbh, dir => "$FindBin::Bin/../schema"); $schema->ensure; $schema->apply('identity'); $schema->apply('drive');
my $mk = sub ($email, $name) { $dbh->selectrow_array('INSERT INTO identity.accounts (email, display_name) VALUES (?, ?) RETURNING account_id', undef, $email, $name) };
my ($ANN, $BOB, $CAROL) = ($mk->('ann@home.test', 'Ann'), $mk->('bob@home.test', 'Bob'), $mk->('carol@home.test', 'Carol'));
my $root = "$d/root"; make_path($root); chmod 02770, $root; umask 0007;
$ENV{HEARTH_DRIVE_ROOT} = $root;
my $S = Hearth::Drive::Store->new(dbh => $dbh, root => $root);
my $IX = Hearth::Drive::Index->new(dbh => $dbh); $IX->catalogue;

# ---- who is asking: the sessions and the API tokens, in memory (the accounts themselves are rows: the drive's tables point at them)
my $ids;
{
    package FakeIdentity;
    sub new ($class, %o) { bless { accounts => $o{accounts}, sessions => { ('a' x 48) => $o{ann}, ('b' x 48) => $o{bob}, ('c' x 48) => $o{carol} }, ann => $o{ann} }, $class }
    sub session ($self, $id) { my $acct = $self->{sessions}{$id} or return undef; my $a = $self->{accounts}{$acct}; return { session_id => $id, %$a, expires_at => '2027-01-01 00:00:00+00' } }
    sub touch_session ($self, $id) { 1 }
    # the API's tokens as api_token_resolve answers them: a sign-in (write) token and a personal read token of ann
    sub api_token_resolve ($self, $raw) { my %t = (('w' x 48) => { kind => 'session', scope => 'write', name => undef, session_id => 'a' x 48 }, ('r' x 48) => { kind => 'personal', scope => 'read', name => 'phone', session_id => undef });
                                          my $t = $t{$raw // ''} or return undef; my $a = $self->{accounts}{ $self->{ann} }; return { %$t, %$a, roles => ['user'], expires_at => '2027-06-01 00:00:00+00' } }
    sub find ($self, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $self->{accounts} }; return $a }
    sub find_alias ($self, $address) { return undef }
    sub list ($self, %o) { return [ sort { $a->{account_id} <=> $b->{account_id} } values %{ $self->{accounts} } ] }
    sub oauth_token ($self, $raw, $kind) { return undef }
    sub count_sessions ($self) { return 2 }
    sub _audit ($self, @a) { 1 }
    sub dbh { undef }
}
$ids = FakeIdentity->new(ann => $ANN, bob => $BOB, carol => $CAROL, accounts => { $ANN => { account_id => $ANN, email => 'ann@home.test', display_name => 'Ann', status => 'active', roles => 'user' },
                                                              $BOB => { account_id => $BOB, email => 'bob@home.test', display_name => 'Bob', status => 'active', roles => '' },
                                                              $CAROL => { account_id => $CAROL, email => 'carol@home.test', display_name => 'Carol', status => 'active', roles => '' } });
sub fresh (%o) {
    my $t = Test::Mojo->new('Hearth::Drive::App');
    $t->app->hearth({ base_domain => 'home.test', features => { drive => { max_file_mb => 1, quota => 0, %{ $o{fcfg} // {} } }, login => {}, %{ $o{features} // {} } } });
    $t->app->identity($ids); $t->app->store($S); $t->app->file_index($IX);
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) {
        $tx->req->headers->cookie(join '; ', grep { length } ($tx->req->headers->cookie // ''), 'hearth_session=' . $o{as}) if $o{as};
        $tx->req->headers->header(Host => 'drive.home.test') });
    return $t;
}
my %origin = (Origin => 'https://drive.home.test');
my %j = (Accept => 'application/json');
sub zip_entries ($bytes) {
    my $u = IO::Uncompress::Unzip->new(\$bytes) or die "unzip: cannot read that";
    my %e;
    do { my $h = $u->getHeaderInfo; my ($data, $buf) = (''); while ($u->read($buf) > 0) { $data .= $buf } $e{ $h->{Name} } = { data => $data, method => $h->{MethodID} } } while ($u->nextStream > 0);
    return \%e;
}
sub put ($parent, $name, $bytes, %o) { my $row = $S->new_file($parent, $name, %o); spew_atomic($S->tmp_path($row->{account_id}, $row->{blob}), $bytes); return $S->commit_blob($row) }
sub blob_bytes ($row) { return slurp($S->blob_path($row)) }

# ---- ann's tree, seeded and converted; bob has no folder yet (born converted on his first visit); carol's folder is a tree
# nobody converts (what a realm upgraded from 0.98 holds until hearth drive convert) --------------------------------------------
my $home = "$root/$ANN";
make_path("$home/Work/Reports", "$home/Photos", "$home/.Trash", "$root/$CAROL");
spew_atomic("$home/Work/Reports/q3.pdf", 'Q3' x 100); utime 1_600_000_000, 1_600_000_000, "$home/Work/Reports/q3.pdf";
spew_atomic("$home/Work/notes.txt", "notes\n"); spew_atomic("$home/Photos/pic.jpg", 'jpg'); spew_atomic("$home/top.txt", 'top'); spew_atomic("$root/$CAROL/hers.txt", 'c');
spew_atomic("$home/.Trash/old.txt", 'old'); spew_atomic("$home/.Trash/.meta.json", '{"old.txt":{"name":"old.txt","from":"Work","at":1700000000}}');     # the old page's trash and its record
my $cv = Hearth::Drive::Convert::convert($S, $ANN);
ok $cv->{ok} && $S->layout_of($ANN) eq 'blobs-v1', 'the tree is converted: ann is in blobs-v1' or diag explain $cv;
is $cv->{files}, 5, 'five files moved'; is $cv->{trash}, 1, 'one trash entry';
my $R = $S->root_of($ANN);
my $q3 = $S->resolve($ANN, 'Work/Reports/q3.pdf'); my $work = $S->resolve($ANN, 'Work'); my $reports = $S->resolve($ANN, 'Work/Reports'); my $photos = $S->resolve($ANN, 'Photos');
ok $q3 && $work && $reports, 'the rows are there';

# ---- browse: folders first, breadcrumbs, the storage bar from the rows, paging ----------------------------------------------------------
my $ann = fresh(as => 'a' x 48);
$ann->get_ok('/')->status_is(200)->text_like('title' => qr/^My Drive/)->header_is('Cache-Control' => 'no-store');
my $dom = $ann->tx->res->dom;
is_deeply [ map { $_->text } $dom->find('table.files tbody td.n a.name')->each ], [ 'Photos', 'Work', 'top.txt' ], 'folders first, then files';
is $dom->at('table.files tbody tr:nth-child(1) td.n a')->attr('href'), "/f/$photos->{item_id}", 'a folder opens by its id'; is $dom->at('table.files tbody tr:nth-child(3) td.n a')->attr('href'), '/d/' . $S->resolve($ANN, 'top.txt')->{item_id}, 'a file downloads by its id';
$ann->get_ok('/f/Photos')->status_is(200, 'and by its path still'); $ann->get_ok('/d/top.txt')->status_is(200)->content_is('top'); $ann->get_ok('/d/' . $S->resolve($ANN, 'top.txt')->{item_id})->status_is(200)->content_is('top', 'by id');
is $dom->at('.storage__text')->text, '215 B used', 'the storage bar: the rows\' sum (200 + 6 + 3 + 3 + 3 in the trash, nothing walked)';
is_deeply [ map { $_->attr('value') } $dom->find('datalist#drive-folders option')->each ], [ '/', 'Photos', 'Work', 'Work/Reports' ], 'the folders to move to, from the rows';
like $dom->at('.sidenav__foot a[href="/trash"] .badge')->text, qr/^1$/, 'the trash badge counts the rows';
$ann->get_ok('/f/Work/Reports')->status_is(200)->text_like('h1' => qr/^Reports/)->text_is('h1 .drive-count' => '1 item')->element_exists(qq{nav.breadcrumb a[href="/f/$work->{item_id}"]})->element_exists(qq{nav.breadcrumb a[href="/f/$reports->{item_id}"][aria-current="page"]})->element_exists('.tree__row[data-rel="Work/Reports"].is-active', 'breadcrumbs (by id) and the tree opened along the path, from the rows');
$ann->get_ok('/f/work/reports')->status_is(200)->element_exists(qq{nav.breadcrumb a[href="/f/$reports->{item_id}"]}, 'a path in another case resolves to the row (names are unique regardless of case)');
$ann->get_ok("/f/$reports->{item_id}")->status_is(200)->text_like('h1' => qr/^Reports/)->element_exists('.tree__row[data-rel="Work/Reports"].is-active', 'the folder by its id: the same page');
$ann->get_ok('/f/Nope')->status_is(404); $ann->get_ok('/f/../x')->status_is(400); $ann->get_ok('/f/.Trash')->status_is(400, 'the trash is not a folder here');
$ann->get_ok('/f/top.txt')->status_is(404, 'a file is no folder');
{   # paging: a folder of 450 rows is a page of 200
    my $big = $S->make_folder($R, 'Big');
    $dbh->begin_work;
    $dbh->do('INSERT INTO drive.items (account_id, parent_id, rel, name, is_dir, blob, size, mtime, haystack) VALUES (?, ?, ?, ?, false, gen_random_uuid(), 1, ?, lower(?))', undef, $ANN, $big->{item_id}, "Big/f$_.txt", "f$_.txt", time, "Big/f$_.txt") for 1 .. 450;
    $dbh->commit;
    $ann->get_ok('/f/Big')->status_is(200)->text_like('.pager__range' => qr/^1-200 of 450$/)->element_exists(qq{a.pager__next[href="/f/$big->{item_id}?from=200"]});
    is scalar @{ $ann->tx->res->dom->find('table.files tbody tr') }, 200, 'a page of 200 rows';
    $ann->get_ok('/f/Big?from=400')->status_is(200)->text_like('.pager__range' => qr/^401-450 of 450$/);
    $ann->get_ok('/api/list?path=Big')->status_is(200)->json_is('/total' => 450)->json_is('/items/0/name' => 'f1.txt');
    $S->destroy($big);
}

# ---- /api/list, /api/tree: the rows with their ids ------------------------------------------------------------------------------------------
$ann->get_ok('/api/list?path=Work')->status_is(200)->header_is('Cache-Control' => 'no-store')->json_is('/total' => 2)->json_is('/truncated' => Mojo::JSON->false)
    ->json_is('/items/0' => { id => $reports->{item_id}, parent_id => $work->{item_id}, name => 'Reports', rel => 'Work/Reports', kind => 'folder', size => undef, is_dir => Mojo::JSON->true, modified => Hearth::Util::iso_time($reports->{mtime}), created => Hearth::Util::iso_time($reports->{created_at}) }, 'a folder row: id, parent_id, kind folder, created')
    ->json_is('/items/1/id' => $S->resolve($ANN, 'Work/notes.txt')->{item_id})->json_is('/items/1/kind' => 'text')->json_is('/items/1/size' => 6)->json_is('/items/1/is_dir' => Mojo::JSON->false);
$ann->get_ok('/api/list?path=')->json_is('/total' => 3)->json_is('/items/0/parent_id' => $R->{item_id}, 'the top: the root row is the parent');
$ann->get_ok('/api/list?path=Work&viewable=1')->json_is('/total' => 1)->json_is('/items/0/name' => 'notes.txt', 'viewable=1: the quick view\'s files');
$ann->get_ok('/api/list?path=nope')->status_is(404)->json_is('/error' => 'no such folder'); $ann->get_ok('/api/list?path=../2')->status_is(400); $ann->get_ok('/api/list?path=top.txt')->status_is(404);
$ann->get_ok('/api/tree?dir=')->status_is(200)->json_is('/dir' => '')->json_is('/folders/0/name' => 'Photos')->json_is('/folders/0/children' => Mojo::JSON->false)->json_is('/folders/1/name' => 'Work')->json_is('/folders/1/children' => Mojo::JSON->true)->json_is('/folders/1/id' => $work->{item_id})->json_is('/folders/1/kind' => 'folder')->json_hasnt('/folders/2');
$ann->get_ok('/api/tree?dir=Work')->json_is('/folders/0/rel' => 'Work/Reports')->json_is('/folders/0/parent_id' => $work->{item_id}); $ann->get_ok('/api/tree?dir=nope')->status_is(404);
fresh()->get_ok('/api/list?path=')->status_is(401, 'a stranger');

# ---- downloads: the name, the bytes, the validators, ranges, inline; nginx's redirect -----------------------------------------------------
$ann->get_ok('/d/Work/Reports/q3.pdf')->status_is(200)->content_is('Q3' x 100)->header_is('Content-Disposition' => q{attachment; filename="q3.pdf"; filename*=UTF-8''q3.pdf})->content_type_is('application/pdf')
    ->header_is('ETag' => qq{"$q3->{blob}-1600000000"}, 'ETag "<uuid>-<mtime>"')->header_is('Accept-Ranges' => 'bytes')->header_like('Last-Modified' => qr/^Sun, 13 Sep 2020/);
$ann->get_ok('/d/Work/Reports/q3.pdf' => { 'If-None-Match' => qq{"$q3->{blob}-1600000000"} })->status_is(304, 'a fresh client: 304');
$ann->get_ok('/d/Work/Reports/q3.pdf' => { Range => 'bytes=0-9' })->status_is(206)->content_is('Q3Q3Q3Q3Q3')->header_is('Content-Range' => 'bytes 0-9/200', 'a range');
$ann->get_ok('/d/work/reports/Q3.PDF')->status_is(200, 'any case');
$ann->get_ok('/d/Work/notes.txt?inline=1')->status_is(200)->header_like('Content-Disposition' => qr/^inline; filename="notes\.txt"/)->content_type_is('text/plain; charset=utf-8')->header_like('Content-Security-Policy' => qr/^sandbox;/, 'inline: the quick view\'s kinds, with the policy');
$ann->get_ok("/i/$q3->{item_id}")->status_is(200)->content_is('Q3' x 100)->header_like('Content-Disposition' => qr/filename="q3\.pdf"/, 'by id');
$ann->get_ok('/i/999999')->status_is(404, 'an unknown id'); $ann->get_ok('/d/Work')->status_is(404, 'a folder is no file'); $ann->get_ok('/d/nope.txt')->status_is(404);
# through nginx (the site sets X-Hearth-Accel: 1): the headers and the redirect, no body here
$ann->get_ok('/d/Work/Reports/q3.pdf' => { 'X-Hearth-Accel' => 1 })->status_is(200)->content_is('')->header_is('X-Accel-Redirect' => "/_hearth/blob/$ANN/blobs/" . substr($q3->{blob}, 0, 2) . "/$q3->{blob}")
    ->header_is('Content-Disposition' => q{attachment; filename="q3.pdf"; filename*=UTF-8''q3.pdf})->content_type_is('application/pdf')->header_is('ETag' => qq{"$q3->{blob}-1600000000"}, 'X-Accel-Redirect to the internal location, the name and the type for nginx to keep');
ok -f "$root/$ANN/blobs/" . substr($q3->{blob}, 0, 2) . "/$q3->{blob}", 'which is where the blob is';
$ann->get_ok('/d/Work/notes.txt?inline=1' => { 'X-Hearth-Accel' => 1 })->status_is(200)->header_like('Content-Security-Policy' => qr/^sandbox;/, 'the policy rides along for nginx to add');

# ---- uploads: one, several, a replace that keeps the id, a dropped folder; the facts read at once; the usage from the rows ------------------
$ann->post_ok('/upload' => form => { dir => '', file => { content => 'hi', filename => 'a.txt' } })->status_is(403, 'needs our Origin');
$ann->post_ok('/upload' => \%origin => form => { dir => 'Work', file => [ { content => "hello\n", filename => 'hello.txt' }, { content => 'x' x 2000, filename => 'C:\\Users\\ann\\photo.jpg' }, { content => 'h', filename => '.hidden' } ] })->status_is(302)->header_is(Location => '/f/Work');
my $hello = $S->resolve($ANN, 'Work/hello.txt'); ok $hello, 'uploaded: a row'; is blob_bytes($hello), "hello\n", 'with its bytes under the blob'; is $hello->{parent_id}, $work->{item_id}; is $hello->{kind}, 'doc';
ok $S->resolve($ANN, 'Work/photo.jpg'), 'a Windows path is reduced to its name'; ok !$S->resolve($ANN, 'Work/.hidden'), 'a dot file is skipped';
ok !-e "$home/Work", 'no name on the disk'; is scalar(grep { -f } glob("$home/tmp/*")), 0, 'nothing left in tmp/';
$ann->get_ok('/f/Work')->status_is(200)->content_like(qr/2 files uploaded\. Skipped: \.hidden \(not a usable name\)/, 'the notice');
is_deeply [ $S->usage($ANN) ], [ 215 + 6 + 2000, 7 ], 'usage from the rows after the upload';
is $ann->tx->res->dom->at('.storage__text')->text, '2 KB used', 'the storage bar follows';
$ann->post_ok('/upload' => { %origin, %j } => form => { dir => 'Work', file => { content => 'HELLO AGAIN', filename => 'hello.txt' } })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/uploaded' => 1)->json_is('/items/0/id' => $hello->{item_id})->json_is('/items/0/path' => 'Work/hello.txt')->json_is('/items/0/size' => 11, 'JSON: the files that went in, with their ids');
my $hello2 = $S->item($hello->{item_id}); is blob_bytes($hello2), 'HELLO AGAIN', 'a replace: the same row, new bytes'; isnt $hello2->{blob}, $hello->{blob}, 'a fresh blob'; ok !-e $S->blob_path_of($ANN, $hello->{blob}), 'the old one gone';
is_deeply [ $S->usage($ANN) ], [ 215 + 11 + 2000, 7 ], 'usage: the replaced bytes counted once';
$ann->post_ok('/upload' => \%origin => form => { dir => '', file => { content => 'y' x (1048576 + 1), filename => 'huge.bin' } })->status_is(302); ok !$S->resolve($ANN, 'huge.bin'), 'too big: skipped';
$ann->post_ok('/upload' => \%origin => form => { dir => 'nope' })->status_is(404); $ann->post_ok('/upload' => \%origin => form => { dir => '' })->status_is(400)->content_like(qr/Nothing was uploaded/);
# a dropped folder: names carry paths, folders come alone
$ann->post_ok('/upload' => { %origin, %j } => form => { dir => 'Photos', tree => 1, folder => [ 'Trip/Empty', 'Trip/Day 1', '.bad' ], file => [ { content => 'a', filename => 'Trip/Day 1/a.jpg' }, { content => 'b', filename => 'Trip/b.jpg' }, { content => 'c', filename => '../c.jpg' } ] })
    ->status_is(200)->json_is('/uploaded' => 2)->json_is('/folders' => 3)->json_is('/skipped/0' => '.bad (not a usable name)')->json_is('/skipped/1' => '.. (not a usable name, 1 file in it)', 'a dropped folder: the files in their places, the folders made, the bad parts named');
ok $S->resolve($ANN, 'Photos/Trip/Day 1/a.jpg') && $S->resolve($ANN, 'Photos/Trip/Empty') && $S->resolve($ANN, 'Photos/Trip/b.jpg'), 'the folders and the files are rows';
is $S->resolve($ANN, 'Photos/Trip/Empty')->{is_dir}, 1, 'the empty folder too';
# the quota from the rows
{   my $q = fresh(as => 'a' x 48, fcfg => { quota => '1M' });
    $S->set_quota($ANN, 1);     # 1 MB; the folder holds ~2 KB
    $q->post_ok('/upload' => { %origin, %j } => form => { dir => '', file => { content => 'z' x 1048000, filename => 'fill.bin' } })->status_is(200)->json_is('/uploaded' => 0)->json_like('/skipped/0' => qr/over your quota of 1 MB/, 'the quota: the rows\' sum plus the upload');
    $S->clear_quota($ANN);
}
# the facts: /api/item reads a fresh row at once
my $pic = $S->resolve($ANN, 'Work/photo.jpg');
$ann->get_ok('/api/item?path=Work/photo.jpg')->status_is(200)->json_is('/id' => $pic->{item_id})->json_is('/parent_id' => $work->{item_id})->json_is('/path' => 'Work/photo.jpg')->json_is('/kind' => 'image')->json_is('/size' => 2000)->json_is('/mime' => 'image/jpeg')->json_is('/indexed' => Mojo::JSON->true)->json_is('/modified' => Hearth::Util::iso_time($pic->{mtime}))->json_has('/created', 'the item: ids, the facts read now');
$ann->get_ok("/api/item?id=$pic->{item_id}")->status_is(200)->json_is('/path' => 'Work/photo.jpg', 'by id'); $ann->get_ok('/api/item?path=Work')->json_is('/is_dir' => Mojo::JSON->true)->json_is('/rows' => []); $ann->get_ok('/api/item?path=nope')->status_is(404); $ann->get_ok('/api/item')->status_is(400); $ann->get_ok('/api/item?id=999999')->status_is(404);
is $dbh->selectrow_array('SELECT extractor_version FROM drive.items WHERE item_id = ?', undef, $pic->{item_id}), Hearth::Drive::Extract::EXTRACTOR_VERSION(), 'the extractor ran on the row';

# ---- search and /api/find from the rows -----------------------------------------------------------------------------------------------------
$ann->get_ok('/search?q=hello')->status_is(200)->text_like('h1' => qr/Results for "hello"/)->element_exists('table.files tbody tr td.n a.name[href="/d/' . $S->resolve($ANN, 'Work/hello.txt')->{item_id} . '"]')->content_like(qr{in <a href="/f/\Q$work->{item_id}\E">Work</a>}, 'the search page: the row and where it is, by id');
$ann->get_ok('/search?q=REPORT')->element_exists(qq{a.name[href="/f/$reports->{item_id}"]}, 'folders too, any case'); $ann->get_ok('/search?q=old')->element_exists_not('a.name', 'never the trash');
$ann->get_ok('/api/find?q=notes')->status_is(200)->json_is('/indexed' => Mojo::JSON->true)->json_is('/total' => 1)->json_is('/hits/0/rel' => 'Work/notes.txt')->json_is('/hits/0/id' => $S->resolve($ANN, 'Work/notes.txt')->{item_id})->json_is('/hits/0/parent_id' => $work->{item_id})->json_has('/hits/0/modified')->json_has('/hits/0/created', 'find: from the index, with ids, no sweep needed');
$ann->get_ok('/api/find?q=old')->json_is('/total' => 0, 'the trash is never a hit'); $ann->get_ok('/api/find?q=pic&kind=image')->json_is('/total' => 1); $ann->get_ok('/api/find?q=pic&kind=pdf')->json_is('/total' => 0); $ann->get_ok('/api/find?q=photo&kind=image')->json_is('/total' => 4, 'the words match the path too: everything under Photos');

# ---- mkdir, rename, move --------------------------------------------------------------------------------------------------------------------
$ann->post_ok('/mkdir' => \%origin => form => { dir => 'Work', name => ' Plans ' })->status_is(302)->header_is(Location => '/f/Work'); my $plans = $S->resolve($ANN, 'Work/Plans'); ok $plans && $plans->{is_dir}, 'a folder row (the name trimmed)';
$ann->post_ok('/mkdir' => { %origin, %j } => form => { dir => 'Work', name => 'plans' })->status_is(409)->json_is('/error' => 'there is already something called plans here', 'taken, in any case');
$ann->post_ok('/mkdir' => { %origin, %j } => form => { dir => '', name => 'Zed' })->status_is(200)->json_is('/path' => 'Zed')->json_is('/parent_id' => $R->{item_id})->json_like('/id' => qr/^\d+$/, 'JSON: the new folder\'s id');
$ann->post_ok('/mkdir' => \%origin => form => { dir => '', name => '.dot' })->status_is(400); $ann->post_ok('/mkdir' => \%origin => form => { dir => 'nope', name => 'x' })->status_is(404);
my $lt = $S->create_share($ANN, 'Work/Reports/q3.pdf', 'file', 0, item_id => $q3->{item_id});
$ann->post_ok('/rename' => { %origin, %j } => form => { path => 'Work/Reports/q3.pdf', name => 'q3-final.pdf' })->status_is(200)->json_is('/path' => 'Work/Reports/q3-final.pdf')->json_is('/id' => $q3->{item_id})->json_is('/notice' => 'Renamed to q3-final.pdf.');
is $S->item($q3->{item_id})->{name}, 'q3-final.pdf', 'renamed: the same row'; is blob_bytes($S->item($q3->{item_id})), 'Q3' x 100, 'the same bytes';
is $S->share($lt)->{rel}, 'Work/Reports/q3-final.pdf', 'the link follows the rename (it names the row)';
$ann->post_ok('/rename' => { %origin, %j } => form => { id => $q3->{item_id}, name => 'q3.pdf' })->status_is(200)->json_is('/path' => 'Work/Reports/q3.pdf', 'rename by id');
$ann->post_ok('/rename' => { %origin, %j } => form => { path => 'Work/notes.txt', name => 'HELLO.txt' })->status_is(409, 'a name differing only by case is taken'); $ann->post_ok('/rename' => \%origin => form => { path => 'nope', name => 'x' })->status_is(404); $ann->post_ok('/rename' => \%origin => form => { path => 'top.txt', name => 'a/b' })->status_is(400);
$ann->post_ok('/move' => { %origin, %j } => form => { path => [ 'Work/hello.txt', 'Work/photo.jpg' ], to => 'Photos' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/count' => 2)->json_is('/done' => [ 'Work/hello.txt', 'Work/photo.jpg' ])->json_is('/ids' => [ $hello->{item_id}, $pic->{item_id} ])->json_is('/notice' => '2 items moved to Photos.');
is $S->item($hello->{item_id})->{rel}, 'Photos/hello.txt', 'moved: the row\'s path';
$ann->post_ok('/move' => { %origin, %j } => form => { path => [ 'Work', 'top.txt', 'nope' ], to => 'Work/Plans' })->status_is(200)->json_is('/done' => [ 'top.txt' ])->json_is('/failed/0/why' => 'a folder cannot be moved into itself')->json_is('/failed/1/why' => 'no such file or folder', 'each item on its own');
$ann->post_ok('/move' => { %origin, %j } => form => { id => $S->resolve($ANN, 'Work/Plans/top.txt')->{item_id}, to => '/' })->status_is(200)->json_is('/done' => [ 'Work/Plans/top.txt' ], 'move by id, to the top'); ok $S->resolve($ANN, 'top.txt');
put($plans, 'hello.txt', 'other');
$ann->post_ok('/move' => \%origin => form => { path => 'Photos/hello.txt', to => 'Work/Plans' })->status_is(409, 'something of that name is there');
$ann->post_ok('/move' => \%origin => form => { path => 'top.txt', to => '/' })->status_is(409, 'it is there already'); $ann->post_ok('/move' => \%origin => form => { path => 'top.txt', to => '' })->status_is(302, 'an empty folder box moves nothing, as on the tree page');
$ann->post_ok('/move' => \%origin => form => { path => 'top.txt', to => 'nope' })->status_is(404);

# ---- the trash: rows; restore and destroy by id (or by a name the trash holds once) ---------------------------------------------------------
$ann->post_ok('/delete' => { %origin, %j } => form => { path => [ 'Photos/photo.jpg', 'Work/Plans' ] })->status_is(200)->json_is('/count' => 2)->json_is('/trashed' => 3)->json_is('/ids' => [ $pic->{item_id}, $plans->{item_id} ], 'to the trash: the ids');
ok defined $S->item($pic->{item_id})->{deleted_at}, 'a trashed row'; ok !$S->resolve($ANN, 'Work/Plans'), 'the folder is out of its place'; ok !$S->resolve($ANN, 'Work/Plans/hello.txt'), 'and what was under it';
$ann->get_ok('/trash' => \%j)->status_is(200)->json_is('/total' => 3, 'the trash as JSON');
my %tr = map { $_->{name} => $_ } @{ $ann->tx->res->json->{items} };
is $tr{'old.txt'}{from}, 'Work'; is $tr{'old.txt'}{deleted_from}, $work->{item_id}, 'the entry the conversion brought over remembers its folder';
is $tr{Plans}{id}, $plans->{item_id}; is $tr{Plans}{kind}, 'folder'; is $tr{Plans}{is_dir}, Mojo::JSON->true; is $tr{Plans}{from}, 'Work'; is $tr{Plans}{deleted_from}, $work->{item_id}; like $tr{Plans}{deleted_at}, qr/^\d{4}-\d\d-\d\dT/, 'a trashed folder: id, kind, where from, when';
is $tr{'photo.jpg'}{size}, 2000; is $tr{'photo.jpg'}{from}, 'Photos'; is $tr{'photo.jpg'}{is_dir}, Mojo::JSON->false, 'a trashed file';
$ann->get_ok('/trash')->status_is(200)->element_exists(qq{form[action="/trash/restore"] input[name="id"][value="$pic->{item_id}"]})->element_exists(qq{form[action="/trash/destroy"] input[name="id"][value="$plans->{item_id}"]}, 'the trash page posts ids');
$ann->get_ok('/f/Work')->element_exists_not('a.name[href="/f/Work/Plans"]', 'gone from the listing');
$ann->post_ok('/trash/restore' => { %origin, %j } => form => { id => $plans->{item_id} })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/id' => $plans->{item_id})->json_is('/restored_to' => 'Work')->json_is('/path' => 'Work/Plans', 'restored by id, back where it came from');
ok $S->resolve($ANN, 'Work/Plans/hello.txt'), 'with what was under it';
$ann->post_ok('/trash/restore' => \%origin => form => { name => 'photo.jpg' })->status_is(302)->header_is(Location => '/trash'); ok $S->resolve($ANN, 'Photos/photo.jpg'), 'restored by name (one of that name in the trash)';
$ann->post_ok('/delete' => \%origin => form => { path => 'Photos/photo.jpg' })->status_is(302); put($photos, 'photo.jpg', 'another'); $ann->post_ok('/delete' => \%origin => form => { path => 'Photos/photo.jpg' })->status_is(302);
$ann->post_ok('/trash/restore' => { %origin, %j } => form => { name => 'photo.jpg' })->status_is(409)->json_like('/error' => qr/2 items called photo\.jpg; say which by its id/, 'two of a name: the id is needed');
my @ph = @{ $S->trashed_by_name($ANN, 'photo.jpg') }; is scalar @ph, 2;
$ann->post_ok('/trash/destroy' => { %origin, %j } => form => { id => $ph[0]{item_id} })->status_is(200)->json_is('/files' => 1)->json_is('/bytes' => 7, 'destroyed by id: the newest (another)'); ok !$S->item($ph[0]{item_id}), 'the row is gone'; ok !-e $S->blob_path_of($ANN, $ph[0]{blob}), 'and its blob';
$ann->post_ok('/trash/restore' => \%origin => form => { name => 'photo.jpg' })->status_is(302, 'one left: by name again');
$ann->post_ok('/trash/restore' => \%origin => form => { id => 999999 })->status_is(404); $ann->post_ok('/trash/destroy' => \%origin => form => { name => 'nope' })->status_is(404); $ann->post_ok('/trash/destroy' => \%origin => form => { id => 'x' })->status_is(400);
$ann->post_ok('/trash/restore' => \%origin => form => { id => $pic->{item_id} })->status_is(404, 'a live item is not in the trash');
my ($ub, $uf) = $S->usage($ANN);
$ann->post_ok('/trash/empty' => { %origin, %j })->status_is(200)->json_is('/items' => 1)->json_is('/files' => 1)->json_is('/bytes' => 3, 'emptied: old.txt'); is $S->count_trash($ANN), 0; is_deeply [ $S->usage($ANN) ], [ $ub - 3, $uf - 1 ], 'usage after';
$ann->post_ok('/trash/empty' => { %origin, %j })->json_is('/items' => 0);

# ---- sharing: a link and a grant name their rows, follow a rename, serve from the rows; bob (a folder born converted) reads ann's grant --------
$ann->post_ok('/share' => { %origin, %j } => form => { path => 'Work/Reports/q3.pdf', expires => 7 })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/id' => $q3->{item_id})->json_like('/token' => qr/^[A-Za-z0-9_-]{24}$/)->json_like('/url' => qr{^http://drive\.home\.test/s/})->json_is('/summary' => '2 links', 'a link by path (the one made above counts too)');
my $tok = $ann->tx->res->json->{token};
$ann->post_ok('/share' => { %origin, %j } => form => { id => $work->{item_id}, expires => 0 })->status_is(200)->json_is('/id' => $work->{item_id}, 'a link by id (a folder)'); my $ftok = $ann->tx->res->json->{token};
is $dbh->selectrow_array('SELECT item_id FROM drive.shares WHERE token = ?', undef, $tok), $q3->{item_id}, 'the share names its row';
my $pub = fresh();
$pub->get_ok("/s/$tok")->status_is(200)->content_is('Q3' x 100)->header_like('Content-Disposition' => qr/filename="q3\.pdf"/)->header_is('X-Robots-Tag' => 'noindex, nofollow', 'the public link: the blob, no account');
$pub->get_ok("/s/$tok" => { 'X-Hearth-Accel' => 1 })->status_is(200)->content_is('')->header_like('X-Accel-Redirect' => qr{^/_hearth/blob/}, 'through nginx likewise');
$pub->get_ok("/s/$ftok")->status_is(200)->content_like(qr{<h1>Shared with you: Work</h1>})->element_exists(qq{a.name[href="/s/$ftok/$reports->{item_id}"]})->element_exists('a.name[href="/s/' . $ftok . '/' . $S->resolve($ANN, 'Work/notes.txt')->{item_id} . '"]', 'a shared folder lists from the rows, by id');
$pub->get_ok("/s/$ftok/Reports")->status_is(200)->element_exists(qq{a.name[href="/s/$ftok/$q3->{item_id}"]}); $pub->get_ok("/s/$ftok/$reports->{item_id}")->status_is(200)->element_exists(qq{a.name[href="/s/$ftok/$q3->{item_id}"]}, 'by id as well');
$pub->get_ok("/s/$ftok/Reports/q3.pdf")->status_is(200)->content_is('Q3' x 100, 'a file inside the share, by path'); $pub->get_ok("/s/$ftok/$q3->{item_id}")->status_is(200)->content_is('Q3' x 100, 'and by id');
$pub->get_ok("/s/$ftok?list=1&viewable=1")->status_is(200)->json_is('/items/0/rel' => 'notes.txt', 'the quick view\'s list inside the share');
$pub->get_ok("/s/$ftok/../top.txt")->status_is(404); $pub->get_ok("/s/$ftok/nope")->status_is(404); $pub->get_ok("/s/$tok/x")->status_is(404, 'nothing under a shared file');
$ann->post_ok('/rename' => { %origin, %j } => form => { id => $q3->{item_id}, name => 'quarter.pdf' })->status_is(200);
$pub->get_ok("/s/$tok")->status_is(200)->header_like('Content-Disposition' => qr/filename="quarter\.pdf"/, 'the link follows the rename: the new name');
$ann->post_ok('/move' => { %origin, %j } => form => { id => $q3->{item_id}, to => 'Photos' })->status_is(200); $pub->get_ok("/s/$tok")->status_is(200, 'and the move');
$ann->get_ok('/shares' => \%j)->status_is(200)->json_is('/links/0/token' => $ftok)->json_is('/links/0/path' => 'Work')->json_is('/links/0/id' => $work->{item_id})->json_is('/links/1/path' => 'Photos/quarter.pdf', 'the Sharing list: the items\' current paths and ids');
$ann->get_ok('/f/Photos')->status_is(200); { my $row = $ann->tx->res->dom->find('table.files tbody tr')->first(sub { ($_->at('input.sel')->attr('value') // '') eq $q3->{item_id} }); like $row->at('td.sh a.share__sum')->text, qr/^2 links$/, 'the Shared column by the row (the checkbox carries its id)' }
$ann->get_ok('/share?path=Photos/quarter.pdf' => \%j)->status_is(200)->json_is('/id' => $q3->{item_id})->json_is('/summary' => '2 links'); $ann->get_ok('/share?path=Photos/quarter.pdf')->status_is(200)->text_like('h1' => qr/^quarter\.pdf$/)->element_exists(qq{a.menu-item[href="/d/$q3->{item_id}"]}, 'the share panel as a page, its download by id');
$ann->post_ok('/delete' => \%origin => form => { id => $q3->{item_id} })->status_is(302); $pub->get_ok("/s/$tok")->status_is(404, 'in the trash: the link is dead'); $ann->post_ok('/trash/restore' => \%origin => form => { id => $q3->{item_id} })->status_is(302); $pub->get_ok("/s/$tok")->status_is(200, 'restored: alive again');
$ann->post_ok('/shares/revoke' => { %origin, %j } => form => { token => $tok, path => 'Photos/quarter.pdf' })->status_is(200)->json_is('/summary' => '1 link'); $pub->get_ok("/s/$tok")->status_is(404, 'revoked');
# a grant: ann shares with bob (whose own folder does not exist yet: his first visit makes it, in blobs-v1)
$ann->post_ok('/grant' => { %origin, %j } => form => { id => $work->{item_id}, email => 'bob@home.test' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/id' => $work->{item_id})->json_is('/people/0/address' => 'bob@home.test')->json_is('/notice' => 'Work is now shared with bob@home.test.');
my $gid = $ann->tx->res->json->{people}[0]{grant_id};
is $dbh->selectrow_array('SELECT item_id FROM drive.grants WHERE grant_id = ?', undef, $gid), $work->{item_id}, 'the grant names its row';
$ann->post_ok('/grant' => { %origin, %j } => form => { path => 'Work', email => 'bob@home.test' })->json_is('/ok' => Mojo::JSON->false)->json_like('/notice' => qr/already/); $ann->post_ok('/grant' => { %origin, %j } => form => { path => 'Work', email => 'nobody@home.test' })->json_is('/notice' => 'No account with that address.');
$ann->post_ok('/grant' => { %origin, %j } => form => { path => [ 'Photos', 'top.txt', 'nope' ], email => 'bob@home.test' })->status_is(200)->json_is('/count' => 2)->json_is('/failed/0/path' => 'nope')->json_is('/items/Photos/summary' => 'bob@home.test', 'several at once: each row\'s panel');
my $bob = fresh(as => 'b' x 48);
$bob->get_ok('/shared' => \%j)->status_is(200)->json_is('/total' => 3)->json_is('/items/2/grant_id' => $gid)->json_is('/items/2/path' => 'Work')->json_is('/items/2/id' => $work->{item_id})->json_is('/items/2/is_dir' => Mojo::JSON->true)->json_is('/items/2/gone' => Mojo::JSON->false)->json_is('/items/2/owner' => 'ann@home.test', 'Shared with me: the owner\'s rows');
$bob->get_ok('/shared')->status_is(200)->element_exists(qq{a.name[href="/shared/$gid"]}, 'the page');
$bob->get_ok("/shared/$gid")->status_is(200)->content_like(qr{<h1>Work</h1>})->content_like(qr/Shared with you by ann\@home\.test/)->element_exists(qq{a.name[href="/shared/$gid/$reports->{item_id}"]}, 'what is under a grant is linked by id'); $bob->get_ok("/shared/$gid/notes.txt")->status_is(200)->content_is("notes\n", 'served from ann\'s blobs, by path'); $bob->get_ok('/shared/' . $gid . '/' . $S->resolve($ANN, 'Work/notes.txt')->{item_id})->status_is(200)->content_is("notes\n", 'and by id'); $bob->get_ok("/shared/$gid/" . $S->resolve($ANN, 'top.txt')->{item_id})->status_is(404, 'an id outside the grant: 404');
$ann->post_ok('/rename' => \%origin => form => { id => $work->{item_id}, name => 'Office' })->status_is(302); $bob->get_ok("/shared/$gid/notes.txt")->status_is(200, 'the grant follows the rename'); $bob->get_ok('/shared' => \%j)->json_is('/items/2/path' => 'Office');
$ann->get_ok("/shared/$gid")->status_is(404, 'only the grantee'); fresh(as => 'b' x 48)->get_ok("/shared/$gid/../top.txt")->status_is(404);
$ann->post_ok('/grants/revoke' => { %origin, %j } => form => { grant_id => $gid, path => 'Office' })->status_is(200)->json_like('/notice' => qr/no longer sees Office/); $bob->get_ok("/shared/$gid")->status_is(404, 'revoked');
$ann->post_ok('/rename' => \%origin => form => { id => $work->{item_id}, name => 'Work' })->status_is(302);

# ---- the zip: the rows walked, the blobs under their names ------------------------------------------------------------------------------------
$ann->post_ok('/zip' => \%origin => form => { path => [ 'Work/Reports', 'Work/notes.txt', 'Work/Plans' ], back => 'Work' })->status_is(200)->content_type_is('application/zip')->header_like('Content-Disposition' => qr/^attachment; filename="Work-\d{4}-\d\d-\d\d\.zip"/, 'named after the folder and the day');
my $ze = zip_entries($ann->tx->res->body);
is_deeply [ sort keys %$ze ], [ 'Plans/', 'Plans/hello.txt', 'Reports/', 'notes.txt' ], 'the entries from the rows, named from the folder (the trashed file is not there, the empty folder is)';
is $ze->{'Plans/hello.txt'}{data}, 'other'; is $ze->{'notes.txt'}{data}, "notes\n", 'the bytes from the blobs';
$ann->post_ok('/zip' => { %origin, %j } => form => { id => [ $S->resolve($ANN, 'Photos/Trip')->{item_id}, $S->resolve($ANN, 'top.txt')->{item_id} ], back => '' })->status_is(200)->content_type_is('application/zip');
is_deeply [ sort keys %{ zip_entries($ann->tx->res->body) } ], [ 'Photos/Trip/', 'Photos/Trip/Day 1/', 'Photos/Trip/Day 1/a.jpg', 'Photos/Trip/Empty/', 'Photos/Trip/b.jpg', 'top.txt' ], 'by ids, from the top: whole paths';
$ann->post_ok('/zip' => \%origin => form => { path => 'top.txt', back => '' })->status_is(200)->content_is('top')->header_like('Content-Disposition' => qr/filename="top\.txt"/, 'one file alone: the file');
$ann->post_ok('/zip' => { %origin, %j } => form => { path => [ 'top.txt', 'nope' ], back => '' })->status_is(400)->json_is('/error' => 'nope is not there any more');
{ my $capped = fresh(as => 'a' x 48, fcfg => { max_zip_mb => 1 }); spew_atomic($S->tmp_path($ANN, my $u = $S->fresh_uuid), 'B' x 1572864); my $bigrow = $S->new_file($R, 'big.bin'); CORE::rename($S->tmp_path($ANN, $u), $S->tmp_path($ANN, $bigrow->{blob})); $S->commit_blob($bigrow);
  $capped->post_ok('/zip' => { %origin, %j } => form => { path => [ 'big.bin', 'top.txt' ], back => '' })->status_is(400)->json_like('/error' => qr/^that is 1\.5 MB together; one download is limited to 1 MB/, 'over the cap'); $S->destroy($bigrow) }

# ---- dot names: stored, served, hidden from the lists unless ?all=1 ----------------------------------------------------------------------------
my $ds = put($R, '.DS_Store', 'mac'); my $ad = put($reports, '._quarter.pdf', 'apple double');
$ann->get_ok('/api/list?path=')->json_is('/total' => 4); ok !(grep { $_->{name} eq '.DS_Store' } @{ $ann->tx->res->json->{items} }), '.DS_Store is not listed';
$ann->get_ok('/api/list?path=&all=1')->json_is('/total' => 5); ok((grep { $_->{name} eq '.DS_Store' } @{ $ann->tx->res->json->{items} }), '?all=1 shows it');
$ann->get_ok('/')->element_exists_not(qq{a.name[href="/d/$ds->{item_id}"]}); $ann->get_ok('/?all=1')->element_exists(qq{a.name[href="/d/$ds->{item_id}"]}, 'the page too (the row by its id)');
$ann->get_ok('/d/.DS_Store')->status_is(200)->content_is('mac', 'served by its exact path'); $ann->get_ok('/d/Work/Reports/._quarter.pdf')->status_is(200)->content_is('apple double');
$ann->get_ok('/api/find?q=DS_Store')->json_is('/total' => 0, 'find leaves the dot names out, as the listings do (?all=1 is the page\'s alone)');
$ann->post_ok('/zip' => \%origin => form => { path => 'Work/Reports', back => 'Work' })->status_is(200); is_deeply [ sort keys %{ zip_entries($ann->tx->res->body) } ], [ 'Reports/' ], 'the zip leaves dot names out, as the page does';
$S->destroy($ds); $S->destroy($ad);

# ---- an account still in the old tree layout (carol): 503 with the words everywhere but the health check; the sync page ------------
my $carol = fresh(as => 'c' x 48);
$carol->get_ok('/')->status_is(503)->header_is('Retry-After' => 600)->content_like(qr/^this folder has not been converted yet: sudo hearth drive convert$/m, 'the page: 503 with the words to run');
$carol->get_ok('/api/list?path=')->status_is(503)->json_is('/error' => 'this folder has not been converted yet: sudo hearth drive convert', 'the API form says it in JSON');
$carol->get_ok('/api/find?q=hers')->status_is(503)->json_like('/error' => qr/not been converted/, 'the search\'s files source too');
$carol->post_ok('/upload' => \%origin => form => { dir => '', file => { content => 'x', filename => 'x.txt' } })->status_is(503, 'nothing is written'); ok -f "$root/$CAROL/hers.txt" && !-e "$root/$CAROL/blobs", 'her tree is untouched';
$carol->get_ok('/healthz')->status_is(200, 'the health check answers');
is $S->layout_of($CAROL), 'tree'; is $S->layout_of($BOB), 'blobs-v1', 'bob, with no folder yet, is born in blobs-v1'; ok -d "$root/$BOB" && -f "$root/$BOB/.hearth-layout", 'his visit above made it, with the marker';
$ann->get_ok('/sync')->status_is(200)->content_like(qr/not switched on here/)->content_like(qr/sudo hearth enable webdav/)->content_unlike(qr{webdav\.home\.test}, 'without the webdav feature the sync page says what turns it on');
fresh(as => 'a' x 48, features => { webdav => { enabled => 1 } })->get_ok('/sync' => { 'X-Forwarded-Proto' => 'https' })->status_is(200)->content_like(qr{Address:   https://webdav\.home\.test/\nUsername:  ann\@home\.test})->content_like(qr{davs://webdav\.home\.test/})->content_unlike(qr/not switched on/, 'with it: the address');

# ---- the usage: the rows are the truth, for the page and for Hearth::Quotas (the login nodes, the API) -------------------------------------------
my ($bytes, $files) = $S->usage($ANN);
is_deeply Hearth::Quotas->new(dbh => $dbh)->usage_for('drive', $ANN), { bytes => $bytes, items => $files, age => 0 }, 'Hearth::Quotas reads the rows (the admin page, the API)';
$dbh->do('INSERT INTO drive.usage (account_id, bytes, files) VALUES (?, 5, 1) ON CONFLICT (account_id) DO UPDATE SET bytes = 5, files = 1', undef, $CAROL);
is $dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ? AND parent_id IS NULL AND length(name) = 0', undef, $CAROL), 0, 'carol (a tree-layout account) got no root row from the page: 503 before anything';
is_deeply Hearth::Quotas->new(dbh => $dbh)->usage_for('drive', $CAROL), { bytes => 5, items => 1, age => 0 }, 'a tree-layout account: the old running total until it is converted';
is_deeply $S->file_counts, { $ANN => $files, (map { $_ => ($S->usage($_))[1] } grep { ($S->usage($_))[1] } $BOB) }, 'file_counts: who has file rows';
$ann->get_ok('/')->status_is(200); like $ann->tx->res->dom->at('.storage__text')->text, qr/^\d+ (?:B|KB) used$/, 'the bar';

# ---- maintenance: 503 everywhere but the health and the metrics; the fsck gauges ---------------------------------------------------------------
$S->set_maintenance(1); $ann->app->{maintenance_at} = 0;
$ann->get_ok('/')->status_is(503)->header_is('Retry-After' => 120)->content_like(qr/Drive is being upgraded/); $ann->get_ok('/api/list?path=' => \%j)->status_is(503)->json_is('/error' => 'Drive is being upgraded, back in a few minutes'); $ann->get_ok('/healthz')->status_is(200);
$S->set_maintenance(0); $ann->app->{maintenance_at} = 0; $ann->get_ok('/')->status_is(200);
$ann->get_ok('/metrics')->status_is(200)->content_like(qr/^hearth_drive_orphans\{app="drive"\} 0$/m)->content_like(qr/^hearth_drive_tmp_stale\{app="drive"\} 0$/m)->content_like(qr/^hearth_drive_fsck_timestamp_seconds\{app="drive"\} 0$/m, 'the gauges: 0 before any fsck');
$S->set_fsck_result({ accounts => 1, orphans => 2, tmp_stale => 1, missing => 0, size_mismatch => 0, strays => 0, ok => 0 });
$ann->get_ok('/metrics')->content_like(qr/^hearth_drive_orphans\{app="drive"\} 2$/m)->content_like(qr/^hearth_drive_tmp_stale\{app="drive"\} 1$/m)->content_like(qr/^hearth_drive_fsck_timestamp_seconds\{app="drive"\} \d{10}$/m, 'what the last fsck found');
$dbh->do("DELETE FROM drive.settings WHERE key = 'fsck'");

# ---- the API: Hearth::API::App relayed to THIS drive app, with id= beside path= ----------------------------------------------------------------
SKIP: {
    require Hearth::API::App; require Hearth::API::Relay; require Mojo::IOLoop; require Mojo::Server::Daemon; require IO::Socket::IP;
    { package ApiStore; sub new { bless {}, shift } sub api_token_resolve ($self, $raw) { return $ids->api_token_resolve($raw) } sub _audit ($self, @a) { 1 } sub count_sessions ($self) { 1 } sub find ($self, $email) { $ids->find($email) } sub dbh { undef } }
    my $s = IO::Socket::IP->new(LocalHost => '127.0.0.1', LocalPort => 0, Listen => 1, ReuseAddr => 1) or skip "no port: $@", 1; my $dport = $s->sockport; close $s;
    my $daemon = Mojo::Server::Daemon->new(app => $ann->app, listen => [ "http://127.0.0.1:$dport" ], silent => 1)->start;
    my $t = Test::Mojo->new('Hearth::API::App');
    $t->ua->ioloop(Mojo::IOLoop->singleton); $t->ua->server->ioloop(Mojo::IOLoop->singleton);
    my $api = $t->app;
    $api->hearth({ base_domain => 'home.test', features => { api => {}, identity => {}, web => {}, drive => { enabled => 1 } } });
    $api->identity(ApiStore->new);
    $api->store_for('quotas', 'Hearth::Quotas', Hearth::Quotas->new(dbh => $dbh));
    $api->relay(Hearth::API::Relay->new(app => $api, scheme => 'http', port => $dport, nodes_for => sub ($f) { [ { address => '127.0.0.1', name => 'drive-node' } ] }));
    my %w = (Authorization => 'Bearer ' . ('w' x 48)); my %r = (Authorization => 'Bearer ' . ('r' x 48));
    my $notes = $S->resolve($ANN, 'Work/notes.txt');
    $t->get_ok('/api/v1/drive/list?path=Work' => \%r)->status_is(200)->json_is('/items/0/name' => 'Plans')->json_is('/items/1/id' => $reports->{item_id})->json_is('/items/1/parent_id' => $work->{item_id})->json_is('/items/1/kind' => 'folder')->json_has('/items/1/created')->json_is('/items/2/id' => $notes->{item_id}, 'drive-list: the rows with ids through the relay');
    $t->get_ok("/api/v1/drive/item?id=$notes->{item_id}" => \%r)->status_is(200)->json_is('/path' => 'Work/notes.txt')->json_is('/id' => $notes->{item_id})->json_is('/size' => 6, 'drive-item by id');
    $t->get_ok('/api/v1/drive/item?path=Work%2Fnotes.txt' => \%r)->status_is(200)->json_is('/id' => $notes->{item_id}, 'and by path'); $t->get_ok('/api/v1/drive/item?id=999999' => \%r)->status_is(404)->json_is('/error' => 'no such file or folder', 'an id that is not yours: 404');
    $t->get_ok("/api/v1/drive/file?id=$notes->{item_id}" => \%r)->status_is(200)->content_is("notes\n")->header_like('Content-Disposition' => qr/filename="notes\.txt"/)->header_is('ETag' => qq{"$notes->{blob}-$notes->{mtime}"}, 'drive-download by id: the bytes and the headers through');
    $t->get_ok('/api/v1/drive/file' => \%r)->status_is(400)->json_is('/error' => 'path or id is required: the file inside your folder');
    $t->get_ok("/api/v1/drive/file?id=$notes->{item_id}" => { %r, Range => 'bytes=1-3' })->status_is(206)->header_is('Content-Range' => 'bytes 1-3/6')->content_is('ote', 'drive-download passes a Range through: 206 from the drive');
    $t->post_ok('/api/v1/drive/rename' => \%w => json => { id => $notes->{item_id}, name => 'Notes.txt' })->status_is(200)->json_is('/path' => 'Work/Notes.txt')->json_is('/id' => $notes->{item_id}, 'drive-rename by id (a case-only rename of itself)');
    $t->post_ok('/api/v1/drive/rename' => \%w => json => { name => 'x' })->status_is(400)->json_is('/error' => 'path or id is required: the file or folder to rename');
    $t->post_ok('/api/v1/drive/mkdir' => \%w => json => { dir => 'Work', name => 'Api' })->status_is(200)->json_like('/id' => qr/^\d+$/)->json_is('/path' => 'Work/Api'); my $apid = $t->tx->res->json->{id};
    $t->post_ok('/api/v1/drive/move' => \%w => json => { ids => [ $notes->{item_id} ], to => 'Work/Api' })->status_is(200)->json_is('/done' => [ 'Work/Notes.txt' ])->json_is('/ids' => [ $notes->{item_id} ], 'drive-move by ids');
    $t->post_ok('/api/v1/drive/move' => \%w => json => { paths => [ 'Work/Api/Notes.txt' ], ids => [ $apid ], to => 'Work' })->status_is(200)->json_is('/count' => 1)->json_is('/failed/0/why' => 'it is there already', 'paths and ids together, each on its own');
    $t->post_ok('/api/v1/drive/move' => \%w => json => { to => 'Work' })->status_is(400)->json_is('/error' => 'paths or ids is required: one or more items inside your folder');
    $t->delete_ok("/api/v1/drive/item?id=$apid" => \%w)->status_is(200)->json_is('/ids' => [ $apid ])->json_is('/trashed' => 1, 'drive-delete by id');
    $t->get_ok('/api/v1/drive/trash' => \%r)->status_is(200)->json_is('/items/0/id' => $apid)->json_is('/items/0/deleted_from' => $work->{item_id})->json_like('/items/0/deleted_at' => qr/^\d{4}-/)->json_is('/items/0/is_dir' => Mojo::JSON->true, 'drive-trash: ids, deleted_at, deleted_from');
    $t->post_ok('/api/v1/drive/trash/restore' => \%w => json => { id => $apid })->status_is(200)->json_is('/id' => $apid)->json_is('/path' => 'Work/Api', 'drive-restore by id');
    $t->delete_ok("/api/v1/drive/item?id=$apid" => \%w)->status_is(200); $t->delete_ok("/api/v1/drive/trash/-?id=$apid" => \%w)->status_is(200)->json_is('/id' => $apid)->json_is('/name' => 'Api', 'drive-destroy by id, the name standing for nothing'); ok !$S->item($apid), 'gone';
    $t->post_ok('/api/v1/drive/shares' => \%w => json => { id => $notes->{item_id}, expires_days => 1 })->status_is(200)->json_is('/id' => $notes->{item_id})->json_like('/url' => qr{^http://drive\.home\.test/s/}, 'drive-share by id'); my $atok = $t->tx->res->json->{token};
    { my $l = $t->tx->res->json->{links}; is scalar @$l, 1, 'the item\'s links come with the answer'; is $l->[0]{token}, $atok; is $l->[0]{path}, 'Work/Notes.txt'; is $l->[0]{id}, $notes->{item_id}; is $l->[0]{kind}, 'file';
      like $l->[0]{expires_at}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'expires_at ISO 8601 UTC'; like $l->[0]{expires}, qr/^expires \d{4}-/, 'and in words'; like $l->[0]{created_at}, qr/T.*Z$/; is $l->[0]{downloads}, 0; ok !$l->[0]{expired}; is $l->[0]{url}, "http://drive.home.test/s/$atok", 'the same row drive-shares lists' }
    $t->post_ok('/api/v1/drive/shares' => \%w => json => { id => $notes->{item_id}, expires_days => 0 })->status_is(200); my $never = $t->tx->res->json->{token};
    { my ($n) = grep { $_->{token} eq $never } @{ $t->tx->res->json->{links} }; is scalar @{ $t->tx->res->json->{links} }, 2, 'a second link: both rows come back'; is $n->{expires_at}, undef, 'one that never expires: expires_at null'; is $n->{expires}, 'never expires', 'and the words say so' }
    $t->get_ok('/api/v1/drive/shares' => \%r)->status_is(200); { my ($row) = grep { $_->{token} eq $atok } @{ $t->tx->res->json->{links} }; is_deeply [ sort keys %$row ], [ sort qw(token url path id kind expires expires_at expired downloads since created_at) ], 'drive-shares: the same keys' }
    $t->delete_ok("/api/v1/drive/shares/$never" => \%w)->status_is(200)->json_is('/ok' => Mojo::JSON->true, 'the never-expiring one taken back');
    $pub->get_ok("/s/$atok")->status_is(200)->content_is("notes\n", 'the link works');
    $t->post_ok('/api/v1/drive/grants' => \%w => json => { id => $notes->{item_id}, email => 'bob@home.test' })->status_is(200)->json_is('/id' => $notes->{item_id})->json_is('/people/0/address' => 'bob@home.test', 'drive-grant by id');
    $t->get_ok('/api/v1/drive/shares' => \%r)->status_is(200)->json_is('/links/0/id' => $notes->{item_id})->json_is('/links/0/path' => 'Work/Notes.txt')->json_is('/people/0/id' => $notes->{item_id});
    # an upload in parts through the API (drive-upload-start|part|finish|cancel): the parts as raw PUT bodies the relay streams through
    {
        require Digest::SHA;
        local $ann->app->hearth->{features}{drive}{max_file_mb} = 4; local $ann->app->hearth->{features}{drive}{upload_part_mb} = 1;
        my $bytes = join '', map { chr(($_ * 13) % 256) } 1 .. 2_300_000;
        my $sha = Digest::SHA::sha256_hex($bytes);
        my %o = (%w, 'Content-Type' => 'application/octet-stream');
        my $part = sub ($n) { substr($bytes, ($n - 1) * 1048576, 1048576) };
        $t->post_ok('/api/v1/drive/uploads' => \%w => json => { parent_id => $work->{item_id}, name => 'big.bin', size => length $bytes, sha256 => $sha })->status_is(201)->json_like('/upload_id' => qr/^[A-Za-z0-9]{24}$/)->json_is('/part_size' => 1048576)->json_is('/parts' => 3)->json_is('/path' => 'Work/big.bin')->json_is('/parent_id' => $work->{item_id})->json_like('/expires' => qr/^\d{4}-\d\d-\d\dT/, 'drive-upload-start by parent_id: the id, the part size, the count');
        my $uid = $t->tx->res->json->{upload_id};
        $t->put_ok("/api/v1/drive/uploads/$uid/1" => \%o => $part->(1))->status_is(200)->json_is('/received' => [1])->json_is('/missing' => [2, 3], 'part 1 by a raw PUT through the relay');
        $t->put_ok("/api/v1/drive/uploads/$uid/3" => \%o => $part->(3))->status_is(200)->json_is('/received' => [1, 3])->json_is('/missing' => [2]);
        # where it stands, for a client resuming: the parts there and missing, the size and sha256 start was told; a read token may ask
        $t->get_ok("/api/v1/drive/uploads/$uid" => \%r)->status_is(200)->json_is('/upload_id' => $uid)->json_is('/name' => 'big.bin')->json_is('/size' => length $bytes)->json_is('/part_size' => 1048576)->json_is('/parts' => 3)
          ->json_is('/received' => [1, 3])->json_is('/missing' => [2])->json_is('/sha256' => $sha)->json_like('/expires' => qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'drive-upload-status');
        $t->get_ok('/api/v1/drive/uploads/' . ('z' x 24) => \%r)->status_is(404)->json_is('/error' => 'no such upload', 'an unknown upload: 404');
        $t->post_ok("/api/v1/drive/uploads/$uid/finish" => \%w)->status_is(409)->json_is('/error' => 'missing parts: 2 (of 3)', 'finish before every part: 409 naming the missing');
        $t->put_ok("/api/v1/drive/uploads/$uid/2" => \%o => 'short')->status_is(400)->json_is('/error' => 'part 2 is 1048576 bytes, got 5', 'a part of the wrong length');
        $t->put_ok("/api/v1/drive/uploads/$uid/2" => \%o => $part->(2))->status_is(200)->json_is('/missing' => []);
        $t->put_ok("/api/v1/drive/uploads/$uid/2" => \%o => $part->(2))->status_is(200)->json_is('/missing' => [], 'a part sent twice is fine');
        $t->post_ok("/api/v1/drive/uploads/$uid/finish" => \%w)->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/name' => 'big.bin')->json_is('/path' => 'Work/big.bin')->json_is('/size' => length $bytes)->json_is('/parent_id' => $work->{item_id})->json_is('/sha256' => $sha)->json_is('/is_dir' => Mojo::JSON->false)->json_like('/modified' => qr/^\d{4}-/, 'finish: the file\'s row');
        my $bid = $t->tx->res->json->{id};
        my $big = $S->item($bid); is slurp($S->blob_path($big)), $bytes, 'the bytes on disk, whole'; ok !$S->upload($ANN, $uid), 'the parts gone';
        $t->get_ok("/api/v1/drive/file?id=$bid" => \%r)->status_is(200); ok $t->tx->res->body eq $bytes, 'and served back through the API';
        $t->get_ok('/api/v1/drive/list?path=Work' => \%r)->status_is(200); ok((grep { $_->{id} == $bid && $_->{size} == length $bytes } @{ $t->tx->res->json->{items} }), 'listed in the folder');
        $t->post_ok("/api/v1/drive/uploads/$uid/finish" => \%w)->status_is(404)->json_is('/error' => 'no such upload', 'finished: the upload is gone');
        $t->get_ok("/api/v1/drive/uploads/$uid" => \%r)->status_is(404, 'and its status is gone with it');
        $t->put_ok('/api/v1/drive/uploads/' . ('z' x 24) . '/1' => \%o => 'x')->status_is(404)->json_is('/error' => 'no such upload', 'an unknown upload');
        # by path, with a sha that will not match: finish refuses, the upload stays, cancel drops it
        $t->post_ok('/api/v1/drive/uploads' => \%w => json => { path => 'Work', name => 'small.bin', size => 3, sha256 => 'ab' x 32 })->status_is(201); my $u2 = $t->tx->res->json->{upload_id};
        $t->put_ok("/api/v1/drive/uploads/$u2/1" => \%o => 'xyz')->status_is(200)->json_is('/missing' => []);
        $t->post_ok("/api/v1/drive/uploads/$u2/finish" => \%w)->status_is(409)->json_is('/error' => 'the bytes do not match the sha256 given');
        $t->delete_ok("/api/v1/drive/uploads/$u2" => \%w)->status_is(200)->json_is('/upload_id' => $u2, 'cancelled'); $t->delete_ok("/api/v1/drive/uploads/$u2" => \%w)->status_is(404, 'and gone');
        # what start refuses: a folder in the way, a size over the drive's cap, no size, a bad name, a folder that is not there
        $t->post_ok('/api/v1/drive/uploads' => \%w => json => { path => 'Work', name => 'Reports', size => 3 })->status_is(409)->json_is('/error' => 'a folder called Reports is there already');
        $t->post_ok('/api/v1/drive/uploads' => \%w => json => { path => 'Work', name => 'huge.bin', size => 5 * 1048576 })->status_is(413)->json_is('/error' => 'that file is bigger than the drive allows (4 MB)');
        $t->post_ok('/api/v1/drive/uploads' => \%w => json => { path => 'Work', name => 'x.bin' })->status_is(400)->json_like('/error' => qr/^the size is the file's length in bytes/);
        $t->post_ok('/api/v1/drive/uploads' => \%w => json => { path => 'Work', name => '.hidden', size => 3 })->status_is(400)->json_is('/error' => 'that file name will not do');
        $t->post_ok('/api/v1/drive/uploads' => \%w => json => { path => 'Nope', name => 'x.bin', size => 3 })->status_is(404)->json_is('/error' => 'no such folder');
        $t->post_ok('/api/v1/drive/uploads' => \%r => json => { path => 'Work', name => 'x.bin', size => 3 })->status_is(403, 'a read token starts nothing');
        $t->delete_ok("/api/v1/drive/item?id=$bid" => \%w)->status_is(200); $t->delete_ok("/api/v1/drive/trash/-?id=$bid" => \%w)->status_is(200);     # tidy
    }
    $t->post_ok('/api/v1/drive/zip' => \%w => json => { ids => [ $notes->{item_id}, $reports->{item_id} ], dir => 'Work' })->status_is(200)->content_type_is('application/zip'); is_deeply [ sort keys %{ zip_entries($t->tx->res->body) } ], [ 'Notes.txt', 'Reports/' ], 'drive-zip by ids (quarter.pdf moved out of Reports above)' or diag explain [ sort keys %{ zip_entries($t->tx->res->body) } ];
    $t->get_ok('/api/v1/drive/find?q=notes' => \%r)->status_is(200)->json_is('/hits/0/id' => $notes->{item_id}, 'drive-find: ids on the hits');
    $t->get_ok('/api/v1/drive/tree?dir=' => \%r)->status_is(200)->json_is('/folders/1/id' => $work->{item_id});
    $t->delete_ok("/api/v1/drive/item?id=$notes->{item_id}" => \%r)->status_is(403, 'a read token writes nothing');
    $t->get_ok('/api/v1/account' => \%r)->status_is(200)->json_is('/drive/webdav_url' => 'https://webdav.home.test/')->json_is('/usage/drive/files' => ($S->usage($ANN))[1])->json_is('/usage/drive/counted_ago' => 0, 'the account answer: the WebDAV address and the usage from the rows');
    $daemon->stop;
}

# ---- the verbs: accounts (the trash from the rows), status (the layouts, the last fsck), fsck (its counts recorded), the doctor's note ---------
spew_atomic("$d/hearth.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { drive: { enabled: true, trash_days: 30 } }\n");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => Hearth::Config->new(conf_path => "$d/hearth.conf") }, 'Hearth::CLI';
my $health = { success => 1, status => 200, reason => 'OK', content => qq({"ok":true,"hearthd":"$Hearth::VERSION","db":"ok"}) };
my $m = Hearth::Drive->new(cli => $cli, name => 'drive', config => $cli->{config}, fcfg => { enabled => 1, trash_days => 30 }, runner => sub { (0, '', '') }, http => sub ($url) { $health }, connect => sub { $connect->() }, migrate => sub { () });
$m->{identity} = Hearth::Identity::Store->new(dbh => $dbh); $m->{store} = $S;
my $run = sub (@argv) { my $o = ''; open my $fh, '>', \$o; $cli->{out} = $fh; $cli->{err} = $fh; my $rc = eval { $m->run(@argv) }; my $x = $@; close $fh; $cli->{out} = \*STDOUT; $cli->{err} = \*STDERR; return ($rc, $o, $x) };
$ann->post_ok('/delete' => \%origin => form => { path => 'top.txt' })->status_is(302);
my ($o, $x); ($rc, $o, $x) = $run->('accounts'); is $rc, 0, 'accounts' or diag $x;
like $o, qr/^ann\@home\.test\s+\d+\s+0\.0 MB\s+100 GB\s+1\s+blobs-v1\s+active$/m, 'FILES and TRASH from the rows, the layout' or diag $o;
like $o, qr/^carol\@home\.test\s+0\s+0\.0 MB\s+100 GB\s+0\s+tree\s+active$/m, 'a folder still in the tree layout: no rows to count, said so' or diag $o;
unlike $o, qr/COUNTED/, 'no running total any more';
$cli->{opt}{json} = 1; ($rc, $o, $x) = $run->('accounts'); like $o, qr/"layout" : "blobs-v1"/, 'the layout in the JSON'; delete $cli->{opt}{json};
($rc, $o, $x) = $run->('status'); is $rc, 0, 'status' or diag $x; like $o, qr/^  layout: 2 accounts in blobs-v1, 1 still in the old tree layout \(sudo hearth drive convert\); no fsck yet \(sudo hearth drive fsck\)$/m, 'status says the layouts and that fsck never ran' or diag $o;
like join("\n", @{ $m->check->{notes} }), qr/2 accounts are in the blobs-v1 layout and no fsck yet/, 'the doctor notes it';
like join("\n", @{ $m->check->{notes} }), qr/1 account is still in the old tree layout: the page, WebDAV and the API answer 503 for it until sudo hearth drive convert runs/, 'and the unconverted folder';
($rc, $o, $x) = $run->('fsck'); is $rc, 0, 'fsck clean' or diag "$x\n$o"; like $o, qr/^ann\@home\.test: \d+ files checked, 0 missing, 0 size mismatches, 0 orphan blobs, 0 stale tmp writes, 0 stray entries -- ok$/m, 'clean' or diag $o;
unlike $o, qr/carol/, 'a tree folder is passed over without a word (unless asked for by --account)';
my $fr = $S->fsck_result; ok $fr && $fr->{accounts} == 2 && $fr->{orphans} == 0 && $fr->{ok} && $fr->{at} > time - 60, 'the counts are recorded' or diag explain $fr;
($rc, $o, $x) = $run->('status'); like $o, qr/2 accounts in blobs-v1, 1 still in the old tree layout \(sudo hearth drive convert\); last fsck \d{4}-\d\d-\d\d \d\d:\d\d: 0 orphan blobs, 0 stale tmp writes, 0 missing$/m, 'status shows the last fsck' or diag $o;
is_deeply [ grep { /fsck/ } @{ $m->check->{notes} } ], [], 'no note when fsck is clean';
($rc, $o, $x) = $run->('fsck', '--account', 'carol@home.test'); like $o, qr/^carol\@home\.test: still in the old tree layout, nothing to check \(sudo hearth drive convert\)$/m, 'fsck on a tree folder, asked for';
spew_atomic("$home/blobs/ab/abababab-0000-4000-8000-000000000001", 'orphan'); make_path("$home/blobs/ab"); spew_atomic("$home/blobs/ab/abababab-0000-4000-8000-000000000001", 'orphan');
($rc, $o, $x) = $run->('fsck'); is $rc, 1, 'an orphan: exit 1'; is $S->fsck_result->{orphans}, 1, 'recorded';
$ann->get_ok('/metrics')->content_like(qr/^hearth_drive_orphans\{app="drive"\} 1$/m, 'and in the gauge'); like join("\n", @{ $m->check->{notes} }), qr/found 1 orphans/, 'and the doctor says so';
($rc, $o, $x) = $run->('fsck', '--fix'); like $o, qr/\d+ fixed/, 'fixed' or diag $o; is $S->fsck_result->{orphans}, 0, 'the counts after --fix'; ok -e "$home/lost/abababab-0000-4000-8000-000000000001", 'the orphan set aside';
$dbh->do(q{UPDATE drive.settings SET value = regexp_replace(value, '"at":\d+', '"at":1') WHERE key = 'fsck'}); is $S->fsck_result->{at}, 1;
($rc, $o, $x) = $run->('fsck', '--account', 'ann@home.test'); is $rc, 0; is $S->fsck_result->{at}, 1, 'one account alone records nothing (the gauges are the whole realm\'s)';

# ---- encryption at rest through the page: an upload stored encrypted, the download streamed by the daemon (Range, HEAD, the quick
# view's policy, never X-Accel-Redirect for an encrypted blob), a plain blob still by X-Accel, the zip, a damaged blob a 500 that names it
{
    require Hearth::Drive::Crypt;
    my $sec = "$d/esecrets"; make_path($sec); local $ENV{HEARTH_SECRETS_DIR} = $sec;
    spew_atomic("$sec/drive.key", Hearth::Drive::Crypt::key_to_text(Hearth::Drive::Crypt::random_key()) . "\n", 0600);
    delete $S->{key}; $S->encrypt(0);
    my $oldplain = put($S->root_of($ANN), 'top.txt', 'top');          # written before the switch
    my $ea = fresh(as => 'a' x 48, fcfg => { encrypt => 1 });
    my $plain = join '', map { chr(($_ * 31 + 7) % 256) } 0 .. 199_999;
    $ea->post_ok('/upload' => { %origin, %j } => form => { dir => '', file => [ { content => $plain, filename => 'enc.bin' }, { content => "\xff\xd8\xff" . ('j' x 70000), filename => 'enc.jpg' } ] })->status_is(200)->json_is('/uploaded' => 2);
    ok $S->encrypt, 'the app turned its store\'s encryption on (features.drive.encrypt)';
    my $enc = $S->resolve($ANN, 'enc.bin'); my $jpg = $S->resolve($ANN, 'enc.jpg');
    is $enc->{size}, 200_000, 'the row: the plaintext size'; ok $S->blob_encrypted($enc) && $S->blob_encrypted($jpg), 'both stored encrypted';
    is substr(blob_bytes($enc), 0, 11), 'HEARTHBLOB1', 'the blob begins with the header'; ok index(blob_bytes($enc), substr($plain, 1000, 200)) < 0, 'no plaintext on the disk';
    $ea->get_ok("/d/$enc->{item_id}")->status_is(200)->header_is('Content-Length' => 200_000)->header_is('Accept-Ranges' => 'bytes')->header_is('ETag' => qq{"$enc->{blob}-$enc->{mtime}"}, 'the row\'s ETag')
       ->header_like('Content-Disposition' => qr/^attachment; filename="enc\.bin"/); is $ea->tx->res->body, $plain, 'the whole file, decrypted by the daemon';
    $ea->get_ok("/d/$enc->{item_id}" => { Range => 'bytes=70000-140000' })->status_is(206)->header_is('Content-Range' => 'bytes 70000-140000/200000')->header_is('Content-Length' => 70001);
    is $ea->tx->res->body, substr($plain, 70000, 70001), 'a range across chunk boundaries';
    $ea->get_ok("/d/$enc->{item_id}" => { Range => 'bytes=65530-65541' })->status_is(206); is $ea->tx->res->body, substr($plain, 65530, 12), 'a range on both sides of one boundary';
    $ea->get_ok("/d/$enc->{item_id}" => { Range => 'bytes=-10' })->status_is(206)->header_is('Content-Range' => 'bytes 199990-199999/200000'); is $ea->tx->res->body, substr($plain, -10), 'a suffix range';
    $ea->get_ok("/d/$enc->{item_id}" => { Range => 'bytes=199990-' })->status_is(206); is $ea->tx->res->body, substr($plain, 199990), 'an open range';
    $ea->get_ok("/d/$enc->{item_id}" => { Range => 'bytes=300000-' })->status_is(416)->header_is('Content-Range' => 'bytes */200000', 'past the end: 416');
    $ea->get_ok("/d/$enc->{item_id}" => { 'If-None-Match' => qq{"$enc->{blob}-$enc->{mtime}"} })->status_is(304, 'a fresh client: 304');
    $ea->head_ok("/d/$enc->{item_id}")->status_is(200)->header_is('Content-Length' => 200_000)->content_is('', 'HEAD: the length, no body');
    $ea->get_ok("/d/$enc->{item_id}" => { 'X-Hearth-Accel' => 1 })->status_is(200)->header_is('X-Accel-Redirect' => undef, 'through nginx: no X-Accel-Redirect for an encrypted blob (nginx cannot decrypt)');
    is $ea->tx->res->body, $plain, 'the daemon streams it';
    my $top = $S->item($oldplain->{item_id}); ok !$S->blob_encrypted($top), 'top.txt was written before: plain';
    $ea->get_ok("/d/$top->{item_id}" => { 'X-Hearth-Accel' => 1 })->status_is(200)->content_is('')->header_like('X-Accel-Redirect' => qr{^/_hearth/blob/}, 'a plain blob: X-Accel-Redirect as before');
    $ea->get_ok("/d/$jpg->{item_id}?inline=1")->status_is(200)->content_type_is('image/jpeg')->header_like('Content-Disposition' => qr/^inline; /)->header_like('Content-Security-Policy' => qr/^sandbox;/, 'the quick view: inline, with the policy');
    is length $ea->tx->res->body, 70003; is substr($ea->tx->res->body, 0, 3), "\xff\xd8\xff", 'the picture\'s bytes';
    # the zip: an encrypted file and a plain one side by side
    $ea->post_ok('/zip' => { %origin, %j } => form => { id => [ $enc->{item_id}, $top->{item_id} ], back => '' })->status_is(200)->content_type_is('application/zip');
    my $ze = zip_entries($ea->tx->res->body); is $ze->{'enc.bin'}{data}, $plain, 'the zip carries the decrypted bytes'; is $ze->{'top.txt'}{data}, 'top', 'and the plain file beside it';
    # the index reads the facts from a decrypted copy, then removes it
    ok !glob("$root/$ANN/tmp/*.plain-*"), 'no decrypted copy left in tmp/ by the upload\'s extraction';
    # a damaged blob: a 500 that names it (the uuid, never the file's name), never a wrong byte
    { my $b = blob_bytes($enc); substr($b, 30, 1) ^.= "\x01"; spew_atomic($S->blob_path($enc), $b) }
    $ea->get_ok("/d/$enc->{item_id}")->status_is(500)->content_like(qr/the file \Q$enc->{blob}\E cannot be read: chunk 0 fails its check/, 'a damaged first chunk: 500 naming the blob');
    $ea->get_ok("/d/$enc->{item_id}" => { Range => 'bytes=0-9' })->status_is(500);
    # the encrypted file renamed into a folder and shared by link: the public link streams it too
    my $tok = $S->create_share($ANN, 'enc.jpg', 'file', 0, item_id => $jpg->{item_id});
    my $pub = fresh(fcfg => { encrypt => 1 }); $pub->get_ok("/s/$tok" => { 'X-Hearth-Accel' => 1 })->status_is(200)->header_is('X-Accel-Redirect' => undef); is length $pub->tx->res->body, 70003, 'a public link streams an encrypted file';
    $S->destroy($enc); $S->destroy($jpg); $S->destroy($top); fresh(as => 'a' x 48)->get_ok('/healthz'); $S->encrypt(0);
}

done_testing;
