# Copy and move in the drive (docs/drive.md "Copy and move"): Hearth::Drive::Store::copy -- the one implementation the page's /copy,
# the API's drive-copy and WebDAV's COPY share -- on a throwaway PostgreSQL cluster (skipped where none is installed): a file and a
# folder copied to new rows and new blobs, the modified time kept, nothing of the original's links, a folder whole or not at all,
# an encrypted blob copied under its own key (and a plain one encrypted on the way when the store encrypts); then the page's /copy
# (the same folder and a taken name give "name (2).ext", renamed, to_id, the quota and the size cap weighed first, a folder into
# itself) and /move's additions (to_id, on_conflict=rename, items), uploads' on_conflict (replace|rename|fail, one request and in
# parts), and drive-copy / drive-move / drive-upload through the API's relay.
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
my $port = 57000 + ($$ % 1000);
my $quiet = sub (@cmd) { my $out = `@cmd 2>&1`; return ($? >> 8, $out) };
my ($rc, $out) = $quiet->("$bindir/initdb", '-D', $pgdata, '--auth=trust', '-U', 'postgres', '--no-sync', '-E', 'UTF8', '--locale=C.UTF-8');
($rc, $out) = $quiet->("$bindir/initdb", '-D', $pgdata, '--auth=trust', '-U', 'postgres', '--no-sync', '-E', 'UTF8', '--locale=C') if $rc;
plan skip_all => "initdb does not run here: $out" if $rc;
END { system("$bindir/pg_ctl", '-D', $pgdata, '-m', 'immediate', '-s', 'stop') if defined $pgdata && -f "$pgdata/postmaster.pid" }
($rc, $out) = $quiet->("$bindir/pg_ctl", '-D', $pgdata, '-l', "$d/pg.log", '-w', '-s', '-o', "\"-k $sock -p $port -c listen_addresses='' -c fsync=off -c synchronous_commit=off\"", 'start');
plan skip_all => 'a throwaway postgres would not start: ' . $out if $rc;
my $dbh = DBI->connect("dbi:Pg:dbname=postgres;host=$sock;port=$port", 'postgres', '', { RaiseError => 1, PrintError => 0, AutoCommit => 1, AutoInactiveDestroy => 1, pg_enable_utf8 => 1 });
$dbh->do('SET client_min_messages TO warning');

require Hearth::DB::Schema; require Hearth::Drive::Store; require Hearth::Drive::Index; require Hearth::Drive::App; require Hearth::Drive::Crypt; require Mojo::JSON;
my $schema = Hearth::DB::Schema->new(dbh => $dbh, dir => "$FindBin::Bin/../schema"); $schema->ensure; $schema->apply('identity'); $schema->apply('drive');
my $mk = sub ($email, $name) { $dbh->selectrow_array('INSERT INTO identity.accounts (email, display_name) VALUES (?, ?) RETURNING account_id', undef, $email, $name) };
my ($ANN, $BOB) = ($mk->('ann@home.test', 'Ann'), $mk->('bob@home.test', 'Bob'));
my $root = "$d/root"; make_path($root); chmod 02770, $root; umask 0007;
$ENV{HEARTH_DRIVE_ROOT} = $root;
my $sec = "$d/secrets"; make_path($sec); $ENV{HEARTH_SECRETS_DIR} = $sec;
spew_atomic("$sec/drive.key", Hearth::Drive::Crypt::key_to_text(Hearth::Drive::Crypt::random_key()) . "\n", 0600);
my $S = Hearth::Drive::Store->new(dbh => $dbh, root => $root);
my $IX = Hearth::Drive::Index->new(dbh => $dbh); $IX->catalogue;
sub put ($parent, $name, $bytes, %o) { my $row = $S->new_file($parent, $name, %o); my $w = $S->blob_writer($row); $w->write($bytes); return $S->commit_blob($row) }
sub bytes_of ($row) { my $r = $S->open_blob($S->item($row->{item_id})); my $b = ''; while (length(my $x = $r->read(65536))) { $b .= $x } $r->close; return $b }
sub names ($folder) { return [ map { $_->{name} } @{ $S->children($folder) } ] }

my $R = $S->root_of($ANN);
my $work = $S->make_folder($R, 'Work'); my $photos = $S->make_folder($R, 'Photos'); my $archive = $S->make_folder($R, 'Archive');
my $sub = $S->make_folder($work, 'Sub');
my $chart = put($photos, 'chart-090.png', 'PNG' x 1000, mtime => 1_700_000_000); utime 1_700_000_000, 1_700_000_000, $S->blob_path($chart);
$dbh->do('UPDATE drive.items SET mtime = ? WHERE item_id = ?', undef, 1_700_000_000, $chart->{item_id}); $chart = $S->item($chart->{item_id});
my $report = put($work, 'report.txt', "the report\n");
my $deep = put($sub, 'deep.txt', "deep\n");

# ---- the Store: one implementation -----------------------------------------------------------------------------------------------
{
    my $c = $S->copy($report, $archive);
    ok $c && $c->{item_id} != $report->{item_id}, 'a file copied: a new row';
    isnt $c->{blob}, $report->{blob}, 'its own blob uuid'; is $c->{parent_id}, $archive->{item_id}; is $c->{rel}, 'Archive/report.txt';
    is bytes_of($c), "the report\n", 'the same bytes'; ok -f $S->blob_path($report), 'the original stays';
    isnt((stat $S->blob_path($c))[1], (stat $S->blob_path($report))[1], 'a real copy, not a hard link (another inode)');
    is $c->{mtime}, $report->{mtime}, 'the modified time kept';
    ok !eval { $S->copy($report, $archive); 1 }, 'a taken name dies'; like $@, qr/^exists/;
    my $tok = $S->create_share($ANN, 'Work/report.txt', 'file', 0, item_id => $report->{item_id});
    my $c2 = $S->copy($report, $archive, 'report (2).txt');
    is scalar(grep { ($_->{item_id} // 0) == $c2->{item_id} } @{ $S->shares_of($ANN) }), 0, 'a copy has none of the original\'s links';
    $S->revoke_share($tok);
    my ($b, $f, $n) = $S->subtree_size($work); is_deeply [ $b, $f, $n ], [ 16, 2, 4 ], 'subtree_size: bytes, files, items (the folder too)';
    my $wc = $S->copy($work, $archive, 'Work copy');
    is_deeply names($wc), [ 'Sub', 'report.txt' ], 'a folder copied with what is in it'; is bytes_of($S->resolve($ANN, 'Archive/Work copy/Sub/deep.txt')), "deep\n", 'all the way down';
    isnt $S->resolve($ANN, 'Archive/Work copy/Sub/deep.txt')->{blob}, $deep->{blob}, 'new blobs inside too';
    ok !eval { $S->copy($work, $sub); 1 }, 'a folder into itself'; like $@, qr/into itself/;
    # whole or not at all: a blob missing under the folder -- what was made so far goes again
    my $bad = $S->make_folder($R, 'Bad'); put($bad, 'a.txt', 'a'); my $gone = put($bad, 'b.txt', 'b'); unlink $S->blob_path($gone);
    my $before = ($dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ?', undef, $ANN))[0];
    ok !eval { $S->copy($bad, $archive); 1 }, 'a copy that fails half way dies'; like $@, qr/cannot copy the bytes: the file \S+ is missing/;
    ok !$S->resolve($ANN, 'Archive/Bad'), 'and leaves no half copy'; is +($dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ?', undef, $ANN))[0], $before, 'not a row more';
    ok !grep({ -f } glob("$root/$ANN/tmp/*")), 'nothing left in tmp/';
    $S->destroy($bad); $S->destroy($_) for @{ $S->children($archive) };
}
# ---- encryption at rest: the copy is a blob of its own, under its own key ----------------------------------------------------------
{
    $S->encrypt(1);
    my $plain = join '', map { chr(($_ * 7 + 3) % 256) } 0 .. 150_000;
    my $enc = put($work, 'secret.bin', $plain);
    ok $S->blob_encrypted($enc), 'written encrypted';
    my $c = $S->copy($enc, $archive);
    ok $S->blob_encrypted($c), 'the copy is encrypted'; is $c->{size}, length $plain, 'the plaintext size'; is bytes_of($c), $plain, 'and opens to the same bytes (its key is its own uuid\'s)';
    isnt slurp($S->blob_path($c)), slurp($S->blob_path($enc)), 'not the same ciphertext';
    my $pc = $S->copy($report, $archive, 'report-enc.txt');
    ok !$S->blob_encrypted($report) && $S->blob_encrypted($pc), 'a plain blob copied while the store encrypts: encrypted'; is bytes_of($pc), "the report\n";
    $S->encrypt(0);
    my $back = $S->copy($c, $archive, 'plain-again.bin');
    ok !$S->blob_encrypted($back), 'an encrypted blob copied while the store does not: plain'; is bytes_of($back), $plain;
    $S->destroy($_) for $enc, $c, $pc, $back;
}

# ---- the page's /copy and /move -----------------------------------------------------------------------------------------------------
my $ids;
{
    package FakeIdentity;
    sub new ($class, %o) { bless { %o }, $class }
    sub session ($self, $id) { my $acct = $self->{sessions}{$id} or return undef; return { session_id => $id, %{ $self->{accounts}{$acct} }, expires_at => '2027-01-01 00:00:00+00' } }
    sub touch_session ($self, $id) { 1 }
    sub api_token_resolve ($self, $raw) { return undef unless ($raw // '') eq ('w' x 48); return { kind => 'session', scope => 'write', name => undef, session_id => 'a' x 48, %{ $self->{accounts}{ $self->{ann} } }, roles => ['user'], expires_at => '2027-06-01 00:00:00+00' } }
    sub find ($self, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $self->{accounts} }; return $a }
    sub find_alias ($self, $address) { return undef }
    sub oauth_token ($self, $raw, $kind) { return undef }
    sub count_sessions ($self) { return 1 }
    sub _audit ($self, @a) { 1 }
    sub dbh { undef }
}
$ids = FakeIdentity->new(ann => $ANN, sessions => { ('a' x 48) => $ANN, ('b' x 48) => $BOB },
                         accounts => { $ANN => { account_id => $ANN, email => 'ann@home.test', display_name => 'Ann', status => 'active', roles => 'user' }, $BOB => { account_id => $BOB, email => 'bob@home.test', display_name => 'Bob', status => 'active', roles => '' } });
sub fresh (%o) {
    my $t = Test::Mojo->new('Hearth::Drive::App');
    $t->app->hearth({ base_domain => 'home.test', features => { drive => { max_file_mb => 4, quota => 0, %{ $o{fcfg} // {} } }, login => {} } });
    $t->app->identity($ids); $t->app->store($S); $t->app->file_index($IX);
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->cookie(join '; ', grep { length } ($tx->req->headers->cookie // ''), 'hearth_session=' . $o{as}) if $o{as}; $tx->req->headers->header(Host => 'drive.home.test') });
    return $t;
}
my %h = (Origin => 'https://drive.home.test', Accept => 'application/json');
my $ann = fresh(as => 'a' x 48);
my $T = Mojo::JSON->true; my $F = Mojo::JSON->false;

# the same folder: "name (2).ext", then (3)
$ann->post_ok('/copy' => \%h => form => { id => $chart->{item_id}, to_id => $photos->{item_id} })->status_is(200)->json_is('/ok' => $T)->json_is('/items/0/name' => 'chart-090 (2).png')->json_is('/items/0/renamed' => $T)
    ->json_is('/items/0/source_id' => $chart->{item_id})->json_is('/items/0/parent_id' => $photos->{item_id})->json_is('/items/0/path' => 'Photos/chart-090 (2).png')->json_is('/items/0/kind' => 'image')->json_is('/items/0/is_dir' => $F)
    ->json_is('/items/0/size' => 3000)->json_is('/items/0/modified' => Hearth::Util::iso_time(1_700_000_000))->json_is('/source_ids' => [ $chart->{item_id} ])->json_is('/done' => [ 'Photos/chart-090.png' ])->json_is('/to' => 'Photos')->json_is('/to_id' => $photos->{item_id})
    ->json_is('/files' => 1)->json_is('/bytes' => 3000)->json_is('/notice' => 'chart-090.png copied to Photos.', 'a copy in its own folder: (2), renamed, the modified time kept');
my $c2 = $ann->tx->res->json->{ids}[0]; ok $c2 && $c2 != $chart->{item_id}, 'ids: the copy\'s';
isnt $S->item($c2)->{blob}, $chart->{blob}, 'a new blob'; is bytes_of($S->item($c2)), 'PNG' x 1000;
$ann->post_ok('/copy' => \%h => form => { path => 'Photos/chart-090.png', to => 'Photos' })->status_is(200)->json_is('/items/0/name' => 'chart-090 (3).png', 'again: (3)');
# another folder: free -> the name as it is; taken -> numbered
$ann->post_ok('/copy' => \%h => form => { id => $chart->{item_id}, to => 'Archive' })->status_is(200)->json_is('/items/0/name' => 'chart-090.png')->json_is('/items/0/renamed' => $F, 'another folder, the name free: as it is');
$ann->post_ok('/copy' => \%h => form => { id => $chart->{item_id}, to => '/Archive' })->status_is(200)->json_is('/items/0/name' => 'chart-090 (2).png')->json_is('/items/0/renamed' => $T, 'taken there too: numbered, never overwritten');
# a folder, several at once, the top folder
$ann->post_ok('/copy' => \%h => form => { id => [ $work->{item_id}, $report->{item_id} ], to_id => $archive->{item_id} })->status_is(200)->json_is('/count' => 2)->json_is('/items/0/name' => 'Work')->json_is('/items/0/is_dir' => $T)->json_is('/items/0/size' => undef)
    ->json_is('/items/1/name' => 'report.txt')->json_is('/files' => 3, 'a folder and a file: their files counted');
ok $S->resolve($ANN, 'Archive/Work/Sub/deep.txt'), 'the folder whole';
$ann->post_ok('/copy' => \%h => form => { id => $work->{item_id}, to_id => $sub->{item_id} })->status_is(409)->json_is('/error' => 'a folder cannot be copied into itself', 'into itself: 409');
$ann->post_ok('/copy' => \%h => form => { id => $work->{item_id}, to => '' })->status_is(400)->json_is('/error' => 'say which folder to copy to (/ is My Drive)');
$ann->post_ok('/copy' => \%h => form => { id => $work->{item_id}, to_id => 999999 })->status_is(404)->json_is('/error' => 'no such folder');
$ann->post_ok('/copy' => \%h => form => { id => $work->{item_id}, to_id => $report->{item_id} })->status_is(404, 'a file is no folder');
$ann->post_ok('/copy' => \%h => form => { id => $R->{item_id}, to => 'Archive' })->status_is(400, 'the top folder is no item to copy');
fresh(as => 'b' x 48)->post_ok('/copy' => \%h => form => { id => $chart->{item_id}, to => '/' })->status_is(404, 'another account\'s item: 404');
fresh(as => 'b' x 48)->post_ok('/copy' => \%h => form => { path => 'x', to_id => $photos->{item_id} })->status_is(404, 'into another account\'s folder: 404');
# weighed first: the quota (507) and the size cap (413) -- nothing copied
{
    my $used = ($S->usage($ANN))[0];
    my $q = fresh(as => 'a' x 48, fcfg => { quota => '1M' });
    $S->set_quota($ANN, 1);     # 1 MB
    my $big = put($archive, 'big.bin', 'x' x (1048576 - $used - 10));
    my $n = ($dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ?', undef, $ANN))[0];
    $q->post_ok('/copy' => \%h => form => { id => $big->{item_id}, to => 'Archive' })->status_is(507)->json_like('/error' => qr/^the copy \(.+\) would take you over your quota of 1 MB: .+ left$/, 'over the quota: 507 in words');
    is +($dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ?', undef, $ANN))[0], $n, 'nothing copied';
    $q->post_ok('/copy' => { Origin => 'https://drive.home.test' } => form => { id => $big->{item_id}, to => 'Archive' })->status_is(507, 'the page without scripts: the same refusal');
    $S->clear_quota($ANN); $S->destroy($big);
    my $c = fresh(as => 'a' x 48, fcfg => { max_copy_items => 2 });
    $c->post_ok("/copy" => \%h => form => { id => $work->{item_id}, to => "Archive" })->status_is(413)->json_like('/error' => qr/more than one copy may hold \(2 GB, 2 items\): copy the folders inside it one at a time$/, 'too many items: 413');
    fresh(as => 'a' x 48, fcfg => { max_copy_mb => 1 })->post_ok('/copy' => \%h => form => { id => $work->{item_id}, to => 'Archive' })->status_is(200, 'within the cap');
}
# the page without scripts: back to the folder with the notice
$ann->post_ok('/copy' => { Origin => 'https://drive.home.test' } => form => { id => $report->{item_id}, to => 'Work', back => 'Work' })->status_is(302)->header_is(Location => '/f/Work');
$ann->get_ok('/f/Work')->content_like(qr/report\.txt copied to Work\./);
ok $S->resolve($ANN, 'Work/report (2).txt'), 'there';
$ann->get_ok('/')->status_is(200)->element_exists('form#sel button.selbar__copy[formaction="/copy"]', 'the selection bar: Copy beside Move')->element_exists('#rowpop form[action="/move"] button[formaction="/copy"]', 'the row menu: Copy beside Move');

# ---- /move: to_id, on_conflict=rename, items ------------------------------------------------------------------------------------------
{
    my $m = put($R, 'm.txt', 'm'); put($archive, 'm.txt', 'other');
    $ann->post_ok('/move' => \%h => form => { id => $m->{item_id}, to_id => $archive->{item_id} })->status_is(409)->json_is('/error' => 'there is already something called m.txt there', 'a name taken: refused by default');
    $ann->post_ok('/move' => \%h => form => { id => $m->{item_id}, to_id => $archive->{item_id}, on_conflict => 'rename' })->status_is(200)->json_is('/ids' => [ $m->{item_id} ])->json_is('/items/0/id' => $m->{item_id})
        ->json_is('/items/0/name' => 'm (2).txt')->json_is('/items/0/renamed' => $T)->json_is('/items/0/parent_id' => $archive->{item_id})->json_is('/to_id' => $archive->{item_id}, 'on_conflict=rename: the next free name, the same id');
    is bytes_of($S->item($m->{item_id})), 'm', 'the same bytes, the same blob'; is $S->item($m->{item_id})->{blob}, $m->{blob};
    $ann->post_ok('/move' => \%h => form => { id => $m->{item_id}, to => '/' })->status_is(200)->json_is('/items/0/name' => 'm (2).txt')->json_is('/items/0/renamed' => $F, 'back to the top by path');
    $ann->post_ok('/move' => \%h => form => { id => $m->{item_id}, to => '/', on_conflict => 'maybe' })->status_is(400)->json_is('/error' => 'on_conflict is fail or rename');
    $ann->post_ok('/move' => \%h => form => { id => $m->{item_id}, to => '' })->status_is(200)->json_is('/ok' => $F)->json_is('/notice' => 'Say which folder to move to (/ is My Drive).', 'an empty box: as before');
}

# ---- uploads: on_conflict=replace (the default, as before), rename ("name (2).ext", copy's numbering), fail (409, nothing written) ---------
{
    my $up = $S->make_folder($R, 'Up');
    my $first = put($up, 'u.txt', 'one');
    my $file = sub ($name, $bytes) { return { content => $bytes, filename => $name } };
    $ann->post_ok('/upload' => \%h => form => { id => $up->{item_id}, file => $file->('u.txt', 'two') })->status_is(200)->json_is('/uploaded' => 1)->json_is('/items/0/id' => $first->{item_id})->json_is('/items/0/name' => 'u.txt')
        ->json_is('/items/0/renamed' => $F)->json_is('/items/0/requested_name' => 'u.txt')->json_is('/on_conflict' => 'replace', 'no on_conflict: replaced, the same id (as before)');
    is bytes_of($S->item($first->{item_id})), 'two', 'the new bytes';
    $ann->post_ok('/upload' => \%h => form => { id => $up->{item_id}, on_conflict => 'rename', file => [ $file->('u.txt', 'three'), $file->('u.txt', 'four'), $file->('new.txt', 'n') ] })->status_is(200)->json_is('/uploaded' => 3)
        ->json_is('/items/0/name' => 'u (2).txt')->json_is('/items/0/renamed' => $T)->json_is('/items/0/requested_name' => 'u.txt')->json_is('/items/0/path' => 'Up/u (2).txt')
        ->json_is('/items/1/name' => 'u (3).txt', 'the same name twice in one request: (2), then (3)')->json_is('/items/2/name' => 'new.txt')->json_is('/items/2/renamed' => $F)->json_is('/on_conflict' => 'rename');
    is bytes_of($S->item($first->{item_id})), 'two', 'the old file untouched'; is bytes_of($S->resolve($ANN, 'Up/u (3).txt')), 'four';
    my $n = ($dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ?', undef, $ANN))[0];
    $ann->post_ok('/upload' => \%h => form => { id => $up->{item_id}, on_conflict => 'fail', file => [ $file->('fresh.txt', 'f'), $file->('u.txt', 'five') ] })->status_is(409)
        ->json_is('/error' => 'there is already something called u.txt there (on_conflict=fail): nothing was uploaded', 'fail: 409 naming the taken name');
    is +($dbh->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ?', undef, $ANN))[0], $n, 'nothing written, not even the free one';
    $ann->post_ok('/upload' => \%h => form => { id => $up->{item_id}, on_conflict => 'FAIL', file => $file->('fresh.txt', 'f') })->status_is(200)->json_is('/items/0/name' => 'fresh.txt')->json_is('/on_conflict' => 'fail', 'fail with every name free: in (case does not matter)');
    $ann->post_ok('/upload' => \%h => form => { dir => 'Up', on_conflict => 'fail', tree => 1, file => $file->('Deep/x.txt', 'x') })->status_is(200, 'fail with a tree: a folder not there yet is no conflict');
    $ann->post_ok('/upload' => \%h => form => { dir => 'Up', on_conflict => 'fail', tree => 1, file => $file->('Deep/x.txt', 'x') })->status_is(409)->json_like('/error' => qr{^there is already something called Deep/x\.txt there}, 'and once it is: 409 with its path');
    $ann->post_ok('/upload' => \%h => form => { dir => 'Up', on_conflict => 'rename', tree => 1, file => $file->('Deep/x.txt', 'y') })->status_is(200)->json_is('/items/0/path' => 'Up/Deep/x (2).txt', 'rename inside a tree');
    $S->make_folder($up, 'dir.txt');
    $ann->post_ok('/upload' => \%h => form => { id => $up->{item_id}, on_conflict => 'rename', file => $file->('dir.txt', 'd') })->status_is(200)->json_is('/items/0/name' => 'dir (2).txt', 'a folder of the name: rename steps past it');
    $ann->post_ok('/upload' => \%h => form => { id => $up->{item_id}, on_conflict => 'maybe', file => $file->('z.txt', 'z') })->status_is(400)->json_is('/error' => 'on_conflict is replace, rename or fail');
    # an upload in parts: the choice made at the finish (its own, else start's, else replace); fail keeps the parts
    my $start = sub (%f) { $ann->post_ok('/uploads' => \%h => form => { id => $up->{item_id}, name => 'u.txt', size => 3, %f })->status_is(201); return $ann->tx->res->json->{upload_id} };
    my $u1 = $start->();
    $ann->put_ok("/uploads/$u1/1" => { %h, 'Content-Type' => 'application/octet-stream' } => 'abc')->status_is(200)->json_is('/missing' => []);
    $ann->post_ok("/uploads/$u1/finish" => \%h => form => { on_conflict => 'fail' })->status_is(409)->json_like('/error' => qr/^there is already something called u\.txt there \(on_conflict=fail\): the parts are kept/, 'finish with fail: 409');
    $ann->get_ok("/uploads/$u1" => \%h)->status_is(200)->json_is('/missing' => [], 'the parts kept');
    $ann->post_ok("/uploads/$u1/finish" => \%h => form => { on_conflict => 'rename' })->status_is(200)->json_is('/name' => 'u (4).txt')->json_is('/renamed' => $T)->json_is('/requested_name' => 'u.txt')->json_is('/on_conflict' => 'rename')->json_is('/path' => 'Up/u (4).txt', 'then rename: the next free name');
    is bytes_of($S->resolve($ANN, 'Up/u (4).txt')), 'abc';
    my $u2 = $start->(on_conflict => 'rename');
    $ann->put_ok("/uploads/$u2/1" => { %h, 'Content-Type' => 'application/octet-stream' } => 'def')->status_is(200);
    $ann->post_ok("/uploads/$u2/finish" => \%h)->status_is(200)->json_is('/name' => 'u (5).txt')->json_is('/on_conflict' => 'rename', 'start\'s choice is the finish\'s when it gives none');
    my $u3 = $start->();
    $ann->put_ok("/uploads/$u3/1" => { %h, 'Content-Type' => 'application/octet-stream' } => 'ghi')->status_is(200);
    $ann->post_ok("/uploads/$u3/finish" => \%h)->status_is(200)->json_is('/id' => $first->{item_id})->json_is('/name' => 'u.txt')->json_is('/renamed' => $F)->json_is('/on_conflict' => 'replace', 'no choice anywhere: replaced, the same id (as before)');
    is bytes_of($S->item($first->{item_id})), 'ghi';
    $ann->post_ok('/uploads' => \%h => form => { id => $up->{item_id}, name => 'u.txt', size => 3, on_conflict => 'fail' })->status_is(409)->json_like('/error' => qr/^there is already something called u\.txt there/, 'start with fail and the name taken: 409 at once');
    $ann->post_ok('/uploads' => \%h => form => { id => $up->{item_id}, name => 'dir.txt', size => 3 })->status_is(409, 'a folder of the name: 409 at start as before');
    my $u4 = $start->(name => 'dir.txt', on_conflict => 'rename');
    $ann->put_ok("/uploads/$u4/1" => { %h, 'Content-Type' => 'application/octet-stream' } => 'jkl')->status_is(200);
    $ann->post_ok("/uploads/$u4/finish" => \%h)->status_is(200)->json_is('/name' => 'dir (3).txt', 'rename lets an upload start beside a folder of the name');
    $ann->post_ok('/uploads' => \%h => form => { id => $up->{item_id}, name => 'v.txt', size => 3, on_conflict => 'sometimes' })->status_is(400)->json_is('/error' => 'on_conflict is replace, rename or fail');
}

# ---- drive-copy and drive-move through the API (the relay to this drive app) --------------------------------------------------------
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
    require Hearth::Quotas; $api->store_for('quotas', 'Hearth::Quotas', Hearth::Quotas->new(dbh => $dbh));
    $api->relay(Hearth::API::Relay->new(app => $api, scheme => 'http', port => $dport, nodes_for => sub ($f) { [ { address => '127.0.0.1', name => 'drive-node' } ] }));
    my %w = (Authorization => 'Bearer ' . ('w' x 48));
    $t->post_ok('/api/v1/drive/copy' => \%w => json => { ids => [ $chart->{item_id} ], to_id => $photos->{item_id} })->status_is(200)->json_is('/ok' => $T)->json_is('/items/0/name' => 'chart-090 (4).png')->json_is('/items/0/renamed' => $T)
        ->json_is('/items/0/source_id' => $chart->{item_id}, 'drive-copy by ids and to_id');
    $t->post_ok('/api/v1/drive/copy' => \%w => json => { paths => [ 'Work/report.txt' ], to => 'Photos' })->status_is(200)->json_is('/items/0/path' => 'Photos/report.txt', 'by paths and to');
    $t->post_ok('/api/v1/drive/copy' => \%w => json => { paths => [ 'Work/report.txt' ] })->status_is(400)->json_is('/error' => 'to or to_id is required: the folder to copy into ("/" is the top)');
    $t->post_ok('/api/v1/drive/copy' => \%w => json => { to => 'Photos' })->status_is(400)->json_is('/error' => 'paths or ids is required: one or more items inside your folder');
    my $rp = $S->resolve($ANN, 'Photos/report.txt');
    $t->post_ok('/api/v1/drive/move' => \%w => json => { ids => [ $rp->{item_id} ], to_id => $work->{item_id}, on_conflict => 'rename' })->status_is(200)->json_is('/items/0/name' => 'report (3).txt')->json_is('/items/0/renamed' => $T, 'drive-move with to_id and on_conflict');
    $t->post_ok('/api/v1/drive/move' => \%w => json => { ids => [ $rp->{item_id} ], to => 'Photos' })->status_is(200)->json_is('/done' => [ 'Work/report (3).txt' ], 'drive-move by to as before');
    # drive-upload and the upload in parts with on_conflict, through the relay
    $t->post_ok('/api/v1/drive/upload' => \%w => form => { dir => 'Up', on_conflict => 'rename', file => { content => 'api', filename => 'u.txt' } })->status_is(200)->json_is('/items/0/name' => 'u (6).txt')->json_is('/items/0/renamed' => $T, 'drive-upload: on_conflict as a form field');
    $t->post_ok('/api/v1/drive/upload?on_conflict=fail' => \%w => form => { dir => 'Up', file => { content => 'api', filename => 'u.txt' } })->status_is(409)->json_like('/error' => qr/on_conflict=fail/, 'drive-upload: on_conflict in the query');
    $t->post_ok('/api/v1/drive/upload?on_conflict=nope' => \%w => form => { dir => 'Up', file => { content => 'api', filename => 'u.txt' } })->status_is(400)->json_is('/error' => 'on_conflict is replace, rename or fail.');
    $t->post_ok('/api/v1/drive/uploads' => \%w => json => { path => 'Up', name => 'u.txt', size => 3 })->status_is(201); my $uid = $t->tx->res->json->{upload_id};
    $t->put_ok("/api/v1/drive/uploads/$uid/1" => { %w, 'Content-Type' => 'application/octet-stream' } => 'xyz')->status_is(200);
    $t->post_ok("/api/v1/drive/uploads/$uid/finish" => \%w => json => { on_conflict => 'fail' })->status_is(409, 'drive-upload-finish: fail');
    $t->post_ok("/api/v1/drive/uploads/$uid/finish" => \%w => json => { on_conflict => 'rename' })->status_is(200)->json_is('/name' => 'u (7).txt')->json_is('/renamed' => $T)->json_is('/requested_name' => 'u.txt')->json_is('/on_conflict' => 'rename', 'drive-upload-finish: rename');
    $t->post_ok('/api/v1/drive/uploads' => \%w => json => { path => 'Up', name => 'u.txt', size => 3, on_conflict => 'fail' })->status_is(409, 'drive-upload-start passes on_conflict on');
    $daemon->stop;
}

done_testing;
