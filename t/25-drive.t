# The drive: the page (Hearth::Drive::App under Test::Mojo, a temp root, a fake
# identity store, the drive schema in memory) -- browse, upload, download, folders,
# the trash, sharing by link (public, confined) and with a person (Shared with me,
# the grantee only, confined), several items at once (the selection bar: trash, move,
# share, download as one streamed zip), the usage total and the quota at both doors -- and
# its CLI module (the site with the WebDAV and /s/ locations, prepare: user + root
# + nginx snippet + drop-in, reconcile: reload + folders, accounts, quota, recount,
# shares, unshare, grants, ungrant, purge, deprovision hooks, forget).
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Storage;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
require Hearth::Drive::App;
require Hearth::Drive;
require Hearth::Drive::Trash;
require Hearth::CLI;
require Mojo::JSON;
require IO::Uncompress::Unzip;
require Hearth::Drive::Zip;

my $d = tempdir(CLEANUP => 1);
$ENV{HEARTH_DRIVE_ROOT} = "$d/root"; make_path("$d/root"); chmod 02770, "$d/root";   # as hearth makes the root: setgid, group-writable
umask 0007;                                                                           # as hearth-drive.service runs the daemon
my $ids;
{
    package FakeIdentity;
    sub new { bless { accounts => { 1 => { account_id => 1, email => 'ann@home.test', display_name => 'Ann', status => 'active', roles => 'user' },
                                    2 => { account_id => 2, email => 'bob@home.test', display_name => 'Bob', status => 'active', roles => '' },
                                    3 => { account_id => 3, email => 'old@home.test', display_name => 'Old', status => 'deleted', roles => '' } },
                      aliases => { 'shop@home.test' => { account_id => 2, enabled => 1 }, 'paused@home.test' => { account_id => 2, enabled => 0 }, 'gone@home.test' => { account_id => 3, enabled => 1 } },
                      sessions => { ('a' x 48) => 1, ('b' x 48) => 2 }, touched => {} }, shift }
    sub session ($self, $id) { my $acct = $self->{sessions}{$id} or return undef; my $a = $self->{accounts}{$acct}; return { session_id => $id, %$a, expires_at => '2027-01-01 00:00:00+00' } }
    sub touch_session ($self, $id) { $self->{touched}{$id}++; 1 }
    # the API's tokens (docs/api.md): a personal read token and a sign-in token of ann, as api_token_resolve answers them
    sub api_token_resolve ($self, $raw) { my %t = (('r' x 48) => { kind => 'personal', scope => 'read', name => 'phone', session_id => undef }, ('w' x 48) => { kind => 'session', scope => 'write', name => undef, session_id => 'a' x 48 });
                                          my $t = $t{$raw // ''} or return undef; my $a = $self->{accounts}{1}; return { %$t, %$a, roles => ['user'], expires_at => '2027-06-01 00:00:00+00' } }
    sub find ($self, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $self->{accounts} }; return $a }
    sub find_alias ($self, $address) { my $l = $self->{aliases}{ lc $address } or return undef; return { %$l, address => lc $address, email => $self->{accounts}{ $l->{account_id} }{email} } }
    sub list ($self, %o) { return [ sort { $a->{account_id} <=> $b->{account_id} } grep { $o{all} || $_->{status} ne 'deleted' } values %{ $self->{accounts} } ] }
    sub oauth_token ($self, $raw, $kind) { my $t = $self->{tokens}{$raw} or return undef; return $kind eq 'access' ? { %$t, email => $self->{accounts}{ $t->{account_id} }{email} } : undef }
    sub count_sessions ($self) { die "db gone\n" if $self->{dead}; return 2 }

    # the drive schema in memory: Hearth::Drive::Store's SQL methods replaced, its policy
    # (fresh_usage, count_folder) kept, so what the daemon does with the rows is what is tested
    package FakeStore;
    our @ISA = ('Hearth::Drive::Store');
    sub new { bless { q => {}, u => {}, s => {}, g => {}, ok => 1, counts => 0 }, shift }
    sub dbh { undef }
    sub table_ok ($self) { return $self->{ok} }
    sub quota_for ($self, $id) { return $self->{q}{$id} }
    sub set_quota ($self, $id, $mb) { $self->{q}{$id} = $mb; 1 }
    sub clear_quota ($self, $id) { return delete $self->{q}{$id} ? 1 : 0 }
    sub quotas ($self) { return { %{ $self->{q} } } }
    sub usage_for ($self, $id) { my $u = $self->{u}{$id} or return undef; return { bytes => $u->{bytes}, files => $u->{files}, stale => $u->{stale}, age => time - $u->{at} } }
    sub set_usage ($self, $id, $b, $f) { $self->{u}{$id} = { bytes => $b, files => $f, stale => 0, at => time }; $self->{counts}++; 1 }
    sub add_usage ($self, $id, $b, $f = 0) { my $u = $self->{u}{$id} or return 0; $u->{bytes} = $u->{bytes} + $b < 0 ? 0 : $u->{bytes} + $b; $u->{files} = $u->{files} + $f < 0 ? 0 : $u->{files} + $f; 1 }
    sub mark_stale ($self, $id) { my $u = $self->{u}{$id} or return 0; $u->{stale} = 1; 1 }
    sub forget_usage ($self, $id) { return delete $self->{u}{$id} ? 1 : 0 }
    sub usages ($self) { return { map { $_ => $self->usage_for($_) } keys %{ $self->{u} } } }
    sub _expired ($s) { return defined $s->{expires_at} && $s->{expires_at} <= time ? 1 : 0 }   # expires_at as an epoch here (the SQL has timestamptz)
    sub create_share ($self, $id, $rel, $kind, $days = 0) { my $t = Hearth::Drive::Store::_token(); $self->{s}{$t} = { token => $t, seq => ++$self->{seq}, account_id => $id, rel => $rel, kind => $kind, created_at => '2026-12-09 10:00:00+00', expires_at => ($days ? time + $days * 86400 : undef), downloads => 0 }; return $t }
    sub share ($self, $t) { my $s = $self->{s}{$t} or return undef; return undef if _expired($s) || ($ids->{accounts}{ $s->{account_id} }{status} // '') ne 'active'; return { %$s } }
    sub count_download ($self, $t) { return $self->{s}{$t} ? ++$self->{s}{$t}{downloads} && 1 : 0 }
    sub shares_of ($self, $id) { return [ map { { %$_, expired => _expired($_) } } sort { $b->{seq} <=> $a->{seq} } grep { $_->{account_id} == $id } values %{ $self->{s} } ] }
    sub all_shares ($self, $id = undef) { return [ map { { %$_, expired => _expired($_), email => $ids->{accounts}{ $_->{account_id} }{email} } } sort { $a->{account_id} <=> $b->{account_id} || $b->{seq} <=> $a->{seq} } grep { !defined $id || $_->{account_id} == $id } values %{ $self->{s} } ] }
    sub revoke_share ($self, $t, $id = undef) { my $s = $self->{s}{$t} or return 0; return 0 if defined $id && $s->{account_id} != $id; delete $self->{s}{$t}; 1 }
    sub drop_expired_shares ($self) { my @e = grep { _expired($_) } values %{ $self->{s} }; delete $self->{s}{ $_->{token} } for @e; return scalar @e }
    # grants: one row per (owner, path, address); the owner must be active for the other side to see anything
    sub create_grant ($self, $id, $rel, $kind, $grantee, $address) { return undef if grep { $_->{account_id} == $id && $_->{rel} eq $rel && $_->{address} eq $address } values %{ $self->{g} }; my $gid = ++$self->{gseq}; $self->{g}{$gid} = { grant_id => $gid, account_id => $id, rel => $rel, kind => $kind, grantee_id => $grantee, address => $address, created_at => '2026-12-10 09:00:00+00' }; return $gid }
    sub _newest { return sort { $b->{grant_id} <=> $a->{grant_id} } @_ }
    sub grants_of ($self, $id) { return [ map { { %$_ } } _newest(grep { $_->{account_id} == $id } values %{ $self->{g} }) ] }
    sub grants_for ($self, $grantee) { return [ map { { %$_, owner => $ids->{accounts}{ $_->{account_id} }{email} } } _newest(grep { $_->{grantee_id} == $grantee && ($ids->{accounts}{ $_->{account_id} }{status} // '') eq 'active' } values %{ $self->{g} }) ] }
    sub grant ($self, $gid) { my $g = $self->{g}{$gid} or return undef; return undef unless ($ids->{accounts}{ $g->{account_id} }{status} // '') eq 'active'; return { %$g, owner => $ids->{accounts}{ $g->{account_id} }{email} } }
    sub revoke_grant ($self, $gid, $id = undef) { my $g = $self->{g}{$gid} or return 0; return 0 if defined $id && $g->{account_id} != $id; delete $self->{g}{$gid}; 1 }
    sub all_grants ($self, $id = undef) { return [ map { { %$_, email => $ids->{accounts}{ $_->{account_id} }{email}, grantee => $ids->{accounts}{ $_->{grantee_id} }{email} } } sort { $a->{account_id} <=> $b->{account_id} || $b->{grant_id} <=> $a->{grant_id} } grep { !defined $id || $_->{account_id} == $id } values %{ $self->{g} } ] }
}
my $store = FakeStore->new;
my %login_answer;   # what the fake login service says to /dav-auth: by the Authorization header
$ids = FakeIdentity->new;
sub fresh (%o) {
    my $t = Test::Mojo->new('Hearth::Drive::App');
    $t->app->hearth({ base_domain => 'home.test', features => { drive => { max_file_mb => 1, quota => 0, %{ $o{fcfg} // {} } }, login => {} } });
    $t->app->identity($ids); $t->app->store($store);
    $t->app->auth_check(sub ($authorization, $cookie) { return $login_answer{ $authorization // $cookie // '' } // { status => 401, headers => { 'WWW-Authenticate' => 'Basic realm="home.test"' } } });
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) {
        $tx->req->headers->cookie(join '; ', grep { length } ($tx->req->headers->cookie // ''), 'hearth_session=' . $o{as}) if $o{as};
        $tx->req->headers->header(Host => 'drive.home.test') });
    return $t;
}
my %origin = (Origin => 'https://drive.home.test');
sub trash_names () { opendir my $dh, "$d/root/1/.Trash" or return (); return sort grep { !/^\./ } readdir $dh }
sub zip_entries ($bytes) {    # a zip's entries, by name (bytes): { data, method (0 stored, 8 deflated) }
    my $u = IO::Uncompress::Unzip->new(\$bytes) or die "unzip: cannot read that";
    my %e;
    do { my $h = $u->getHeaderInfo; my ($data, $buf) = (''); while ($u->read($buf) > 0) { $data .= $buf } $e{ $h->{Name} } = { data => $data, method => $h->{MethodID} } } while ($u->nextStream > 0);
    return \%e;
}

# ---- strangers and health
my $t = fresh();
$t->get_ok('/healthz')->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/hearthd' => $Hearth::VERSION)->json_is('/db' => 'ok')->json_is('/root' => 'ok');
$ids->{dead} = 1; $t->get_ok('/healthz')->status_is(503)->json_is('/db' => 'error'); $ids->{dead} = 0;
$t->get_ok('/')->status_is(302)->header_like(Location => qr{^http://login\.home\.test/login\?next=http%3A%2F%2Fdrive\.home\.test%2F$});
$t->get_ok('/f/x' => { 'X-Forwarded-Proto' => 'https' })->status_is(302)->header_like(Location => qr{^https://login\.home\.test/login\?next=https%3A%2F%2Fdrive\.home\.test%2Ff%2Fx$});
$t->post_ok('/mkdir' => form => { dir => '', name => 'x' })->status_is(302, 'a stranger\'s POST goes to the login too');
$t->get_ok('/trash')->status_is(302); $t->get_ok('/shares')->status_is(302); $t->post_ok('/share' => form => { path => 'x' })->status_is(302, 'sharing needs a session');

# ---- Ann: an empty folder, made on first visit
my $ann = fresh(as => 'a' x 48);
$ann->get_ok('/')->status_is(200)->text_like('title' => qr/^My Drive [^ ]{1,2} home\.test$/)->content_like(qr/This folder is empty/)->content_like(qr{<div class="storage__text">0 B used</div>})->content_like(qr/Files up to 1 MB each/)->header_is('Cache-Control' => 'no-store');
fresh(as => 'a' x 48, fcfg => { quota => undef })->get_ok('/')->status_is(200)->content_like(qr{<div class="storage__text">0 B of 1 TB used</div>}, 'with nothing set, everyone\'s quota is a terabyte (the daemon tests above and below run with quota 0: no common limit)');
ok -d "$d/root/1", 'the folder is made on first use'; is((stat "$d/root/1")[2] & 07777, 02770, 'setgid, group-writable');
ok $ids->{touched}{ 'a' x 48 }, 'the session was touched';
is_deeply $store->{u}{1}, { bytes => 0, files => 0, stale => 0, at => $store->{u}{1}{at} }, 'the first look counted the (empty) folder into drive.usage'; is $store->{counts}, 1;
# upload needs our Origin; then files
$ann->post_ok('/upload' => form => { dir => '', file => { content => 'hi', filename => 'a.txt' } })->status_is(403)->content_like(qr/did not come from a page of home\.test/);
$ann->post_ok('/upload' => \%origin => form => { dir => '', file => [ { content => "hello\n", filename => 'notes.txt' }, { content => 'x' x 2000, filename => 'C:\\Users\\ann\\photo.jpg' }, { content => 'big', filename => '../evil' }, { content => 'h', filename => '.hidden' } ] })->status_is(302)->header_is(Location => '/');
ok -f "$d/root/1/notes.txt", 'uploaded'; ok -f "$d/root/1/photo.jpg", 'a Windows path is reduced to its name'; ok !-e "$d/root/evil" && -f "$d/root/1/evil", 'a traversal name is reduced to its last part, inside the folder';
ok !-e "$d/root/1/.hidden", 'a dot file is skipped';
is_deeply [ @{ $store->{u}{1} }{qw(bytes files)} ], [ 2009, 3 ], 'the uploads were added to the total, no recount'; is $store->{counts}, 1;
unlink "$d/root/1/evil"; $store->mark_stale(1);     # removed behind the daemon's back (as a WebDAV DELETE is): the row is marked stale
is((stat "$d/root/1/notes.txt")[2] & 0777, 0660, "group-writable file (nginx's door can change it)");
$ann->get_ok('/')->status_is(200)->content_like(qr/3 files uploaded\. Skipped: \.hidden \(not a usable name\)/)->text_is('table.files tr:nth-child(1) td.n a' => 'notes.txt')->text_is('table.files tr:nth-child(1) td.s' => '6 B')->text_is('table.files tr:nth-child(2) td.n a' => 'photo.jpg')->text_is('table.files tr:nth-child(2) td.s' => '2 KB');
is_deeply [ @{ $store->{u}{1} }{qw(bytes files stale)} ], [ 2006, 2, 0 ], 'a stale row was recounted once, on the next look'; is $store->{counts}, 2;
$ann->post_ok('/upload' => \%origin => form => { dir => '', file => { content => 'y' x (1048576 + 1), filename => 'huge.bin' } })->status_is(302);
ok !-e "$d/root/1/huge.bin", 'too big: skipped'; $ann->get_ok('/')->content_like(qr/Skipped: huge\.bin \(bigger than 1 MB\)/);
$ann->post_ok('/upload' => \%origin => form => { dir => '' })->status_is(400)->content_like(qr/Nothing was uploaded/);
# download
$ann->get_ok('/d/notes.txt')->status_is(200)->content_is("hello\n")->header_is('Content-Disposition' => q{attachment; filename="notes.txt"; filename*=UTF-8''notes.txt})->content_type_like(qr{^text/plain});
$ann->get_ok('/d/notes.txt?inline=1')->status_is(200)->header_like('Content-Disposition' => qr/^inline; /);
$ann->get_ok('/d/photo.jpg')->status_is(200)->content_type_is('image/jpeg');
$ann->get_ok('/d/nope.txt')->status_is(404); $ann->get_ok('/d/../../etc/passwd')->status_is(400); $ann->get_ok('/d/')->status_is(404);
# folders: create, browse, upload into, breadcrumbs
$ann->post_ok('/mkdir' => \%origin => form => { dir => '', name => ' Photos ' })->status_is(302)->header_is(Location => '/');
ok -d "$d/root/1/Photos", 'folder made (trimmed)'; is((stat "$d/root/1/Photos")[2] & 07777, 02770, 'setgid too');
$ann->post_ok('/mkdir' => \%origin => form => { dir => '', name => 'Photos' })->status_is(302); $ann->get_ok('/')->content_like(qr/already something called Photos/);
$ann->post_ok('/mkdir' => \%origin => form => { dir => '', name => '.hidden' })->status_is(400); $ann->post_ok('/mkdir' => \%origin => form => { dir => '', name => 'a/b' })->status_is(400);
$ann->post_ok('/mkdir' => \%origin => form => { dir => 'Photos', name => '2026' })->status_is(302)->header_is(Location => '/f/Photos');
$ann->post_ok('/upload' => \%origin => form => { dir => 'Photos/2026', file => { content => 'img', filename => 'one.png' } })->status_is(302)->header_is(Location => '/f/Photos/2026');
$ann->get_ok('/f/Photos/2026')->status_is(200)->text_like('title' => qr/^2026 [^ ]{1,2} home\.test$/)->content_like(qr{<nav class="breadcrumb" aria-label="Where you are"><a href="/">Home</a><span class="breadcrumb__sep">/</span><a href="/f/Photos">Photos</a><span class="breadcrumb__sep">/</span><a href="/f/Photos/2026" aria-current="page">2026</a></nav>\s*<div class="drive-head">\s*<h1>2026<span class="drive-count">1 item</span></h1>})->text_is('table.files td.n a' => 'one.png');
$ann->get_ok('/')->status_is(200)->text_is('table.files tr:nth-child(1) td.n a.dir' => 'Photos', 'folders first');
$ann->get_ok('/f/nothing')->status_is(404); $ann->get_ok('/f/../')->status_is(400); $ann->get_ok('/f/Photos/../../2')->status_is(400);
# symlinks: not shown, not followed
symlink "$d/root", "$d/root/1/Photos/out"; symlink '/etc/hostname', "$d/root/1/hn";
$ann->get_ok('/f/Photos')->status_is(200)->content_unlike(qr/>out</); $ann->get_ok('/')->content_unlike(qr/>hn</);
$ann->get_ok('/f/Photos/out')->status_is(400, 'a symlink out of the folder is refused'); $ann->get_ok('/d/hn')->status_is(400, 'a file symlinked from outside is not served');
$ann->get_ok('/f/Photos/out/2')->status_is(400);
# rename
$ann->post_ok('/rename' => \%origin => form => { path => 'Photos/2026/one.png', name => 'first.png' })->status_is(302)->header_is(Location => '/f/Photos/2026');
ok -f "$d/root/1/Photos/2026/first.png" && !-e "$d/root/1/Photos/2026/one.png", 'renamed';
$ann->post_ok('/rename' => \%origin => form => { path => 'Photos/2026/first.png', name => '../x' })->status_is(400);
$ann->post_ok('/rename' => \%origin => form => { path => 'notes.txt', name => 'photo.jpg' })->status_is(302); $ann->get_ok('/')->content_like(qr/already something called photo\.jpg/);
$ann->post_ok('/rename' => \%origin => form => { path => 'Photos', name => 'Pictures' })->status_is(302)->header_is(Location => '/'); ok -d "$d/root/1/Pictures", 'folder renamed';

# ---- delete goes to the trash (<folder>/.Trash/), which the page neither lists nor browses
$ann->post_ok('/delete' => \%origin => form => { path => 'photo.jpg' })->status_is(302)->header_is(Location => '/');
ok !-e "$d/root/1/photo.jpg" && -f "$d/root/1/.Trash/photo.jpg", 'moved to the trash'; is((stat "$d/root/1/.Trash")[2] & 07777, 02770, 'the trash folder is like the others (setgid, group-writable)');
$ann->get_ok('/')->status_is(200)->content_like(qr/photo\.jpg moved to the trash\./)->content_like(qr{href="/trash">Trash <span class="badge" title="1 item in the trash">1</span></a>})->content_unlike(qr/\.Trash/, 'the trash folder is not listed');
$ann->post_ok('/delete' => \%origin => form => { path => 'Pictures' })->status_is(302); ok !-e "$d/root/1/Pictures" && -f "$d/root/1/.Trash/Pictures/2026/first.png", 'a folder and everything in it';
$ann->get_ok('/')->content_like(qr/Folder Pictures moved to the trash\./)->content_like(qr/2 items in the trash/);
$ann->get_ok('/f/.Trash')->status_is(400, 'the trash is no folder of the page'); $ann->get_ok('/d/.Trash/photo.jpg')->status_is(400); $ann->post_ok('/rename' => \%origin => form => { path => '.Trash/photo.jpg', name => 'x' })->status_is(400);
$ann->post_ok('/upload' => \%origin => form => { dir => '.Trash', file => { content => 'x', filename => 'x' } })->status_is(400);
$ann->post_ok('/delete' => \%origin => form => { path => 'hn' })->status_is(400, 'a symlink out of the folder cannot even be deleted from the page'); ok -e '/etc/hostname', 'its target is untouched'; unlink "$d/root/1/hn";
$ann->post_ok('/delete' => \%origin => form => { path => '' })->status_is(400); $ann->post_ok('/delete' => \%origin => form => { path => 'nope' })->status_is(404);
spew_atomic("$d/root/1/.dot", 'x'); $ann->post_ok('/delete' => \%origin => form => { path => '.dot' })->status_is(400, 'a dot file is not the page\'s to delete'); unlink "$d/root/1/.dot";
is_deeply [ @{ $store->{u}{1} }{qw(bytes files)} ], [ 2009, 3 ], 'the trash still counts: nothing came off the total';
# the trash page: what, from where, since when; restore puts it back where it came from, else at the top
$store->mark_stale(1); $ann->get_ok('/')->status_is(200); is_deeply [ @{ $store->{u}{1} }{qw(bytes files)} ], [ 2009, 3 ], 'a recount with a full trash: the items count, the record file does not'; is $store->{counts}, 3;
$ann->get_ok('/trash')->status_is(200)->text_like('title' => qr/^Trash [^ ]{1,2} home\.test$/)->content_like(qr{<span class="name file"><svg class="icon icon--image".*?</svg>photo\.jpg</span><div class="path only-md">from the top folder, deleted \d{4}-\d\d-\d\d \d\d:\d\d</div></td><td class="s num">2 KB</td>})
    ->content_like(qr{<span class="name dir"><svg class="icon icon--folder".*?</svg>Pictures</span>})->content_like(qr/Empty the trash/)->content_like(qr/deleted for good after 30 days/);
my $meta = Mojo::JSON::decode_json(slurp("$d/root/1/.Trash/.meta.json"));
is_deeply $meta->{'photo.jpg'}, { name => 'photo.jpg', from => '', at => $meta->{'photo.jpg'}{at} }, 'the record: name, where from, when'; ok $meta->{'photo.jpg'}{at} > time - 60; is((stat "$d/root/1/.Trash/.meta.json")[2] & 0777, 0660);
$ann->post_ok('/upload' => \%origin => form => { dir => '', file => { content => 'new', filename => 'photo.jpg' } })->status_is(302);     # a new photo.jpg stands where the old one was
$ann->post_ok('/trash/restore' => \%origin => form => { name => 'photo.jpg' })->status_is(302)->header_is(Location => '/trash');
ok -f "$d/root/1/photo (2).jpg" && !-e "$d/root/1/.Trash/photo.jpg", 'restored beside the new one as "photo (2).jpg"'; is slurp("$d/root/1/photo (2).jpg"), 'x' x 2000; is slurp("$d/root/1/photo.jpg"), 'new';
$ann->get_ok('/trash')->content_like(qr/photo\.jpg restored to the top folder\./);
$ann->post_ok('/mkdir' => \%origin => form => { dir => '', name => 'Docs' })->status_is(302); $ann->post_ok('/upload' => \%origin => form => { dir => 'Docs', file => { content => 'a', filename => 'a.txt' } })->status_is(302);
$ann->post_ok('/delete' => \%origin => form => { path => 'Docs/a.txt' })->status_is(302)->header_is(Location => '/f/Docs');
$ann->post_ok('/delete' => \%origin => form => { path => 'photo (2).jpg' })->status_is(302); $ann->post_ok('/delete' => \%origin => form => { path => 'photo.jpg' })->status_is(302);
is_deeply [ trash_names() ], [ 'Pictures', 'a.txt', 'photo (2).jpg', 'photo.jpg' ], 'two of a name, kept apart';
$ann->get_ok('/trash')->content_like(qr{a\.txt</span><div class="path only-md">from Docs,});
$ann->post_ok('/trash/restore' => \%origin => form => { name => 'a.txt' })->status_is(302); ok -f "$d/root/1/Docs/a.txt", 'back into Docs'; $ann->get_ok('/trash')->content_like(qr/a\.txt restored to Docs\./);
$ann->post_ok('/delete' => \%origin => form => { path => 'Docs/a.txt' })->status_is(302); $ann->post_ok('/delete' => \%origin => form => { path => 'Docs' })->status_is(302);
$ann->post_ok('/trash/restore' => \%origin => form => { name => 'a.txt' })->status_is(302); ok -f "$d/root/1/a.txt", 'Docs is in the trash too: a.txt comes back at the top'; $ann->get_ok('/trash')->content_like(qr/a\.txt restored to the top folder\./);
# for good: one item (the symlink inside goes with it, its target does not), a missing one, a bad name, then everything
$ann->post_ok('/trash/destroy' => \%origin => form => { name => 'Pictures' })->status_is(302)->header_is(Location => '/trash'); ok !-e "$d/root/1/.Trash/Pictures", 'gone for good';
ok -d "$d/root" && -f "$d/root/1/notes.txt", 'the symlink inside did not take the root with it'; $ann->get_ok('/trash')->content_like(qr/Pictures deleted for good\./);
is_deeply [ @{ $store->{u}{1} }{qw(bytes files)} ], [ 2009 + 3 + 1 - 3, 3 + 1 + 1 - 1 ], 'what went for good came off the total (the new photo.jpg and a.txt went on)'; is $store->{counts}, 3, 'still no recount';
$ann->post_ok('/trash/destroy' => \%origin => form => { name => 'Pictures' })->status_is(404); $ann->post_ok('/trash/destroy' => \%origin => form => { name => '../notes.txt' })->status_is(400);
$ann->post_ok('/trash/restore' => \%origin => form => { name => '.meta.json' })->status_is(400); $ann->post_ok('/trash/restore' => \%origin => form => { name => 'nope' })->status_is(404); ok -f "$d/root/1/notes.txt";
$ann->post_ok('/trash/empty' => \%origin)->status_is(302); is_deeply [ trash_names() ], [], 'emptied'; ok !-e "$d/root/1/.Trash/.meta.json", 'an empty trash leaves no record behind (it would count as a file)';
$ann->get_ok('/trash')->content_like(qr/The trash is empty\./);
is_deeply [ @{ $store->{u}{1} }{qw(bytes files)} ], [ 7, 2 ], 'notes.txt and a.txt: the total followed every step'; is $store->{counts}, 3;
$ann->post_ok('/trash/empty' => \%origin)->status_is(302); $ann->get_ok('/trash')->content_like(qr/The trash was empty already\./);
unlink "$d/root/1/a.txt"; $store->mark_stale(1);

# ---- the quota: the page refuses what would not fit; the footer shows the use
$ann->post_ok('/upload' => \%origin => form => { dir => '', file => { content => 'q' x 4000, filename => 'q1.txt' } })->status_is(302);
$store->set_quota(1, 1);   # 1 MB for ann
$ann->get_ok('/')->status_is(200)->content_like(qr{<div class="storage__text">4 KB of 1 MB used</div>}, 'use and limit shown'); is $store->{counts}, 4, 'the stale row was recounted once';
$ann->post_ok('/upload' => \%origin => form => { dir => '', file => [ { content => 'z' x (1048576 - 1000), filename => 'nearly.bin' }, { content => 'w' x 10, filename => 'small.txt' } ] })->status_is(302);
ok !-e "$d/root/1/nearly.bin", 'the file that would go over is refused'; ok -f "$d/root/1/small.txt", 'the one that fits is taken';
$ann->get_ok('/')->content_like(qr/1 file uploaded\. Skipped: nearly\.bin \(over your quota of 1 MB\)/);
$ann->post_ok('/upload' => \%origin => form => { dir => '', file => { content => 'Q' x 4000, filename => 'q1.txt' } })->status_is(302); ok -f "$d/root/1/q1.txt", 'replacing a file counts its old size';
is_deeply [ @{ $store->{u}{1} }{qw(bytes files)} ], [ 4016, 3 ], 'replaced: the same total';
# WebDAV's door: /dav-auth answers for nginx, and keeps the total as well as it can
my $dav = fresh();
$dav->get_ok('/dav-auth')->status_is(401)->header_is('WWW-Authenticate' => 'Basic realm="home.test"')->json_is('/error' => 'not signed in');
%login_answer = ('Basic YW5u' => { status => 200, headers => { 'X-Hearth-Account' => 1, 'X-Hearth-Email' => 'ann@home.test', 'X-Hearth-Roles' => 'user', 'X-Remote-User' => 'ann@home.test' } });
my %basic = (Authorization => 'Basic YW5u');
$dav->get_ok('/dav-auth' => { %basic, 'X-Original-Method' => 'PROPFIND' })->status_is(200)->header_is('X-Hearth-Account' => 1)->header_is('X-Remote-User' => 'ann@home.test')->json_is('/account_id' => 1);
$dav->get_ok('/dav-auth' => { %basic, 'X-Original-Method' => 'PUT', 'X-Original-Content-Length' => 2000, 'X-Original-URI' => '/dav/new.bin' })->status_is(200, 'a PUT that fits');
is_deeply [ @{ $store->{u}{1} }{qw(bytes files)} ], [ 6016, 4 ], 'a PUT of known size is added to the total as it is let through';
$dav->get_ok('/dav-auth' => { %basic, 'X-Original-Method' => 'PUT', 'X-Original-Content-Length' => 1048576 })->status_is(403)->json_is('/error' => 'over quota', 'a PUT that would not fit: 403 (nginx says 507)')->header_is('X-Hearth-Quota' => 'over');
is $store->{u}{1}{bytes}, 6016, 'a refused PUT adds nothing';
# replacing a file: its old size comes off first
spew_atomic("$d/root/1/big.bin", 'b' x 900000); $store->mark_stale(1);
$dav->get_ok('/dav-auth' => { %basic, 'X-Original-Method' => 'PUT', 'X-Original-Content-Length' => 900000, 'X-Original-URI' => '/dav/big.bin' })->status_is(200, 'a PUT over the 900 KB file with 900 KB fits (the old one goes)');
is_deeply [ @{ $store->{u}{1} }{qw(bytes files stale)} ], [ 904016, 4, 0 ], 'recounted once (stale), then the replacement changed nothing'; is $store->{counts}, 5;
$dav->get_ok('/dav-auth' => { %basic, 'X-Original-Method' => 'PUT', 'X-Original-Content-Length' => 900000, 'X-Original-URI' => '/dav/other.bin' })->status_is(403, 'the same bytes as a new file do not');
$dav->get_ok('/dav-auth' => { %basic, 'X-Original-Method' => 'PUT', 'X-Original-Content-Length' => 900000, 'X-Original-URI' => '/dav/../../2/x' })->status_is(403, 'a traversal in the URI is not looked at');
# no size given (chunked): allowed while the folder has room, refused once it is full
$dav->get_ok('/dav-auth' => { %basic, 'X-Original-Method' => 'PUT', 'X-Original-URI' => '/dav/stream.bin' })->status_is(200, 'an upload of unknown size is let in while there is room');
is $store->{u}{1}{stale}, 1, 'and the total is marked stale (what will it write?)';
spew_atomic("$d/root/1/fill.bin", 'f' x 200000);
$dav->get_ok('/dav-auth' => { %basic, 'X-Original-Method' => 'PUT', 'X-Original-URI' => '/dav/stream.bin' })->status_is(403, 'and refused once the folder is at its quota');
$dav->get_ok('/dav-auth' => { %basic, 'X-Original-Method' => 'COPY', 'X-Original-URI' => '/dav/big.bin' })->status_is(403, 'a copy likewise');
unlink "$d/root/1/big.bin", "$d/root/1/fill.bin";
$dav->get_ok('/dav-auth' => { %basic, 'X-Original-Method' => 'GET' })->status_is(200, 'reads are never over quota'); is $store->{u}{1}{stale}, 0, 'a read changes nothing';
$dav->get_ok('/dav-auth' => { %basic, 'X-Original-Method' => 'DELETE', 'X-Original-URI' => '/dav/big.bin' })->status_is(200); is $store->{u}{1}{stale}, 1, 'a DELETE marks the total stale: the next check recounts once';
$dav->get_ok('/dav-auth' => { %basic, 'X-Original-Method' => 'PUT', 'X-Original-Content-Length' => 500000, 'X-Original-URI' => '/dav/after.bin' })->status_is(200, 'room made over WebDAV is seen at once, no minute to wait');
is_deeply [ @{ $store->{u}{1} }{qw(bytes files stale)} ], [ 504016, 4, 0 ]; is $store->{counts}, 7;
$dav->get_ok('/dav-auth' => { %basic, 'X-Original-Method' => 'MOVE', 'X-Original-URI' => '/dav/after.bin' })->status_is(200); is $store->{u}{1}{stale}, 1, 'a MOVE too (it may replace something)';
$store->clear_quota(1);
$dav->get_ok('/dav-auth' => { %basic, 'X-Original-Method' => 'PUT', 'X-Original-Content-Length' => 1048576 * 50, 'X-Original-URI' => '/dav/huge.iso' })->status_is(200, 'no quota: anything goes');
is_deeply [ @{ $store->{u}{1} }{qw(bytes files stale)} ], [ 504016 + 1048576 * 50, 5, 1 ], 'added to the total all the same (still stale: no quota, so nothing read it; the next look recounts)'; is $store->{counts}, 7;
$dav->get_ok('/dav-auth' => { Authorization => 'Basic bm9wZQ==', 'X-Original-Method' => 'PUT' })->status_is(401, 'a stranger');
%login_answer = ('Basic YW5u' => { status => 500, headers => {} });
$dav->get_ok('/dav-auth' => \%basic)->status_is(503)->json_like('/error' => qr/login service did not answer/);
%login_answer = ();
unlink "$d/root/1/q1.txt", "$d/root/1/small.txt"; $store->mark_stale(1);
# without the schema yet (an old daemon, a database not migrated): a count each time, no row written
{ local $store->{ok} = 0; my $t0 = fresh(as => 'a' x 48); $t0->get_ok('/')->status_is(200)->content_like(qr{<div class="storage__text">6 B used</div>}); is $store->{counts}, 7, 'no row written without the table' }
# the sync page
$ann->get_ok('/sync' => { 'X-Forwarded-Proto' => 'https' })->status_is(200)->content_like(qr{Address:   https://drive\.home\.test/dav/\nUsername:  ann\@home\.test})->content_like(qr{davs://drive\.home\.test/dav/});
# Bob has his own folder
my $bob = fresh(as => 'b' x 48);
$bob->get_ok('/')->status_is(200)->content_like(qr/This folder is empty/); ok -d "$d/root/2";
$bob->get_ok('/d/notes.txt')->status_is(404, "bob cannot see ann's file");

# ---- sharing by link: a public URL for a file or a folder; the visitor needs no account
$ann->get_ok('/shares')->status_is(200)->text_like('title' => qr/^Sharing [^ ]{1,2} home\.test$/)->content_like(qr/No links yet/)->content_like(qr/Nothing is shared with anyone yet/);
$ann->post_ok('/mkdir' => \%origin => form => { dir => '', name => 'Pub' })->status_is(302); $ann->post_ok('/mkdir' => \%origin => form => { dir => 'Pub', name => 'Sub' })->status_is(302);
$ann->post_ok('/upload' => \%origin => form => { dir => 'Pub', file => { content => "public\n", filename => 'readme.txt' } })->status_is(302);
$ann->post_ok('/upload' => \%origin => form => { dir => 'Pub/Sub', file => { content => "deep\n", filename => 'deep.txt' } })->status_is(302);
symlink "$d/root/1/notes.txt", "$d/root/1/Pub/leak"; symlink "$d/root", "$d/root/1/Pub/esc";                  # out of the share, out of the folder
$ann->post_ok('/share' => \%origin => form => { path => 'notes.txt', expires => 7 })->status_is(302)->header_is(Location => '/shares');
my ($fs) = grep { $_->{rel} eq 'notes.txt' } values %{ $store->{s} }; my $ft = $fs->{token};
like $ft, qr/^[A-Za-z0-9]{24}$/, 'a 24-character token'; is $fs->{kind}, 'file'; ok $fs->{expires_at} > time + 6 * 86400, 'seven days';
$ann->get_ok('/shares')->status_is(200)->content_like(qr/Link made for notes\.txt, good for 7 days\. Copy it below\./)->content_like(qr{<tr class="new"><td class="n"><a class="name file" href="/d/notes\.txt"><svg class="icon icon--text".*?</svg>notes\.txt</a>})
    ->content_like(qr{<input class="form-input url" type="url" readonly value="http://drive\.home\.test/s/\Q$ft\E"})->content_like(qr/expires \d{4}-/)->content_like(qr/0 downloads/)->content_like(qr/>Revoke</);
$ann->get_ok('/')->content_like(qr{notes\.txt</a></td>\s*<td class="s num">6 B</td>\s*<td class="sh"><a class="share__sum is-shared" href="/share\?path=notes\.txt" title="1 link">1 link</a></td>}, 'the row says so (the Shared column: a light link, the panel is the page\'s one popup)')
    ->content_like(qr{<td class="sh"><a class="share__sum" href="/share\?path=Pub">no</a></td>}, 'nothing shared: no');
$ann->get_ok('/share?path=notes.txt')->status_is(200)
    ->content_like(qr{<div class="share__link"><input class="form-input" type="url" readonly value="http://drive\.home\.test/s/\Q$ft\E" aria-label="Link address" onfocus="this.select\(\)"><button type="button" class="btn btn-sm copy" data-copy="http://drive\.home\.test/s/\Q$ft\E">Copy</button><form method="post" action="/shares/revoke"><input type="hidden" name="token" value="\Q$ft\E"><input type="hidden" name="path" value="notes\.txt"><input type="hidden" name="back" value=""><button type="submit" class="btn btn-sm btn-danger">Revoke</button></form></div>}, 'the link, to copy or revoke, on the item\'s panel page');
$ann->get_ok('/share?path=Pub')->status_is(200)
    ->content_like(qr{<form method="post" action="/share" class="share__add"><input type="hidden" name="path" value="Pub"><input type="hidden" name="back" value=""><select class="form-select" name="expires"}, 'and Add a link')
    ->content_like(qr{<form method="post" action="/grant" class="share__grant"><input type="hidden" name="path" value="Pub"><input type="hidden" name="back" value=""><input class="form-input" type="email" name="email"}, 'and a box to share with a person');
$ann->get_ok('/share?path=Pub')->text_is('h1' => 'Pub'); $ann->get_ok('/share?path=nope')->status_is(404); $ann->get_ok('/share?path=../2')->status_is(400); $ann->get_ok('/share')->status_is(400);
$ann->get_ok('/share?path=notes.txt' => { Accept => 'application/json' })->status_is(200)->json_is('/summary' => '1 link')->json_is('/links/0/token' => $ft)->json_is('/people' => []);
$ann->post_ok('/share' => \%origin => form => { path => 'Pub', expires => 0 })->status_is(302);
my ($ds) = grep { $_->{rel} eq 'Pub' } values %{ $store->{s} }; my $dt = $ds->{token}; is $ds->{kind}, 'folder'; ok !defined $ds->{expires_at}, 'never expires';
$ann->get_ok('/shares')->content_like(qr/with no expiry\. Copy it below/)->content_like(qr{never expires}); $ann->get_ok('/')->content_like(qr{<a class="share__sum is-shared" href="/share\?path=Pub" title="1 link">1 link</a>});
$ann->post_ok('/share' => \%origin => form => { path => 'nope', expires => 7 })->status_is(404); $ann->post_ok('/share' => \%origin => form => { path => 'notes.txt', expires => 3 })->status_is(400);
$ann->post_ok('/share' => \%origin => form => { path => '.Trash', expires => 7 })->status_is(400); $ann->post_ok('/share' => \%origin => form => { path => 'Pub/leak', expires => 7 })->status_is(404, 'a symlink is not shared');
$ann->post_ok('/share' => form => { path => 'notes.txt', expires => 7 })->status_is(403, 'needs our Origin');
# the public side: no cookie, no account, and identity headers (which nginx strips anyway) count for nothing
my $pub = fresh();
my %forged = ('X-Hearth-Account' => 2, 'X-Hearth-Email' => 'bob@home.test', 'X-Hearth-Roles' => 'admin', 'X-Remote-User' => 'bob@home.test', Authorization => 'Bearer ' . ('b' x 48));
$pub->get_ok("/s/$ft")->status_is(200)->content_is("hello\n")->header_is('Content-Length' => 6)->header_is('Content-Disposition' => q{attachment; filename="notes.txt"; filename*=UTF-8''notes.txt})->content_type_like(qr{^text/plain})->header_is('X-Robots-Tag' => 'noindex, nofollow');
is $store->{s}{$ft}{downloads}, 1, 'the download was counted';
$pub->get_ok("/s/$ft" => \%forged)->status_is(200)->content_is("hello\n", 'forged headers and a bearer token change nothing: the token is the whole credential');
$pub->get_ok("/s/$ft/anything")->status_is(404, 'a file share has nothing under it');
$pub->get_ok("/s/$dt")->status_is(200)->text_like('title' => qr/^Pub [^ ]{1,2} home\.test$/)->content_like(qr{<h1>Shared with you: Pub</h1>})->content_like(qr{<a class="name dir" href="/s/\Q$dt\E/Sub"><svg class="icon icon--folder".*?</svg>Sub</a>})->content_like(qr{<a class="name file" href="/s/\Q$dt\E/readme\.txt"><svg class="icon icon--text".*?</svg>readme\.txt</a></td><td class="s num">7 B</td>})
    ->content_unlike(qr/leak|esc/, 'symlinks are not listed')->content_unlike(qr{Sign out|Manage your account|hearth-account-menu|launcher-btn|/trash|/upload|/shares|<details}, 'no account, no actions on a public page')->content_like(qr{<header class="topbar">.*<img class="topbar__logo"}s, 'the shared top bar, logo only')->content_like(qr{<meta name="robots" content="noindex, nofollow">});
$pub->get_ok("/s/$dt/readme.txt")->status_is(200)->content_is("public\n")->header_like('Content-Disposition' => qr/^attachment; filename="readme\.txt"/);
$pub->get_ok("/s/$dt/Sub")->status_is(200)->content_like(qr{<a class="name file" href="/s/\Q$dt\E/Sub/deep\.txt"><svg class="icon icon--text".*?</svg>deep\.txt</a>})->content_like(qr{<a href="/s/\Q$dt\E">Pub</a><span class="breadcrumb__sep">/</span><a href="/s/\Q$dt\E/Sub">Sub</a>}, 'crumbs inside the share only');
$pub->get_ok("/s/$dt/Sub/deep.txt")->status_is(200)->content_is("deep\n"); $pub->get_ok("/s/$dt/Sub/")->status_is(200);
is $store->{s}{$dt}{downloads}, 2, 'files count, listings do not';
$pub->get_ok("/s/$dt/../notes.txt")->status_is(404, 'no climbing out of the share'); $pub->get_ok("/s/$dt/..%2Fnotes.txt")->status_is(404); $pub->get_ok("/s/$dt/Sub/../../notes.txt")->status_is(404);
$pub->get_ok("/s/$dt/leak")->status_is(404, 'a symlink to a file outside the share'); $pub->get_ok("/s/$dt/esc")->status_is(404, 'a symlink out of the folder'); $pub->get_ok("/s/$dt/esc/2")->status_is(404);
$pub->get_ok("/s/$dt/nope")->status_is(404); $pub->get_ok("/s/$dt/.meta")->status_is(404);
$pub->get_ok('/s/' . ('x' x 24))->status_is(404, 'unknown')->content_like(qr/This link is not here\./)->header_is('X-Robots-Tag' => 'noindex, nofollow'); $pub->get_ok('/s/short')->status_is(404); $pub->get_ok('/s/')->status_is(404);
$pub->post_ok("/s/$ft")->status_is(404, 'nothing to POST to');
$ids->{accounts}{1}{status} = 'disabled'; $pub->get_ok("/s/$ft")->status_is(404, "the owner's account is not active: the link is dead"); $ids->{accounts}{1}{status} = 'active';
$store->{s}{$ft}{expires_at} = time - 1; $pub->get_ok("/s/$ft")->status_is(404, 'expired: 404');
$ann->get_ok('/shares')->content_like(qr/expired \d{4}-/)->content_like(qr/>Remove</, 'the owner sees it expired'); $ann->get_ok('/')->content_unlike(qr{notes\.txt</a><a class="tag"}, 'and the row no longer says shared');
$store->{s}{$ft}{expires_at} = time + 86400;
# revoke: the owner's own only
$bob->post_ok('/shares/revoke' => \%origin => form => { token => $ft })->status_is(302); ok $store->{s}{$ft}, "bob cannot revoke ann's link"; $bob->get_ok('/shares')->content_like(qr/not yours or was gone already/);
$ann->post_ok('/shares/revoke' => \%origin => form => { token => $ft })->status_is(302)->header_is(Location => '/shares'); ok !$store->{s}{$ft}, 'revoked'; $pub->get_ok("/s/$ft")->status_is(404, 'and dead at once');
$ann->get_ok('/shares')->content_like(qr/The link is gone; it will not work any more\./); $ann->post_ok('/shares/revoke' => \%origin => form => { token => 'bad' })->status_is(400);
# a shared file in the trash is not served; restored, it is again
$ann->post_ok('/share' => \%origin => form => { path => 'Pub/readme.txt', expires => 1 })->status_is(302); my ($rs) = grep { $_->{rel} eq 'Pub/readme.txt' } values %{ $store->{s} };
$ann->post_ok('/delete' => \%origin => form => { path => 'Pub/readme.txt' })->status_is(302); $pub->get_ok("/s/$rs->{token}")->status_is(404, 'in the trash: not served');
$ann->post_ok('/trash/restore' => \%origin => form => { name => 'readme.txt' })->status_is(302); $pub->get_ok("/s/$rs->{token}")->status_is(200, 'restored: served again');
unlink "$d/root/1/Pub/leak", "$d/root/1/Pub/esc";

# ---- sharing with a person: an address names an account (its own, or an alias of it); the other sees it under
# Shared with me and nowhere else; the owner's row and panel say who; everything confined like a link's
$bob->get_ok('/shared')->status_is(200)->text_like('title' => qr/^Shared with me [^ ]{1,2} home\.test$/)->content_like(qr/Nothing is shared with you yet/)->content_unlike(qr{Shared with me <span class="badge"}, 'no count when nothing is shared')
    ->content_like(qr{<a class="sidenav__item is-active" href="/shared">Shared with me</a>}, 'the sidenav item, marked');
$ann->post_ok('/grant' => \%origin => form => { path => 'Pub', email => ' Bob@Home.test ' })->status_is(302)->header_is(Location => '/shares');
my ($pg) = grep { $_->{rel} eq 'Pub' } values %{ $store->{g} }; ok $pg, 'the grant is there' or diag explain $store->{g}; is $pg->{grantee_id}, 2, 'to bob'; is $pg->{address}, 'bob@home.test', 'the address as named, trimmed and lower-cased'; is $pg->{kind}, 'folder'; is $pg->{account_id}, 1;
$ann->get_ok('/shares')->status_is(200)->text_like('title' => qr/^Sharing [^ ]{1,2} home\.test$/)->content_like(qr{<div class="banner banner--ok" role="status">Pub is now shared with bob\@home\.test\.</div>})->content_like(qr{<h2>People</h2>})
    ->content_like(qr{<td class="w">bob\@home\.test</td>\s*<td class="t hide-md">Folder</td>})->content_like(qr{<form method="post" action="/grants/revoke"><input type="hidden" name="grant_id" value="\Q$pg->{grant_id}\E"><button type="submit" class="btn btn-sm btn-danger">Remove</button></form>}, 'the Sharing page lists the person, with Remove');
$ann->get_ok('/')->status_is(200); my $pdom = $ann->tx->res->dom;
is $pdom->at('td.sh a.share__sum[href="/share?path=Pub"]')->text, 'bob@home.test, 1 link', 'the Shared column: the people, then the links as a count';
$ann->get_ok('/share?path=Pub'); $pdom = $ann->tx->res->dom;
is $pdom->at('.share__person .who')->text, 'bob@home.test'; like $pdom->at('.share__person .since')->text, qr/^since 2026-12-10 09:00$/;
ok $pdom->at('.share__person form[action="/grants/revoke"] input[name="grant_id"][value="' . $pg->{grant_id} . '"]'), 'a Remove in the panel'; ok $pdom->at('form.share__grant input[name="email"][type="email"]'), 'and a box for the next person';
$ann->get_ok('/'); is $ann->tx->res->dom->at('td.sh a.share__sum[href="/share?path=notes.txt"]')->text, 'no', 'the rest unchanged';
# the file manager's JSON: the people with the links; an address that is nobody's gets one answer and nothing else
$ann->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { path => 'Pub', email => 'bob@home.test' })->status_is(200)->json_is('/ok' => Mojo::JSON->false)->json_is('/notice' => 'Pub was shared with bob@home.test already.')->json_is('/summary' => 'bob@home.test, 1 link')->json_is('/people/0/address' => 'bob@home.test')->json_is('/people/0/grant_id' => $pg->{grant_id})->json_is('/people/0/since' => '2026-12-10 09:00')->json_hasnt('/people/1')->json_is('/links/0/token' => $dt);
is scalar(keys %{ $store->{g} }), 1, 'once per address';
$ann->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { path => 'Pub', email => 'nobody@home.test' })->status_is(200)->json_is('/ok' => Mojo::JSON->false)->json_is('/notice' => 'No account with that address.')->json_is('/summary' => 'bob@home.test, 1 link');
$ann->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { path => 'Pub', email => 'paused@home.test' })->status_is(200)->json_is('/ok' => Mojo::JSON->false)->json_is('/notice' => 'No account with that address.', 'a paused alias: the same answer');
$ann->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { path => 'Pub', email => 'gone@home.test' })->status_is(200)->json_is('/ok' => Mojo::JSON->false)->json_is('/notice' => 'No account with that address.', 'an alias of a deleted account: the same answer');
$ann->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { path => 'Pub', email => 'not an address' })->status_is(200)->json_is('/ok' => Mojo::JSON->false)->json_is('/notice' => 'No account with that address.');
$ann->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { path => 'Pub', email => 'ann@home.test' })->status_is(200)->json_is('/ok' => Mojo::JSON->false)->json_is('/notice' => 'That is your own address.');
is scalar(keys %{ $store->{g} }), 1, 'none of those made a grant';
$ann->post_ok('/grant' => \%origin => form => { path => 'Pub', email => 'nobody@home.test', back => '' })->status_is(302)->header_is(Location => '/'); $ann->get_ok('/')->content_like(qr{<div class="banner banner--error" role="alert">No account with that address\.</div>}, 'without scripts: an error banner back in the folder');
$ann->post_ok('/grant' => \%origin => form => { path => 'nope', email => 'bob@home.test' })->status_is(404); $ann->post_ok('/grant' => \%origin => form => { path => '.Trash', email => 'bob@home.test' })->status_is(400); $ann->post_ok('/grant' => \%origin => form => { path => '', email => 'bob@home.test' })->status_is(400);
$ann->post_ok('/grant' => form => { path => 'Pub', email => 'bob@home.test' })->status_is(403, 'needs our Origin');
# an alias names its account: the grant goes to bob, the owner's page shows the alias (never whose it is), bob sees one more row
$ann->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { path => 'notes.txt', email => 'Shop@home.test' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/notice' => 'notes.txt is now shared with shop@home.test.')->json_is('/summary' => 'shop@home.test')->json_is('/people/0/address' => 'shop@home.test')->json_is('/links' => []);
my ($ng) = grep { $_->{rel} eq 'notes.txt' } values %{ $store->{g} }; is $ng->{grantee_id}, 2, 'the alias found bob'; is $ng->{address}, 'shop@home.test';
$ann->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { path => 'Pub', email => 'shop@home.test' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/summary' => 'bob@home.test, shop@home.test, 1 link', 'the same account under another address is another entry: the owner is not told it is the same person');
my ($sg) = grep { $_->{rel} eq 'Pub' && $_->{address} eq 'shop@home.test' } values %{ $store->{g} };
# bob's side: Shared with me lists them (newest first), the folder opens read-only, files download; nothing of the account around it is his
$bob->get_ok('/')->status_is(200)->content_like(qr{href="/shared">Shared with me <span class="badge" title="3 items shared with you">3</span></a>}, 'the count in the sidenav');
$bob->get_ok('/shared')->status_is(200)->content_unlike(qr/Nothing is shared with you yet/);
$pdom = $bob->tx->res->dom;
is_deeply [ map { $_->text } $pdom->find('table.shared-list tbody td.n .name')->each ], [ 'Pub', 'notes.txt', 'Pub' ], 'what was shared with him, newest first';
is $pdom->at('table.shared-list tbody tr:nth-child(1) td.n a.name')->attr('href'), "/shared/$sg->{grant_id}", 'a grant opens by its id'; is $pdom->at('table.shared-list tbody tr:nth-child(2) td.n a.name')->attr('href'), "/shared/$ng->{grant_id}";
is_deeply [ map { $_->text } $pdom->find('table.shared-list tbody td.f')->each ], [ ('ann@home.test') x 3 ], 'shared by'; is_deeply [ map { $_->text } $pdom->find('table.shared-list tbody td.t')->each ], [ 'Folder', 'Text', 'Folder' ];
is_deeply [ map { $_->text } $pdom->find('table.shared-list thead th')->each ], [ 'Name', 'Shared by', 'Kind', 'Since' ];
$bob->get_ok("/shared/$pg->{grant_id}")->status_is(200)->text_like('title' => qr/^Pub [^ ]{1,2} home\.test$/)->content_like(qr{<h1>Pub</h1>\s*<p class="shared-by">Shared with you by ann\@home\.test on 2026-12-10 09:00 \x{b7} read-only</p>})
    ->content_like(qr{<a class="sidenav__item is-active" href="/shared">Shared with me}, 'his own page around it (the tree is his)')->content_like(qr{<span class="who">bob\@home\.test</span>})
    ->content_like(qr{<nav class="breadcrumb" aria-label="Where you are"><a href="/shared">Shared with me</a><span class="breadcrumb__sep">/</span><a href="/shared/\Q$pg->{grant_id}\E" aria-current="page">Pub</a></nav>})
    ->content_like(qr{<a class="name dir" href="/shared/\Q$pg->{grant_id}\E/Sub">})->content_like(qr{<a class="name file" href="/shared/\Q$pg->{grant_id}\E/readme\.txt">.*?readme\.txt</a></td><td class="s num">7 B</td>}s)
    ->content_unlike(qr{action="/upload"|action="/mkdir"|action="/rename"|action="/delete"|action="/share"|action="/grant"|class="pop share"|class="pop pop--right rowmenu"}, 'read-only: no actions on what is not his')->content_like(qr{Only ann\@home\.test can change what is here\.});
$bob->get_ok("/shared/$pg->{grant_id}/")->status_is(200); $bob->get_ok("/shared/$pg->{grant_id}/Sub")->status_is(200)->content_like(qr{<a href="/shared/\Q$pg->{grant_id}\E">Pub</a><span class="breadcrumb__sep">/</span><a href="/shared/\Q$pg->{grant_id}\E/Sub" aria-current="page">Sub</a>}, 'crumbs inside the share only')->content_like(qr{href="/shared/\Q$pg->{grant_id}\E/Sub/deep\.txt"});
$bob->get_ok("/shared/$pg->{grant_id}/readme.txt")->status_is(200)->content_is("public\n")->header_like('Content-Disposition' => qr/^attachment; filename="readme\.txt"/, 'a file inside downloads'); $bob->get_ok("/shared/$pg->{grant_id}/Sub/deep.txt")->status_is(200)->content_is("deep\n");
$bob->get_ok("/shared/$ng->{grant_id}")->status_is(200)->content_is("hello\n")->header_like('Content-Disposition' => qr/^attachment; filename="notes\.txt"/, 'a shared file is the download'); $bob->get_ok("/shared/$ng->{grant_id}/anything")->status_is(404, 'a file has nothing under it');
is $store->{s}{$dt}{downloads}, 2, 'a grant\'s downloads are not a link\'s';
# confined to the shared folder: no climbing out, no symlink out, not the trash
symlink "$d/root/1/q1.txt", "$d/root/1/Pub/leak"; symlink "$d/root", "$d/root/1/Pub/esc"; spew_atomic("$d/root/1/q1.txt", 'secret');
$bob->get_ok("/shared/$pg->{grant_id}/../notes.txt")->status_is(404, 'no climbing out of the share'); $bob->get_ok("/shared/$pg->{grant_id}/..%2Fnotes.txt")->status_is(404); $bob->get_ok("/shared/$pg->{grant_id}/Sub/../../q1.txt")->status_is(404);
$bob->get_ok("/shared/$pg->{grant_id}/leak")->status_is(404, 'a symlink to a file outside the share'); $bob->get_ok("/shared/$pg->{grant_id}/esc")->status_is(404, 'a symlink out of the folder'); $bob->get_ok("/shared/$pg->{grant_id}/esc/2")->status_is(404); $bob->get_ok("/shared/$pg->{grant_id}/nope")->status_is(404);
$bob->get_ok("/shared/$pg->{grant_id}")->content_unlike(qr/leak|esc/, 'symlinks are not listed'); unlink "$d/root/1/Pub/leak", "$d/root/1/Pub/esc", "$d/root/1/q1.txt";
# only the grantee: the owner, a stranger to the grant and a stranger to the suite all get 404
$ann->get_ok("/shared/$pg->{grant_id}")->status_is(404)->content_like(qr{<div class="empty__title">This is not shared with you\.</div>})->content_like(qr{<a class="sidenav__item is-active" href="/shared">}, 'the owner opening her own grant: not hers to see this way');
$ann->get_ok("/shared/$pg->{grant_id}/readme.txt")->status_is(404); $bob->get_ok('/shared/999999')->status_is(404, 'no such grant'); $bob->get_ok('/shared/abc')->status_is(404);
fresh()->get_ok("/shared/$pg->{grant_id}")->status_is(302, 'a stranger is sent to sign in'); fresh()->get_ok('/shared')->status_is(302);
$ids->{accounts}{1}{status} = 'disabled'; $bob->get_ok("/shared/$pg->{grant_id}")->status_is(404, "the owner's account is not active: nothing is shared"); $bob->get_ok('/shared')->content_like(qr/Nothing is shared with you yet/); $ids->{accounts}{1}{status} = 'active';
# renamed or trashed by the owner: the grant points at the old name and finds nothing, like a link; restored, it works again
$ann->post_ok('/rename' => \%origin => form => { path => 'notes.txt', name => 'notes2.txt' })->status_is(302); $bob->get_ok("/shared/$ng->{grant_id}")->status_is(404, 'renamed: not there any more');
$bob->get_ok('/shared')->status_is(200)->content_like(qr{<td class="n gone"><span class="name file">.*?notes\.txt</span><div class="path">not there any more: ann\@home\.test moved or removed it</div>}s, 'and the list says so instead of a dead link');
$ann->post_ok('/rename' => \%origin => form => { path => 'notes2.txt', name => 'notes.txt' })->status_is(302); $bob->get_ok("/shared/$ng->{grant_id}")->status_is(200, 'back under its name: served again');
$ann->post_ok('/delete' => \%origin => form => { path => 'Pub' })->status_is(302); $bob->get_ok("/shared/$pg->{grant_id}")->status_is(404, 'in the trash: not served'); $bob->get_ok("/shared/$pg->{grant_id}/readme.txt")->status_is(404);
$ann->post_ok('/trash/restore' => \%origin => form => { name => 'Pub' })->status_is(302); $bob->get_ok("/shared/$pg->{grant_id}/readme.txt")->status_is(200, 'restored: served again');
# taking it back: the owner's own only; JSON for the row, a redirect for a plain form
$bob->post_ok('/grants/revoke' => \%origin => form => { grant_id => $pg->{grant_id} })->status_is(302); ok $store->{g}{ $pg->{grant_id} }, "bob cannot take back what ann shared with him"; $bob->get_ok('/shares')->content_like(qr{banner--error" role="alert">That was not yours or was gone already\.});
$ann->post_ok('/grants/revoke' => { %origin, Accept => 'application/json' } => form => { grant_id => $sg->{grant_id}, path => 'Pub' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/notice' => 'shop@home.test no longer sees Pub.')->json_is('/summary' => 'bob@home.test, 1 link')->json_is('/people/0/address' => 'bob@home.test')->json_hasnt('/people/1');
ok !$store->{g}{ $sg->{grant_id} }, 'gone'; $bob->get_ok("/shared/$sg->{grant_id}")->status_is(404, 'and dead at once'); $bob->get_ok("/shared/$pg->{grant_id}")->status_is(200, 'the other grant on the same folder stands');
$ann->post_ok('/grants/revoke' => \%origin => form => { grant_id => $pg->{grant_id}, back => '' })->status_is(302)->header_is(Location => '/', 'without scripts: back to the folder'); ok !$store->{g}{ $pg->{grant_id} }; $ann->get_ok('/')->content_like(qr{banner--ok" role="status">bob\@home\.test no longer sees Pub\.});
$ann->post_ok('/grants/revoke' => \%origin => form => { grant_id => $pg->{grant_id} })->status_is(302)->header_is(Location => '/shares'); $ann->get_ok('/shares')->content_like(qr/not yours or was gone already/); $ann->post_ok('/grants/revoke' => \%origin => form => { grant_id => 'x' })->status_is(400);
$bob->get_ok('/')->content_like(qr{href="/shared">Shared with me <span class="badge" title="1 item shared with you">1</span></a>}, 'one left (notes.txt by the alias)');
{ local $store->{ok} = 0; my $t0 = fresh(as => 'a' x 48); $t0->post_ok('/grant' => \%origin => form => { path => 'Pub', email => 'bob@home.test' })->status_is(503, 'before the migration: sharing says so'); $t0->get_ok('/shared')->status_is(200)->content_like(qr/Nothing is shared with you yet/) }

# ---- the CLI-side module
$ENV{HEARTH_NGINX_CONFD} = "$d/nginx-drive.conf"; $ENV{HEARTH_SYSTEMD_DIR} = "$d/systemd"; make_path("$d/systemd");
mkdir "$d/secrets"; chmod 0700, "$d/secrets"; spew_atomic("$d/secrets/db.password", "pw\n", 0600); $ENV{HEARTH_SECRETS_DIR} = "$d/secrets";
my (@cmds, %health, $nginx_active);
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; push @cmds, join ' ', @cmd; return ("@cmd" =~ /is-active -- nginx/ ? ($nginx_active ? 0 : 3) : 0, '', '') };
my $http = sub ($url) { return $health{res} // { success => 0, status => 599, reason => 'Internal Exception', content => 'Connection refused' } };
require Hearth::Config;
spew_atomic("$d/hearth.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { drive: { enabled: true } }\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
my @migrated;
sub mod (%o) { my $m = Hearth::Drive->new(cli => $cli, name => 'drive', config => $cfg, fcfg => { enabled => 1, %{ $o{fcfg} // {} } }, runner => $runner, http => $http, migrate => sub { push @migrated, 1; return @{ $o{pending} // [] } }); $m->{wait_tries} = 1; $m->{identity} = $ids; $m->{store} = $store; return $m }
sub run_verb ($m, @argv) { my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; $m->{cli}{out} = \*STDOUT; return ($rc, $out, $x) }
my $m = mod();
is $m->root, "$d/root", 'root (from the test env)'; is $m->unit, 'hearth-drive.service'; is $m->service_user, 'hearth-drive'; is_deeply [ $m->service_groups ], ['www-data'], 'in www-data to share files with nginx';
is_deeply [ map { $_->{name} } $m->verbs ], [qw(status url accounts quota recount shares unshare grants ungrant index purge import convert maintenance fsck export)], 'the verbs';
my ($site) = $m->http_sites;
is $site->{name}, 'drive'; is $site->{auth}, 1, 'the page is behind the login (cookie)'; is $site->{proxy}, 'http://127.0.0.1:8083';
like $site->{extra}, qr/client_max_body_size 2048m;\n\s+proxy_request_buffering off;/, 'big uploads, streamed';
like $site->{extra}, qr/location = \/_hearth\/drive_auth \{\n\s+internal;\n\s+proxy_pass http:\/\/127\.0\.0\.1:8083\/dav-auth;\n.*?proxy_set_header X-Original-Method \$request_method;\n\s+proxy_set_header X-Original-Content-Length \$content_length;/s, 'WebDAV asks the daemon: who, and does it fit';
like $site->{extra}, qr/location \@hearth_quota \{\n\s+default_type text\/plain;\n\s+if \(\$hearth_quota = over\) \{ return 507 "Insufficient Storage: this folder is at its quota\.\\n"; \}\n\s+return 403;/, 'over quota: 507, any other 403 stays a 403';
like $site->{extra}, qr/location \/dav\/ \{\n\s+auth_request \/_hearth\/drive_auth;\n\s+auth_request_set \$hearth_account \$upstream_http_x_hearth_account;\n\s+auth_request_set \$hearth_quota \$upstream_http_x_hearth_quota;\n\s+error_page 403 = \@hearth_quota;\n\s+alias \Q$d\E\/root\/\$hearth_account\/;\n\s+dav_methods PUT DELETE MKCOL COPY MOVE;\n\s+dav_ext_methods PROPFIND OPTIONS LOCK UNLOCK;\n\s+dav_ext_lock zone=hearth_drive;\n\s+dav_access user:rw group:rw;\n\s+create_full_put_path on;/, 'WebDAV on the account\'s folder (by id)';
# /s/ is public: no auth_request, proxied with the headers the site's / gets, the identity headers emptied
my ($s_block) = $site->{extra} =~ /(    location \/s\/ \{\n.*?\n    \})/s;
like $s_block, qr/^\s+auth_request off;\n\s+proxy_pass http:\/\/127\.0\.0\.1:8083;\n\s+proxy_http_version 1\.1;/m, '/s/ needs no session; the URI goes through as is';
like $s_block, qr/proxy_set_header X-Hearth-Account "";\n\s+proxy_set_header X-Hearth-Email "";\n\s+proxy_set_header X-Hearth-Roles "";\n\s+proxy_set_header X-Remote-User "";/, 'a visitor cannot forge who they are';
{
    require Hearth::Web;
    my $conf = Hearth::Web->new(cli => $cli, name => 'web', config => $cfg, fcfg => { enabled => 1 })->render({ name => 'drive', hosts => ['drive.home.test'], kind => 'proxy', proxy => $site->{proxy}, auth => 1, login_listen => 'http://127.0.0.1:8081', login_url => 'http://login.home.test/login', extra => $site->{extra} });
    my ($root_block) = $conf =~ /(    location \/ \{\n.*?\n    \})/s;
    my @want = grep { !/X-Hearth-|X-Remote-User/ } $root_block =~ /^\s+(proxy_set_header .*;)$/mg;
    ok @want >= 5, 'the / location sets the proxy headers'; like $s_block, qr/\Q$_\E/, "/s/ sets '$_' too" for @want;
    like $conf, qr/location \/ \{\n\s+auth_request \/_hearth\/auth;/, 'the rest of the site is behind the login';
}
like((mod(fcfg => { max_file_mb => 100 })->http_sites)[0]{extra}, qr/client_max_body_size 100m;/, 'max_file_mb from config');
is_deeply [ $m->firewall_ports ], [], 'nothing on the firewall';
is_deeply [ $m->backup_paths ], ["$d/root"], 'backed up'; is_deeply [ $m->data ], [ { what => "the files (every account's folder)", path => "$d/root" } ], 'forget --data';
is_deeply $m->check->{problems}, [], 'no problems'; like join("\n", @{ mod(fcfg => { max_zip_mb => '2G' })->check->{problems} }), qr/^max_zip_mb must be a whole number$/, 'max_zip_mb is checked'; like join("\n", @{ mod(fcfg => { max_file_mb => 'lots', trash_days => 'soon', quota => 'big' })->check->{problems} }), qr/max_file_mb must be a whole number\ntrash_days must be a whole number\nquota must be like 10G, 500M, 1T or 0/;
is mod(fcfg => { quota => '10G' })->quota_mb, 10240, 'quota from config'; is $m->quota_mb, 1048576, 'a terabyte by default (Hearth::Util DEFAULT_QUOTA)'; is mod(fcfg => { quota => 0 })->quota_mb, 0, '0 = unlimited'; is mod(fcfg => { quota => '2T' })->quota_mb, 2097152, '2T'; is $m->trash_days, 30; is mod(fcfg => { trash_days => 7 })->trash_days, 7;
{ local $ENV{HEARTH_DRIVE_ROOT}; like join("\n", @{ mod(fcfg => { root => 'relative' })->check->{problems} }), qr/root must be an absolute path/; is mod()->root, '/srv/hearth/drive', 'default root' }
# prepare: the snippet (and the drop-in only for a non-default root)
@cmds = (); @migrated = ();
my $mp = mod(pending => ['migrated drive to 003']); my @ch = $mp->prepare;
like "@ch", qr/migrated drive to 003/, 'prepare applies the schema'; ok @migrated;
like "@ch", qr/wrote \Q$d\E\/nginx-drive\.conf/, 'the lock zone snippet'; is slurp("$d/nginx-drive.conf"), "# Written by hearth (the drive feature): the lock table for WebDAV clients.\ndav_ext_lock_zone zone=hearth_drive:10m;\n";
ok $mp->{nginx_changed}, 'nginx has to reload';
like "@ch", qr/wrote \Q$d\E\/systemd\/hearth-drive\.service\.d\/hearth-root\.conf/, 'a drop-in: the root is not the default here'; like slurp("$d/systemd/hearth-drive.service.d/hearth-root.conf"), qr/^\[Service\]\nReadWritePaths=\Q$d\E\/root$/m; like "@cmds", qr/systemctl daemon-reload/;
@cmds = (); my $m2 = mod(); @ch = $m2->prepare; unlike "@ch", qr/wrote/, 'second prepare: nothing to write'; ok !$m2->{nginx_changed};
# reconcile: reload nginx when it runs and the snippet changed; make every active account's folder
$nginx_active = 1; @cmds = (); rmdir "$d/root/2";
$health{res} = { success => 1, status => 200, reason => 'OK', content => qq({"ok":true,"hearthd":"$Hearth::VERSION","db":"ok"}) };   # the daemon answers (a silent one fails the apply)
my @rc = $mp->reconcile;
like "@rc", qr/reloaded nginx \(the WebDAV lock table\)/, 'reloaded'; like "@cmds", qr/nginx -t.*systemctl --no-ask-password reload -- nginx\.service/s, 'tested first';
like "@rc", qr/created the folder of 1 account/, "bob's folder (ann has hers; the deleted account gets none)"; ok -d "$d/root/2" && !-d "$d/root/3";
is((stat "$d/root/2")[2] & 07777, 02770, 'setgid, group-writable');
@cmds = (); is_deeply [ $m->reconcile ], [], 'then nothing'; unlike "@cmds", qr/reload/, 'no reload without a change';
# recount: the total is whatever the deltas made it; the walk sets it right
spew_atomic("$d/root/2/a.txt", 'x' x 1000); spew_atomic("$d/root/2/b.txt", 'y' x 1000);
$store->{u}{1}{bytes} += 5 * 1048576;     # a drift (a PUT let through that never landed, say)
my ($rc, $out, $x) = run_verb($m, 'recount', 'ann@home.test'); is $rc, 0, 'recount ok' or diag $x;
is $out, "ann\@home.test: 3 files, 0.0 MB (the total said 3 files, 5.0 MB)\n", 'a drifted total is set right'; is_deeply [ @{ $store->{u}{1} }{qw(bytes files stale)} ], [ 18, 3, 0 ];
($rc, $out) = run_verb($m, 'recount'); is $out, "ann\@home.test: 3 files, 0.0 MB (as recorded)\nbob\@home.test: 2 files, 0.0 MB (the total said 0 files, 0.0 MB)\n", 'everyone with a folder (bob\'s row dates from his first visit, before the files were put there)';
$cli->{opt}{json} = 1; ($rc, $out) = run_verb($m, 'recount', 'bob@home.test'); like $out, qr/"was_files" : 2/, 'json'; delete $cli->{opt}{json};
($rc, $out, $x) = run_verb($m, 'recount', 'nobody@home.test'); like $x, qr/no account nobody/;
# accounts: from the table (never a name)
($rc, $out, $x) = run_verb($m, 'accounts'); is $rc, 0, 'accounts ok' or diag $x;
like $out, qr/^ACCOUNT\s+FILES\s+SIZE\s+QUOTA\s+TRASH\s+COUNTED\s+STATUS\nann\@home\.test\s+3\s+0\.0 MB\s+1 TB\s+0\s+just now\s+active\nbob\@home\.test\s+2\s+0\.0 MB\s+1 TB\s+0\s+just now\s+active\n$/, 'accounts table'; unlike $out, qr/notes\.txt|a\.txt/, 'no names';
is $store->{counts}, 13, 'accounts did not count: the rows were fresh';
$store->{u}{2}{at} -= 7 * 3600; ($rc, $out) = run_verb($m, 'accounts'); is $store->{counts}, 14, 'a row older than six hours is counted again'; like $out, qr/bob\@home\.test\s+2\s+0\.0 MB\s+1 TB\s+0\s+just now/;
$store->{u}{2}{at} -= 3 * 3600; ($rc, $out) = run_verb($m, 'accounts'); like $out, qr/bob\@home\.test\s+2\s+0\.0 MB\s+1 TB\s+0\s+3 h ago/, 'the age shown'; is $store->{counts}, 14;
is Hearth::Drive::Store::USAGE_MAX_AGE(), 21600, 'six hours';
# the quota verb
($rc, $out, $x) = run_verb($m, 'quota', 'bob@home.test', '5G'); is $rc, 0, 'quota set' or diag $x; is $out, "bob\@home.test: quota 5 GB\nbob\@home.test: limit 5 GB (set for this account), used 0.0 MB in 2 files\n", 'set and shown';
is $store->quota_for(2), 5120, 'stored in MB';
($rc, $out) = run_verb($m, 'accounts'); like $out, qr/bob\@home\.test\s+2\s+0\.0 MB\s+5 GB\s+0\s+/, 'accounts shows it';
($rc, $out) = run_verb(mod(fcfg => { quota => '500M' }), 'quota', 'ann@home.test'); is $out, "ann\@home.test: limit 500 MB (the default), used 0.0 MB in 3 files\n", 'the default when none is set';
($rc, $out) = run_verb($m, 'quota', 'bob@home.test', 'default'); like $out, qr/^bob\@home\.test: back to the default quota \(1 TB\)\nbob\@home\.test: limit 1 TB \(the default\)/, 'back to the default'; ok !defined $store->quota_for(2);
($rc, $out, $x) = run_verb($m, 'quota', 'bob@home.test', 'lots'); like $x, qr/size must be like 10G, 500M or 0/, 'a bad size';
($rc, $out, $x) = run_verb($m, 'quota', 'nobody@home.test'); like $x, qr/no account nobody/, 'unknown account';
$store->{ok} = 0; ($rc, $out, $x) = run_verb($m, 'quota', 'bob@home.test', '1G'); like $x, qr/drive schema is not in place yet/, 'before the migration'; ($rc, $out, $x) = run_verb($m, 'recount'); like $x, qr/drive schema is not in place yet/; $store->{ok} = 1;
$cli->{opt}{json} = 1; ($rc, $out) = run_verb($m, 'accounts'); like $out, qr/"files" : 2/, 'json'; like $out, qr/"counted" : "/; delete $cli->{opt}{json};
# shares and unshare, for the operator
my $tok = $store->create_share(2, 'x.txt', 'file', 1);
($rc, $out, $x) = run_verb($m, 'shares'); is $rc, 0, 'shares ok' or diag $x;
like $out, qr/^ACCOUNT\s+PATH\s+KIND\s+MADE\s+EXPIRES\s+FETCHED\s+TOKEN\nann\@home\.test\s+Pub\/readme\.txt\s+file\s+2026-12-09 10:00\s+\d{4}-\d\d-\d\d \d\d:\d\d\s+1\s+\Q$rs->{token}\E\nann\@home\.test\s+Pub\s+folder\s+2026-12-09 10:00\s+never\s+2\s+\Q$dt\E\nbob\@home\.test\s+x\.txt\s+file\s+2026-12-09 10:00\s+\d{4}-\d\d-\d\d \d\d:\d\d\s+0\s+\Q$tok\E\n$/, 'every link' or diag $out;
($rc, $out) = run_verb($m, 'shares', 'bob@home.test'); unlike $out, qr/ann/, "one account's";
$cli->{opt}{json} = 1; ($rc, $out) = run_verb($m, 'shares', 'ann@home.test'); like $out, qr/"url" : "http:\/\/drive\.home\.test\/s\/\Q$dt\E"/, 'json, with the URL'; like $out, qr/"expired" : false/; delete $cli->{opt}{json};
($rc, $out, $x) = run_verb($m, 'unshare', $tok); is $out, "took back the link $tok\n"; ok !$store->{s}{$tok}, 'gone';
($rc, $out, $x) = run_verb($m, 'unshare', $tok); like $x, qr/no such link/; ($rc, $out, $x) = run_verb($m, 'unshare', 'short'); like $x, qr/^usage: hearth drive unshare <token>/;
($rc, $out) = run_verb($m, 'shares', 'bob@home.test'); is $out, "bob\@home.test has no public links\n";
# grants and ungrant: what is shared with whom (the address as named; the JSON has the account behind it too)
my $bg = $store->create_grant(2, 'x.txt', 'file', 1, 'ann@home.test');
($rc, $out, $x) = run_verb($m, 'grants'); is $rc, 0, 'grants ok' or diag $x;
like $out, qr/^ACCOUNT\s+PATH\s+KIND\s+WITH\s+SINCE\s+ID\nann\@home\.test\s+notes\.txt\s+file\s+shop\@home\.test\s+2026-12-10 09:00\s+\Q$ng->{grant_id}\E\nbob\@home\.test\s+x\.txt\s+file\s+ann\@home\.test\s+2026-12-10 09:00\s+$bg\n$/, 'every grant' or diag $out;
($rc, $out) = run_verb($m, 'grants', 'bob@home.test'); unlike $out, qr/notes/, "one account's"; like $out, qr/x\.txt/;
$cli->{opt}{json} = 1; ($rc, $out) = run_verb($m, 'grants', 'ann@home.test'); like $out, qr/"address" : "shop\@home\.test"/, 'json: the address named'; like $out, qr/"grantee" : "bob\@home\.test"/, 'and the account behind it, for the operator'; like $out, qr/"grant_id" : \Q$ng->{grant_id}\E,/; delete $cli->{opt}{json};
($rc, $out, $x) = run_verb($m, 'ungrant', $bg); is $out, "took back x.txt from ann\@home.test (bob\@home.test shared it)\n" or diag $x; ok !$store->{g}{$bg}, 'gone';
($rc, $out, $x) = run_verb($m, 'ungrant', $bg); like $x, qr/no such grant/; ($rc, $out, $x) = run_verb($m, 'ungrant', 'abc'); like $x, qr/^usage: hearth drive ungrant <id>/;
($rc, $out) = run_verb($m, 'grants', 'bob@home.test'); is $out, "bob\@home.test shares nothing with anyone\n";
($rc, $out, $x) = run_verb($m, 'grants', 'nobody@home.test'); like $x, qr/no account nobody/;
$store->{ok} = 0; ($rc, $out, $x) = run_verb($m, 'grants'); like $x, qr/drive schema is not in place yet/; $store->{ok} = 1;
# purge: what sat in the trash longer than trash_days, and expired links (the timer's work)
$ann->post_ok('/delete' => \%origin => form => { path => 'Pub/Sub' })->status_is(302); $ann->post_ok('/delete' => \%origin => form => { path => 'Pub/readme.txt' })->status_is(302);
my $tr = Hearth::Drive::Trash->new(home => "$d/root/1"); my $mt = $tr->meta; $mt->{Sub}{at} = time - 31 * 86400; $tr->save_meta($mt);
$store->{s}{ $rs->{token} }{expires_at} = time - 10;
is_deeply [ map { $_->{name} } @{ $tr->list } ], [ 'readme.txt', 'Sub' ], 'newest first';
$cli->{opt}{'dry-run'} = 1; ($rc, $out, $x) = run_verb($m, 'purge'); is $out, "would drop 1 item (0.0 MB) from the trash of 1 account (older than 30 days), and 1 expired link\n", 'dry run' or diag $x; ok -d "$d/root/1/.Trash/Sub"; delete $cli->{opt}{'dry-run'};
($rc, $out, $x) = run_verb($m, 'purge'); is $out, "dropped 1 item (0.0 MB) from the trash of 1 account (older than 30 days), and 1 expired link\n", 'purged' or diag $x;
ok !-e "$d/root/1/.Trash/Sub" && -f "$d/root/1/.Trash/readme.txt", 'the old one went, the fresh one stays'; ok !$store->{s}{ $rs->{token} }, 'the expired link is gone'; ok $store->{s}{$dt}, 'the live one stays';
is_deeply [ @{ $store->{u}{1} }{qw(bytes files)} ], [ 13, 2 ], 'deep.txt came off the total'; ok !exists $tr->meta->{Sub}, 'and off the record';
($rc, $out) = run_verb(mod(fcfg => { trash_days => 0 }), 'purge'); is $out, "dropped 1 item (0.0 MB) from the trash of 1 account (older than 0 days), and 0 expired links\n", 'trash_days 0: everything';
is_deeply [ trash_names() ], [], 'empty'; is_deeply [ @{ $store->{u}{1} }{qw(bytes files)} ], [ 6, 1 ];
# deprovision hooks
is_deeply [ $m->account_objects('Bob@home.test') ], [ { what => 'files', path => "$d/root/2", detail => "$d/root/2 (2 files, 0.0 MB)" } ], 'account_objects';
is_deeply [ $m->account_objects('nobody@home.test') ], [], 'unknown account: nothing';
is_deeply [ $m->account_purge('bob@home.test') ], [ "removed the files $d/root/2 (2 files, 0.0 MB)" ], 'account_purge'; ok !-d "$d/root/2"; ok !$store->{u}{2}, 'and the usage row';
is_deeply [ $m->account_purge('bob@home.test') ], [], 'again: nothing';
# the account row gone already (the admin page deletes it first, then queues drive.purge-account): the id names the folder
{
    make_path("$d/root/2/Sub"); spew_atomic("$d/root/2/Sub/left.txt", 'x' x 2048); spew_atomic("$d/root/2/top.txt", 'y' x 1024);
    my $bob = delete $ids->{accounts}{2};
    is_deeply [ $m->account_objects('bob@home.test') ], [], 'no row and no id: nothing can be named';
    is_deeply [ $m->account_objects('bob@home.test', account_id => 2) ], [ { what => 'files', path => "$d/root/2", detail => "$d/root/2 (0.0 MB, the account row is gone)" } ], 'with the id: the folder, sized by itself (no usage row is written for an account that is gone)';
    my %rq = $m->admin_requests;
    is_deeply [ keys %rq ], ['drive.purge-account'], 'one kind'; is $rq{'drive.purge-account'}{code}, 'request_purge_account', 'its method';
    like((eval { $m->request_purge_account({ email => 'bob@home.test' }); 1 } ? '' : $@), qr/^drive\.purge-account: bob\@home\.test has no account row any more and no account_id was given/, 'the request without an id for a gone account: dies, says why');
    like((eval { $m->request_purge_account({}); 1 } ? '' : $@), qr/^drive\.purge-account: no email given$/, 'no email: dies');
    is_deeply [ $m->request_purge_account({ email => 'bob@home.test', account_id => 2 }) ], [ "removed the files $d/root/2 (0.0 MB, the account row is gone)" ], 'with the id: the folder goes'; ok !-d "$d/root/2", 'gone';
    is_deeply [ $m->request_purge_account({ email => 'bob@home.test', account_id => 2 }) ], [ "no folder for bob\@home.test under $d/root on this node" ], 'again: nothing there, said without failing';
    is_deeply [ $m->account_purge('bob@home.test', account_id => '../etc') ], [], 'a crafted id is not a number: nothing named, nothing removed';
    $ids->{accounts}{2} = $bob;
}
($rc, $out, $x) = run_verb($m, 'url'); is $out, "http://drive.home.test/\n", 'url verb';

# ---- import: a directory tree from another system into an account's folder (bob's was purged above)
my $src = "$d/src"; make_path("$src/Photos/2025", "$src/.Trash", "$src/Docs");
spew_atomic("$src/readme.txt", "hello\n"); spew_atomic("$src/Photos/2025/one.jpg", 'x' x 3000); spew_atomic("$src/Docs/a.txt", 'a'); spew_atomic("$src/.Trash/old.txt", 'old'); spew_atomic("$src/.hidden", 'h');
utime 1_600_000_000, 1_600_000_000, "$src/readme.txt";
symlink '/etc/hostname', "$src/Docs/hn"; symlink "$d/root", "$src/out";
$store->set_quota(2, 1);
$cli->{opt}{'dry-run'} = 1; ($rc, $out, $x) = run_verb($m, 'import', 'bob@home.test', $src, '--into', 'Old files'); delete $cli->{opt}{'dry-run'};
is $rc, 1, 'dry run: exit 1, something would be skipped' or diag $x;
is $out, "skipped out (a symlink: not followed)\nskipped .Trash (the page's trash)\nskipped Docs/hn (a symlink: not followed)\nwould copy 4 files (0.0 MB) and 5 folders from $src into bob\@home.test's folder (Old files), 3 skipped\n", 'dry run says what would happen' or diag $out;
ok !-d "$d/root/2", 'and writes nothing';
($rc, $out, $x) = run_verb($m, 'import', 'bob@home.test', $src, '--into', 'Old files'); is $rc, 1, 'imported, exit 1 for the skipped ones' or diag $x;
like $out, qr/\ncopied 4 files \(0\.0 MB\) and 5 folders from \Q$src\E into bob\@home\.test's folder \(Old files\), 3 skipped\nbob\@home\.test: now using 0\.0 MB of 1 MB in 4 files\n$/, 'the report and the usage against the quota' or diag $out;
is slurp("$d/root/2/Old files/readme.txt"), "hello\n", 'copied'; is slurp("$d/root/2/Old files/Photos/2025/one.jpg"), 'x' x 3000, 'with its path'; ok -f "$d/root/2/Old files/.hidden", 'a dot file is a file like any other';
is((stat "$d/root/2/Old files/readme.txt")[9], 1_600_000_000, 'mtime kept'); is((stat "$d/root/2/Old files/readme.txt")[2] & 0777, 0660, 'file mode 0660');
is((stat "$d/root/2")[2] & 07777, 02770, "bob's folder made, setgid"); is((stat "$d/root/2/Old files/Photos/2025")[2] & 07777, 02770, 'folders 2770');
ok !-e "$d/root/2/Old files/Docs/hn" && !-e "$d/root/2/Old files/out", 'symlinks not copied'; ok !-e "$d/root/2/Old files/.Trash", 'the trash not copied'; ok -e '/etc/hostname', 'the target untouched';
is_deeply [ @{ $store->{u}{2} }{qw(bytes files stale)} ], [ 3008, 4, 0 ], 'the usage total counted afresh';
spew_atomic("$src/readme.txt", "changed\n");
($rc, $out, $x) = run_verb($m, 'import', 'bob@home.test', $src, '--into', 'Old files'); is $rc, 1;
like $out, qr/^left alone readme\.txt \(there already; --replace overwrites\)\n/m, 'a second run leaves what is there'; like $out, qr/copied 0 files \(0\.0 MB\) and 0 folders from .*, 4 left alone, 3 skipped\n/, 'and says so'; is slurp("$d/root/2/Old files/readme.txt"), "hello\n", 'untouched';
$cli->{opt}{verbose} = 1; ($rc, $out, $x) = run_verb($m, 'import', 'bob@home.test', $src, '--into', 'Old files', '--replace'); delete $cli->{opt}{verbose};
like $out, qr/^copied readme\.txt$/m, 'verbose lists the files'; like $out, qr/copied 4 files .*, 3 skipped\n/, '--replace copies over'; is slurp("$d/root/2/Old files/readme.txt"), "changed\n", 'replaced'; is((stat "$d/root/2/Old files/readme.txt")[2] & 0777, 0660);
unlink "$src/Docs/hn", "$src/out"; File::Path::remove_tree("$src/.Trash");
($rc, $out, $x) = run_verb($m, 'import', 'bob@home.test', $src); is $rc, 0, 'nothing skipped: exit 0' or diag $x; like $out, qr/^copied 4 files .* into bob\@home\.test's folder\nbob\@home\.test: now using 0\.0 MB of 1 MB in 8 files\n$/, 'into the top of the folder'; ok -f "$d/root/2/readme.txt";
$store->set_quota(2, 0); spew_atomic("$src/big.bin", 'b' x 1100000); $store->set_quota(2, 1);
($rc, $out, $x) = run_verb($m, 'import', 'bob@home.test', $src, '--into', 'More'); like $out, qr/now using 1\.1 MB of 1 MB in 13 files -- OVER THE QUOTA/, 'over the quota: said, not refused'; unlink "$src/big.bin"; $store->clear_quota(2);
($rc, $out, $x) = run_verb($m, 'import', 'bob@home.test', $src, '--into', '../x'); like $x, qr/^usage: hearth drive import: --into must name a folder/, 'no climbing out with --into';
($rc, $out, $x) = run_verb($m, 'import', 'bob@home.test', $src, '--into', '.Trash/x'); like $x, qr/^usage: hearth drive import: --into/, 'nor into the trash';
($rc, $out, $x) = run_verb($m, 'import', 'nobody@home.test', $src); like $x, qr/no account nobody/, 'unknown account';
($rc, $out, $x) = run_verb($m, 'import', 'old@home.test', $src); like $x, qr/old\@home\.test is deleted/, 'a deleted account takes nothing';
($rc, $out, $x) = run_verb($m, 'import', 'bob@home.test', "$d/nope"); like $x, qr/is not a directory/, 'the source must be a directory';
($rc, $out, $x) = run_verb($m, 'import', 'bob@home.test'); like $x, qr/^usage: hearth drive import <email> <dir>/, 'usage';
File::Path::remove_tree("$d/root/2"); $store->forget_usage(2);
# forget removes what hearth wrote
is_deeply [ sort $m->forget ], [ sort ("removed $d/nginx-drive.conf", "removed $d/systemd/hearth-drive.service.d/hearth-root.conf") ], 'forget';
ok !-f "$d/nginx-drive.conf" && !-f "$d/systemd/hearth-drive.service.d/hearth-root.conf";

# ---- the trash is a dot folder: the search walk never lists what is in it
{
    require Hearth::Search::Sources;
    spew_atomic("$d/root/1/.Trash/holiday-gone.txt", 'x');
    my $r = Hearth::Search::Sources->new(drive_root => "$d/root")->files({ account_id => 1 }, 'holiday');
    is_deeply $r->{hits}, [], 'nothing from the trash'; unlink "$d/root/1/.Trash/holiday-gone.txt";
}

# ---- the page as a file manager: type words, the listing's order and columns, the folder tree (opened along
# the path; the arrows' endpoint), search, the Shared column with links made and revoked from the row, the frame
is Hearth::Drive::App::type_word($_->[0]), $_->[1], "type of $_->[0]" for ['a.jpg', 'Image'], ['b.MP4', 'Video'], ['c.flac', 'Audio'], ['d.pdf', 'PDF'], ['e.docx', 'Document'], ['f.xlsx', 'Spreadsheet'],
    ['g.pptx', 'Presentation'], ['h.txt', 'Text'], ['notes.md', 'Text'], ['i.tar.gz', 'Archive'], ['j.pl', 'Code'], ['Makefile', 'Code'], ['README', 'Text'], ['k.bin', 'File'], ['noext', 'File'], ['l.bmp', 'Image'], ['m.mp3', 'Audio'], ['n.csv', 'Spreadsheet'], ['o.zip', 'Archive'], ['p.json', 'Code'];
is Hearth::Drive::App::type_word('x', 1), 'Folder', 'a folder';
is Hearth::Drive::App::rel_url("Old files/Caf\x{e9}#1.txt"), 'Old%20files/Caf%C3%A9%231.txt', 'paths in links: every segment encoded (UTF-8), the slashes kept'; is Hearth::Drive::App::folder_url(''), '/'; is Hearth::Drive::App::folder_url('a/b'), '/f/a/b';
my $bb = fresh(as => 'b' x 48);
$bb->get_ok('/')->status_is(200)->content_like(qr{<a class="sidenav__item tree__root is-active" href="/" data-rel="">})->content_like(qr{<div class="tree tree--lazy"></div>}, 'no folders: an empty tree')->content_like(qr{<div class="storage__text">0 B used</div>})
    ->content_like(qr{<link rel="stylesheet" href="/_theme/theme.css">}, 'the shared look')->content_like(qr{<header class="topbar">.*<span class="who">bob\@home\.test</span>}s, 'the shared top bar with the account menu')->content_like(qr{<footer class="appfoot">})
    ->content_like(qr{<input type="checkbox" id="nav" class="sidenav-toggle sr-only"}, 'the phone toggle for the folders')->content_like(qr{<label for="nav" class="btn btn-ghost sidenav-btn">Folders</label>})
    ->content_like(qr{<form class="drive-search" method="get" action="/search" role="search"><input class="form-input" type="search" name="q"}, 'the search box')->content_like(qr{<div class="storage__label">Storage</div>})
    ->content_like(qr{<form class="upload" method="post" action="/upload" enctype="multipart/form-data"><input type="hidden" name="dir" value=""><input class="upload__input" type="file" name="file" multiple required}, 'upload: several files, plain form')
    ->content_like(qr{<form class="pop__panel" method="post" action="/mkdir">}, 'new folder')->content_like(qr{href="/shared">Shared with me.*?</a>.*href="/shares">Sharing</a>.*href="/sync">Sync to a device</a>.*href="/trash">Trash</a>}s, 'the links under the tree')->content_unlike(qr{Trash <span class="badge"}, 'no count when the trash is empty');
$bb->post_ok('/mkdir' => \%origin => form => { dir => '', name => $_ })->status_is(302) for 'Work', 'apple', 'Zoo';
$bb->post_ok('/mkdir' => \%origin => form => { dir => 'Work', name => $_ })->status_is(302) for 'Reports', 'archive';
$bb->post_ok('/mkdir' => \%origin => form => { dir => 'Work/Reports', name => '2026' })->status_is(302);
$bb->post_ok('/upload' => \%origin => form => { dir => '', file => [ { content => 'b', filename => 'Beta.txt' }, { content => 'a', filename => 'alpha.pdf' }, { content => 'c', filename => 'gamma.JPG' } ] })->status_is(302);
$bb->post_ok('/upload' => \%origin => form => { dir => 'Work/Reports/2026', file => { content => 'q1', filename => 'Q1 report.xlsx' } })->status_is(302)->header_is(Location => '/f/Work/Reports/2026');
$bb->post_ok('/upload' => \%origin => form => { dir => 'Work', file => { content => 'r', filename => 'report-draft.docx' } })->status_is(302);
symlink "$d/root", "$d/root/2/out";
# the listing: sub-folders first, then files, each alphabetical regardless of case; Name, Size, Shared, Uploaded, Type
$bb->get_ok('/')->status_is(200);
my $dom = $bb->tx->res->dom;
is_deeply [ map { $_->text } $dom->find('table.files tbody td.n a.name')->each ], [ 'apple', 'Work', 'Zoo', 'alpha.pdf', 'Beta.txt', 'gamma.JPG' ], 'folders first, then files, case-insensitive';
is_deeply [ map { $_->text } $dom->find('table.files thead th')->each ], [ '', 'Name', 'Size', 'Shared', 'Uploaded', 'Type', '' ], 'the columns (the first is the checkbox)';
is_deeply [ map { $_->text } $dom->find('table.files tbody td.t')->each ], [ 'Folder', 'Folder', 'Folder', 'PDF', 'Text', 'Image' ], 'type words';
is_deeply [ map { $_->text } $dom->find('table.files tbody td.sh a.share__sum')->each ], [ ('no') x 6 ], 'nothing shared: "no"';
is $dom->at('table.files tbody tr:nth-child(1) td.s')->text, "\x{2014}", 'a folder has no size'; is $dom->at('table.files tbody tr:nth-child(4) td.s')->text, '1 B';
like $dom->at('table.files tbody tr:nth-child(4) td.m')->text, qr/^\d{4}-\d\d-\d\d \d\d:\d\d$/, 'uploaded: the file\'s time';
is $dom->at('table.files tbody tr:nth-child(2) td.n a.name')->attr('href'), '/f/Work', 'a folder opens'; is $dom->at('table.files tbody tr:nth-child(4) td.n a.name')->attr('href'), '/d/alpha.pdf', 'a file downloads';
ok $dom->at('table.files tbody tr:nth-child(4) td.a a.rowact[href="/share?path=alpha.pdf#item"]'), 'a row has one light actions link (the page\'s one menu is moved there by the script)';
ok $dom->at('details#rowpop.rowmenu[hidden] form[action="/rename"] input[name="name"]') && $dom->at('details#rowpop a.rp-tab[target="_blank"]'), 'the page\'s one row menu is there, hidden, empty'; is $dom->find('details.rowmenu')->size, 1, 'one, not one per row'; is $dom->find('details.share')->size, 1, 'and one share popup';
$bb->get_ok('/share?path=alpha.pdf')->status_is(200); my $idom = $bb->tx->res->dom;
ok $idom->at('section#item a.menu-item[href="/d/alpha.pdf?inline=1"]'), 'a PDF can open in a tab (the item page, as the menu has it)'; ok $idom->at('section#item a.menu-item[href="/d/alpha.pdf"]'), 'and download';
$bb->get_ok('/share?path=Work'); $idom = $bb->tx->res->dom;
ok $idom->at('section#item form[action="/rename"] input[name="path"][value="Work"]'), 'rename on the item page'; ok $idom->at('section#item form[action="/delete"] input[name="path"][value="Work"]'), 'delete (to the trash) too'; ok $idom->at('section#item a.menu-item[href="/f/Work"]'), 'a folder opens';
$bb->get_ok('/');
# the tree: the top level with arrows where there are sub-folders; opened along the current path; the whole thing for a browser without scripts
is_deeply [ map { $_->text } $dom->find('.tree--lazy .tree__name span')->each ], [ 'apple', 'Work', 'Zoo' ], 'the top level (the symlink left out)';
ok $dom->at('.tree--lazy .tree__row[data-rel="Work"] a.tree__toggle[data-children="1"][aria-expanded="false"][href="/f/Work"]'), 'Work has an arrow, a plain link to the folder';
ok $dom->at('.tree--lazy .tree__row[data-rel="apple"] span.tree__toggle.is-leaf'), 'apple has none';
is_deeply [ map { $_->text } $dom->find('.tree--full .tree__name span')->each ], [ 'apple', 'Work', 'archive', 'Reports', '2026', 'Zoo' ], 'the whole tree, for a browser without scripts';
ok !$dom->at('.tree--full a.tree__toggle'), 'and no arrows there';
$bb->get_ok('/f/Work/Reports')->status_is(200)->text_like('title' => qr/^Reports [^ ]{1,2} home\.test$/);
$dom = $bb->tx->res->dom;
is_deeply [ map { $_->text } $dom->find('.tree--lazy .tree__name span')->each ], [ 'apple', 'Work', 'archive', 'Reports', '2026', 'Zoo' ], 'opened along the path: Work and Reports expanded, nothing else';
ok $dom->at('.tree--lazy .tree__row.is-active[data-rel="Work/Reports"] a.tree__name[aria-current="page"]'), 'the current folder is marked';
ok $dom->at('.tree--lazy .tree__row[data-rel="Work"] a.tree__toggle[aria-expanded="true"]'), 'its parent\'s arrow is open'; ok $dom->at('.tree--lazy .tree__row[data-rel="Work/Reports"] a.tree__toggle[aria-expanded="true"]'), 'so is its own';
ok $dom->at('.tree--lazy .tree__row[data-rel="Work/Reports/2026"] span.tree__toggle.is-leaf'), '2026 has no sub-folder';
ok !$dom->at('.tree__root.is-active'), 'My Drive is not the current one';
like $bb->tx->res->text, qr{<main class="app__main drive-main" data-max-mb="1" data-dir="Work/Reports">}, 'the drop zone knows its folder';
like $bb->tx->res->text, qr{<nav class="breadcrumb" aria-label="Where you are"><a href="/">Home</a><span class="breadcrumb__sep">/</span><a href="/f/Work">Work</a><span class="breadcrumb__sep">/</span><a href="/f/Work/Reports" aria-current="page">Reports</a></nav>\s*<div class="drive-head">\s*<h1>Reports<span class="drive-count">1 item</span></h1>}, 'crumbs, and the folder\'s name as the heading';
$bb->get_ok('/api/tree?dir=')->status_is(200)->json_is('/dir' => '')->json_is('/folders/0' => { name => 'apple', rel => 'apple', children => Mojo::JSON->false })->json_is('/folders/1' => { name => 'Work', rel => 'Work', children => Mojo::JSON->true })->json_is('/folders/2/name' => 'Zoo')->json_hasnt('/folders/3')->header_is('Cache-Control' => 'no-store');
$bb->get_ok('/api/tree?dir=Work')->status_is(200)->json_is('/folders' => [ { name => 'archive', rel => 'Work/archive', children => Mojo::JSON->false }, { name => 'Reports', rel => 'Work/Reports', children => Mojo::JSON->true } ], 'alphabetical regardless of case; files left out');
$bb->get_ok('/api/tree?dir=Work/Reports/2026')->status_is(200)->json_is('/folders' => []);
$bb->get_ok('/api/tree?dir=nope')->status_is(404)->json_is('/error' => 'no such folder'); $bb->get_ok('/api/tree?dir=../1')->status_is(400); $bb->get_ok('/api/tree?dir=.Trash')->status_is(400); $bb->get_ok('/api/tree?dir=out')->status_is(400, 'a symlink out of the folder');
# an API token in place of the session (docs/api.md "One token everywhere"): a read token reads, and may not write; a sign-in token does both
{
    my $tk = fresh();
    my %read = (Authorization => 'Bearer ' . ('r' x 48)); my %write = (Authorization => 'Bearer ' . ('w' x 48));
    $tk->get_ok('/api/list?path=' => \%read)->status_is(200)->json_has('/items', 'a personal read token opens the drive\'s JSON');
    $tk->get_ok('/api/tree?dir=' => { Authorization => 'Bearer ' . ('z' x 48) })->status_is(401, 'an unknown token: 401 on an api path');
    $tk->post_ok('/mkdir' => { %read, Accept => 'application/json' } => form => { dir => '', name => 'ByToken' })->status_is(403)->json_is('/error' => 'this token may only read', 'a read token may not POST');
    ok !-d "$d/root/1/ByToken", 'nothing was made';
    $tk->post_ok('/mkdir' => { %write, Accept => 'application/json' } => form => { dir => '', name => 'ByToken' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/path' => 'ByToken', 'a sign-in token writes (no Origin needed: a bearer is no browser)');
    ok -d "$d/root/1/ByToken", 'the folder is there';
    # the form routes answer JSON when asked (Accept: application/json -- the API's relay): what will not do is { error } with its status
    my %j = (%write, Accept => 'application/json');
    $tk->post_ok('/mkdir' => \%j => form => { dir => '', name => 'ByToken' })->status_is(409)->json_is('/error' => 'there is already something called ByToken here', 'a name taken: 409');
    $tk->post_ok('/mkdir' => \%j => form => { dir => 'nowhere', name => 'x' })->status_is(404)->json_is('/error' => 'no such folder', 'a folder that is not there: 404 (nothing is made on the way)');
    $tk->post_ok('/mkdir' => \%j => form => { dir => '', name => '..' })->status_is(400)->json_is('/error' => 'that folder name will not do');
    $tk->post_ok('/upload' => \%j => form => { dir => 'ByToken', file => { content => 'hello', filename => 'h.txt' } })->status_is(200)->json_is('/uploaded' => 1);
    $tk->post_ok('/rename' => \%j => form => { path => 'ByToken/h.txt', name => 'hi.txt' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/path' => 'ByToken/hi.txt')->json_is('/notice' => 'Renamed to hi.txt.', 'rename: JSON with the new path');
    $tk->post_ok('/rename' => \%j => form => { path => 'ByToken/nope.txt', name => 'x.txt' })->status_is(404)->json_is('/error' => 'no such file or folder', 'rename of nothing: 404 JSON');
    $tk->post_ok('/delete' => \%j => form => { path => 'ByToken/hi.txt' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/done' => [ 'ByToken/hi.txt' ]);
    $tk->get_ok('/trash' => \%j)->status_is(200)->json_is('/total' => 1)->json_is('/items/0/original_name' => 'hi.txt')->json_is('/items/0/from' => 'ByToken')->json_is('/items/0/kind' => 'file')->json_is('/items/0/size' => 5, 'the trash as JSON');
    my $tn = $tk->tx->res->json->{items}[0]{name};
    $tk->post_ok('/trash/restore' => \%j => form => { name => $tn })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/name' => $tn)->json_is('/restored_to' => 'ByToken')->json_is('/path' => 'ByToken/hi.txt', 'restore: JSON');
    ok -f "$d/root/1/ByToken/hi.txt", 'back in place';
    $tk->post_ok('/trash/restore' => \%j => form => { name => $tn })->status_is(404)->json_is('/error' => 'no such item in the trash', 'restored already: 404 JSON');
    $tk->post_ok('/delete' => \%j => form => { path => 'ByToken/hi.txt' })->status_is(200);
    ($tn) = map { $_->{name} } @{ $tk->get_ok('/trash' => \%j)->tx->res->json->{items} };
    $tk->post_ok('/trash/destroy' => \%j => form => { name => $tn })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/files' => 1)->json_is('/bytes' => 5, 'destroy: JSON with what went');
    $tk->post_ok('/upload' => \%j => form => { dir => 'ByToken', file => { content => 'again', filename => 'a.txt' } })->status_is(200);
    $tk->post_ok('/delete' => \%j => form => { path => 'ByToken/a.txt' })->status_is(200);
    $tk->post_ok('/trash/empty' => \%j)->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/items' => 1)->json_is('/files' => 1)->json_is('/bytes' => 5, 'empty: JSON');
    $tk->get_ok('/trash' => \%j)->status_is(200)->json_is('/total' => 0);
    $tk->post_ok('/share' => \%j => form => { path => 'ByToken', expires => 7 })->status_is(200)->json_is('/ok' => Mojo::JSON->true);
    my $stok = $tk->tx->res->json->{token};
    $tk->get_ok('/shares' => \%j)->status_is(200)->json_is('/links/0/token' => $stok)->json_is('/links/0/path' => 'ByToken')->json_is('/links/0/kind' => 'folder')->json_is('/links/0/expired' => Mojo::JSON->false)->json_has('/people', 'the links and people as JSON');
    $tk->post_ok('/shares/revoke' => \%j => form => { token => $stok })->status_is(200)->json_is('/ok' => Mojo::JSON->true);
    $tk->get_ok('/shared' => \%j)->status_is(200)->json_is('/items' => [])->json_is('/total' => 0, 'shared with me as JSON');
    $tk->post_ok('/zip' => \%j => form => { path => 'ByToken/none.txt', back => '' })->status_is(400)->json_is('/error' => 'none.txt is not there any more', 'a zip of nothing: 400 JSON');
    $tk->post_ok('/delete' => \%j => form => { path => 'ByToken' })->status_is(200);
    $tk->post_ok('/trash/empty' => \%j)->status_is(200);
}
fresh()->get_ok('/api/tree?dir=')->status_is(401)->json_is('/error' => 'not signed in', 'a stranger gets a 401, not a redirect');
# search: names containing q anywhere in the folder, folders first then files, with where each one is
$bb->get_ok('/search?q=report')->status_is(200)->text_like('title' => qr/^Search: report [^ ]{1,2} home\.test$/)->content_like(qr{<h1>Results for "report"</h1>})->content_like(qr{name="q" placeholder="Search in Drive" aria-label="Search in Drive" value="report"}, 'the box keeps the words');
$dom = $bb->tx->res->dom;
is_deeply [ map { $_->text } $dom->find('table.files tbody td.n a.name')->each ], [ 'Reports', 'Q1 report.xlsx', 'report-draft.docx' ], 'case-insensitive, folders first, then files alphabetically';
is_deeply [ map { $_->all_text } $dom->find('table.files tbody td.n .path')->each ], [ 'in Work', 'in Work/Reports/2026', 'in Work' ], 'where each one is';
is $dom->at('table.files tbody td.n .path a')->attr('href'), '/f/Work', 'the place is a link';
is $dom->at('table.files tbody tr:nth-child(2) td.n a.name')->attr('href'), '/d/Work/Reports/2026/Q1%20report.xlsx', 'a name with a space, encoded in the link';
is_deeply [ map { $_->text } $dom->find('table.files tbody td.t')->each ], [ 'Folder', 'Spreadsheet', 'Document' ];
like $bb->tx->res->text, qr{<p class="drive-foot">3 results \x{b7} <a href="/">back to My Drive</a></p>};
$bb->get_ok('/search?q=a')->status_is(200); is_deeply [ map { $_->text } $bb->tx->res->dom->find('table.files tbody td.n a.name')->each ], [ 'apple', 'archive', 'alpha.pdf', 'Beta.txt', 'gamma.JPG', 'report-draft.docx' ], 'one letter: everything with it, deep or not';
$bb->get_ok('/search?q=ZZZ')->status_is(200)->content_like(qr/Nothing called that/)->content_unlike(qr/<table/); $bb->get_ok('/search?q=')->status_is(200)->content_like(qr/Type a name above/); $bb->get_ok('/search?q=%20%20')->content_like(qr/Type a name above/);
$bb->get_ok('/search')->status_is(200)->content_like(qr/Type a name above/); $bb->get_ok('/search?q=' . ('x' x 300))->status_is(200)->content_like(qr/Nothing called that/);
$bb->post_ok('/delete' => \%origin => form => { path => 'gamma.JPG' })->status_is(302); $bb->get_ok('/search?q=gamma')->content_like(qr/Nothing called that/, 'the trash is not searched');
is Hearth::Drive::App::Controller::Main::SEARCH_CAP(), 200, 'results are capped';
# the Shared column: "no", or the item's links; made and taken back from the row -- a redirect back to the folder
# for a plain form (back=), JSON for the page's script (Accept: application/json)
$bb->post_ok('/share' => \%origin => form => { path => 'Work/Reports/2026/Q1 report.xlsx', expires => 30, back => 'Work/Reports/2026' })->status_is(302)->header_is(Location => '/f/Work/Reports/2026', 'back to the folder (not the links page) when the form says where');
my ($qs) = grep { $_->{rel} eq 'Work/Reports/2026/Q1 report.xlsx' } values %{ $store->{s} }; ok $qs, 'the link is there';
$bb->get_ok('/f/Work/Reports/2026')->status_is(200)->content_like(qr/Link made for Q1 report\.xlsx, good for 30 days\. Copy it below\./);
$dom = $bb->tx->res->dom;
is $dom->at('td.sh a.share__sum.is-shared')->text, '1 link', 'the Shared column counts the links';
$bb->get_ok('/share?path=' . Mojo::Util::url_escape('Work/Reports/2026/Q1 report.xlsx')); $dom = $bb->tx->res->dom;
is $dom->at('.share__link input')->attr('value'), "http://drive.home.test/s/$qs->{token}", 'the address to copy, on the panel';
ok $dom->at('.share__link form[action="/shares/revoke"] input[name="token"][value="' . $qs->{token} . '"]'), 'and a Revoke'; ok $dom->at('form.share__add select[name="expires"] option[value="0"]'), 'and Add a link';
like $dom->at('.share__links .share__meta')->text, qr/^expires \d{4}-\d\d-\d\d \d\d:\d\d \x{b7} 0 downloads$/;
$bb->post_ok('/share' => { %origin, Accept => 'application/json' } => form => { path => 'Work/Reports/2026/Q1 report.xlsx', expires => 0 })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_like('/token' => qr/^[A-Za-z0-9]{24}$/)->json_like('/url' => qr{^http://drive\.home\.test/s/[A-Za-z0-9]{24}$})
    ->json_is('/summary' => '2 links', 'the script gets the column\'s new text')->json_is('/notice' => 'Link made for Q1 report.xlsx, with no expiry.')->json_is('/links/0/expires' => 'never expires')->json_is('/links/1/token' => $qs->{token})->json_is('/links/1/downloads' => 0)->json_is('/people' => []);
my $t2 = $bb->tx->res->json->{token};
$bb->post_ok('/shares/revoke' => { %origin, Accept => 'application/json' } => form => { token => $t2, path => 'Work/Reports/2026/Q1 report.xlsx' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/summary' => '1 link')->json_is('/notice' => 'The link is gone; it will not work any more.')->json_is('/links/0/token' => $qs->{token})->json_hasnt('/links/1');
$bb->post_ok('/shares/revoke' => { %origin, Accept => 'application/json' } => form => { token => $t2, path => 'Work/Reports/2026/Q1 report.xlsx' })->status_is(200)->json_is('/ok' => Mojo::JSON->false, 'nothing changed: ok is false (the script shows the notice as an error)')->json_is('/summary' => '1 link');
ok !$store->{s}{$t2}, 'revoked';
$bb->post_ok('/shares/revoke' => \%origin => form => { token => $qs->{token}, back => 'Work/Reports/2026' })->status_is(302)->header_is(Location => '/f/Work/Reports/2026', 'without scripts: back to the folder'); ok !$store->{s}{ $qs->{token} };
$bb->post_ok('/share' => \%origin => form => { path => 'Beta.txt', expires => 7, back => 'nope' })->status_is(302)->header_is(Location => '/shares', 'a back that is no folder of ours: the links page, as before');
my ($bs) = grep { $_->{rel} eq 'Beta.txt' } values %{ $store->{s} }; $bb->post_ok('/shares/revoke' => \%origin => form => { token => $bs->{token} })->status_is(302)->header_is(Location => '/shares');
$bb->post_ok('/share' => { Accept => 'application/json' } => form => { path => 'Beta.txt', expires => 7 })->status_is(403, 'the script\'s POST needs our Origin too');
$bb->get_ok('/')->status_is(200); is_deeply [ map { $_->text } $bb->tx->res->dom->find('td.sh a.share__sum')->each ], [ ('no') x 5 ], 'all "no" again';
# an upload from the page's script is answered in JSON; the notice waits in the flash for the folder it then loads
$bb->post_ok('/upload' => { %origin, Accept => 'application/json' } => form => { dir => 'Zoo', file => [ { content => 'l', filename => 'lion.png' }, { content => 'x' x 1048577, filename => 'big.bin' } ] })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/uploaded' => 1)->json_is('/skipped' => [ 'big.bin (bigger than 1 MB)' ]);
$bb->get_ok('/f/Zoo')->status_is(200)->content_like(qr/1 file uploaded\. Skipped: big\.bin \(bigger than 1 MB\)/)->content_like(qr{<td class="t hide-md">Image</td>});
$bb->post_ok('/upload' => { %origin, Accept => 'application/json' } => form => { dir => 'nope', file => { content => 'l', filename => 'x.png' } })->status_is(404);
# a name with an accent reads as written -- in the listing, the tree, the links, the search
$bb->post_ok('/mkdir' => \%origin => form => { dir => '', name => "Caf\x{e9}" })->status_is(302); ok -d "$d/root/2/Caf\xc3\xa9", 'written to disk as UTF-8';
$bb->post_ok('/upload' => \%origin => form => { dir => "Caf\x{e9}", file => { content => 'm', filename => "men\x{fc}.txt" } })->status_is(302)->header_is(Location => '/f/Caf%C3%A9'); ok -f "$d/root/2/Caf\xc3\xa9/men\xc3\xbc.txt";
$bb->get_ok('/')->status_is(200); $dom = $bb->tx->res->dom;
is $dom->at('table.files tbody tr:nth-child(2) td.n a.name')->text, "Caf\x{e9}", 'shown as written, not as bytes'; is $dom->at('table.files tbody tr:nth-child(2) td.n a.name')->attr('href'), '/f/Caf%C3%A9', 'linked encoded';
is $dom->at(".tree--lazy .tree__row[data-rel=\"Caf\x{e9}\"] .tree__name span")->text, "Caf\x{e9}", 'in the tree too';
$bb->get_ok('/f/Caf%C3%A9')->status_is(200)->text_is('h1' => "Caf\x{e9}")->content_like(qr{<main class="app__main drive-main" data-max-mb="1" data-dir="Caf\x{e9}">}); is $bb->tx->res->dom->at('table.files tbody td.n a.name')->text, "men\x{fc}.txt"; is $bb->tx->res->dom->at('table.files tbody td.n a.name')->attr('href'), '/d/Caf%C3%A9/men%C3%BC.txt';
$bb->get_ok('/d/Caf%C3%A9/men%C3%BC.txt')->status_is(200)->content_is('m');
$bb->get_ok('/api/tree?dir=')->json_is('/folders/1/name' => "Caf\x{e9}")->json_is('/folders/1/rel' => "Caf\x{e9}");
$bb->get_ok('/search?q=caf%C3%A9')->status_is(200); is $bb->tx->res->dom->at('table.files tbody td.n a.name')->text, "Caf\x{e9}", 'found by its name';
$bb->get_ok('/search?q=men')->status_is(200); is $bb->tx->res->dom->at('table.files tbody td.n .path')->all_text, "in Caf\x{e9}";
$bb->post_ok('/delete' => \%origin => form => { path => "Caf\x{e9}/men\x{fc}.txt" })->status_is(302)->header_is(Location => '/f/Caf%C3%A9'); $bb->get_ok('/trash')->status_is(200);
my ($row) = grep { $_->at('td.n span.name')->text eq "men\x{fc}.txt" } $bb->tx->res->dom->find('table.trash tbody tr')->each; ok $row, 'and in the trash (beside gamma.JPG)' or diag $bb->tx->res->text;
like $row->to_string, qr{<td class="f hide-md">Caf\x{e9}</td>}, 'where it came from';
$bb->post_ok('/trash/restore' => \%origin => form => { name => $row->at('form[action="/trash/restore"] input[name="name"]')->attr('value') })->status_is(302); ok -f "$d/root/2/Caf\xc3\xa9/men\xc3\xbc.txt", 'restored from the page, into the folder it came from';
$bb->get_ok('/trash')->content_like(qr{men\x{fc}\.txt restored to Caf\x{e9}\.});
my $meta2 = Mojo::JSON::decode_json(slurp("$d/root/2/.Trash/.meta.json")); is_deeply [ sort keys %$meta2 ], ['gamma.JPG'], 'the record is UTF-8 JSON, the restored one gone from it';
unlink "$d/root/2/out";

# ---- several at once: a checkbox per row posts with the selection bar's form (form=sel); Trash, Move, Share and
# Download take every ticked path, each item done or reported on its own; a plain form (the flash) or JSON (the script)
$bb->post_ok('/mkdir' => \%origin => form => { dir => '', name => 'Batch' })->status_is(302);
$bb->post_ok('/mkdir' => \%origin => form => { dir => 'Batch', name => $_ })->status_is(302) for 'Sub', 'Empty';
$bb->post_ok('/upload' => \%origin => form => { dir => 'Batch', file => [ { content => 'one', filename => 'a.txt' }, { content => 'two', filename => 'b.txt' }, { content => 'x' x 3000, filename => 'c.jpg' } ] })->status_is(302);
$bb->post_ok('/upload' => \%origin => form => { dir => 'Batch/Sub', file => { content => "deep\n", filename => 'deep.txt' } })->status_is(302);
$bb->get_ok('/f/Batch')->status_is(200); $dom = $bb->tx->res->dom;
# the markup: the bar is a form of its own above the table, the checkboxes belong to it, select-all in the head, one folder list
ok $dom->at('form#sel.selbar[method="post"] input[name="back"][value="Batch"]'), 'the bar: a form, with the folder to come back to';
is $dom->at('form#sel .selbar__count')->attr('aria-live'), 'polite', 'the count is announced'; like $dom->at('form#sel .selbar__count')->text, qr/^Tick items to act on several at once\.$/, 'and reads as an invitation without scripts';
is_deeply [ map { $_->attr('formaction') } $dom->find('form#sel button[type="submit"]')->each ], [ '/move', '/grant', '/zip', '/delete' ], 'Move, Share, Download, Trash -- each to its endpoint';
is_deeply [ map { $_->matches('[formnovalidate]') ? 1 : 0 } $dom->find('form#sel button[type="submit"]')->each ], [ 0, 1, 1, 1 ], 'only Move checks its box (Enter in the address box lands on Move and must not move anything)';
ok $dom->at('form#sel button[type="reset"]'), 'and Clear, a reset: no script needed';
is_deeply [ map { $_->attr('value') } $dom->find('table.files tbody input.sel[type="checkbox"][name="path"][form="sel"]')->each ], [ 'Batch/Empty', 'Batch/Sub', 'Batch/a.txt', 'Batch/b.txt', 'Batch/c.jpg' ], 'a checkbox per row (its path), in the bar\'s form';
is $dom->at('table.files tbody input.sel[value="Batch/a.txt"]')->attr('aria-label'), 'Select a.txt', 'labelled by its item'; is $dom->at('table.files thead th.col-sel input.sel-all[type="checkbox"]')->attr('aria-label'), 'Select everything here', 'select all in the head';
ok $dom->at('form#sel input[name="to"][list="drive-folders"][required]'), 'Move: a folder box with suggestions'; ok $dom->at('form#sel input[name="email"][type="email"]'), 'Share: an address box'; ok !$dom->at('form#sel select[name="expires"]'), 'no link for several: a link is per item';
is_deeply [ map { $_->attr('value') } $dom->find('datalist#drive-folders option')->each ], [ '/', 'apple', 'Batch', 'Batch/Empty', 'Batch/Sub', "Caf\x{e9}", 'Work', 'Work/archive', 'Work/Reports', 'Work/Reports/2026', 'Zoo' ], 'the folders to pick from (/ is the top), once in the page';
$bb->get_ok('/share?path=Batch/a.txt'); ok $bb->tx->res->dom->at('section#item form[action="/move"] input[name="path"][value="Batch/a.txt"] ~ input[name="to"][list="drive-folders"]'), 'Move on the item page too, with the same list'; ok $bb->tx->res->dom->at('datalist#drive-folders option[value="Batch"]'), 'the list is on that page';
# Trash: each item on its own, what could not is named, the rest go; the trash's count comes back for the badge
$bb->post_ok('/delete' => \%origin => form => { path => [ 'Batch/a.txt', 'Batch/nope', 'Batch/Empty', '.Trash' ], back => 'Batch' })->status_is(302)->header_is(Location => '/f/Batch', 'back to the folder the form names');
ok !-e "$d/root/2/Batch/a.txt" && -f "$d/root/2/.Trash/a.txt" && -d "$d/root/2/.Trash/Empty", 'the two that could go are in the trash';
$bb->get_ok('/f/Batch')->status_is(200)->content_like(qr{<div class="banner banner--ok" role="status">2 items moved to the trash\. Could not: nope \(no such file or folder\), \.Trash \(that path will not do\)\.</div>}, 'the notice: what went, what could not and why');
$bb->post_ok('/delete' => { %origin, Accept => 'application/json' } => form => { path => [ 'Batch/b.txt', 'Batch/gone.txt' ], back => 'Batch' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/done' => [ 'Batch/b.txt' ])->json_is('/failed' => [ { path => 'Batch/gone.txt', why => 'no such file or folder' } ])
    ->json_is('/notice' => 'b.txt moved to the trash. Could not: gone.txt (no such file or folder).')->json_is('/trashed' => 4, 'the script: done, failed, the notice, the badge\'s count');
$bb->post_ok('/delete' => { %origin, Accept => 'application/json' } => form => { path => [ 'Batch/nope1', 'Batch/nope2' ] })->status_is(200)->json_is('/ok' => Mojo::JSON->false)->json_is('/done' => [])->json_is('/notice' => 'Could not: nope1 (no such file or folder), nope2 (no such file or folder).', 'nothing done: ok is false');
$bb->post_ok('/delete' => \%origin => form => { path => [ 'Batch/nope1', 'Batch/nope2' ], back => 'Batch' })->status_is(302); $bb->get_ok('/f/Batch')->content_like(qr{banner--error" role="alert">Could not: nope1 \(no such file or folder\), nope2}, 'without scripts: an error banner');
$bb->post_ok('/delete' => \%origin => form => { path => 'Batch/nope' })->status_is(404, 'one path alone answers as the row menu always had it'); $bb->post_ok('/delete' => \%origin => form => { path => [ 'Batch/c.jpg', 'Batch/Sub' ], back => 'nope' })->status_is(302)->header_is(Location => '/f/Batch', 'a back that is no folder: the first item\'s own');
$bb->post_ok('/trash/restore' => \%origin => form => { name => $_ })->status_is(302) for 'a.txt', 'b.txt', 'Empty', 'c.jpg', 'Sub';
ok -f "$d/root/2/Batch/a.txt" && -f "$d/root/2/Batch/b.txt" && -d "$d/root/2/Batch/Empty" && -f "$d/root/2/Batch/Sub/deep.txt", 'restored, each to Batch';
# Move: into a folder (`to`; / is the top), each item by one rename -- whole or not at all; a name already there, a folder
# into itself, an item that is there already: named, the rest move
spew_atomic("$d/root/2/Batch/Sub/b.txt", 'taken');
$bb->post_ok('/move' => \%origin => form => { path => [ 'Batch/a.txt', 'Batch/b.txt', 'Batch/Sub', 'Batch/Sub/deep.txt', 'Batch/nope' ], to => 'Batch/Sub', back => 'Batch' })->status_is(302)->header_is(Location => '/f/Batch');
ok -f "$d/root/2/Batch/Sub/a.txt" && !-e "$d/root/2/Batch/a.txt", 'a.txt moved'; is slurp("$d/root/2/Batch/Sub/b.txt"), 'taken', 'b.txt: the one there is untouched'; ok -f "$d/root/2/Batch/b.txt", 'and ours stays where it was';
ok -d "$d/root/2/Batch/Sub" && !-e "$d/root/2/Batch/Sub/Sub", 'Sub was not moved into itself'; ok -f "$d/root/2/Batch/Sub/deep.txt", 'deep.txt was there already';
$bb->get_ok('/f/Batch')->content_like(qr{banner--ok" role="status">a\.txt moved to Batch/Sub\. Could not: b\.txt \(there is already something called b\.txt there\), Sub \(a folder cannot be moved into itself\), deep\.txt \(it is there already\), nope \(no such file or folder\)\.</div>}, 'the notice names each');
$bb->post_ok('/move' => { %origin, Accept => 'application/json' } => form => { path => [ 'Batch/Sub/a.txt', 'Batch/Empty' ], to => '/' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/done' => [ 'Batch/Sub/a.txt', 'Batch/Empty' ])->json_is('/failed' => [])->json_is('/notice' => '2 items moved to the top folder.', '/ is the top');
ok -f "$d/root/2/a.txt" && -d "$d/root/2/Empty", 'at the top';
$bb->post_ok('/move' => \%origin => form => { path => [ 'a.txt', 'Empty' ], to => '/', back => '' })->status_is(302)->header_is(Location => '/'); $bb->get_ok('/')->content_like(qr{banner--error" role="alert">Could not: a\.txt \(it is there already\), Empty \(it is there already\)\.});
$bb->post_ok('/move' => \%origin => form => { path => [ 'a.txt', 'Empty' ], to => '', back => '' })->status_is(302); $bb->get_ok('/')->content_like(qr{banner--error" role="alert">Say which folder to move to \(/ is My Drive\)\.}, 'an empty box moves nothing (Enter in the bar\'s address box lands on Move)');
$bb->post_ok('/move' => { %origin, Accept => 'application/json' } => form => { path => 'a.txt', to => ' ' })->status_is(200)->json_is('/ok' => Mojo::JSON->false)->json_is('/done' => []); ok -f "$d/root/2/a.txt", 'still there';
$bb->post_ok('/move' => \%origin => form => { path => 'a.txt', to => 'Batch' })->status_is(302)->header_is(Location => '/', 'one path (the row menu): back to where it was'); ok -f "$d/root/2/Batch/a.txt", 'moved'; $bb->get_ok('/')->content_like(qr{banner--ok" role="status">a\.txt moved to Batch\.});
$bb->post_ok('/move' => \%origin => form => { path => 'Empty', to => 'Batch' })->status_is(302); ok -d "$d/root/2/Batch/Empty";
$bb->post_ok('/move' => \%origin => form => { path => 'Batch/a.txt', to => 'nope' })->status_is(404, 'no such folder'); $bb->post_ok('/move' => \%origin => form => { path => 'Batch/a.txt', to => '../1' })->status_is(400); $bb->post_ok('/move' => \%origin => form => { path => 'Batch/a.txt', to => '.Trash' })->status_is(400, 'not into the trash this way');
$bb->post_ok('/move' => \%origin => form => { path => 'Batch/a.txt', to => 'Batch/b.txt' })->status_is(404, 'a file is no folder'); $bb->post_ok('/move' => \%origin => form => { to => 'Batch' })->status_is(400, 'nothing to move');
$bb->post_ok('/move' => \%origin => form => { path => 'Batch/nope', to => 'Batch/Sub' })->status_is(404, 'one path alone: 404 as the row menu has it'); $bb->post_ok('/move' => \%origin => form => { path => 'Batch/Sub', to => 'Batch/Sub' })->status_is(500)->content_like(qr/^A folder cannot be moved into itself\.$/m);
$bb->post_ok('/move' => form => { path => 'Batch/a.txt', to => '/' })->status_is(403, 'needs our Origin');
ok -f "$d/root/2/Batch/a.txt" && -f "$d/root/2/Batch/b.txt" && -f "$d/root/2/Batch/c.jpg" && -d "$d/root/2/Batch/Empty" && -f "$d/root/2/Batch/Sub/deep.txt" && -f "$d/root/2/Batch/Sub/b.txt", 'Batch as it was, plus Sub/b.txt';
# Share with a person: the same address for every ticked item -- one answer about the address (the same whatever is
# wrong with it), then each item; the script gets each row's people and links back; the other side lists them all
$bb->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { path => [ 'Batch/a.txt', 'Batch/Sub' ], email => 'nobody@home.test' })->status_is(200)->json_is('/ok' => Mojo::JSON->false)->json_is('/notice' => 'No account with that address.')->json_is('/done' => [])->json_is('/failed' => []);
$bb->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { path => [ 'Batch/a.txt', 'Batch/Sub' ], email => 'paused@home.test' })->status_is(200)->json_is('/ok' => Mojo::JSON->false)->json_is('/notice' => 'No account with that address.', 'a paused alias: the same answer');
$bb->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { path => [ 'Batch/a.txt', 'Batch/Sub' ], email => 'bob@home.test' })->status_is(200)->json_is('/ok' => Mojo::JSON->false)->json_is('/notice' => 'That is your own address.');
$bb->post_ok('/grant' => \%origin => form => { path => [ 'Batch/a.txt', 'Batch/Sub' ], email => 'nobody@home.test', back => 'Batch' })->status_is(302)->header_is(Location => '/f/Batch'); $bb->get_ok('/f/Batch')->content_like(qr{banner--error" role="alert">No account with that address\.</div>});
is scalar(grep { $_->{account_id} == 2 } values %{ $store->{g} }), 0, 'none of those shared anything';
$bb->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { path => [ 'Batch/a.txt', 'Batch/Sub', 'Batch/nope' ], email => ' Ann@home.test ' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/done' => [ 'Batch/a.txt', 'Batch/Sub' ])->json_is('/failed' => [ { path => 'Batch/nope', why => 'no such file or folder' } ])
    ->json_is('/notice' => '2 items are now shared with ann@home.test. Could not: nope (no such file or folder).')->json_is('/items/Batch~1a.txt/summary' => 'ann@home.test')->json_is('/items/Batch~1a.txt/people/0/address' => 'ann@home.test')->json_like('/items/Batch~1a.txt/people/0/grant_id' => qr/^\d+$/)
    ->json_is('/items/Batch~1Sub/summary' => 'ann@home.test')->json_is('/items/Batch~1Sub/links' => [])->json_hasnt('/items/Batch~1nope', 'each row\'s people and links, for its panel');
my @bg = sort { $a->{rel} cmp $b->{rel} } grep { $_->{account_id} == 2 } values %{ $store->{g} };
is_deeply [ map { [ $_->{rel}, $_->{kind}, $_->{grantee_id}, $_->{address} ] } @bg ], [ [ 'Batch/Sub', 'folder', 1, 'ann@home.test' ], [ 'Batch/a.txt', 'file', 1, 'ann@home.test' ] ], 'two grants to ann, the address as named';
$bb->post_ok('/grant' => \%origin => form => { path => [ 'Batch/a.txt', 'Batch/Sub', 'Batch/b.txt' ], email => 'ann@home.test', back => 'Batch' })->status_is(302)->header_is(Location => '/f/Batch');
$bb->get_ok('/f/Batch')->status_is(200)->content_like(qr{banner--ok" role="status">3 items are now shared with ann\@home\.test \(2 of them already\)\.</div>}, 'without scripts: the banner; what was shared already is no failure');
is_deeply [ map { $_->text } $bb->tx->res->dom->find('td.sh a.share__sum')->each ], [ 'no', 'ann@home.test', 'ann@home.test', 'ann@home.test', 'no' ], 'the Shared column says so (Empty, Sub, a, b, c)';
$bb->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { path => [ 'Batch/a.txt', 'Batch/Sub' ], email => 'ann@home.test' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/notice' => '2 items were shared with ann@home.test already.');
$ann->get_ok('/shared')->status_is(200); is_deeply [ map { $_->text } $ann->tx->res->dom->find('table.shared-list tbody td.n .name')->each ], [ 'b.txt', 'Sub', 'a.txt' ], "ann's Shared with me lists all three, newest first";
$ann->get_ok("/shared/$bg[0]{grant_id}/deep.txt")->status_is(200)->content_is("deep\n", 'and the folder opens for her');
# Download: several items as one zip, streamed in pieces; folders go in whole (dot entries and symlinks left out, an
# empty folder kept), entries named from the folder, the zip after the folder and the day
symlink "$d/root", "$d/root/2/Batch/Sub/esc"; spew_atomic("$d/root/2/Batch/Sub/.hidden", 'h');
$bb->post_ok('/zip' => \%origin => form => { path => [ 'Batch/a.txt', 'Batch/Sub', 'Batch/c.jpg', 'Batch/Empty' ], back => 'Batch' })->status_is(200)->content_type_is('application/zip')->header_like('Content-Disposition' => qr/^attachment; filename="Batch-\d{4}-\d\d-\d\d\.zip"; filename\*=UTF-8''Batch-\d{4}-\d\d-\d\d\.zip$/, 'named after the folder and the day');
# (the answer is chunked -- no size up front -- but Mojo's client unchunks it and writes a Content-Length, so that is proved on Hearth::Drive::Zip below)
my $ze = zip_entries($bb->tx->res->body);
is_deeply [ sort keys %$ze ], [ 'Empty/', 'Sub/', 'Sub/b.txt', 'Sub/deep.txt', 'a.txt', 'c.jpg' ], 'the entries: named from the folder, folders walked, the symlink and the dot file left out, the empty folder kept';
is $ze->{'a.txt'}{data}, 'one'; is $ze->{'Sub/deep.txt'}{data}, "deep\n"; is $ze->{'c.jpg'}{data}, 'x' x 3000, 'the bytes';
is $ze->{'c.jpg'}{method}, 0, 'an image is stored as it is (compressed already)'; is $ze->{'a.txt'}{method}, 8, 'text is deflated';
$bb->post_ok('/zip' => \%origin => form => { path => [ 'Batch/a.txt', 'Batch/nope', 'Batch/Sub/esc' ], back => 'Batch' })->status_is(302)->header_is(Location => '/f/Batch'); $bb->get_ok('/f/Batch')->content_like(qr{banner--error" role="alert">nope, esc are not there any more\.</div>}, 'an item that is gone (or a symlink): nothing is sent, the folder says so');
unlink "$d/root/2/Batch/Sub/esc", "$d/root/2/Batch/Sub/.hidden";
$bb->post_ok('/zip' => \%origin => form => { path => 'Batch/a.txt', back => 'Batch' })->status_is(200)->content_is('one')->header_like('Content-Disposition' => qr/^attachment; filename="a\.txt"/, 'one file alone: the file itself');
$bb->post_ok('/zip' => \%origin => form => { path => 'Batch/Sub', back => 'Batch' })->status_is(200)->content_type_is('application/zip', 'one folder alone: a zip'); is_deeply [ sort keys %{ zip_entries($bb->tx->res->body) } ], [ 'Sub/', 'Sub/b.txt', 'Sub/deep.txt' ];
$bb->post_ok('/zip' => \%origin => form => { back => 'Batch' })->status_is(302); $bb->get_ok('/f/Batch')->content_like(qr{banner--error" role="alert">Nothing was ticked\.});
$bb->post_ok('/zip' => \%origin => form => { path => 'Batch/a.txt', back => 'nope' })->status_is(400); $bb->post_ok('/zip' => form => { path => 'Batch/a.txt', back => 'Batch' })->status_is(403, 'needs our Origin');
$bb->post_ok('/zip' => \%origin => form => { path => [ 'Batch/a.txt', 'Work/report-draft.docx', "Caf\x{e9}" ], back => '' })->status_is(200)->header_like('Content-Disposition' => qr/^attachment; filename="Drive-\d{4}-\d\d-\d\d\.zip"/, 'from the search results (no folder): the drive\'s zip');
is_deeply [ sort keys %{ zip_entries($bb->tx->res->body) } ], [ 'Batch/a.txt', "Caf\xc3\xa9/", "Caf\xc3\xa9/men\xc3\xbc.txt", 'Work/report-draft.docx' ], 'entries by their whole path (two a.txt would stay apart), names in UTF-8';
# the cap: max_zip_mb (2 GB unless configured), on what the selection adds up to
spew_atomic("$d/root/2/Batch/big.bin", 'B' x 1572864); $store->mark_stale(2);
my $capped = fresh(as => 'b' x 48, fcfg => { max_zip_mb => 1 });
$capped->post_ok('/zip' => \%origin => form => { path => [ 'Batch/big.bin', 'Batch/a.txt' ], back => 'Batch' })->status_is(302)->header_is(Location => '/f/Batch');
$capped->get_ok('/f/Batch')->content_like(qr{banner--error" role="alert">That is 1\.5 MB together; one download is limited to 1 MB\. Tick fewer items\.</div>}, 'over the cap: refused with a word');
$capped->post_ok('/zip' => \%origin => form => { path => [ 'Batch/a.txt', 'Batch/b.txt' ], back => 'Batch' })->status_is(200, 'under it: fine');
is fresh()->app->max_zip_mb, 2048, '2 GB unless configured'; unlink "$d/root/2/Batch/big.bin"; $store->mark_stale(2);
# Hearth::Drive::Zip itself: the plan counts what goes in, the archive comes in pieces no bigger than a read and a header
my $zz = Hearth::Drive::Zip->new(items => [ { path => "$d/root/2/Batch", name => 'Batch' } ], chunk => 1000);
is_deeply [ $zz->plan ], [ 5, 3 + 3 + 3000 + 5 + 5 ], 'files and bytes: a.txt, b.txt, c.jpg, Sub/b.txt, Sub/deep.txt';
my (@pieces, $whole) = (); while (defined(my $p = $zz->next_chunk)) { push @pieces, length $p; $whole .= $p }
ok @pieces >= 5, 'in pieces (' . scalar(@pieces) . ')'; ok !(grep { $_ > 1400 } @pieces), 'none bigger than a read plus the headers around it (' . join(',', @pieces) . ')';
is_deeply [ sort keys %{ zip_entries($whole) } ], [ 'Batch/', 'Batch/Empty/', 'Batch/Sub/', 'Batch/Sub/b.txt', 'Batch/Sub/deep.txt', 'Batch/a.txt', 'Batch/b.txt', 'Batch/c.jpg' ], 'and whole'; is zip_entries($whole)->{'Batch/c.jpg'}{method}, 8, 'deflated unless told what to store';
is_deeply [ Hearth::Drive::Zip->new(items => [])->plan ], [ 0, 0 ], 'nothing planned'; ok !defined Hearth::Drive::Zip->new(items => [])->next_chunk, 'nothing in, nothing out';

# ---- a dropped folder (the page's script, tree=1): every file's name carries its path inside the drop, folders may
# come alone (empty ones), the server makes them on the way; a part that will not do skips what is under it, named
# once; no flash notice (the script sends a big folder in several requests and tells the sum itself)
$bb->post_ok('/mkdir' => \%origin => form => { dir => '', name => 'Drop' })->status_is(302);
$bb->post_ok('/upload' => { %origin, Accept => 'application/json' } => form => { dir => 'Drop', tree => 1, folder => [ 'Trip', 'Trip/Empty' ], file => [
    { content => 'a', filename => 'Trip/Day 1/a.jpg' }, { content => 'b', filename => 'Trip/b.txt' }, { content => 'c', filename => 'Trip/.cache/c' }, { content => 'cc', filename => 'Trip/.cache/deep/cc' },
    { content => 'd', filename => 'Trip/../d' }, { content => 'e', filename => 'Trip/Day 1/.DS_Store' }, { content => 'top', filename => 'loose.txt' } ] })
  ->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/uploaded' => 3)->json_is('/folders' => 3)
  ->json_is('/skipped' => [ 'Trip/.cache (not a usable name, 2 files in it)', 'Trip/.. (not a usable name, 1 file in it)', 'Trip/Day 1/.DS_Store (not a usable name)' ])
  ->json_is('/notice' => '3 files uploaded. 3 folders created. Skipped: Trip/.cache (not a usable name, 2 files in it), Trip/.. (not a usable name, 1 file in it), Trip/Day 1/.DS_Store (not a usable name)');
ok -f "$d/root/2/Drop/Trip/Day 1/a.jpg" && -f "$d/root/2/Drop/Trip/b.txt" && -f "$d/root/2/Drop/loose.txt", 'the files, in the folders of the drop'; ok -d "$d/root/2/Drop/Trip/Empty", 'an empty folder is made too';
ok !-e "$d/root/2/Drop/Trip/.cache" && !-e "$d/root/2/Drop/d" && !-e "$d/root/2/d" && !-e "$d/root/2/Drop/Trip/Day 1/.DS_Store", 'nothing hidden, nothing outside the folder';
is((stat "$d/root/2/Drop/Trip/Day 1")[2] & 0777, 0770, 'a made folder: 0770, like mkdir');
$bb->get_ok('/f/Drop')->status_is(200)->content_unlike(qr/files? uploaded\./, 'no notice in the flash: the script tells the sum')->content_like(qr{<main class="app__main drive-main" data-max-mb="1" data-dir="Drop">}, 'the biggest single upload, for the script to size its requests')
  ->content_like(qr{<input class="upload__dirinput" type="file" webkitdirectory multiple aria-label="A folder to upload" tabindex="-1"><button type="button" class="btn upload__pickdir" hidden>Upload folder</button>}, 'a folder picker, shown by the script when the browser has one');
$bb->post_ok('/upload' => { %origin, Accept => 'application/json' } => form => { dir => 'Drop', tree => 1, file => { content => 'x', filename => 'Trip/b.txt/under.txt' } })->status_is(200)->json_is('/uploaded' => 0)->json_is('/skipped' => [ 'Trip/b.txt (a file stands where the folder would go)' ]);
$bb->post_ok('/upload' => { %origin, Accept => 'application/json' } => form => { dir => 'Drop', tree => 1, folder => [ 'Alone', 'Alone/In', '' ] })->status_is(200)->json_is('/uploaded' => 0)->json_is('/folders' => 2)->json_is('/skipped' => [])->json_is('/notice' => '0 files uploaded. 2 folders created.'); ok -d "$d/root/2/Drop/Alone/In", 'folders alone';
$bb->post_ok('/upload' => { %origin, Accept => 'application/json' } => form => { dir => 'Drop', tree => 1 })->status_is(400)->json_is('/error' => 'nothing was uploaded', 'asked for JSON: the refusal is JSON too');
$bb->post_ok('/upload' => { %origin } => form => { dir => 'Drop', tree => 1 })->status_is(400)->content_like(qr/Nothing was uploaded/, 'a plain form: the plain line');
$bb->post_ok('/upload' => { %origin, Accept => 'application/json' } => form => { dir => 'Drop', file => { content => 'y', filename => 'Trip/Day 1/plain.txt' } })->status_is(200)->json_is('/uploaded' => 1); ok -f "$d/root/2/Drop/plain.txt", 'without tree=1 a path in the name is reduced to the name, as before';

# ---- storage (Hearth::Storage): the pool of one is untouched; shared storage adds a RequiresMountsFor= drop-in and the doctor's view
{
    my %mnt;      # what findmnt says about the root: empty = the root filesystem (today's case)
    local $Hearth::Storage::RUNNER = sub (@cmd) { push @cmds, join ' ', @cmd; return (0, '', '') unless $cmd[0] eq 'findmnt'; return (0, ($cmd[-1] eq 'FSTYPE' ? ($mnt{type} // 'ext4') : ($mnt{target} // '/')) . "\n", '') };
    my $sd = "$d/systemd/hearth-drive.service.d/hearth-storage.conf";
    my $ours = sub (@l) { grep { !/group hearth|user hearth-drive/ } @l };     # the service account is made by the fake runner on every prepare here
    # the invariant: no storage key, the root on the root filesystem -> exactly today's files and actions
    mod()->prepare;                 # the snippet and the root drop-in back in place (an earlier forget took them)
    @cmds = (); my $m0 = mod(); my @sch = $ours->($m0->prepare);
    is_deeply \@sch, [], 'pool of one: prepare changes nothing (the snippet and the root drop-in are in place) and says nothing about storage' or diag explain \@sch;
    ok !-e $sd, 'no storage drop-in'; is_deeply [ grep { /systemctl/ } @cmds ], [], 'no daemon-reload';
    is slurp("$d/systemd/hearth-drive.service.d/hearth-root.conf"), "# Written by hearth: features.drive.root is not the default.\n[Service]\nReadWritePaths=$d/root\n", 'the root drop-in as before';
    my $c0 = $m0->check; is_deeply [ grep { /storage/ } @{ $c0->{problems} }, @{ $c0->{notes} } ], [], 'the doctor has nothing to say about storage';
    is Hearth::Storage::mode($m0), 'auto', 'mode auto by default'; ok !Hearth::Storage::shared($m0, $m0->root), 'not shared';
    is_deeply [ $ours->(mod(fcfg => { storage => 'local' })->prepare) ], [], 'storage: local renders the same'; ok !-e $sd, 'still no drop-in';
    # storage: shared forced with nothing mounted: the apply refuses (the daemon must not start into an empty mountpoint), the doctor says why, no drop-in
    my $forced = mod(fcfg => { storage => 'shared' });
    eval { $forced->prepare }; is $@, "storage: $d/root is to be shared but sits on the root filesystem (nothing is mounted there)\n", 'prepare refuses';
    ok !-e $sd, 'no drop-in written'; like join("\n", @{ $forced->check->{problems} }), qr/^storage: \Q$d\E\/root is to be shared but sits on the root filesystem \(nothing is mounted there\)$/m, 'the doctor refuses with the same words';
    is_deeply $forced->check->{notes}, [], 'no note';
    # a mount of its own (a tmpfs, say): not a shared type, so auto stays local and shared must be forced; then the drop-in appears
    %mnt = (type => 'tmpfs', target => "$d/root");
    ok Hearth::Storage::on_own_mount("$d/root"), 'on its own mount'; ok !Hearth::Storage::shared(mod(), "$d/root"), 'tmpfs is not a shared type: auto says local';
    @cmds = (); my @fch = $forced->prepare;
    like "@fch", qr/wrote \Q$sd\E \(RequiresMountsFor=\Q$d\E\/root: hearth-drive\.service waits for the mount and does not start without it\)/, 'forced: the drop-in';
    is slurp($sd), Hearth::Storage::dropin_text('hearth-drive.service', "$d/root"), 'its text'; like slurp($sd), qr/\[Unit\]\nRequiresMountsFor=\Q$d\E\/root\n\z/, 'the one directive';
    is scalar(grep { $_ eq 'systemctl --no-ask-password daemon-reload' } @cmds), 1, 'one daemon-reload';
    is_deeply [ $ours->($forced->prepare) ], [], 'again: nothing'; my $fc = $forced->check; is_deeply [ grep { /storage/ } @{ $fc->{problems} }, @{ $fc->{notes} } ], [], 'the doctor is content (forced: no note)';
    # auto on a network filesystem: shared by detection, a note for the doctor
    %mnt = (type => 'nfs4', target => "$d/root");
    my $auto = mod(); ok Hearth::Storage::shared($auto, $auto->root), 'nfs4 under auto: shared';
    is_deeply [ $ours->($auto->prepare) ], [], 'the drop-in is the same, nothing to do';
    my $ac = $auto->check; is_deeply $ac->{problems}, [], 'no problem' or diag explain $ac; is_deeply [ grep { /storage/ } @{ $ac->{notes} } ], [ "storage: $d/root is on nfs4, treated as shared" ], 'the note';
    # local again: the drop-in goes
    %mnt = (); @cmds = (); my @lch = $ours->(mod(fcfg => { storage => 'local' })->prepare);
    is_deeply \@lch, [ "removed $sd (the storage is local)" ], 'back to local: removed' or diag explain \@lch; ok !-e $sd, 'gone'; like "@cmds", qr/daemon-reload/, 'systemd told';
    like join("\n", @{ mod(fcfg => { storage => 'nfs' })->check->{problems} }), qr/^storage must be local, shared or auto \(got 'nfs'\)$/m, 'a mode that is not a word we know';
    # the purge runs once per pool: with a vip on the feature, only on the node that holds it (the pool of one always does)
    local $ENV{HEARTH_VIP_DIR} = "$d/vip";
    my $vm = mod(fcfg => { vip => '203.0.113.50' });
    my ($vrc, $vout, $vx) = run_verb($vm, 'purge'); is $vrc, 0, 'exit 0'; is $vout, "drive: this node does not hold the drive vip 203.0.113.50; the node that does purges\n", 'not the holder: nothing done' or diag $vx;
    make_path("$d/vip"); spew_atomic("$d/vip/drive", '');
    ($vrc, $vout, $vx) = run_verb($vm, 'purge'); like $vout, qr/^dropped 0 items/, 'the holder purges' or diag $vx;
    # forget takes the drop-in away too
    %mnt = (type => 'nfs4', target => "$d/root"); mod()->prepare; ok -e $sd, 'the drop-in is back for the test';
    like join("\n", mod()->forget), qr/^removed \Q$sd\E \(the storage is local\)$/m, 'forget removes the storage drop-in'; ok !-e $sd, 'gone';
}

# ---- the shipped units
my $root = "$FindBin::Bin/..";
like slurp("$root/systemd/hearth-drive-purge.service"), qr/^ExecStart=\/usr\/bin\/hearth drive purge$/m, 'the purge service runs the verb';
like slurp("$root/systemd/hearth-drive-purge.timer"), qr/^OnCalendar=daily$/m, 'daily'; unlike slurp("$root/systemd/hearth-drive-purge.timer"), qr/^\[Install\]/m, 'no [Install]: hearth ties it to hearth.target';
like slurp("$root/features/drive.yml"), qr/^units: \[hearth-drive\.service, hearth-drive-purge\.timer, hearth-drive-index\.timer\]$/m, 'the manifest gates the timer with the feature';
like slurp("$root/debian/hearthd.install"), qr/^systemd\/hearth-drive-purge\.service usr\/lib\/systemd\/system\nsystemd\/hearth-drive-purge\.timer usr\/lib\/systemd\/system$/m, 'shipped';

# ---- the root's owner on storage this node cannot change (a bind-mounted share in an unprivileged container):
# prepare says it could not, the doctor says what to set on the storage side (we are not root here, so a chown to
# another uid fails exactly like the container's would)
{
    my $other = ($> + 1) % 60000 + 1; my $g = ((split / /, $))[0] + 1) % 60000 + 1;
    my $w = mod(); $w->{owner_ids} = [ $other, $g ];
    my @ch = $w->prepare;
    like "@ch", qr/\Q$d\E\/root is owned by \d+:\d+ mode \d{4} and could not be changed from here -- on shared storage set it on the storage side: owner hearth-drive \(uid $other\), group www-data \(gid $g\), mode 2770 \(a container adds its uid offset to both, 100000 by default\)/, 'prepare reports the chown it could not do, and the fix';
    like join("\n", @{ $w->check->{problems} }), qr/^root \Q$d\E\/root has group \d+ mode \d{4} -- nginx \(www-data\) cannot write there; wanted group www-data \(gid $g\), mode 2770: on shared storage set it on the storage side/m, 'the doctor says so until it is set';
    is_deeply [ grep { /has group/ } @{ mod()->check->{problems} } ], [], 'with the real ids (none on this box): nothing';
}

# ---- the quick view: the kinds table, the inline route (bytes, headers, ranges), the rows and the overlay, a shared folder's too
is_deeply [ map { Hearth::Drive::App::viewable($_) } qw(a.jpg A.JPEG b.png c.svg d.heic e.mp4 f.WEBM g.mov h.pdf i.txt j.md k.log l.zip m.html n.js noext .hidden o.docx) ],
    [ qw(image image image image image video video video pdf text text text), (undef) x 6 ], 'the kinds table: by extension, case-insensitive; the rest is undef';
is Hearth::Drive::App::view_mime('x.md'), 'text/plain; charset=utf-8', 'markdown is shown as plain text'; is Hearth::Drive::App::view_mime('x.mp4'), 'video/mp4'; is Hearth::Drive::App::view_mime('x.pdf'), 'application/pdf'; is Hearth::Drive::App::view_mime('x.zip'), undef;
make_path("$d/root/1/QV/sub"); my %qv = ('pic.png' => "\x89PNG\r\n\x1a\nfake", 'clip.mp4' => '0123456789abcdef', 'doc.pdf' => '%PDF-1.4 fake', 'read.md' => "# hi\n", 'note.txt' => "plain\n", 'pack.zip' => 'PK', 'page.html' => '<script>alert(1)</script>', 'vector.svg' => '<svg xmlns="http://www.w3.org/2000/svg"/>');
for my $n (keys %qv) { open my $fh, '>:raw', "$d/root/1/QV/$n" or die; print $fh $qv{$n}; close $fh }
$ann->get_ok('/d/QV/pic.png?inline=1')->status_is(200)->content_type_is('image/png')->header_like('Content-Disposition' => qr/^inline; filename="pic\.png"/)->header_is('X-Content-Type-Options' => 'nosniff')->header_like('Content-Security-Policy' => qr/^sandbox;/)->content_is($qv{'pic.png'});
$ann->get_ok('/d/QV/clip.mp4?inline=1')->status_is(200)->content_type_is('video/mp4')->header_like('Content-Disposition' => qr/^inline/);
$ann->get_ok('/d/QV/doc.pdf?inline=1')->status_is(200)->content_type_is('application/pdf')->header_like('Content-Disposition' => qr/^inline/)->header_is('Content-Security-Policy' => undef);
$ann->get_ok('/d/QV/read.md?inline=1')->status_is(200)->header_like('Content-Type' => qr{^text/plain; ?charset=utf-8}i)->header_like('Content-Disposition' => qr/^inline/);
$ann->get_ok('/d/QV/note.txt?inline=1')->status_is(200)->header_like('Content-Type' => qr{^text/plain})->header_like('Content-Disposition' => qr/^inline/);
$ann->get_ok('/d/QV/vector.svg?inline=1')->status_is(200)->content_type_is('image/svg+xml')->header_like('Content-Security-Policy' => qr/^sandbox;/, 'an svg shown on its own address runs no script');
$ann->get_ok('/d/QV/pack.zip?inline=1')->status_is(200)->header_like('Content-Disposition' => qr/^attachment/, 'a kind we do not show is a download even when inline is asked');
$ann->get_ok('/d/QV/page.html?inline=1')->status_is(200)->header_like('Content-Disposition' => qr/^attachment/, 'html is never served inline from the drive');
$ann->get_ok('/d/QV/pic.png')->status_is(200)->header_like('Content-Disposition' => qr/^attachment/, 'without inline: a download, as before');
$ann->get_ok('/d/QV/missing.png?inline=1')->status_is(404); $ann->get_ok('/d/QV?inline=1')->status_is(404, 'a folder is no file'); $ann->get_ok('/d/QV/../../2/x.png?inline=1')->status_is(400);
$ann->get_ok('/d/QV/clip.mp4?inline=1' => { Range => 'bytes=0-3' })->status_is(206)->header_is('Content-Range' => 'bytes 0-3/16')->header_is('Content-Length' => 4)->content_is('0123')->header_is('Accept-Ranges' => 'bytes');
$ann->get_ok('/d/QV/clip.mp4?inline=1' => { Range => 'bytes=12-' })->status_is(206)->content_is('cdef');
$bob->get_ok('/d/QV/pic.png?inline=1')->status_is(404, "bob's own drive has no such file");
# the rows carry the kind and the name, the script's selectors, and the page has the overlay and the script
$ann->get_ok('/f/QV')->status_is(200);
my $qd = $ann->tx->res->dom;
my %kind = map { ($_->attr('data-name') // $_->at('td.n a.name')->all_text) => ($_->attr('data-view') // '-') } $qd->find('table.files[data-quick] tbody tr')->each;
is_deeply \%kind, { sub => '-', 'clip.mp4' => 'video', 'doc.pdf' => 'pdf', 'pack.zip' => '-', 'page.html' => '-', 'pic.png' => 'image', 'read.md' => 'text', 'note.txt' => 'text', 'vector.svg' => 'image' }, 'each row says what it is (a folder, a zip, a page: nothing)';
ok $qd->at('div#qv.qv[hidden][role="dialog"] .qv__stage'), 'the overlay is in the page, hidden'; ok $qd->at('#qv .qv__bar .qv__name') && $qd->at('#qv a.qv__dl') && $qd->at('#qv button.qv__close') && $qd->at('#qv .qv__prev') && $qd->at('#qv .qv__next'), 'name, download, close, both chevrons';
like $ann->tx->res->text, qr/#view=/, 'the script reopens #view=<name>'; like $ann->tx->res->text, qr/--z-modal/, 'the overlay is on the theme\'s variables';
is $qd->at('table.files tbody tr[data-name="pic.png"] td.n a.name')->attr('href'), '/d/QV/pic.png', 'the link still downloads (no script: nothing changes)';
$ann->get_ok('/share?path=QV/pic.png'); ok $ann->tx->res->dom->at('section#item a.menu-item[href="/d/QV/pic.png?inline=1"]'), 'open in a tab is for the viewable kinds'; $ann->get_ok('/share?path=QV/pack.zip'); ok !$ann->tx->res->dom->at('section#item a[href$="inline=1"]'), 'not for a zip'; $ann->get_ok('/f/QV');
# a search result is a row too
$ann->get_ok('/search?q=pic')->status_is(200); ok $ann->tx->res->dom->at('table.files[data-quick] tr[data-view="image"][data-name="pic.png"]'), 'search rows carry the kind'; ok $ann->tx->res->dom->at('#qv'), 'and the page the overlay';
# a shared folder: the same viewer, read-only, the bytes through the link
$ann->post_ok('/share' => \%origin => form => { path => 'QV', expires => 7 })->status_is(302); my ($qsh) = grep { $_->{rel} eq 'QV' } values %{ $store->{s} };
$pub->get_ok("/s/$qsh->{token}")->status_is(200); my $sd = $pub->tx->res->dom;
ok $sd->at('table.files[data-quick] tr[data-view="image"][data-name="pic.png"]') && $sd->at('table.files[data-quick] tr[data-view="video"]') && !$sd->at('tr[data-name="pack.zip"]'), 'the shared listing has the kinds'; ok $sd->at('div#qv.qv[hidden]'), 'and the overlay'; ok !$sd->at('input.sel'), 'no checkboxes on a public page';
$pub->get_ok("/s/$qsh->{token}/pic.png?inline=1")->status_is(200)->content_type_is('image/png')->header_like('Content-Disposition' => qr/^inline/)->content_is($qv{'pic.png'});
$pub->get_ok("/s/$qsh->{token}/clip.mp4?inline=1" => { Range => 'bytes=4-7' })->status_is(206)->content_is('4567');
$pub->get_ok("/s/$qsh->{token}/pic.png")->status_is(200)->header_like('Content-Disposition' => qr/^attachment/);
$pub->get_ok("/s/$qsh->{token}/page.html?inline=1")->status_is(200)->header_like('Content-Disposition' => qr/^attachment/);
$pub->get_ok("/s/$qsh->{token}/../1/notes.txt?inline=1")->status_is(404);
# shared with a person: Shared with me gets the viewer on the folder's page and the inline bytes
$ann->post_ok('/grant' => \%origin => form => { path => 'QV', email => 'bob@home.test' })->status_is(302); my ($qg) = grep { $_->{rel} eq 'QV' && $_->{grantee_id} == 2 } values %{ $store->{g} };
$bob->get_ok("/shared/$qg->{grant_id}")->status_is(200); ok $bob->tx->res->dom->at('table.files[data-quick] tr[data-view="image"][data-name="pic.png"]'), 'a grantee sees the kinds'; ok $bob->tx->res->dom->at('#qv'), 'and has the overlay';
$bob->get_ok("/shared/$qg->{grant_id}/pic.png?inline=1")->status_is(200)->content_type_is('image/png')->header_like('Content-Disposition' => qr/^inline/);

# ---- large folders: a page of rows at a time (page_rows), a pager, the quick view's light list, ONE share popup and ONE row menu per
# page, and the head box's third state (all=1&folder=) that acts on every entry of the folder
is_deeply [ map { my $w = Hearth::Drive::App::page_window(@$_); [ @$w{qw(from end prev next paged show_all)} ] } [ 450, undef, 200 ], [ 450, 200, 200 ], [ 450, 400, 200 ], [ 450, 99999, 200 ], [ 450, 'x', 200 ], [ 450, -3, 200 ], [ 450, 50, 200 ], [ 0, 7, 200 ], [ 200, 0, 200 ], [ 2000, 0, 200 ], [ 2001, 0, 200 ] ],
    [ [ 0, 200, undef, 200, 1, 1 ], [ 200, 400, 0, 400, 1, 1 ], [ 400, 450, 200, undef, 1, 1 ], [ 400, 450, 200, undef, 1, 1 ], [ 0, 200, undef, 200, 1, 1 ], [ 0, 200, undef, 200, 1, 1 ], [ 50, 250, 0, 250, 1, 1 ], [ 0, 0, undef, undef, 0, 0 ], [ 0, 200, undef, undef, 0, 0 ], [ 0, 200, undef, 200, 1, 1 ], [ 0, 200, undef, 200, 1, 0 ] ],
    'the window: from, past the end is the last page, nonsense is the first, Show all up to 2000 entries';
is Hearth::Drive::App::commas(30371), '30,371'; is Hearth::Drive::App::commas(999), '999'; is Hearth::Drive::App::commas(1000000), '1,000,000';
like join("\n", @{ mod(fcfg => { page_rows => 0 })->check->{problems} }), qr/^page_rows must be a whole number of 1 or more/, 'page_rows is checked'; like join("\n", @{ mod(fcfg => { page_rows => 'many' })->check->{problems} }), qr/page_rows must be/; is_deeply [ grep { /page_rows/ } @{ mod(fcfg => { page_rows => 50 })->check->{problems} } ], [], 'a number is fine';
is fresh()->app->page_rows, 200, 'the default page'; is fresh(fcfg => { page_rows => 25 })->app->page_rows, 25; is fresh(fcfg => { page_rows => 'x' })->app->page_rows, 200, 'nonsense: the default';
{
    make_path("$d/root/1/Big"); mkdir "$d/root/1/Big/$_" for qw(d1 d2 d3);
    for my $i (1 .. 447) { open my $fh, '>', sprintf("$d/root/1/Big/img%04d.%s", $i, $i % 100 == 0 ? 'zip' : 'jpg') or die; print $fh 'x'; close $fh }
    $ann->get_ok('/f/Big')->status_is(200); my $pd = $ann->tx->res->dom;
    is $pd->find('table.files tbody tr')->size, 200, 'a folder of 450 shows 200 rows'; is $pd->at('nav.pager .pager__range')->text, '1-200 of 450', 'the pager says where';
    is $pd->find('nav.pager')->size, 2, 'a pager above and below the table'; like $ann->tx->res->text, qr{<h1>Big<span class="drive-count">450 items</span></h1>}, 'the folder\'s count is in the heading';
    ok $pd->at('nav.pager span.pager__prev.is-disabled'), 'no Previous on the first page'; is $pd->at('nav.pager a.pager__next[rel="next"]')->attr('href'), '/f/Big?from=200', 'Next is a plain link'; is $pd->at('nav.pager a.pager__all')->attr('href'), '/f/Big?show=all', 'Show all, the folder being small enough';
    is_deeply [ map { $_->text } $pd->find('table.files tbody tr:nth-child(-n+4) td.n a.name')->each ], [ qw(d1 d2 d3 img0001.jpg) ], 'folders first, as always';
    is $pd->at('table.files')->attr('data-total'), 450, 'the table knows the folder\'s size'; is $pd->at('table.files')->attr('data-list'), '/api/list?path=Big&viewable=1', 'and where the quick view asks for the whole folder'; is $pd->at('table.files')->attr('data-dl'), '/d/'; is $pd->at('table.files')->attr('data-folder'), 'Big';
    is $pd->at('form#sel input[name="folder"]')->attr('value'), 'Big', 'the bar carries the folder'; ok $pd->at('form#sel input[name="all"][value="1"][disabled]'), 'and an all=1 that is off until the head box says so';
    ok $pd->at('form#sel .selbar__allrow button[name="all"][value="1"][formaction="/zip"]') && $pd->at('form#sel .selbar__allrow button[name="all"][formaction="/delete"]'), 'without scripts the bar offers the whole folder as plain submit buttons';
    ok $pd->at('table.files thead input.sel-all'), 'the head box';
    $ann->get_ok('/f/Big?from=200')->status_is(200); $pd = $ann->tx->res->dom;
    is $pd->at('nav.pager .pager__range')->text, '201-400 of 450'; is $pd->at('nav.pager a.pager__prev[rel="prev"]')->attr('href'), '/f/Big', 'Previous to the first page is the folder itself'; is $pd->at('nav.pager a.pager__next')->attr('href'), '/f/Big?from=400';
    is $pd->at('table.files tbody tr:nth-child(1) td.n a.name')->text, 'img0198.jpg', 'page 2 starts where page 1 stopped (3 folders + 197 files before it)'; is $pd->at('table.files tbody tr:nth-last-child(1) td.n a.name')->text, 'img0397.jpg', 'and ends 200 later';
    $ann->get_ok('/f/Big?from=400'); $pd = $ann->tx->res->dom; is $pd->find('table.files tbody tr')->size, 50, 'the last page is what is left'; is $pd->at('nav.pager .pager__range')->text, '401-450 of 450'; ok $pd->at('nav.pager span.pager__next.is-disabled'), 'no Next on the last'; is $pd->at('nav.pager a.pager__prev')->attr('href'), '/f/Big?from=200';
    my $last = $pd->at('table.files tbody tr:nth-last-child(1) td.n a.name')->text; is $last, 'img0447.jpg';
    $ann->get_ok('/f/Big?from=99999'); is $ann->tx->res->dom->at('nav.pager .pager__range')->text, '401-450 of 450', 'out of range: the last page'; $ann->get_ok('/f/Big?from=450'); is $ann->tx->res->dom->at('nav.pager .pager__range')->text, '401-450 of 450';
    $ann->get_ok('/f/Big?from=abc'); is $ann->tx->res->dom->at('nav.pager .pager__range')->text, '1-200 of 450', 'nonsense: the first'; $ann->get_ok('/f/Big?from=-5'); is $ann->tx->res->dom->at('nav.pager .pager__range')->text, '1-200 of 450';
    $ann->get_ok('/f/Big?show=all'); $pd = $ann->tx->res->dom; is $pd->find('table.files tbody tr')->size, 450, 'Show all: every row'; is $pd->at('nav.pager .pager__range')->text, 'All 450'; is $pd->at('nav.pager a.pager__pages')->attr('href'), '/f/Big', 'and a way back to pages';
    $ann->get_ok('/f/Big/d1'); $pd = $ann->tx->res->dom; ok !$pd->at('nav.pager'), 'a folder that fits: no pager'; like $ann->tx->res->text, qr{<div class="empty">}, 'an empty one says so';
    # a small page_rows, and a folder over the Show all limit: no link, and ?show=all is not obeyed
    make_path("$d/root/1/Huge"); for my $i (1 .. 2001) { open my $fh, '>', sprintf("$d/root/1/Huge/h%05d.txt", $i) or die; close $fh }
    my $h = fresh(as => 'a' x 48, fcfg => { page_rows => 500 }); $h->get_ok('/f/Huge?show=all')->status_is(200); $pd = $h->tx->res->dom;
    is $pd->find('table.files tbody tr')->size, 500, '2,001 entries: Show all is refused, the page stays a page'; ok !$pd->at('nav.pager a.pager__all'), 'no Show all link over 2,000'; is $pd->at('nav.pager .pager__range')->text, '1-500 of 2,001';
    $h->get_ok('/f/Huge?from=2000'); is $h->tx->res->dom->at('nav.pager .pager__range')->text, '2,001-2,001 of 2,001', 'the last page of one row'; is $h->tx->res->dom->find('table.files tbody tr')->size, 1;
    my $sm = fresh(as => 'a' x 48, fcfg => { page_rows => 100 }); $sm->get_ok('/f/Big'); is $sm->tx->res->dom->find('table.files tbody tr')->size, 100, 'page_rows sets the page';
    # the search page is not paged (its own cap) and has no folder-wide state
    $ann->get_ok('/search?q=img0'); ok !$ann->tx->res->dom->at('nav.pager'), 'search: no pager'; ok !$ann->tx->res->dom->at('form#sel input[name="all"]') && !$ann->tx->res->dom->at('table.files[data-list]'), 'no all=1 and no list there';
}
# the light list: the folder's files, listing order, kind and size; viewable=1 keeps what the quick view shows; capped
$ann->get_ok('/api/list?path=Big')->status_is(200)->header_is('Cache-Control' => 'no-store')->json_is('/total' => 450)->json_is('/truncated' => Mojo::JSON->false)->json_is('/items/0/name' => 'd1')->json_is('/items/0/rel' => 'Big/d1')->json_is('/items/3' => { name => 'img0001.jpg', rel => 'Big/img0001.jpg', kind => 'image', size => 1, is_dir => Mojo::JSON->false, modified => Hearth::Util::iso_time((stat "$d/root/1/Big/img0001.jpg")[9]) })->json_is('/items/102/kind' => undef, 'a file of no viewable kind has null')->json_is('/items/102/name' => 'img0100.zip');
is scalar @{ $ann->tx->res->json->{items} }, 450, 'folders and files in one list';
{   my $it = $ann->tx->res->json->{items};
    is_deeply [ map { $_->{name} } @$it[0..3] ], [ qw(d1 d2 d3 img0001.jpg) ], 'the folders first, then the files (listing order)';
    is $it->[0]{kind}, 'folder'; ok $it->[0]{is_dir}, 'a folder says so'; is $it->[0]{size}, undef, 'a folder has no size';
    is $it->[3]{kind}, 'image'; ok !$it->[3]{is_dir}; like $it->[3]{modified}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'modified in ISO 8601 UTC';
}
$ann->get_ok('/api/list?path=Big&viewable=1')->json_is('/total' => 443)->json_is('/items/98/name' => 'img0099.jpg')->json_is('/items/99/name' => 'img0101.jpg', 'viewable=1: the zips are left out');
$ann->get_ok('/api/list')->status_is(200)->json_has('/total'); $ann->get_ok('/api/list?path=nope')->status_is(404); $ann->get_ok('/api/list?path=../2')->status_is(400); $ann->get_ok('/api/list?path=Big/img0001.jpg')->status_is(404, 'a file is no folder'); $bob->get_ok('/api/list?path=Big')->status_is(404, 'bob has no such folder');
fresh()->get_ok('/api/list?path=Big')->status_isnt(200, 'signed in only');
{
    make_path("$d/root/1/Cap"); for my $i (0 .. 20004) { open my $fh, '>', sprintf("$d/root/1/Cap/c%05d.jpg", $i) or die; close $fh }
    $ann->get_ok('/api/list?path=Cap&viewable=1')->status_is(200)->json_is('/total' => 20005)->json_is('/truncated' => Mojo::JSON->true, 'over 20,000: truncated')->json_is('/items/19999/name' => 'c19999.jpg')->json_hasnt('/items/20000');
    is scalar @{ $ann->tx->res->json->{items} }, 20000, 'at most 20,000 items';
    $ann->get_ok('/f/Cap')->status_is(200); is $ann->tx->res->dom->find('table.files tbody tr')->size, 200, 'twenty thousand files: still a page of 200'; ok !$ann->tx->res->dom->at('nav.pager a.pager__all'), 'no Show all there'; cmp_ok length($ann->tx->res->body), '<', 400_000, 'and a small answer';
    system 'rm', '-rf', "$d/root/1/Cap"; $store->mark_stale(1);
}
# a shared folder pages and lists too: a link, and a person's Shared with me
{
    my $lt = $store->create_share(1, 'Big', 'folder', 0);
    $pub->get_ok("/s/$lt")->status_is(200); my $sd = $pub->tx->res->dom;
    is $sd->find('table.files tbody tr')->size, 200, 'a shared folder is paged as well'; is $sd->at('nav.pager .pager__range')->text, '1-200 of 450'; is $sd->at('nav.pager a.pager__next')->attr('href'), "/s/$lt?from=200";
    is $sd->at('table.files')->attr('data-list'), "/s/$lt?list=1&viewable=1", 'the list is asked of the share'; is $sd->at('table.files')->attr('data-dl'), "/s/$lt/";
    $pub->get_ok("/s/$lt?from=400"); is $pub->tx->res->dom->at('nav.pager .pager__range')->text, '401-450 of 450'; is $pub->tx->res->dom->at('table.files tbody tr:nth-last-child(1) td.n a.name')->attr('href'), "/s/$lt/img0447.jpg";
    $pub->get_ok("/s/$lt?list=1&viewable=1")->status_is(200)->json_is('/total' => 443)->json_is('/items/0/rel' => 'img0001.jpg', 'a name inside the share')->json_is('/items/0/kind' => 'image');
    $pub->get_ok("/s/$lt/d1?list=1")->status_is(200)->json_is('/total' => 0);
    my $gid = $store->create_grant(1, 'Big', 'folder', 2, 'bob@home.test');
    $bob->get_ok("/shared/$gid?from=200")->status_is(200); is $bob->tx->res->dom->at('nav.pager .pager__range')->text, '201-400 of 450'; is $bob->tx->res->dom->at('table.files')->attr('data-dl'), "/shared/$gid/";
    $bob->get_ok("/shared/$gid?list=1&viewable=1")->status_is(200)->json_is('/total' => 443); $bob->get_ok("/shared/$gid/img0001.jpg?inline=1")->status_is(200);
    $store->revoke_share($lt); $store->revoke_grant($gid);
}
# the weight of a page: 200 rows, 40 of them shared (a link and a person each), the one share popup and the one row menu
{
    make_path("$d/root/1/Probe"); for my $i (1 .. 200) { open my $fh, '>', sprintf("$d/root/1/Probe/img%04d.jpg", $i) or die; print $fh 'x'; close $fh }
    for my $i (1 .. 40) { $store->create_share(1, sprintf('Probe/img%04d.jpg', $i), 'file', 7); $store->create_grant(1, sprintf('Probe/img%04d.jpg', $i), 'file', 2, 'bob@home.test') }
    $ann->get_ok('/f/Probe')->status_is(200); my $len = length $ann->tx->res->body; diag "a 200-row page with 40 shared rows: $len bytes (it was 847605 with a share popup and a menu in every row)";
    cmp_ok $len, '<', 400_000, 'a 200-row page with shares is under 400 KB'; my $pr = $ann->tx->res->dom;
    is $pr->find('details.share')->size, 1, 'one share popup'; is $pr->find('details.rowmenu')->size, 1, 'one row menu'; is $pr->find('table.files tbody tr')->size, 200;
    is $pr->at('table.files tbody tr:nth-child(1) td.sh a.share__sum')->text, 'bob@home.test, 1 link', 'the rows keep the summary'; is $pr->at('table.files tbody tr:nth-child(1) td.sh a.share__sum')->attr('href'), '/share?path=Probe/img0001.jpg';
    ok $pr->at('details#sharepop[hidden] form[action="/grant"] input[name="path"]') && $pr->at('details#sharepop form[action="/share"].share__add') && $pr->at('details#sharepop .share__people') && $pr->at('details#sharepop .if-dir') && $pr->at('details#sharepop .if-file[hidden]'), 'the popup is whole, empty, hidden';
    like $pr->at('table.files tbody tr:nth-child(1) td.a a.rowact')->attr('href'), qr{^/share\?path=Probe/img0001\.jpg#item$}, 'the actions link is a page without scripts';
    ok !$pr->at('table.files tbody td.sh form') && !$pr->at('table.files tbody td.a form'), 'no forms in the rows';
    $ann->get_ok('/share?path=Probe/img0001.jpg')->status_is(200); $pr = $ann->tx->res->dom;
    is $pr->at('.share__person .who')->text, 'bob@home.test', 'the page of a row, no script needed'; ok $pr->at('.share__link input[type="url"]'), 'with its link'; ok $pr->at('a.menu-item[href="/d/Probe/img0001.jpg?inline=1"]'), 'and its menu';
    like $ann->tx->res->text, qr/<span class="if-file">download the file<\/span>/, 'a file says download'; $ann->get_ok('/share?path=Big/d1'); like $ann->tx->res->text, qr/see and download what is in the folder/, 'a folder says see and download';
    $ann->get_ok('/share?path=Probe/img0001.jpg' => { Accept => 'application/json' })->json_is('/summary' => 'bob@home.test, 1 link')->json_is('/people/0/address' => 'bob@home.test')->json_like('/links/0/url' => qr{/s/[A-Za-z0-9]{24}$});
}
# the head box's third state: all=1&folder=<rel> acts on every entry of the folder, server-side, whatever the page showed
{
    my $mk = sub ($dir, $n) { make_path("$d/root/1/$dir"); for my $i (1 .. $n) { open my $fh, '>', sprintf("$d/root/1/$dir/b%03d.txt", $i) or die; print $fh "n$i"; close $fh } };
    $mk->('BulkT', 250); $mk->('BulkM', 250); $mk->('BulkG', 7); $mk->('BulkZ', 3); make_path("$d/root/1/BulkDest"); mkdir "$d/root/1/BulkT/sub"; mkdir "$d/root/1/BulkT/.hid";
    # trash: all 251 entries (250 files and a folder; the dot entry is not an entry), the one path posted is ignored
    $ann->post_ok('/delete' => { %origin, Accept => 'application/json' } => form => { all => 1, folder => 'BulkT', back => 'BulkT', path => 'Probe/img0150.jpg' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/count' => 251)->json_is('/done' => [], 'the answer is a count, not 251 paths')->json_like('/notice' => qr/^251 items moved to the trash\.$/);
    $ann->get_ok('/f/BulkT'); like $ann->tx->res->text, qr/This folder is empty/, 'the folder is empty'; ok -f "$d/root/1/Probe/img0150.jpg", 'the path posted beside all=1 was not touched'; ok -e "$d/root/1/BulkT/.hid", 'a dot entry is not an entry';
    ok scalar(grep { /^BulkT/ || /^b\d/ } trash_names()) >= 1, 'in the trash';
    $ann->post_ok('/delete' => \%origin => form => { all => 1, folder => 'BulkT', back => 'BulkT' })->status_is(400, 'nothing in it any more: nothing to do');
    # all=1 without a folder is only a path post
    $ann->post_ok('/delete' => \%origin => form => { all => 1, path => 'BulkG/b001.txt', back => 'BulkG' })->status_is(302); ok !-e "$d/root/1/BulkG/b001.txt", 'all without folder: the path alone'; ok -e "$d/root/1/BulkG/b002.txt";
    # move
    $ann->post_ok('/move' => { %origin, Accept => 'application/json' } => form => { all => 1, folder => 'BulkM', to => 'BulkDest', back => 'BulkM' })->status_is(200)->json_is('/count' => 250)->json_like('/notice' => qr/^250 items moved to BulkDest\.$/);
    ok -f "$d/root/1/BulkDest/b250.txt" && !-e "$d/root/1/BulkM/b001.txt", 'every file went';
    # share with a person
    $ann->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { all => 1, folder => 'BulkG', email => 'bob@home.test', back => 'BulkG' })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/count' => 6)->json_like('/notice' => qr/^6 items are now shared with bob\@home\.test\.$/);
    is scalar(grep { $_->{rel} =~ m{^BulkG/} } values %{ $store->{g} }), 6, 'a grant for each'; $ann->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { all => 1, folder => 'BulkZ', email => 'bob@home.test' })->json_is('/count' => 3, 'one entry is still grant_many');
    $ann->post_ok('/grant' => { %origin, Accept => 'application/json' } => form => { all => 1, folder => 'BulkG', email => 'nobody@home.test', back => 'BulkG' })->json_is('/ok' => Mojo::JSON->false)->json_is('/notice' => 'No account with that address.');
    # download: one zip of the lot, named from the folder; over the cap a word
    $ann->post_ok('/zip' => \%origin => form => { all => 1, folder => 'BulkG', back => 'BulkG' })->status_is(200)->content_type_is('application/zip')->header_like('Content-Disposition' => qr/^attachment; filename="BulkG-\d{4}-\d\d-\d\d\.zip"/);
    is_deeply [ sort keys %{ zip_entries($ann->tx->res->body) } ], [ map { sprintf 'b%03d.txt', $_ } 2 .. 7 ], 'every file of the folder, as the page lists it (b001 was trashed above)';
    make_path("$d/root/1/BulkBig"); for my $n (qw(a b)) { open my $fh, '>', "$d/root/1/BulkBig/$n.bin" or die; print $fh 'y' x 700_000; close $fh }
    my $cp = fresh(as => 'a' x 48, fcfg => { max_zip_mb => 1 });
    $cp->post_ok('/zip' => \%origin => form => { all => 1, folder => 'BulkBig', back => 'BulkBig' })->status_is(302)->header_is(Location => '/f/BulkBig'); $cp->get_ok('/f/BulkBig')->content_like(qr{banner--error" role="alert">That is 1\.3 MB together; one download is limited to 1 MB\. Tick fewer items\.</div>}, 'the whole folder over the cap: refused with a word');
    $ann->post_ok('/zip' => \%origin => form => { all => 1, folder => 'nope', back => '' })->status_is(400, 'a folder that is not there'); $ann->post_ok('/delete' => \%origin => form => { all => 1, folder => '../2' })->status_is(400);
    $bob->post_ok('/delete' => { %origin, Accept => 'application/json' } => form => { all => 1, folder => 'BulkG' })->status_is(400, 'bob\'s drive has no such folder'); ok -e "$d/root/1/BulkG/b002.txt";
}

# ---- the page's scripts, in a fake DOM under gjs (t/25-drive-js.js): the quick view of a page's rows and of the whole folder's list, the
# head box's three states, the one share popup and one row menu. Skipped without gjs.
SKIP: {
    my ($gjs) = grep { -x $_ } map { "$_/gjs" } split /:/, $ENV{PATH} // '';
    skip 'gjs is not installed (apt install gjs): the page scripts are not run', 9 unless $gjs;
    for my $mode (qw(default coarse list trunc listhash listfail select selectsmall info)) {
        my $out = qx{$gjs $FindBin::Bin/25-drive-js.js $FindBin::Bin/../lib/Hearth/Drive/App.pm $mode 2>&1};
        is $? >> 8, 0, "page script, $mode: " . ($out =~ /(\d+ (?:coarse )?checks, \d+ failed)/ ? $1 : $out) or diag $out;
    }
}

# ---- GET /api/find: the names under the signed-in account's folder, for the search page (cookie or bearer)
{
    $ids->{accounts}{4} = { account_id => 4, email => 'fin@home.test', display_name => 'Fin', status => 'active', roles => '' }; $ids->{sessions}{ ('d' x 48) } = 4;
    my $h = "$d/root/4"; make_path("$h/Reports/2026", "$h/.Trash", "$h/Misc");
    spew_atomic("$h/Reports/2026/Annual Report.txt", 'x' x 10); spew_atomic("$h/report-final.md", 'yy'); spew_atomic("$h/Misc/notes.txt", 'n'); spew_atomic("$h/.Trash/report-old.txt", 't'); spew_atomic("$h/.report-hidden", 'h');
    spew_atomic("$h/Caf\xc3\xa9 report.txt", 'c'); symlink "$d/root/1", "$h/Misc/report-link";
    utime 1_700_000_000, 1_700_000_000, "$h/report-final.md"; utime 1_700_100_000, 1_700_100_000, "$h/Reports/2026/Annual Report.txt"; utime 1_700_200_000, 1_700_200_000, "$h/Reports"; utime 1_700_160_000, 1_700_160_000, "$h/Reports/2026"; utime 1_600_000_000, 1_600_000_000, "$h/Caf\xc3\xa9 report.txt";
    my $f = fresh(as => 'd' x 48);
    $f->get_ok('/api/find?q=report')->status_is(200)->header_is('Cache-Control' => 'no-store')->json_is('/total' => 5)->json_is('/more' => Mojo::JSON->false)->json_is('/truncated' => Mojo::JSON->false);
    my @hits = @{ $f->tx->res->json->{hits} };
    is_deeply [ map { $_->{rel} } @hits[0..3] ], [ 'Reports', 'Reports/2026', 'Reports/2026/Annual Report.txt', 'report-final.md' ], 'newest first; the folder is a hit, the trash, the dot file and the symlink are not';
    is_deeply [ @{ $hits[2] }{qw(name rel is_dir size mtime)} ], [ 'Annual Report.txt', 'Reports/2026/Annual Report.txt', 0, 10, 1_700_100_000 ], 'a file hit: name, rel, is_dir, size, mtime';
    ok $hits[0]{is_dir}, 'a folder says so'; ok !defined $hits[0]{size}, 'and has no size';
    is $hits[4]{name}, "Caf\x{e9} report.txt", 'a name with an accent comes back as characters';
    $f->get_ok('/api/find?q=REPORT+2026')->json_is('/total' => 2, 'every word, any case, anywhere in the path: the folder and what is under it')->json_is('/hits/0/rel' => 'Reports/2026')->json_hasnt('/hits/2');
    $f->get_ok('/api/find?q=report&limit=2')->json_is('/total' => 5)->json_is('/more' => Mojo::JSON->true)->json_has('/hits/1')->json_hasnt('/hits/2');
    $f->get_ok('/api/find?q=report&limit=0')->json_is('/total' => 5)->json_has('/hits/4', 'a bad limit is the default');
    $f->get_ok('/api/find?q=report&since=1700050000&until=1700150000')->json_is('/total' => 1)->json_is('/hits/0/name' => 'Annual Report.txt', 'a modified-time window');
    $f->get_ok('/api/find?q=')->status_is(200)->json_is('/total' => 0)->json_is('/hits' => []); $f->get_ok('/api/find')->json_is('/total' => 0, 'no words, nothing');
    $f->get_ok('/api/find?q=zzz')->json_is('/total' => 0);
    $f->get_ok('/api/find?q=notes')->json_is('/hits/0/rel' => 'Misc/notes.txt', 'a file under a folder');
    fresh()->get_ok('/api/find?q=report')->status_is(401)->json_is('/error' => 'not signed in', 'no session: 401');
    my $bt = fresh(); $bt->get_ok('/api/find?q=report' => { Authorization => 'Bearer ' . ('d' x 48) })->status_is(200)->json_is('/total' => 5, 'a bearer token is a session');
    $bt->get_ok('/api/find?q=report' => { Authorization => 'Bearer ' . ('x' x 48) })->status_is(401, 'an unknown token');
    $ids->{tokens}{ ('t' x 48) } = { account_id => 4, client_id => 'hearth-search', session_id => 'd' x 48 }; $ids->{tokens}{ ('u' x 48) } = { account_id => 4, client_id => 'roundcube', session_id => 'd' x 48 };
    $bt->get_ok('/api/find?q=report' => { Authorization => 'Bearer ' . ('t' x 48) })->status_is(200)->json_is('/total' => 5, 'the search daemon\'s own OAuth access token, as that person');
    $bt->get_ok('/api/find?q=report' => { Authorization => 'Bearer ' . ('u' x 48) })->status_is(401, 'a token of another client is no key to the drive');
    $bt->get_ok('/search?q=report' => { Authorization => 'Bearer ' . ('t' x 48) })->status_is(302, 'and it opens nothing else');
    { local $Hearth::Drive::Find::WALK_CAP = 3; my $r = Hearth::Drive::Find::find($h, 'report', limit => 5); ok $r->{truncated}, 'a huge tree is searched only so far, and says so'; }
    { local $Hearth::Drive::Find::WALK_CAP = 3; $f->get_ok('/api/find?q=report')->json_is('/truncated' => Mojo::JSON->true); }
}

# ---- the file index and the details pane: /api/find from the index, /api/item, the hooks of upload/trash/rename/move (a fake
# Hearth::Drive::Index in memory; the SQL itself is t/58-drive-index.t's)
{
    package FakeIndex;
    our @ISA = ('Hearth::Drive::Index');
    sub new { bless { swept => {}, facts => {}, log => [], hits => [], read => 0 }, shift }
    sub dbh { undef }
    sub ok { 1 }
    sub swept ($self, $id) { return $self->{swept}{$id} }
    sub facts ($self, $id, $rel, %o) { my $f = $self->{facts}{"$id/$rel"} or return undef; return { %$f, facts => [ grep { $o{owner} || !$_->{sensitive} } @{ $f->{facts} } ] } }
    sub record_file ($self, $id, $rel, $path) { push @{ $self->{log} }, "record $id $rel"; my @st = stat $path;
        $self->{facts}{"$id/$rel"} = { rel => $rel, name => $rel =~ s{.*/}{}r, kind => 'image', mtime => $st[9], size => $st[7], extractor_version => 1, taken => '2026-08-03 09:37:28', people => [ 'Ada' ], tags => [ 'Places|Test|Lake' ],
          facts => [ { key => 'image.camera_model', label => 'Camera', kind => 'text', value => 'Test Cam X1', sensitive => 0 }, { key => 'image.taken_at', label => 'Taken', kind => 'at', value => '2026-08-03 09:37:28', sensitive => 0 },
                     { key => 'gps.latitude', label => 'Latitude', kind => 'num', value => 40.5, sensitive => 1 }, { key => 'gps.longitude', label => 'Longitude', kind => 'num', value => -111.25, sensitive => 1 } ] }; 1 }
    sub forget ($self, $id, $rel) { push @{ $self->{log} }, "forget $id $rel"; 1 }
    sub rename_path ($self, $id, $from, $to) { push @{ $self->{log} }, "rename $id $from -> $to"; 1 }
    sub find ($self, $id, $q, %o) { push @{ $self->{log} }, 'find ' . join ',', map { "$_=$o{$_}" } sort grep { defined $o{$_} } keys %o; return { total => scalar @{ $self->{hits} }, more => 0, truncated => 0, hits => [ map { { %$_ } } @{ $self->{hits} } ] } }
}
my $ix = FakeIndex->new;
my $h5 = "$d/root/5"; make_path("$h5/Trip");
$ids->{accounts}{5} = { account_id => 5, email => 'ixa@home.test', display_name => 'Ixa', status => 'active', roles => '' }; $ids->{sessions}{ ('e' x 48) } = 5;
spew_atomic("$h5/Trip/lake.jpg", 'jpegbytes'); spew_atomic("$h5/notes.txt", 'n');
sub ixfresh (@a) { my $x = fresh(@a); $x->app->file_index($ix); $x->app->{index_ok} = 1; return $x }
my $ia = ixfresh(as => 'e' x 48);
# not swept yet: the walk answers and says so; what only the facts can answer answers nothing and says why
$ia->get_ok('/api/find?q=lake')->status_is(200)->json_is('/indexed' => 0)->json_is('/total' => 1)->json_is('/hits/0/rel' => 'Trip/lake.jpg');
$ia->get_ok('/api/find?q=lake&kind=video')->json_is('/total' => 0, 'the walk filters by kind (the extension)'); $ia->get_ok('/api/find?q=lake&kind=image')->json_is('/total' => 1)->json_is('/hits/0/kind' => 'image');
$ia->get_ok('/api/find?q=lake&camera=canon')->json_is('/total' => 0)->json_is('/needs_index' => 1, 'a camera cannot be answered by names: it says it needs the index');
# swept: the index answers (instant), the files that are not there any more are dropped and forgotten
$ix->{swept}{5} = { finished => 1_800_000_000, age => 100, ok => 1 };
$ix->{hits} = [ { name => 'lake.jpg', rel => 'Trip/lake.jpg', is_dir => 0, size => 9, mtime => 1_700_000_000, kind => 'image', taken => '2026-08-03 09:37', taken_epoch => 1_785_000_000, facts => { 'image.camera_model' => 'Test Cam X1' } },
                { name => 'gone.jpg', rel => 'Trip/gone.jpg', is_dir => 0, size => 9, mtime => 1_700_000_000, kind => 'image', facts => {} } ];
@{ $ix->{log} } = ();
$ia->get_ok('/api/find?q=lake&kind=image&taken_from=1700000000&taken_to=1800000000&camera=test+cam&person=ada&tag=Lake')->status_is(200)->json_is('/indexed' => 1)->json_is('/indexed_at' => 1_800_000_000)->json_is('/total' => 1, 'the missing file is not offered')->json_is('/hits/0/taken' => '2026-08-03 09:37')->json_is('/hits/0/facts/image.camera_model' => 'Test Cam X1');
like $ix->{log}[0], qr/^find camera=test cam,kind=image,limit=20,person=ada,tag=Lake,taken_from=1700000000,taken_to=1800000000$/, 'every filter reached the index'; is $ix->{log}[1], 'forget 5 Trip/gone.jpg', 'and what was gone was marked gone';
$ia->get_ok('/api/find?q=lake&kind=nonsense')->status_is(200); unlike $ix->{log}[-2] // '', qr/kind=nonsense/, 'a kind that is none is ignored';
# GET /api/item: the facts as the owner; read on demand when the index has not
@{ $ix->{log} } = ();
$ia->get_ok('/api/item?path=Trip/lake.jpg')->status_is(200)->header_is('Cache-Control' => 'no-store')->json_is('/indexed' => 1)->json_is('/kind' => 'image')->json_is('/bar' => "taken 2026-08-03 \x{b7} Test Cam X1")->json_is('/people' => [ 'Ada' ])->json_is('/tags' => [ 'Places|Test|Lake' ]);
is $ix->{log}[0], 'record 5 Trip/lake.jpg', 'a file the index has not read is read now';
my @rows = @{ $ia->tx->res->json->{rows} }; is_deeply [ map { "$_->{label}=$_->{text}" . ($_->{sensitive} ? '!' : '') } @rows ], [ 'Camera=Test Cam X1', 'Taken=2026-08-03 09:37:28', 'Place=40.5, -111.25!' ], 'the owner sees the place, marked as theirs alone';
@{ $ix->{log} } = (); $ia->get_ok('/api/item?path=Trip/lake.jpg')->status_is(200); is scalar(@{ $ix->{log} }), 0, 'read once: the second ask does not read again';
$ia->get_ok('/api/item?path=Trip')->status_is(200)->json_is('/is_dir' => Mojo::JSON->true)->json_is('/rows' => []);
$ia->get_ok('/api/item?path=nope.jpg')->status_is(404); $ia->get_ok('/api/item?path=../x')->status_is(400); $ia->get_ok('/api/item')->status_is(400);
fresh()->get_ok('/api/item?path=notes.txt')->status_is(401, 'a stranger is refused');
# without the index tables the pane still answers, with what the disk says
{ my $bare = fresh(as => 'e' x 48); $bare->get_ok('/api/item?path=notes.txt')->status_is(200)->json_is('/indexed' => 0)->json_is('/size' => 1)->json_is('/mime' => 'text/plain'); }
# the pane's markup is on the own listings (and the search page), and not on a shared folder
$ia->get_ok('/')->status_is(200)->element_exists('table.files[data-info="/api/item"]')->element_exists('aside#info[hidden]')->element_exists('#info .info__body')->element_exists('#qv .qv__facts')->element_exists('#qv button.qv__info')->element_exists('#rowpop a.rp-info')->content_like(qr/\.info \{ position: fixed;[^}]*var\(--surface-raised\)/);
unlike $ia->tx->res->body, qr/\.info[^{]*\{[^}]*#[0-9a-fA-F]{3,6}\b/, 'the pane is styled with theme variables only';
$ia->get_ok('/search?q=notes')->status_is(200)->element_exists('table.files[data-info]');
# the page's own moves keep the index in step; an upload reads the new file at once
@{ $ix->{log} } = ();
$ia->post_ok('/upload' => \%origin => form => { dir => 'Trip', file => { content => 'img', filename => 'new.jpg' } })->status_is(302);
is $ix->{log}[0], 'record 5 Trip/new.jpg', 'the upload is read inline, under its folder';
$ia->post_ok('/upload' => \%origin => form => { dir => '', tree => 1, file => { content => 'img', filename => 'Album/2026/x.png' } })->status_is(302); is $ix->{log}[1], 'record 5 Album/2026/x.png', 'a dropped folder: the path inside it';
$ia->post_ok('/rename' => \%origin => form => { path => 'Trip/new.jpg', name => 'renamed.jpg' })->status_is(302); is $ix->{log}[2], 'rename 5 Trip/new.jpg -> Trip/renamed.jpg', 'a rename moves the row (and its facts)';
$ia->post_ok('/move' => \%origin => form => { path => 'Trip/renamed.jpg', to => '/' })->status_is(302); is $ix->{log}[3], 'rename 5 Trip/renamed.jpg -> renamed.jpg', 'a move too';
$ia->post_ok('/delete' => \%origin => form => { path => 'renamed.jpg' })->status_is(302); is $ix->{log}[4], 'forget 5 renamed.jpg', 'the trash forgets it';

done_testing;
