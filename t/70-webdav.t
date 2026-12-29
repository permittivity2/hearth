# The webdav daemon (Hearth::WebDAV::App under Test::Mojo over the in-memory row store t/lib/FakeDriveStore.pm): who
# is asking (Basic with a password at the login service, a personal API token as the password, a read token read-only,
# the 60 s cache, the journal line), OPTIONS, PROPFIND (depth 0 and 1, allprop, propname, named properties with a 404
# propstat, Depth infinity refused), PROPPATCH, MKCOL, GET/HEAD (X-Accel-Redirect and the bytes themselves), PUT
# (streamed, 201/204, quota 507, on a folder 405, a missing parent 409), DELETE to the trash, COPY and MOVE (Overwrite,
# Depth, into itself), LOCK and UNLOCK (exclusive only, the conflict 423, the inherited infinity lock, expiry, refresh,
# a lock on a missing name makes an empty file), the If header's forms, NFD -> NFC, the /dav prefix, the old tree
# layout 503 -- and the feature module (the site with the one internal blob location the drive site shares, the drive
# site's /dav/ proxied to it or answering 503 without the feature, the checks, the bad-ips rule).
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use Hearth;
use Hearth::Util qw(spew_atomic slurp);

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
plan skip_all => 'XML::LibXML is not installed (apt install libxml-libxml-perl)' unless eval { require XML::LibXML; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
require Hearth::WebDAV::App;
require Hearth::WebDAV;
require FakeDriveStore;
require Mojo::JSON;
require Mojo::Util;

my $d = tempdir(CLEANUP => 1);
$ENV{HEARTH_DRIVE_ROOT} = "$d/root"; make_path("$d/root");
umask 0007;

{
    package FakeIdentity;
    sub new { bless { accounts => { 1 => { account_id => 1, email => 'ann@example.com', display_name => 'Ann', status => 'active', roles => 'user' },
                                    2 => { account_id => 2, email => 'bob@example.com', display_name => 'Bob', status => 'active', roles => '' },
                                    3 => { account_id => 3, email => 'old@example.com', display_name => 'Old', status => 'active', roles => '' } },
                      asked => [] }, shift }
    # the API's tokens (docs/api.md), as api_token_resolve answers them: ann's personal read token, ann's sign-in token, bob's personal write token
    sub api_token_resolve ($self, $raw) {
        push @{ $self->{asked} }, $raw;
        my %t = (('r' x 48) => { account_id => 1, kind => 'personal', scope => 'read', name => 'phone' }, ('w' x 48) => { account_id => 1, kind => 'session', scope => 'write', session_id => 's1' },
                 ('b' x 48) => { account_id => 2, kind => 'personal', scope => 'write', name => 'laptop' });
        my $t = $t{$raw // ''} or return undef;
        my $a = $self->{accounts}{ $t->{account_id} };
        return { %$t, %$a, roles => ['user'], expires_at => '2027-06-01 00:00:00+00' };
    }
    sub list ($self, %o) { return [ sort { $a->{account_id} <=> $b->{account_id} } values %{ $self->{accounts} } ] }
    sub count_sessions ($self) { die "db gone\n" if $self->{dead}; return 2 }
}
my $ids = FakeIdentity->new;
my $store = FakeDriveStore->new(root => "$d/root");
my @login_asked;
my %passwords = ('ann@example.com' => 'annpw', 'bob@example.com' => 'bobpw');     # what the fake login service accepts
my %account_of = ('ann@example.com' => 1, 'bob@example.com' => 2);
sub basic ($u, $p) { return 'Basic ' . Mojo::Util::b64_encode("$u:$p", '') }
sub fresh (%o) {
    my $t = Test::Mojo->new('Hearth::WebDAV::App');
    $t->app->hearth({ base_domain => 'example.com', features => { webdav => {}, drive => { max_file_mb => 1, quota => 0, %{ $o{drive} // {} } }, login => {}, identity => {}, web => {} } });
    $t->app->identity($ids); $t->app->store($store);
    $t->app->accel($o{accel} // 1);
    $t->app->auth_check(sub ($authorization) {
        push @login_asked, $authorization;
        my ($cred) = ($authorization // '') =~ /^Basic\s+(\S+)/ or return { status => 401, headers => {} };
        my ($u, $p) = split /:/, Mojo::Util::b64_decode($cred), 2;
        return { status => 429, headers => { 'Retry-After' => 900 } } if ($p // '') eq 'throttled';
        return { status => 500, headers => {} } if ($p // '') eq 'boom';
        return { status => 401, headers => {} } unless defined $p && ($passwords{ lc $u } // '') eq $p;
        return { status => 200, headers => { 'X-Hearth-Account' => $account_of{ lc $u }, 'X-Hearth-Email' => lc $u, 'X-Hearth-Roles' => 'user' } };
    });
    $t->ua->max_redirects(0);
    my $auth = $o{as};
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->authorization($auth) if $auth && !$tx->req->headers->authorization; $tx->req->headers->header(Host => 'webdav.example.com'); $tx->req->headers->header('X-Hearth-Prefix' => $o{prefix}) if $o{prefix} });
    return $t;
}
# a request of any method: ($t, METHOD, path, \%headers, body) -> the Test::Mojo after request_ok
sub req ($t, $method, $path, $headers = {}, $body = undef) {
    my $tx = $t->ua->build_tx($method => $path => $headers => (defined $body ? ($body) : ()));
    return $t->request_ok($tx);
}
my $ann = basic('ann@example.com', 'annpw');
my $PROPFIND_ALL = '<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>';
my @warned;
sub watch_log ($t) { $t->app->log->level('warn'); $t->app->log->on(message => sub ($log, $level, @lines) { push @warned, "$level: @lines" }); return }   # Test::Mojo mutes the log below fatal
sub xml_of ($t) { return XML::LibXML->new->parse_string($t->tx->res->body) }
sub hrefs ($t) { my $x = xml_of($t); my $xp = XML::LibXML::XPathContext->new($x); $xp->registerNs(D => 'DAV:'); return [ map { $_->textContent } $xp->findnodes('/D:multistatus/D:response/D:href') ] }
sub prop ($t, $href, $name) {   # the value of one DAV: property of one response, as text ('' when absent)
    my $xp = XML::LibXML::XPathContext->new(xml_of($t)); $xp->registerNs(D => 'DAV:');
    my ($n) = $xp->findnodes("/D:multistatus/D:response[D:href='$href']/D:propstat[contains(D:status,'200')]/D:prop/D:$name");
    return $n ? $n->textContent : undef;
}

# ---- health, OPTIONS, strangers
my $t = fresh();
watch_log($t);
$t->get_ok('/healthz')->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/hearthd' => $Hearth::VERSION)->json_is('/db' => 'ok')->json_is('/root' => 'ok')->json_is('/unconverted' => 0);
$ids->{dead} = 1; $t->get_ok('/healthz')->status_is(503)->json_is('/db' => 'error'); $ids->{dead} = 0;
$t->options_ok('/')->status_is(200)->header_is(DAV => '1, 2')->header_is('MS-Author-Via' => 'DAV')->header_like(Allow => qr/^OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK$/)->content_is('', 'OPTIONS needs no account (Windows asks first)');
$t->options_ok('/some/where')->status_is(200)->header_is(DAV => '1, 2');
req($t, PROPFIND => '/', { Depth => 0 })->status_is(401)->header_is('WWW-Authenticate' => 'Basic realm="example.com"')->content_type_like(qr{^text/plain})->content_like(qr/^not signed in/, 'no credential: 401 with the realm');
is scalar(grep { /sign-in failed/ } @warned), 0, 'no credential sent: nothing for bad-ips to count';
$t->get_ok('/')->status_is(401, 'GET too'); $t->put_ok('/x.txt' => 'hi')->status_is(401, 'a PUT without credentials is refused after its body');
req($t, PROPFIND => '/', { Depth => 0, Authorization => basic('ann@example.com', 'wrong') })->status_is(401)->header_is('WWW-Authenticate' => 'Basic realm="example.com"');
like $warned[-1], qr/^warn: webdav sign-in failed for ann\@example\.com from 127\.0\.0\.1$/, 'a wrong password: the journal line bad-ips counts (the address, the client last)';
req($t, PROPFIND => '/', { Depth => 0, Authorization => basic("ann\@example.com evil\nline", 'wrong') })->status_is(401);
like $warned[-1], qr/^warn: webdav sign-in failed for ann\@example\.com\?evil\?line from 127\.0\.0\.1$/, 'what was typed is one word in the line';
req($t, PROPFIND => '/', { Depth => 0, Authorization => basic('ann@example.com', 'throttled') })->status_is(429)->header_is('Retry-After' => 900, 'the login\'s throttle is passed on');
req($t, PROPFIND => '/', { Depth => 0, Authorization => basic('ann@example.com', 'boom') })->status_is(503, 'a login service that fails: 503, never a 500');
req($t, PROPFIND => '/', { Depth => 0, Authorization => 'Basic ' . ('z' x 40) })->status_is(401, 'garbage after Basic');
req($t, PROPFIND => '/', { Depth => 0, Authorization => 'Bearer ' . ('z' x 48) })->status_is(401, 'an unknown bearer token');
like $t->get_ok('/metrics')->status_is(200)->tx->res->text, qr/^hearth_webdav_signin_failed_total\{app="webdav"\} (\d+)$/m, 'the refusals are counted';
my ($n_failed) = $t->tx->res->text =~ /^hearth_webdav_signin_failed_total\{app="webdav"\} (\d+)$/m;
is $n_failed, 4, 'four so far: the wrong password, the one with a newline, the garbage, the unknown bearer (a 429 and a 503 are not failures)';
req($t, BREW => '/', { Authorization => $ann })->status_is(405)->header_like(Allow => qr/PROPFIND/, 'a method that is not WebDAV: 405 with Allow');

# ---- the cache: one credential asked once a minute
@login_asked = ();
my $a = fresh(as => $ann);
req($a, PROPFIND => '/', { Depth => 0 })->status_is(207) for 1 .. 3;
is scalar @login_asked, 1, 'three PROPFINDs with the same password: the login service was asked once (cached 60 s)';
req($a, PROPFIND => '/', { Depth => 0, Authorization => basic('ann@example.com', 'wrong') })->status_is(401) for 1 .. 2;
is scalar @login_asked, 2, 'a wrong password is remembered as wrong too (one ask)';
is scalar(grep { /sign-in failed/ } @warned), 2 + 2, 'but every refused request writes its line' or diag explain \@warned;
$a->app->forget_who;
req($a, PROPFIND => '/', { Depth => 0 })->status_is(207); is scalar @login_asked, 3, 'after the cache is dropped: asked again';
ok !grep({ /annpw/ } map { Mojo::Util::dumper($_) } values %{ $a->app->{who_cache} }), 'the credential itself is nowhere in the cache (only a hash keys it)';

# ---- Ann's empty drive: PROPFIND depth 0 and 1, allprop, propname, named
req($a, PROPFIND => '/', { Depth => 0 }, $PROPFIND_ALL)->status_is(207)->content_type_is('application/xml; charset=utf-8')->header_is('Cache-Control' => 'no-store');
is_deeply hrefs($a), ['/'], 'the root, one response';
my $x = xml_of($a); my $xp = XML::LibXML::XPathContext->new($x); $xp->registerNs(D => 'DAV:');
ok $xp->findnodes('//D:response/D:propstat/D:prop/D:resourcetype/D:collection')->size == 1, 'the root is a collection';
is prop($a, '/', 'displayname'), '', 'the root has no name';
is prop($a, '/', 'quota-used-bytes'), '0', 'quota used: nothing yet'; ok !defined prop($a, '/', 'quota-available-bytes'), 'no quota set: no available-bytes';
like prop($a, '/', 'getlastmodified'), qr/^[A-Z][a-z]{2}, \d\d [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d GMT$/, 'getlastmodified is RFC 1123';
like prop($a, '/', 'creationdate'), qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'creationdate is ISO 8601';
like prop($a, '/', 'getetag'), qr/^"d\d+-\d+"$/, 'a folder\'s etag';
is prop($a, '/', 'getcontenttype'), 'httpd/unix-directory';
ok $xp->findnodes('//D:supportedlock/D:lockentry/D:lockscope/D:exclusive')->size == 1, 'supportedlock: exclusive write';
ok !defined prop($a, '/', 'getcontentlength'), 'no length on a folder';
req($a, PROPFIND => '/', { Depth => 1 })->status_is(207, 'no body = allprop'); is_deeply hrefs($a), ['/'], 'empty: the root alone';
req($a, PROPFIND => '/', {})->status_is(403)->content_like(qr/propfind-finite-depth/, 'no Depth means infinity, which is refused');
req($a, PROPFIND => '/', { Depth => 'infinity' })->status_is(403);
req($a, PROPFIND => '/', { Depth => 2 })->status_is(400);
req($a, PROPFIND => '/', { Depth => 0 }, '<not xml')->status_is(400);
req($a, PROPFIND => '/', { Depth => 0 }, '<D:nope xmlns:D="DAV:"/>')->status_is(400);
req($a, PROPFIND => '/nothing/here', { Depth => 0 })->status_is(404);
req($a, PROPFIND => '/', { Depth => 0 }, '<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>')->status_is(207);
$xp = XML::LibXML::XPathContext->new(xml_of($a)); $xp->registerNs(D => 'DAV:');
ok $xp->findnodes('//D:prop/D:displayname')->size == 1 && $xp->findnodes('//D:prop/D:resourcetype/*')->size == 0, 'propname: the names, no values';
req($a, PROPFIND => '/', { Depth => 0 }, '<D:propfind xmlns:D="DAV:" xmlns:x="http://example.com/ns"><D:prop><D:displayname/><D:nosuchprop/><x:thing/><bare xmlns=""/></D:prop></D:propfind>')->status_is(207);
$xp = XML::LibXML::XPathContext->new(xml_of($a)); $xp->registerNs(D => 'DAV:'); $xp->registerNs(x => 'http://example.com/ns');
ok $xp->findnodes('//D:propstat[contains(D:status,"200")]/D:prop/D:displayname')->size == 1, 'a known property in the 200 propstat';
ok $xp->findnodes('//D:propstat[contains(D:status,"404")]/D:prop/D:nosuchprop')->size == 1, 'an unknown DAV: property in the 404 propstat';
ok $xp->findnodes('//D:propstat[contains(D:status,"404")]/D:prop/x:thing')->size == 1, 'another namespace: 404 too, namespace kept';
ok $xp->findnodes('//D:propstat[contains(D:status,"404")]/D:prop/*[local-name()="bare" and namespace-uri()=""]')->size == 1, 'a property without a namespace';

# ---- MKCOL, PUT, GET, HEAD
req($a, MKCOL => '/Work')->status_is(201)->content_like(qr/^Created/);
req($a, MKCOL => '/Work')->status_is(405, 'exists');
req($a, MKCOL => '/work')->status_is(405, 'a name differing only by case is the same name');
req($a, MKCOL => '/Nope/Deeper')->status_is(409, 'the parent is missing');
req($a, MKCOL => '/Work/Sub', {}, '<x/>')->status_is(415, 'a body');
req($a, MKCOL => '/')->status_is(405);
req($a, MKCOL => '/Work/../x')->status_is(400, '.. is refused'); req($a, MKCOL => "/Work/bad\x01name")->status_is(400, 'a control character is refused');
$a->put_ok('/Work/report.txt' => { 'Content-Type' => 'text/plain' } => 'Hello, drive')->status_is(201)->header_like(ETag => qr/^"[0-9a-f-]{36}-\d+"$/, 'a new file: 201, its etag');
my ($etag1) = $a->tx->res->headers->etag;
my $row = $store->resolve(1, 'Work/report.txt');
ok $row && !$row->{is_dir} && $row->{size} == 12, 'the row is there with the size'; ok -f $store->blob_path($row), 'the bytes are a blob'; is slurp($store->blob_path($row)), 'Hello, drive';
ok !glob("$d/root/1/tmp/*"), 'nothing left in tmp/';
$a->put_ok('/Work/report.txt' => 'Hello again, drive')->status_is(204, 'replaced: 204');
isnt $a->tx->res->headers->etag, $etag1, 'a new etag'; $row = $store->resolve(1, 'Work/report.txt'); is $row->{size}, 18; is slurp($store->blob_path($row)), 'Hello again, drive';
$a->put_ok('/Work' => 'x')->status_is(405, 'a PUT on a folder');
$a->put_ok('/Missing/x.txt' => 'x')->status_is(409, 'a PUT into a missing folder');
$a->put_ok('/' => 'x')->status_is(405);
$a->put_ok('/Work/big.bin' => ('x' x (1048576 + 10)))->status_is(413, 'over max_file_mb (1 here)');
ok !$store->resolve(1, 'Work/big.bin'), 'nothing kept of it';
$a->put_ok('/Work/empty.txt' => '')->status_is(201, 'an empty file'); is $store->resolve(1, 'Work/empty.txt')->{size}, 0;
$a->get_ok('/Work/report.txt')->status_is(200)->header_like('X-Accel-Redirect' => qr{^/_hearth/blob/1/blobs/[0-9a-f]{2}/[0-9a-f-]{36}$}, 'GET: nginx serves the blob (the one internal location the drive site has too)')
   ->header_is('Content-Type' => 'text/plain')->header_is(ETag => $a->tx->res->headers->etag)->header_like('Last-Modified' => qr/GMT$/)->header_like('Content-Disposition' => qr/^inline; filename="report\.txt"; filename\*=UTF-8''report\.txt$/)->content_is('');
my $accel = $a->tx->res->headers->header('X-Accel-Redirect');
is "$d/root$accel" =~ s{^\Q$d/root\E/_hearth/blob}{$d/root}r, $store->blob_path($row), 'the redirect names the blob under the root';
$a->head_ok('/Work/report.txt')->status_is(200)->header_like('X-Accel-Redirect' => qr{^/_hearth/blob/});
$a->get_ok('/Work/')->status_is(200)->content_type_like(qr{^text/html})->content_like(qr{<a href="/Work/report\.txt">report\.txt</a>})->content_like(qr{<title>Work</title>}, 'a folder GET is a plain listing');
$a->get_ok('/nothing.txt')->status_is(404);
{   # without nginx (the sandbox runner): the bytes themselves, with ranges
    my $direct = fresh(as => $ann, accel => 0);
    $direct->get_ok('/Work/report.txt')->status_is(200)->content_is('Hello again, drive')->header_is('Accept-Ranges' => 'bytes')->header_like(ETag => qr/^"[0-9a-f-]{36}-\d+"$/);
    ok !$direct->tx->res->headers->header('X-Accel-Redirect'), 'no redirect';
    $direct->get_ok('/Work/report.txt' => { Range => 'bytes=0-4' })->status_is(206)->content_is('Hello');
    $direct->head_ok('/Work/report.txt')->status_is(200)->content_is('');
}
# the listing shows everything, dot names too (the client that wrote ._* wants them back)
$a->put_ok('/Work/._report.txt' => 'apple')->status_is(201); $a->put_ok('/Work/.DS_Store' => 'finder')->status_is(201);
req($a, PROPFIND => '/Work/', { Depth => 1 })->status_is(207);
is_deeply hrefs($a), [ '/Work/', '/Work/._report.txt', '/Work/.DS_Store', '/Work/empty.txt', '/Work/report.txt' ], 'depth 1: the folder, then its files by name (dot names too)' or diag explain hrefs($a);
is prop($a, '/Work/report.txt', 'getcontentlength'), '18'; is prop($a, '/Work/report.txt', 'getcontenttype'), 'text/plain'; is prop($a, '/Work/report.txt', 'displayname'), 'report.txt';
like prop($a, '/Work/report.txt', 'getetag'), qr/^"\Q$row->{blob}\E-\d+"$/, 'getetag is "<blob>-<mtime>"';
ok !defined prop($a, '/Work/report.txt', 'quota-used-bytes'), 'quota on the folder asked about, not on its files';
is prop($a, '/Work/', 'quota-used-bytes'), '29', 'what the account uses (18 + 0 + 5 + 6)';
req($a, PROPFIND => '/Work/report.txt', { Depth => 1 })->status_is(207); is_deeply hrefs($a), ['/Work/report.txt'], 'depth 1 on a file is the file';
req($a, PROPFIND => '/Work', { Depth => 0 })->status_is(207); is_deeply hrefs($a), ['/Work/'], 'a folder\'s href ends in a slash however it was asked';

# ---- names: percent-encoding, UTF-8, NFD -> NFC, case
my $cafe_nfd = "Cafe\x{301}.txt"; my $cafe_nfc = "Caf\x{e9}.txt";
$a->put_ok('/Work/' . Mojo::Util::url_escape(Mojo::Util::encode('UTF-8', $cafe_nfd)) => 'nfd')->status_is(201, 'a decomposed name (macOS) is taken');
ok $store->resolve(1, "Work/$cafe_nfc"), 'and stored composed'; ok !grep({ $_->{name} eq $cafe_nfd } @{ $store->children($store->resolve(1, 'Work')->{item_id}) }), 'never decomposed';
$a->get_ok('/Work/' . Mojo::Util::url_escape(Mojo::Util::encode('UTF-8', $cafe_nfc)))->status_is(200, 'found by its composed name');
$a->get_ok('/Work/' . Mojo::Util::url_escape(Mojo::Util::encode('UTF-8', $cafe_nfd)))->status_is(200, 'and by the decomposed one');
$a->get_ok('/work/REPORT.TXT')->status_is(200, 'names match without regard to case');
req($a, PROPFIND => '/Work/', { Depth => 1 })->status_is(207); ok grep({ $_ eq '/Work/Caf%C3%A9.txt' } @{ hrefs($a) }), 'the href is percent-encoded UTF-8 of the composed name' or diag explain hrefs($a);
$a->put_ok('/Work/a%20b%26c%3F.txt' => 'odd')->status_is(201); ok $store->resolve(1, 'Work/a b&c?.txt'), 'percent-decoding'; req($a, PROPFIND => '/Work/a%20b%26c%3F.txt', { Depth => 0 })->status_is(207); is_deeply hrefs($a), ['/Work/a%20b&c%3F.txt'], 'and the href escapes what must be escaped';
$a->get_ok('/Work/%ff.txt')->status_is(400, 'not UTF-8');

# ---- DELETE to the trash
req($a, DELETE => '/Work/empty.txt')->status_is(204);
ok !$store->resolve(1, 'Work/empty.txt'), 'gone from the tree'; ok grep({ $_->{name} eq 'empty.txt' && defined $_->{deleted_at} } values %{ $store->{rows} }), 'but in the trash (deleted_at set)';
req($a, DELETE => '/Work/empty.txt')->status_is(404, 'twice: nothing there');
req($a, DELETE => '/')->status_is(403, 'the root stays');
req($a, MKCOL => '/Tmp')->status_is(201); $a->put_ok('/Tmp/x.txt' => 'x')->status_is(201);
req($a, DELETE => '/Tmp')->status_is(204, 'a folder goes to the trash whole'); ok !$store->resolve(1, 'Tmp/x.txt'), 'with what was in it';

# ---- COPY and MOVE
req($a, MKCOL => '/Archive')->status_is(201);
req($a, COPY => '/Work/report.txt', { Destination => 'http://webdav.example.com/Archive/report-copy.txt' })->status_is(201, 'COPY to a new name: 201');
is slurp($store->blob_path($store->resolve(1, 'Archive/report-copy.txt'))), 'Hello again, drive', 'a real copy of the bytes'; isnt $store->resolve(1, 'Archive/report-copy.txt')->{blob}, $row->{blob}, 'its own blob';
req($a, COPY => '/Work/report.txt', { Destination => '/Archive/report-copy.txt', Overwrite => 'F' })->status_is(412, 'Overwrite F onto something: 412');
req($a, COPY => '/Work/report.txt', { Destination => '/Archive/report-copy.txt' })->status_is(204, 'Overwrite T onto something: replaced, 204');
req($a, COPY => '/Work/report.txt', { Destination => '/Archive/report-copy.txt', Overwrite => 'X' })->status_is(400);
req($a, COPY => '/Work/report.txt', {})->status_is(400, 'no Destination');
req($a, COPY => '/Work/report.txt', { Destination => '/Nowhere/x.txt' })->status_is(409, 'the destination folder is missing');
req($a, COPY => '/Work/report.txt', { Destination => '/Work/report.txt' })->status_is(403, 'onto itself');
req($a, COPY => '/Work', { Destination => '/Work/Inside' })->status_is(403, 'a folder into itself');
req($a, COPY => '/Work', { Destination => '/Archive/WorkCopy' })->status_is(201, 'a folder, depth infinity'); ok $store->resolve(1, 'Archive/WorkCopy/report.txt'), 'with its files';
req($a, COPY => '/Work', { Destination => '/Archive/WorkShallow', Depth => 0 })->status_is(201, 'depth 0'); ok $store->resolve(1, 'Archive/WorkShallow') && !$store->resolve(1, 'Archive/WorkShallow/report.txt'), 'the folder alone';
req($a, COPY => '/Work', { Destination => '/Archive/X', Depth => 1 })->status_is(400, 'depth 1 is not for COPY');
req($a, COPY => '/nothing', { Destination => '/Archive/X' })->status_is(404);
req($a, COPY => '/Work/report.txt', { Destination => '/' })->status_is(403, 'the root as a destination');
req($a, MOVE => '/Archive/report-copy.txt', { Destination => '/Archive/renamed.txt' })->status_is(201, 'MOVE = rename');
ok $store->resolve(1, 'Archive/renamed.txt') && !$store->resolve(1, 'Archive/report-copy.txt');
req($a, MOVE => '/Archive/renamed.txt', { Destination => '/Work/moved.txt' })->status_is(201, 'MOVE to another folder with a new name');
ok $store->resolve(1, 'Work/moved.txt') && !$store->resolve(1, 'Archive/renamed.txt');
req($a, MOVE => '/Work/moved.txt', { Destination => '/Work/report.txt', Overwrite => 'F' })->status_is(412);
req($a, MOVE => '/Work/moved.txt', { Destination => '/Work/report.txt' })->status_is(204, 'over an existing file: 204');
ok !$store->resolve(1, 'Work/moved.txt'); is slurp($store->blob_path($store->resolve(1, 'Work/report.txt'))), 'Hello again, drive', 'the moved bytes are under the name now';
req($a, MOVE => '/Work/report.txt', { Destination => '/Work/REPORT.txt' })->status_is(204, 'a rename that only changes the case'); is $store->resolve(1, 'Work/report.txt')->{name}, 'REPORT.txt';
req($a, MOVE => '/Work/REPORT.txt', { Destination => '/Work/report.txt' })->status_is(204);
req($a, MOVE => '/Work', { Destination => '/Work/Sub' })->status_is(403, 'a folder into itself');
req($a, MOVE => '/Work', { Destination => '/Work' })->status_is(403, 'onto itself');
req($a, MOVE => '/', { Destination => '/Elsewhere' })->status_is(403, 'the root');
req($a, MOVE => '/Work/report.txt', { Destination => 'http://elsewhere.example.com/Work/r.txt' })->status_is(201, 'the host in the Destination does not matter: the credential fixes the account'); req($a, MOVE => '/Work/r.txt', { Destination => '/Work/report.txt' })->status_is(201);
req($a, MOVE => '/Archive/WorkCopy', { Destination => '/Work/Older' })->status_is(201, 'a folder moves whole'); ok $store->resolve(1, 'Work/Older/report.txt');

# ---- LOCK and UNLOCK
my $LOCKINFO = '<?xml version="1.0" encoding="utf-8"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner><D:href>http://example.com/~ann</D:href></D:owner></D:lockinfo>';
req($a, LOCK => '/Work/report.txt', { Timeout => 'Second-300', Depth => 0 }, $LOCKINFO)->status_is(200)->header_like('Lock-Token' => qr/^<opaquelocktoken:[0-9a-f-]{36}>$/)->content_type_is('application/xml; charset=utf-8');
my ($token) = $a->tx->res->headers->header('Lock-Token') =~ /^<(.+)>$/;
like $a->tx->res->body, qr{<D:lockdiscovery><D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth><D:owner><D:href>http://example\.com/~ann</D:href></D:owner><D:timeout>Second-(?:29\d|300)</D:timeout><D:locktoken><D:href>\Q$token\E</D:href></D:locktoken><D:lockroot><D:href>/Work/report\.txt</D:href></D:lockroot></D:activelock></D:lockdiscovery>}, 'the lockdiscovery body';
req($a, PROPFIND => '/Work/report.txt', { Depth => 0 })->status_is(207); like prop($a, '/Work/report.txt', 'lockdiscovery'), qr/\Q$token\E/, 'PROPFIND shows the lock';
req($a, LOCK => '/Work/report.txt', {}, $LOCKINFO)->status_is(423, 'locked already: 423, even for the same account without the token');
req($a, LOCK => '/Work/report.txt', { If => "(<$token>)" }, $LOCKINFO)->status_is(423, 'a second lock with the token is still a second lock');
$a->put_ok('/Work/report.txt' => 'no token')->status_is(423, 'a PUT without the token: 423'); is slurp($store->blob_path($store->resolve(1, 'Work/report.txt'))), 'Hello again, drive', 'nothing written';
$a->put_ok('/Work/report.txt' => { If => "(<$token>)" } => 'with token')->status_is(204, 'with the token: written'); is slurp($store->blob_path($store->resolve(1, 'Work/report.txt'))), 'with token';
$a->put_ok('/Work/report.txt' => { If => "<http://webdav.example.com/Work/report.txt> (<$token>)" } => 'tagged')->status_is(204, 'the tagged form');
$a->put_ok('/Work/report.txt' => { If => "(<opaquelocktoken:00000000-0000-4000-0000-000000000000>)" } => 'wrong')->status_is(412, 'a token that is no lock here: the If header fails, 412');
$a->put_ok('/Work/report.txt' => { If => "(Not <opaquelocktoken:00000000-0000-4000-0000-000000000000>)" } => 'not')->status_is(423, 'Not a wrong token holds, but the lock token was not submitted: 423');
$a->put_ok('/Work/report.txt' => { If => "(Not <opaquelocktoken:00000000-0000-4000-0000-000000000000>) (<$token>)" } => 'either')->status_is(204, 'two lists: one holds and carries the token');
$a->put_ok('/Work/report.txt' => { If => "(<$token> [\"nope\"])" } => 'etag')->status_is(412, 'an etag that differs fails the list');
my $etag_now = Hearth::WebDAV::App::etag_of($store->resolve(1, 'Work/report.txt'));
$a->put_ok('/Work/report.txt' => { If => "(<$token> [$etag_now])" } => 'etag ok')->status_is(204, 'the right etag with the token');
$etag_now = Hearth::WebDAV::App::etag_of($store->resolve(1, 'Work/report.txt'));
$a->put_ok('/Work/report.txt' => { If => "([$etag_now])" } => 'etag only')->status_is(423, 'the etag alone holds but submits no token');
req($a, DELETE => '/Work/report.txt')->status_is(423, 'DELETE without the token');
req($a, MOVE => '/Work/report.txt', { Destination => '/Work/r2.txt' })->status_is(423, 'MOVE without the token');
req($a, COPY => '/Work/Older/report.txt', { Destination => '/Work/report.txt' })->status_is(423, 'COPY onto a locked destination without the token');
req($a, COPY => '/Work/report.txt', { Destination => '/Work/r3.txt' })->status_is(201, 'COPY from a locked source is a read: fine');
req($a, PROPPATCH => '/Work/report.txt', {}, '<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><D:displayname>x</D:displayname></D:prop></D:set></D:propertyupdate>')->status_is(423, 'PROPPATCH without the token');
req($a, MOVE => '/Work/report.txt', { Destination => '/Work/r2.txt', If => "(<$token>)" })->status_is(201, 'MOVE with the token');
req($a, UNLOCK => '/Work/r2.txt', { 'Lock-Token' => "<$token>" })->status_is(204, 'the lock followed the move; UNLOCK with the token');
req($a, UNLOCK => '/Work/r2.txt', { 'Lock-Token' => "<$token>" })->status_is(409, 'unlocking twice: 409');
req($a, UNLOCK => '/Work/r2.txt', {})->status_is(400, 'no Lock-Token header');
req($a, UNLOCK => '/nothing', { 'Lock-Token' => "<$token>" })->status_is(404);
$a->put_ok('/Work/r2.txt' => 'free')->status_is(204, 'unlocked: a plain PUT works');
req($a, MOVE => '/Work/r2.txt', { Destination => '/Work/report.txt' })->status_is(201);
# shared locks, bad bodies, timeouts
req($a, LOCK => '/Work/report.txt', {}, $LOCKINFO =~ s/exclusive/shared/r)->status_is(403, 'a shared lock is not given');
req($a, LOCK => '/Work/report.txt', {}, '<nope/>')->status_is(400); req($a, LOCK => '/Work/report.txt', {}, 'junk')->status_is(400);
req($a, LOCK => '/Work/report.txt', { Depth => 1 }, $LOCKINFO)->status_is(400, 'Depth 1 is not for LOCK');
req($a, LOCK => '/Work/report.txt', { Timeout => 'Infinite, Second-4100000000' }, $LOCKINFO)->status_is(200)->content_like(qr{<D:timeout>Second-(?:359\d|3600)</D:timeout>}, 'Infinite is capped at an hour');
($token) = $a->tx->res->headers->header('Lock-Token') =~ /^<(.+)>$/;
req($a, LOCK => '/Work/report.txt', { Timeout => 'Second-120', If => "(<$token>)" })->status_is(200)->content_like(qr{<D:timeout>Second-1(?:1\d|20)</D:timeout>})->content_like(qr/\Q$token\E/, 'a LOCK without a body and the token in If refreshes it');
req($a, LOCK => '/Work/report.txt', { If => '(<opaquelocktoken:00000000-0000-4000-0000-000000000000>)' })->status_is(412, 'a refresh of a lock that is not there');
req($a, LOCK => '/Work/report.txt', {})->status_is(400, 'a refresh without a token');
req($a, UNLOCK => '/Work/report.txt', { 'Lock-Token' => "<$token>" })->status_is(204);
req($a, LOCK => '/Work/report.txt', {}, $LOCKINFO)->status_is(200, 'the default timeout')->content_like(qr{<D:timeout>Second-(?:59\d|600)</D:timeout>});
($token) = $a->tx->res->headers->header('Lock-Token') =~ /^<(.+)>$/;
# expiry: the store's clock moves on
$store->{now} = time + 700; $a->put_ok('/Work/report.txt' => 'after expiry')->status_is(204, 'an expired lock no longer blocks'); $store->{now} = undef;
# a lock on a folder, depth infinity, is inherited by everything under it
req($a, LOCK => '/Work/Older', { Depth => 'infinity' }, $LOCKINFO)->status_is(200);
my ($ftoken) = $a->tx->res->headers->header('Lock-Token') =~ /^<(.+)>$/;
$a->put_ok('/Work/Older/report.txt' => 'x')->status_is(423, 'a file under a locked folder');
$a->put_ok('/Work/Older/new.txt' => 'x')->status_is(423, 'a new file in a locked folder');
req($a, MKCOL => '/Work/Older/Sub')->status_is(423, 'a folder in a locked folder');
req($a, DELETE => '/Work/Older/report.txt')->status_is(423);
req($a, MOVE => '/Work/report.txt', { Destination => '/Work/Older/r.txt' })->status_is(423, 'moving into a locked folder');
req($a, DELETE => '/Work')->status_is(423, 'deleting the folder above a locked one');
req($a, LOCK => '/Work/Older/report.txt', {}, $LOCKINFO)->status_is(423, 'a lock under an infinity lock');
req($a, LOCK => '/Work', { Depth => 'infinity' }, $LOCKINFO)->status_is(423, 'an infinity lock over a locked one');
req($a, LOCK => '/Work', { Depth => 0 }, $LOCKINFO)->status_is(200, 'a depth-0 lock on the folder above is fine'); my ($wtoken) = $a->tx->res->headers->header('Lock-Token') =~ /^<(.+)>$/;
req($a, PROPFIND => '/Work/Older/report.txt', { Depth => 0 })->status_is(207); like $a->tx->res->body, qr{<D:lockdiscovery><D:activelock>.*<D:depth>infinity</D:depth>.*\Q$ftoken\E.*<D:lockroot><D:href>/Work/Older/</D:href></D:lockroot></D:activelock></D:lockdiscovery>}, 'the inherited lock shows on a file under the folder, with the folder as its root';
$a->put_ok('/Work/Older/new.txt' => { If => "(<$ftoken>)" } => 'x')->status_is(201, 'with the folder\'s token');
req($a, UNLOCK => '/Work/Older/report.txt', { 'Lock-Token' => "<$ftoken>" })->status_is(204, 'UNLOCK through a child of the locked folder');
req($a, UNLOCK => '/Work', { 'Lock-Token' => "<$wtoken>" })->status_is(204);
# a LOCK on a missing name makes an empty file (Windows)
req($a, LOCK => '/Work/fresh.docx', {}, $LOCKINFO)->status_is(201, 'a lock on a name that is not there: 201, an empty file')->header_like('Lock-Token' => qr/^<opaquelocktoken:/);
($token) = $a->tx->res->headers->header('Lock-Token') =~ /^<(.+)>$/;
my $fresh = $store->resolve(1, 'Work/fresh.docx'); ok $fresh && !$fresh->{is_dir} && $fresh->{size} == 0, 'an empty file row with a blob'; ok -f $store->blob_path($fresh) && -s $store->blob_path($fresh) == 0, 'and an empty blob';
$a->put_ok('/Work/fresh.docx' => { If => "(<$token>)" } => 'the document')->status_is(204, 'then the PUT, as Windows does');
req($a, UNLOCK => '/Work/fresh.docx', { 'Lock-Token' => "<$token>" })->status_is(204);
req($a, LOCK => '/Nowhere/fresh.docx', {}, $LOCKINFO)->status_is(409, 'a missing parent');

# ---- PROPPATCH: accepted, nothing stored
req($a, PROPPATCH => '/Work/report.txt', {}, '<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:x"><D:set><D:prop><Z:Win32LastModifiedTime>x</Z:Win32LastModifiedTime><D:displayname>other</D:displayname></D:prop></D:set><D:remove><D:prop><Z:Win32FileAttributes/></D:prop></D:remove></D:propertyupdate>')->status_is(207);
$xp = XML::LibXML::XPathContext->new(xml_of($a)); $xp->registerNs(D => 'DAV:'); $xp->registerNs(Z => 'urn:x');
ok $xp->findnodes('//D:propstat[contains(D:status,"200")]/D:prop/Z:Win32LastModifiedTime')->size == 1 && $xp->findnodes('//D:propstat[contains(D:status,"200")]/D:prop/D:displayname')->size == 1 && $xp->findnodes('//D:propstat[contains(D:status,"200")]/D:prop/Z:Win32FileAttributes')->size == 1, 'every property accepted';
is $store->resolve(1, 'Work/report.txt')->{name}, 'report.txt', 'nothing stored';
req($a, PROPPATCH => '/Work/report.txt', {}, 'junk')->status_is(400); req($a, PROPPATCH => '/Work/report.txt', {}, '<D:propertyupdate xmlns:D="DAV:"/>')->status_is(400); req($a, PROPPATCH => '/nothing', {}, '<D:propertyupdate xmlns:D="DAV:"/>')->status_is(404);

# ---- the content type from the row: both halves, a whole one, the type half alone (the name decides then), nothing known
is Hearth::WebDAV::App::content_type_of({ name => 'a.txt', mime_type => 'text', mime_subtype => 'plain' }), 'text/plain', 'type and subtype joined';
is Hearth::WebDAV::App::content_type_of({ name => 'a.bin', mime_type => 'image/png' }), 'image/png', 'a whole type stays';
is Hearth::WebDAV::App::content_type_of({ name => 'notes.txt', mime_type => 'text' }), 'text/plain', 'the type half alone: the name says the rest';
is Hearth::WebDAV::App::content_type_of({ name => 'photo.JPG', mime_type => undef }), 'image/jpeg', 'nothing on the row: the name';
is Hearth::WebDAV::App::content_type_of({ name => 'blob.xyz123' }), 'application/octet-stream', 'an unknown name: octet-stream';

# ---- the quota: 507 before the body is kept
{
    my $q = fresh(as => $ann, drive => { quota => '1M' });
    $q->put_ok('/Work/fits.bin' => ('y' x 1000))->status_is(201, 'fits');
    $store->set_quota(1, 0.0001);    # ~105 bytes
    $q->put_ok('/Work/toobig.bin' => ('y' x 500))->status_is(507)->content_like(qr/^Insufficient Storage/, 'over the quota: 507'); ok !$store->resolve(1, 'Work/toobig.bin'), 'nothing kept'; ok !glob("$d/root/1/tmp/*"), 'nothing in tmp/';
    $q->put_ok('/Work/fits.bin' => ('y' x 1000))->status_is(507, 'replacing with more than fits');
    req($q, COPY => '/Work/fits.bin', { Destination => '/Work/fits-copy.bin' })->status_is(507, 'COPY: weighed against the quota first'); ok !$store->resolve(1, 'Work/fits-copy.bin'), 'nothing copied';
    $store->set_quota(1, undef);
    $q->put_ok('/Work/fits.bin' => ('y' x 10))->status_is(204, 'back to the default quota (1M here): fits');
    req($q, PROPFIND => '/', { Depth => 0 })->status_is(207); ok prop($q, '/', 'quota-available-bytes') > 0 && prop($q, '/', 'quota-used-bytes') > 0, 'with a quota: used and available';
    req($q, DELETE => '/Work/fits.bin')->status_is(204);
}

# ---- tokens: a personal token as the password, a read token read-only, a bearer
my $tok = fresh(as => basic('ann@example.com', 'w' x 48));
@login_asked = (); @{ $ids->{asked} } = ();
req($tok, PROPFIND => '/', { Depth => 0 })->status_is(207, 'a sign-in token as the password'); is scalar @login_asked, 0, 'the login service was not asked'; is_deeply $ids->{asked}, [ 'w' x 48 ], 'the token resolver was';
$tok->put_ok('/Work/by-token.txt' => 'x')->status_is(201, 'a write token writes');
my $ro = fresh(as => basic('whoever', 'r' x 48));
req($ro, PROPFIND => '/Work/', { Depth => 1 })->status_is(207, 'a read token reads (the user name does not matter)'); $ro->get_ok('/Work/by-token.txt')->status_is(200);
$ro->put_ok('/Work/by-token.txt' => 'y')->status_is(403)->content_like(qr/^this token may only read/, 'a read token: writes are 403');
req($ro, DELETE => '/Work/by-token.txt')->status_is(403); req($ro, MKCOL => '/X')->status_is(403); req($ro, LOCK => '/Work/by-token.txt', {}, $LOCKINFO)->status_is(403); req($ro, PROPPATCH => '/Work/by-token.txt', {}, '<x/>')->status_is(403);
my $bearer = fresh(as => 'Bearer ' . ('b' x 48));
req($bearer, PROPFIND => '/', { Depth => 1 })->status_is(207, 'a bearer token too'); is_deeply hrefs($bearer), ['/'], 'bob\'s own, empty drive: the accounts never meet';
$bearer->get_ok('/Work/by-token.txt')->status_is(404, 'ann\'s files are not bob\'s');
req(fresh(as => basic('ann@example.com', 'x' x 48)), PROPFIND => '/', { Depth => 0 })->status_is(401, 'a token-shaped password that is no token, and no password either');

# ---- the /dav prefix (drive.<bd>/dav/ proxied here): every href carries it, Destination and If too
my $p = fresh(as => $ann, prefix => '/dav');
req($p, PROPFIND => '/dav/Work/', { Depth => 1 })->status_is(207); ok grep({ $_ eq '/dav/Work/report.txt' } @{ hrefs($p) }) && grep({ $_ eq '/dav/Work/' } @{ hrefs($p) }), 'hrefs under /dav' or diag explain hrefs($p);
req($p, COPY => '/dav/Work/report.txt', { Destination => 'https://drive.example.com/dav/Work/report-dav.txt' })->status_is(201, 'a Destination under the prefix'); ok $store->resolve(1, 'Work/report-dav.txt');
req($p, COPY => '/dav/Work/report.txt', { Destination => '/Work/report-x.txt' })->status_is(403, 'a Destination outside the share');
req($p, LOCK => '/dav/Work/report-dav.txt', {}, $LOCKINFO)->status_is(200)->content_like(qr{<D:lockroot><D:href>/dav/Work/report-dav\.txt</D:href></D:lockroot>}); my ($ptoken) = $p->tx->res->headers->header('Lock-Token') =~ /^<(.+)>$/;
$p->put_ok('/dav/Work/report-dav.txt' => { If => "<https://drive.example.com/dav/Work/report-dav.txt> (<$ptoken>)" } => 'x')->status_is(204, 'a tagged If under the prefix');
req($p, UNLOCK => '/dav/Work/report-dav.txt', { 'Lock-Token' => "<$ptoken>" })->status_is(204);
req($a, MKCOL => '/dav')->status_is(201, 'a folder named dav on the webdav site is just a folder'); req($a, PROPFIND => '/dav/', { Depth => 0 })->status_is(207); is_deeply hrefs($a), ['/dav/'];
req($p, PROPFIND => '/dav/dav/', { Depth => 0 })->status_is(207); is_deeply hrefs($p), ['/dav/dav/'], 'and through the prefix it is /dav/dav/';
req(fresh(as => $ann, prefix => '/evil'), PROPFIND => '/', { Depth => 0 })->status_is(207); is_deeply hrefs($p), ['/dav/dav/'], 'a prefix nginx would never set is ignored';

# ---- maintenance (hearth drive maintenance on): 503 with the store's words, every method
$store->set_maintenance(1);
{
    my $mt = fresh(as => $ann);
    req($mt, PROPFIND => '/', { Depth => 0 })->status_is(503)->header_is('Retry-After' => 120)->content_like(qr/^Drive is being upgraded, back in a few minutes/);
    $mt->put_ok('/Work/during.txt' => 'x')->status_is(503)->header_is('Retry-After' => 120, 'a PUT too, its body drained'); ok !$store->resolve(1, 'Work/during.txt'), 'nothing written';
    $store->set_maintenance(0); $mt->app->{maintenance} = undef;
    req($mt, PROPFIND => '/', { Depth => 0 })->status_is(207, 'off again: answers');
}

# ---- the old layout: 503 until the conversion
$store->set_layout(2, 'tree');
my $bob = fresh(as => basic('bob@example.com', 'bobpw'));
req($bob, PROPFIND => '/', { Depth => 0 })->status_is(503)->header_is('Retry-After' => 600)->content_like(qr/^this account's files have not been converted yet/);
$bob->put_ok('/x.txt' => 'x')->status_is(503, 'a PUT too, after its body'); $bob->get_ok('/healthz')->status_is(200)->json_is('/unconverted' => 1, 'the health check counts it');
$store->set_layout(2, 'blobs-v1'); $bob->app->{layouts} = {}; $bob->app->{unconverted} = undef;
req($bob, PROPFIND => '/', { Depth => 0 })->status_is(207, 'converted: answers');

# ---- a PUT whose connection ends before the body: the blob is abandoned (the body event and the finish event, by hand)
{
    my $n_tmp = () = glob("$d/root/1/tmp/*");
    my $t2 = fresh(as => $ann);
    my $tx = $t2->ua->build_tx(PUT => '/Work/lost.txt' => { 'Content-Length' => 100 } => 'only part');
    $tx->req->headers->authorization($ann);
    $t2->app->put_begin($tx);
    my $put = $tx->req->env->{hearth_put};
    ok $put->{row} && $put->{tmp} && -f $put->{tmp}, 'the headers came: a row with a blob, its tmp file open' or diag explain $put;
    is $put->{len}, 100, 'the Content-Length remembered'; ok $store->resolve(1, 'Work/lost.txt'), 'the row is there while the body comes';
    is ref($tx->req->content->asset), 'Hearth::WebDAV::BlobAsset', 'the body streams into the blob\'s writer'; is $tx->req->content->asset->writer->path, $put->{tmp}, 'at the tmp path';
    $tx->emit('finish');
    ok !$store->resolve(1, 'Work/lost.txt'), 'the connection ended before the body: no row'; ok !-f $put->{tmp}, 'the tmp file is gone'; is scalar(() = glob("$d/root/1/tmp/*")), $n_tmp, 'nothing left in tmp/';
    # a refused PUT drains its body into a sink
    my $tx2 = $t2->ua->build_tx(PUT => '/Nowhere/x.txt' => {} => 'body');
    $tx2->req->headers->authorization($ann);
    $t2->app->put_begin($tx2);
    is ref($tx2->req->content->asset), 'Hearth::WebDAV::Sink', 'refused before the body: a sink'; is $tx2->req->env->{hearth_put}{error}[0], 409;
    $tx2->req->content->asset->add_chunk('x' x 10); is $tx2->req->content->asset->size, 10, 'the sink counts and keeps nothing';
}

# ---- encryption at rest (features.drive.encrypt): PUT encrypts as the body arrives, GET decrypts as it streams, ranges by the chunks
{
    require Hearth::Drive::Crypt;
    my $before = fresh(as => $ann);
    $before->put_ok('/Work/before.txt' => 'written plain')->status_is(201);
    $store->encrypt(1);
    my $e = fresh(as => $ann);
    my $plain = join '', map { chr(($_ * 17 + 5) % 256) } 0 .. 204799;
    $e->put_ok('/Work/enc.bin' => { 'Content-Length' => length $plain } => $plain)->status_is(201);
    my $row = $store->resolve(1, 'Work/enc.bin');
    is $row->{size}, 204800, 'the row: the plaintext size (not the bytes on the disk)';
    my $disk = do { open my $fh, '<:raw', $store->blob_path($row) or die; local $/; <$fh> };
    is substr($disk, 0, 11), 'HEARTHBLOB1', 'the blob begins with the header'; is length $disk, Hearth::Drive::Crypt::stored_size(204800), 'header + chunks + tags';
    ok index($disk, substr($plain, 9000, 100)) < 0, 'and holds no plaintext';
    $e->get_ok('/Work/enc.bin')->status_is(200)->header_is('Content-Length' => 204800)->header_is('X-Accel-Redirect' => undef, 'an encrypted blob: no X-Accel-Redirect (nginx cannot decrypt)')
      ->header_is('ETag' => Hearth::WebDAV::App::etag_of($row), 'the ETag PROPFIND gives'); is $e->tx->res->body, $plain, 'GET: the plaintext, streamed by the daemon';
    $e->get_ok('/Work/enc.bin' => { Range => 'bytes=70000-140000' })->status_is(206)->header_is('Content-Range' => 'bytes 70000-140000/204800'); is $e->tx->res->body, substr($plain, 70000, 70001), 'a Range across chunk boundaries';
    $e->get_ok('/Work/enc.bin' => { Range => 'bytes=131072-131072' })->status_is(206); is $e->tx->res->body, substr($plain, 131072, 1), 'one byte on a boundary';
    $e->head_ok('/Work/enc.bin')->status_is(200)->header_is('Content-Length' => 204800)->content_is('', 'HEAD: the length, no body');
    $e->request_ok($e->ua->build_tx(PROPFIND => '/Work/enc.bin' => { Depth => 0 }))->status_is(207)->content_like(qr{<D:getcontentlength>204800</D:getcontentlength>}, 'PROPFIND: the plaintext size');
    my $b = $store->resolve(1, 'Work/before.txt'); ok !$store->blob_encrypted($b), 'a file written before the switch stays plain';
    $e->get_ok('/Work/before.txt')->status_is(200)->header_like('X-Accel-Redirect' => qr{^/_hearth/blob/}, 'and is still handed to nginx');
    fresh(as => $ann, accel => 0)->get_ok('/Work/before.txt')->status_is(200)->content_is('written plain', 'or served plain without nginx');
    $e->request_ok($e->ua->build_tx(COPY => '/Work/enc.bin' => { Destination => 'https://webdav.example.com/Work/enc-copy.bin' }))->status_is(201);
    my $cp = $store->resolve(1, 'Work/enc-copy.bin'); ok $store->blob_encrypted($cp), 'COPY: encrypted under the copy\'s own key'; $e->get_ok('/Work/enc-copy.bin')->status_is(200); is $e->tx->res->body, $plain, 'and reads back';
    $e->request_ok($e->ua->build_tx(MOVE => '/Work/enc-copy.bin' => { Destination => 'https://webdav.example.com/moved.bin' }))->status_is(201); $e->get_ok('/moved.bin')->status_is(200); is length $e->tx->res->body, 204800, 'MOVE: the same blob, read at its new name';
    $e->put_ok('/Work/enc.bin' => 'short now')->status_is(204); $e->get_ok('/Work/enc.bin')->status_is(200)->content_is('short now', 'a PUT over it: replaced, encrypted');
    ok $store->blob_encrypted($store->resolve(1, 'Work/enc.bin'));
    $e->put_ok('/Work/empty.bin' => '')->status_is(201); $e->get_ok('/Work/empty.bin')->status_is(200)->header_is('Content-Length' => 0)->content_is('', 'an empty file');
    # a damaged blob: 500 naming the blob
    my $r2 = $store->resolve(1, 'Work/enc.bin');
    { open my $fh, '+<:raw', $store->blob_path($r2) or die; seek $fh, 25, 0; print {$fh} "\x00\x00"; close $fh }
    $e->get_ok('/Work/enc.bin')->status_is(500)->content_like(qr/the file \Q$r2->{blob}\E cannot be read: chunk 0 fails its check/, 'a damaged blob: 500 that names it');
    { no warnings 'redefine'; local *FakeDriveStore::blob_writer = sub { die "the drive key /etc/hearth/secrets/drive.key cannot be read (No such file or directory): encrypted files cannot be read or written until it is back\n" };
      $e->put_ok('/Work/keyless.txt' => 'x')->status_is(500)->content_like(qr/the drive key .* cannot be read/, 'no drive key: the PUT is a 500 that says so (never a dropped connection)');
      ok !$store->resolve(1, 'Work/keyless.txt'), 'and leaves no row' }
    $store->destroy($_) for grep { $_ } map { $store->resolve(1, $_) } 'Work/enc.bin', 'Work/empty.bin', 'moved.bin', 'Work/before.txt';
    $store->encrypt(0);
}

# ---- the feature module: the site, the drive's /dav/, the checks, bad-ips
$ENV{HEARTH_SYSTEMD_DIR} = "$d/systemd"; make_path("$d/systemd");
mkdir "$d/secrets"; chmod 0700, "$d/secrets"; spew_atomic("$d/secrets/db.password", "pw\n", 0600); $ENV{HEARTH_SECRETS_DIR} = "$d/secrets";
require Hearth::Config; require Hearth::CLI; require Hearth::Drive; require Hearth::BadIPs;
spew_atomic("$d/hearth.conf", "base_domain: example.com\ndatabase: { host: 127.0.0.1 }\nfeatures: { drive: { enabled: true, max_file_mb: 300 }, webdav: { enabled: true }, web: { enabled: true }, login: { enabled: true }, identity: { enabled: true } }\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my (@cmds, %health);
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; push @cmds, join ' ', @cmd; return (0, '', '') };
my $http = sub ($url) { return $health{res} // { success => 0, status => 599, reason => 'Internal Exception', content => 'Connection refused' } };
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
sub mod (%o) { my $m = Hearth::WebDAV->new(cli => $cli, name => 'webdav', config => $cfg, fcfg => { enabled => 1, %{ $o{fcfg} // {} } }, runner => $runner, http => $http); $m->{wait_tries} = 1; return $m }
my $m = mod();
is $m->unit, 'hearth-webdav.service'; is $m->service_user, 'hearth-drive', 'runs as the drive\'s user (it reads and writes the blobs)'; is_deeply [ $m->service_groups ], ['www-data', 'hearth-drive'], 'www-data (nginx) and hearth-drive (the drive key)'; is $m->default_port, 8088; is $m->listen, 'http://127.0.0.1:8088';
is ref($m->config_view->{drive_settings}), 'HASH', 'its configuration view carries the drive block (a change to features.drive.encrypt restarts it at apply)';
is $m->root, "$d/root", 'the drive\'s root'; is $m->max_file_mb, 300, 'the drive\'s max_file_mb';
is_deeply [ map { $_->{name} } $m->verbs ], [qw(status url)], 'the daemon verbs';
my ($site) = $m->http_sites;
is $site->{name}, 'webdav'; is $site->{host}, 'webdav'; ok !$site->{auth}, 'no auth_request: the daemon checks Basic itself'; is $site->{proxy}, 'http://127.0.0.1:8088'; is $site->{metrics}, 'http://127.0.0.1:8088';
is_deeply $site->{limit}, { zone => 'hearth_webdav', rate => '50r/s', burst => 200 }, 'a request limit per client (a PROPFIND storm), no sign-in path to single out';
like $site->{extra}, qr/client_max_body_size 300m;\n\s+proxy_request_buffering off;/, 'big files, streamed';
like $site->{extra}, qr{location \^~ /_hearth/blob/ \{\n\s+internal;\n\s+alias \Q$d\E/root/;\n\s+etag off;\n(?:\s+add_header [^\n]+\n)*\s+add_header ETag \$upstream_http_etag;}, 'the internal blob location over the root, the daemon\'s ETag kept';
is $site->{extra}, "    client_max_body_size 300m;\n    proxy_request_buffering off;\n" . Hearth::Drive::Store::blob_location("$d/root"), 'the block is Hearth::Drive::Store\'s: the one the drive site renders too';
is_deeply [ $m->firewall_ports ], [], 'loopback only'; is_deeply [ $m->data ], [], 'nothing of its own to forget: the files are the drive\'s';
is_deeply $m->check->{problems}, [], 'no problems with drive and web on' or diag explain $m->check;
{
    spew_atomic("$d/hearth.conf", "base_domain: example.com\ndatabase: { host: 127.0.0.1 }\nfeatures: { webdav: { enabled: true }, web: { enabled: true } }\n");
    my $c2 = Hearth::Config->new(conf_path => "$d/hearth.conf"); my $cli2 = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $c2 }, 'Hearth::CLI';
    my $m2 = Hearth::WebDAV->new(cli => $cli2, name => 'webdav', config => $c2, fcfg => { enabled => 1 }, runner => $runner, http => $http); $m2->{wait_tries} = 1;
    like join("\n", @{ $m2->check->{problems} }), qr/^webdav needs the drive feature on this node \(sudo hearth enable drive\)$/m, 'without drive: a problem';
    spew_atomic("$d/hearth.conf", "base_domain: example.com\ndatabase: { host: 127.0.0.1 }\nfeatures: { drive: { enabled: true }, webdav: { enabled: true }, web: { enabled: true } }\n");
    my $c3 = Hearth::Config->new(conf_path => "$d/hearth.conf"); my $cli3 = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $c3 }, 'Hearth::CLI';
    my $m3 = Hearth::WebDAV->new(cli => $cli3, name => 'webdav', config => $c3, fcfg => { enabled => 1 }, runner => $runner, http => $http); $m3->{wait_tries} = 1;
    # health with unconverted accounts: a note, and status says so
    $health{res} = { success => 1, status => 200, reason => 'OK', content => qq({"ok":true,"hearthd":"$Hearth::VERSION","db":"ok","root":"ok","unconverted":2}) };
    like join("\n", @{ $m3->check->{notes} }), qr/2 accounts still in the old file layout: WebDAV answers 503 for them until sudo hearth drive convert runs/, 'unconverted accounts: a note';
    like $m3->status_text, qr/^answering on 127\.0\.0\.1:8088; 2 accounts not converted$/, 'and the status line';
    $health{res} = undef;
}
# prepare: the drop-in for a root that is not the default (the unit may write under it), removed when it is
my @ch = $m->prepare;
like "@ch", qr/wrote \Q$d\E\/systemd\/hearth-webdav\.service\.d\/hearth-root\.conf/, 'a drop-in: the root is not the default here'; like slurp("$d/systemd/hearth-webdav.service.d/hearth-root.conf"), qr/^\[Service\]\nReadWritePaths=\Q$d\E\/root$/m; like "@cmds", qr/systemctl daemon-reload/;
@ch = $m->prepare; unlike "@ch", qr/wrote/, 'second prepare: nothing to write';
{ local $ENV{HEARTH_DRIVE_ROOT}; my @c = mod()->prepare; like "@c", qr/removed \Q$d\E\/systemd\/hearth-webdav\.service\.d\/hearth-root\.conf/, 'the default root again: the drop-in goes' }
@ch = mod()->prepare; @ch = $m->forget; like "@ch", qr/removed .*hearth-root\.conf/, 'forget removes the drop-in';
# the drive site: /dav/ proxied to the daemon when webdav is enabled on the node; a 503 with the words when it is not
my $drive = Hearth::Drive->new(cli => $cli, name => 'drive', config => $cfg, fcfg => { enabled => 1, max_file_mb => 300 }, runner => $runner, http => $http);
my ($dsite) = $drive->http_sites;
like $dsite->{extra}, qr{location /dav/ \{\n\s+auth_request off;\n\s+proxy_pass http://127\.0\.0\.1:8088;\n\s+proxy_http_version 1\.1;\n\s+proxy_request_buffering off;\n(?:\s+proxy_set_header [^\n]+\n)+\s+proxy_set_header X-Hearth-Prefix /dav;\n\s+\}}, 'the drive site\'s /dav/ goes to the webdav daemon with the prefix header, no auth_request (the daemon checks Basic)';
like $dsite->{extra}, qr{location = /dav \{\n\s+return 301 /dav/;\n\s+\}}, 'and /dav without the slash is sent to /dav/';
like $dsite->{extra}, qr{location \^~ /_hearth/blob/ \{\n\s+internal;\n\s+alias \Q$d\E/root/;}, 'with the internal blob location';
is scalar(() = $dsite->{extra} =~ /^\s+internal;$/mg), 1, 'exactly one internal location on the drive site (the page\'s downloads and the webdav daemon\'s share it)';
unlike $dsite->{extra}, qr/dav_methods|dav_ext_methods|drive_auth|_blob\//, 'nginx\'s dav module and the old blob locations are out of the site';
like $dsite->{extra}, qr{location /s/ \{}, 'the public links stay';
{
    spew_atomic("$d/hearth.conf", "base_domain: example.com\ndatabase: { host: 127.0.0.1 }\nfeatures: { drive: { enabled: true }, webdav: { enabled: true, listen: 'http://127.0.0.1:9999' }, web: { enabled: true } }\n");
    my $c5 = Hearth::Config->new(conf_path => "$d/hearth.conf"); my $cli5 = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $c5 }, 'Hearth::CLI';
    my ($s5) = Hearth::Drive->new(cli => $cli5, name => 'drive', config => $c5, fcfg => { enabled => 1 }, runner => $runner, http => $http)->http_sites;
    like $s5->{extra}, qr{proxy_pass http://127\.0\.0\.1:9999;}, 'the webdav daemon\'s own listen is followed';
    spew_atomic("$d/hearth.conf", "base_domain: example.com\ndatabase: { host: 127.0.0.1 }\nfeatures: { drive: { enabled: true }, web: { enabled: true } }\n");
    my $c6 = Hearth::Config->new(conf_path => "$d/hearth.conf"); my $cli6 = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $c6 }, 'Hearth::CLI';
    my ($s6) = Hearth::Drive->new(cli => $cli6, name => 'drive', config => $c6, fcfg => { enabled => 1 }, runner => $runner, http => $http)->http_sites;
    like $s6->{extra}, qr{location /dav \{\n\s+auth_request off;\n\s+default_type text/plain;\n\s+return 503 "WebDAV is served by the webdav feature: sudo hearth enable webdav\\n";\n\s+\}}, 'without the webdav feature: /dav answers 503 with the words (nginx\'s module is history)';
    unlike $s6->{extra}, qr/dav_methods|X-Hearth-Prefix/;
}
# the whole site renders through the web feature's renderer (nginx syntax is checked on the node; here that the pieces land)
{
    require Hearth::Web;
    my $conf = Hearth::Web->new(cli => $cli, name => 'web', config => $cfg, fcfg => { enabled => 1 })->render({ name => 'webdav', hosts => ['webdav.example.com'], kind => 'proxy', proxy => $site->{proxy}, auth => 0, extra => $site->{extra}, limit => $site->{limit} });
    like $conf, qr/limit_req zone=hearth_webdav burst=200 nodelay;/, 'the limit on the site'; like $conf, qr{location \^~ /_hearth/blob/ \{}, 'the blob location'; like $conf, qr{location / \{\n\s+proxy_pass http://127\.0\.0\.1:8088;}, 'the pass';
}
# bad-ips: the journal line has a rule, 20 in 10 minutes
{
    spew_atomic("$d/hearth.conf", "base_domain: example.com\ndatabase: { host: 127.0.0.1 }\nfeatures: { drive: { enabled: true }, webdav: { enabled: true }, web: { enabled: true } }\n");
    my $line = Hearth::BadIPs::daemon_match('webdav');
    ok '[Thu Dec 25 05:10:00 2026] [12345] [warn] webdav sign-in failed for ann@example.com from 203.0.113.9' =~ /$line/ && $+{ip} eq '203.0.113.9', 'the journal line matches the rule, the client address captured';
    ok 'webdav sign-in failed for ann@example.com from 203.0.113.9' =~ /$line/, 'the bare message too (journalctl shows it so)';
    ok '[warn] webdav sign-in failed for evil from 1.2.3.4 from 203.0.113.9' !~ /$line/ || $+{ip} eq '203.0.113.9', 'what was typed cannot plant an address: the last word is the client';
    ok 'sign-in failed for ann@example.com from 203.0.113.9' !~ /$line/, 'the login\'s own line is not this rule\'s';
    my $rt = Hearth::BadIPs->new(cli => $cli, name => 'badips', config => $cfg, fcfg => { enabled => 1 })->rules_text;
    like $rt, qr/\[rule:hearth-webdav-failed\]\njournal = hearth-webdav\.service\nmatch   = \Q$line\E\ncount   = 20\nwindow  = 600\nban     = 3600\nservice = webdav\n/, 'the rule: 20 in 600 s, an hour';
}

done_testing;
