# The relay (Hearth::API::Relay) and the drive, notes and search abilities of the API (Hearth::API::Drive, ::Notes,
# ::Search): a request to /api/v1/drive/... reaches the drive app's own route on a node that runs the feature, through
# the feature's site, with the token passed through -- here a fake app on the loopback standing in for all three,
# recording every request it gets. The API app runs under Test::Mojo on the one event loop the relay's client and the
# fake share. Checked: the method, path, query, Host, Authorization, Accept and X-Forwarded-For that arrive; a JSON
# body turned into the app's form; a multipart upload passed through with its parts and files; a download streamed
# back with the app's headers (and its cookie dropped); the app's errors relayed as they are; a read token refused
# before anything is relayed; 503 with no node, 502 with a node that does not answer; the local node first and the
# round robin over the others; a dead node passed over; the journal line per request; and which nodes candidates()
# picks from a fleet overview.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use IO::Socket::IP;
use Hearth;
use Hearth::Util qw(spew_atomic);

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{MOJO_LOG_LEVEL} = 'info';       # the relay's journal lines are read below
require Hearth::API::App;
require Hearth::API::Relay;
require Mojo::IOLoop;
require Mojo::Server::Daemon;
require Mojo::JSON;
require JSON::PP;

{
    package FakeStore;
    # api_token_resolve as the identity store answers it: a personal read token and a sign-in token of ann
    my %ann = (account_id => 1, email => 'ann@example.com', display_name => 'Ann', roles => ['user'], status => 'active', expires_at => '2027-01-01 00:00:00+00');
    sub new { bless { tokens => { ('r' x 48) => { %ann, kind => 'personal', scope => 'read', name => 'phone', session_id => undef },
                                  ('w' x 48) => { %ann, kind => 'session', scope => 'write', name => undef, session_id => 's1' } } }, shift }
    sub api_token_resolve ($self, $raw) { my $t = $self->{tokens}{$raw} or return undef; return { %$t } }
    sub _audit ($self, $id, $event, $details) { 1 }
    sub count_sessions ($self) { return 1 }

    package FakeApps;
    # the drive, notes and search apps in one: records what arrives, answers what the test wants
    use Mojo::Base 'Mojolicious', -signatures;
    our @SEEN;
    our $BIG = join '', map { chr(($_ * 7) % 256) } 0 .. 300_000;      # a download bigger than one chunk, with every byte value in it
    sub startup ($self) {
        $self->mode('production');
        $self->routes->any('/*whatever' => { whatever => '' } => sub ($c) {
            my $req = $c->req;
            my %seen = (method => $req->method, path => $req->url->path->to_string, query => $req->url->query->to_string, host => $req->headers->host,
                        auth => $req->headers->authorization, relayed => $req->headers->header('X-Hearth-Relayed'), sig => $req->headers->header('Stripe-Signature'), accept => $req->headers->accept, ct => $req->headers->content_type, xff => $req->headers->header('X-Forwarded-For'),
                        body => ($req->content->is_multipart ? '' : $req->body), params => { map { $_ => [ @{ $req->every_param($_) } ] } @{ $req->params->names } },
                        uploads => [ map { { name => $_->name, filename => $_->filename, size => $_->size, head => substr($_->slurp, 0, 12) } } @{ $req->uploads } ]);
            push @SEEN, \%seen;
            my $p = $seen{path};
            if ($p eq '/d/Photos/big.bin') {
                $c->res->headers->content_disposition('attachment; filename="big.bin"');
                $c->res->headers->header('X-Content-Type-Options' => 'nosniff');
                $c->res->headers->header('Set-Cookie' => 'mojolicious=secret; Path=/');
                $c->res->headers->content_type('application/octet-stream');
                return $c->render(data => $BIG);
            }
            if ($p eq '/d/Photos/chunked.bin') {       # no length known up front: written in pieces
                $c->res->headers->content_type('application/octet-stream');
                $c->write_chunk('abc', sub ($c, @) { $c->write_chunk('def', sub ($c, @) { $c->finish }) });
                return;
            }
            return $c->render(json => { error => 'no such folder' }, status => 404) if $p eq '/api/list' && $seen{query} =~ /path=nope/;
            return $c->render(json => { error => 'that path will not do' }, status => 400) if $p eq '/d/..';
            return $c->rendered(204) if $p eq '/empty';
            return $c->render(json => { seen => { method => $seen{method}, path => $p, query => $seen{query} }, n => scalar @SEEN }, status => ($p eq '/api/notes' && $seen{method} eq 'POST' ? 201 : 200));
        });
    }
}

# a free port, so two loopback addresses can share it (the round robin below tells the nodes apart by address)
sub free_port () { my $s = IO::Socket::IP->new(LocalHost => '127.0.0.1', LocalPort => 0, Listen => 1, ReuseAddr => 1) or die "no port: $@"; my $p = $s->sockport; close $s; return $p }
my $port = free_port();
my $dead = free_port();
my $fake = Mojo::Server::Daemon->new(app => FakeApps->new, listen => [ "http://127.0.0.1:$port", "http://127.0.0.2:$port" ], silent => 1)->start;

# the API app, its client and the fake all on the one loop
my $t = Test::Mojo->new('Hearth::API::App');
$t->ua->ioloop(Mojo::IOLoop->singleton); $t->ua->server->ioloop(Mojo::IOLoop->singleton);
my $app = $t->app;
$app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {} } });
$app->identity(FakeStore->new);
my @log;
$app->log->unsubscribe('message')->on(message => sub ($log, $level, @lines) { push @log, "$level: @lines" });
my %nodes = (drive => [ { address => '127.0.0.1', name => 'node-a' } ], notes => [ { address => '127.0.0.1', name => 'node-a' } ], search => [ { address => '127.0.0.1', name => 'node-a' } ]);
my $relay = Hearth::API::Relay->new(app => $app, scheme => 'http', port => $port, nodes_for => sub ($f) { $nodes{$f} // [] });
$app->relay($relay);
my %read = (Authorization => 'Bearer ' . ('r' x 48)); my %write = (Authorization => 'Bearer ' . ('w' x 48));
sub last_seen () { return $FakeApps::SEEN[-1] }
sub seen_count () { return scalar @FakeApps::SEEN }

# ---- the records are registered: the index lists them for a plain account
$t->get_ok('/api/v1' => \%read)->status_is(200);
my %idx = map { $_->{id} => $_ } @{ $t->tx->res->json->{abilities} };
is $idx{'drive-list'}{path}, '/api/v1/drive/list', 'drive-list is in the index'; is $idx{'drive-destroy'}{path}, '/api/v1/drive/trash/{name}', 'the trash name placeholder in braces';
is $idx{'notes-get'}{path}, '/api/v1/notes/{id}', 'notes-get'; is $idx{search}{path}, '/api/v1/search', 'search'; is $idx{'drive-upload'}{scope}, 'write', 'an upload is a write';
is scalar(grep { /^drive-/ } keys %idx), 27, 'twenty-seven drive abilities (the upload in parts and its status, copy, among them)'; is scalar(grep { /^note/ } keys %idx), 9, 'nine notes abilities';

# ---- a GET relayed: what arrives at the app, what comes back
$t->get_ok('/api/v1/drive/list?path=Photos' => \%read)->status_is(200)->json_is('/seen/method' => 'GET')->json_is('/seen/path' => '/api/list')->json_is('/seen/query' => 'path=Photos', 'the app\'s answer is the API\'s');
my $s = last_seen();
is $s->{host}, "drive.example.com:$port", 'the request carries the site\'s name (SNI and Host), the connection goes to the node';
is $s->{auth}, 'Bearer ' . ('r' x 48), 'Authorization passes through unchanged: the app checks the token itself';
is $s->{accept}, 'application/json', 'Accept: application/json -- the app answers JSON, never a page or a redirect';
ok $s->{xff}, 'the client\'s address rides in X-Forwarded-For';
is $t->tx->res->headers->cache_control, 'no-store', 'no-store on a relayed answer';
$t->get_ok('/api/v1/drive/list?path=nope' => \%read)->status_is(404)->json_is('/error' => 'no such folder', 'the app\'s 404 is relayed as it is');
$t->get_ok('/api/v1/drive/tree?dir=Photos' => \%read)->status_is(200)->json_is('/seen/path' => '/api/tree')->json_is('/seen/query' => 'dir=Photos');
$t->get_ok('/api/v1/drive/item?path=Photos%2Fa.jpg' => \%read)->status_is(200)->json_is('/seen/path' => '/api/item')->json_is('/seen/query' => 'path=Photos%2Fa.jpg');
$t->get_ok('/api/v1/drive/find?q=holiday&kind=image' => \%read)->status_is(200)->json_is('/seen/path' => '/api/find')->json_is('/seen/query' => 'q=holiday&kind=image');
$t->get_ok('/api/v1/drive/trash' => \%read)->status_is(200)->json_is('/seen/path' => '/trash');
$t->get_ok('/api/v1/drive/shares' => \%read)->status_is(200)->json_is('/seen/path' => '/shares');
$t->get_ok('/api/v1/drive/shared' => \%read)->status_is(200)->json_is('/seen/path' => '/shared');
like $log[-1], qr{^info: relay drive -> 127\.0\.0\.1 GET /shared 200 in \d+ ms$}, 'one journal line per relayed request: the feature, the node, the call, the status, the time';

# ---- a download: the bytes streamed back with the app's headers, the app's cookie dropped
$t->get_ok('/api/v1/drive/file?path=Photos%2Fbig.bin' => \%read)->status_is(200)->header_is('Content-Disposition' => 'attachment; filename="big.bin"')->header_is('Content-Type' => 'application/octet-stream')
  ->header_is('X-Content-Type-Options' => undef, "the app site's safety header is not copied: the api site's nginx says it once")->header_is('Content-Length' => length $FakeApps::BIG)->header_isnt('Set-Cookie' => 'mojolicious=secret; Path=/');
ok !defined $t->tx->res->headers->set_cookie, 'the app\'s cookie never reaches the client';
ok $t->tx->res->body eq $FakeApps::BIG, 'the bytes come back equal (' . length($FakeApps::BIG) . ')';
is last_seen()->{path}, '/d/Photos/big.bin', 'the path is the drive\'s /d/<path>';
$t->get_ok('/api/v1/drive/file?path=Photos%2Fchunked.bin' => \%read)->status_is(200)->content_is('abcdef', 'an answer of unknown length is streamed in pieces');
$t->get_ok('/api/v1/drive/file?path=Photos%2Fa%20b%3Fc.jpg' => \%read)->status_is(200);
is last_seen()->{path}, '/d/Photos/a%20b%3Fc.jpg', 'a path with a space and a question mark travels escaped: the app\'s *rel placeholder reads it back, the ? is no query';
is last_seen()->{query}, '', 'and nothing of it became a query';
$t->get_ok('/api/v1/drive/file?path=..' => \%read)->status_is(400)->json_is('/error' => 'that path will not do', 'the app\'s refusal, as JSON');
$t->get_ok('/api/v1/drive/file' => \%read)->status_is(400)->json_is('/error' => 'path or id is required: the file inside your folder', 'no path: the API says so itself, nothing relayed');
$t->get_ok('/api/v1/drive/list?path=' . ('x' x 3) . '&empty=1' => \%read);     # just to move on
$relay->nodes_for(sub ($f) { [ { address => '127.0.0.1', name => 'node-a' } ] });

# ---- a write: the JSON body becomes the app's form; a read token is refused before anything is relayed
my $n = seen_count();
$t->post_ok('/api/v1/drive/mkdir' => \%read => json => { dir => 'Photos', name => '2027' })->status_is(403)->json_is('/error' => 'this token may only read');
is seen_count(), $n, 'nothing was relayed for the read token';
$t->post_ok('/api/v1/drive/mkdir' => \%write => json => { dir => 'Photos', name => '2027' })->status_is(200)->json_is('/seen/method' => 'POST')->json_is('/seen/path' => '/mkdir');
is_deeply last_seen()->{params}, { dir => ['Photos'], name => ['2027'] }, 'the JSON body went as the app\'s form fields';
like last_seen()->{ct}, qr{^application/x-www-form-urlencoded}, 'as a form';
$t->post_ok('/api/v1/drive/rename' => \%write => json => { path => 'Photos/a.jpg', name => 'b.jpg' })->status_is(200)->json_is('/seen/path' => '/rename');
is_deeply last_seen()->{params}, { path => ['Photos/a.jpg'], name => ['b.jpg'] };
$t->post_ok('/api/v1/drive/move' => \%write => json => { paths => [ 'Photos/a.jpg', 'Photos/Scans' ], to => 'Albums' })->status_is(200)->json_is('/seen/path' => '/move');
is_deeply last_seen()->{params}, { path => [ 'Photos/a.jpg', 'Photos/Scans' ], to => ['Albums'] }, 'paths: one `path` field each, as the app\'s form has it';
$t->post_ok('/api/v1/drive/move' => \%write => json => { to => 'Albums' })->status_is(400)->json_is('/error' => 'paths or ids is required: one or more items inside your folder');
$t->delete_ok('/api/v1/drive/item?path=Photos%2Fa.jpg&path=Photos%2Fb.jpg' => \%write)->status_is(200)->json_is('/seen/method' => 'POST')->json_is('/seen/path' => '/delete', 'DELETE /drive/item is the app\'s POST /delete');
is_deeply last_seen()->{params}, { path => [ 'Photos/a.jpg', 'Photos/b.jpg' ] }, 'every path given';
$t->delete_ok('/api/v1/drive/item' => \%write)->status_is(400);
$t->post_ok('/api/v1/drive/trash/restore' => \%write => json => { name => 'a.jpg' })->status_is(200)->json_is('/seen/path' => '/trash/restore'); is_deeply last_seen()->{params}, { name => ['a.jpg'] };
$t->delete_ok('/api/v1/drive/trash/a.jpg' => \%write)->status_is(200)->json_is('/seen/path' => '/trash/destroy'); is_deeply last_seen()->{params}, { name => ['a.jpg'] }, 'a trash name with a dot in it';
$t->post_ok('/api/v1/drive/trash/empty' => \%write)->status_is(200)->json_is('/seen/path' => '/trash/empty')->json_is('/seen/method' => 'POST');
$t->post_ok('/api/v1/drive/shares' => \%write => json => { path => 'Photos' })->status_is(200)->json_is('/seen/path' => '/share'); is_deeply last_seen()->{params}, { path => ['Photos'], expires => [7] }, 'a link lives 7 days unless said';
$t->post_ok('/api/v1/drive/shares' => \%write => json => { path => 'Photos', expires_days => 0 })->status_is(200); is_deeply last_seen()->{params}, { path => ['Photos'], expires => [0] }, '0: never expires';
$t->delete_ok('/api/v1/drive/shares/' . ('k' x 24) => \%write)->status_is(200)->json_is('/seen/path' => '/shares/revoke'); is_deeply last_seen()->{params}, { token => ['k' x 24] };
$t->post_ok('/api/v1/drive/grants' => \%write => json => { path => 'Photos', email => 'bob@example.com' })->status_is(200)->json_is('/seen/path' => '/grant'); is_deeply last_seen()->{params}, { path => ['Photos'], email => ['bob@example.com'] };
$t->delete_ok('/api/v1/drive/grants/3' => \%write)->status_is(200)->json_is('/seen/path' => '/grants/revoke'); is_deeply last_seen()->{params}, { grant_id => [3] };
$t->post_ok('/api/v1/drive/zip' => \%write => json => { paths => [ 'Photos/a.jpg', 'Photos/Scans' ], dir => 'Photos' })->status_is(200)->json_is('/seen/path' => '/zip');
is_deeply last_seen()->{params}, { path => [ 'Photos/a.jpg', 'Photos/Scans' ], back => ['Photos'] }, 'the zip\'s form: the paths and the folder they are looked at from';
# ---- a raw body streamed through: a part of an upload in parts (drive-upload-part), the bytes as they came with their length
{
    my $part = join '', map { chr(($_ * 31) % 256) } 1 .. 3_000_000;
    my $uid = 'u' x 24;
    $t->put_ok("/api/v1/drive/uploads/$uid/2" => { %write, 'Content-Type' => 'application/octet-stream' } => $part)->status_is(200)->json_is('/seen/method' => 'PUT')->json_is('/seen/path' => "/uploads/$uid/2", 'PUT /drive/uploads/<id>/<n> is the app\'s PUT /uploads/<id>/<n>');
    is length(last_seen()->{body}), 3_000_000, 'three megabytes arrived'; ok last_seen()->{body} eq $part, 'byte for byte'; like last_seen()->{ct}, qr{^application/octet-stream}, 'with their type';
    $t->put_ok('/api/v1/drive/uploads/short/1' => \%write => 'x')->status_is(404)->json_is('/error' => 'no such upload', 'an id of the wrong shape: the API says so, nothing relayed');
    $t->put_ok("/api/v1/drive/uploads/$uid/0" => \%write => 'x')->status_is(400)->json_like('/error' => qr/^the part number is a whole number from 1/);
    $t->put_ok("/api/v1/drive/uploads/$uid/1" => \%write => form => { file => { content => 'x', filename => 'a' } })->status_is(400)->json_like('/error' => qr/^the body is the raw bytes of the part/, 'a multipart body is not a part');
    $t->post_ok('/api/v1/drive/uploads' => \%write => json => { parent_id => 12, name => 'big.bin', size => 100 })->status_is(200)->json_is('/seen/path' => '/uploads'); is_deeply last_seen()->{params}, { id => [12], name => ['big.bin'], size => [100] }, 'start: parent_id is the app\'s id field';
    $t->post_ok('/api/v1/drive/uploads' => \%write => json => { path => 'Videos', name => 'big.bin', size => 100, sha256 => 'ab' x 32 })->status_is(200); is_deeply last_seen()->{params}, { dir => ['Videos'], name => ['big.bin'], size => [100], sha256 => ['ab' x 32] }, 'or path as the app\'s dir, with the sha';
    $t->post_ok("/api/v1/drive/uploads/$uid/finish" => \%write)->status_is(200)->json_is('/seen/path' => "/uploads/$uid/finish")->json_is('/seen/method' => 'POST', 'finish');
    $t->delete_ok("/api/v1/drive/uploads/$uid" => \%write)->status_is(200)->json_is('/seen/method' => 'DELETE')->json_is('/seen/path' => "/uploads/$uid", 'cancel');
    $t->get_ok("/api/v1/drive/uploads/$uid" => \%read)->status_is(200)->json_is('/seen/method' => 'GET')->json_is('/seen/path' => "/uploads/$uid", 'status: GET /uploads/<id> on the app, a read token is enough');
    $t->get_ok('/api/v1/drive/uploads/short' => \%read)->status_is(404)->json_is('/error' => 'no such upload', 'the status of an id of the wrong shape: nothing relayed');
    $t->put_ok("/api/v1/drive/uploads/$uid/1" => \%read => 'x')->status_is(403, 'a read token sends no part');
}
# a form body is taken too (a client that posts a form rather than JSON)
$t->post_ok('/api/v1/drive/mkdir' => \%write => form => { dir => '', name => 'Plain' })->status_is(200); is_deeply last_seen()->{params}, { dir => [''], name => ['Plain'] }, 'a form body works as well';

# ---- an upload: the multipart body passes through with its parts and files
$t->post_ok('/api/v1/drive/upload' => \%write => form => { dir => 'Photos', tree => 1, file => [ { content => 'hello world!', filename => 'a.txt' }, { content => 'x' x 70000, filename => 'Trip/b.bin' } ] })->status_is(200)->json_is('/seen/path' => '/upload');
$s = last_seen();
like $s->{ct}, qr{^multipart/form-data; boundary=}, 'multipart, with its boundary';
is_deeply [ @{ $s->{params}{dir} }, @{ $s->{params}{tree} } ], [ 'Photos', 1 ], 'the text fields arrive';
is_deeply [ map { [ @$_{qw(name filename size head)} ] } @{ $s->{uploads} } ], [ [ 'file', 'a.txt', 12, 'hello world!' ], [ 'file', 'Trip/b.bin', 70000, 'x' x 12 ] ], 'both files arrive, bytes and names intact (one past the in-memory size)';
$t->post_ok('/api/v1/drive/upload' => \%write => json => { dir => 'Photos' })->status_is(400)->json_is('/error' => 'the body is multipart/form-data: dir, one or more file parts, tree', 'a JSON body is no upload');

# ---- notes: the JSON body passes through as it is; export before a note's id; an id that is not a number
$t->get_ok('/api/v1/notes?q=taxes&notebook=Work' => \%read)->status_is(200)->json_is('/seen/path' => '/api/notes')->json_is('/seen/query' => 'q=taxes&notebook=Work');
$t->post_ok('/api/v1/notes' => \%write => json => { title => 'Plans', body => 'Call the bank.' })->status_is(201)->json_is('/seen/method' => 'POST')->json_is('/seen/path' => '/api/notes', 'the app\'s 201 is the API\'s');
is_deeply Mojo::JSON::decode_json(last_seen()->{body}), { title => 'Plans', body => 'Call the bank.' }, 'the JSON body went through as it came'; like last_seen()->{ct}, qr{^application/json}, 'as JSON';
$t->get_ok('/api/v1/notes/export' => \%read)->status_is(200)->json_is('/seen/path' => '/export', 'notes/export is the app\'s /export, not a note called export');
$t->get_ok('/api/v1/notes/12' => \%read)->status_is(200)->json_is('/seen/path' => '/api/notes/12');
$t->put_ok('/api/v1/notes/12' => \%write => json => { title => 'Plans', body => 'Done.', revision => 3 })->status_is(200)->json_is('/seen/method' => 'PUT')->json_is('/seen/path' => '/api/notes/12');
is_deeply Mojo::JSON::decode_json(last_seen()->{body}), { title => 'Plans', body => 'Done.', revision => 3 };
$t->put_ok('/api/v1/notes/12' => \%read => json => { title => 'x' })->status_is(403, 'a read token may not PUT');
$t->delete_ok('/api/v1/notes/12' => \%write)->status_is(200)->json_is('/seen/method' => 'DELETE')->json_is('/seen/path' => '/api/notes/12');
$t->post_ok('/api/v1/notes/12/restore' => \%write)->status_is(200)->json_is('/seen/path' => '/api/notes/12/restore');
$t->get_ok('/api/v1/notes/12/versions' => \%read)->status_is(200)->json_is('/seen/path' => '/api/notes/12/versions');
$t->get_ok('/api/v1/notebooks' => \%read)->status_is(200)->json_is('/seen/path' => '/api/notebooks');
$n = seen_count();
$t->get_ok('/api/v1/notes/abc' => \%read)->status_is(400)->json_is('/error' => 'a note\'s id is a number'); is seen_count(), $n, 'nothing relayed for a bad id';

# ---- search: the query as given
$t->get_ok('/api/v1/search?q=butter&in=notes&in=files&from=2026-01-01' => \%read)->status_is(200)->json_is('/seen/path' => '/api/search')->json_is('/seen/query' => 'q=butter&in=notes&in=files&from=2026-01-01');
$t->get_ok('/api/v1/search?q=x')->status_is(401, 'no token: the guard, before any relay');

# ---- an answer without a body
$relay->nodes_for(sub ($f) { [ { address => '127.0.0.1', name => 'node-a' } ] });
{
    # the drive's /empty is not an ability; call the relay through a test ability of the app
    $app->ability(id => 'test-empty', title => 'Empty', method => 'GET', path => '/test/empty', who => 'signed-in', summary => 'Relays to /empty.', response => '{}',
                  handler => sub ($c) { $c->app->relay->relay($c, feature => 'drive', path => '/empty') });
    $t->get_ok('/api/v1/test/empty' => \%read)->status_is(204)->content_is('', 'a 204 comes back as a 204');
}

# ---- no node, a dead node, a dead node passed over, the local node first, the round robin
$relay->nodes_for(sub ($f) { [] });
$n = seen_count();
$t->get_ok('/api/v1/drive/list' => \%read)->status_is(503)->json_is('/error' => 'no node runs drive in this realm'); is seen_count(), $n, 'nothing relayed';
$t->get_ok('/api/v1/search?q=x' => \%read)->status_is(503)->json_is('/error' => 'no node runs search in this realm');
my $relay_dead = Hearth::API::Relay->new(app => $app, scheme => 'http', port => $dead, nodes_for => sub ($f) { [ { address => '127.0.0.1', name => 'node-x' } ] });
$app->relay($relay_dead);
$t->get_ok('/api/v1/drive/list' => \%read)->status_is(502)->json_like('/error' => qr/^drive is not reachable: /, 'a node that does not answer: 502 in plain words');
like $log[-1], qr{^info: relay drive -> 127\.0\.0\.1 GET /api/list 502 in \d+ ms \(.+\)$}, 'the journal line says why';
$t->post_ok('/api/v1/drive/mkdir' => \%write => json => { dir => '', name => 'x' })->status_is(502, 'a write to a dead node: 502 too');
$app->relay($relay);
# two nodes, no local one: the round robin alternates
$relay->nodes_for(sub ($f) { [ { address => '127.0.0.1', name => 'node-a' }, { address => '127.0.0.2', name => 'node-b' } ] });
my @hit;
for (1 .. 4) { $t->get_ok('/api/v1/drive/trash' => \%read)->status_is(200); push @hit, ($log[-1] =~ /-> (127\.0\.0\.\d)/)[0] }
is_deeply [ sort @hit ], [ qw(127.0.0.1 127.0.0.1 127.0.0.2 127.0.0.2) ], 'four calls: two to each node'; isnt $hit[0], $hit[1], 'turn and turn about';
# the local node first, always
$relay->nodes_for(sub ($f) { [ { address => '127.0.0.2', name => 'node-b' }, { address => '127.0.0.1', name => 'this node', local => 1 } ] });
@hit = ();
for (1 .. 3) { $t->get_ok('/api/v1/drive/trash' => \%read)->status_is(200); push @hit, ($log[-1] =~ /-> (127\.0\.0\.\d)/)[0] }
is_deeply \@hit, [ ('127.0.0.1') x 3 ], 'the node that runs the feature itself answers every time';
# a dead node first (nothing listens on 127.0.0.3): passed over for the next, and both tries in the journal
$relay->nodes_for(sub ($f) { [ { address => '127.0.0.3', name => 'node-dead', local => 1 }, { address => '127.0.0.2', name => 'node-b' } ] });
$t->get_ok('/api/v1/drive/trash' => \%read)->status_is(200)->json_is('/seen/path' => '/trash', 'a node whose connection fails is passed over');
like $log[-2], qr{relay drive -> 127\.0\.0\.3 GET /trash 502 in \d+ ms \(}, 'the dead node\'s line'; like $log[-1], qr{relay drive -> 127\.0\.0\.2 GET /trash 200 in}, 'then the one that answered';
$t->post_ok('/api/v1/drive/trash/empty' => \%write)->status_is(200, 'a POST too: a connection that was never made changed nothing, the next node takes it');

# ---- sticky features (chat and billing; features.api.relay_sticky): one client, one node -- rendezvous hashing of its token
$relay->nodes_for(sub ($f, @) { [ { address => '127.0.0.1', name => 'node-a' }, { address => '127.0.0.2', name => 'node-b' } ] });
@hit = ();
for (1 .. 4) { $t->get_ok('/api/v1/chat/devices' => \%read)->status_is(200); push @hit, ($log[-1] =~ /relay chat -> (127\.0\.0\.\d)/)[0] }
is scalar(grep { defined } @hit), 4, 'chat relayed four times';
is_deeply [ ($hit[0]) x 4 ], \@hit, 'chat: the same client reaches the same node every time';
{
    require Digest::MD5;
    my $key = 't' . Digest::MD5::md5_hex('r' x 48);
    my ($want) = sort { Digest::MD5::md5_hex("$key\0$b") cmp Digest::MD5::md5_hex("$key\0$a") } qw(127.0.0.1 127.0.0.2);
    is $hit[0], $want, 'the node is the rendezvous winner for the token: every API node picks the same one';
}
my %by_token;
for my $tok (map { $_ x 48 } qw(r w)) { $t->get_ok('/api/v1/chat/devices' => { Authorization => "Bearer $tok" })->status_is(200); $by_token{$tok} = ($log[-1] =~ /-> (127\.0\.0\.\d)/)[0] }
is $by_token{'r' x 48}, $hit[0], 'the first client still on its node';
is_deeply [ sort keys %{ $relay->sticky } ], [qw(billing chat)], 'sticky by default: chat and billing';
is_deeply [ sort keys %{ Hearth::API::Relay->new(app => do { package StickyApp; sub new { bless {}, shift } sub hearth { { features => { api => { relay_sticky => ['drive'] } } } } __PACKAGE__->new })->sticky } ], [qw(billing chat drive)], 'features.api.relay_sticky adds to them';
# a dead sticky node: the client goes to the next in its own order
{
    my $key = 't' . Digest::MD5::md5_hex('r' x 48);
    my ($first) = sort { Digest::MD5::md5_hex("$key\0$b") cmp Digest::MD5::md5_hex("$key\0$a") } qw(127.0.0.3 127.0.0.2);
    $relay->nodes_for(sub ($f, @) { [ { address => '127.0.0.3', name => 'node-dead' }, { address => '127.0.0.2', name => 'node-b' } ] });
    $t->get_ok('/api/v1/chat/devices' => \%read)->status_is(200, 'a sticky client whose node is away is answered by the next');
    like $log[-1], qr{relay chat -> 127\.0\.0\.2 GET}, 'the node that answers';
}

# ---- billing on an API node without it: the call goes to the API of a node that runs billing and api (api.<realm> on that
# node's address), marked so it is never handed on twice; the webhook with its raw body and Stripe-Signature as they came
{
    my @asked;
    $relay->nodes_for(sub ($f, @also) { push @asked, [ $f, @also ]; [ { address => '127.0.0.2', name => 'node-billing' } ] });
    $t->get_ok('/api/v1/billing' => \%read)->status_is(200)->json_is('/seen/path' => '/api/v1/billing', 'billing: relayed to the API of a billing node');
    is_deeply $asked[-1], [ 'billing', 'api' ], 'asked for nodes that run billing AND api';
    my $s = last_seen();
    is $s->{host}, "api.example.com:$port", 'through the api site of that node';
    is $s->{relayed}, '1', 'marked X-Hearth-Relayed';
    is $s->{auth}, 'Bearer ' . ('r' x 48), 'the token passes through';
    $t->get_ok('/api/v1/billing/invoices?limit=5' => \%read)->status_is(200)->json_is('/seen/path' => '/api/v1/billing/invoices')->json_is('/seen/query' => 'limit=5');
    $t->post_ok('/api/v1/billing/checkout' => \%write => json => { product => 'storage-mail', blocks => 2 })->status_is(200)->json_is('/seen/method' => 'POST');
    like last_seen()->{body}, qr/"product":"storage-mail"/, 'the body as it came';
    my $body = '{"id":"evt_1","type":"charge.refunded"}';
    $t->post_ok('/billing/stripe/webhook' => { 'Stripe-Signature' => 't=1,v1=abc', 'Content-Type' => 'application/json' } => $body)->status_is(200)->json_is('/seen/path' => '/billing/stripe/webhook');
    is last_seen()->{sig}, 't=1,v1=abc', 'the webhook: Stripe-Signature passes through';
    is last_seen()->{body}, $body, 'the raw body, byte for byte';
    my $n = seen_count();
    $t->get_ok('/api/v1/billing' => { %read, 'X-Hearth-Relayed' => 1 })->status_is(200)->json_is('/enabled' => JSON::PP::false, 'a relayed call is never relayed again: billing off here answers itself');
    $t->post_ok('/billing/stripe/webhook' => { 'X-Hearth-Relayed' => 1 } => $body)->status_is(404, 'nor the webhook');
    is seen_count(), $n, 'nothing relayed';
    $relay->nodes_for(sub ($f, @) { [] });
    $t->get_ok('/api/v1/billing' => \%read)->status_is(200)->json_is('/enabled' => JSON::PP::false, 'no node runs billing: off, as before');
    $t->post_ok('/billing/stripe/webhook' => $body)->status_is(404, 'the webhook: 404 as before');
    $relay->nodes_for(sub ($f, @) { $nodes{$f} // [] });
}

# ---- candidates(): which nodes a fleet overview gives, the local node first, this host not twice
{
    my $d = tempdir(CLEANUP => 1);
    local $ENV{HEARTH_FLEET_OVERVIEW} = "$d/overview.json";
    require Sys::Hostname;
    my $me = (split /\./, Sys::Hostname::hostname())[0];
    my $T = JSON::PP::true; my $F = JSON::PP::false;
    spew_atomic("$d/overview.json", JSON::PP->new->encode({ generated_at => time, features => [qw(drive notes)], nodes => [
        { node => '198.51.100.1', hostname => 'node-a', reachable => $T, features => { drive => { state => 'ok' } } },
        { node => '198.51.100.2', hostname => 'node-b', reachable => $T, features => { drive => { state => 'problem' }, notes => { state => 'ok' } } },
        { node => '198.51.100.3', hostname => 'node-c', reachable => $F, error => 'no listener', features => {} },
        { node => '198.51.100.4', hostname => 'node-d', reachable => $T, features => { drive => { state => 'down' }, notes => { state => 'off' } } },
        { node => '198.51.100.5', hostname => $me, reachable => $T, features => { drive => { state => 'ok' } } } ] }));
    { package TinyApp; sub new { bless { on => {} }, shift } sub on ($self, $f) { return $self->{on}{$f} } sub base_domain { 'example.com' } sub identity { bless {}, 'TinyStore' } sub log { Mojo::Log->new(level => 'fatal') } }
    my $tiny = TinyApp->new;
    my $r = Hearth::API::Relay->new(app => $tiny);
    is_deeply [ map { $_->{address} } @{ $r->candidates('drive') } ], [qw(198.51.100.1 198.51.100.2 198.51.100.5)], 'drive: the reachable nodes with the feature ok or problem (down and unreachable left out); this host is a node like the others when it does not run the feature';
    is_deeply [ map { $_->{address} } @{ $r->candidates('notes') } ], [qw(198.51.100.2)], 'notes: one node';
    is_deeply $r->candidates('search'), [], 'search: nobody';
    $tiny->{on}{drive} = { enabled => 1 };
    $r = Hearth::API::Relay->new(app => $tiny);
    is_deeply [ map { [ $_->{address}, $_->{local} // 0 ] } @{ $r->candidates('drive') } ], [ [ '127.0.0.1', 1 ], [ '198.51.100.1', 0 ], [ '198.51.100.2', 0 ] ], 'this node runs drive: itself first, on the loopback, and its own row of the overview not again';
    my @o = $r->order('drive'); is $o[0]{address}, '127.0.0.1', 'order: the local node first'; is scalar @o, 3;
    # billing relayed through the api site: only nodes that run both
    $T = JSON::PP::true;
    { my $keep = Hearth::Util::slurp("$d/overview.json");
      spew_atomic("$d/overview.json", JSON::PP->new->encode({ generated_at => time, features => [qw(billing api)], nodes => [
        { node => '198.51.100.11', hostname => 'b1', reachable => $T, features => { billing => { state => 'ok' }, api => { state => 'ok' } } },
        { node => '198.51.100.12', hostname => 'b2', reachable => $T, features => { billing => { state => 'ok' } } } ] }));
      my $rb = Hearth::API::Relay->new(app => TinyApp->new);
      is_deeply [ map { $_->{address} } @{ $rb->candidates('billing', 'api') } ], ['198.51.100.11'], 'billing and api: the node without api left out';
      is_deeply [ map { $_->{address} } @{ $rb->candidates('billing') } ], [qw(198.51.100.11 198.51.100.12)], 'billing alone: both';
      spew_atomic("$d/overview.json", $keep); }
    my @o2 = $r->order('drive'); is $o2[1]{address}, '198.51.100.2', 'the others turn'; is $o2[2]{address}, '198.51.100.1';
    is_deeply [ $r->order('search') ], [], 'nobody: nothing to order';
    # a stale copy is read again after overview_ttl
    $r->overview_ttl(0);
    spew_atomic("$d/overview.json", JSON::PP->new->encode({ generated_at => time, features => ['drive'], nodes => [ { node => '198.51.100.9', hostname => 'node-z', reachable => $T, features => { drive => { state => 'ok' } } } ] }));
    is_deeply [ map { $_->{address} } @{ $r->candidates('drive') } ], [qw(127.0.0.1 198.51.100.9)], 'the overview is read again when its copy is old';
}

# ---- the site host and the TLS settings a real relay would use
{
    my $r = Hearth::API::Relay->new(app => $app);
    is $r->site_host('drive'), 'drive.example.com', 'the feature\'s site under base_domain';
    is $r->scheme, 'https'; is $r->port, 443; is $r->timeout, 60; is $r->body_timeout, 600, 'the timeouts the contract names';
    my $ua = $r->ua_for({ address => '203.0.113.9' }, 0);
    is $ua->socket_options->{PeerAddrInfo}[0]{family}, Socket::AF_INET(), 'the connection goes to the node\'s address (PeerAddrInfo)';
    is $ua->inactivity_timeout, 60; is $r->ua_for({ address => '203.0.113.9' }, 1)->inactivity_timeout, 600, 'ten minutes for a body';
    ok exists $ua->tls_options->{SSL_ca_path} || !-d '/etc/ssl/certs', 'the public CAs are trusted beside the realm\'s own';
    eval { $r->ua_for({ address => 'no.such.host.invalid' }, 0) }; like $@, qr/cannot resolve no\.such\.host\.invalid/, 'a name that does not resolve says so';
}

done_testing;
