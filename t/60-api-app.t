# The API app (Hearth::API::App under Test::Mojo with a fake identity store): the ability registry,
# the guards against a mocked token resolver, the JSON 404 and 500, the index (every ability without a
# token, the account's with one), the audit helper, the reference files served behind the token -- the
# full set to an administrator, the user set to everyone else. The abilities exercised here are the
# test's own; the shipped ones are the modules' (t/63-api-reference.t checks those).
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic);

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{MOJO_LOG_LEVEL} = 'fatal';     # the test dies on purpose once (the 500); its log line is noise here
require Hearth::API::App;
require Mojo::JSON;

{
    package FakeStore;
    # api_token_resolve as Hearth::Identity::Store answers it (docs/api.md): the raw token -> the account with the token's
    # kind, scope and name; undef for a stranger. _audit as the store spells it; count_sessions for /healthz.
    my %ann = (account_id => 1, email => 'ann@example.com', display_name => 'Ann', roles => ['user'], status => 'active', expires_at => '2027-01-01 00:00:00+00');
    sub new { bless { tokens => {
        ('r' x 48) => { %ann, kind => 'personal', scope => 'read',  name => 'phone', session_id => undef },
        ('w' x 48) => { %ann, kind => 'session',  scope => 'write', name => undef,   session_id => 's1' },
        ('a' x 48) => { %ann, kind => 'admin', scope => 'admin', name => undef, session_id => 's1' },   # the admin token of an account without the admin role
        ('b' x 48) => { %ann, account_id => 2, email => 'bob@example.com', display_name => 'Bob', roles => [ 'admin', 'user' ], kind => 'admin', scope => 'admin', name => undef, session_id => 's2' },
        ('s' x 48) => { %ann, account_id => 2, email => 'bob@example.com', roles => 'admin,user', kind => 'admin', scope => 'admin', name => undef, session_id => 's2' },   # roles as a session row spells them
        ('x' x 48) => { %ann, account_id => 2, email => 'bob@example.com', display_name => 'Bob', roles => [ 'admin', 'user' ], kind => 'session', scope => 'write', name => undef, session_id => 's2' },   # an administrator's sign-in token
        ('p' x 48) => { %ann, account_id => 2, email => 'bob@example.com', display_name => 'Bob', roles => [ 'admin', 'user' ], kind => 'personal', scope => 'write', name => 'fleet', session_id => undef },   # ... and personal token
    }, audit => [], asked => [] }, shift }
    sub api_token_resolve ($self, $raw) { push @{ $self->{asked} }, $raw; die "the database went away\n" if $raw eq ('d' x 48); my $t = $self->{tokens}{$raw} or return undef; return { %$t } }
    sub _audit ($self, $id, $event, $details) { push @{ $self->{audit} }, { account_id => $id, event => $event, details => { %$details } }; 1 }
    # token_refused as the store has it: the client and the credential (the store keeps the hash's first six characters, one row a minute per client)
    sub token_refused ($self, $client, $raw) { die "no database\n" if $self->{refuse_dies}; push @{ $self->{refused} }, [ $client, $raw ]; 1 }
    sub count_sessions ($self) { return 1 }
}

my $d = tempdir(CLEANUP => 1);
my $t = Test::Mojo->new('Hearth::API::App');
my $app = $t->app;
$app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {} } });
my $store = FakeStore->new;
$app->identity($store);
$app->docs_dir("$d/docs");
my $n0 = @{ $app->abilities };

# ---- ability(): registers the route, records the ability, derives the scope, refuses what is wrong
my $ping = $app->ability(id => 'ping', title => 'Ping', method => 'GET', path => '/ping', who => 'anyone', summary => 'Says pong.', response => '{"pong": true}',
                         handler => sub ($c) { $c->render(json => { pong => \1 }) });
is_deeply [ @$ping{qw(scope status params notes)} ], [ undef, 200, [], [] ], 'anyone: no scope; the defaults filled in';
my $me = $app->ability(id => 'whoami', title => 'Who am I', method => 'GET', path => '/test/me', who => 'signed-in', summary => 'The account behind the token.', response => '{"email": "you@example.com"}',
                       handler => sub ($c) { my $me = $c->need('read') or return; $c->render(json => { email => $me->{email}, scope => $me->{scope}, kind => $me->{kind} }) });
is $me->{scope}, 'read', 'a signed-in GET defaults to the read scope';
my $poke = $app->ability(id => 'poke', title => 'Poke', method => 'POST', path => '/test/poke', who => 'signed-in', summary => 'Writes something.', status => 201,
                         params => [ { name => 'what', in => 'body', required => 1, about => 'What to poke.', example => 'bear' } ], response => '{"ok": true}',
                         handler => sub ($c) { my $me = $c->need('write') or return; $c->audit('test.poked', what => $c->req->json->{what}); $c->render(json => { ok => \1 }, status => 201) });
is $poke->{scope}, 'write', 'a signed-in POST defaults to the write scope';
my $adm = $app->ability(id => 'fleet-peek', title => 'Peek at the fleet', method => 'GET', path => '/test/admin/fleet', who => 'admin', summary => 'An admin ability.', response => '{"nodes": []}',
                        handler => sub ($c) { my $me = $c->need_admin or return; $c->render(json => { nodes => [], by => $me->{email} }) });
is $adm->{scope}, 'admin', 'an admin ability has the admin scope';
$app->ability(id => 'boom', title => 'Boom', method => 'GET', path => '/test/boom', who => 'anyone', summary => 'Dies.', response => '{}', handler => sub ($c) { die "kaboom\n" });
$app->ability(id => 'end-test-session', title => 'End a test session', method => 'DELETE', path => '/test/sessions/:id', who => 'signed-in', summary => 'Ends one.', response => '{"ended": true}',
              params => [ { name => 'id', in => 'path', required => 1, about => 'The session.', example => 'abc' } ], handler => sub ($c) { $c->render(json => { ended => \1, id => $c->param('id') }) });
$app->ability(id => 'unblock-test-address', title => 'Unblock a test address', method => 'DELETE', path => '/test/blocks/#address', who => 'signed-in', summary => 'Unblocks one.', response => '{"unblocked": true}',
              params => [ { name => 'address', in => 'path', required => 1, about => 'The address.', example => 'shop.you@example.com' } ], handler => sub ($c) { $c->render(json => { unblocked => \1, address => $c->param('address') }) });
is scalar(@{ $app->abilities }) - $n0, 7, 'seven abilities recorded, in order';
is_deeply [ map { $_->{id} } @{ $app->abilities }[ $n0 .. $#{ $app->abilities } ] ], [qw(ping whoami poke fleet-peek boom end-test-session unblock-test-address)], 'the order of registration is kept';
my %ok = (id => 'x-y', title => 'X', method => 'GET', path => '/x', who => 'anyone', summary => 's', response => '{}', handler => sub { });
for my $bad ([ 'that id is taken', id => 'ping' ], [ "GET /ping is 'ping' already", path => '/ping' ], [ 'who is anyone, signed-in or admin', who => 'root' ],
             [ 'an ability for anyone takes no scope', scope => 'read' ], [ 'an admin ability has the scope admin', who => 'admin', scope => 'read' ],
             [ 'a signed-in ability has the scope read or write', who => 'signed-in', scope => 'admin' ], [ 'response is required', response => undef ],
             [ 'the id is lowercase words joined by hyphens', id => 'Bad_Id' ], [ 'method must be GET, POST, PUT, PATCH or DELETE', method => 'HEAD' ],
             [ 'path starts with / and carries no query', path => 'x?y=1' ], [ 'every param has a name and in: path, query or body', params => [ { name => 'q', in => 'header' } ] ],
             [ 'handler must be a code ref', handler => 'main' ], [ 'status is an HTTP status', status => 'ok' ]) {
    my ($why, %over) = @$bad;
    eval { $app->ability(%ok, %over) };
    like $@, qr/\Qability '\E[^']*\Q': $why\E/, "refused: $why";
}
is scalar(@{ $app->abilities }) - $n0, 7, 'nothing refused was recorded';
my $n1 = scalar @{ $app->abilities };     # one more test ability is added below (the scope guard); the health count is read before it

# ---- the index (behind the token, like the reference), the health, the unknown path
$t->get_ok('/api/v1')->status_is(401)->content_type_like(qr{^application/json})->json_is('/error', 'not signed in')->header_is('WWW-Authenticate', 'Bearer', 'the catalogue too: no token, no index');
$t->get_ok('/api/v1' => { Authorization => 'Bearer ' . ('z' x 48) })->status_is(401, 'an unknown token opens no index');
$t->get_ok('/api/v1' => { Authorization => 'Bearer ' . ('s' x 48) })->status_is(200)->json_is('/version', 'v1')->json_is('/hearthd', $Hearth::VERSION)->header_is('Cache-Control', 'no-store', 'an administrator\'s token: the whole index');
my @idx = grep { $_->{id} =~ /^(ping|whoami|fleet-peek)$/ } @{ $t->tx->res->json->{abilities} };
is_deeply [ map { [ @$_{qw(id method path who scope)} ] } sort { $a->{id} cmp $b->{id} } @idx ],
          [ [ 'fleet-peek', 'GET', '/api/v1/test/admin/fleet', 'admin', 'admin' ], [ 'ping', 'GET', '/api/v1/ping', 'anyone', undef ], [ 'whoami', 'GET', '/api/v1/test/me', 'signed-in', 'read' ] ], 'the index: id, method, the full path, who, scope';
ok exists $idx[0]{summary} && exists $idx[0]{title}, 'with title and summary';
# the parameters, as a client needs them to build the call: name, in, required (a JSON boolean), about; none is an empty list
my %rec = map { $_->{id} => $_ } @{ $t->tx->res->json->{abilities} };
is_deeply $rec{poke}{params}, [ { name => 'what', in => 'body', required => Mojo::JSON->true, about => 'What to poke.' } ], 'the index: the body parameters with name, in, required and about';
is_deeply $rec{'end-test-session'}{params}, [ { name => 'id', in => 'path', required => Mojo::JSON->true, about => 'The session.' } ], 'the index: a path parameter';
is_deeply $rec{ping}{params}, [], 'the index: an ability without parameters says so with an empty list';
is_deeply Hearth::API::App::index_record({ id => 'up', title => 'Up', method => 'POST', path => '/up', who => 'signed-in', scope => 'write', summary => 's', params => [ { name => 'file', in => 'body', type => 'file', required => 1, about => 'A part.' }, { name => 'dir', in => 'body', about => 'Where.' } ] })->{params},
          [ { name => 'file', in => 'body', required => \1, about => 'A part.', type => 'file' }, { name => 'dir', in => 'body', required => \0, about => 'Where.' } ], 'the index: a parameter\'s type only where the record names one (file: a multipart part)';
is_deeply [ sort keys %{ $rec{poke} } ], [ sort qw(id title method path who scope summary params) ], 'the index: nothing else of the record (no prose, no code)';
# a placeholder shows in braces, as the reference spells it, whether the route says :id or #address
my %path = map { $_->{id} => $_->{path} } @{ $t->tx->res->json->{abilities} };
is $path{'end-test-session'}, '/api/v1/test/sessions/{id}', 'the index: a :id placeholder shows as {id}';
is $path{'unblock-test-address'}, '/api/v1/test/blocks/{address}', 'the index: a #address placeholder shows as {address}';
is_deeply [ grep { m{/[:#*][A-Za-z_]} } values %path ], [], 'no raw placeholder anywhere in the index';
# with a token the index is the account's: a plain account sees no admin ability, an administrator every one (the token's
# scope does not matter: it is the role that decides what one may ever use)
$t->get_ok('/api/v1' => { Authorization => 'Bearer ' . ('r' x 48) })->status_is(200);
my %seen = map { $_->{id} => 1 } @{ $t->tx->res->json->{abilities} };
ok $seen{whoami} && $seen{ping}, 'a plain account\'s index: the user abilities'; ok !$seen{'fleet-peek'}, 'and no admin ability';
$t->get_ok('/api/v1' => { Authorization => 'Bearer ' . ('s' x 48) })->status_is(200);
%seen = map { $_->{id} => 1 } @{ $t->tx->res->json->{abilities} };
ok $seen{'fleet-peek'}, 'an administrator\'s index (a write session token): the admin abilities too';
# the abilities for anyone stay reachable without a token: the door (the shipped sign-in, refresh and accept-invitation are
# registered here too; with no body they answer 400, never 401)
$t->post_ok('/api/v1/auth/login')->status_is(400)->json_is('/error', 'email and password are required', 'sign-in without a token: reachable, the body is what is missing');
$t->post_ok('/api/v1/auth/refresh')->status_is(400)->json_is('/error', 'refresh_token is required', 'refresh without a token: reachable');
$t->post_ok('/api/v1/auth/accept-invitation')->status_is(400)->json_is('/error', 'token and password are required', 'accept-invitation without a token: reachable');
@{ $store->{asked} } = ();     # the index asked the resolver; the guard tests below count from nothing
$t->get_ok('/healthz')->status_is(200)->json_is('/ok', Mojo::JSON->true)->json_is('/db', 'ok')->json_is('/abilities', $n1);
$t->get_ok('/api/v1/ping')->status_is(200)->json_is('/pong', Mojo::JSON->true, 'an ability for anyone needs no token');
for my $p ('/api/v1/nothing', '/api/v1/test/me/extra', '/api/v2', '/nothing/at/all') {
    $t->get_ok($p)->status_is(404)->content_type_like(qr{^application/json})->json_is('/error', 'no such ability', "$p: the JSON 404");
}
$t->get_ok('/api')->status_is(401)->json_is('/error', 'not signed in', '/api is shaped like a reference page: the token first, then the 404 (below)');
$t->post_ok('/api/v1/ping')->status_is(404)->json_is('/error', 'no such ability', 'the wrong method is no ability either');
$t->get_ok('/api/v1/test/boom')->status_is(500)->content_type_like(qr{^application/json})->json_is('/error', 'something went wrong on the server', 'a handler that dies: a JSON 500');
unlike $t->tx->res->body, qr/kaboom/, 'and the message stays in the log';

# ---- the guards: no token, the wrong place for one, an unknown one, the scopes, the role
$t->get_ok('/api/v1/test/me')->status_is(401)->json_is('/error', 'not signed in')->header_is('WWW-Authenticate', 'Bearer')->header_is('Cache-Control', 'no-store');
is scalar @{ $store->{asked} }, 0, 'no header: the store is not even asked';
$t->get_ok('/api/v1/test/me' => { Cookie => 'hearth_session=' . ('w' x 48) })->status_is(401, 'a cookie is not read');
$t->get_ok('/api/v1/test/me?token=' . ('w' x 48))->status_is(401, '?token= is not read');
$t->get_ok('/api/v1/test/me' => { Authorization => 'Basic ' . ('w' x 48) })->status_is(401, 'Basic is not read');
$t->get_ok('/api/v1/test/me' => { Authorization => 'Bearer short' })->status_is(401, 'a token too short to be one');
is scalar @{ $store->{asked} }, 0, 'none of those reached the store';
$t->get_ok('/api/v1/test/me' => { Authorization => 'Bearer ' . ('z' x 48) })->status_is(401)->json_is('/error', 'not signed in')->header_is('WWW-Authenticate', 'Bearer', 'an unknown token');
is_deeply $store->{asked}, [ 'z' x 48 ], 'the raw token went to the resolver, once';
$t->get_ok('/api/v1/test/me' => { Authorization => 'Bearer ' . ('d' x 48) })->status_is(401, 'a resolver that dies: not signed in, never a 500');
# a credential that opened nothing is counted and recorded (docs/api.md "Limits"): the daemon's counter at /metrics, for the
# ApiTokenRefusals alert, and the store's token.refused row -- the client's address and the credential, never kept as such
{
    my $refused = sub { my ($n) = $t->get_ok('/metrics')->status_is(200)->tx->res->text =~ /^hearth_api_refused_total\{app="api"\} (\d+)$/m; return $n };
    my $n0 = $refused->();
    ok defined $n0 && $n0 >= 2, 'the refusals so far are counted (the unknown token and the resolver that died among them)' or diag $n0;
    like $t->get_ok('/metrics')->tx->res->text, qr/^# HELP hearth_api_signin_throttled_total Sign-ins refused by the throttle.*\n# TYPE hearth_api_signin_throttled_total counter\nhearth_api_signin_throttled_total\{app="api"\} 0$/m, 'the throttle counter is declared beside it, at zero';
    $store->{refused} = [];
    $t->get_ok('/api/v1/test/me' => { Authorization => 'Bearer ' . ('z' x 48) })->status_is(401);
    is $refused->(), $n0 + 1, 'one more refused credential: the counter rose by one';
    is_deeply $store->{refused}, [ [ '127.0.0.1', 'z' x 48 ] ], 'the store was told once: the client address and the credential' or diag explain $store->{refused};
    $t->get_ok('/api/v1/test/me')->status_is(401);
    is $refused->(), $n0 + 1, 'a call that sent no credential is no refusal'; is scalar @{ $store->{refused} }, 1, '... and is not recorded';
    $t->get_ok('/api/v1/test/me' => { Authorization => 'Basic ' . ('w' x 48) })->status_is(401);
    is_deeply $store->{refused}[-1], [ '127.0.0.1', 'w' x 48 ], 'a credential of the wrong kind is recorded too, without its scheme word';
    $store->{refuse_dies} = 1;
    $t->get_ok('/api/v1/test/me' => { Authorization => 'Bearer ' . ('z' x 48) })->status_is(401)->json_is('/error', 'not signed in', 'a store that cannot record it: the 401 stands');
    is $refused->(), $n0 + 3, '... and it is counted all the same';
    $store->{refuse_dies} = 0;
}
my $R = { Authorization => 'Bearer ' . ('r' x 48) };
my $W = { Authorization => 'Bearer ' . ('w' x 48) };
my $A = { Authorization => 'Bearer ' . ('a' x 48) };
my $B = { Authorization => 'Bearer ' . ('b' x 48) };
my $S = { Authorization => 'Bearer ' . ('s' x 48) };
$t->get_ok('/api/v1/test/me' => $R)->status_is(200)->json_is('/email', 'ann@example.com')->json_is('/scope', 'read')->json_is('/kind', 'personal')->header_is('Cache-Control', 'no-store', 'a read token reads');
$t->get_ok('/api/v1/test/me' => $W)->status_is(200)->json_is('/scope', 'write', 'a write token reads too');
$t->post_ok('/api/v1/test/poke' => $R => json => { what => 'bear' })->status_is(403)->json_is('/error', 'this token may only read', 'a read token on a write ability');
is scalar @{ $store->{audit} }, 0, 'nothing audited: the handler never ran';
$t->post_ok('/api/v1/test/poke' => $W => json => { what => 'bear' })->status_is(201)->json_is('/ok', Mojo::JSON->true, 'a write token writes');
# the admin abilities (docs/api.md "Tokens"): the role first, then the token must be the step-up's one-hour admin token --
# an administrator's sign-in or personal token hears where to get one
my $needed = 'needs the one-hour admin token: POST /auth/admin-token with a code from your authenticator app (or a recovery code), then send that token';
$t->get_ok('/api/v1/test/admin/fleet' => $W)->status_is(403)->json_is('/error', 'needs the admin role', 'an admin ability with a plain account\'s write token: the role is what it lacks');
$t->get_ok('/api/v1/test/admin/fleet' => $R)->status_is(403)->json_is('/error', 'needs the admin role', '... or read token');
$t->get_ok('/api/v1/test/admin/fleet' => $A)->status_is(403)->json_is('/error', 'needs the admin role', 'an admin token of an account without the role');
$t->get_ok('/api/v1/test/admin/fleet' => { Authorization => 'Bearer ' . ('x' x 48) })->status_is(403)->json_is('/error', $needed)->json_is('/how', '/auth/admin-token', 'an administrator\'s sign-in token (write): the one-hour admin token is what it lacks, and how says where');
$t->get_ok('/api/v1/test/admin/fleet' => { Authorization => 'Bearer ' . ('p' x 48) })->status_is(403)->json_is('/error', $needed, '... an administrator\'s personal token too');
$t->get_ok('/api/v1/test/admin/fleet' => $B)->status_is(200)->json_is('/by', 'bob@example.com', 'the admin token of an administrator');
$t->get_ok('/api/v1/test/admin/fleet' => $S)->status_is(200)->json_is('/by', 'bob@example.com', 'roles spelled as a session row has them');
# the scope guard alone says the same of scope admin
$app->ability(id => 'admin-scope', title => 'Admin scope', method => 'GET', path => '/test/scope-admin', who => 'signed-in', scope => 'write', summary => 'Asks for scope admin itself.', response => '{}',
              handler => sub ($c) { my $me = $c->need('admin') or return; $c->render(json => { ok => \1 }) });
$t->get_ok('/api/v1/test/scope-admin' => { Authorization => 'Bearer ' . ('x' x 48) })->status_is(403)->json_is('/error', $needed)->json_is('/how', '/auth/admin-token', 'need(admin) on a write token');
$t->get_ok('/api/v1/test/scope-admin' => $B)->status_is(200, 'and passes the admin token');
$t->get_ok('/api/v1/test/admin/fleet')->status_is(401)->json_is('/error', 'not signed in', 'no token on an admin ability: 401 first');
$t->delete_ok('/api/v1/test/sessions/abc123' => $W)->status_is(200)->json_is('/id', 'abc123', 'a placeholder in the path');
$t->delete_ok('/api/v1/test/blocks/shop.you@example.com' => $W)->status_is(200)->json_is('/address', 'shop.you@example.com', 'a #address placeholder takes a segment with dots');
$t->delete_ok('/api/v1/test/sessions/abc123' => $R)->status_is(403)->json_is('/error', 'this token may only read', 'the guard runs before the handler, from the record alone');

# ---- the audit helper: via api, the account, a personal token's name
is_deeply $store->{audit}, [ { account_id => 1, event => 'test.poked', details => { via => 'api', what => 'bear' } } ], 'the poke was audited: via api, no token name for a session token';
$t->post_ok('/api/v1/test/poke' => { Authorization => 'Bearer ' . ('p' x 48) } => json => { what => 'badger' })->status_is(201);
is_deeply $store->{audit}[-1], { account_id => 2, event => 'test.poked', details => { via => 'api', what => 'badger', token => 'fleet' } }, 'a personal token: its name is in the row';
$t->post_ok('/api/v1/test/poke' => $B => json => { what => 'badger' })->status_is(201);
is_deeply $store->{audit}[-1], { account_id => 2, event => 'test.poked', details => { via => 'api', what => 'badger' } }, 'the admin token: no name, like a session token';
$app->ability(id => 'anon-audit', title => 'Anonymous audit', method => 'POST', path => '/test/anon', who => 'anyone', summary => 'Audits for an account named in the detail.', response => '{}',
              handler => sub ($c) { $c->audit('test.anon', account_id => 7, note => 'x'); $c->render(json => {}) });
$t->post_ok('/api/v1/test/anon')->status_is(200);
is_deeply $store->{audit}[-1], { account_id => 7, event => 'test.anon', details => { via => 'api', note => 'x' } }, 'account_id in the detail names the account (a sign-in, before there is a token)';

# ---- the reference files: behind the token (any scope), nothing written yet, then served as they are -- the full set to
# an administrator, the user set (docs/user/) to a plain account
for my $p ('/', '/getting-started.md', '/llms.txt', '/ping.md', '/ping', '/reference.md', '/reference.json', '/skill/SKILL.md') {
    $t->get_ok($p)->status_is(401)->content_type_like(qr{^application/json})->json_is('/error', 'not signed in')->header_is('WWW-Authenticate', 'Bearer', "$p: no token, no page");
}
$t->get_ok('/llms.txt' => { Authorization => 'Bearer ' . ('z' x 48) })->status_is(401, 'an unknown token opens no page either');
$t->get_ok('/' => $R)->status_is(503)->json_is('/error', 'the reference has not been written yet (sudo hearth api docs)', 'no reference yet: the front page says so');
$t->get_ok('/llms.txt' => $R)->status_is(503); $t->get_ok('/skill/SKILL.md' => $R)->status_is(503); $t->get_ok('/reference.json' => $R)->status_is(503);
$t->get_ok('/ping.md' => $R)->status_is(404)->json_is('/error', 'no such ability', 'a page that is not there');
make_path("$d/docs/skill"); make_path("$d/docs/user/skill");
spew_atomic("$d/docs/getting-started.md", "# Getting started\n"); spew_atomic("$d/docs/llms.txt", "# Hearth API\n- Ping\n- Fleet peek\n"); spew_atomic("$d/docs/ping.md", "# Ping\n"); spew_atomic("$d/docs/fleet-peek.md", "# Fleet peek\n");
spew_atomic("$d/docs/reference.json", qq({"version":"v1","view":"admin"}\n)); spew_atomic("$d/docs/skill/SKILL.md", "---\nname: hearth-api\n---\nadmin too\n"); spew_atomic("$d/docs/secret.conf", "no\n");
spew_atomic("$d/docs/user/getting-started.md", "# Getting started (user)\n"); spew_atomic("$d/docs/user/llms.txt", "# Hearth API\n- Ping\n"); spew_atomic("$d/docs/user/ping.md", "# Ping\n");
spew_atomic("$d/docs/user/reference.json", qq({"version":"v1","view":"user"}\n)); spew_atomic("$d/docs/user/skill/SKILL.md", "---\nname: hearth-api\n---\n");
# a plain account (a read token is enough): the user set
$t->get_ok('/' => $R)->status_is(200)->content_type_is('text/markdown;charset=UTF-8')->header_is('Cache-Control', 'private, max-age=300')->content_is("# Getting started (user)\n", '/ is getting-started.md, the user set')
  ->header_isnt('Access-Control-Allow-Origin', '*', 'no CORS header any more: nothing of the reference is public');
$t->get_ok('/getting-started.md' => $W)->status_is(200)->content_is("# Getting started (user)\n", 'a write token of the same plain account: the same set');
$t->get_ok('/llms.txt' => $R)->status_is(200)->content_type_is('text/plain;charset=UTF-8')->content_is("# Hearth API\n- Ping\n", 'llms.txt without the admin ability');
$t->get_ok('/ping.md' => $R)->status_is(200)->content_type_is('text/markdown;charset=UTF-8')->content_is("# Ping\n");
$t->get_ok('/ping' => $R)->status_is(200)->content_is("# Ping\n", '/<id> is the page too');
$t->get_ok('/fleet-peek.md' => $R)->status_is(404)->json_is('/error', 'no such ability', 'an admin ability\'s page is not there for a plain account');
$t->get_ok('/fleet-peek.md' => $A)->status_is(404, 'nor for an admin-scoped token of an account without the role: the role decides');
$t->get_ok('/reference.json' => $R)->status_is(200)->content_type_is('application/json;charset=UTF-8')->json_is('/view', 'user');
$t->get_ok('/skill/SKILL.md' => $R)->status_is(200)->content_type_is('text/markdown;charset=UTF-8')->content_like(qr/name: hearth-api/)->content_unlike(qr/admin too/);
# an administrator (whatever the token's scope): the full set
$t->get_ok('/' => $S)->status_is(200)->content_is("# Getting started\n", 'an administrator\'s write session token: the full set');
$t->get_ok('/llms.txt' => $B)->status_is(200)->content_is("# Hearth API\n- Ping\n- Fleet peek\n", 'llms.txt with the admin ability');
$t->get_ok('/fleet-peek.md' => $B)->status_is(200)->content_is("# Fleet peek\n", 'the admin ability\'s page');
$t->get_ok('/reference.json' => $B)->status_is(200)->json_is('/view', 'admin');
$t->get_ok('/skill/SKILL.md' => $B)->status_is(200)->content_like(qr/admin too/);
# the shape of the names, with a token
$t->get_ok('/secret.conf' => $R)->status_is(404)->json_is('/error', 'no such ability', 'only .md, .json and .txt are served');
$t->get_ok('/secret' => $R)->status_is(404)->json_is('/error', 'no such ability');
$t->get_ok('/Ping.md' => $R)->status_is(404, 'the names are lowercase'); $t->get_ok('/skill/other.md' => $R)->status_is(404); $t->get_ok('/skill' => $R)->status_is(404);
$t->get_ok('/..%2Fsecret.conf' => $R)->status_is(404, 'nothing climbs out of the directory'); $t->get_ok('/user%2Fping.md' => $R)->status_is(404, 'nor into the other set by name');
$t->post_ok('/ping.md' => $R)->status_is(404, 'the reference is read, not written');
$t->get_ok('/api' => $R)->status_is(404)->json_is('/error', 'no such ability', '/api with a token: no such page');

done_testing;
