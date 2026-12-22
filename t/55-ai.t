# The AI service: the daemon (Hearth::AI::App) in front of an in-process fake Anthropic -- bytes passed
# through untouched, the consent header, the Bearer token, the budgets and the accounting row -- the
# client module (Hearth::AI::Client) against that daemon, the accounting SQL, and the CLI module.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use JSON::PP ();
use Hearth;
use Hearth::Util qw(spew_atomic);

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Mojolicious; require Mojo::Server::Daemon; 1 };
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
require Hearth::AI::App;
require Hearth::AI::Client;
require Hearth::AI::Store;
require Hearth::AI;
require Hearth::Config;
require Hearth::CLI;

my $d = tempdir(CLEANUP => 1);
mkdir "$d/secrets"; chmod 0700, "$d/secrets";
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets";
my $TOKEN = 't' x 40;
spew_atomic("$d/secrets/ai.token", "$TOKEN\n", 0640);
spew_atomic("$d/secrets/ai.anthropic.key", "sk-test-0123456789\n", 0640);

# ---- a fake Anthropic: records what it was sent, answers from a script ----------------------------------
my (@seen, $script);
my $fake = Mojolicious->new;
$fake->log->level('fatal');
$fake->routes->post('/v1/messages')->to(cb => sub ($c) {
    push @seen, { body => $c->req->body, headers => { map { lc($_) => $c->req->headers->header($_) } @{ $c->req->headers->names } } };
    my $r = $script ? $script->($c) : undef;
    return $c->render(data => $r->{body}, status => $r->{status} // 200, format => 'json') if $r && defined $r->{body};
    $c->render(json => { id => 'msg_1', model => 'claude-served-1', content => [ { type => 'text', text => 'hi' } ],
        usage => { input_tokens => 11, output_tokens => 7, cache_read_input_tokens => 5, cache_creation_input_tokens => 3 } });
});
my $up = Mojo::Server::Daemon->new(app => $fake, listen => ['http://127.0.0.1'], silent => 1);
$up->start;
my $up_url = 'http://127.0.0.1:' . $up->ports->[0] . '/v1/messages';

# ---- a fake accounting table with the Store's interface --------------------------------------------------
{
    package FakeStore;
    sub new { bless { rows => [] }, shift }
    sub ping { 1 }
    sub today ($s, $client) { my @r = grep { $_->{client} eq $client } @{ $s->{rows} }; my $w = 0; $w += $_->{web_searches} // 0 for @r; return (scalar @r, $w) }
    sub record ($s, %a) { push @{ $s->{rows} }, { %a }; 1 }
    sub totals ($s, $days) { return [ { client => 'search', requests => scalar @{ $s->{rows} }, ok => 1, refused => 0, input_tokens => 1, output_tokens => 1, cache_read_tokens => 0, cache_write_tokens => 0, web_searches => 0 } ] }
    sub usage ($s, $days) { return [ { client => 'search', day => '2026-12-22', requests => 1, ok => 1, refused => 0, input_tokens => 1, output_tokens => 1, cache_read_tokens => 0, cache_write_tokens => 0, web_searches => 0, avg_latency_ms => 5 } ] }
}
my $store = FakeStore->new;

# ---- the daemon, in the same loop ---------------------------------------------------------------------------
my $cfg = { base_domain => 'home.test', features => { ai => { enabled => 1, upstream => $up_url, budget => { requests => 3, web_searches => 1 } } } };
my $app = Hearth::AI::App->new;
$app->log->level('fatal');
$app->hearth($cfg)->store($store);
$app->secrets_dir("$d/secrets");
$app->node_name('hearth-ai1.home.test');
my $ai = Mojo::Server::Daemon->new(app => $app, listen => ['http://127.0.0.1'], silent => 1);
$ai->start;
my $base = 'http://127.0.0.1:' . $ai->ports->[0];

my $ua = Mojo::UserAgent->new(ioloop => Mojo::IOLoop->singleton);          # blocking requests that serve the daemons meanwhile
sub call ($method, $path, $headers = {}, $body = undef) {
    my $tx = $ua->build_tx($method => "$base$path" => $headers => (defined $body ? $body : ()));
    return $ua->start($tx)->res;
}
my %ok = (Authorization => "Bearer $TOKEN", 'X-Hearth-Client' => 'search', 'X-Hearth-Consent' => 'abc123:v1', 'Content-Type' => 'application/json');
my $req = '{"model":"claude-test-1","max_tokens":64,"messages":[{"role":"user","content":"café ☃  spaced   out"}],"z":1, "a":2}';
$req =~ s/\\u00e9/\xc3\xa9/; $req =~ s/\\u2603/\xe2\x98\x83/;        # real UTF-8 bytes on the wire

# ---- healthz, the token, ping -----------------------------------------------------------------------------------
my $r = call(GET => '/healthz');
is $r->code, 200, 'healthz answers without a token'; is $r->json->{db}, 'ok'; is $r->json->{node}, 'hearth-ai1.home.test'; is $r->json->{hearthd}, $Hearth::VERSION;
is $r->headers->header('X-Hearth-Node'), 'hearth-ai1.home.test', 'every answer names the node';
is call(GET => '/v1/ping')->code, 401, 'ping without a token: 401';
is call(GET => '/v1/ping', { Authorization => 'Bearer wrong' })->code, 401, 'a wrong token: 401';
is call(GET => '/v1/ping', { Authorization => $TOKEN })->code, 401, 'a token without Bearer: 401';
$r = call(GET => '/v1/ping', { Authorization => "Bearer $TOKEN", 'X-Hearth-Client' => 'search' });
is $r->code, 200, 'ping with the token'; is_deeply $r->json, { ok => 1, client => 'search' }, '{ ok, client }';
is call(POST => '/v1/messages', { 'X-Hearth-Client' => 'search', 'X-Hearth-Consent' => 'x' }, $req)->code, 401, 'messages without a token: 401 (nothing recorded)';
is scalar @{ $store->{rows} }, 0, 'a refused token leaves no row';

# ---- the headers a request must carry -----------------------------------------------------------------------------
$r = call(POST => '/v1/messages', { %ok, 'X-Hearth-Client' => '' }, $req);
is $r->code, 400, 'no client: 400'; like $r->json->{error}, qr/X-Hearth-Client is required/;
{ my %h = %ok; delete $h{'X-Hearth-Consent'}; $r = call(POST => '/v1/messages', \%h, $req); }
is $r->code, 400, 'no consent header: 400'; like $r->json->{error}, qr/X-Hearth-Consent is required/;
for my $bad ('has space', 'a/b', 'x' x 121, 'quo"te') {
    is call(POST => '/v1/messages', { %ok, 'X-Hearth-Consent' => $bad }, $req)->code, 400, 'a malformed consent tag is refused: ' . substr($bad, 0, 12);
}
is call(POST => '/v1/messages', \%ok, 'not json')->code, 400, 'a body that is not JSON: 400';
is call(POST => '/v1/messages', \%ok, '{"model":"m"}')->code, 400, 'no messages array: 400';
is call(POST => '/v1/messages', \%ok, '[1,2]')->code, 400, 'not an object: 400';
is scalar @seen, 0, 'nothing of that reached the upstream';
is scalar @{ $store->{rows} }, 0, 'and none of it was recorded';

# ---- the pass-through ------------------------------------------------------------------------------------------------
$r = call(POST => '/v1/messages', { %ok, 'X-Hearth-Account' => 'acct-9f2@x' }, $req);
is $r->code, 200, 'the answer';
is scalar @seen, 1, 'one call upstream';
is $seen[0]{body}, $req, 'the body arrived BYTE FOR BYTE (keys in the caller\'s order, odd spacing, UTF-8 untouched)';
is $seen[0]{headers}{'x-api-key'}, 'sk-test-0123456789', 'the key is added by the daemon';
is $seen[0]{headers}{'anthropic-version'}, '2026-10-21', 'the API version is pinned';
is $seen[0]{headers}{'anthropic-beta'}, 'server-side-fallback-2026-07-01', 'and the beta';
is $seen[0]{headers}{'content-type'}, 'application/json';
ok !exists $seen[0]{headers}{authorization}, 'the suite token never goes to Anthropic';
ok !grep({ /hearth/ } keys %{ $seen[0]{headers} }), 'nor does any X-Hearth header';
is $r->json->{id}, 'msg_1', 'the upstream answer comes back'; is $r->json->{model}, 'claude-served-1';
like $r->headers->content_type, qr{^application/json}; like $r->headers->header('X-Hearth-AI-Latency-Ms'), qr/^\d+$/, 'with the latency';

# ---- the accounting row -------------------------------------------------------------------------------------------------
is scalar @{ $store->{rows} }, 1, 'one row';
my $row = $store->{rows}[0];
is_deeply { map { $_ => $row->{$_} } qw(client consent account model model_used status input_tokens output_tokens cache_read_tokens cache_write_tokens max_tokens web_searches) },
    { client => 'search', consent => 'abc123:v1', account => 'acct-9f2@x', model => 'claude-test-1', model_used => 'claude-served-1', status => 200,
      input_tokens => 11, output_tokens => 7, cache_read_tokens => 5, cache_write_tokens => 3, max_tokens => 64, web_searches => 0 }, 'the row: who, under which consent, what, what answered, tokens, cache reads and writes';
ok !defined $row->{error}, 'no error'; like $row->{latency_ms}, qr/^\d+$/, 'latency';
ok !grep({ defined $_ && /spaced|caf/ } values %$row), 'no prompt text in the row';
call(POST => '/v1/messages', { %ok, 'X-Hearth-Account' => 'bad account!' }, $req);
ok !defined $store->{rows}[1]{account}, 'an account key that is not opaque-looking is dropped';

# an upstream error: status and body pass through, the row says why
$script = sub { return { status => 400, body => '{"type":"error","error":{"type":"invalid_request_error","message":"max_tokens: too big"}}' } };
$r = call(POST => '/v1/messages', { %ok, 'X-Hearth-Client' => 'errs' }, $req);
is $r->code, 400, 'Anthropic\'s status is ours'; is $r->body, '{"type":"error","error":{"type":"invalid_request_error","message":"max_tokens: too big"}}', 'and its body, as it came';
is $store->{rows}[-1]{status}, 400; is $store->{rows}[-1]{error}, 'max_tokens: too big', 'the row carries the upstream message';
$script = undef;

# ---- the request budget ----------------------------------------------------------------------------------------------------
my $before = scalar @seen;
my %b = (%ok, 'X-Hearth-Client' => 'budgeted');
is call(POST => '/v1/messages', \%b, $req)->code, 200, "call $_ of 3 passes" for 1 .. 3;
$r = call(POST => '/v1/messages', \%b, $req);
is $r->code, 429, 'the fourth is refused'; like $r->json->{error}, qr/daily request budget reached for budgeted/;
is scalar @seen, $before + 3, 'and never reached Anthropic';
is_deeply { map { $_ => $store->{rows}[-1]{$_} } qw(client consent status error latency_ms model max_tokens) },
    { client => 'budgeted', consent => 'abc123:v1', status => 429, error => 'daily budget', latency_ms => 0, model => 'claude-test-1', max_tokens => 64 }, 'the refusal is a row too (status 429, error)';
is call(POST => '/v1/messages', { %ok, 'X-Hearth-Client' => 'other' }, $req)->code, 200, 'the budget is per client: another client still passes';

# ---- the web-search budget ---------------------------------------------------------------------------------------------------
my $search_req = '{"model":"claude-test-1","max_tokens":9,"messages":[{"role":"user","content":"q"}],"tools":[{"type":"web_search_20260101","name":"web_search"}]}';
$script = sub ($c) { return { body => '{"model":"claude-served-1","usage":{"input_tokens":1,"output_tokens":1,"server_tool_use":{"web_search_requests":1}}}' } };
my %w = (%ok, 'X-Hearth-Client' => 'searcher');
is call(POST => '/v1/messages', \%w, $search_req)->code, 200, 'a search request under the search budget passes';
is $store->{rows}[-1]{web_searches}, 1, 'the searches the answer reports are recorded';
$r = call(POST => '/v1/messages', \%w, $search_req);
is $r->code, 429, 'the next one with a web_search tool is refused'; like $r->json->{error}, qr/daily web-search budget reached for searcher/;
is $store->{rows}[-1]{error}, 'daily search budget', 'recorded as the search budget';
is call(POST => '/v1/messages', \%w, $req)->code, 200, 'a request without the tool is not held to the search budget';
$script = undef;

# ---- no key; transport failure --------------------------------------------------------------------------------------------------
{
    rename "$d/secrets/ai.anthropic.key", "$d/secrets/key.away";
    $r = call(POST => '/v1/messages', { %ok, 'X-Hearth-Client' => 'nokey' }, $req);
    is $r->code, 503, 'no API key: 503'; like $r->json->{error}, qr/no API key/;
    rename "$d/secrets/key.away", "$d/secrets/ai.anthropic.key";
    my $n = @{ $store->{rows} };
    $app->hearth({ %$cfg, features => { ai => { %{ $cfg->{features}{ai} }, upstream => 'http://127.0.0.1:1/v1/messages' } } });
    $r = call(POST => '/v1/messages', { %ok, 'X-Hearth-Client' => 'down' }, $req);
    is $r->code, 502, 'Anthropic unreachable: 502'; is $r->json->{kind}, 'transport'; like $r->json->{error}, qr/could not reach its upstream/;
    is $store->{rows}[-1]{status}, 0, 'recorded with status 0 (never reached)'; ok defined $store->{rows}[-1]{error}, 'and why';
    $app->hearth($cfg);
}
{   # the key changing on disk is seen without a restart
    spew_atomic("$d/secrets/ai.anthropic.key", "sk-rotated-9999999999\n", 0640);
    call(POST => '/v1/messages', { %ok, 'X-Hearth-Client' => 'rot' }, $req);
    is $seen[-1]{headers}{'x-api-key'}, 'sk-rotated-9999999999', 'a new key is used at once';
}

# ---- usage ---------------------------------------------------------------------------------------------------------------------------
is call(GET => '/v1/usage')->code, 401, 'usage needs the token';
$r = call(GET => '/v1/usage?days=7', { Authorization => "Bearer $TOKEN" });
is $r->code, 200; is $r->json->{days}, 7; is_deeply $r->json->{budget}, { requests => 3, web_searches => 1 }, 'the budget'; is $r->json->{rows}[0]{client}, 'search'; is $r->json->{today}[0]{client}, 'search';
is call(GET => '/v1/usage?days=abc', { Authorization => "Bearer $TOKEN" })->json->{days}, 30, 'default: 30 days';

# ---- Hearth::AI::Client against the daemon ---------------------------------------------------------------------------------------------
{
    my %o = (nodes => [$base], token => $TOKEN, ioloop => Mojo::IOLoop->singleton);
    my $c = Hearth::AI::Client->new(cfg => {}, %o);
    ok $c->configured, 'configured: a token and a node';
    my $a = { model => 'claude-test-1', max_tokens => 32, system => 'sys', messages => [ { role => 'user', content => 'hello' } ] };
    my $b = { messages => [ { content => 'hello', role => 'user' } ], system => 'sys', max_tokens => 32, model => 'claude-test-1' };   # the same request, other insertion order
    my $res = $c->messages($a, client => 'clienttest', consent => 'tag-1', account => 'acct1');
    is $res->{status}, 200, 'messages: status'; is $res->{json}{id}, 'msg_1', 'the decoded answer'; like $res->{body}, qr/"id":"msg_1"/, 'and the bytes'; ok ref $res->{headers}, 'the headers';
    my $first = $seen[-1]{body};
    is $first, '{"max_tokens":32,"messages":[{"content":"hello","role":"user"}],"model":"claude-test-1","system":"sys"}', 'canonical JSON: keys sorted at every level';
    $c->messages($b, client => 'clienttest', consent => 'tag-1');
    is $seen[-1]{body}, $first, 'the same request in another key order is the same bytes (the cache prefix matches)';
    is $store->{rows}[-1]{client}, 'clienttest', 'the client name travelled'; is $store->{rows}[-1]{consent}, 'tag-1';
    is $store->{rows}[-2]{account}, 'acct1', 'the account key travelled';
    ok !exists $seen[-1]{headers}{'x-hearth-client'}, 'and stopped at the daemon';
    $c->messages({ %$a, messages => [ { role => 'user', content => "caf\x{e9} \x{2603}" } ] }, client => 'clienttest', consent => 'tag-1');
    is $seen[-1]{body}, qq({"max_tokens":32,"messages":[{"content":"caf\xc3\xa9 \xe2\x98\x83","role":"user"}],"model":"claude-test-1","system":"sys"}), 'characters go out as UTF-8 bytes, once';
    like $c->encode({ n => 3, s => 'x', f => JSON::PP::false() }), qr/\A\{"f":false,"n":3,"s":"x"\}\z/, 'encode: numbers stay numbers, booleans booleans';

    eval { $c->messages($a, client => 'clienttest') }; like $@, qr/^AI request: consent is required/, 'no consent: dies before sending';
    eval { $c->messages($a, consent => 'x') };        like $@, qr/^AI request: client is required/, 'no client: dies';
    eval { $c->messages([], client => 'c', consent => 'x') }; like $@, qr/must be a hash/, 'not a hash: dies';
    my $n = @seen;
    $res = $c->messages($a, client => 'budgeted', consent => 'tag-1');
    is $res->{status}, 429, 'a budget refusal is a result, not a death'; like $res->{json}{error}, qr/budget/; is scalar @seen, $n, '(and upstream untouched)';

    # failover: a dead node first
    my $dead = Hearth::AI::Client->new(cfg => {}, %o, nodes => ['http://127.0.0.1:1', $base]);
    is $dead->messages($a, client => 'failover', consent => 'x')->{status}, 200, 'a node that does not answer: the next one is tried';
    my $none = Hearth::AI::Client->new(cfg => {}, %o, nodes => ['http://127.0.0.1:1', 'http://127.0.0.1:2']);
    eval { $none->messages($a, client => 'clienttest', consent => 'x') }; like $@, qr/^the AI service did not answer: http:\/\/127\.0\.0\.1:1: .*; http:\/\/127\.0\.0\.1:2: /, 'none answers: one line saying so, per node';
    unlike $@, qr/\n./s, 'one line';
    my $wrong = Hearth::AI::Client->new(cfg => {}, %o, token => 'w' x 40);
    is $wrong->messages($a, client => 'clienttest', consent => 'x')->{status}, 401, 'a wrong token comes back as 401';

    # the promise form
    my ($got, $err);
    $c->messages_p($a, client => 'promised', consent => 'tag-p')->then(sub ($r) { $got = $r })->catch(sub ($e) { $err = $e })->wait;
    is $got->{status}, 200, 'messages_p resolves with the same result'; is $store->{rows}[-1]{consent}, 'tag-p';
    ($got, $err) = ();
    $c->messages_p($a, client => 'clienttest')->then(sub { $got = 1 })->catch(sub ($e) { $err = $e })->wait;
    like $err, qr/consent is required/, 'messages_p rejects a bad call with the line'; unlike $err, qr/\n/;
    ($got, $err) = ();
    $none->messages_p($a, client => 'clienttest', consent => 'x')->then(sub { $got = 1 })->catch(sub ($e) { $err = $e })->wait;
    like $err, qr/^the AI service did not answer: /, 'messages_p: no node answered -> rejected';

    my $pg = $c->ping(client => 'cli');
    is $pg->{ok}, 1, 'ping'; is $pg->{client}, 'cli'; is $pg->{url}, $base;
    eval { $wrong->ping }; like $@, qr/refused the token/, 'ping with a wrong token says what is wrong';
    is $c->usage(days => 7)->{days}, 7, 'usage through the client';

    # who is asked, in what order; configured or not
    my $tok = Hearth::AI::Client->new(cfg => {}, token => $TOKEN);
    ok !$tok->configured, 'a token but no node: not configured';
    my $fl = Hearth::AI::Client->new(cfg => { base_domain => 'home.test', fleet => { ai => ['203.0.113.9', '203.0.113.10:9000', '203.0.113.9'] } }, token => $TOKEN);
    is_deeply [ $fl->nodes ], [ 'https://203.0.113.9:8475', 'https://203.0.113.10:9000' ], 'fleet.ai: each entry once, the default port';
    ok $fl->configured;
    mkdir "$d/nosecrets";
    my $nt = do { local $ENV{HEARTH_SECRETS_DIR} = "$d/nosecrets"; Hearth::AI::Client->new(cfg => { fleet => { ai => '203.0.113.9' } }) };
    ok !do { local $ENV{HEARTH_SECRETS_DIR} = "$d/nosecrets"; $nt->configured }, 'nodes but no token: not configured';
    my $self = Hearth::AI::Client->new(cfg => { base_domain => 'home.test', features => { ai => { enabled => 1, address => '203.0.113.5' } }, fleet => { ai => ['203.0.113.9'] } }, token => $TOKEN);
    is_deeply [ $self->nodes ], [ 'https://203.0.113.5:8475', 'https://203.0.113.9:8475' ], 'a node that runs the feature asks itself first';
    my $fn = Hearth::AI::Client->new(cfg => { base_domain => 'home.test', features => { ai => { enabled => 1 } }, fleet => { nodes => ['203.0.113.7', '203.0.113.8'] } }, token => $TOKEN, node_ips => ['198.51.100.2', '203.0.113.8']);
    is_deeply [ $fn->nodes ], ['https://203.0.113.8:8475'], 'itself by its fleet address (the fleet.nodes entry that is this node\'s)';
    my $v6 = Hearth::AI::Client->new(cfg => {}, token => $TOKEN, nodes => ['2001:db8::1']);
    is_deeply [ $v6->nodes ], ['https://[2001:db8::1]:8475'], 'an IPv6 address is bracketed';
    eval { Hearth::AI::Client->new(cfg => {}, token => $TOKEN)->messages($a, client => 'c', consent => 'x') }; like $@, qr/^no AI service configured/, 'no node: dies with what to do';
    { local $ENV{HEARTH_SECRETS_DIR} = "$d/nosecrets"; eval { Hearth::AI::Client->new(cfg => {}, nodes => ['http://127.0.0.1:1'])->messages($a, client => 'c', consent => 'x') }; }
    like $@, qr/^no AI token here/, 'no token: dies with what to do';
    my $fromfile = Hearth::AI::Client->new(cfg => {}, nodes => [$base], ioloop => Mojo::IOLoop->singleton);
    is $fromfile->token, $TOKEN, 'the token is read from the secrets directory';
}

# ---- the accounting SQL (Hearth::AI::Store) ---------------------------------------------------------------------------------------------
{
    package FakeDbh;
    sub new { bless { did => [], arr => [ 5, 2 ] }, shift }
    sub do ($s, $sql, $attr, @bind) { push @{ $s->{did} }, [ $sql, @bind ]; 1 }
    sub selectrow_array ($s, $sql, $attr = undef, @bind) { push @{ $s->{did} }, [ $sql, @bind ]; return @{ $s->{arr} } }
    sub selectall_arrayref ($s, $sql, $attr, @bind) { push @{ $s->{did} }, [ $sql, @bind ]; return [] }
}
my $dbh = FakeDbh->new;
my $st = Hearth::AI::Store->new(dbh => $dbh);
$st->record(client => 'search', consent => 'c1', account => undef, model => 'm', model_used => 'm2', status => 200, error => ('e' x 600), latency_ms => 12,
            input_tokens => 1, output_tokens => 2, cache_read_tokens => 3, cache_write_tokens => 4, max_tokens => 5);
my ($sql, @bind) = @{ $dbh->{did}[-1] };
like $sql, qr/\AINSERT INTO ai\.requests \(client, consent, account, model, model_used, status, error, latency_ms, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, max_tokens, web_searches\) VALUES \((?:\?(?:, )?){14}\)\z/, 'the INSERT names the contract\'s columns, in order';
is scalar @bind, 14, 'fourteen binds';
is_deeply [ @bind[0, 1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13] ], [ 'search', 'c1', undef, 'm', 'm2', 200, 12, 1, 2, 3, 4, 5, 0 ], 'values land in their columns (web_searches defaults to 0)';
is length $bind[6], 500, 'an error is cut to 500 characters';
is_deeply [ $st->today('search') ], [ 5, 2 ], 'today: (requests, web searches) of the client since midnight';
like $dbh->{did}[-1][0], qr/FROM ai\.requests WHERE client = \? AND created_at >= date_trunc\('day', now\(\)\)/, 'scoped to the client and the day'; is $dbh->{did}[-1][1], 'search';
$st->usage(30); like $dbh->{did}[-1][0], qr/FROM ai\.requests WHERE created_at >= date_trunc\('day', now\(\)\) - \(\?::int - 1\) \* interval '1 day'\s+GROUP BY client, day/, 'usage: per client per day'; is $dbh->{did}[-1][1], 30;
for my $f (qw(001_requests 002_web_searches)) { ok -f "$FindBin::Bin/../schema/ai/$f.sql", "migration $f" }
{
    open my $fh, '<', "$FindBin::Bin/../schema/ai/001_requests.sql" or die $!; local $/; my $m = <$fh>;
    my ($cols) = $m =~ /CREATE TABLE IF NOT EXISTS ai\.requests \((.*?)\n\);/s;
    is_deeply [ $cols =~ /^\s{4}(\w+)\s/mg ], [qw(id created_at client consent account model model_used status error latency_ms input_tokens output_tokens cache_read_tokens cache_write_tokens max_tokens)], 'the table\'s columns (web_searches follows in 002)';
    open my $f2, '<', "$FindBin::Bin/../schema/ai/002_web_searches.sql" or die $!; my $m2 = <$f2>;
    like $m2, qr/ADD COLUMN IF NOT EXISTS web_searches integer NOT NULL DEFAULT 0/;
}

# ---- the CLI module -------------------------------------------------------------------------------------------------------------------------
{
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures:\n  ai: { enabled: true, address: 203.0.113.9 }\n  firewall: { enabled: true, trusted_nets: [198.51.100.0/24, 203.0.113.77] }\n");
    my $hc = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $hc }, 'Hearth::CLI';
    my (%health, @runs);
    my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; push @runs, [@cmd]; return (0, '', '') };
    my $mdbh = FakeDbh->new;
    sub mod (%o) { return Hearth::AI->new(cli => $cli, name => 'ai', config => $hc, fcfg => { enabled => 1, address => '203.0.113.9', %{ $o{fcfg} // {} } }, runner => $runner,
        probe => sub { $health{res} // { up => 0, answers => 0, error => 'Connection refused' } }, upstream_probe => sub { $health{upstream} ? (1, undef) : (0, 'timed out') },
        connect => sub { $mdbh }, migrate => sub { () }) }
    sub run_verb ($m, @argv) { my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; $m->{cli}{out} = \*STDOUT; return ($rc, $out, $x) }
    my $m = mod();
    is $m->daemon, 'ai'; is $m->unit, 'hearth-ai.service'; is $m->service_user, 'hearth-ai'; is $m->default_port, 8475;
    is $m->listen, 'https://203.0.113.9:8475', 'listens on the fleet address, port 8475';
    like $m->listen_url, qr{^https://203\.0\.113\.9:8475\?cert=.*/node-fullchain\.crt&key=.*/node\.key$}, 'with the node certificate';
    like $m->listen_url('/run/credentials/hearth-ai.service/tls.key'), qr{&key=/run/credentials/hearth-ai\.service/tls\.key$}, 'the key from the unit\'s credential when it gives one';
    is_deeply [ $m->http_sites ], [], 'no nginx site';
    is_deeply [ $m->firewall_ports ], [ { port => 8475, proto => 'tcp', from => [ '198.51.100.0/24', '203.0.113.77/32' ] } ], 'the firewall: 8475 to the trusted nets only';
    spew_atomic("$d/hearth2.conf", "base_domain: home.test\nfeatures:\n  ai: { enabled: true }\n");
    is_deeply [ mod()->firewall_ports ], [ { port => 8475, proto => 'tcp', from => [ '198.51.100.0/24', '203.0.113.77/32' ] } ];
    { my $nofw = Hearth::AI->new(cli => $cli, name => 'ai', config => Hearth::Config->new(conf_path => "$d/hearth2.conf"), fcfg => { enabled => 1, address => '203.0.113.9' }); is_deeply [ $nofw->firewall_ports ], [], 'no trusted_nets: no hole'; }
    ok $m->can('tls_names') && $m->can('tls_changed'), 'the certificate hooks';

    # the doctor
    unlink "$d/secrets/ai.anthropic.key"; unlink "$d/secrets/ai.token";
    { local $ENV{HEARTH_TLS_DIR} = "$d/tls";
      my $r = mod()->check;
      like join("\n", @{ $r->{problems} }), qr/no Anthropic API key/, 'doctor: no key is a problem';
      like join("\n", @{ $r->{problems} }), qr/no AI token yet/, 'no token too';
      like join("\n", @{ $r->{problems} }), qr/no node certificate yet/, 'no certificate: a problem' }
    spew_atomic("$d/secrets/ai.token", "$TOKEN\n", 0640);
    mkdir "$d/tls"; spew_atomic("$d/tls/node-fullchain.crt", "x"); spew_atomic("$d/tls/node.key", "x", 0600);
    $ENV{HEARTH_TLS_DIR} = "$d/tls";
    my ($rc, $out, $x);
    {   # the key comes from stdin, never from an argument, and is never printed
        local *STDIN; open STDIN, '<', \"sk-from-stdin-abcdef\n";
        ($rc, $out, $x) = run_verb(mod(), 'key');
        is $rc, 0, 'hearth ai key reads stdin' or diag $x;
        unlike $out, qr/sk-from-stdin/, 'and never prints the key'; like $out, qr/the Anthropic API key is set/;
        is Hearth::Util::read_secret("$d/secrets/ai.anthropic.key"), 'sk-from-stdin-abcdef', 'it is in its file';
        is((stat "$d/secrets/ai.anthropic.key")[2] & 07777, (defined((getgrnam 'hearth')[2]) ? 0640 : 0600), 'owner-only, or 0640 root:hearth where the group exists');
    }
    { local *STDIN; open STDIN, '<', \"has a space\n"; ($rc, $out, $x) = run_verb(mod(), 'key'); like $x, qr/does not look like an API key/, 'junk is refused'; unlike $x, qr/has a space/, '(and not echoed)'; }
    { local *STDIN; open STDIN, '<', \""; ($rc, $out, $x) = run_verb(mod(), 'key'); like $x, qr/no Anthropic API key was given on stdin/, 'nothing on stdin: refused'; }
    ($rc, $out, $x) = run_verb(mod(), 'key', 'sk-as-argument-123456'); like $x, qr/^usage: hearth ai key/, 'a key as an argument is a usage error'; unlike $x . $out, qr/sk-as-argument/, '(and never echoed)';

    ($rc, $out, $x) = run_verb(mod(), 'token'); is $rc, 0; unlike $out, qr/\Q$TOKEN\E/, 'token without --show does not print it'; like $out, qr/the AI token is set/;
    ($rc, $out, $x) = run_verb(mod(), 'token', '--show'); is $out, "$TOKEN\n", 'token --show prints it';
    ($rc, $out, $x) = run_verb(mod(), 'token', '--bogus'); like $x, qr/unknown option/, 'token takes --show only';

    $health{res} = { up => 1, answers => 1, hearthd => $Hearth::VERSION, node => 'n.home.test' }; $health{upstream} = 1;
    my $r = mod()->check;
    is_deeply $r->{problems}, [], 'doctor: healthy with key, token, certificate, daemon' or diag explain $r;
    $mdbh->{arr} = [4]; like join("\n", @{ mod()->check->{notes} }), qr/the budget refused 4 requests today/, 'doctor: budget refusals today are a note';
    $mdbh->{arr} = [0];
    $health{res} = { up => 0, answers => 0, error => 'Connection refused' };
    like join("\n", @{ mod()->check->{problems} }), qr/hearth-ai is not answering on https:\/\/203\.0\.113\.9:8475 \(Connection refused/, 'not answering: a problem';
    $health{res} = { up => 1, answers => 1, hearthd => $Hearth::VERSION };
    { my $bad = mod(fcfg => { budget => { requests => 'lots' }, port => 'x' }); like join("\n", @{ $bad->check->{problems} }), qr/budget\.requests must be a whole number/; like join("\n", @{ $bad->check->{problems} }), qr/port must be a number/ }

    ($rc, $out, $x) = run_verb(mod(), 'status'); is $rc, 0, 'status: up, key set, upstream reachable' or diag $x;
    like $out, qr{hearth-ai: answering on https://203\.0\.113\.9:8475}; like $out, qr/upstream: https:\/\/api\.anthropic\.com\/v1\/messages \(reachable\)/; like $out, qr/api key:  set; token: set/; like $out, qr/budget:   2000 requests, 200 web searches/;
    unlike $out, qr/sk-from-stdin/, 'status never shows the key';
    $health{upstream} = 0; ($rc, $out, $x) = run_verb(mod(), 'status'); is $rc, 1, 'upstream unreachable: exit 1'; like $out, qr/NOT reachable: timed out/;
    $health{upstream} = 1;
    { local $cli->{opt}{json} = 1; ($rc, $out, $x) = run_verb(mod(), 'status'); my $j = JSON::PP->new->decode($out); ok $j->{key_set} && $j->{token_set} && $j->{upstream_reachable}, 'status --json'; is $j->{budget}{requests}, 2000; unlike $out, qr/sk-from/ }
    ($rc, $out, $x) = run_verb(mod(), 'usage'); is $rc, 0, 'usage' or diag $x; like $out, qr/nothing asked of the AI service in the last 7 days/;
    ($rc, $out, $x) = run_verb(mod(), 'usage', '--days', '0'); like $x, qr/N is 1 to 365/;
    ($rc, $out, $x) = run_verb(mod(), 'bogus'); like $x, qr/unknown verb/;

    # ping goes through fleet.ai; on a node that only calls the service it works without the feature
    my $pm = mod(); $pm->{client} = Hearth::AI::Client->new(cfg => { base_domain => 'home.test' }, nodes => [$base], ioloop => Mojo::IOLoop->singleton);
    ($rc, $out, $x) = run_verb($pm, 'ping'); is $rc, 0, 'ping' or diag $x; like $out, qr/^ok: the AI service answered at \Q$base\E .*the token is accepted/;
    my $nn = mod(); $nn->{client} = Hearth::AI::Client->new(cfg => {}, token => $TOKEN);
    ($rc, $out, $x) = run_verb($nn, 'ping'); like $x, qr/no AI service to ask: fleet\.ai names no node/, 'ping with nowhere to ask says so';

    # the notes on a node that neither runs nor calls it
    is_deeply [ Hearth::AI::config_warnings({ features => {}, fleet => { ai => ['203.0.113.9'] } }) ], [], 'fleet.ai set: nothing to say';
    is_deeply [ Hearth::AI::config_warnings({ features => { ai => { enabled => 1 } } }) ], [], 'feature on: nothing to say';
    like join('', Hearth::AI::config_warnings({ features => {} })), qr/^no AI service: fleet\.ai names no node and the ai feature is off here/, 'neither: a note';

    # forget: the data it names
    is_deeply [ map { $_->{what} } mod()->data ], [ 'the AI accounting (schema ai)', 'the AI token', 'the Anthropic API key' ];
}

# ---- the module loads before the feature's packages are installed (hearth enable reads it first): no Mojolicious at load
{
    my $out = `$^X -I$FindBin::Bin/../lib -e 'BEGIN { unshift \@INC, sub { die "Mojo needed at load: \$_[1]\\n" if \$_[1] =~ m{^Mojo} ; return } } require Hearth::AI; print "loaded\\n"' 2>&1`;
    is $out, "loaded\n", 'Hearth::AI loads without Mojolicious installed';
}

# ---- the shipped pieces -------------------------------------------------------------------------------------------------------------------------
{
    my $root = "$FindBin::Bin/..";
    my $manifest = do { open my $fh, '<', "$root/features/ai.yml" or die $!; local $/; <$fh> };
    like $manifest, qr/^module: Hearth::AI$/m, 'the manifest names the module'; like $manifest, qr/^requires: \[\]$/m; like $manifest, qr/^units: \[hearth-ai\.service\]$/m; like $manifest, qr/^ports: \[8475\]$/m;
    my $unit = do { open my $fh, '<', "$root/systemd/hearth-ai.service" or die $!; local $/; <$fh> };
    like $unit, qr/^User=hearth-ai$/m, 'the unit runs as hearth-ai'; like $unit, qr/^Group=hearth$/m; like $unit, qr{^ExecStart=/usr/bin/hearth-ai daemon$}m;
    like $unit, qr{^LoadCredential=tls\.key:/etc/hearth/tls/node\.key$}m, 'the private key comes as a credential'; unlike $unit, qr/^\[Install\]/m, 'no [Install]: hearth ties it';
    require Hearth::Join;
    ok((grep { $_ eq 'ai.token' } @{ Hearth::Join::SECRETS() }) && (grep { $_ eq 'ai.anthropic.key' } @{ Hearth::Join::SECRETS() }), 'both secrets travel by hearth export | import');
}

done_testing;
