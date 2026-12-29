package Hearth::API::MCP;
use v5.36;
use B ();
use JSON::PP ();
use Mojo::JSON ();
use Mojo::Promise;
use Mojo::Transaction::HTTP;
use Mojo::Content::Single;
use Mojo::URL;
use Mojo::Util ();
use Mojo::IOLoop;
use Time::HiRes ();
use Hearth;
use Hearth::API::Abilities ();
use Hearth::API::Reference ();
use Hearth::Util ();
use Scalar::Util ();

# The realm's MCP server for one person's own data, at https://api.<base_domain>/mcp (docs/api.md "Apps and AI clients",
# docs/mcp.md): a Model Context Protocol server over the Streamable HTTP transport -- JSON-RPC 2.0 messages POSTed to one
# URL, plain JSON answers -- whose tools are the abilities of the API, one tool per ability the caller's token may use,
# run as the account the token belongs to. A Claude on a phone, a laptop or claude.ai adds the URL, gets a 401 that names
# the protected-resource metadata, registers itself with the login service, sends the person to sign in and consent,
# and from then on lists the person's notes and mail, files a document in their drive, makes an event -- within the
# scopes the person allowed. It is not `hearth mcp` (Hearth::MCP, the operator's server on stdin/stdout over ssh, whose
# tools are the CLI's verbs on a node): that one runs the realm, this one acts as one account.
#
#   POST /mcp     a JSON-RPC request, notification or (2025-03-26) batch, with Authorization: Bearer <token>; the answer is
#                 application/json (one response, or an array for a batch), 202 and no body for notifications alone. Without
#                 a token, or with a dead one: 401 and `WWW-Authenticate: Bearer resource_metadata="https://api.<bd>/.well-known/
#                 oauth-protected-resource"` -- what makes an MCP client start the OAuth flow (RFC 9728).
#   GET  /mcp     405: the server opens no stream of its own (no server-initiated messages, no sessions -- stateless on purpose,
#   DELETE /mcp   so three API nodes behind the edge answer alike; MCP-Session-Id is never issued)
#
# The methods: initialize (protocol versions 2025-06-18 and 2025-03-26; another asked for is answered with 2025-06-18),
# notifications/initialized, ping, tools/list, tools/call, resources/list, resources/read (the reference: llms.txt,
# getting-started.md, apps-and-ai-clients.md, reference.md), resources/templates/list (none), prompts/list and prompts/get
# (getting-started), logging/setLevel (accepted, nothing kept). Anything else is -32601.
#
# The tools. Hearth::API::Abilities::visible(@roles) filtered by the token: an ability for anyone (the sign-in) is no tool;
# the auth group (sessions, passwords, personal tokens, the second factor, the connected apps) is the person's own and is
# never a tool -- an AI client must not change a password or mint a token that outlives its consent; a read token sees
# the read abilities alone, a write token the write ones too; the admin abilities appear with the one-hour admin token
# alone (an app's token never is one); an ability that carries bytes in or out (mcp => 0 on its record: a download, an
# upload) is left out. The tool is named by the ability's id (calendar-events), its input schema is made from the
# record's params (name, type from the example, required; a raw JSON body as `body`), and a call is the ability's own
# handler run in-process: a request is built from the arguments and dispatched through the app's routes -- the same
# guards, the same audit, the same words -- never over HTTP. The answer comes back as content [{type: text, text: the
# JSON}] with the decoded object as structuredContent; a 4xx or 5xx is isError with the API's sentence. Every call is
# audited (mcp.call: the tool, the status, the time) on top of what the ability itself records.

use constant VERSIONS => [qw(2025-06-18 2025-03-26)];
use constant DEFAULT_VERSION => '2025-06-18';
use constant CALL_SECONDS => 60;
use constant RESOURCE_PREFIX => 'hearth://api/';

my %RESOURCES = (
    'llms.txt'               => { title => 'The index of abilities', mimeType => 'text/plain', description => 'One line per ability of the API this account may use: title, method, path, who, a link to its page.' },
    'getting-started.md'     => { title => 'Getting started', mimeType => 'text/markdown', description => 'The token, the Bearer header, the statuses, the scopes, hearth-cli.' },
    'apps-and-ai-clients.md' => { title => 'Apps and AI clients', mimeType => 'text/markdown', description => 'OAuth 2.1 for apps, the consent page, the connected apps, this MCP server.' },
    'reference.md'           => { title => 'The reference', mimeType => 'text/markdown', description => 'Every ability on one page: parameters, examples, notes.' },
);
my @RESOURCE_ORDER = ('llms.txt', 'getting-started.md', 'apps-and-ai-clients.md', 'reference.md');

sub register ($class, $app) {
    my $r = $app->routes;
    $r->any('/mcp')->to(cb => sub ($c) { handle($c) })->name('mcp');
    return 1;
}

sub metadata_url ($app) { return 'https://api.' . $app->base_domain . '/.well-known/oauth-protected-resource' }

# ---- the transport -------------------------------------------------------------------------------------------------------

sub handle ($c) {
    my $app = $c->app;
    $c->res->headers->cache_control('no-store');
    my $m = $c->req->method;
    unless ($m eq 'POST') {
        $c->res->headers->allow('POST');
        return $c->api_error(405, $m eq 'DELETE' ? 'this server keeps no sessions: there is nothing to end' : 'this server opens no stream of its own: POST your JSON-RPC messages here');
    }
    # a browser-based client from elsewhere is refused (DNS rebinding; the API sends no CORS headers anyway)
    if (defined(my $origin = $c->req->headers->origin)) {
        my ($host) = $origin =~ m{^https?://([^/:]+)} ? lc $1 : ('');
        my $bd = $app->base_domain;
        return $c->api_error(403, 'this origin may not use the server') unless length $host && ($host eq $bd || $host =~ /\.\Q$bd\E$/);
    }
    # the token: the API's guard, and the header that tells an MCP client where to start the OAuth flow when there is none
    my $me = $c->need('read');
    unless ($me) { $c->res->headers->www_authenticate('Bearer resource_metadata="' . metadata_url($app) . '"'); return }
    if (defined(my $v = $c->req->headers->header('MCP-Protocol-Version'))) {
        return $c->api_error(400, "this server speaks the protocol versions @{[ join ', ', @{ +VERSIONS } ]}, not $v") unless grep { $_ eq $v } @{ +VERSIONS };
    }
    my $body = $c->req->body // '';
    my $msg = length $body ? eval { Mojo::JSON::decode_json($body) } : undef;
    return $c->render(json => error_of(undef, -32700, 'Parse error: ' . ($@ ? Hearth::Util::errmsg($@) : 'the body is empty')), status => 400) unless defined $msg;
    my @msgs = ref $msg eq 'ARRAY' ? @$msg : ($msg);
    return $c->render(json => error_of(undef, -32600, 'Invalid Request: an empty batch'), status => 400) unless @msgs;
    $c->render_later;
    $c->inactivity_timeout(CALL_SECONDS + 10);
    my @p = map { handle_one($c, $me, $_) } @msgs;
    Mojo::Promise->all(@p)->then(sub (@results) {
        my @out = grep { defined } map { $_->[0] } @results;
        return $c->rendered(202) unless @out;      # notifications and responses alone: accepted, nothing to say
        return $c->render(json => (ref $msg eq 'ARRAY' ? \@out : $out[0]));
    })->catch(sub ($e) {
        $app->log->error('mcp: ' . Hearth::Util::errmsg($e));
        $c->render(json => error_of(undef, -32603, 'Internal error: ' . Hearth::Util::errmsg($e)), status => 500);
    });
    return;
}

# one message -> a promise of its JSON-RPC response (undef for a notification or a response from the client)
sub handle_one ($c, $me, $msg) {
    return Mojo::Promise->resolve(error_of(undef, -32600, 'Invalid Request: not an object')) unless ref $msg eq 'HASH';
    my $id = $msg->{id};
    return Mojo::Promise->resolve(error_of(undef, -32600, 'Invalid Request: id must be a string or a number')) if exists $msg->{id} && (!defined $id || ref $id);
    unless (exists $msg->{method}) {
        return Mojo::Promise->resolve(undef) if exists $msg->{result} || exists $msg->{error};
        return Mojo::Promise->resolve(error_of($id, -32600, 'Invalid Request: no method'));
    }
    return Mojo::Promise->resolve(error_of($id, -32600, 'Invalid Request: jsonrpc must be "2.0"')) unless ($msg->{jsonrpc} // '') eq '2.0';
    my $method = $msg->{method};
    return Mojo::Promise->resolve(error_of($id, -32600, 'Invalid Request: method must be a string')) if !defined $method || ref $method;
    my $params = $msg->{params} // {};
    return Mojo::Promise->resolve(error_of($id, -32600, 'Invalid Request: params must be an object')) unless ref $params eq 'HASH';
    my $notification = !exists $msg->{id};
    my ($res, $err);
    { local $@; $res = eval { dispatch($c, $me, $method, $params) }; $err = $@ }
    my $p = $err ? Mojo::Promise->reject($err) : (Scalar::Util::blessed($res) && $res->isa('Mojo::Promise')) ? $res : Mojo::Promise->resolve($res);
    return $p->then(sub ($result) { return $notification || !defined $result ? undef : { jsonrpc => '2.0', id => $id, result => $result } })
             ->catch(sub ($e) {
                 return undef if $notification;
                 return error_of($id, $e->{code}, $e->{message}, $e->{data}) if ref $e eq 'Hearth::API::MCP::Error';
                 $c->app->log->error("mcp: $method: " . Hearth::Util::errmsg($e));
                 return error_of($id, -32603, 'Internal error: ' . Hearth::Util::errmsg($e));
             });
}
sub error_of ($id, $code, $message, $data = undef) { return { jsonrpc => '2.0', id => $id, error => { code => $code, message => $message, (defined $data ? (data => $data) : ()) } } }
sub fail ($code, $message, $data = undef) { die bless { code => $code, message => $message, data => $data }, 'Hearth::API::MCP::Error' }

# ---- the methods ------------------------------------------------------------------------------------------------------------

sub dispatch ($c, $me, $method, $params) {
    return initialize($c, $me, $params) if $method eq 'initialize';
    return undef if $method =~ m{^notifications/};
    return {} if $method eq 'ping';
    return { tools => [ map { tool_json($_) } tools_for($c->app, $me) ] } if $method eq 'tools/list';
    return tools_call($c, $me, $params) if $method eq 'tools/call';
    return { resources => [ resources($c->app) ] } if $method eq 'resources/list';
    return resources_read($c, $me, $params) if $method eq 'resources/read';
    return { resourceTemplates => [] } if $method eq 'resources/templates/list';
    return { prompts => [ prompt_json() ] } if $method eq 'prompts/list';
    return prompts_get($c, $me, $params) if $method eq 'prompts/get';
    return {} if $method eq 'logging/setLevel';
    fail(-32601, "Method not found: $method");
}

sub initialize ($c, $me, $params) {
    my $want = $params->{protocolVersion};
    my $v = (defined $want && !ref $want && grep { $_ eq $want } @{ +VERSIONS }) ? $want : DEFAULT_VERSION;
    my $info = ref $params->{clientInfo} eq 'HASH' ? $params->{clientInfo} : {};
    my $who = join ' ', grep { defined && !ref && length } @$info{qw(name version)};
    $c->app->log->info('mcp: initialize' . (length $who ? " from $who" : '') . ' as ' . Hearth::Util::one_line($me->{email}) . " ($me->{kind}, $me->{scope})");
    return { protocolVersion => $v, capabilities => { tools => { listChanged => JSON::PP::false }, resources => { subscribe => JSON::PP::false, listChanged => JSON::PP::false }, prompts => { listChanged => JSON::PP::false } },
             serverInfo => { name => 'Hearth', title => 'Hearth', version => $Hearth::VERSION }, instructions => instructions($c->app, $me) };
}

sub instructions ($app, $me) {
    my $bd = $app->base_domain;
    my @tools = tools_for($app, $me);
    my $scope = $me->{scope} // 'write';
    my $kind = $me->{kind} // '';
    my $what = $kind eq 'admin' ? 'the one-hour admin token: the administrator\'s abilities are tools too' : $scope eq 'read' ? "a read token: the tools that look, none that change anything" : 'a write token: the tools that look and the ones that change things, never the administrator\'s';
    return join "\n",
        "Hearth at $bd, acting as $me->{email} ($what; " . scalar(@tools) . ' tools).',
        "Every tool is one ability of the Hearth API at https://api.$bd/api/v1, run as this account with its rules: the tool's description names the HTTP call it stands for, and its parameters are the call's. A list comes back as {items: [...], total: N} with `next` when there is more; a thing as its fields; times are ISO 8601 in UTC. A refusal is isError with the API's sentence in plain words -- read it and stop, do not retry a 4xx blindly.",
        'Mail is read and sent as the person (headers and text, no attachments out); files, notes, calendar and contacts go through their apps with the person\'s own permissions. Downloads and uploads of bytes are not tools: the API itself carries those.',
        'The account\'s own doors -- password, sessions, personal tokens, the second factor, the connected apps -- are never tools here: the person does those on their account page.',
        'Resources: hearth://api/llms.txt (the index), hearth://api/getting-started.md, hearth://api/apps-and-ai-clients.md, hearth://api/reference.md -- the API reference as this account may use it.';
}

# ---- the tools ----------------------------------------------------------------------------------------------------------------

my %RANK = (read => 1, write => 2, admin => 3);
# the abilities the token may run as tools: see the comment at the top
sub tools_for ($app, $me) {
    my $rank = $RANK{ $me->{scope} // 'write' } // 0;
    my $admin = ($me->{kind} // '') eq 'admin' && $rank >= $RANK{admin} && Hearth::API::Abilities::is_admin($me->{roles});
    return grep {
        my $a = $_;
        $a->{who} ne 'anyone' && $a->{path} !~ m{^/auth(?:/|$)} && !(exists $a->{mcp} && !$a->{mcp})
            && ($a->{who} eq 'admin' ? $admin : ($RANK{ $a->{scope} // 'read' } // 0) <= $rank)
    } @{ $app->abilities };
}
sub tool_for ($app, $me, $name) { my ($t) = grep { $_->{id} eq $name } tools_for($app, $me); return $t }

# the JSON type of a record's example: a number stays a number, a true/false a boolean, a list an array; anything else a string
sub type_of ($ex) {
    return 'string' unless defined $ex;
    return 'array' if ref $ex eq 'ARRAY';
    return 'object' if ref $ex eq 'HASH';
    return 'boolean' if JSON::PP::is_bool($ex) || (ref $ex eq 'SCALAR' && ($$ex eq '1' || $$ex eq '0'));
    my $f = B::svref_2object(\$ex)->FLAGS;
    return 'integer' if ($f & B::SVf_IOK) && !($f & B::SVf_POK);
    return 'number'  if ($f & B::SVf_NOK) && !($f & B::SVf_POK);
    return 'string';
}
sub schema_for ($a) {
    my (%prop, @req);
    for my $p (@{ $a->{params} // [] }) {
        next if ($p->{type} // '') eq 'file';     # a multipart part carrying a file: a tool sends no bytes (the record's other fields stand)
        my $type = type_of($p->{example});
        my %s = (type => $type, description => ($p->{about} // '') . " (in the $p->{in})");
        $s{items} = { type => 'string' } if $type eq 'array';
        $prop{ $p->{name} } = \%s;
        push @req, $p->{name} if $p->{required};
    }
    if (!@{ $a->{params} // [] } && defined $a->{body} && length $a->{body} && !defined $a->{body_type}) {
        $prop{body} = { type => 'object', description => 'The request body as the ability\'s page shows it: ' . Hearth::API::Reference::one_line($a->{body}) };
    }
    return { type => 'object', properties => \%prop, (@req ? (required => \@req) : ()), additionalProperties => JSON::PP::false };
}
sub tool_json ($a) {
    my $d = $a->{summary};
    $d .= "\n\n$a->{description}" if defined $a->{description} && length $a->{description};
    $d .= "\n\nHTTP: $a->{method} " . Hearth::API::Reference::show_path($a) . " ($a->{who}" . ($a->{scope} ? ", scope $a->{scope}" : '') . ').';
    $d .= "\n\n" . join("\n", map { "- $_" } @{ $a->{notes} }) if @{ $a->{notes} // [] };
    my $m = $a->{method};
    return { name => $a->{id}, title => $a->{title}, description => $d, inputSchema => schema_for($a),
             annotations => { title => $a->{title}, readOnlyHint => ($m eq 'GET' ? JSON::PP::true : JSON::PP::false), destructiveHint => ($m eq 'DELETE' ? JSON::PP::true : JSON::PP::false),
                              idempotentHint => ($m =~ /^(?:GET|PUT|DELETE)$/ ? JSON::PP::true : JSON::PP::false), openWorldHint => JSON::PP::false } };
}

# the request an ability's handler gets for these arguments: (path, query, body) -- a path placeholder from its argument
# (required), a query parameter as ?name=value, a body parameter in a JSON object; `body` as the whole body when the record
# takes one. Dies -32602 on what is missing or wrong.
sub request_parts ($a, $args) {
    my %known = map { $_->{name} => $_ } grep { ($_->{type} // '') ne 'file' } @{ $a->{params} // [] };
    my $raw_body = !@{ $a->{params} // [] } && defined $a->{body} && length $a->{body} ? 1 : 0;
    for my $k (sort keys %$args) { fail(-32602, "Invalid params: unknown argument $k") unless $known{$k} || ($raw_body && $k eq 'body') }
    my $path = $a->{path};
    my (@q, %body);
    for my $p (grep { ($_->{type} // '') ne 'file' } @{ $a->{params} // [] }) {
        my $v = $args->{ $p->{name} };
        fail(-32602, "Invalid params: $p->{name} is required") if $p->{required} && (!defined $v || (!ref $v && !length $v));
        next unless defined $v;
        if ($p->{in} eq 'path') {
            fail(-32602, "Invalid params: $p->{name} is one value") if ref $v;
            my $esc = Mojo::Util::url_escape(Mojo::Util::encode('UTF-8', "$v"), '^A-Za-z0-9\-._~@');
            $path =~ s/[:#*]\Q$p->{name}\E(?![\w])/$esc/ or fail(-32602, "Invalid params: $p->{name} is not in the path");
        }
        elsif ($p->{in} eq 'query') {
            fail(-32602, "Invalid params: $p->{name} is one value") if ref $v;
            push @q, $p->{name} . '=' . Mojo::Util::url_escape(Mojo::Util::encode('UTF-8', JSON::PP::is_bool($v) ? ($v ? 1 : 0) : "$v"));
        }
        else { $body{ $p->{name} } = $v }
    }
    fail(-32602, 'Invalid params: the path still has a placeholder') if $path =~ /[:#*][A-Za-z_]/;
    my $body = $raw_body ? (ref $args->{body} eq 'HASH' ? $args->{body} : fail(-32602, 'Invalid params: body is an object')) : (%body ? \%body : undef);
    $body = undef if $a->{method} eq 'GET';
    return ($path, join('&', @q), $body);
}

# the call: the ability's own route, dispatched in-process (Hearth::API::App's guards and handler, the audit, the words), the
# answer gathered as it is rendered -- at once for a handler that renders, piece by piece for one that streams (the relay) --
# and turned into the tool result. A promise.
sub tools_call ($c, $me, $params) {
    my $name = $params->{name};
    fail(-32602, 'Invalid params: name must be a string') unless defined $name && !ref $name;
    my $a = tool_for($c->app, $me, $name) or fail(-32602, "Unknown tool: $name" . (tool_exists($c->app, $name) ? ' (not for this token: it needs more scope, the admin token, or it is no tool at all)' : ''));
    my $args = $params->{arguments} // {};
    fail(-32602, 'Invalid params: arguments must be an object') unless ref $args eq 'HASH';
    my ($path, $query, $body) = request_parts($a, $args);
    my $t0 = [ Time::HiRes::gettimeofday ];
    return run_ability($c, $a, $path, $query, $body)->then(sub ($res) {
        my ($status, $type, $bytes) = @$res;
        my $ms = int(Time::HiRes::tv_interval($t0) * 1000);
        my $ok = $status >= 200 && $status < 300 ? 1 : 0;
        $c->audit('mcp.call', tool => $name, status => $status, ms => $ms);
        $c->app->log->info(sprintf 'mcp: tools/call %s -> %s in %d ms (%s)', $name, $status, $ms, Hearth::Util::one_line($me->{email}));
        my $data = ($type // '') =~ m{json} ? eval { Mojo::JSON::decode_json($bytes) } : undef;
        my %result = (isError => ($ok ? JSON::PP::false : JSON::PP::true));
        if (defined $data) {
            my $text = JSON::PP->new->canonical->encode($data);
            $text = "$status: " . ($data->{error} // $text) if !$ok && ref $data eq 'HASH';
            $result{content} = [ { type => 'text', text => $text } ];
            $result{structuredContent} = ref $data eq 'HASH' ? $data : { result => $data };
        }
        else {
            $result{content} = [ { type => 'text', text => $ok ? sprintf('%d bytes of %s (the answer is not JSON)', length($bytes // ''), $type // 'an unknown type') : "$status: " . Hearth::Util::one_line($bytes // '', 200) } ];
        }
        return \%result;
    });
}
sub tool_exists ($app, $name) { return (grep { $_->{id} eq $name } @{ $app->abilities }) ? 1 : 0 }

# a request built from the parts, dispatched through the app ($app->handler: the routes, the guards, the handler) with the
# caller's Authorization header and address; resolves [status, content type, body bytes] once the response is complete
sub run_ability ($c, $a, $path, $query, $body) {
    my $app = $c->app;
    my $p = Mojo::Promise->new;
    my $tx = Mojo::Transaction::HTTP->new;
    my $req = $tx->req;
    $req->method($a->{method});
    $req->url(Mojo::URL->new('/api/v1' . $path));
    $req->url->query($query) if length $query;
    $req->url->base($c->req->url->base->clone);
    my $h = $req->headers;
    $h->authorization($c->req->headers->authorization);
    $h->accept('application/json');
    $h->user_agent('hearth-mcp/' . $Hearth::VERSION . ' (' . ($c->req->headers->user_agent // '') . ')');
    $h->header('X-Forwarded-For' => $c->tx->remote_address);
    $h->header('X-Hearth-MCP' => 1);      # an ability may answer a tool differently (mail-raw: base64 in JSON under a smaller cap); a client sending it only gets less
    if (defined $body) { $h->content_type('application/json'); $req->body(Mojo::JSON::encode_json($body)) }
    $tx->remote_address($c->tx->remote_address);
    my ($done, $buf, $off) = (0, '', 0);
    my $finish = sub ($bytes) {
        return if $done++;
        my $res = $tx->res;
        # a streamed answer in chunked form: take the chunks apart
        if ($res->content->is_chunked) { my $pc = Mojo::Content::Single->new; $pc->headers->transfer_encoding('chunked'); $pc->parse_body($bytes); $bytes = $pc->asset->slurp }
        $p->resolve([ $res->code // 500, $res->headers->content_type, $bytes ]);
    };
    my $check = sub {
        return if $done;
        my $res = $tx->res;
        return unless $res->code;                        # nothing rendered yet
        my $content = $res->content;
        return $finish->($res->body) unless $content->is_dynamic;
        while (1) {
            my $chunk = $content->get_body_chunk($off);
            return unless defined $chunk;                # more to come
            return $finish->($buf) unless length $chunk; # the end
            $buf .= $chunk; $off += length $chunk;
        }
    };
    $tx->on(resume => $check);
    my $tid = Mojo::IOLoop->timer(CALL_SECONDS, sub { return if $done++; $p->reject(bless { code => -32000, message => 'the call took too long' }, 'Hearth::API::MCP::Error') });
    eval { $app->handler($tx); 1 } or do { my $e = $@; Mojo::IOLoop->remove($tid); return Mojo::Promise->reject($e) };
    $check->();
    return $p->finally(sub { Mojo::IOLoop->remove($tid) });
}

# ---- the resources and the prompt ----------------------------------------------------------------------------------------------

sub resources ($app) {
    return map { { uri => RESOURCE_PREFIX . $_, name => $_, title => $RESOURCES{$_}{title}, description => $RESOURCES{$_}{description}, mimeType => $RESOURCES{$_}{mimeType} } } @RESOURCE_ORDER;
}
# the file as the daemon serves it to this account (the admin set, or the user set under user/)
sub reference_file ($c, $me, $name) {
    my $dir = $c->app->docs_dir . (Hearth::API::Abilities::is_admin($me->{roles}) ? '' : '/user');
    my $path = "$dir/$name";
    return -f $path ? Hearth::Util::slurp($path) : undef;
}
sub resources_read ($c, $me, $params) {
    my $uri = $params->{uri};
    fail(-32602, 'Invalid params: uri must be a string') unless defined $uri && !ref $uri;
    my ($name) = $uri =~ /^\Q${\ RESOURCE_PREFIX}\E([a-z0-9][a-z0-9.-]*)$/;
    fail(-32002, "Resource not found: $uri", { uri => $uri }) unless defined $name && $RESOURCES{$name};
    my $text = reference_file($c, $me, $name);
    fail(-32002, "Resource not found: $uri (the reference is not written yet: sudo hearth api docs)", { uri => $uri }) unless defined $text;
    return { contents => [ { uri => $uri, mimeType => $RESOURCES{$name}{mimeType}, text => $text } ] };
}
sub prompt_json { return { name => 'getting-started', title => 'Getting started with Hearth', description => 'How this account\'s Hearth API works: the token, the shapes, the scopes -- read it before the first tool call.', arguments => [] } }
sub prompts_get ($c, $me, $params) {
    my $name = $params->{name} // '';
    fail(-32602, "Invalid params: unknown prompt $name") unless $name eq 'getting-started';
    my $text = reference_file($c, $me, 'getting-started.md') // 'The reference is not written yet (sudo hearth api docs on the API node).';
    return { description => prompt_json()->{description}, messages => [ { role => 'user', content => { type => 'text', text => $text } } ] };
}

1;
