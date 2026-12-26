# hearth mcp: the Model Context Protocol server over stdio -- the handshake of both protocol
# generations (initialize for 2025-xx clients, server/discover + per-request _meta for
# 2026-07-28), ping, the tool table generated from a module's verbs (names, read/write, the input
# schemas parsed from the args strings), tools/call of reads, writes refused until the config
# opens them, the never list, a dying verb as isError, the JSON-RPC errors, the resources (a
# manual, the status, the config with its secrets masked), the audit line, and the real binary
# driven through pipes.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
use IPC::Open3 qw(open3);
use File::Spec ();
use JSON::PP ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic slurp run_cmd redact);
use Hearth::CLI;
use Hearth::MCP;
use Hearth::MCP::Tools;

my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state docs lib);
make_path("$d/lib/Hearth/Module");
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nsmtp:\n  user: bob\n  password: hunter2\n  password_file: /etc/x\n");
spew_atomic("$d/features/web.yml", "name: web\nsummary: w\npackages: [nginx]\nunits: [nginx.service]\n");
spew_atomic("$d/features/demo.yml", "name: demo\nsummary: a module\nmodule: Hearth::Module::Demo\n");
spew_atomic("$d/features/off.yml", "name: off\nsummary: not enabled\nmodule: Hearth::Module::Demo\ncommand: offc\n");
spew_atomic("$d/config.d/demo.yml", "features:\n  demo:\n    enabled: true\n    token: abc123\n");
spew_atomic("$d/docs/mcp.md", "# mcp -- the server\n\nwords about it\n");
spew_atomic("$d/docs/notes.md", "# notes -- one person's notes\n\nmore words\n");
spew_atomic("$d/README.md", "# Hearth\n\nthe readme\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_DOCS_DIR} = "$d/docs"; $ENV{HEARTH_MCP_AUDIT} = "$d/audit.log";

# the demo module, as a file so that the binary driven through pipes below loads it too; its verbs
# cover the shapes of args strings the real modules use
my $demo = <<'EOF';
package Hearth::Module::Demo;
use v5.36;
use parent 'Hearth::Module';
sub verbs ($self) {
    return (
        { name => 'hello',  args => '[--shout] [<who>]', summary => 'greet', code => 'cmd_hello', read => 1 },
        { name => 'shares', args => '[<email>] [--json]', summary => 'the shares', code => 'cmd_shares', read => 1 },
        { name => 'nodes',  args => '<node>...', summary => 'nodes', code => 'cmd_echo', read => 1 },
        { name => 'ns',     args => '<domain>', summary => 'the nameservers', code => 'cmd_echo', read => 1 },
        { name => 'ns',     args => '<domain> set <ns1> <ns2> [<ns3>...]', summary => 'use these nameservers', code => 'cmd_echo' },
        { name => 'quota',  args => '<email> [<size>|default]', summary => 'a limit', code => 'cmd_echo', root => 1 },
        { name => 'role',   args => '<email> grant|revoke <role>', summary => 'change roles', code => 'cmd_echo', root => 1 },
        { name => 'import', args => '<email> <dir> [--into <subfolder>] [--replace] [--dry-run]', summary => 'copy in', code => 'cmd_import', root => 1 },
        { name => 'invite', args => '<email> [--name <display name>] [--role <role>]... [--mail]', summary => 'invite', code => 'cmd_echo', root => 1 },
        { name => 'exempt', args => '[--json]', summary => 'the exemptions', code => 'cmd_shares', read => 1 },
        { name => 'exempt', args => 'add <address|network> [--hours N|--days N] [--reason TEXT]', summary => 'exempt one', code => 'cmd_echo' },
        { name => 'challenge', args => 'set <name> <value> | clear <name>', summary => 'a proof', code => 'cmd_echo' },
        { name => 'feed',   args => 'spam|ham < message', summary => 'learn from stdin', code => 'cmd_echo' },
        { name => 'fail',   summary => 'dies', code => 'cmd_fail', read => 1 },
        { name => 'leak',   summary => 'prints past the object', code => 'cmd_leak', read => 1 },
        { name => 'touch',  summary => 'needs root', code => 'cmd_touch', root => 1 },
    );
}
sub cmd_hello ($self, @args) {
    my $o = $self->getopts(\@args, 'shout');
    my $who = shift @args // 'world';
    die "usage: hearth demo hello [<who>]\n" if @args;
    my $msg = "hello $who";
    $msg = uc $msg if $o->{shout};
    $self->say($msg);
    return 0;
}
sub cmd_shares ($self, @args) {
    my $email = shift @args;
    my $data = { shares => [ { email => $email // 'everyone', token => 'tok-1', count => 2 } ] };
    if ($self->opt('json')) { $self->json($data); return 0 }
    $self->say("shares of " . ($email // 'everyone') . ": 1");
    return 0;
}
sub cmd_echo ($self, @args) { $self->say(join ' ', 'argv:', @args, ($self->dry_run ? '(dry run)' : ())); return 0 }
sub cmd_import ($self, @args) { my $o = $self->getopts(\@args, 'into=s', 'replace'); $self->say(join ' ', 'argv:', @args, (map { "--$_=$o->{$_}" } sort keys %$o), ($self->dry_run ? '(dry run)' : ())); return 0 }
sub cmd_fail ($self, @) { $self->say('half way'); die "demo: it broke\n" }
sub cmd_leak ($self, @) { print STDOUT "straight to stdout\n"; system('echo', 'from a child'); $self->say_err('a warning'); return 1 }
sub cmd_touch ($self, @) { $self->say('touched'); return 0 }
1;
EOF
spew_atomic("$d/lib/Hearth/Module/Demo.pm", $demo);
unshift @INC, "$d/lib";

my $J = JSON::PP->new->utf8->canonical;
my @audit;
my $quiet = ''; open my $QUIET, '>', \$quiet or die;   # the server's own stderr notes, kept out of the test output
sub server (%o) { return Hearth::MCP->new(cli => Hearth::CLI->new, audit => sub ($l) { push @audit, $l }, err => $QUIET, %o) }
sub ask ($mcp, $method, $params = undef, %o) {       # one request -> the decoded reply
    my %m = (jsonrpc => '2.0', method => $method, (exists $o{id} ? (id => $o{id}) : (id => 1)), (defined $params ? (params => $params) : ()));
    my @r = $mcp->handle_line($J->encode(\%m) . "\n");
    return $r[0];
}
sub modern ($params = {}) { return { %$params, _meta => { 'io.modelcontextprotocol/protocolVersion' => '2026-07-28', 'io.modelcontextprotocol/clientCapabilities' => {}, 'io.modelcontextprotocol/clientInfo' => { name => 'test', version => '1' } } } }
sub set_conf ($mcp_block) { spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nsmtp:\n  user: bob\n  password: hunter2\n  password_file: /etc/x\n$mcp_block") }

# ---- the handshake, both generations
my $mcp = server();
for my $v (qw(2025-11-25 2025-06-18 2025-03-26)) {
    my $r = ask($mcp, 'initialize', { protocolVersion => $v, capabilities => {}, clientInfo => { name => 'tester', version => '0' } }, id => "i-$v");
    is $r->{result}{protocolVersion}, $v, "initialize: a client speaking $v gets $v back";
    is $r->{id}, "i-$v", 'the id comes back as given';
}
my $r = ask($mcp, 'initialize', { protocolVersion => '1999-01-01', capabilities => {} });
is $r->{result}{protocolVersion}, '2025-11-25', 'a version we do not know is answered with our newest handshake revision';
is $r->{result}{serverInfo}{name}, 'hearth', 'serverInfo'; is $r->{result}{serverInfo}{version}, $Hearth::VERSION, 'the hearthd version';
is_deeply $r->{result}{capabilities}, { tools => {}, resources => {} }, 'tools and resources, no notifications';
like $r->{result}{instructions}, qr/read-only/, 'the instructions say the server is read-only';
like $r->{result}{instructions}, qr/hearth logs mcp/, 'and where the audit goes';
ok !exists $r->{result}{resultType}, 'a legacy result carries no resultType';
is_deeply [ $mcp->handle_line('{"jsonrpc":"2.0","method":"notifications/initialized"}' . "\n") ], [], 'notifications/initialized gets no reply';
is_deeply ask($mcp, 'ping')->{result}, {}, 'ping -> {}';

$r = ask($mcp, 'server/discover', modern());
is_deeply $r->{result}{supportedVersions}, ['2026-07-28'], 'server/discover names the modern revision';
is $r->{result}{resultType}, 'complete', 'a modern result says resultType complete';
is $r->{result}{_meta}{'io.modelcontextprotocol/serverInfo'}{name}, 'hearth', 'and carries serverInfo in _meta';
ok $r->{result}{ttlMs} > 0 && $r->{result}{cacheScope} eq 'private', 'cacheable';
$r = ask($mcp, 'server/discover');
is $r->{result}{resultType}, 'complete', 'a discover probe without _meta (a dual-era client) is answered too';
$r = ask($mcp, 'tools/list', { _meta => { 'io.modelcontextprotocol/protocolVersion' => '2027-01-01', 'io.modelcontextprotocol/clientCapabilities' => {} } });
is $r->{error}{code}, -32022, 'a modern request with a version we do not speak: UnsupportedProtocolVersion';
is_deeply $r->{error}{data}, { supported => ['2026-07-28'], requested => '2027-01-01' }, 'with what we speak';
$r = ask($mcp, 'tools/list', { _meta => { 'io.modelcontextprotocol/protocolVersion' => '2026-07-28' } });
is $r->{error}{code}, -32602, 'modern _meta without clientCapabilities is invalid params';
$r = ask($mcp, 'tools/list', modern());
is $r->{result}{resultType}, 'complete', 'a modern tools/list'; ok $r->{result}{ttlMs}, 'with a ttl';

# ---- JSON-RPC errors
$r = ($mcp->handle_line("{not json\n"))[0];
is $r->{error}{code}, -32700, 'bad JSON -> parse error'; ok exists $r->{id} && !defined $r->{id}, 'with a null id';
is(($mcp->handle_line("[]\n"))[0]{error}{code}, -32600, 'an empty batch is invalid');
is(($mcp->handle_line("42\n"))[0]{error}{code}, -32600, 'a bare number is invalid');
is(($mcp->handle_line('{"jsonrpc":"2.0","id":3}' . "\n"))[0]{error}{code}, -32600, 'no method is invalid');
is(($mcp->handle_line('{"jsonrpc":"1.0","id":3,"method":"ping"}' . "\n"))[0]{error}{code}, -32600, 'wrong jsonrpc version');
is(($mcp->handle_line('{"jsonrpc":"2.0","id":3,"method":"ping","params":[1]}' . "\n"))[0]{error}{code}, -32600, 'params must be an object');
is_deeply [ $mcp->handle_line('{"jsonrpc":"2.0","id":9,"result":{}}' . "\n") ], [], 'a response from the client is ignored';
$r = ask($mcp, 'prompts/list');
is $r->{error}{code}, -32601, 'an unknown method is -32601'; like $r->{error}{message}, qr/prompts\/list/, 'named';
is_deeply [ $mcp->handle_line('{"jsonrpc":"2.0","method":"notifications/whatever"}' . "\n") ], [], 'an unknown notification is not answered either';
my @batch = $mcp->handle_line('[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"ping"}]' . "\n");
is scalar @batch, 1, 'a batch is answered as one line'; is_deeply [ map { $_->{id} } @{ $batch[0] } ], [ 1, 2 ], 'with one reply per request, none for the notification';

# ---- the tool table
$r = ask($mcp, 'tools/list');
my %tool = map { $_->{name} => $_ } @{ $r->{result}{tools} };
my @names = map { $_->{name} } @{ $r->{result}{tools} };
is_deeply [ grep { /^hearth_/ } @names ], [qw(hearth_status hearth_doctor hearth_features hearth_config hearth_version hearth_logs hearth_security_facts hearth_fleet_ask hearth_fleet_allow)], 'the top-level reads, in a stable order; without fleet.nodes only the fleet reads that need no node list (ask a node, who may ask here)' or diag explain \@names;
is_deeply [ sort keys %{ $tool{hearth_security_facts}{inputSchema}{properties} } ], [qw(fresh section)], 'hearth security facts: --section <a,b> and --fresh as parameters, --json the tool\'s own'; like $tool{hearth_security_facts}{description}, qr/^the security facts of this node.*\nRuns: hearth security facts \[--json\] \[--section <a,b>\] \[--fresh\]\nRead-only\.\nReturns the verb's JSON/s, 'its description';
is_deeply [ grep { /^demo_/ } @names ], [qw(demo_hello demo_shares demo_nodes demo_ns demo_exempt demo_fail demo_leak)], 'the module\'s read verbs, as declared; writes and the stdin reader held back' or diag explain \@names;
ok !grep({ /^offc_/ } @names), 'a feature that is not enabled has no tools';
ok !exists $tool{demo_quota} && !exists $tool{hearth_enable}, 'writes are not offered by default';
ok !exists $tool{demo_feed}, 'a verb reading stdin is never a tool';
ok((grep { $_->{annotations}{readOnlyHint} } values %tool) == keys %tool, 'every offered tool is annotated read-only');
is $tool{demo_hello}{title}, 'hearth demo hello', 'title';
like $tool{demo_hello}{description}, qr/^greet\nRuns: hearth demo hello \[--shout\] \[<who>\]\nRead-only\./, 'description: the summary, the command line, read-only';
is_deeply $tool{demo_hello}{inputSchema}, { type => 'object', additionalProperties => JSON::PP::false, properties => { shout => { type => 'boolean', description => 'the --shout option' }, who => { type => 'string', description => '<who>' } } }, '[--shout] [<who>]: two optional parameters' or diag explain $tool{demo_hello}{inputSchema};
is_deeply $tool{demo_shares}{inputSchema}{properties}, { email => { type => 'string', description => '<email>' } }, '[--json] is not a parameter';
like $tool{demo_shares}{description}, qr/structured content/, 'a --json verb says it returns structured content';
is_deeply $tool{demo_nodes}{inputSchema}, { type => 'object', additionalProperties => JSON::PP::false, properties => { node => { type => 'array', items => { type => 'string' }, description => '<node>' } }, required => ['node'] }, '<node>...: a required list';
is_deeply $tool{demo_ns}{inputSchema}{required}, ['domain'], '<domain> required';
is_deeply $tool{hearth_status}{inputSchema}{properties}, { feature => { type => 'string', description => '<feature>' } }, 'hearth status [<feature>]';
is_deeply $tool{hearth_logs}{inputSchema}{properties}, { feature => { type => 'string', description => '<feature>' }, lines => { type => 'integer', description => 'the --lines N option' }, since => { type => 'string', description => 'the --since <when> option' } }, 'hearth logs: an integer option and a string one';
is_deeply $tool{hearth_version}{inputSchema}, { type => 'object', additionalProperties => JSON::PP::false }, 'a tool without parameters';

# the whole table, hidden tools included, through the generator itself
my $tools = Hearth::MCP::Tools->new(cli => Hearth::CLI->new);
my %all = map { $_->{name} => $_ } $tools->all;
my $s = Hearth::MCP::Tools::schema($all{demo_quota});
is_deeply $s->{properties}{size}, { type => 'string', description => "<size> (or the word 'default')" }, '[<size>|default]: an optional string that may be the word';
is_deeply $s->{required}, ['email'], 'email required, size not';
$s = Hearth::MCP::Tools::schema($all{demo_role});
is_deeply $s->{properties}{grant_or_revoke}, { type => 'string', enum => [qw(grant revoke)], description => 'grant|revoke' }, 'grant|revoke: an enum';
is_deeply $s->{required}, [qw(email grant_or_revoke role)], 'all three required, in order';
$s = Hearth::MCP::Tools::schema($all{demo_import});
is_deeply $s->{properties}, { email => { type => 'string', description => '<email>' }, dir => { type => 'string', description => '<dir>' }, into => { type => 'string', description => 'the --into <subfolder> option' }, replace => { type => 'boolean', description => 'the --replace option' }, dry_run => { type => 'boolean', description => 'the --dry-run option' } }, 'options with a value, booleans, the global --dry-run' or diag explain $s;
$s = Hearth::MCP::Tools::schema($all{demo_invite});
is_deeply $s->{properties}{role}, { type => 'array', items => { type => 'string' }, description => 'the --role <role> option' }, '[--role <role>]...: a repeatable option is a list';
is $s->{properties}{name}{type}, 'string', '--name <display name>';
is_deeply [ sort keys %{ Hearth::MCP::Tools::schema($all{demo_ns_set})->{properties} } ], [qw(domain ns1 ns2 ns3)], '<domain> set <ns1> <ns2> [<ns3>...]: the fixed word names the tool, the rest are parameters';
is $all{demo_ns_set}{key}, 'demo.ns set', 'its key for the allow list'; ok !$all{demo_ns_set}{read}, 'a write';
is_deeply Hearth::MCP::Tools::schema($all{demo_ns_set})->{properties}{ns3}{type}, 'array', 'the trailing [<ns3>...] is a list';
$s = Hearth::MCP::Tools::schema($all{demo_exempt_add});
is_deeply [ sort keys %{ $s->{properties} } ], [qw(address days hours reason)], 'add <address|network> [--hours N|--days N] [--reason TEXT]';
is $s->{properties}{hours}{type}, 'integer', '--hours N is an integer'; is $s->{properties}{reason}{type}, 'string', '--reason TEXT a string';
is $s->{properties}{address}{description}, '<address|network>', 'the placeholder as written';
ok exists $all{demo_challenge_set} && exists $all{demo_challenge_clear}, 'set <name> <value> | clear <name>: two tools';
is_deeply [ sort keys %{ Hearth::MCP::Tools::schema($all{demo_challenge_set})->{properties} } ], [qw(name value)], 'set takes name and value';
is_deeply [ sort keys %{ Hearth::MCP::Tools::schema($all{demo_challenge_clear})->{properties} } ], [qw(name)], 'clear takes name';
like $all{demo_feed}{never}, qr/stdin/, 'the stdin reader is on the never list with the reason';
like $all{hearth_disable}{never}, qr/masks/, 'hearth disable is never offered'; ok $all{hearth_forget}{never} && $all{hearth_export}{never} && $all{hearth_import}{never}, 'forget, export, import too';
ok !$all{hearth_enable}{offered} && !$all{hearth_enable}{never}, 'hearth enable is a write the config can open';

# the argv a call builds
my ($argv, $gopt) = Hearth::MCP::Tools::argv_for($all{demo_import}, { email => 'a@home.test', dir => '/tmp/x', into => 'Imported', replace => JSON::PP::true, dry_run => 1 });
is_deeply $argv, [ 'a@home.test', '/tmp/x', '--into', 'Imported', '--replace' ], 'positionals in order, then the options';
is_deeply $gopt, { 'dry-run' => 1 }, '--dry-run is a global option, set on the CLI';
($argv) = Hearth::MCP::Tools::argv_for($all{demo_ns_set}, { domain => 'home.test', ns1 => 'a', ns2 => 'b', ns3 => [ 'c', 'd' ] });
is_deeply $argv, [qw(home.test set a b c d)], 'the fixed word in its place, the list spread';
($argv) = Hearth::MCP::Tools::argv_for($all{demo_invite}, { email => 'a@home.test', role => [qw(admin user)], mail => JSON::PP::false });
is_deeply $argv, [ 'a@home.test', '--role', 'admin', '--role', 'user' ], 'a repeated option, a false boolean left out';
($argv) = Hearth::MCP::Tools::argv_for($all{demo_quota}, { email => 'a@home.test', size => 'default' });
is_deeply $argv, [ 'a@home.test', 'default' ], 'the word in place of the value';
like exception(sub { Hearth::MCP::Tools::argv_for($all{demo_quota}, {}) }), qr/'email' is required/, 'a missing required argument';
like exception(sub { Hearth::MCP::Tools::argv_for($all{demo_quota}, { email => 'a', bogus => 1 }) }), qr/unknown argument 'bogus' \(the tool takes: email, size\)/, 'an unknown one, with the list';
like exception(sub { Hearth::MCP::Tools::argv_for($all{demo_role}, { email => 'a', grant_or_revoke => 'steal', role => 'x' }) }), qr/must be one of grant, revoke/, 'an enum value off the list';
like exception(sub { Hearth::MCP::Tools::argv_for($all{demo_exempt_add}, { address => 'a', hours => 'soon' }) }), qr/'hours' must be a whole number/, 'an integer option';
like exception(sub { Hearth::MCP::Tools::argv_for($all{demo_hello}, { who => [ 'a', 'b' ] }) }), qr/takes one value/, 'a list where one value goes';

# ---- tools/call
@audit = ();
$r = ask($mcp, 'tools/call', { name => 'hearth_version' });
is_deeply $r->{result}, { content => [ { type => 'text', text => "hearth $Hearth::VERSION\n" } ], isError => JSON::PP::false }, 'hearth_version: the text the CLI prints' or diag explain $r;
like $audit[0], qr/^(?:client=\S+ )?tools\/call hearth_version \{\} ok \d+ms$/, 'one audit line: the tool, the arguments, ok, the time' or diag $audit[0];
$r = ask($mcp, 'tools/call', { name => 'demo_hello', arguments => { who => 'bob', shout => JSON::PP::true } });
is $r->{result}{content}[0]{text}, "HELLO BOB\n", 'a module verb with an option and a positional';
$r = ask($mcp, 'tools/call', { name => 'demo_shares', arguments => { email => 'ann@home.test' } });
is_deeply $r->{result}{structuredContent}, { shares => [ { email => 'ann@home.test', token => 'tok-1', count => 2 } ] }, 'a --json verb: the parsed JSON as structured content';
like $r->{result}{content}[0]{text}, qr/"token" : "tok-1"/, 'and the JSON text';
like $audit[-1], qr/^(?:client=\S+ )?tools\/call demo_shares \{"email":"ann\@home.test"\} ok/, 'arguments in the audit line';
$r = ask($mcp, 'tools/call', { name => 'demo_nodes', arguments => { node => [ 'n1', 'n2' ] } });
is $r->{result}{content}[0]{text}, "argv: n1 n2\n", 'a list spread on the command line';
$r = ask($mcp, 'tools/call', { name => 'hearth_status', arguments => {} });
ok $r->{result}{structuredContent}{features}, 'hearth_status returns the status as data' or diag explain $r;
is $r->{result}{structuredContent}{base_domain}, 'home.test', 'with the base_domain';
ok !$r->{result}{isError}, 'status exiting 1 is an answer, not an error' or diag explain $r;
$r = ask($mcp, 'tools/call', { name => 'hearth_config', arguments => {} });
is $r->{result}{structuredContent}{smtp}{password}, '***', 'hearth_config masks the password';
is $r->{result}{structuredContent}{smtp}{password_file}, '/etc/x', 'but not the path to a secret file';
is $r->{result}{structuredContent}{features}{demo}{token}, '***', 'a token under a feature too';
unlike $r->{result}{content}[0]{text}, qr/hunter2|abc123/, 'nor are they in the text';

$r = ask($mcp, 'tools/call', { name => 'demo_fail' });
ok $r->{result}{isError}, 'a verb that dies: isError';
is $r->{result}{content}[0]{text}, "half way\nerror: demo: it broke\n" =~ s/\n\z//r, 'what it printed before, then the message' or diag explain $r;
like $audit[-1], qr/^(?:client=\S+ )?tools\/call demo_fail \{\} error "demo: it broke" \d+ms$/, 'the audit line says error' or diag $audit[-1];
$r = ask($mcp, 'tools/call', { name => 'demo_leak' });
is $r->{result}{content}[0]{text}, "straight to stdout\nfrom a child\n-- stderr --\na warning\n(exit status 1)", 'print STDOUT and a child process are caught, stderr is shown, so is a non-zero exit' or diag explain $r;
$r = ask($mcp, 'tools/call', { name => 'demo_hello', arguments => { who => 'a', bogus => 1 } });
ok $r->{result}{isError}, 'a bad argument is a tool error, not a protocol error'; like $r->{result}{content}[0]{text}, qr/unknown argument 'bogus'/, 'with the message';
$r = ask($mcp, 'tools/call', { name => 'no_such_tool' });
is $r->{error}{code}, -32602, 'an unknown tool is a protocol error'; like $r->{error}{message}, qr/Unknown tool: no_such_tool/, 'named';
$r = ask($mcp, 'tools/call', { name => 'demo_quota', arguments => { email => 'a@home.test' } });
is $r->{error}{code}, -32602, 'a write is unknown while writes are off'; like $r->{error}{message}, qr/mcp\.allow: \[demo\.quota\]/, 'and the message says how to offer it';
$r = ask($mcp, 'tools/call', { name => 'demo_feed', arguments => { spam_or_ham => 'spam' } });
like $r->{error}{message}, qr/never offered: reads stdin/, 'a never tool says why';
$r = ask($mcp, 'tools/call', { name => 'hearth_disable', arguments => { feature => ['web'] } });
like $r->{error}{message}, qr/never offered/, 'hearth disable too';
{
    local $ENV{HEARTH_NO_ROOT_CHECK};
    delete $ENV{HEARTH_NO_ROOT_CHECK};
    set_conf("mcp:\n  writes: true\n");
    $r = ask($mcp, 'tools/call', { name => 'demo_touch' });
    if ($> == 0) { ok !$r->{result}{isError}, 'root: the root verb runs' }
    else { ok $r->{result}{isError}, 'not root: a root verb is an error, not an exit'; like $r->{result}{content}[0]{text}, qr/needs root: sudo hearth demo touch/, 'saying so' }
    set_conf('');
}

# ---- writes: mcp.allow for one, mcp.writes for all
set_conf("mcp:\n  allow: [demo.quota, demo_ns_set]\n");
$r = ask($mcp, 'tools/list');
%tool = map { $_->{name} => $_ } @{ $r->{result}{tools} };
ok $tool{demo_quota} && $tool{demo_ns_set}, 'allowed writes are offered (by key or by tool name)';
ok !$tool{demo_role} && !$tool{hearth_enable}, 'the other writes still not';
ok !$tool{demo_quota}{annotations}{readOnlyHint} && $tool{demo_quota}{annotations}{destructiveHint}, 'annotated as a write';
like $tool{demo_quota}{description}, qr/Changes the machine/, 'and says so';
$r = ask($mcp, 'tools/call', { name => 'demo_quota', arguments => { email => 'a@home.test', size => '10G' } });
is $r->{result}{content}[0]{text}, "argv: a\@home.test 10G\n", 'the allowed write runs';
set_conf("mcp:\n  writes: true\n");
$r = ask($mcp, 'tools/list');
%tool = map { $_->{name} => $_ } @{ $r->{result}{tools} };
ok $tool{demo_role} && $tool{demo_import} && $tool{hearth_enable} && $tool{hearth_apply} && $tool{hearth_restart}, 'writes: true offers every write';
ok !$tool{demo_feed} && !$tool{hearth_disable} && !$tool{hearth_forget} && !$tool{hearth_export} && !$tool{hearth_import}, 'but never the never list';
$r = ask($mcp, 'initialize', { protocolVersion => '2025-06-18', capabilities => {} });
like $r->{result}{instructions}, qr/Writes are enabled/, 'the instructions say writes are on';
$r = ask($mcp, 'tools/call', { name => 'demo_import', arguments => { email => 'a@home.test', dir => '/tmp/x', into => 'In', replace => JSON::PP::true, dry_run => JSON::PP::true } });
is $r->{result}{content}[0]{text}, "argv: a\@home.test /tmp/x --into=In --replace=1 (dry run)\n", 'options reach the verb, --dry-run through the CLI';
set_conf("fleet:\n  nodes: [203.0.113.9]\n");
$r = ask($mcp, 'tools/list');
ok((grep { $_->{name} eq 'hearth_fleet_status' } @{ $r->{result}{tools} }) && (grep { $_->{name} eq 'hearth_fleet_doctor' } @{ $r->{result}{tools} }), 'fleet.nodes set: the fleet reads appear');
ok((grep { $_->{name} eq 'hearth_fleet_security' && $_->{annotations}{readOnlyHint} } @{ $r->{result}{tools} }), 'hearth_fleet_security among them, a read');
set_conf('');

# ---- resources
$r = ask($mcp, 'resources/list');
my %res = map { $_->{uri} => $_ } @{ $r->{result}{resources} };
is_deeply [ sort keys %res ], [qw(hearth://config hearth://docs/README hearth://docs/mcp hearth://docs/notes hearth://status)], 'the config, the status, every manual' or diag explain [ keys %res ];
is $res{'hearth://docs/notes'}{mimeType}, 'text/markdown', 'markdown'; is $res{'hearth://docs/notes'}{title}, "notes -- one person's notes", 'titled from the first heading';
is $res{'hearth://config'}{mimeType}, 'application/json', 'json'; is $res{'hearth://status'}{mimeType}, 'text/plain', 'text';
$r = ask($mcp, 'resources/read', { uri => 'hearth://docs/mcp' });
is_deeply $r->{result}{contents}, [ { uri => 'hearth://docs/mcp', mimeType => 'text/markdown', text => "# mcp -- the server\n\nwords about it\n" } ], 'a manual read';
$r = ask($mcp, 'resources/read', { uri => 'hearth://config' });
my $cfg = JSON::PP->new->decode($r->{result}{contents}[0]{text});
is $cfg->{smtp}{password}, '***', 'the config resource masks the password'; is $cfg->{smtp}{user}, 'bob', 'other values as they are'; is $cfg->{base_domain}, 'home.test', 'the whole config';
$r = ask($mcp, 'resources/read', { uri => 'hearth://status' });
like $r->{result}{contents}[0]{text}, qr/^hearth \Q$Hearth::VERSION\E on .* -- base_domain home\.test/, 'the status text' or diag explain $r;
$r = ask($mcp, 'resources/read', { uri => 'hearth://docs/nope' });
is $r->{error}{code}, -32002, 'a missing manual: resource not found (legacy code)'; is_deeply $r->{error}{data}, { uri => 'hearth://docs/nope' }, 'with the uri';
$r = ask($mcp, 'resources/read', modern({ uri => 'hearth://docs/../etc' }));
is $r->{error}{code}, -32602, 'a path that is not a name: not found (the modern code)';
is_deeply ask($mcp, 'resources/templates/list')->{result}, { resourceTemplates => [] }, 'no templates';

# ---- redact on its own
is_deeply redact({ password => 'x', api_key => 'y', secret_token => 'z', passphrase => 'w', key => 'k', ssh_key => 'k', password_file => '/p', key_dir => '/k', keys => [ 1 ], name => 'n', nested => { token => 't', ok => [ { secret => 's', fine => 1 } ] } }),
    { password => '***', api_key => '***', secret_token => '***', passphrase => '***', key => '***', ssh_key => '***', password_file => '/p', key_dir => '/k', keys => [ 1 ], name => 'n', nested => { token => '***', ok => [ { secret => '***', fine => 1 } ] } }, 'redact: every secret-looking key, at any depth; file and dir paths kept';

# ---- hearth config and hearth mcp --list through the CLI
sub run_cli (@argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) } close $o; close $e; return ($rc, $out, $err) }
my ($rc, $out, $err) = run_cli('config');
like $out, qr/password: '\*\*\*'/, 'hearth config masks the password'; unlike $out, qr/hunter2/, 'gone'; like $out, qr/password_file: \/etc\/x/, 'the path stays';
($rc, $out, $err) = run_cli('mcp', '--list');
is $rc, 0, 'hearth mcp --list' or diag $err;
like $out, qr/^TOOL\s+ACCESS\s+SUMMARY$/m, 'a table'; like $out, qr/^demo_hello\s+read\s+greet$/m, 'a read tool'; unlike $out, qr/^demo_quota/m, 'writes not offered are not listed';
like $out, qr/^\d+ tools offered \(\d+ read-only, 0 that change things\)$/m, 'the count'; like $out, qr/verbs that change things are not offered: mcp\.writes/, 'how to open them';
($rc, $out, $err) = run_cli('mcp', '--list', '--all');
like $out, qr/^demo_quota\s+write \(not offered\)\s+a limit$/m, '--all lists the hidden writes'; like $out, qr/^demo_feed\s+never\s+learn from stdin -- never: reads stdin/m, 'and the never list with the reason';
($rc, $out, $err) = run_cli('mcp', '--bogus');
is $rc, 2, 'a wrong option is a usage error'; like $err, qr/usage: hearth mcp/, 'usage';
my @cmd = Hearth::CLI->new->logs_argv(undef);
like "@cmd", qr/^journalctl --no-pager _SYSTEMD_UNIT=hearth-apply\.service \+ UNIT=hearth-apply\.service _PID=1 \+ SYSLOG_IDENTIFIER=hearth-mcp -n 100$/, 'hearth logs: the units as match terms ORed with the audit identifier';
@cmd = Hearth::CLI->new->logs_argv('mcp', '--lines', '5');
is_deeply \@cmd, [ 'journalctl', '--no-pager', 'SYSLOG_IDENTIFIER=hearth-mcp', '-n', '5' ], 'hearth logs mcp: the audit alone';

# ---- the binary through pipes, as an MCP client runs it
{
    local $ENV{PERL5LIB} = join ':', "$d/lib", "$FindBin::Bin/../lib", ($ENV{PERL5LIB} // ());
    open my $null, '>', File::Spec->devnull or die;   # the server's stderr notes stay out of the test output
    my $pid = open3(my $to, my $from, '>&' . fileno($null), $^X, "$FindBin::Bin/../bin/hearth", 'mcp');
    print {$to} $J->encode({ jsonrpc => '2.0', id => 1, method => 'initialize', params => { protocolVersion => '2025-06-18', capabilities => {}, clientInfo => { name => 'claude-code', version => '2.0' } } }), "\n";
    print {$to} '{"jsonrpc":"2.0","method":"notifications/initialized"}', "\n";
    print {$to} $J->encode({ jsonrpc => '2.0', id => 2, method => 'tools/list' }), "\n";
    print {$to} $J->encode({ jsonrpc => '2.0', id => 3, method => 'tools/call', params => { name => 'demo_leak' } }), "\n";
    print {$to} $J->encode({ jsonrpc => '2.0', id => 4, method => 'tools/call', params => { name => 'hearth_version' } }), "\n";
    print {$to} "this is not json\n";
    close $to;
    my @lines = <$from>;
    close $from;
    waitpid $pid, 0;
    is $? >> 8, 0, 'the server exits 0 when stdin closes';
    is scalar @lines, 5, 'five answers: the notification got none' or diag @lines;
    my @rep = map { eval { $J->decode($_) } // { bad => $_ } } @lines;
    is $rep[0]{result}{protocolVersion}, '2025-06-18', 'initialize answered on stdout';
    ok((grep { $_->{name} eq 'demo_hello' } @{ $rep[1]{result}{tools} }), 'the module written to disk is served');
    is $rep[2]{result}{content}[0]{text}, "straight to stdout\nfrom a child\n-- stderr --\na warning\n(exit status 1)", 'nothing a verb or its child prints escapes onto the channel';
    is $rep[3]{result}{content}[0]{text}, "hearth $Hearth::VERSION\n", 'a call answered';
    is $rep[4]{error}{code}, -32700, 'the bad line answered with a parse error';
    ok !grep({ /\n./ } @lines), 'one message per line';
    my @log = split /\n/, slurp("$d/audit.log");
    is scalar @log, 2, 'two audit lines in the file HEARTH_MCP_AUDIT names';
    like $log[0], qr/^client=claude-code_2\.0 tools\/call demo_leak \{\} ok \d+ms exit 1$/, 'the client named, the exit status kept' or diag $log[0];
}
my ($lrc, $lout) = run_cmd($^X, "$FindBin::Bin/../bin/hearth", 'mcp', '--list');
is $lrc, 0, 'bin/hearth mcp --list'; like $lout, qr/^hearth_status\s+read\s/m, 'lists hearth_status';

sub exception ($code) { local $@; eval { $code->(); 1 } and return undef; return $@ }
done_testing;
