package Hearth::MCP;
use v5.36;
use JSON::PP ();
use IO::Handle ();
use Time::HiRes ();
use Hearth;
use Hearth::MCP::Tools;
use Hearth::Util qw(redact errmsg slurp table bool);

# `hearth mcp`: a Model Context Protocol server on stdin/stdout, so that an MCP client -- Claude
# Code on a workstation, run as `ssh <node> sudo hearth mcp` -- can operate this node through tools
# instead of scraping the CLI over ssh. JSON-RPC 2.0, one message per line (the stdio transport);
# stdout carries nothing but protocol, so a verb's output is caught at the file-descriptor level
# (Hearth::MCP::Tools::capture) and our own diagnostics go to stderr. The tools are the CLI's
# verbs (Hearth::MCP::Tools); the resources are the manuals (hearth://docs/<name>), the effective
# config with secrets masked (hearth://config) and the status text (hearth://status).
#
# Two generations of the protocol are spoken at once. The revisions up to 2025-11-25 open with an
# `initialize` handshake that agrees on a version; 2026-07-28 did away with the handshake -- every
# request names its version in `_meta`, `server/discover` replaces initialize, results carry
# `resultType` and the server's identity. A request carrying the modern `_meta` is answered the
# modern way, anything else the legacy way, so clients of either kind work (the spec's "dual-era"
# server).
#
# Authorisation is being able to run it: root on the node (sudo). Writes are off unless the mcp:
# block of hearth.conf opens them, every call is one line in the journal (hearth logs mcp).

use constant LEGACY  => [qw(2025-11-25 2025-06-18 2025-03-26 2024-11-05)];   # initialize revisions, newest first: a client naming one gets it back, any other gets the first
use constant MODERN  => '2026-07-28';
use constant META    => 'io.modelcontextprotocol/';
use constant IDENT   => Hearth::CLI::MCP_IDENT;
use constant TTL_MS  => 60_000;                 # how long a modern client may cache tools/list and resources/list: a `hearth enable` meanwhile shows up within the minute

sub new ($class, %o) {
    return bless {
        cli => $o{cli}, in => $o{in} // \*STDIN, out => $o{out} // \*STDOUT, err => $o{err} // \*STDERR,
        audit => $o{audit},                                   # a coderef that takes the audit line (tests); else HEARTH_MCP_AUDIT names a file; else syslog
        json => JSON::PP->new->utf8->canonical->allow_nonref, client => undef,
    }, $class;
}

sub cli   ($self) { $self->{cli} }
sub tools ($self) { return Hearth::MCP::Tools->new(cli => $self->{cli}) }    # fresh each time: a feature enabled since shows up in the next tools/list

sub server_info { return { name => 'hearth', title => 'Hearth', version => $Hearth::VERSION } }

# ---- the loop ----------------------------------------------------------------------------------------

sub serve ($self) {
    my ($in, $out) = ($self->{in}, $self->{out});
    binmode $in; binmode $out;
    $out->autoflush(1);
    local $SIG{PIPE} = sub { exit 0 };                    # the client went away: nothing left to say
    while (defined(my $line = <$in>)) {
        next unless $line =~ /\S/;
        for my $reply ($self->handle_line($line)) { print {$out} $self->{json}->encode($reply), "\n" }
    }
    return 0;
}

# one line in -> the replies to print (none for a notification; one array for a batch)
sub handle_line ($self, $line) {
    my $msg = eval { $self->{json}->decode($line) };
    return $self->error(undef, -32700, 'Parse error: ' . errmsg($@)) if $@;
    if (ref $msg eq 'ARRAY') {                            # a batch (2025-03-26): answered as one array, or not at all when every member was a notification
        return $self->error(undef, -32600, 'Invalid Request: an empty batch') unless @$msg;
        my @r = map { $self->handle_one($_) } @$msg;
        return @r ? (\@r) : ();
    }
    return $self->handle_one($msg);
}

sub handle_one ($self, $msg) {
    return $self->error(undef, -32600, 'Invalid Request: not an object') unless ref $msg eq 'HASH';
    my $id = $msg->{id};
    return $self->error($id, -32600, 'Invalid Request: id must be a string or a number') if exists $msg->{id} && (!defined $id || ref $id);
    unless (exists $msg->{method}) {
        return () if exists $msg->{result} || exists $msg->{error};   # a response from the client (we sent no request): nothing to do with it
        return $self->error($id, -32600, 'Invalid Request: no method');
    }
    return $self->error($id, -32600, 'Invalid Request: jsonrpc must be "2.0"') unless ($msg->{jsonrpc} // '') eq '2.0';
    my $method = $msg->{method};
    return $self->error($id, -32600, 'Invalid Request: method must be a string') if !defined $method || ref $method;
    my $params = $msg->{params} // {};
    return $self->error($id, -32600, 'Invalid Request: params must be an object') unless ref $params eq 'HASH';
    my $notification = !exists $msg->{id};

    # the era: a request carrying the modern _meta names its version and must be one we speak; everything else is legacy
    my $meta = ref $params->{_meta} eq 'HASH' ? $params->{_meta} : {};
    my $modern = exists $meta->{ META . 'protocolVersion' } ? 1 : 0;
    if ($modern) {
        my $v = $meta->{ META . 'protocolVersion' };
        return $self->error($id, -32022, 'Unsupported protocol version', { supported => [MODERN], requested => $v }) unless defined $v && !ref $v && $v eq MODERN;
        return $self->error($id, -32602, 'Invalid params: _meta lacks ' . META . 'clientCapabilities') unless exists $meta->{ META . 'clientCapabilities' };
        $self->{client} = _client_name($meta->{ META . 'clientInfo' }) if ref $meta->{ META . 'clientInfo' } eq 'HASH';
    }
    my $result = eval { $self->dispatch($method, $params, { modern => $modern, notification => $notification }) };
    if (my $e = $@) {
        return () if $notification;
        return $self->error($id, $e->{code}, $e->{message}, $e->{data}) if ref $e eq 'Hearth::MCP::Error';
        return $self->error($id, -32603, 'Internal error: ' . errmsg($e));
    }
    return () if $notification || !defined $result;
    if ($modern || $method eq 'server/discover') { $result->{resultType} = 'complete'; $result->{_meta}{ META . 'serverInfo' } = server_info() }
    return { jsonrpc => '2.0', id => $id, result => $result };
}

sub error ($self, $id, $code, $message, $data = undef) {
    return { jsonrpc => '2.0', id => $id, error => { code => $code, message => $message, (defined $data ? (data => $data) : ()) } };
}
sub fail ($code, $message, $data = undef) { die bless { code => $code, message => $message, data => $data }, 'Hearth::MCP::Error' }

sub _client_name ($info) { return join ' ', grep { defined && length } $info->{name}, $info->{version} }

# ---- the methods -----------------------------------------------------------------------------------

sub dispatch ($self, $method, $params, $ctx) {
    return $self->m_initialize($params) if $method eq 'initialize';
    return $self->m_discover($params)   if $method eq 'server/discover';
    return undef if $method =~ m{^notifications/};          # initialized, cancelled, roots/list_changed: nothing to answer, nothing to do
    return {}    if $method eq 'ping';
    return $self->m_tools_list($ctx)        if $method eq 'tools/list';
    return $self->m_tools_call($params)     if $method eq 'tools/call';
    return $self->m_resources_list($ctx)    if $method eq 'resources/list';
    return $self->m_resources_read($params, $ctx) if $method eq 'resources/read';
    return { resourceTemplates => [], _cache($ctx) } if $method eq 'resources/templates/list';
    fail(-32601, "Method not found: $method");
}

sub capabilities { return { tools => {}, resources => {} } }

sub m_initialize ($self, $params) {
    my $asked = $params->{protocolVersion};
    my ($v) = grep { defined $asked && !ref $asked && $_ eq $asked } @{ LEGACY() };
    $v //= LEGACY->[0];
    $self->{client} = _client_name($params->{clientInfo}) if ref $params->{clientInfo} eq 'HASH';
    $self->note("client " . ($self->{client} // 'unknown') . " speaks MCP $v; " . $self->summary);
    return { protocolVersion => $v, capabilities => capabilities(), serverInfo => server_info(), instructions => $self->instructions };
}

sub m_discover ($self, $params) {
    $self->note("client " . ($self->{client} // 'unknown') . " asked server/discover; " . $self->summary);
    return { supportedVersions => [MODERN], capabilities => capabilities(), instructions => $self->instructions, ttlMs => TTL_MS, cacheScope => 'private' };
}

sub m_tools_list ($self, $ctx) {
    return { tools => [ map { Hearth::MCP::Tools::tool_json($_) } $self->tools->offered ], _cache($ctx) };
}

# A tool that is not offered is unknown to the client (a protocol error, as the spec has it) -- with
# the way to open it in the message when it is a write that exists, so the operator learns what to set.
sub m_tools_call ($self, $params) {
    my $name = $params->{name};
    fail(-32602, 'Invalid params: name must be a string') unless defined $name && !ref $name;
    my $tools = $self->tools;
    my $tool = $tools->find($name);
    fail(-32602, "Unknown tool: $name") unless $tool;
    fail(-32602, "Unknown tool: $name (never offered: $tool->{never})") if $tool->{never};
    fail(-32602, "Unknown tool: $name (a write; mcp.writes: true or mcp.allow: [$tool->{key}] in hearth.conf offers it)") unless $tool->{offered};
    my $args = $params->{arguments} // {};
    fail(-32602, 'Invalid params: arguments must be an object') unless ref $args eq 'HASH';
    my $t0 = Time::HiRes::time();
    my $r = eval { $tools->call($tool, $args) };
    my $died = $@ ? errmsg($@) : undef;                # argv_for: a bad argument; capture itself failing
    my $ms = int((Time::HiRes::time() - $t0) * 1000 + 0.5);
    my $err = $died // $r->{error};
    my $out = $r ? $r->{out} : '';
    my $text = $out;
    $text .= ($text =~ /\n\z/ || !length $text ? '' : "\n") . "-- stderr --\n$r->{err}" if $r && length $r->{err};
    if (defined $err) { $text .= ($text =~ /\n\z/ || !length $text ? '' : "\n") . "error: $err" }
    elsif ($r->{rc}) { $text .= ($text =~ /\n\z/ || !length $text ? '' : "\n") . "(exit status $r->{rc})" }
    $text = '(no output)' unless length $text;
    $self->audit(sprintf 'tools/call %s %s %s %dms%s', $name, $self->{json}->encode(redact($args)), (defined $err ? "error \"$err\"" : 'ok'), $ms, ($r && $r->{rc} ? " exit $r->{rc}" : ''));
    my %result = (content => [ { type => 'text', text => $text } ], isError => (defined $err ? JSON::PP::true : JSON::PP::false));
    if ($tool->{json} && !defined $err && length $out) {
        my $data = eval { JSON::PP->new->decode($out) };
        $result{structuredContent} = ref $data eq 'HASH' ? $data : { result => $data } if defined $data;   # older clients want an object there
    }
    return \%result;
}

# ---- resources ---------------------------------------------------------------------------------------

# The manuals: the package installs docs/*.md, README.md and DESIGN.md under /usr/share/doc/hearthd;
# from a checkout they are read where they are (like Hearth::Theme::stock_dir for the skin).
sub docs_dir {
    return $ENV{HEARTH_DOCS_DIR} if defined $ENV{HEARTH_DOCS_DIR};
    my $here = __FILE__ =~ s{/Hearth/MCP\.pm$}{}r;
    return '/usr/share/doc/hearthd' if -f '/usr/share/doc/hearthd/README.md';
    return "$here/../docs" if -d "$here/../docs";
    return '/usr/share/doc/hearthd';
}
sub doc_files {
    my $dir = docs_dir();
    opendir my $dh, $dir or return ();
    my %f = map { s/\.md$//r => "$dir/$_" } grep { /^[A-Za-z0-9_-]+\.md$/ } readdir $dh;
    closedir $dh;
    for my $top (qw(README DESIGN)) { $f{$top} //= "$dir/../$top.md" if -f "$dir/../$top.md" }   # the checkout keeps them one level up
    return map { { name => $_, path => $f{$_} } } sort { lc $a cmp lc $b } keys %f;
}
sub _title ($path) { my $t = eval { slurp($path) } // ''; return $t =~ /^#\s+(.+?)\s*$/m ? $1 : undef }

sub resources ($self) {
    return (
        { uri => 'hearth://config', name => 'config', title => 'The effective configuration', description => 'hearth.conf and the config.d drop-ins merged, secrets masked', mimeType => 'application/json' },
        { uri => 'hearth://status', name => 'status', title => 'hearth status', description => 'what is enabled on this node and whether it is running', mimeType => 'text/plain' },
        map { { uri => "hearth://docs/$_->{name}", name => "$_->{name}.md", title => (_title($_->{path}) // $_->{name}), description => "the $_->{name} manual", mimeType => 'text/markdown' } } doc_files(),
    );
}

sub m_resources_list ($self, $ctx) { return { resources => [ $self->resources ], _cache($ctx) } }

sub m_resources_read ($self, $params, $ctx) {
    my $uri = $params->{uri};
    fail(-32602, 'Invalid params: uri must be a string') unless defined $uri && !ref $uri;
    my $missing = $ctx->{modern} ? -32602 : -32002;   # the not-found code moved in 2026-07-28
    my ($mime, $text);
    if ($uri eq 'hearth://config') {
        $mime = 'application/json';
        $text = JSON::PP->new->canonical->pretty->encode(redact($self->{cli}->config->load));
    }
    elsif ($uri eq 'hearth://status') {
        $mime = 'text/plain';
        my ($rc, $out, $err, $e) = Hearth::MCP::Tools::capture(sub { Hearth::CLI->new->cmd_status });
        fail(-32603, 'status failed: ' . errmsg($e)) if $e;
        $text = $out . (length $err ? "-- stderr --\n$err" : '');
    }
    elsif ($uri =~ m{^hearth://docs/([A-Za-z0-9_-]+)$}) {
        my ($doc) = grep { $_->{name} eq $1 } doc_files();
        fail($missing, 'Resource not found', { uri => $uri }) unless $doc;
        $mime = 'text/markdown';
        $text = slurp($doc->{path});
        utf8::decode($text);
    }
    else { fail($missing, 'Resource not found', { uri => $uri }) }
    return { contents => [ { uri => $uri, mimeType => $mime, text => $text } ] };
}

sub _cache ($ctx) { return $ctx->{modern} ? (ttlMs => TTL_MS, cacheScope => 'private') : () }

# ---- words for the client and the operator -------------------------------------------------------------

sub counts ($self) {
    my @t = $self->tools->all;
    my %c = (offered => 0, read => 0, write => 0, hidden => 0, never => 0);
    for (@t) {
        if ($_->{never}) { $c{never}++; next }
        if (!$_->{offered}) { $c{hidden}++; next }
        $c{offered}++;
        $c{ $_->{read} ? 'read' : 'write' }++;
    }
    return \%c;
}
sub summary ($self) {
    my $c = $self->counts;
    return "$c->{offered} tools offered ($c->{read} read-only, $c->{write} that change things), $c->{hidden} writes not offered, $c->{never} never";
}

sub instructions ($self) {
    my $cli = $self->{cli};
    my $cfg = $cli->config->load;
    my $c = $self->counts;
    my $host = eval { $cli->node->hostname } // 'this node';
    my @enabled = $cli->config->enabled_features;
    my $writes = $self->tools->writes;
    return join "\n",
        "Hearth $Hearth::VERSION on $host, base_domain $cfg->{base_domain}; enabled features: " . (join(', ', @enabled) || 'none') . '.',
        'Every tool is a verb of the hearth command line: <feature>_<verb> runs `hearth <feature> <verb>` (identity\'s verbs are under `account`, certificates\' under `cert`), hearth_<command> runs a top-level command (hearth_status, hearth_doctor, hearth_logs). The description of each gives the exact command.',
        ($writes ? "Writes are enabled (mcp.writes: true in hearth.conf): $c->{write} of the $c->{offered} tools change the machine; $c->{never} verbs are never offered over MCP."
                 : "This server is read-only: the $c->{offered} tools offered only read. " . ($c->{hidden} ? "$c->{hidden} verbs that change things are not offered until the operator sets mcp.writes: true, or lists them in mcp.allow, in /etc/hearth/hearth.conf" : 'nothing is held back') . "; $c->{never} verbs are never offered over MCP."),
        'Secrets are masked everywhere (***). Every tools/call is written to the journal (hearth logs mcp).',
        'Resources: hearth://docs/<name> are the manuals (hearth://docs/mcp is this server\'s), hearth://config the effective configuration, hearth://status the status text.';
}

# the table `hearth mcp --list` prints
sub list_text ($self, %o) {
    my @t = $self->tools->all;
    my @rows;
    for my $t (@t) {
        my $access = $t->{never} ? 'never' : !$t->{offered} ? 'write (not offered)' : $t->{read} ? 'read' : 'write';
        next if !$o{all} && $access ne 'read' && $access ne 'write';
        push @rows, [ $t->{name}, $access, $t->{never} ? "$t->{summary} -- never: $t->{never}" : $t->{summary} ];
    }
    my $c = $self->counts;
    my @foot = ('', "$c->{offered} tools offered ($c->{read} read-only, $c->{write} that change things)");
    push @foot, "$c->{hidden} verbs that change things are not offered: mcp.writes: true or mcp.allow: [<feature>.<verb>, ...] in /etc/hearth/hearth.conf opens them" . ($o{all} ? '' : ' (--all lists them)') if $c->{hidden};
    push @foot, "$c->{never} verbs are never offered" . ($o{all} ? '' : ' (--all lists them with the reason)') if $c->{never};
    return join "\n", table([ 'TOOL', 'ACCESS', 'SUMMARY' ], @rows), @foot;
}

# ---- diagnostics and the audit ---------------------------------------------------------------------------

sub note ($self, $msg) { print {$self->{err}} "hearth mcp: $msg\n" }

# One line per tools/call in the journal, found by `hearth logs` and `hearth logs mcp`: an ssh
# session has no unit, so the line goes through syslog under the identifier hearth-mcp (facility
# daemon). Tests hand in a coderef, or HEARTH_MCP_AUDIT names a file to append to.
sub audit ($self, $line) {
    $line = "client=" . ($self->{client} =~ s/\s+/_/gr) . " $line" if defined $self->{client} && length $self->{client};
    if ($self->{audit}) { $self->{audit}->($line); return 1 }
    if (defined $ENV{HEARTH_MCP_AUDIT}) {
        open my $fh, '>>', $ENV{HEARTH_MCP_AUDIT} or return 0;
        print {$fh} "$line\n";
        close $fh;
        return 1;
    }
    require Sys::Syslog;
    unless ($self->{syslog}++) { Sys::Syslog::openlog(IDENT, 'ndelay,pid', 'daemon') }
    Sys::Syslog::syslog('info', '%s', $line);
    return 1;
}

1;
