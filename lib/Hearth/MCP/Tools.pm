package Hearth::MCP::Tools;
use v5.36;
use JSON::PP ();
use File::Temp qw(tempfile);
use IO::Handle ();
use Hearth;
use Hearth::CLI;
use Hearth::Util qw(run_cmd bool errmsg);

# The tool table of `hearth mcp`, generated from what the CLI already declares rather than written
# by hand, so that a new verb is a new tool for free: one tool per verb of every enabled feature
# module (Hearth::Module->verbs: name, args, summary, read) plus the top-level commands below. The
# verb's `args` string -- the same one `hearth <feature> help` prints -- is parsed into the tool's
# input schema: `<email>` a required string, `[<email>]` optional, `<node>...` a list, `[--into
# <subfolder>]` an option with a value, `[--replace]` a boolean, `grant|revoke` an enum, a bare word
# (`add`, `set`, `default`) a fixed part of the command that also names the tool
# (registrar_glue_set). `[--json]` is never a parameter: when a verb takes it the tool passes it
# itself and hands the parsed answer back as structured content. A verb that reads stdin (`<
# message`) can never be a tool, because stdin is the protocol channel.
#
# Reads (read => 1 on the verb) are always offered. Writes only when the mcp: block of hearth.conf
# says so -- `writes: true` for all of them, or `allow: [drive.ungrant, hearth.apply]` one by one --
# and some never, whatever the config says (%NEVER, with the reason `hearth mcp --list --all` shows).

# Keys: '<command>.<verb>' or '<command>.<verb> <fixed words>' (the words the args string fixes:
# 'registrar.ns set'); 'hearth.<command>' for the top-level commands.
my %NEVER = (
    # stdin is the protocol channel: a verb reading it would swallow the next request
    'account.add'            => 'reads the password on stdin, which is the protocol channel (account invite makes an account that sets its own)',
    'account.passwd'         => 'reads the password on stdin, which is the protocol channel (account reset-link sends a link instead)',
    'account.import'         => 'reads its input on stdin, which is the protocol channel',
    'notes.import'           => 'reads its input on stdin, which is the protocol channel',
    'antispam.learn'         => 'reads the message on stdin, which is the protocol channel',
    'mail.dkim import'       => 'reads the key on stdin, which is the protocol channel',
    'backupserver.add'       => 'reads the node\'s key on stdin, which is the protocol channel',
    'registrar.provider add' => 'reads the API key on stdin, which is the protocol channel',
    # takes over the channel
    'db.psql'                => 'an interactive psql session would take over the channel',
    # the registry: a wrong nameserver or glue record takes a domain offline for everyone, and money changes hands
    'registrar.buy'          => 'buys a domain: a person does that',
    'registrar.ns set'       => 'changes the nameservers the registry hands out: a mistake takes the domain offline',
    'registrar.ns default'   => 'changes the nameservers the registry hands out: a mistake takes the domain offline',
    'registrar.glue set'     => 'changes a glue record at the registry: a mistake takes the domain offline',
    'registrar.glue delete'  => 'removes a glue record at the registry: a mistake takes the domain offline',
    'registrar.contacts set' => 'rewrites the registrant and contacts at the registry',
    # the machine itself
    'backup.extract'         => 'a restore writes an archive\'s files onto the machine: a person at a terminal does that',
    'hearth.disable'         => 'turns a feature off and masks its units: a person at a terminal does that',
    'hearth.forget'          => 'removes a feature\'s packages and config, with --data its data',
    'hearth.fleet upgrade'   => 'upgrades every node of the fleet',
    'hearth.fleet apply'     => 'applies on every node of the fleet',
    'hearth.export'          => 'the bundle carries the realm\'s secrets',
    'hearth.import'          => 'reads the bundle on stdin, which is the protocol channel',
);

# An args string the tool uses instead of the verb's own (the CLI keeps its own): the optional words
# that would make a read verb print a secret or read stdin are left off.
my %OVERRIDE = (
    'cert.ca' => '',   # the command word, as the keys are; `ca export` prints the CA with its private key and `ca import` reads stdin; the bare form prints the public certificate
);

# The global options a verb's args string may name; the CLI parses them before the verb sees its
# arguments, so the tool sets them on the CLI object instead of passing them on the argument list.
my %GLOBAL = (json => 'json', dry_run => 'dry-run', force => 'force', data => 'data');

# The top-level commands as verb entries of the pseudo-feature `hearth` (tool hearth_<command>):
# the reads, the writes the config can open, and the ones never offered -- listed so that
# `hearth mcp --list --all` can say why. `fleet` entries exist only when fleet.nodes is set.
my @TOP = (
    { name => 'status',   args => '[<feature>] [--json]', summary => 'what is enabled here and whether it is running (every feature, or one); exit 1 when something enabled is not running', read => 1 },
    { name => 'doctor',   args => '[--json]', summary => 'every check in one place: hearth.target, the last apply, each feature\'s units and module checks, RAM, disk', read => 1 },
    { name => 'features', args => '[--json]', summary => 'the features this version of hearthd knows, with their footprints and packages', read => 1 },
    { name => 'config',   args => '[--json]', summary => 'the effective config (secrets masked) and the files it was merged from', read => 1 },
    { name => 'version',  summary => 'the hearthd version', read => 1 },
    { name => 'logs',     args => '[<feature>] [--lines N] [--since <when>]', summary => 'the journal of a feature\'s units, or of all of Hearth with this server\'s audit lines (100 lines unless --lines; feature mcp is the audit alone)', read => 1, code => \&_logs },
    { name => 'security', args => 'facts [--json] [--section <a,b>] [--fresh]', summary => 'the security facts of this node as one document (os, packages, users, persistence, network, files, access, app): hashes, fingerprints, modes and counts, never a secret; --fresh ignores the daily cache of the slow parts', read => 1 },
    { name => 'fleet',    args => 'status [<node>...] [--json]', summary => 'every node in fleet.nodes through its fleet listener: version, enabled set, state', read => 1, fleet => 1 },
    { name => 'fleet',    args => 'doctor [<node>...] [--json]', summary => 'hearth doctor on every node in fleet.nodes, through its fleet listener', read => 1, fleet => 1 },
    { name => 'fleet',    args => 'overview [--json] [--cached]', summary => 'the fleet grid: every node in fleet.nodes, every feature, each cell off/ok/problem/down with the words, a node that does not answer as one row (--cached: the file the timer wrote, as the admin page shows it)', read => 1, fleet => 1 },
    { name => 'fleet',    args => 'nodes [--json]', summary => 'every node in fleet.nodes over its fleet listener: answering or not, its certificate name, hearthd version, last contact', read => 1, fleet => 1 },
    { name => 'fleet',    args => 'security [<node>...] [--json]', summary => 'every node\'s hearth security facts through its fleet listener, ten nodes at a time: the counts per node (unexpected listeners, foreign units, unowned setuid, world-writable, uid 0, keys), or every node\'s document', read => 1, fleet => 1 },
    { name => 'fleet',    args => 'ask <node> status|doctor|features|security', summary => 'a node\'s hearth --json <verb> through its fleet listener, signed with this node\'s master key; the node\'s JSON as it printed it', read => 1 },
    { name => 'fleet',    args => 'allow [--json]', summary => 'the masters this node\'s fleet listener answers to, and when each last asked', read => 1 },
    { name => 'enable',   args => '<feature>...', summary => 'turn a feature on: write its drop-in, install its packages, tie its units to hearth.target, start it' },
    { name => 'apply',    summary => 'make the machine match the config (what enable and the boot oneshot run)' },
    { name => 'start',    args => '[<feature>]', summary => 'start the feature\'s units, or all of Hearth' },
    { name => 'stop',     args => '[<feature>]', summary => 'stop them until the next apply or boot (disable is the off switch)' },
    { name => 'restart',  args => '[<feature>]', summary => 'restart the feature\'s units, or all of Hearth' },
    { name => 'disable',  args => '<feature>...', summary => 'turn a feature off and mask its units' },
    { name => 'forget',   args => '<feature> [--data]', summary => 'take a disabled feature off the machine' },
    { name => 'fleet',    args => 'upgrade [<node>...]', summary => 'the hearthd upgrade on every node as a job through its fleet listener, one after the other', fleet => 1 },
    { name => 'fleet',    args => 'apply [<node>...]', summary => 'hearth apply on every node as a job through its fleet listener', fleet => 1 },
    { name => 'fleet',    args => 'run <node> apply|upgrade', summary => 'start hearth apply or the hearthd upgrade on a node through its fleet listener and follow the job to its end' },
    { name => 'export',   summary => 'the realm\'s identity as a bundle for another node\'s import' },
    { name => 'import',   summary => 'join the realm described by a bundle on stdin' },
);

sub new ($class, %o) {
    my $self = bless { cli => $o{cli} }, $class;
    my $m = $self->{cli}->config->load->{mcp};
    $m = {} unless ref $m eq 'HASH';
    my $allow = $m->{allow};
    $self->{writes} = bool($m->{writes});
    $self->{allow}  = { map { _norm($_) => 1 } (ref $allow eq 'ARRAY' ? @$allow : defined $allow && length $allow ? ($allow) : ()) };
    return $self;
}

sub writes ($self) { $self->{writes} }
sub _norm ($k) { return lc($k) =~ s/[.\s]+/_/gr }      # 'drive.ungrant', 'registrar.ns set' and the tool names drive_ungrant, registrar_ns_set all name the same tool

# Every tool, offered or not, in a stable order: the top-level commands, then each enabled feature
# with a module in name order, its verbs as declared. A feature whose module cannot load is left
# out with a line on stderr -- the rest of the realm is still served.
sub all ($self) {
    my $cli = $self->{cli};
    my $fleet = eval { require Hearth::Fleet; Hearth::Fleet->new(cli => $cli)->nodes } ? 1 : 0;
    my @tools = map { $self->_tools_for('hearth', $_, top => 1) } grep { !$_->{fleet} || $fleet } @TOP;
    for my $f ($cli->config->enabled_features) {
        next unless $cli->features->exists($f) && $cli->features->get($f)->{module};
        my $mod = eval { $cli->module($f) };
        unless ($mod) { print {$cli->{err}} "hearth mcp: $f: module failed to load, its verbs are not offered: " . errmsg($@) . "\n"; next }
        push @tools, $self->_tools_for($mod->command, $_, feature => $f) for $mod->verbs;
    }
    my %seen;
    for (@tools) { die "hearth mcp: two tools would be named $_->{name}\n" if $seen{ $_->{name} }++ }
    return @tools;
}

sub offered ($self) { return grep { $_->{offered} } $self->all }
sub find ($self, $name) { my ($t) = grep { $_->{name} eq $name } $self->all; return $t }

# One verb entry -> one tool per variant of its args string (`set <name> <value> | clear <name>` is two)
sub _tools_for ($self, $command, $v, %o) {
    my $base = "$command.$v->{name}";
    my $args = exists $OVERRIDE{$base} ? $OVERRIDE{$base} : ($v->{args} // '');
    my @out;
    for my $variant (length $args ? split(/\s\|\s/, $args) : ('')) {
        my $p = _parse($variant);
        # a verb entry whose form has no fixed word of its own beside another of the same name (`account invites <email>
        # --set <N>` beside `account invites [<email>]`) names its tool with `mcp_words`: the name and the key, never the line
        my @literal = map { $_->{word} } grep { $_->{kind} eq 'literal' } @{ $p->{items} };
        my @fixed = (@literal, split(' ', $v->{mcp_words} // ''));
        my $key = $base . (@fixed ? ' ' . join(' ', @fixed) : '');
        my $name = join('_', $command, $v->{name}, @fixed) =~ s/[^A-Za-z0-9_-]/_/gr;
        my $never = $NEVER{$key} // ($p->{stdin} ? 'reads stdin, which is the protocol channel' : undef);
        my $read = $v->{read} ? 1 : 0;
        my @cmd = ('hearth', ($o{top} ? () : $command), $v->{name});   # what a person types: the pseudo-feature hearth has no word of its own
        my $usage = join(' ', @cmd, grep { length } $variant) =~ s/\s+/ /gr;
        my $allowed = $self->{allow}{ _norm($key) } || $self->{allow}{ _norm($name) };
        push @out, {
            name => $name, key => $key, title => join(' ', @cmd, @literal), usage => $usage,
            summary => $v->{summary} // '', read => $read, never => $never, json => $p->{json} ? 1 : 0, items => $p->{items},
            offered => (!$never && ($read || $self->{writes} || $allowed)) ? 1 : 0,
            top => $o{top} ? 1 : 0, feature => $o{feature}, command => $command, verb => $v->{name}, code => $v->{code} && ref $v->{code} eq 'CODE' ? $v->{code} : undef,
        };
    }
    return @out;
}

# ---- the args string -> parameters ---------------------------------------------------------------

# tokens: <placeholder> (may contain spaces and alternatives), [ ], ..., |, --option, a bare word, and a
# lone < (the shell's stdin redirection in `< message`)
sub _tokens ($s) {
    my @t;
    while ($s =~ /\G\s*(?:(<(?=\s|$))|<([^>]+)>|(\[)|(\])|(\.\.\.)|(\|)|(--?[A-Za-z][\w-]*)|([^\s\[\]|<>]+))/gc) {
        push @t, defined $1 ? { t => 'stdin' } : defined $2 ? { t => 'ph', v => $2 } : defined $3 ? { t => '[' } : defined $4 ? { t => ']' }
               : defined $5 ? { t => '...' } : defined $6 ? { t => '|' } : defined $7 ? { t => 'opt', v => $7 } : { t => 'word', v => $8 };
    }
    return @t;
}

# the parameter name from what is between < and >: the first alternative, without an extension,
# lower-case words joined by _ (<display name> -> display_name, <file.ics|file.vcf> -> file)
sub _pname ($v) {
    my ($first) = split /\|/, $v;
    $first =~ s/\.[A-Za-z0-9]+$//;
    (my $n = lc $first) =~ s/[^a-z0-9]+/_/g;
    $n =~ s/^_+|_+$//g;
    return length $n ? $n : 'value';
}
sub _ptype ($v) { return $v =~ /^(?:n|count|lines|hours|days)$/i ? 'integer' : 'string' }

# items in command-line order: { kind => 'literal', word } a fixed word; { kind => 'pos', name,
# required, array, enum, alt, type, raw } a positional; { kind => 'opt', name, cli, value, type,
# array, required, raw } an option. Inside [ ] everything is optional. `...` after a positional (or
# in a [...] after it) makes it a list; after an option group it makes the option repeatable.
sub _parse ($args) {
    my @t = _tokens($args);
    my (@items, $stdin, $json, $last_pos);
    my $depth = 0;
    for (my $i = 0; $i < @t; $i++) {
        my $tk = $t[$i];
        if ($tk->{t} eq '[') { $depth++; next }
        if ($tk->{t} eq ']') { $depth-- if $depth; next }
        if ($tk->{t} eq '|') { next }
        if ($tk->{t} eq 'stdin') { $stdin = 1; $i++ if $t[$i + 1] && $t[$i + 1]{t} eq 'word'; next }
        if ($tk->{t} eq '...') {
            if (@items && $items[-1]{kind} eq 'opt' && $t[$i - 1] && $t[$i - 1]{t} eq ']') { $items[-1]{array} = 1 }
            elsif ($last_pos) { $last_pos->{array} = 1 }
            else { push @items, { kind => 'pos', name => 'args', required => 0, array => 1, type => 'string', raw => '[...]', desc => 'further arguments, passed on as given' } }
            next;
        }
        if ($tk->{t} eq 'ph') {
            my $name = _pname($tk->{v});
            if ($last_pos && $last_pos->{name} eq $name && $depth) { $last_pos->{array} = 1; next }    # <name> [<name>...]
            $name .= '2' if grep { $_->{kind} ne 'literal' && $_->{name} eq $name } @items;
            my $item = { kind => 'pos', name => $name, required => ($depth ? 0 : 1), type => _ptype($tk->{v}), raw => "<$tk->{v}>" };
            if ($t[$i + 1] && $t[$i + 1]{t} eq '|' && $t[$i + 2] && $t[$i + 2]{t} eq 'word') { $item->{alt} = $t[$i + 2]{v}; $i += 2 }   # <archive>|latest
            push @items, $item;
            $last_pos = $item;
            next;
        }
        if ($tk->{t} eq 'opt') {
            my $item = { kind => 'opt', cli => $tk->{v}, name => ($tk->{v} =~ s/^-+//r) =~ s/-/_/gr, required => ($depth ? 0 : 1), type => 'boolean', raw => $tk->{v} };
            my $next = $t[$i + 1];
            if ($next && ($next->{t} eq 'ph' || $next->{t} eq 'word')) {              # the option takes a value
                $item->{value} = 1;
                $item->{type} = $next->{t} eq 'ph' ? _ptype($next->{v}) : ($next->{v} eq 'N' ? 'integer' : 'string');
                $item->{raw} .= ' ' . ($next->{t} eq 'ph' ? "<$next->{v}>" : $next->{v});
                $i++;
            }
            if ($item->{name} eq 'json') { $json = 1; next }                          # the tool's own business, never a parameter
            push @items, $item;
            next;
        }
        # a bare word: `grant|revoke` an enum value; inside [ ] (`[psql args]`) free arguments; else a fixed word of the command
        if ($t[$i + 1] && $t[$i + 1]{t} eq '|' && $t[$i + 2] && $t[$i + 2]{t} eq 'word') {
            my @alts = ($tk->{v});
            while ($t[$i + 1] && $t[$i + 1]{t} eq '|' && $t[$i + 2] && $t[$i + 2]{t} eq 'word') { push @alts, $t[$i + 2]{v}; $i += 2 }
            my $item = { kind => 'pos', name => join('_or_', @alts), enum => \@alts, required => ($depth ? 0 : 1), type => 'string', raw => join('|', @alts) };
            push @items, $item;
            $last_pos = $item;
            next;
        }
        if ($depth) {
            my @w = ($tk->{v});
            while ($t[$i + 1] && $t[$i + 1]{t} eq 'word') { push @w, $t[$i + 1]{v}; $i++ }
            push @items, { kind => 'pos', name => join('_', @w), required => 0, array => 1, type => 'string', raw => '[' . join(' ', @w) . ']', desc => 'further arguments, passed on as given' };
            next;
        }
        push @items, { kind => 'literal', word => $tk->{v} };
    }
    return { items => \@items, stdin => $stdin, json => $json };
}

# the JSON Schema of a tool's arguments
sub schema ($tool) {
    my (%props, @req);
    for my $it (@{ $tool->{items} }) {
        next if $it->{kind} eq 'literal';
        my $desc = $it->{desc} // ($it->{kind} eq 'opt' ? "the $it->{raw} option" : $it->{raw});
        $desc .= " (or the word '$it->{alt}')" if defined $it->{alt};
        my $one = $it->{enum} ? { type => 'string', enum => $it->{enum} } : { type => $it->{type} };
        $props{ $it->{name} } = { ($it->{array} ? (type => 'array', items => $one) : %$one), description => $desc };
        push @req, $it->{name} if $it->{required} && $it->{type} ne 'boolean';
    }
    return { type => 'object', additionalProperties => JSON::PP::false, (%props ? (properties => \%props) : ()), (@req ? (required => \@req) : ()) };
}

# the MCP tool description: the verb's summary, how it reads on the command line, what it does to the machine
sub describe ($tool) {
    my $d = $tool->{summary};
    $d .= "\nRuns: $tool->{usage}";
    $d .= $tool->{read} ? "\nRead-only." : "\nChanges the machine.";
    $d .= "\nReturns the verb's JSON as structured content." if $tool->{json};
    return $d;
}

sub tool_json ($tool) {
    return {
        name => $tool->{name}, title => $tool->{title}, description => describe($tool), inputSchema => schema($tool),
        annotations => { readOnlyHint => ($tool->{read} ? JSON::PP::true : JSON::PP::false), destructiveHint => ($tool->{read} ? JSON::PP::false : JSON::PP::true), idempotentHint => ($tool->{read} ? JSON::PP::true : JSON::PP::false) },
    };
}

# ---- arguments -> argv, and the call ---------------------------------------------------------------

# The command line for a call: the fixed words and positionals in order, the options after them,
# the global ones (--dry-run, --force, --data) set on the CLI instead. Dies, in plain words, on an
# argument the tool does not take, a missing required one, a wrong type or an enum value off the list.
sub argv_for ($tool, $args) {
    $args //= {};
    die "arguments must be an object\n" unless ref $args eq 'HASH';
    my %known = map { $_->{name} => $_ } grep { $_->{kind} ne 'literal' } @{ $tool->{items} };
    for my $k (sort keys %$args) { die "unknown argument '$k'" . (%known ? ' (the tool takes: ' . join(', ', sort keys %known) . ')' : ' (the tool takes none)') . "\n" unless $known{$k} }
    my (@argv, @opts, %gopt, $skipped);
    for my $it (@{ $tool->{items} }) {
        if ($it->{kind} eq 'literal') { push @argv, $it->{word}; next }
        my $v = $args->{ $it->{name} };
        my @v = !defined $v ? () : ref $v eq 'ARRAY' ? @$v : ($v);
        if ($it->{type} eq 'boolean') {
            next unless @v && bool($v[0]);
            if (my $g = $GLOBAL{ $it->{name} }) { $gopt{$g} = 1 } else { push @opts, $it->{cli} }
            next;
        }
        if (!@v) { die "argument '$it->{name}' is required\n" if $it->{required}; $skipped //= $it->{name} if $it->{kind} eq 'pos'; next }
        die "argument '$it->{name}' cannot be given without '$skipped' before it\n" if $it->{kind} eq 'pos' && defined $skipped;
        die "argument '$it->{name}' takes one value, not a list\n" if @v > 1 && !$it->{array};
        for (@v) {
            die "argument '$it->{name}' must be a plain value\n" if ref $_ && ref $_ ne 'JSON::PP::Boolean';
            die "argument '$it->{name}' must be a whole number\n" if $it->{type} eq 'integer' && !/^-?\d+$/;
            die "argument '$it->{name}' must be one of " . join(', ', @{ $it->{enum} }) . "\n" if $it->{enum} && !grep { $_ eq $v[0] } @{ $it->{enum} };
        }
        if ($it->{kind} eq 'pos') { push @argv, map { "$_" } @v } else { push @opts, map { ($it->{cli}, "$_") } @v }
    }
    return ([ @argv, @opts ], \%gopt);
}

# Run the tool in this process with stdout and stderr caught -- at the file descriptor level, so
# that what a verb's subprocess prints is caught too and nothing but protocol ever reaches the
# client. Returns { rc, out, err, error, argv }: `error` is what the verb died with (a usage
# message, "not enabled", "needs root"), with any output it managed before that still in out/err.
sub call ($self, $tool, $args) {
    my ($argv, $gopt) = argv_for($tool, $args);
    my $cli = Hearth::CLI->new(opt => { %$gopt, ($tool->{json} ? (json => 1) : ()) });
    my ($rc, $out, $err, $e) = capture(sub {
        return $tool->{top} ? ($tool->{code} // \&_top)->($cli, $tool, @$argv) : $cli->run_module($tool->{command}, $tool->{verb}, @$argv);
    });
    return { rc => $rc // 0, out => $out, err => $err, error => (defined $e && length $e ? errmsg($e) : undef), argv => $argv };
}

sub _top ($cli, $tool, @argv) { my $m = "cmd_$tool->{verb}"; return $cli->$m(@argv) }

# `hearth logs` execs journalctl; the tool runs it and prints what it said
sub _logs ($cli, $tool, @argv) {
    my $name = @argv && $argv[0] !~ /^-/ ? shift @argv : undef;
    my ($rc, $out, $err) = run_cmd($cli->logs_argv($name, @argv));
    print {$cli->{out}} $out;
    print {$cli->{err}} $err;
    return $rc;
}

sub capture ($code) {
    my ($ofh) = tempfile(UNLINK => 1);
    my ($efh) = tempfile(UNLINK => 1);
    STDOUT->flush; STDERR->flush;
    open my $save_out, '>&', \*STDOUT or die "cannot keep stdout: $!\n";
    open my $save_err, '>&', \*STDERR or die "cannot keep stderr: $!\n";
    open STDOUT, '>&', $ofh or die "cannot redirect stdout: $!\n";
    open STDERR, '>&', $efh or die "cannot redirect stderr: $!\n";
    my $rc = eval { $code->() };
    my $e = $@;
    STDOUT->flush; STDERR->flush;
    open STDOUT, '>&', $save_out or die "cannot restore stdout: $!\n";
    open STDERR, '>&', $save_err or die "cannot restore stderr: $!\n";
    my ($out, $err) = map { seek $_, 0, 0; local $/; my $s = <$_> // ''; close $_; utf8::decode($s); $s } $ofh, $efh;
    return ($rc, $out, $err, $e);
}

1;
