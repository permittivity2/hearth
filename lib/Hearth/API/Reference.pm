package Hearth::API::Reference;
use v5.36;
use B ();
use JSON::PP ();
use Mojo::Util ();
use Hearth;
use Hearth::API::Abilities ();
use Hearth::API::CLI ();
use Hearth::Markdown ();

# The reference of the API, written from the ability records (Hearth::API::Abilities; the live app's records in
# Hearth::API::App): the files `hearth api docs` -- and every apply -- put under /var/lib/hearth/api/docs, which the
# daemon serves at https://api.<base_domain>/ as they are, behind the same token as the API (docs/api.md, "The
# reference"). Two sets are written: everything, served to an account with the admin role, and under user/ the same
# files from the records without the admin abilities, served to everyone else -- the writer takes the list it is given
# and knows nothing of the two. The login daemon renders the same pages into the account page's API section
# (Hearth::Login::App, docs/login.md). The daemon also renders an HTML view of the same records for a browser (html_*
# below: the index at https://api.<bd>/, one page per ability at /reference/<id>), in the realm's look; Markdown stays
# the source, and the HTML comes from the records, not from the files, so the two cannot drift.
#
#   llms.txt            one line per ability -- title, method, path, who, its hearth-cli words, its MCP tool, a link to its
#                       page -- the index an AI client reads first
#   getting-started.md  the three ways in (curl with HTTP Basic, hearth-cli, an app or a Claude over OAuth/MCP), the Bearer
#                       header and the one-token-everywhere rule, 401 -> refresh, the scopes and the admin token, the limits,
#                       the statuses
#   reference.md        every ability on one page; reference.json the records as data, each with its examples
#   <id>.md             one page per ability: who, the parameters with their types, example body and answer, the errors, notes,
#                       and four worked examples -- cURL, hearth-cli, Perl (Mojo::UserAgent) and the MCP tools/call -- written
#                       from the record (a body that carries a password is read from a file in both, never written on the
#                       command line)
#   skill/SKILL.md      a Claude Code skill: look every call up here before writing it; when to use MCP instead
#   apps-and-ai-clients.md  OAuth 2.1 for an app or an AI client (the registration, the consent, the tokens, the connected apps) and
#                       the MCP server at /mcp: how to connect a Claude (apps_and_ai_clients)
#
# The examples hold no real address or token: you@example.com, $TOKEN.
#
#   Hearth::API::Reference->new(abilities => [ ... ], all => [ every record ], base_domain => 'example.com',
#                               apt_source => 'deb ...', apt_key_url => 'https://...', own_ca => 0)->files   # { 'llms.txt' => "...", ... }
#
# abilities is the list this reference describes (an account's view), all the whole registry (hearth-cli names a command
# by the whole index; the view alone when it is not given). apt_source is the realm's apt line hearth-cli installs from
# (Hearth::API::Abilities::apt_source), apt_key_url where the key it names is published, own_ca whether the realm signs
# its certificates with its own authority (hearth-cli then needs the certificate: --ca). install_lines() is the shell
# block getting-started and the account page share.

sub new ($class, %o) {
    return bless { abilities => $o{abilities} // [], all => $o{all}, base_domain => $o{base_domain} // 'example.com', version => $o{version} // $Hearth::VERSION,
                   apt_source => $o{apt_source}, apt_key_url => $o{apt_key_url}, own_ca => $o{own_ca} ? 1 : 0 }, $class;
}
sub abilities ($self) { return @{ $self->{abilities} } }
sub all ($self) { return $self->{all} // $self->{abilities} }
sub host ($self) { return 'api.' . $self->{base_domain} }
sub base ($self) { return 'https://' . $self->host }

sub files ($self) {
    my %f = ('llms.txt' => $self->llms_txt, 'getting-started.md' => $self->getting_started, 'reference.md' => $self->reference_md,
             'reference.json' => $self->reference_json, 'skill/SKILL.md' => $self->skill_md, 'apps-and-ai-clients.md' => $self->apps_and_ai_clients);
    $f{"$_->{id}.md"} = $self->page($_) for $self->abilities;
    return \%f;
}

# ---- the pieces every page shares ------------------------------------------------------------------------------

# /api/v1/auth/sessions/{id}: the path as the reference and the live index (Hearth::API::App's GET /api/v1) show it --
# a placeholder in braces, whatever the route spells it (:name, #name for a segment that may hold a dot, *name)
sub show_path ($a) { return '/api/v1' . ($a->{path} =~ s/[:#*]([A-Za-z_]\w*)/{$1}/gr) }
sub who_text ($a) {
    return 'anyone, no token needed' if $a->{who} eq 'anyone';
    return 'an administrator, with the one-hour admin token' if $a->{who} eq 'admin';
    return "a signed-in account, with a token of scope $a->{scope} or above";
}
sub params_in ($a, $in) { return grep { ($_->{in} // '') eq $in } @{ $a->{params} // [] } }
# the shell variable an example holds the token in: ADMIN_TOKEN on an admin ability (the one-hour admin token), TOKEN otherwise
sub token_var ($a) { return $a->{who} eq 'admin' ? 'ADMIN_TOKEN' : 'TOKEN' }
# an example value as JSON (a number stays a number, a string is quoted; "..." when the record gives none)
sub json_value ($v) { return JSON::PP->new->canonical->allow_nonref->encode($v // '...') }
sub json ($data) { return JSON::PP->new->canonical->pretty->encode($data) =~ s/\n\z//r }
# the type a parameter takes, read from its example: string, integer, number, boolean, list, object. A string that spells a
# number or true/false is a string on the wire (a query parameter) unless the record says otherwise. A record's own `type`
# (`file`: a multipart part carrying a file) wins where it is set.
sub type_of ($ex) {
    return 'string' unless defined $ex;
    return 'list' if ref $ex eq 'ARRAY';
    return 'object' if ref $ex eq 'HASH';
    return 'boolean' if JSON::PP::is_bool($ex) || (ref $ex eq 'SCALAR' && ($$ex eq '1' || $$ex eq '0'));
    my $f = B::svref_2object(\$ex)->FLAGS;
    return 'integer' if ($f & B::SVf_IOK) && !($f & B::SVf_POK);
    return 'number'  if ($f & B::SVf_NOK) && !($f & B::SVf_POK);
    return 'string';
}
# the groups of the view: the abilities grouped by the first word of their path, in the order first seen
sub groups ($self) {
    my (@order, %by);
    for my $a ($self->abilities) {
        my $g = group_of($a);
        push @order, $g unless $by{$g};
        push @{ $by{$g} }, $a;
    }
    return map { [ $_, $by{$_} ] } @order;
}
sub group_of ($a) { my ($g) = $a->{path} =~ m{^/([^/]+)}; return $g // 'other' }

# the example request: the path with the path parameters filled in, the query string, the body (the record's `body`,
# else the body parameters with their examples)
sub example_path ($a) {
    my $p = $a->{path};
    for my $prm (params_in($a, 'path')) { my $v = $prm->{example} // "<$prm->{name}>"; $p =~ s/[:#*]\Q$prm->{name}\E(?![\w])/$v/ }
    $p =~ s/[:#*]([A-Za-z_]\w*)/<$1>/g;
    my @q = params_in($a, 'query');
    $p .= '?' . join('&', map { $_->{name} . '=' . Mojo::Util::url_escape($_->{example} // '...') } @q) if @q;
    return "/api/v1$p";
}
sub example_body ($a) {
    return $a->{body} if defined $a->{body} && length $a->{body};
    my @b = params_in($a, 'body') or return undef;
    return json({ map { $_->{name} => ($_->{example} // '...') } @b });
}
# a JSON text on one line, for a shell command (the record's text may be pretty)
sub one_line ($text) { my $d = eval { JSON::PP->new->decode($text) }; return defined $d ? JSON::PP->new->canonical->encode($d) : ($text =~ s/\s*\n\s*/ /gr) }

# A body that carries a password (a sign-in, a password change, the administrator setting one) is never written on
# the command line in an example: a command line is visible to every process on the machine and kept by the shell's
# history. Those examples read the body from a file only the person can read, named after the last word of the path
# (login.json for /auth/login); the page says how to make it and getting-started.md shows the whole shape.
sub holds_password ($a) {
    return 1 if grep { ("$_->{name} " . ($_->{about} // '')) =~ /password/i } params_in($a, 'body');
    return 1 if defined $a->{body} && $a->{body} =~ /password/i;
    return 0;
}
sub body_file ($a) { my ($w) = reverse grep { /^[a-z]/ } split m{/}, $a->{path}; return ($w // 'body') . '.json' }

# a record may carry its own examples (curl, perl: text) where the generated ones would mislead -- a multipart upload,
# a download of bytes; $b in them is the API's base (https://api.<bd>)
sub own_example ($self, $a, $key) { my $t = $a->{$key}; return undef unless defined $t && length $t; my $b = $self->base; $t =~ s/\$b\b/$b/g; return $t =~ s/\n?\z/\n/r }
sub curl_example ($self, $a) {
    if (defined(my $own = $self->own_example($a, 'curl'))) { return $own }
    my @l = ("curl -s" . ($a->{method} eq 'GET' ? '' : " -X $a->{method}") . " '" . $self->base . example_path($a) . "'");
    push @l, '-H "Authorization: Bearer $' . token_var($a) . '"' unless $a->{who} eq 'anyone';
    my $lead = '';
    if (defined(my $body = example_body($a))) {
        push @l, q(-H 'Content-Type: application/json');
        if (holds_password($a)) {
            my $f = body_file($a);
            $lead = "# $f holds the request body above, made with umask 077 (getting-started.md shows how); it never goes on the command line\n";
            push @l, "-d \@$f";
        }
        else { push @l, "-d '" . one_line($body) =~ s/'/'\\''/gr . "'" }
    }
    return $lead . join(" \\\n  ", @l) . "\n";
}
sub perl_example ($self, $a) {
    if (defined(my $own = $self->own_example($a, 'perl'))) { return $own }
    my $m = lc $a->{method};
    my $url = $self->base . example_path($a);
    my $hdr = $a->{who} eq 'anyone' ? '' : ' => {Authorization => "Bearer $ENV{' . token_var($a) . '}"}';
    my $body = example_body($a);
    my ($read, $json) = ('', '');
    if (defined $body && holds_password($a)) {
        # the same file as the cURL example: a password belongs in a file only the person can read, not in a script
        my $f = body_file($a);
        $read = "use Mojo::File ();\nuse Mojo::JSON ();\nmy \$body = Mojo::JSON::decode_json(Mojo::File->new('$f')->slurp);   # the request body, from a file only you can read\n";
        $json = ' => json => $body';
    }
    elsif (defined $body) { $json = ' => json => ' . one_line($body) =~ s/^\{/{ /r =~ s/\}$/ }/r }
    return <<"EOT";
use Mojo::UserAgent;
${read}my \$ua  = Mojo::UserAgent->new;
my \$res = \$ua->$m('$url'$hdr$json)->result;
die \$res->json->{error} // \$res->message unless \$res->is_success;
print \$res->body;
EOT
}

# hearth-cli (Hearth::API::CLI): the command, filled from the record's examples, or what hearth-cli does instead; undef when
# hearth-cli has nothing for the ability
sub cli_command ($self, $a) { return Hearth::API::CLI::command($a, $self->all) }
sub cli_example ($self, $a) {
    my $c = $self->cli_command($a) or return undef;
    return $c->{example} // $c->{builtin};
}
# the words after `hearth-cli` for an index line: the command's, a built-in's, or nothing
sub cli_words ($self, $a) {
    my $c = $self->cli_command($a) or return undef;
    return join ' ', @{ $c->{words} } if $c->{words};
    # a built-in's words: `login` (the address is an argument), `2fa status`; a built-in with no command is 'by itself'
    my ($first, $second) = $c->{builtin} =~ /^hearth-cli (\S+)(?: (\S+))?/ or return 'by itself';
    return $first . (defined $second && $second !~ /[@<]/ ? " $second" : '');
}

# MCP (Hearth::API::MCP): the tool an ability is -- named by its id -- or why it is none. The rule is the server's
# tools_for: an ability for anyone is no tool; the auth group (sessions, passwords, tokens, the second factor, the connected
# apps) is the person's own; one that carries bytes in or out (mcp => 0) cannot be a tool.
sub mcp_tool ($a) {
    return (undef, 'an ability for anyone (no token) is not a tool') if $a->{who} eq 'anyone';
    return (undef, 'the account\'s own doors (sessions, the password, personal tokens, the second factor, the connected apps) are never tools: the person does these on the account page or with hearth-cli') if $a->{path} =~ m{^/auth(?:/|$)};
    return (undef, $a->{mcp_why} // 'it carries bytes in or out, which a tool cannot: the API itself does this') if exists $a->{mcp} && !$a->{mcp};
    return ($a->{id}, undef);
}
# the arguments of a tools/call, from the examples: every parameter by name (a path one, a query one, a body one alike); a
# record with a raw body and no parameters takes it whole as `body`
sub mcp_arguments ($a) {
    my %args;
    for my $p (@{ $a->{params} // [] }) {
        next unless defined $p->{example};
        next if ($p->{type} // '') eq 'file';     # a multipart part carrying a file: a tool sends no bytes
        my $v = $p->{example};
        # a list written as JSON text in the record is a list here
        $v = JSON::PP->new->decode($v) if !ref $v && $v =~ /^\[.*\]$/s && eval { JSON::PP->new->decode($v); 1 };
        $args{ $p->{name} } = $v;
    }
    if (!@{ $a->{params} // [] } && defined $a->{body} && length $a->{body} && !defined $a->{body_type}) {
        my $b = eval { JSON::PP->new->decode($a->{body}) };
        $args{body} = $b if ref $b eq 'HASH';
    }
    return \%args;
}
sub mcp_example ($self, $a) {
    my ($tool) = mcp_tool($a);
    return undef unless defined $tool;
    return json({ jsonrpc => '2.0', id => 1, method => 'tools/call', params => { name => $tool, arguments => mcp_arguments($a) } }) . "\n";
}
# the curl line that posts it, for the page
sub mcp_curl ($self, $a) {
    my $tok = token_var($a);
    return "curl -s -X POST '" . $self->base . "/mcp' \\\n  -H \"Authorization: Bearer \$$tok\" \\\n  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \\\n  -d \@call.json\n";
}

# the errors an ability answers, beyond its own notes: by who and what it does
sub errors ($ab) {
    my @e;
    if ($ab->{who} eq 'anyone') { push @e, [ 400, 'the request was wrong (a missing field, a body that is not JSON): `error` says what' ] }
    else {
        push @e, [ 401, 'no, unknown or expired token (`WWW-Authenticate: Bearer`): refresh it, or sign in again' ];
        if ($ab->{who} eq 'admin') {
            push @e, [ 403, '`needs the admin role`: the account is not an administrator' ];
            push @e, [ 403, '`needs the one-hour admin token ...` with `"how": "/auth/admin-token"`: step up first (getting-started.md, section 4)' ];
        }
        else {
            push @e, [ 403, '`this token may only read`: a `read` token on an ability that changes something' ] if ($ab->{scope} // '') eq 'write';
            push @e, [ 403, 'an app\'s token (OAuth) may not do this: the account\'s own doors are the person\'s' ] if ($ab->{path} =~ m{^/auth(?:/|$)} && $ab->{id} ne 'check-token') || $ab->{id} eq 'set-account';
        }
        push @e, [ 400, 'the request was wrong (a missing field, a body that is not JSON, a value that will not do): `error` says what' ];
        push @e, [ 404, 'no such thing of yours' ] if $ab->{path} =~ /[:#*]/ || $ab->{method} ne 'GET' || grep { /\b404\b/ } @{ $ab->{notes} // [] };
    }
    push @e, [ 429, 'too many requests from this client (the site\'s rate limit), or too many failed sign-ins: wait `Retry-After` seconds' ];
    return sort { $a->[0] <=> $b->[0] } @e;   # $a, $b: sort's own (the ability is $ab above for that reason)
}

# ---- one page per ability --------------------------------------------------------------------------------------

sub page ($self, $a) {
    my $md = "# $a->{title}\n\n`$a->{method} " . show_path($a) . "` -- " . who_text($a) . "\n\n$a->{summary}\n";
    $md .= "\n$a->{description}\n" if defined $a->{description} && length $a->{description};
    $md .= "\n## Parameters\n\n";
    if (my @p = @{ $a->{params} // [] }) {
        $md .= "| Name | In | Type | Required | About | Example |\n|---|---|---|---|---|---|\n";
        $md .= "| `$_->{name}` | $_->{in} | " . ($_->{type} // type_of($_->{example})) . ' | ' . ($_->{required} ? 'yes' : 'no') . ' | ' . ($_->{about} // '') . ' | ' . (defined $_->{example} ? '`' . json_value($_->{example}) . '`' : '') . " |\n" for @p;
    }
    else { $md .= "None.\n" }
    $md .= "\n## Example\n\n";
    if (defined(my $body = example_body($a))) {
        # a body that is not JSON (body_type: multipart/form-data, say) is shown as text, with its type named
        $md .= defined $a->{body_type} ? "Request body ($a->{body_type}):\n\n```text\n$body\n```\n\n" : "Request body:\n\n```json\n$body\n```\n\n";
        $md .= "It carries a password, so the examples below read it from `" . body_file($a) . "`, a file only you can read (`umask 077` before writing it, `rm` after the call), never from the command line: a command line is visible to every process on the machine and kept by the shell's history.\n\n" if holds_password($a);
    }
    $md .= "Answer (`$a->{status}`):\n\n```json\n" . ($a->{response} =~ s/\n\z//r) . "\n```\n";
    $md .= "\n## Errors\n\nEvery error is `{\"error\": \"plain words\"}` with the status that says what went wrong" . (@{ $a->{notes} // [] } ? '; the notes below name this ability\'s own' : '') . ".\n\n";
    $md .= "| Status | When |\n|---|---|\n" . join('', map { "| $_->[0] | $_->[1] |\n" } errors($a));
    if (my @n = @{ $a->{notes} // [] }) { $md .= "\n## Notes\n\n" . join('', map { "- $_\n" } @n) }
    $md .= "\n## cURL\n\n```sh\n" . $self->curl_example($a) . "```\n";
    $md .= "\n## hearth-cli\n\n" . $self->cli_section($a);
    $md .= "\n## Perl\n\n```perl\n" . $self->perl_example($a) . "```\n";
    $md .= "\n## MCP\n\n" . $self->mcp_section($a);
    $md .= "\nBack to [the index](llms.txt) - [getting started](getting-started.md) - [everything on one page](reference.md)\n";
    return $md;
}
# the hearth-cli part of a page: the command that runs, or the built-in, or that there is none
sub cli_section ($self, $a) {
    my $c = $self->cli_command($a);
    return "Not in hearth-cli: this ability has no command.\n" unless $c;
    return "hearth-cli covers this by itself: $c->{builtin}\n" if $c->{builtin} && $c->{builtin} =~ /^\(/;
    return "```sh\n$c->{builtin}\n```\n" if $c->{builtin};
    my $t = "```sh\n$c->{example}\n```\n";
    $t .= "\nUsage: `$c->{usage}`" . ($a->{who} eq 'admin' ? ' -- an admin command: hearth-cli asks for the authenticator code when it holds no admin token.' : '.') . "\n";
    return $t;
}
# the MCP part of a page: the tool and a tools/call that runs it, or why there is no tool
sub mcp_section ($self, $a) {
    my ($tool, $why) = mcp_tool($a);
    return "No MCP tool: $why.\n" unless defined $tool;
    my $t = "The tool `$tool` of the MCP server at `" . $self->base . "/mcp`" . ($a->{who} eq 'admin' ? ' (listed to the one-hour admin token alone)' : ($a->{scope} // '') eq 'write' ? ' (a write token; a read token does not see it)' : '') . ". A `tools/call` for it, as `call.json`:\n\n";
    $t .= "```json\n" . $self->mcp_example($a) . "```\n\n```sh\n" . $self->mcp_curl($a) . "```\n";
    $t .= "\nA Claude connected over MCP (apps-and-ai-clients.md) calls it by itself; the JSON above is what travels.\n";
    return $t;
}

# ---- the index files -------------------------------------------------------------------------------------------

sub llms_txt ($self) {
    my ($b, $h) = ($self->base, $self->host);
    my $t = <<"EOT";
# Hearth API at $h

> One address, $b/api/v1, for everything a script, a phone or an AI client does instead of a browser page.
> Every answer is JSON; every error is {"error": "plain words"} with the status that says what went wrong. A call
> carries `Authorization: Bearer <token>` and nothing else is read -- the pages of this reference too: they answer
> to the same token, and list what the token's account may use. Read getting-started.md first, then the page of
> each ability before calling it.

Three clients, one API: `curl` (every page shows the call), `hearth-cli` (the realm's command-line client: one command
per ability, named below as `hearth-cli <words>`; `hearth-cli login you\@example.com` signs in), and an app or a Claude
connected over OAuth 2.1 and MCP at $b/mcp (apps-and-ai-clients.md), where every ability named below as a tool is one it
can call as the account, no token to copy. The same token is good at every app of the realm (drive, notes, calendar,
contacts, search, the login's /auth), not only here.

- Getting started: $b/getting-started.md
- Apps and AI clients (OAuth 2.1, the MCP server at $b/mcp): $b/apps-and-ai-clients.md
- Everything on one page: $b/reference.md (as data: $b/reference.json)
- The live index (with the token, like every page here): $b/api/v1
- A Claude Code skill: $b/skill/SKILL.md
- In a browser: $b/ (the same reference, as a page; one ability at $b/reference/<id>)

EOT
    my @g = $self->groups;
    $t .= "## Abilities\n\n(none registered yet)\n" unless @g;
    for my $g (@g) {
        $t .= "## $g->[0]\n\n";
        for my $a (@{ $g->[1] }) {
            my $cli = $self->cli_words($a);
            my ($tool) = mcp_tool($a);
            $t .= "- $a->{title}: $a->{method} " . show_path($a) . " -- $a->{who}" . ($a->{scope} ? " ($a->{scope})" : '')
                . (defined $cli ? " -- hearth-cli $cli" : ' -- not in hearth-cli') . (defined $tool ? " -- tool $tool" : '') . " -- $b/$a->{id}.md\n";
        }
        $t .= "\n";
    }
    return $t;
}

sub reference_md ($self) {
    my $h = $self->host;
    my $t = "# Hearth API at $h -- the reference\n\nEvery ability, in one page. Each has its own page too, `/<id>.md`; the index is `/llms.txt`; in a browser, `" . $self->base . "/`.\n\n";
    my @g = $self->groups;
    $t .= "No ability is registered yet.\n" unless @g;
    for my $g (@g) {
        $t .= "## $g->[0]\n\n| Ability | Call | Who | hearth-cli | Summary |\n|---|---|---|---|---|\n";
        for my $a (@{ $g->[1] }) {
            my $cli = $self->cli_words($a);
            $t .= "| [$a->{title}]($a->{id}.md) | `$a->{method} " . show_path($a) . "` | $a->{who}" . ($a->{scope} ? " ($a->{scope})" : '') . ' | ' . (defined $cli ? "`$cli`" : '-') . " | $a->{summary} |\n";
        }
        $t .= "\n";
    }
    for my $a ($self->abilities) { $t .= "---\n\n" . ($self->page($a) =~ s/^# /## /r =~ s/^## (Parameters|Example|Errors|Notes|cURL|hearth-cli|Perl|MCP)$/### $1/mgr =~ s/\nBack to \[the index\].*\n\z//r) }
    return $t;
}

# every record as data, each with what the pages print: the path as shown, the parameters with their types, the hearth-cli
# command, the MCP tool, the four examples, the errors, and where its pages are
sub reference_json ($self) {
    my @a = map {
        my $a = $_;
        my %r = %$a; delete $r{handler};
        $r{path} = show_path($a);
        $r{params} = [ map { +{ %$_, type => ($_->{type} // type_of($_->{example})) } } @{ $a->{params} // [] } ];
        $r{group} = group_of($a);
        $r{page} = $self->base . "/$a->{id}.md"; $r{html} = $self->base . "/reference/$a->{id}";
        my ($tool, $why) = mcp_tool($a);
        $r{mcp_tool} = $tool; $r{mcp_tool_why} = $why unless defined $tool; delete $r{mcp};
        $r{cli} = $self->cli_command($a);
        $r{examples} = { curl => $self->curl_example($a), cli => $self->cli_example($a), perl => $self->perl_example($a), mcp => $self->mcp_example($a) };
        $r{errors} = [ map { +{ status => $_->[0], when => $_->[1] } } errors($a) ];
        delete @r{qw(curl perl)};
        \%r;
    } $self->abilities;
    return json({ version => 'v1', hearthd => $self->{version}, base => $self->base . '/api/v1', mcp => $self->base . '/mcp', abilities => \@a }) . "\n";
}

# the shell block that installs hearth-cli, the realm's command-line client (`sudo apt install hearth-cli` from the
# realm's own apt repository, the one hearthd comes from): lines, for getting-started and the account page alike. The key
# the apt line names is downloaded when its URL is known (features.api.apt_key_url), else named for the administrator to
# hand over. Without an apt source (features.api.apt_source unset and none readable on the node) one line says so.
sub install_lines ($self) {
    my $src = $self->{apt_source};
    return ("# the realm's apt source is not named yet (features.api.apt_source): ask your administrator for its line, then", 'sudo apt install hearth-cli') unless defined $src && length $src;
    my $keyring = Hearth::API::Abilities::apt_keyring_of($src);
    my @l = ('sudo install -d /etc/apt/keyrings');
    if (defined $keyring && defined $self->{apt_key_url}) { push @l, "curl -fsSL '$self->{apt_key_url}' | sudo tee $keyring >/dev/null" }
    elsif (defined $keyring) { push @l, "# $keyring: the key the packages are signed with -- copy it from a machine of the realm, or ask your administrator for it" }
    push @l, "echo '$src' | sudo tee /etc/apt/sources.list.d/hearth.list >/dev/null", 'sudo apt update && sudo apt install hearth-cli';
    return @l;
}
# signing in with hearth-cli: the address; a realm on its own authority adds its certificate
sub login_line ($self, $email = 'you@example.com') { return "hearth-cli login $email" . ($self->{own_ca} ? ' --ca <the realm CA certificate>' : '') }
# the Claude Code skill, installed with the token: the file is behind the token like every page
sub skill_lines ($self) {
    my $b = $self->base;
    return ('mkdir -p ~/.claude/skills/hearth-api', "curl -sS -K ~/.config/hearth-api/curlrc '$b/skill/SKILL.md' > ~/.claude/skills/hearth-api/SKILL.md");
}

sub getting_started ($self) {
    my ($b, $h) = ($self->base, $self->host);
    my $install = join "\n", $self->install_lines;
    my $login = $self->login_line;
    my $skill = join "\n", $self->skill_lines;
    my $ca = $self->{own_ca} ? "\nThis realm signs its certificates with its own authority: `--ca` names its certificate, which your administrator\nprints with `sudo hearth cert ca` on a node (curl takes the same file with `--cacert`).\n" : '';
    my $bd = $self->{base_domain};
    return <<"EOT";
# Getting started with the Hearth API at $h

The API lives at `$b/api/v1`. It serves the accounts of this realm -- an address under `$self->{base_domain}` or
one of its mail domains; an account of another realm signs in at that realm's own `api.<its domain>`. Every answer is
JSON. Every error is JSON too, `{"error": "plain words"}`, with the status that says what went wrong (section 7). Lists
come as `{"items": [...], "total": N}`, with `"next"` when there is more to fetch. Times are ISO 8601, UTC.
`$b/llms.txt` lists every ability; each has a page, `$b/<id>.md`, with its parameters, an example answer, the errors,
and a cURL, a hearth-cli, a Perl and an MCP example written for it. The reference answers to the same token as the API
(section 2), and lists what your account may use: an administrator sees the admin abilities, everyone else does not. In
a browser, signed in to the realm, `$b/` is the same reference as a page, with a search box.

## 1. Get a token -- three ways in

**With curl.** Sign in with the account's address and password. The one-line way is HTTP Basic, the standard form:
curl asks for the password without echoing it and sends it in the request header, so it is never on the command line,
in the shell's history or in `ps`. `umask 077` makes every file this shell writes yours alone (mode 0600).

```sh
umask 077; curl -sS -u you\@example.com -X POST '$b/api/v1/auth/login' > session.json
```

For a script, `curl -n` reads the address and password from a `~/.netrc` of mode 0600 (`machine $h login you\@example.com
password ...`) in place of `-u`. Basic is base64, not secrecy: TLS is what protects it on the way, as it protects the
body below.

The other form is a JSON body, `{"email": ..., "password": ...}`, for a script that holds the password elsewhere. The
password goes in a file only you can read and is removed after the call, never on the command line: a command line is
visible to every process on the machine and kept by the shell's history. `read -rs` takes the password without echoing
it.

```sh
umask 077; read -rsp 'password: ' PW; echo
python3 -c 'import json,sys; print(json.dumps({"email": sys.argv[1], "password": sys.stdin.read().rstrip("\\n")}))' you\@example.com <<<"\$PW" > login.json; unset PW
curl -s -X POST '$b/api/v1/auth/login' -H 'Content-Type: application/json' -d \@login.json > session.json; rm login.json
```

`session.json` holds the answer:

```json
{"token": "...", "refresh_token": "...", "expires_in": 86400, "account_id": 12, "email": "you\@example.com", "roles": ["user"]}
```

`token` is good for `expires_in` seconds (a day); `refresh_token` for as long as the session lives. Keep both in that
file or another only you can read, never in a URL, a log or a shell history. An unknown address and a wrong password
answer the same 401. Ten failed sign-ins in fifteen minutes from one address, or for one account, answer 429 with
`Retry-After: 900`: wait that long.

**With hearth-cli.** The realm's command-line client signs in once (`$login`), keeps the token in a file of mode
0600, refreshes it, and has one command per ability -- every page here prints it. Section 5 installs it.

**As an app or a Claude.** An app, a script that should never hold your password, or Claude itself (Claude Code, Claude
Desktop, claude.ai) connects over OAuth 2.1: it registers itself with the realm's login, sends you to sign in and allow
it, and gets a token of its own, which you can disconnect any time from the account page. For a Claude that is one line,
`claude mcp add --transport http hearth $b/mcp`, and every ability you may use is a tool it calls as you.
`$b/apps-and-ai-clients.md` has the steps and the flow by hand.

For a script or an AI client that should keep working without signing in again, make a **personal token** instead
(`POST /api/v1/auth/tokens` with `{"name": "my script", "scope": "read", "expires_days": 90}`, signed in): it is shown
once, lives on its own (a sign-out does not end it), and the account page lists and revokes it.

## 2. Send it with every call -- one token, everywhere

Only the `Authorization` header is read: no cookie, no `?token=`, no HTTP Basic (that is the sign-in's own form, above;
anywhere else it is a 401). The safer way keeps the header in a
curl config file (yours alone under the same `umask`) and names the file with `-K`, so the token is never on a
command line either:

```sh
printf 'header = "Authorization: Bearer %s"\\n' "\$(python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])' < session.json)" > hearth.curlrc
curl -s -K hearth.curlrc '$b/api/v1/account'
```

The short way puts the token on the command line from a variable; it is what every ability's page shows, as a
template. Fine inside a script that reads the token from a file; at a prompt, prefer the config file:

```sh
curl -s '$b/api/v1/account' -H "Authorization: Bearer \$TOKEN"
```

The pages of this reference want the header too -- `curl -s -K hearth.curlrc '$b/llms.txt'`; without a token they
answer 401 like any ability.

**One token, everywhere.** The token is good at every app of the realm, not only here: `https://drive.$bd/`,
`https://notes.$bd/`, `https://calendar.$bd/`, `https://contacts.$bd/`, `https://search.$bd/` and the login's
`/auth` take the same `Authorization: Bearer` header in place of the browser's cookie (a script downloads a file from
the drive's own address with it; the API's own drive abilities relay to the same place), and so does the MCP server at
`$b/mcp`. A `read` token is refused on anything but a GET, everywhere. A token in a URL is refused everywhere.

## 3. When a call answers 401

The token has expired or was revoked. With a sign-in token, refresh:

```sh
curl -s -X POST '$b/api/v1/auth/refresh' -H 'Content-Type: application/json' -d '{"refresh_token": "..."}'
```

The answer is a new pair and the old refresh token is spent. A refresh whose answer was lost (a dropped connection)
may be repeated within five minutes and gets a working pair back, flagged `"recovered": true`. After a sign-out there is
nothing to refresh: sign in again. A personal token is not refreshed: make a new one.

## 4. Scopes, and the admin token

A token has a scope: `read` < `write`. A sign-in token is `write` -- an administrator's too; a personal token takes the
scope it was made with, `write` at most. An ability says what it needs: `read` for looking, `write` for changing.

The administrator's abilities (the `admin` group of `llms.txt`, listed for an account holding the admin role) run on a
third kind, the **one-hour admin token**: `POST $b/api/v1/auth/admin-token`, with your sign-in token in the header and
the code from your authenticator app in the body (`{"code": "123456"}`, or `{"recovery_code": "..."}`), answers
`{"token": "...", "expires_in": 3600, "scope": "admin"}`. Send that token on the admin calls -- their examples write it
as `\$ADMIN_TOKEN` -- and step up again when the hour is over. An administrator without a second factor enrolled (the
Security section of the account page, or `POST $b/api/v1/auth/second-factor/totp` then `.../totp/confirm` with the app's
first code) gets 403 and a sentence saying so. A wrong code is 401; five wrong codes in ten minutes, and the account
answers 429 for a while. hearth-cli asks for the code by itself.

## 5. hearth-cli, and a Claude Code skill

`hearth-cli` is the realm's command-line client: one subcommand per ability, built from the index, so `hearth-cli account
show` and `hearth-cli blocks add deals\@you.example.com` need no reading here (each ability's page prints its line all the
same). It comes from the realm's own apt repository, the one `hearthd` comes from:

```sh
$install
$login
```
$ca
`hearth-cli` asks for the password (never an argument), keeps the token in a file of mode 0600, refreshes it, and steps
up for the admin abilities with your authenticator code. `hearth-cli --help` lists what your account may do; `-j` prints
the server's JSON as it came.

For Claude Code, `$b/skill/SKILL.md` is a skill that looks every call up here before writing it. It is behind the
token like every page, so fetch it with your curl config file (section 2) into your skills directory:

```sh
$skill
```

Claude itself -- Claude Code, Claude Desktop, claude.ai -- connects to your account over MCP at `$b/mcp`, with no
token to copy: it registers itself, sends you to sign in and allow it, and every ability you may use is a tool it
can call as you. `$b/apps-and-ai-clients.md` has the steps (`claude mcp add --transport http hearth $b/mcp`).

## 6. Limits

The API answers at most 20 requests a second per client address on each of its nodes, with a burst of 60 allowed
(a client past that is answered `429 {"error": "too many requests"}` before the daemon sees the call, and should slow
down), and 5 a second with a burst of 10 on the sign-in alone. Ten failed sign-ins in fifteen minutes for an address,
or from one client, answer `429` with `Retry-After: 900`; five wrong authenticator codes in ten minutes, `429` with
`Retry-After: 600`. Bodies are taken up to 64 MB in one request (an upload goes in several). A download may take ten
minutes; any other call, a minute.

## 7. The statuses

| Status | Meaning |
|---|---|
| 200 | done; the answer is the thing asked for |
| 201 | made |
| 202 | taken: it will be done (a message to send) |
| 400 | the request was wrong; `error` says what |
| 401 | not signed in: no, unknown or expired token (the answer carries `WWW-Authenticate: Bearer`) |
| 403 | the token may not do this (its scope, or an admin ability without the one-hour admin token: `how` says where to get it), or the account lacks the admin role |
| 404 | no such ability, or no such thing of yours |
| 409 | it exists already |
| 410 | a link or an invitation that was spent or has expired |
| 429 | too many requests, or too many failed sign-ins: wait `Retry-After` seconds |
| 502, 503 | the app behind an ability cannot be reached, or the realm does not run it: `error` names it |
| 5xx | the server's fault; its log has the details |

## 8. Everything else

`$b/llms.txt` -- the index. `$b/reference.md` -- every ability on one page. `$b/api/v1` -- the live index as JSON
(with the token, like every page here). `$b/reference.json` -- every record as data, with its examples.
`$b/skill/SKILL.md` -- a Claude Code skill that looks every call up here before writing it.
`$b/` in a browser -- the same reference as a page: a table of contents by family, a search box, every example.
EOT
}

# OAuth 2.1 for apps and AI clients, and the MCP server: the page a developer or a Claude reads to connect (docs/api.md "Apps
# and AI clients" is the operator's side of it)
sub apps_and_ai_clients ($self) {
    my ($b, $h) = ($self->base, $self->host);
    my $bd = $self->{base_domain};
    my $login = "https://login.$bd";
    return <<"EOT";
# Apps and AI clients: OAuth 2.1 and the MCP server at $h

An app, an AI client or a script that should work **as you, without your password**, connects to this realm the way
the big providers' apps do: OAuth 2.1 with the realm's own sign-in as the consent screen. You allow it once, it gets
a token of its own, and you can disconnect it any time from the account page ("Connected apps") or with `DELETE
$b/api/v1/auth/apps/{client_id}`. The token it gets is an API token like any other -- good at `$b/api/v1`, at the MCP
server `$b/mcp`, and at every app of the realm -- with the scopes you allowed and never more than your account has:
no app ever gets the administrator's abilities, those run on the one-hour admin token alone.

## Connect a Claude

Claude Code (and Claude Desktop, and claude.ai's connectors) speak MCP. Add this realm as an MCP server over HTTP:

```sh
claude mcp add --transport http hearth $b/mcp
```

The first call answers 401 with `WWW-Authenticate: Bearer resource_metadata="$b/.well-known/oauth-protected-resource"`.
Claude reads that document, finds the authorization server ($login), registers itself there, opens a browser at
`$login/oauth/authorize`: you sign in as on any site of the realm (your authenticator code is not asked for -- an
app's token never carries administrator powers) and see **"Allow Claude?"** with what it asks -- to see your mail,
files, notes, calendar and contacts; to change them; to stay connected -- and Allow or Deny. From then on every
ability your account may use is a tool Claude can call as you: `calendar-events`, `notes-create`, `mail-list`,
`drive-list`, `contacts-list`, `search`. A tool's description names the HTTP call it stands for; a refusal comes back
in the API's words. The connected Claude shows under "Connected apps" on your account page with when it was last
used, and one button disconnects it (its tokens die at once; it asks again the next time it wants in).

In claude.ai: Settings, Connectors, Add custom connector, the URL `$b/mcp`; the same sign-in and consent follow. In
Claude Desktop: Settings, Connectors, the same.

## The flow, by hand

Everything Claude does above a script can do with curl. The documents first:

```sh
curl -s $b/.well-known/oauth-protected-resource      # the resource: who its authorization server is, the scopes
curl -s $login/.well-known/oauth-authorization-server # the server: the endpoints, S256, the auth methods
```

**Register** a public client (RFC 7591; no secret -- PKCE stands in for one; https redirect URIs, or http on
localhost / 127.0.0.1 for a client on your own machine; a client address may register ten an hour):

```sh
curl -s -X POST $login/oauth/register -H 'Content-Type: application/json' \\
  -d '{"client_name": "My script", "redirect_uris": ["http://localhost:8765/callback"], "token_endpoint_auth_method": "none"}'
```

The answer carries `client_id`. **PKCE**: make a verifier (43 to 128 characters of `A-Z a-z 0-9 - . _ ~`) and its
challenge, `BASE64URL(SHA256(verifier))`:

```sh
V=\$(head -c 48 /dev/urandom | base64 | tr -d '=+/' | cut -c1-43)
C=\$(printf %s "\$V" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')
```

**Authorize**: open this in a browser (sign in, allow); the browser is sent to your redirect URI with `code=` and
`state=` (and `iss=$login`):

```text
$login/oauth/authorize?response_type=code&client_id=<client_id>&redirect_uri=http%3A%2F%2Flocalhost%3A8765%2Fcallback&scope=read+write+offline_access&state=<random>&code_challenge=\$C&code_challenge_method=S256
```

`scope` is any of `read` (look), `write` (change), `offline_access` (a refresh token: stay connected); none asked
means all three. `prompt=consent` asks again even when you allowed this client before. **The tokens**:

```sh
curl -s -X POST $login/oauth/token -d grant_type=authorization_code -d client_id=<client_id> \\
  -d redirect_uri=http://localhost:8765/callback -d code=<code> -d code_verifier="\$V"
```

answers `{"access_token": ..., "token_type": "Bearer", "expires_in": 3600, "refresh_token": ..., "scope": "write offline_access"}`.
The access token lives an hour; `refresh_token` ninety days, and every refresh (`grant_type=refresh_token`,
`refresh_token`, `client_id`) mints a new pair -- a client in use never falls off. A refresh whose answer was lost
may be repeated within five minutes. `POST $login/oauth/revoke` with `token` and `client_id` ends a token early;
disconnecting the app on the account page ends them all.

## What an app's token may do

Everything your account may, within its scope -- `read` reads, `write` reads and writes -- at `$b/api/v1`, at `$b/mcp`
and at the realm's apps, except the account's own doors: sessions, the password, personal tokens, the second factor,
the connected apps themselves and the recovery address answer `403` to an app's token (the person does those on the
account page or with hearth-cli). `GET /api/v1/auth/introspect` says `"kind": "app"` for such a token. There is no
sign-out for it: disconnect the app, or have it revoke its token at `$login/oauth/revoke`.

## The MCP server

`$b/mcp` is a Model Context Protocol server over Streamable HTTP: `POST` JSON-RPC 2.0 messages with
`Authorization: Bearer <token>` (any API token works, not only an app's: a personal token from `hearth-cli tokens
create`, or the one-hour admin token for the administrator's tools), `Accept: application/json, text/event-stream`;
every answer is plain JSON. Protocol versions `2025-06-18` and `2025-03-26`; no sessions (`Mcp-Session-Id` is never
issued, so the three API nodes behind the edge answer alike); `GET` answers 405 (no server-initiated stream).

- `tools/list`: one tool per ability the token may use, named by the ability's id, with an input schema made from
  its parameters. A `read` token sees the abilities that look; a `write` token those that change too; the admin
  abilities appear with the admin token alone. The auth group (sessions, password, tokens, the second factor,
  connected apps) is never a tool, nor is anything that carries bytes in or out (downloads, uploads). Every
  ability's page here ends with its tool and a `tools/call` for it, or says why it is none.
- `tools/call`: the ability itself, run as the account; the answer as `content` (the JSON as text) and
  `structuredContent` (the object); a refusal as `isError` with the API's sentence.
- `resources/list` and `resources/read`: this reference -- `hearth://api/llms.txt`, `hearth://api/getting-started.md`,
  `hearth://api/apps-and-ai-clients.md`, `hearth://api/reference.md` -- as your account may use it.
- `prompts/get getting-started`: the getting-started page as a first message.

Every `tools/call` is audited (`mcp.call`) on top of what the ability itself records, and shows on the Activity pages.

Back to [the index](llms.txt) - [getting started](getting-started.md) - [everything on one page](reference.md)
EOT
}

sub skill_md ($self) {
    my ($b, $h) = ($self->base, $self->host);
    my @g = $self->groups;
    my $families = @g ? join("\n", map { "- `$_->[0]` (" . scalar(@{ $_->[1] }) . '): ' . join(', ', map { $_->{id} } @{ $_->[1] }[0 .. ($#{ $_->[1] } < 5 ? $#{ $_->[1] } : 5)]) . (@{ $_->[1] } > 6 ? ', ...' : '') } @g) : '- (none registered yet)';
    return <<"EOT";
---
name: hearth-api
description: Use the Hearth API at $h -- sign in and hold a token, read and change the account's mail, files, notes, calendar, contacts, addresses, blocks and settings, search, list and end sessions, and as an administrator the accounts, the fleet and its requests. Use when asked to script, automate or look something up against $h; look every call up at $b/llms.txt and the ability's own page before writing it.
allowed-tools: Bash(curl:*), Bash(hearth-cli:*)
---

# Hearth API at $h

The API and its reference answer only to a call that carries a token, `Authorization: Bearer <token>`. Before
anything else, make sure the person has one at hand: a personal token of scope `read` is enough to read the reference
(they make one with `hearth-cli` or `POST $b/api/v1/auth/tokens`, signed in), and the calls themselves need the scope
the page names. Have them keep it in a curl config file only they can read, `~/.config/hearth-api/curlrc` (mode 0600),
holding one line, `header = "Authorization: Bearer <token>"` -- `$b/getting-started.md`, section 2, shows how to write
it -- and fetch every page and make every call with `curl -sS -K ~/.config/hearth-api/curlrc <url>`, so the token is
never on a command line. Never ask for the token to be pasted into the conversation, never print one, never put one
in a URL or a log.

Before writing any call:

1. Fetch `$b/llms.txt`: the abilities the person's account may use, with their method, path, who may call them, the
   hearth-cli words and the MCP tool of each.
2. Fetch the ability's page, `$b/<id>.md`: parameters with their types, an example answer, the errors, the notes, and
   a cURL, a hearth-cli, a Perl and an MCP example. Never guess a path or a field; the page is the contract.
3. Read `$b/getting-started.md` once for the token, the Bearer header, the refresh, the limits and the statuses.

The families (the first word of the path; what this account may use is in `llms.txt`):

$families

Rules:

- Every answer is JSON; on an error read `error` and stop. Do not retry a 4xx blindly. A 401 on a sign-in token means
  refresh (`POST /api/v1/auth/refresh`); on a personal token, ask the person for a new one. A 429 means wait
  `Retry-After` seconds.
- Lists come as `{"items": [...], "total": N}`; follow `next` when it is there.
- When `hearth-cli` is installed and signed in (`hearth-cli whoami` answers), prefer its line -- every page prints
  the exact command, `hearth-cli <group> <verb> ...`; it keeps and refreshes the token itself and `-j` prints the
  server's JSON.
- The admin abilities (the `admin` group, listed only for an administrator) run on the one-hour admin token from
  `POST $b/api/v1/auth/admin-token` (getting-started.md, section 4): a 403 whose `how` is `/auth/admin-token` means
  exactly that. Ask the person for the six-digit code from their authenticator app only then -- never before it is
  needed -- post it with the sign-in token, use the token it answers for the admin calls, and step up again when it
  expires; `hearth-cli` does all of this on the first admin command. Never try an admin ability with an ordinary token.
- The live index, `$b/api/v1` (with the token), says which abilities this server has for this account; a page that is
  not in `llms.txt` does not exist for it.

When to use MCP instead: if this Claude is connected to the realm over MCP (`claude mcp add --transport http hearth
$b/mcp`; the person signs in and allows it once, no token to handle), every ability that is a tool -- `llms.txt`
names them -- is better called as a tool than written as a curl line: the same guards, the same words, and nothing
secret in the conversation. Reach for curl or hearth-cli when there is no tool: a download or an upload of bytes
(the drive's file, a zip, a mail attachment, the notes export), the account's own doors (sessions, tokens, the
password, the second factor), and anything to be scripted for later.
EOT
}

# ---- the HTML view ------------------------------------------------------------------------------------------------
#
# The same records as a page for a browser, in the realm's look: the daemon (Hearth::API::App) wraps what these make in
# the theme's head, header and footer. html_index is the reference as one page -- the lead, a table of contents by
# family in the side nav with a search box, every ability a <details> section with its examples in tabs; html_page one
# ability on its own, with the same side nav. Nothing here is fetched from outside the realm: the script is inline and
# the stylesheet the skin's. The search is over ids, titles and paths, in the browser, with the index embedded as JSON.

sub esc ($s) { return Hearth::Markdown::escape_html($s) }
# a record's prose (the description, a note) as HTML: Markdown, so `code` spans render; the one paragraph unwrapped
sub inline_html ($text) { my $h = Hearth::Markdown::markdown($text // ''); $h =~ s/\A<p>//; $h =~ s/<\/p>\s*\z//; return $h }
sub method_tag ($m) { return '<span class="ref-m ref-m--' . lc($m) . '">' . esc($m) . '</span>' }
# the search index embedded in the page (a </ inside is split so it cannot end the script element)
sub index_script ($self) { return '<script type="application/json" id="ref-index">' . ($self->search_index_json =~ s{</}{<\\/}gr) . "</script>\n" }

# what the index knows of each ability, for the search box
sub search_index_json ($self) {
    return JSON::PP->new->canonical->encode([ map { { id => $_->{id}, title => $_->{title}, group => group_of($_), method => $_->{method}, path => show_path($_), who => $_->{who} } } $self->abilities ]);
}

# the search box: one in the side nav, one in the phone's bar (the script keeps the two equal)
sub search_box { return qq(<input class="form-input ref-search" type="search" placeholder="Find an ability" aria-label="Find an ability" autocomplete="off">\n) }
# the bar at the top of the page on a phone (the skin shows it under 861px only): the button that opens the side nav
# as a drawer -- the skin's pane pattern, the checkbox #pane-toggle before .app__body -- and the search box beside it
sub pane_bar { return '<div class="pane-bar"><label for="pane-toggle" class="btn btn-ghost btn-sm">&#9776; Abilities</label>' . search_box() . "</div>\n" }

# the side nav: the search box and one link per ability under its family; $current marks one. On a desktop it sticks
# beside the page and scrolls on its own (sidenav--page); on a phone it is a drawer the bar's button opens and the
# backdrop after it closes
sub html_nav ($self, $current = undef) {
    my $h = qq(<nav class="sidenav sidenav--tree sidenav--page ref-nav" id="pane" aria-label="Abilities">\n) . search_box() . qq(<div class="ref-count text-muted"></div>\n);
    for my $g ($self->groups) {
        $h .= '<div class="sidenav__group ref-nav__group" data-group="' . esc($g->[0]) . '">' . esc($g->[0]) . ' <span class="badge">' . scalar(@{ $g->[1] }) . "</span></div>\n";
        for my $a (@{ $g->[1] }) {
            my $cls = 'sidenav__item ref-nav__item' . ((defined $current && $current eq $a->{id}) ? ' is-active' : '');
            $h .= qq(<a class="$cls" data-id=") . esc($a->{id}) . '" href="/reference/' . esc($a->{id}) . '">' . method_tag($a->{method}) . ' ' . esc($a->{title}) . "</a>\n";
        }
    }
    $h .= qq(<div class="sidenav__foot"><a class="sidenav__item" href="/getting-started">Getting started</a><a class="sidenav__item" href="/apps-and-ai-clients">Apps and AI clients</a><a class="sidenav__item" href="/llms.txt">llms.txt</a><a class="sidenav__item" href="/reference.md">reference.md</a><a class="sidenav__item" href="/reference.json">reference.json</a><a class="sidenav__item" href="/skill/SKILL.md">The Claude Code skill</a></div>\n</nav>\n<label for="pane-toggle" class="pane-backdrop" aria-hidden="true"></label>\n);
    return $h;
}

# one ability's section: the call, who, the prose, the parameters, the request and the answer, the errors, the notes,
# the examples in tabs (cURL, hearth-cli, Perl, MCP)
sub html_section ($self, $a) {
    my $id = esc($a->{id});
    my $h = '<div class="ref-call">' . method_tag($a->{method}) . ' <code>' . esc(show_path($a)) . '</code> <span class="ref-who">' . esc(who_text($a)) . "</span> <a class=\"ref-md\" href=\"/$id.md\">as Markdown</a></div>\n";
    $h .= '<p class="ref-summary">' . inline_html($a->{summary}) . "</p>\n";
    $h .= '<div class="ref-desc">' . Hearth::Markdown::markdown($a->{description}) . "</div>\n" if defined $a->{description} && length $a->{description};
    $h .= "<h3>Parameters</h3>\n";
    if (my @p = @{ $a->{params} // [] }) {
        $h .= qq(<div class="table-wrap"><table class="table table--compact ref-params"><thead><tr><th>Name</th><th>In</th><th>Type</th><th>Required</th><th>About</th><th>Example</th></tr></thead><tbody>\n);
        $h .= '<tr><td><code>' . esc($_->{name}) . '</code></td><td>' . esc($_->{in}) . '</td><td>' . type_of($_->{example}) . '</td><td>' . ($_->{required} ? 'yes' : 'no') . '</td><td>' . inline_html($_->{about} // '') . '</td><td>' . (defined $_->{example} ? '<code>' . esc(json_value($_->{example})) . '</code>' : '') . "</td></tr>\n" for @p;
        $h .= "</tbody></table></div>\n";
    }
    else { $h .= "<p class=\"text-muted\">None.</p>\n" }
    if (defined(my $body = example_body($a))) {
        $h .= '<h3>Request body' . (defined $a->{body_type} ? ' (' . esc($a->{body_type}) . ')' : '') . "</h3>\n<pre class=\"ref-pre\"><code>" . esc($body) . "</code></pre>\n";
        $h .= "<p class=\"text-muted\">It carries a password, so the examples read it from <code>" . esc(body_file($a)) . "</code>, a file only you can read, never from the command line.</p>\n" if holds_password($a);
    }
    $h .= "<h3>Answer <small>(" . esc($a->{status}) . ")</small></h3>\n<pre class=\"ref-pre\"><code>" . esc($a->{response} =~ s/\n\z//r) . "</code></pre>\n";
    $h .= "<h3>Errors</h3>\n<table class=\"table table--compact ref-errors\"><tbody>\n" . join('', map { '<tr><td class="num">' . $_->[0] . '</td><td>' . inline_html($_->[1]) . "</td></tr>\n" } errors($a)) . "</tbody></table>\n";
    if (my @n = @{ $a->{notes} // [] }) { $h .= "<h3>Notes</h3>\n<ul class=\"ref-notes\">\n" . join('', map { '<li>' . inline_html($_) . "</li>\n" } @n) . "</ul>\n" }
    # the examples: four panes, one shown at a time (all of them without the script)
    my ($tool, $why) = mcp_tool($a);
    my $cli = $self->cli_command($a);
    my %pane = (curl => $self->curl_example($a), perl => $self->perl_example($a));
    $pane{cli} = !$cli ? undef : $cli->{builtin} ? $cli->{builtin} . "\n" : "$cli->{example}\n\n# usage: $cli->{usage}\n";
    $pane{mcp} = defined $tool ? "# call.json -- the tool $tool at " . $self->base . "/mcp\n" . $self->mcp_example($a) . "\n" . $self->mcp_curl($a) : undef;
    my @tabs = ([ curl => 'cURL' ], [ cli => 'hearth-cli' ], [ perl => 'Perl' ], [ mcp => 'MCP' ]);
    $h .= "<h3>Examples</h3>\n<div class=\"ref-ex\" data-tabs>\n<div class=\"ref-tabs\" role=\"tablist\">" . join('', map { '<button type="button" class="ref-tab' . ($_->[0] eq 'curl' ? ' is-active' : '') . '" role="tab" data-pane="' . $_->[0] . '"' . (defined $pane{ $_->[0] } ? '' : ' data-none="1"') . '>' . $_->[1] . '</button>' } @tabs) . "<span class=\"toolbar__spacer\"></span><button type=\"button\" class=\"btn btn-ghost btn-sm ref-copy\">Copy</button></div>\n";
    for my $t (@tabs) {
        my $text = $pane{ $t->[0] };
        $text //= $t->[0] eq 'cli' ? "Not in hearth-cli: this ability has no command." : "No MCP tool: $why.";
        $h .= '<pre class="ref-pre ref-pane' . ($t->[0] eq 'curl' ? '' : ' ref-pane--hidden') . '" data-pane="' . $t->[0] . '"><code>' . esc($text =~ s/\n\z//r) . "</code></pre>\n";
    }
    $h .= "</div>\n";
    return $h;
}

# the reference as one page: the lead, then every family with its abilities as sections that open
sub html_index ($self, %o) {
    my ($b, $h) = ($self->base, $self->host);
    my $who = $o{email} // '';
    my $n = scalar $self->abilities;
    my @g = $self->groups;
    my $html = $self->html_nav;
    $html .= qq(<main class="app__main ref-main">\n) . pane_bar() . qq(<h1>The API <small>$h</small></h1>\n);
    $html .= '<p class="lead">Everything a script, a phone or an AI client does instead of a browser page, at <code>' . esc($b) . '/api/v1</code>: every answer JSON, every error a sentence. '
           . ($o{admin} ? "You are an administrator: the <code>admin</code> family is listed, and runs on the one-hour admin token." : "The abilities your account may use are listed; the administrator's are not.")
           . " $n abilities in " . scalar(@g) . ' families' . (length $who ? ', as <strong>' . esc($who) . '</strong>' : '') . ".</p>\n";
    $html .= '<p>Start with <a href="/getting-started">Getting started</a> (the token, hearth-cli, the limits, the statuses) and <a href="/apps-and-ai-clients">Apps and AI clients</a> (OAuth 2.1, the MCP server at <code>' . esc("$b/mcp") . '</code>). For a tool or an AI: <a href="/llms.txt">llms.txt</a>, <a href="/reference.md">reference.md</a>, <a href="/reference.json">reference.json</a>, <a href="/skill/SKILL.md">a Claude Code skill</a> -- behind your token, like every page here. Each ability below opens on its parameters, its answer, its errors and four examples: cURL, hearth-cli, Perl, MCP.</p>' . "\n";
    for my $g (@g) {
        my $admin = $g->[1][0]{who} eq 'admin';
        $html .= '<section class="ref-group" id="g-' . esc($g->[0]) . '" data-group="' . esc($g->[0]) . '"><h2>' . esc($g->[0]) . ' <small>(' . scalar(@{ $g->[1] }) . ')</small>' . ($admin ? ' <span class="pill pill--warn">needs the one-hour admin token</span>' : '') . "</h2>\n";
        for my $a (@{ $g->[1] }) {
            $html .= '<details class="ref-ability" id="' . esc($a->{id}) . '"><summary><b>' . esc($a->{title}) . '</b> ' . method_tag($a->{method}) . ' <code>' . esc(show_path($a)) . '</code> <small>' . esc($a->{summary}) . '</small> <a class="ref-own" href="/reference/' . esc($a->{id}) . '" title="This ability on its own page">#</a></summary>' . "\n<div class=\"ref-body\">\n" . $self->html_section($a) . "</div></details>\n";
        }
        $html .= "</section>\n";
    }
    $html .= '<p class="ref-none text-muted" hidden>No ability matches.</p>' . "\n</main>\n" . $self->index_script;
    return $html;
}
# one ability on its own page
sub html_page ($self, $a) {
    my $g = group_of($a);
    my $html = $self->html_nav($a->{id});
    $html .= qq(<main class="app__main ref-main ref-main--one">\n) . pane_bar() . qq(<div class="breadcrumb"><a href="/">The API</a><span class="breadcrumb__sep">/</span><a href="/#g-) . esc($g) . '">' . esc($g) . '</a><span class="breadcrumb__sep">/</span>' . esc($a->{id}) . "</div>\n";
    $html .= '<h1>' . esc($a->{title}) . "</h1>\n" . $self->html_section($a) . "</main>\n" . $self->index_script;
    return $html;
}
# a fixed page (getting-started, apps-and-ai-clients) rendered from its Markdown, with the same side nav
sub html_markdown ($self, $md) {
    return $self->html_nav . qq(<main class="app__main ref-main ref-main--prose">\n) . pane_bar() . Hearth::Markdown::markdown($md) . "</main>\n" . $self->index_script;
}

# the page's own rules, against the skin's variables, and the script behind the search box, the tabs and the copy button
sub html_style {
    return <<'CSS';
.ref-main{min-width:0;max-width:72rem}.ref-main--prose{max-width:52rem}.ref-main--prose pre{overflow:auto;padding:var(--space-3);background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-sm);font-size:var(--app-xs);line-height:1.5}
.ref-main h1 small{color:var(--text-muted);font-weight:normal;font-size:.6em;margin-left:.5em}
.ref-group{margin-top:var(--space-6)}.ref-group h2{display:flex;align-items:center;gap:var(--space-2);font-size:var(--app-lg);margin:0 0 var(--space-2)}.ref-group h2 small{color:var(--text-muted);font-weight:normal}
.ref-m{display:inline-block;min-width:3.6em;text-align:center;font:600 .7rem/1 var(--font-mono,monospace);padding:.22em .4em;border-radius:var(--radius-sm);background:var(--surface);border:1px solid var(--border);color:var(--text-secondary)}
.ref-m--get{color:#86c9a5}.ref-m--post{color:#abc3d8}.ref-m--put,.ref-m--patch{color:#e7c072}.ref-m--delete{color:#ec9090}
details.ref-ability{border-top:1px solid var(--border);padding:var(--space-2) 0}details.ref-ability:first-of-type{border-top:none}
details.ref-ability>summary{display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--space-2) var(--space-3);cursor:pointer;min-height:40px;list-style:none}
details.ref-ability>summary::-webkit-details-marker{display:none}details.ref-ability>summary::before{content:"\25B8";color:var(--text-muted);transition:transform .15s}details.ref-ability[open]>summary::before{transform:rotate(90deg)}
details.ref-ability>summary small{color:var(--text-muted);flex:1 1 20rem}details.ref-ability>summary .ref-own{color:var(--text-muted);text-decoration:none}
details.ref-ability>summary code,.ref-call code{overflow-wrap:anywhere}
.ref-body{padding:var(--space-2) 0 var(--space-4) var(--space-4)}.ref-body h3,.ref-main--one h3{font-size:var(--app-md);margin:var(--space-4) 0 var(--space-2)}
.ref-call{display:flex;flex-wrap:wrap;align-items:center;gap:var(--space-2) var(--space-3);padding:var(--space-2) var(--space-3);background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-md)}
.ref-call .ref-who{color:var(--text-secondary);font-size:var(--app-sm)}.ref-call .ref-md{margin-left:auto;font-size:var(--app-xs);color:var(--text-muted)}
.ref-summary{margin:var(--space-3) 0 var(--space-2);font-weight:500}.ref-desc p,.ref-notes li,.ref-errors td,.ref-params td{color:var(--text-secondary)}.ref-desc p{margin:0 0 var(--space-3)}
.ref-pre{overflow:auto;padding:var(--space-3);background:var(--black-secondary,var(--surface));border:1px solid var(--border);border-radius:var(--radius-sm);font-size:var(--app-xs);line-height:1.5;margin:0 0 var(--space-3);white-space:pre}
.ref-errors td.num{width:4em}
.ref-ex{border:1px solid var(--border);border-radius:var(--radius-md);overflow:hidden}.ref-ex .ref-pre{border:none;border-radius:0;margin:0}
.ref-tabs{display:flex;flex-wrap:wrap;align-items:center;gap:var(--space-1);padding:var(--space-1) var(--space-2);background:var(--surface);border-bottom:1px solid var(--border)}
.ref-tab{background:none;border:1px solid transparent;border-radius:var(--radius-sm);color:var(--text-secondary);padding:.3em .7em;cursor:pointer;font:inherit;font-size:var(--app-sm)}.ref-tab.is-active{background:var(--black-secondary,var(--bg));color:var(--text-primary);border-color:var(--border)}.ref-tab[data-none]{color:var(--text-muted);font-style:italic}
html.js .ref-pane--hidden{display:none}
.ref-nav .ref-search{width:100%;margin-bottom:var(--space-2)}.ref-count{font-size:var(--app-xs);margin-bottom:var(--space-2);min-height:1em}.ref-nav__item{display:flex;gap:var(--space-2);align-items:center;font-size:var(--app-sm)}
.ref-nav .sidenav__group{display:flex;align-items:center}.ref-nav .sidenav__group .badge{margin-left:auto}
.ref-nav>*{flex-shrink:0}
@media (min-width:861px) and (pointer:fine){.ref-nav .sidenav__item{min-height:32px}}
@media (max-width:860px){.ref-body{padding-left:0}.pane-bar .ref-search{flex:1 1 auto;min-width:0}.ref-main h1 small{display:block;margin-left:0}}
CSS
}
sub html_script {
    return <<'JS';
(function () {
  document.documentElement.classList.add('js');
  // two search boxes (the side nav's and the phone bar's) and two counts: typing in one is typing in both
  var boxes = Array.prototype.slice.call(document.querySelectorAll('.ref-search')), counts = Array.prototype.slice.call(document.querySelectorAll('.ref-count')), none = document.querySelector('.ref-none');
  var items = Array.prototype.slice.call(document.querySelectorAll('details.ref-ability'));
  var links = Array.prototype.slice.call(document.querySelectorAll('.ref-nav__item'));
  var groups = Array.prototype.slice.call(document.querySelectorAll('.ref-group, .ref-nav__group'));
  var index = []; try { index = JSON.parse(document.getElementById('ref-index').textContent) } catch (e) {}
  var keyOf = {}; index.forEach(function (a) { keyOf[a.id] = (a.id + ' ' + a.title + ' ' + a.path + ' ' + a.group + ' ' + a.method).toLowerCase() });
  function filter(src) {
    var q = src ? src.value : (boxes[0] ? boxes[0].value : '');
    boxes.forEach(function (b) { if (b !== src && b.value !== q) b.value = q });
    var words = (q || '').toLowerCase().split(/\s+/).filter(Boolean), shown = {}, n = 0;
    index.forEach(function (a) { shown[a.id] = words.every(function (w) { return keyOf[a.id].indexOf(w) >= 0 }); if (shown[a.id]) n++ });
    items.forEach(function (d) { d.hidden = !shown[d.id] });
    links.forEach(function (l) { l.hidden = !shown[l.getAttribute('data-id')] });
    var byGroup = {}; index.forEach(function (a) { if (shown[a.id]) byGroup[a.group] = true });
    groups.forEach(function (g) { g.hidden = !byGroup[g.getAttribute('data-group')] });
    counts.forEach(function (c) { c.textContent = words.length ? n + ' of ' + index.length : '' });
    if (none) none.hidden = n > 0;
    if (words.length && n === 1) items.forEach(function (d) { if (!d.hidden) d.open = true });
  }
  boxes.forEach(function (b) { b.addEventListener('input', function () { filter(b) }); b.addEventListener('keydown', function (e) { if (e.key === 'Escape') { b.value = ''; filter(b) } }) });
  document.addEventListener('click', function (e) {
    var tab = e.target.closest('.ref-tab');
    if (tab) {
      var ex = tab.closest('.ref-ex');
      ex.querySelectorAll('.ref-tab').forEach(function (t) { t.classList.toggle('is-active', t === tab) });
      ex.querySelectorAll('.ref-pane').forEach(function (p) { p.classList.toggle('ref-pane--hidden', p.getAttribute('data-pane') !== tab.getAttribute('data-pane')) });
      return;
    }
    var copy = e.target.closest('.ref-copy');
    if (copy && navigator.clipboard) {
      var pane = copy.closest('.ref-ex').querySelector('.ref-pane:not(.ref-pane--hidden)');
      navigator.clipboard.writeText(pane ? pane.textContent : '').then(function () { copy.textContent = 'Copied'; setTimeout(function () { copy.textContent = 'Copy' }, 1200) });
    }
  });
  function openHash() { var d = location.hash ? document.getElementById(location.hash.slice(1)) : null; if (d && d.tagName === 'DETAILS') d.open = true }
  openHash(); window.addEventListener('hashchange', openHash);
})();
JS
}

1;
