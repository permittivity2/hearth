package Hearth::API::Reference;
use v5.36;
use JSON::PP ();
use Mojo::Util ();
use Hearth;
use Hearth::API::Abilities ();

# The reference of the API, written from the ability records (Hearth::API::Abilities; the live app's records in
# Hearth::API::App): the files `hearth api docs` -- and every apply -- put under /var/lib/hearth/api/docs, which the
# daemon serves at https://api.<base_domain>/ as they are, behind the same token as the API (docs/api.md, "The
# reference"). Two sets are written: everything, served to an account with the admin role, and under user/ the same
# files from the records without the admin abilities, served to everyone else -- the writer takes the list it is given
# and knows nothing of the two. The login daemon renders the same pages into the account page's API section
# (Hearth::Login::App, docs/login.md).
#
#   llms.txt            one line per ability -- title, method, path, who, a link to its page -- the index an AI client reads first
#   getting-started.md  how to get a token, the Bearer header, 401 -> refresh, the statuses, the throttle
#   reference.md        every ability on one page; reference.json the records as data
#   <id>.md             one page per ability: who, parameters, example body and answer, notes, a cURL and a Perl example (a body
#                       that carries a password is read from a file in both, never written on the command line)
#   skill/SKILL.md      a Claude Code skill: look every call up here before writing it
#   apps-and-ai-clients.md  OAuth 2.1 for an app or an AI client (the registration, the consent, the tokens, the connected apps) and
#                       the MCP server at /mcp: how to connect a Claude (apps_and_ai_clients)
#
# The examples hold no real address or token: you@example.com, $TOKEN.
#
#   Hearth::API::Reference->new(abilities => [ ... ], base_domain => 'example.com',
#                               apt_source => 'deb ...', apt_key_url => 'https://...', own_ca => 0)->files   # { 'llms.txt' => "...", ... }
#
# apt_source is the suite's apt line hearth-cli installs from (Hearth::API::Abilities::apt_source), apt_key_url where the
# key it names is published, own_ca whether the suite signs its certificates with its own authority (hearth-cli then
# needs the certificate: --ca). install_lines() is the shell block getting-started and the account page share.

sub new ($class, %o) {
    return bless { abilities => $o{abilities} // [], base_domain => $o{base_domain} // 'example.com', version => $o{version} // $Hearth::VERSION,
                   apt_source => $o{apt_source}, apt_key_url => $o{apt_key_url}, own_ca => $o{own_ca} ? 1 : 0 }, $class;
}
sub abilities ($self) { return @{ $self->{abilities} } }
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

# ---- one page per ability --------------------------------------------------------------------------------------

sub page ($self, $a) {
    my $md = "# $a->{title}\n\n`$a->{method} " . show_path($a) . "` -- " . who_text($a) . "\n\n$a->{summary}\n";
    $md .= "\n$a->{description}\n" if defined $a->{description} && length $a->{description};
    $md .= "\n## Parameters\n\n";
    if (my @p = @{ $a->{params} // [] }) {
        $md .= "| Name | In | Required | About | Example |\n|---|---|---|---|---|\n";
        $md .= "| `$_->{name}` | $_->{in} | " . ($_->{required} ? 'yes' : 'no') . ' | ' . ($_->{about} // '') . ' | ' . (defined $_->{example} ? '`' . json_value($_->{example}) . '`' : '') . " |\n" for @p;
    }
    else { $md .= "None.\n" }
    $md .= "\n## Example\n\n";
    if (defined(my $body = example_body($a))) {
        # a body that is not JSON (body_type: multipart/form-data, say) is shown as text, with its type named
        $md .= defined $a->{body_type} ? "Request body ($a->{body_type}):\n\n```text\n$body\n```\n\n" : "Request body:\n\n```json\n$body\n```\n\n";
        $md .= "It carries a password, so the examples below read it from `" . body_file($a) . "`, a file only you can read (`umask 077` before writing it, `rm` after the call), never from the command line: a command line is visible to every process on the machine and kept by the shell's history.\n\n" if holds_password($a);
    }
    $md .= "Answer (`$a->{status}`):\n\n```json\n" . ($a->{response} =~ s/\n\z//r) . "\n```\n";
    if (my @n = @{ $a->{notes} // [] }) { $md .= "\n## Notes\n\n" . join('', map { "- $_\n" } @n) }
    $md .= "\n## cURL\n\n```sh\n" . $self->curl_example($a) . "```\n";
    $md .= "\n## Perl\n\n```perl\n" . $self->perl_example($a) . "```\n";
    $md .= "\nBack to [the index](llms.txt) - [getting started](getting-started.md) - [everything on one page](reference.md)\n";
    return $md;
}

# ---- the index files -------------------------------------------------------------------------------------------

# the abilities grouped by the first word of their path, in the order first seen (auth, account, blocks, admin ...)
sub groups ($self) {
    my (@order, %by);
    for my $a ($self->abilities) {
        my ($g) = $a->{path} =~ m{^/([^/]+)};
        $g //= 'other';
        push @order, $g unless $by{$g};
        push @{ $by{$g} }, $a;
    }
    return map { [ $_, $by{$_} ] } @order;
}

sub llms_txt ($self) {
    my ($b, $h) = ($self->base, $self->host);
    my $t = <<"EOT";
# Hearth API at $h

> One address, $b/api/v1, for everything a script, a phone or an AI client does instead of a browser page.
> Every answer is JSON; every error is {"error": "plain words"} with the status that says what went wrong. A call
> carries `Authorization: Bearer <token>` and nothing else is read -- the pages of this reference too: they answer
> to the same token, and list what the token's account may use. Read getting-started.md first, then the page of
> each ability before calling it.

- Getting started: $b/getting-started.md
- Apps and AI clients (OAuth 2.1, the MCP server at $b/mcp): $b/apps-and-ai-clients.md
- Everything on one page: $b/reference.md (as data: $b/reference.json)
- The live index (with the token, like every page here): $b/api/v1
- A Claude Code skill: $b/skill/SKILL.md

EOT
    my @g = $self->groups;
    $t .= "## Abilities\n\n(none registered yet)\n" unless @g;
    for my $g (@g) {
        $t .= "## $g->[0]\n\n";
        $t .= "- $_->{title}: $_->{method} " . show_path($_) . " -- $_->{who}" . ($_->{scope} ? " ($_->{scope})" : '') . " -- $b/$_->{id}.md\n" for @{ $g->[1] };
        $t .= "\n";
    }
    return $t;
}

sub reference_md ($self) {
    my $h = $self->host;
    my $t = "# Hearth API at $h -- the reference\n\nEvery ability, in one page. Each has its own page too, `/<id>.md`; the index is `/llms.txt`.\n\n";
    my @g = $self->groups;
    $t .= "No ability is registered yet.\n" unless @g;
    for my $g (@g) {
        $t .= "## $g->[0]\n\n| Ability | Call | Who | Summary |\n|---|---|---|---|\n";
        $t .= "| [$_->{title}]($_->{id}.md) | `$_->{method} " . show_path($_) . "` | $_->{who}" . ($_->{scope} ? " ($_->{scope})" : '') . " | $_->{summary} |\n" for @{ $g->[1] };
        $t .= "\n";
    }
    for my $a ($self->abilities) { $t .= "---\n\n" . ($self->page($a) =~ s/^# /## /r =~ s/^## (Parameters|Example|Notes|cURL|Perl)$/### $1/mgr =~ s/\nBack to \[the index\].*\n\z//r) }
    return $t;
}

sub reference_json ($self) {
    my @a = map { my %r = %$_; delete $r{handler}; $r{path} = show_path($_); $r{page} = $self->base . "/$_->{id}.md"; \%r } $self->abilities;
    return json({ version => 'v1', hearthd => $self->{version}, base => $self->base . '/api/v1', abilities => \@a }) . "\n";
}

# the shell block that installs hearth-cli, the suite's command-line client (`sudo apt install hearth-cli` from the
# suite's own apt repository, the one hearthd comes from): lines, for getting-started and the account page alike. The key
# the apt line names is downloaded when its URL is known (features.api.apt_key_url), else named for the administrator to
# hand over. Without an apt source (features.api.apt_source unset and none readable on the node) one line says so.
sub install_lines ($self) {
    my $src = $self->{apt_source};
    return ("# the suite's apt source is not named yet (features.api.apt_source): ask your administrator for its line, then", 'sudo apt install hearth-cli') unless defined $src && length $src;
    my $keyring = Hearth::API::Abilities::apt_keyring_of($src);
    my @l = ('sudo install -d /etc/apt/keyrings');
    if (defined $keyring && defined $self->{apt_key_url}) { push @l, "curl -fsSL '$self->{apt_key_url}' | sudo tee $keyring >/dev/null" }
    elsif (defined $keyring) { push @l, "# $keyring: the key the packages are signed with -- copy it from a machine of the suite, or ask your administrator for it" }
    push @l, "echo '$src' | sudo tee /etc/apt/sources.list.d/hearth.list >/dev/null", 'sudo apt update && sudo apt install hearth-cli';
    return @l;
}
# signing in with hearth-cli: the address; a suite on its own authority adds its certificate
sub login_line ($self, $email = 'you@example.com') { return "hearth-cli login $email" . ($self->{own_ca} ? ' --ca <the suite CA certificate>' : '') }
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
    my $ca = $self->{own_ca} ? "\nThis suite signs its certificates with its own authority: `--ca` names its certificate, which your administrator\nprints with `sudo hearth cert ca` on a node (curl takes the same file with `--cacert`).\n" : '';
    return <<"EOT";
# Getting started with the Hearth API at $h

The API lives at `$b/api/v1`. It serves the accounts of this suite -- an address under `$self->{base_domain}` or
one of its mail domains; an account of another suite signs in at that suite's own `api.<its domain>`. Every answer is
JSON. Every error is JSON too, `{"error": "plain words"}`, with the status that says what went wrong (below). Lists
come as `{"items": [...], "total": N}`, with `"next"` when there is more to fetch. Times are ISO 8601, UTC.
`$b/llms.txt` lists every ability; each has a page, `$b/<id>.md`, with its parameters, an example answer, and a cURL
and a Perl example written for it. The reference answers to the same token as the API (section 2), and lists what
your account may use: an administrator sees the admin abilities, everyone else does not.

## 1. Get a token

Sign in with the account's address and password. The one-line way is HTTP Basic, the standard form: curl asks for the
password without echoing it and sends it in the request header, so it is never on the command line, in the shell's
history or in `ps`. `umask 077` makes every file this shell writes yours alone (mode 0600).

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

For a script or an AI client that should keep working without signing in again, make a **personal token** instead
(`POST /api/v1/auth/tokens` with `{"name": "my script", "scope": "read", "expires_days": 90}`, signed in): it is shown
once, lives on its own (a sign-out does not end it), and the account page lists and revokes it.

## 2. Send it with every call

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

`hearth-cli` is the suite's command-line client: one subcommand per ability, built from the index, so `hearth-cli account
show` and `hearth-cli blocks add deals\@you.example.com` need no reading here. It comes from the suite's own apt
repository, the one `hearthd` comes from:

```sh
$install
$login
```
$ca
`hearth-cli` asks for the password (never an argument), keeps the token in a file of mode 0600, refreshes it, and steps
up for the admin abilities with your authenticator code.

For Claude Code, `$b/skill/SKILL.md` is a skill that looks every call up here before writing it. It is behind the
token like every page, so fetch it with your curl config file (section 2) into your skills directory:

```sh
$skill
```

Claude itself -- Claude Code, Claude Desktop, claude.ai -- connects to your account over MCP at `$b/mcp`, with no
token to copy: it registers itself, sends you to sign in and allow it, and every ability you may use is a tool it
can call as you. `$b/apps-and-ai-clients.md` has the steps (`claude mcp add --transport http hearth $b/mcp`).

## 6. The statuses

| Status | Meaning |
|---|---|
| 200 | done; the answer is the thing asked for |
| 201 | made |
| 400 | the request was wrong; `error` says what |
| 401 | not signed in: no, unknown or expired token (the answer carries `WWW-Authenticate: Bearer`) |
| 403 | the token may not do this (its scope, or an admin ability without the one-hour admin token: `how` says where to get it), or the account lacks the admin role |
| 404 | no such ability, or no such thing of yours |
| 409 | it exists already |
| 410 | a link or an invitation that was spent or has expired |
| 429 | too many failed sign-ins: wait `Retry-After` seconds |
| 5xx | the server's fault; its log has the details |

## 7. Everything else

`$b/llms.txt` -- the index. `$b/reference.md` -- every ability on one page. `$b/api/v1` -- the live index as JSON
(with the token, like every page here).
`$b/skill/SKILL.md` -- a Claude Code skill that looks every call up here before writing it.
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

An app, an AI client or a script that should work **as you, without your password**, connects to this suite the way
the big providers' apps do: OAuth 2.1 with the suite's own sign-in as the consent screen. You allow it once, it gets
a token of its own, and you can disconnect it any time from the account page ("Connected apps") or with `DELETE
$b/api/v1/auth/apps/{client_id}`. The token it gets is an API token like any other -- good at `$b/api/v1`, at the MCP
server `$b/mcp`, and at every app of the suite -- with the scopes you allowed and never more than your account has:
no app ever gets the administrator's abilities, those run on the one-hour admin token alone.

## Connect a Claude

Claude Code (and Claude Desktop, and claude.ai's connectors) speak MCP. Add this suite as an MCP server over HTTP:

```sh
claude mcp add --transport http hearth $b/mcp
```

The first call answers 401 with `WWW-Authenticate: Bearer resource_metadata="$b/.well-known/oauth-protected-resource"`.
Claude reads that document, finds the authorization server ($login), registers itself there, opens a browser at
`$login/oauth/authorize`: you sign in as on any site of the suite (your authenticator code is not asked for -- an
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
and at the suite's apps, except the account's own doors: sessions, the password, personal tokens, the second factor,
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
  connected apps) is never a tool, nor is anything that carries bytes in or out (downloads, uploads).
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
    return <<"EOT";
---
name: hearth-api
description: Use the Hearth API at $h -- sign in and hold a token, read and change the account's addresses, blocks and settings, list and end sessions, and as an administrator the accounts, the fleet and its requests. Use when asked to script, automate or look something up against $h; look every call up at $b/llms.txt and the ability's own page before writing it.
allowed-tools: Bash(curl:*)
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

1. Fetch `$b/llms.txt`: the abilities the person's account may use, with their method, path and who may call them.
2. Fetch the ability's page, `$b/<id>.md`: parameters, an example answer, the notes, a cURL and a Perl example. Never
   guess a path or a field; the page is the contract.
3. Read `$b/getting-started.md` once for the token, the Bearer header, the refresh and the statuses.

Rules:

- Every answer is JSON; on an error read `error` and stop. Do not retry a 4xx blindly. A 401 on a sign-in token means
  refresh (`POST /api/v1/auth/refresh`); on a personal token, ask the person for a new one.
- Lists come as `{"items": [...], "total": N}`; follow `next` when it is there.
- The admin abilities (the `admin` group, listed only for an administrator) run on the one-hour admin token from
  `POST $b/api/v1/auth/admin-token` (getting-started.md, section 4): a 403 whose `how` is `/auth/admin-token` means
  exactly that. Ask the person for the six-digit code from their authenticator app only then -- never before it is
  needed -- post it with the sign-in token, use the token it answers for the admin calls, and step up again when it
  expires; `hearth-cli` does all of this on the first admin command. Never try an admin ability with an ordinary token.
- The live index, `$b/api/v1` (with the token), says which abilities this server has for this account; a page that is
  not in `llms.txt` does not exist for it.
EOT
}

1;
