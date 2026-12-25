package Hearth::API::Reference;
use v5.36;
use JSON::PP ();
use Mojo::Util ();
use Hearth;

# The reference of the API, written from the ability records (Hearth::API::App's ability()): the
# files `hearth api docs` -- and every apply -- put under /var/lib/hearth/api/docs, which the daemon
# serves at https://api.<base_domain>/ as they are (docs/api.md, "The reference").
#
#   llms.txt            one line per ability -- title, method, path, who, a link to its page -- the index an AI client reads first
#   getting-started.md  how to get a token, the Bearer header, 401 -> refresh, the statuses, the throttle
#   reference.md        every ability on one page; reference.json the records as data
#   <id>.md             one page per ability: who, parameters, example body and answer, notes, a cURL and a Perl example (a body
#                       that carries a password is read from a file in both, never written on the command line)
#   skill/SKILL.md      a Claude Code skill: look every call up here before writing it
#
# The examples hold no real address or token: you@example.com, $TOKEN.
#
#   Hearth::API::Reference->new(abilities => [ ... ], base_domain => 'example.com')->files   # { 'llms.txt' => "...", ... }

sub new ($class, %o) {
    return bless { abilities => $o{abilities} // [], base_domain => $o{base_domain} // 'example.com', version => $o{version} // $Hearth::VERSION }, $class;
}
sub abilities ($self) { return @{ $self->{abilities} } }
sub host ($self) { return 'api.' . $self->{base_domain} }
sub base ($self) { return 'https://' . $self->host }

sub files ($self) {
    my %f = ('llms.txt' => $self->llms_txt, 'getting-started.md' => $self->getting_started, 'reference.md' => $self->reference_md,
             'reference.json' => $self->reference_json, 'skill/SKILL.md' => $self->skill_md);
    $f{"$_->{id}.md"} = $self->page($_) for $self->abilities;
    return \%f;
}

# ---- the pieces every page shares ------------------------------------------------------------------------------

# /api/v1/auth/sessions/{id}: the path as the reference and the live index (Hearth::API::App's GET /api/v1) show it --
# a placeholder in braces, whatever the route spells it (:name, #name for a segment that may hold a dot, *name)
sub show_path ($a) { return '/api/v1' . ($a->{path} =~ s/[:#*]([A-Za-z_]\w*)/{$1}/gr) }
sub who_text ($a) {
    return 'anyone, no token needed' if $a->{who} eq 'anyone';
    return 'an administrator, with the one-hour admin token (admin-token)' if $a->{who} eq 'admin';
    return "a signed-in account, with a token of scope $a->{scope} or above";
}
sub params_in ($a, $in) { return grep { ($_->{in} // '') eq $in } @{ $a->{params} // [] } }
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

sub curl_example ($self, $a) {
    my @l = ("curl -s" . ($a->{method} eq 'GET' ? '' : " -X $a->{method}") . " '" . $self->base . example_path($a) . "'");
    push @l, q(-H "Authorization: Bearer $TOKEN") unless $a->{who} eq 'anyone';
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
    my $m = lc $a->{method};
    my $url = $self->base . example_path($a);
    my $hdr = $a->{who} eq 'anyone' ? '' : ' => {Authorization => "Bearer $ENV{TOKEN}"}';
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
        $md .= "Request body:\n\n```json\n$body\n```\n\n";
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
> carries `Authorization: Bearer <token>` and nothing else is read. Read getting-started.md first, then the page of
> each ability before calling it.

- Getting started: $b/getting-started.md
- Everything on one page: $b/reference.md (as data: $b/reference.json)
- The live index: $b/api/v1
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

sub getting_started ($self) {
    my ($b, $h) = ($self->base, $self->host);
    return <<"EOT";
# Getting started with the Hearth API at $h

The API lives at `$b/api/v1`. It serves the accounts of this suite -- an address under `$self->{base_domain}` or
one of its mail domains; an account of another suite signs in at that suite's own `api.<its domain>`. Every answer is
JSON. Every error is JSON too, `{"error": "plain words"}`, with the status that says what went wrong (below). Lists
come as `{"items": [...], "total": N}`, with `"next"` when there is more to fetch. Times are ISO 8601, UTC.
`$b/llms.txt` lists every ability; each has a page, `$b/<id>.md`, with its parameters, an example answer, and a cURL
and a Perl example written for it.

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

## 3. When a call answers 401

The token has expired or was revoked. With a sign-in token, refresh:

```sh
curl -s -X POST '$b/api/v1/auth/refresh' -H 'Content-Type: application/json' -d '{"refresh_token": "..."}'
```

The answer is a new pair and the old refresh token is spent. A refresh whose answer was lost (a dropped connection)
may be repeated within five minutes and gets a working pair back, flagged `"recovered": true`. After a sign-out there is
nothing to refresh: sign in again. A personal token is not refreshed: make a new one.

## 4. Scopes, and the admin token

A token has a scope: `read` < `write` < `admin`. A sign-in token is `write`, an administrator's too; a personal token
is `read` or `write`. An ability says what it needs: `read` for looking, `write` for changing, `admin` for the
administrator's abilities. Those take one token only: the **one-hour admin token** from `POST $b/api/v1/auth/admin-token`,
asked for with a sign-in token of an account that holds the admin role and `{"code": "123456"}` from the authenticator
app (or `{"recovery_code": "..."}`); when the hour is up, step up again. An administrator without an authenticator app
enrols one first (`POST $b/api/v1/auth/second-factor/totp`, then `.../totp/confirm` with the app's first code -- or on the
account page's Security block). A wrong code is 401; five wrong codes in ten minutes, and the account answers 429
for a while.

## 5. The statuses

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

## 6. Everything else

`$b/llms.txt` -- the index. `$b/reference.md` -- every ability on one page. `$b/api/v1` -- the live index as JSON.
`$b/skill/SKILL.md` -- a Claude Code skill that looks every call up here before writing it.
EOT
}

sub skill_md ($self) {
    my ($b, $h) = ($self->base, $self->host);
    return <<"EOT";
---
name: hearth-api
description: Use the Hearth API at $h -- sign in and hold a token, read and change the account's addresses, blocks and settings, list and end sessions, and as an administrator the accounts, the fleet and its requests. Use when asked to script, automate or look something up against $h; look every call up at $b/llms.txt and the ability's own page before writing it.
allowed-tools: WebFetch(domain:$h)
---

# Hearth API at $h

Before writing any call:

1. Fetch `$b/llms.txt`: the abilities with their method, path and who may call them.
2. Fetch the ability's page, `$b/<id>.md`: parameters, an example answer, the notes, a cURL and a Perl example. Never
   guess a path or a field; the page is the contract.
3. Read `$b/getting-started.md` once for the token, the Bearer header, the refresh and the statuses.

Rules:

- Every call carries `Authorization: Bearer \$TOKEN`, the token from a file the person keeps (mode 0600). Never put a
  token in a URL, a log, or a command line others can read; never print one.
- Every answer is JSON; on an error read `error` and stop. Do not retry a 4xx blindly. A 401 on a sign-in token means
  refresh (`POST /api/v1/auth/refresh`); on a personal token, ask the person for a new one.
- Lists come as `{"items": [...], "total": N}`; follow `next` when it is there.
- Admin abilities need the one-hour admin token: on a 403 whose `how` is `/auth/admin-token`, ask the person for the
  six-digit code from their authenticator app, `POST $b/api/v1/auth/admin-token` with it and the sign-in token, use the
  token it answers for the admin calls, and step up again when it expires. Never ask for the code before it is needed.
- The live index, `$b/api/v1`, says which abilities this server has; a page that is not in `llms.txt` does not exist.
EOT
}

1;
