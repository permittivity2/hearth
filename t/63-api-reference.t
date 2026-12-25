# The reference and the CLI module of the API: every shipped ability has a complete record (id, title,
# method, path, who, summary, response, handler), the ids and the method+path pairs are unique, `who`
# agrees with `scope`, no example holds an address outside example.com or a string that looks like a
# token; Hearth::API::Reference writes every file from the records; Hearth::API (the feature module)
# registers the OAuth client, writes the reference on prepare/reconcile and `docs`, lists and revokes
# personal tokens, and says what is wrong in check.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic slurp);
use JSON::PP ();

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
require Hearth::API::App;
require Hearth::API::Reference;
require Hearth::API;
require Hearth::CLI;
require Hearth::Config;

my $d = tempdir(CLEANUP => 1);

# ---- the shipped abilities: the rules every record must keep (old prod's reference test, as a unit test)
my $app = Hearth::API::App->new;
$app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {} } });
my @shipped = @{ $app->abilities };
sub check_records (@abil) {
    my (%ids, %routes);
    for my $a (@abil) {
        my $id = $a->{id} // '?';
        ok defined $a->{$_} && length $a->{$_}, "$id: has $_" for qw(id title method path who summary response);
        is ref $a->{handler}, 'CODE', "$id: has a handler";
        ok !$ids{$id}++, "$id: the id is unique";
        ok !$routes{"$a->{method} $a->{path}"}++, "$id: $a->{method} $a->{path} belongs to one ability";
        if ($a->{who} eq 'anyone') { ok !defined $a->{scope}, "$id: anyone has no scope" }
        elsif ($a->{who} eq 'admin') { is $a->{scope}, 'admin', "$id: admin has the admin scope" }
        else { like $a->{scope}, qr/^(?:read|write)$/, "$id: signed-in has read or write" }
        ok defined eval { JSON::PP->new->decode($a->{response}) }, "$id: the example answer is JSON" or diag $a->{response};
        my $text = join "\n", $a->{response}, $a->{body} // '', $a->{summary}, $a->{description} // '', @{ $a->{notes} // [] }, map { join ' ', grep { defined } @$_{qw(about example)} } @{ $a->{params} // [] };
        my @addr = grep { !/\@(?:[a-z0-9-]+\.)*example\.com$/i } $text =~ /([A-Za-z0-9._%+-]+\@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/g;
        is_deeply \@addr, [], "$id: no address outside example.com in the examples";
        my @tok = $text =~ /\b([A-Za-z0-9]{40,})\b/g;
        is_deeply \@tok, [], "$id: nothing that looks like a token in the examples";
    }
}
if (@shipped) { check_records(@shipped) } else { pass 'no shipped ability yet: the skeleton (the modules register theirs)' }

# ---- a sample set, to exercise the writer and the rules on records of every shape
my $sample = Hearth::API::App->new;
$sample->hearth({ base_domain => 'example.com', features => {} });
@{ $sample->abilities } = ();     # the sample stands alone: the shipped abilities (checked above) would collide with its ids and paths
$sample->ability(id => 'sign-in', title => 'Sign in', method => 'POST', path => '/auth/login', who => 'anyone', summary => 'Get a token for the account.',
                 description => 'Makes a session and answers a token and a refresh token.',
                 params => [ { name => 'email', in => 'body', required => 1, about => 'The address of the account.', example => 'you@example.com' },
                             { name => 'password', in => 'body', required => 1, about => 'Its password.', example => '...' } ],
                 response => qq({"token": "...", "refresh_token": "...", "expires_in": 86400}), notes => [ 'An unknown address answers 401, the same as a wrong password.' ],
                 handler => sub ($c) { });
$sample->ability(id => 'list-sessions', title => 'List sessions', method => 'GET', path => '/auth/sessions', who => 'signed-in', summary => 'The sessions of the account.',
                 params => [ { name => 'limit', in => 'query', required => 0, about => 'How many.', example => 20 } ], response => qq({"items": [], "total": 0}), handler => sub ($c) { });
$sample->ability(id => 'end-session', title => 'End a session', method => 'DELETE', path => '/auth/sessions/:id', who => 'signed-in', summary => 'Ends one session.',
                 params => [ { name => 'id', in => 'path', required => 1, about => 'The session id from the list.', example => 'abc123' } ], response => qq({"ended": true}), handler => sub ($c) { });
$sample->ability(id => 'unblock-address', title => 'Unblock an address', method => 'DELETE', path => '/blocks/#address', who => 'signed-in', summary => 'Mail to it is accepted again.',
                 params => [ { name => 'address', in => 'path', required => 1, about => 'The address.', example => 'shop.you@example.com' } ], response => qq({"unblocked": true}), handler => sub ($c) { });
$sample->ability(id => 'add-request', title => 'Add a fleet request', method => 'POST', path => '/admin/requests', who => 'admin', summary => 'Queues a button of the admin page.',
                 body => qq({"kind": "backup.run", "node": "web1"}), response => qq({"request_id": 7}), status => 201, handler => sub ($c) { });
check_records(@{ $sample->abilities });

my $ref = Hearth::API::Reference->new(abilities => $sample->abilities, base_domain => 'example.com');
my $files = $ref->files;
is_deeply [ sort keys %$files ], [ sort qw(llms.txt getting-started.md reference.md reference.json skill/SKILL.md sign-in.md list-sessions.md end-session.md unblock-address.md add-request.md) ], 'every file: the five fixed ones and a page per ability';
# llms.txt: one line per ability with title, method, path, who and the link, grouped by the first word of the path
like $files->{'llms.txt'}, qr/^# Hearth API at api\.example\.com$/m, 'llms.txt names the host';
like $files->{'llms.txt'}, qr{^- Sign in: POST /api/v1/auth/login -- anyone -- https://api\.example\.com/sign-in\.md$}m, 'a line per ability: title, method, path, who, link';
like $files->{'llms.txt'}, qr{^- End a session: DELETE /api/v1/auth/sessions/\{id\} -- signed-in \(write\) -- https://api\.example\.com/end-session\.md$}m, 'a placeholder shows in braces, the scope beside who';
like $files->{'llms.txt'}, qr{^- Unblock an address: DELETE /api/v1/blocks/\{address\} -- signed-in}m, 'the relaxed placeholder too';
like $files->{'llms.txt'}, qr/^## auth\n.*^## blocks\n.*^## admin\n/ms, 'grouped by the first word of the path, in the order first seen';
like $files->{'llms.txt'}, qr{^- Getting started: https://api\.example\.com/getting-started\.md$}m;
# a page
my $p = $files->{'sign-in.md'};
like $p, qr/^# Sign in\n\n`POST \/api\/v1\/auth\/login` -- anyone, no token needed\n\nGet a token for the account\.\n\nMakes a session/, 'the page: title, the call, who, summary, description';
like $p, qr/^\| `email` \| body \| yes \| The address of the account\. \| `"you\@example\.com"` \|$/m, 'the parameters table';
like $p, qr/Request body:\n\n```json\n\{\n   "email" : "you\@example\.com",\n   "password" : "\.\.\."\n\}\n```/, 'the example body from the body parameters';
like $p, qr/Answer \(`200`\):\n\n```json\n\{"token": "\.\.\.", "refresh_token": "\.\.\.", "expires_in": 86400\}\n```/, 'the example answer as given';
like $p, qr/^## Notes\n\n- An unknown address answers 401/m, 'the notes';
# the body carries a password: the examples read it from a file (login.json, after the last word of the path), never from the command line
like $p, qr/It carries a password, so the examples below read it from `login\.json`, a file only you can read \(`umask 077` before writing it, `rm` after the call\), never from the command line: a command line is visible to every process on the machine and kept by the shell's history\./, 'the page says why the body is in a file';
like $p, qr/^# login\.json holds the request body above, made with umask 077 \(getting-started\.md shows how\); it never goes on the command line\ncurl -s -X POST 'https:\/\/api\.example\.com\/api\/v1\/auth\/login' \\\n  -H 'Content-Type: application\/json' \\\n  -d \@login\.json$/m, 'cURL: no Bearer for anyone, the body from the file';
like $p, qr/^my \$body = Mojo::JSON::decode_json\(Mojo::File->new\('login\.json'\)->slurp\);/m, 'Perl reads the same file';
like $p, qr/^my \$res = \$ua->post\('https:\/\/api\.example\.com\/api\/v1\/auth\/login' => json => \$body\)->result;$/m, 'Perl with Mojo::UserAgent';
unlike $p, qr/"password"\s*:\s*"[^.]/, 'no password written out anywhere on the sign-in page';
unlike $p, qr/\$TOKEN|Bearer/, 'nothing about a token on an ability for anyone';
$p = $files->{'list-sessions.md'};
like $p, qr/-- a signed-in account, with a token of scope read or above$/m, 'who for a signed-in ability names the scope';
like $p, qr/^curl -s 'https:\/\/api\.example\.com\/api\/v1\/auth\/sessions\?limit=20' \\\n  -H "Authorization: Bearer \$TOKEN"$/m, 'cURL: GET with the query string and the Bearer header, no body';
like $p, qr/^\| `limit` \| query \| no \| How many\. \| `20` \|$/m, 'a number stays a number';
like $p, qr/\$ua->get\('https:\/\/api\.example\.com\/api\/v1\/auth\/sessions\?limit=20' => \{Authorization => "Bearer \$ENV\{TOKEN\}"\}\)->result;/, 'Perl: the header, no body';
unlike $p, qr/Request body/, 'no body parameters: no request body section';
$p = $files->{'end-session.md'};
like $p, qr{`DELETE /api/v1/auth/sessions/\{id\}` -- a signed-in account, with a token of scope write or above}, 'DELETE defaults to write';
like $p, qr{curl -s -X DELETE 'https://api\.example\.com/api/v1/auth/sessions/abc123'}, 'the path parameter filled in from its example';
$p = $files->{'unblock-address.md'};
like $p, qr{curl -s -X DELETE 'https://api\.example\.com/api/v1/blocks/shop\.you\@example\.com'}, 'the relaxed placeholder filled in too';
$p = $files->{'add-request.md'};
like $p, qr/-- an administrator, with the one-hour admin token \(admin-token\)$/m; like $p, qr/Answer \(`201`\)/, 'the success status when it is not 200';
like $p, qr/Request body:\n\n```json\n\{"kind": "backup\.run", "node": "web1"\}\n```/, 'a raw example body is used as given';
like $p, qr/^## Parameters\n\nNone\.$/m, 'no parameters: the section says so';
like $p, qr/-d '\{"kind":"backup\.run","node":"web1"\}'/, 'and put on one line for the shell';
# reference.md and .json
like $files->{'reference.md'}, qr/^\| \[Sign in\]\(sign-in\.md\) \| `POST \/api\/v1\/auth\/login` \| anyone \| Get a token for the account\. \|$/m, 'reference.md: the table';
like $files->{'reference.md'}, qr/^## Sign in\n/m, 'and every page, one heading down'; like $files->{'reference.md'}, qr/^### cURL$/m; unlike $files->{'reference.md'}, qr/^Back to \[the index\]/m;
my $j = JSON::PP->new->decode($files->{'reference.json'});
is $j->{version}, 'v1'; is $j->{base}, 'https://api.example.com/api/v1'; is scalar @{ $j->{abilities} }, 5;
is_deeply [ map { $_->{id} } @{ $j->{abilities} } ], [qw(sign-in list-sessions end-session unblock-address add-request)], 'reference.json: the records in order';
ok !exists $j->{abilities}[0]{handler}, 'without the code'; is $j->{abilities}[2]{path}, '/api/v1/auth/sessions/{id}'; is $j->{abilities}[0]{page}, 'https://api.example.com/sign-in.md';
# getting started and the skill
like $files->{'getting-started.md'}, qr/^# Getting started with the Hearth API at api\.example\.com$/m;
my $gs = $files->{'getting-started.md'};
like $gs, qr/It serves the accounts of this suite -- an address under `example\.com` or\none of its mail domains; an account of another suite signs in at that suite's own `api\.<its domain>`\./, 'which accounts this api serves';
# the sign-in: Basic first (one line, curl asks for the password), then the body form for a script -- the password read
# silently into a 0600 body file, sent with -d \@login.json, the file removed; never on the command line
like $gs, qr{^umask 077; curl -sS -u you\@example\.com -X POST 'https://api\.example\.com/api/v1/auth/login' > session\.json$}m, 'the Basic form: one line, curl asks for the password';
like $gs, qr/Basic is base64, not secrecy: TLS is what protects it/, 'and what Basic is not';
like $gs, qr/`curl -n` reads the address and password from a `~\/\.netrc` of mode 0600/, 'the netrc way for a script';
ok index($gs, 'curl -sS -u you@example.com') < index($gs, "read -rsp 'password: '"), 'the Basic form comes first';
like $gs, qr/^umask 077; read -rsp 'password: ' PW; echo$/m, 'the password is read without echo, under umask 077';
like $gs, qr{^python3 -c 'import json,sys; print\(json\.dumps\(\{"email": sys\.argv\[1\], "password": sys\.stdin\.read\(\)\.rstrip\("\\n"\)\}\)\)' you\@example\.com <<<"\$PW" > login\.json; unset PW$}m, 'the body file is written from it, and the variable dropped';
like $gs, qr{^curl -s -X POST 'https://api\.example\.com/api/v1/auth/login' -H 'Content-Type: application/json' -d \@login\.json > session\.json; rm login\.json$}m, 'how to sign in: the body from the file, the file removed';
like $gs, qr/a command line is\s+visible to every process on the machine and kept by the shell's\s+history/, 'and why';
unlike $gs, qr/-d '[^'\n]*"password"\s*:\s*"/, 'no password inside a -d body on the command line';
unlike $gs, qr/"password"\s*:\s*"[^.]/, 'no password written out anywhere on getting started';
# the token: a curl config file with -K is the safer way; the -H "$TOKEN" shape is shown as the template the pages use
like $gs, qr{^printf 'header = "Authorization: Bearer %s"\\n' "\$\(python3 -c 'import json,sys; print\(json\.load\(sys\.stdin\)\["token"\]\)' < session\.json\)" > hearth\.curlrc\ncurl -s -K hearth\.curlrc 'https://api\.example\.com/api/v1/account'$}m, 'the header in a curl config file, named with -K';
like $gs, qr/The safer way keeps the header in a\ncurl config file/, 'and said to be the safer way';
like $gs, qr/Authorization: Bearer \$TOKEN/, 'the header on the command line, as the template';
like $gs, qr{/api/v1/auth/refresh}, 'the refresh'; like $gs, qr/\| 401 \|/, 'the statuses'; like $gs, qr/Retry-After/, 'the throttle';
like $files->{'skill/SKILL.md'}, qr/^---\nname: hearth-api\ndescription: .*api\.example\.com.*\nallowed-tools: WebFetch\(domain:api\.example\.com\)\n---\n/, 'the skill: name, description, allowed-tools';
like $files->{'skill/SKILL.md'}, qr{Fetch `https://api\.example\.com/llms\.txt`}, 'look every call up first';
# the rules over every generated file: addresses, tokens, ASCII, no raw route placeholder (:id, #address) -- a path shows
# {id} and {address} -- and no password on a command line
sub check_files ($files) {
    for my $f (sort keys %$files) {
        my @addr = grep { !/\@(?:[a-z0-9-]+\.)*example\.com$/i } $files->{$f} =~ /([A-Za-z0-9._%+-]+\@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/g;
        is_deeply \@addr, [], "$f: no address outside example.com";
        my @tok = $files->{$f} =~ /\b([A-Za-z0-9]{40,})\b/g;
        is_deeply \@tok, [], "$f: nothing that looks like a token";
        unlike $files->{$f}, qr/[^\x00-\x7f]/, "$f: plain ASCII";
        is_deeply [ $files->{$f} =~ m{(/api/v1\S*/[:#*][A-Za-z_]\w*)}g ], [], "$f: no raw placeholder in a path";
        unlike $files->{$f}, qr/-d '[^'\n]*password/i, "$f: no password on a command line";
    }
}
check_files($files);
like $files->{'llms.txt'}, qr{\{address\}}, 'llms.txt shows the relaxed placeholder in braces'; like $files->{'reference.md'}, qr{DELETE /api/v1/blocks/\{address\}}, 'reference.md too';
# the shipped abilities write without complaint too, and keep the same rules
my $shipped_files = Hearth::API::Reference->new(abilities => \@shipped, base_domain => 'example.com')->files;
is scalar(keys %$shipped_files), 5 + @shipped, 'the shipped reference: a page per ability';
check_files($shipped_files) if @shipped;
if (!@shipped) { like $shipped_files->{'llms.txt'}, qr/\(none registered yet\)/, 'an empty registry says so' }

# ---- the CLI module
{
    package FakeIdentity;
    sub new { bless { ok => 1, clients => {}, accounts => { 1 => { account_id => 1, email => 'ann@example.com' } },
                      tokens => { 1 => [ { id => 'abcdef012345', name => 'phone', scope => 'read', created_at => '2026-12-20 10:00:00+00', last_used_at => '2026-12-24 08:15:00+00', expires_at => '2027-03-20 10:00:00+00' },
                                         { id => '0123456789ab', name => 'ops script', scope => 'write', created_at => '2026-12-22 09:00:00+00', last_used_at => undef, expires_at => undef } ] }, revoked => [] }, shift }
    sub oauth_table_ok ($s) { $s->{ok} }
    sub oauth_client ($s, $id) { $s->{clients}{$id} }
    sub set_oauth_client ($s, %c) { $s->{clients}{ $c{client_id} } = { %c }; 1 }
    sub find ($s, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $s->{accounts} }; return $a }
    sub personal_tokens_of ($s, $id) { return [ map { { %$_ } } @{ $s->{tokens}{$id} // [] } ] }
    sub revoke_personal_token ($s, $id, $tid) { my $n = @{ $s->{tokens}{$id} // [] }; @{ $s->{tokens}{$id} } = grep { $_->{id} ne $tid } @{ $s->{tokens}{$id} // [] }; push @{ $s->{revoked} }, [ $id, $tid ]; return $n != @{ $s->{tokens}{$id} } ? 1 : 0 }
}
mkdir "$d/secrets"; chmod 0700, "$d/secrets"; spew_atomic("$d/secrets/db.password", "pw\n", 0600); $ENV{HEARTH_SECRETS_DIR} = "$d/secrets";
spew_atomic("$d/secrets/login.secret", ('s' x 64) . "\n", 0600);    # the second factor's keys are sealed under it: check notes its absence
my %health;
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; return (0, '', '') };
my $httpd = sub ($url) { return $health{res} // { success => 0, status => 599, reason => 'Internal Exception', content => 'Connection refused' } };
spew_atomic("$d/hearth.conf", "base_domain: example.com\ndatabase: { host: 127.0.0.1, password_file: $d/secrets/db.password }\nfeatures: { api: { enabled: true }, identity: { enabled: true }, web: { enabled: true } }\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
my $ids = FakeIdentity->new;
sub mod (%o) {
    my $m = Hearth::API->new(cli => $cli, name => 'api', config => $o{config} // $cfg, fcfg => { enabled => 1, %{ $o{fcfg} // {} } }, runner => $runner, http => $httpd, app => $sample, docs_dir => "$d/docs", connect => sub { die "no database in this test\n" });
    $m->{wait_tries} = 1; $m->{identity} = $o{identity} // $ids; return $m;
}
sub run_verb ($m, @argv) { my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; $m->{cli}{out} = \*STDOUT; return ($rc, $out, $x) }
my $m = mod();
is_deeply [ $m->http_sites ], [ { name => 'api', host => 'api', proxy => 'http://127.0.0.1:8087', metrics => 'http://127.0.0.1:8087', extra => "    client_max_body_size 64m;\n" } ], 'the site: no auth_request (the daemon checks the token), big bodies allowed';
is $m->service_user, 'hearth-api'; is $m->unit, 'hearth-api.service'; is $m->default_port, 8087; is_deeply [ $m->service_groups ], [];
is_deeply [ map { $_->{name} } $m->verbs ], [qw(status url tokens tokens docs)], 'the verbs';
is_deeply [ $m->data ], [ { what => 'the API reference pages', path => "$d/docs" } ], 'forget --data removes the pages (made again on the next apply)';
# the OAuth client: once, never overwritten
is_deeply [ $m->register_client ], ['registered the OAuth client hearth-api with the login service (sign-in tokens)'], 'registered';
is $ids->{clients}{'hearth-api'}{name}, 'Hearth API'; is $ids->{clients}{'hearth-api'}{redirect_uri}, 'https://api.example.com/', 'its redirect URI is the api site';
like $ids->{clients}{'hearth-api'}{secret}, qr/^[A-Za-z0-9_-]{48}$/, 'a random secret nobody keeps';
is_deeply [ $m->register_client ], [], 'and left alone the second time';
{ my $old = FakeIdentity->new; $old->{ok} = 0; is_deeply [ mod(identity => $old)->register_client ], [], 'an identity schema without the OAuth tables: nothing (reconcile tries again)' }
# the docs: the directory, the files, written once, a stale page removed
is_deeply [ $m->ensure_docs_dir ], ["made $d/docs (the API reference, served by the daemon)"]; ok -d "$d/docs"; is_deeply [ $m->ensure_docs_dir ], [], 'and once only';
my @w = $m->write_docs; is scalar @w, 1; like $w[0], qr/^wrote the API reference in \Q$d\E\/docs \(10 files, 10 changed\)$/, 'write_docs: every file';
ok -f "$d/docs/$_", "$_ is on disk" for qw(llms.txt getting-started.md reference.md reference.json skill/SKILL.md sign-in.md add-request.md);
is slurp("$d/docs/llms.txt"), $files->{'llms.txt'}, 'as the writer made it';
is_deeply [ $m->write_docs ], [], 'nothing changed: nothing written, nothing said';
spew_atomic("$d/docs/old-ability.md", "# Gone\n"); spew_atomic("$d/docs/sign-in.md", "stale\n"); spew_atomic("$d/docs/notes.conf", "kept: not a page\n");
@w = $m->write_docs; like $w[0], qr/\(10 files, 1 changed, 1 stale removed\)$/, 'a changed page rewritten, a page whose ability is gone removed';
ok !-e "$d/docs/old-ability.md", 'the stale page is gone'; ok -e "$d/docs/notes.conf", 'a file that is not a page is left alone'; is slurp("$d/docs/sign-in.md"), $files->{'sign-in.md'};
# prepare and reconcile do the same
my $m2 = mod(identity => FakeIdentity->new); $m2->{docs_dir} = "$d/docs2";
my @p = $m2->prepare;
ok((grep { /registered the OAuth client hearth-api/ } @p), 'prepare registers the client') or diag "@p";
ok((grep { /^made \Q$d\E\/docs2/ } @p), 'prepare makes the directory'); ok((grep { /^wrote the API reference in \Q$d\E\/docs2 \(10 files, 10 changed\)/ } @p), 'prepare writes the reference');
$health{res} = { success => 1, status => 200, reason => 'OK', content => qq({"ok":true,"hearthd":"$Hearth::VERSION","db":"ok"}) };
is_deeply [ $m2->reconcile ], [], 'reconcile: the client is there, the reference current, the daemon answers: nothing to do';
unlink "$d/docs2/llms.txt";
is_deeply [ $m2->reconcile ], ["wrote the API reference in $d/docs2 (10 files, 1 changed)"], 'reconcile puts a missing file back';
# check
is_deeply $m->check->{problems}, [], 'all well: no problem' or diag explain $m->check;
is_deeply $m->check->{notes}, [], 'the reference is written, the login secret here: no note';
{ unlink "$d/secrets/login.secret"; like join("\n", @{ $m->check->{notes} }), qr/^no login secret here \(\Q$d\E\/secrets\/login\.secret\): the second factor and the admin step-up cannot be checked on this node until hearth export \| import brings it$/m, 'check notes a missing login secret'; spew_atomic("$d/secrets/login.secret", ('s' x 64) . "\n", 0600) }
{ my $m3 = mod(); $m3->{docs_dir} = "$d/nowhere"; like join("\n", @{ $m3->check->{notes} }), qr/the reference is not written yet \(sudo hearth api docs\)/, 'check notes a missing reference' }
{ my $bare = FakeIdentity->new; like join("\n", @{ mod(identity => $bare)->check->{problems} }), qr/the OAuth client hearth-api is not registered: no sign-in token can be made \(sudo hearth apply\)/, 'check: the client is missing' }
like join("\n", @{ mod(fcfg => { token_seconds => 'a day' })->check->{problems} }), qr/features\.api\.token_seconds must be a whole number of seconds/, 'check: token_seconds';
is_deeply mod(fcfg => { token_seconds => 3600 })->check->{problems}, [], 'a number is fine';
spew_atomic("$d/bare.conf", "base_domain: example.com\nfeatures: { api: { enabled: true } }\n");
my $bcfg = Hearth::Config->new(conf_path => "$d/bare.conf");
my $bm = Hearth::API->new(cli => bless({ out => \*STDOUT, err => \*STDERR, opt => {}, config => $bcfg }, 'Hearth::CLI'), name => 'api', config => $bcfg, fcfg => { enabled => 1 }, runner => $runner, http => $httpd, app => $sample, docs_dir => "$d/docs");
my @prob = @{ $bm->check->{problems} };
like join("\n", @prob), qr/api needs the identity feature on this node \(sudo hearth enable identity\)/, 'check: identity is required here';
like join("\n", @prob), qr/api needs the web feature on this node \(sudo hearth enable web\)/, 'check: web too';
is $m->status_text, 'answering on 127.0.0.1:8087; 5 abilities', 'status text counts the abilities';
# the verbs
my ($rc, $out, $x) = run_verb($m, 'tokens', 'ann@example.com'); is $rc, 0, 'tokens: ok' or diag $x;
like $out, qr/^ID\s+NAME\s+SCOPE\s+CREATED\s+LAST USED\s+EXPIRES\n/, 'a table';
like $out, qr/^abcdef012345\s+phone\s+read\s+2026-12-20 10:00\s+2026-12-24 08:15\s+2027-03-20 10:00$/m, 'a token: id, name, scope, the stamps';
like $out, qr/^0123456789ab\s+ops script\s+write\s+2026-12-22 09:00\s+never\s+never$/m, 'never used, never expires';
$cli->{opt}{json} = 1; ($rc, $out, $x) = run_verb($m, 'tokens', 'ann@example.com'); $cli->{opt}{json} = 0;
my $rows = JSON::PP->new->decode($out); is scalar @$rows, 2; is $rows->[0]{id}, 'abcdef012345'; ok !defined $rows->[1]{expires_at}, '--json: the rows';
($rc, $out, $x) = run_verb($m, 'tokens', 'revoke', 'ann@example.com', 'abcdef012345'); is $rc, 0, 'revoke: ok' or diag $x;
like $out, qr/^revoked: the token abcdef012345 of ann\@example\.com no longer works$/m; is_deeply $ids->{revoked}, [ [ 1, 'abcdef012345' ] ], 'the store was told: the account and the id';
($rc, $out, $x) = run_verb($m, 'tokens', 'revoke', 'ann@example.com', 'abcdef012345'); like $x, qr/^no personal token abcdef012345 of ann\@example\.com/, 'gone already';
($rc, $out, $x) = run_verb($m, 'tokens', 'ann@example.com'); like $out, qr/0123456789ab/; unlike $out, qr/abcdef012345/, 'the list is one shorter';
$ids->{tokens}{1} = []; ($rc, $out, $x) = run_verb($m, 'tokens', 'ann@example.com'); like $out, qr/^ann\@example\.com has no personal tokens$/m, 'none left';
($rc, $out, $x) = run_verb($m, 'tokens', 'nobody@example.com'); like $x, qr/^no account nobody/;
($rc, $out, $x) = run_verb($m, 'tokens'); like $x, qr/^usage: hearth api tokens/; ($rc, $out, $x) = run_verb($m, 'tokens', 'revoke', 'ann@example.com'); like $x, qr/^usage: hearth api tokens/;
($rc, $out, $x) = run_verb($m, 'tokens', 'revoke', 'ann@example.com', 'not-an-id!'); like $x, qr/^usage: hearth api tokens/, 'an id is hex';
($rc, $out, $x) = run_verb($m, 'docs'); is $rc, 0, 'docs: ok' or diag $x; like $out, qr/^the API reference in \Q$d\E\/docs is current \(5 abilities\)$/m, 'docs says when nothing changed';
($rc, $out, $x) = run_verb($m, 'docs', '--to', "$d/elsewhere"); is $rc, 0 or diag $x; like $out, qr/^wrote the API reference in \Q$d\E\/elsewhere \(10 files, 10 changed\)$/m, '--to writes somewhere else';
ok -f "$d/elsewhere/skill/SKILL.md", 'the skill went along';
($rc, $out, $x) = run_verb($m, 'docs', 'extra'); like $x, qr/^usage: hearth api docs/;
$cli->{opt}{'dry-run'} = 1; unlink "$d/elsewhere/llms.txt";
($rc, $out, $x) = run_verb($m, 'docs', '--to', "$d/elsewhere"); like $out, qr/^would write the API reference in \Q$d\E\/elsewhere \(10 files, 1 changed\)$/m, 'dry run says would'; ok !-e "$d/elsewhere/llms.txt", 'and writes nothing';
$cli->{opt}{'dry-run'} = 0;

done_testing;
