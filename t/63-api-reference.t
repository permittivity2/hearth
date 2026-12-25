# The reference and the CLI module of the API: every shipped ability has a complete record (id, title,
# method, path, who, summary, response, handler), the ids and the method+path pairs are unique, `who`
# agrees with `scope`, no example holds an address outside example.com or a string that looks like a
# token; Hearth::API::Abilities holds the records (the contract both daemons load) and says which an
# account may use; Hearth::API::Reference writes every file from the records, the install block for
# hearth-cli from the suite's apt source (read from the node's own sources when the config names none);
# Hearth::API (the feature module) registers the OAuth client, writes the reference on prepare/reconcile
# and `docs` -- the full set and the user set under user/ -- lists and revokes personal tokens, and says
# what is wrong in check.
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
require Hearth::API::Abilities;
require Hearth::API::Reference;
require Hearth::API;
require Hearth::CLI;
require Hearth::Config;

my $d = tempdir(CLEANUP => 1);
# the node's apt sources, faked: the test must not read this machine's (the install block depends on them)
$ENV{HEARTH_APT_DIR} = "$d/apt"; $ENV{HEARTH_APT_LISTS} = "$d/lists";
mkdir "$d/apt"; mkdir "$d/apt/sources.list.d"; mkdir "$d/lists";
$ENV{HEARTH_FLEET_OVERVIEW} = "$d/fleet-overview.json";     # the fleet overview the mail settings read when nothing names a mail server: a test's, never this box's

# ---- the contract: Hearth::API::Abilities holds every record, in order, and says which an account may use
{
    my @all = Hearth::API::Abilities::all();
    is scalar @all, scalar(Hearth::API::Abilities::auth()) + scalar(Hearth::API::Abilities::account()) + scalar(Hearth::API::Abilities::mail()) + scalar(Hearth::API::Abilities::drive()) + scalar(Hearth::API::Abilities::notes()) + scalar(Hearth::API::Abilities::calendar()) + scalar(Hearth::API::Abilities::contacts()) + scalar(Hearth::API::Abilities::search()) + scalar(Hearth::API::Abilities::admin()), 'all = auth, account, mail, drive, notes, calendar, contacts, search, admin';
    is scalar(Hearth::API::Abilities::calendar()), 12, 'twelve calendar abilities'; is scalar(Hearth::API::Abilities::contacts()), 15, 'fifteen contacts abilities';
    my %order; my $n = 0; $order{ $_->{id} } = $n++ for @all;
    ok $order{'mailboxes'} > $order{'set-block-link'} && $order{'drive-list'} > $order{'mail-usage'} && $order{'notes-list'} > $order{'drive-zip'} && $order{'search'} > $order{'notebooks'} && $order{'list-accounts'} > $order{'search'}, 'mail and the relayed groups sit between the account and the admin';
    ok $order{'notes-export'} < $order{'notes-get'}, 'notes-export is registered before notes-get: /notes/export is never read as an id';
    ok $order{'calendars'} > $order{'notebooks'} && $order{'address-books'} > $order{'dismiss-suggestion'} && $order{'search'} > $order{'contacts-vcard'}, 'the calendar and the contacts sit between the notes and the search';
    ok $order{'contacts-trash'} < $order{'contacts-get'} && $order{'contacts-labels'} < $order{'contacts-get'} && $order{'address-books'} < $order{'contacts-get'} && $order{'contacts-import'} < $order{'contacts-get'}, 'books, trash, labels and import are registered before contacts-get: never read as a uid';
    ok((grep { $_->{id} eq 'list-domains' && $_->{who} eq 'admin' } @all), 'the mail domains are the administrator\'s');
    is_deeply [ map { $_->{id} } @all[0 .. 2] ], [qw(sign-in refresh-token sign-out)], 'in the order the reference shows: the door first';
    ok((grep { $_->{id} eq 'fleet' && $_->{who} eq 'admin' } @all), 'the admin abilities are among them');
    ok !exists $all[0]{handler}, 'a record carries no code';
    my @user = Hearth::API::Abilities::visible('user'); my @adm = Hearth::API::Abilities::visible('admin,user');
    is scalar @adm, scalar @all, 'an administrator (roles as a session row spells them) may use every one';
    is_deeply [ grep { $_->{who} eq 'admin' } @user ], [], 'a plain account: no admin ability'; ok scalar(@user) > 10, 'but every user one';
    is scalar(Hearth::API::Abilities::visible(['admin'])), scalar @all, 'roles as a list too'; is scalar(Hearth::API::Abilities::visible()), scalar @user, 'no roles: the user set';
    ok Hearth::API::Abilities::is_admin('admin,user'); ok !Hearth::API::Abilities::is_admin('user'); ok !Hearth::API::Abilities::is_admin(undef);
    # the handlers: every shipped record has its sub, named after the id, in the module that registers it
    for my $pair ([ auth => 'Hearth::API::Auth' ], [ account => 'Hearth::API::Account' ], [ mail => 'Hearth::API::Mail' ], [ drive => 'Hearth::API::Drive' ], [ notes => 'Hearth::API::Notes' ], [ calendar => 'Hearth::API::Calendar' ], [ contacts => 'Hearth::API::Contacts' ], [ search => 'Hearth::API::Search' ], [ admin => 'Hearth::API::Admin' ]) {
        my ($list, $class) = @$pair;
        is ref Hearth::API::Abilities::handler_of($class, $_->{id}), 'CODE', "$class has a handler for $_->{id}" for Hearth::API::Abilities->can($list)->();
    }
    eval { Hearth::API::Abilities::handler_of('Hearth::API::Auth', 'no-such') }; like $@, qr/Hearth::API::Auth has no handler no_such for the ability 'no-such'/, 'a record without its sub is refused at startup';
    # the records are copies: a caller changing one does not change the contract
    my ($one) = Hearth::API::Abilities::auth(); $one->{title} = 'changed'; is((Hearth::API::Abilities::auth())[0]{title}, 'Sign in', 'a copy each time');
}
# ---- the apt source hearth-cli installs from: the config, else the node's own line for hearthd's repository
{
    my $cfg = { features => { api => { apt_source => ' deb [signed-by=/etc/apt/keyrings/x.asc] https://apt.example.com/apt unstable main ', apt_key_url => 'https://apt.example.com/apt/x.asc' } } };
    is Hearth::API::Abilities::apt_source($cfg), 'deb [signed-by=/etc/apt/keyrings/x.asc] https://apt.example.com/apt unstable main', 'the config line, trimmed';
    is Hearth::API::Abilities::apt_key_url($cfg), 'https://apt.example.com/apt/x.asc'; is Hearth::API::Abilities::apt_key_url({ features => { api => { apt_key_url => 'ftp://no' } } }), undef, 'a key URL is http(s)';
    is Hearth::API::Abilities::apt_keyring_of('deb [arch=amd64 signed-by=/etc/apt/keyrings/x.asc] https://a/b s m'), '/etc/apt/keyrings/x.asc', 'the keyring the line names'; is Hearth::API::Abilities::apt_keyring_of('deb https://a/b s m'), undef;
    is Hearth::API::Abilities::apt_source({}), undef, 'no config, no sources on the node: none';
    spew_atomic("$d/apt/sources.list.d/ubuntu.sources", "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: resolute resolute-updates\nComponents: main universe\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n");
    is Hearth::API::Abilities::apt_source({}), undef, 'the distribution\'s own archive is never it';
    spew_atomic("$d/apt/sources.list.d/other.list", "# a comment\ndeb [signed-by=/etc/apt/keyrings/other.asc] https://pkgs.other.example/debian stable main\n");
    spew_atomic("$d/apt/sources.list.d/hearth.list", "deb [signed-by=/etc/apt/keyrings/suite.asc] https://apt.example.com/apt unstable main\n");
    is Hearth::API::Abilities::apt_source({}), 'deb [signed-by=/etc/apt/keyrings/suite.asc] https://apt.example.com/apt unstable main', 'two third-party sources, no package lists: the first by name';
    spew_atomic("$d/lists/pkgs.other.example_debian_dists_stable_main_binary-amd64_Packages", "Package: other-tool\nVersion: 1\n\n");
    spew_atomic("$d/lists/apt.example.com_apt_dists_unstable_main_binary-amd64_Packages", "Package: bad-ips\nVersion: 1\n\nPackage: hearthd\nVersion: 0.1\n\n");
    is Hearth::API::Abilities::apt_source({}), 'deb [signed-by=/etc/apt/keyrings/suite.asc] https://apt.example.com/apt unstable main', 'the one whose package list carries hearthd';
    unlink "$d/apt/sources.list.d/hearth.list";
    spew_atomic("$d/apt/sources.list.d/suite.sources", "Types: deb\nURIs: https://apt.example.com/apt\nSuites: unstable\nComponents: main\nSigned-By: /etc/apt/keyrings/suite.asc\n");
    is Hearth::API::Abilities::apt_source({}), 'deb [signed-by=/etc/apt/keyrings/suite.asc] https://apt.example.com/apt unstable main', 'a deb822 stanza becomes the one-line form';
    unlink "$d/apt/sources.list.d/suite.sources"; unlink "$d/apt/sources.list.d/other.list"; unlink glob("$d/lists/*");
}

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
# a record may carry its own examples where the generated ones would mislead: the upload (multipart) and the download (bytes)
{
    my $f = Hearth::API::Reference->new(abilities => [ grep { $_->{id} =~ /^drive-(?:upload|download|zip|list)$/ } @shipped ], base_domain => 'example.com')->files;
    like $f->{'drive-upload.md'}, qr/^Request body \(multipart\/form-data\):\n\n```text\ndir=Photos\nfile=\@a\.jpg/m, 'the upload page shows a multipart body as text, with its type';
    like $f->{'drive-upload.md'}, qr/^curl -s -X POST 'https:\/\/api\.example\.com\/api\/v1\/drive\/upload' \\\n  -H "Authorization: Bearer \$TOKEN" \\\n  -F dir=Photos -F file=\@a\.jpg -F file=\@b\.jpg$/m, 'its own cURL: -F parts, the base filled in';
    unlike $f->{'drive-upload.md'}, qr/-d '/, 'no JSON -d on the upload page';
    like $f->{'drive-upload.md'}, qr/form => \{dir => 'Photos', file => \{file => 'a\.jpg'\}\}/, 'its own Perl: a form with a file';
    like $f->{'drive-download.md'}, qr/^curl -s -OJ 'https:\/\/api\.example\.com\/api\/v1\/drive\/file\?path=Photos%2Fa\.jpg'/m, 'the download page: -OJ, saved under the drive\'s name';
    like $f->{'drive-download.md'}, qr/\$res->save_to\('a\.jpg'\)/, 'and Perl saves to a file';
    like $f->{'drive-zip.md'}, qr/^curl -s -X POST -OJ /m, 'the zip page too';
    like $f->{'drive-list.md'}, qr/^curl -s 'https:\/\/api\.example\.com\/api\/v1\/drive\/list\?path=Photos&viewable=1&all=1' \\\n  -H "Authorization: Bearer \$TOKEN"$/m, 'a plain record keeps the generated example';
}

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
is_deeply [ sort keys %$files ], [ sort qw(llms.txt getting-started.md reference.md reference.json skill/SKILL.md apps-and-ai-clients.md sign-in.md list-sessions.md end-session.md unblock-address.md add-request.md) ], 'every file: the six fixed ones and a page per ability';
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
like $p, qr/-- an administrator, with the one-hour admin token$/m, 'an admin ability names the token it runs on'; like $p, qr/Answer \(`201`\)/, 'the success status when it is not 200';
like $p, qr/-H "Authorization: Bearer \$ADMIN_TOKEN"/, 'its cURL example holds the admin token'; like $p, qr/Bearer \$ENV\{ADMIN_TOKEN\}/, 'the Perl one too'; unlike $p, qr/\$TOKEN\b/, 'never the ordinary one';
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
like $files->{'skill/SKILL.md'}, qr/^---\nname: hearth-api\ndescription: .*api\.example\.com.*\nallowed-tools: Bash\(curl:\*\)\n---\n/, 'the skill: name, description, allowed-tools (curl: the pages want the token, which WebFetch cannot send)';
like $files->{'skill/SKILL.md'}, qr{Fetch `https://api\.example\.com/llms\.txt`}, 'look every call up first';
like $files->{'skill/SKILL.md'}, qr/The API and its reference answer only to a call that carries a token/, 'the skill says the reference is behind the token';
like $files->{'skill/SKILL.md'}, qr{curl -sS -K ~/\.config/hearth-api/curlrc <url>}, 'and how to pass it: a curl config file, never the command line';
like $files->{'skill/SKILL.md'}, qr/Never ask for the token to be pasted into the conversation/, 'and never into the conversation';
like $files->{'skill/SKILL.md'}, qr/run on the one-hour admin token/, 'the admin abilities need the one-hour admin token';
# getting started: the reference behind the token, the admin token, hearth-cli (no apt source known here: the line says so)
like $gs, qr/The reference answers to the same token as the API \(section 2\), and lists what\nyour account may use/, 'getting started says the pages want the token';
like $gs, qr{^## 4\. Scopes, and the admin token$}m; like $gs, qr{POST https://api\.example\.com/api/v1/auth/admin-token}, 'the step-up'; like $gs, qr/one-hour admin token/;
like $gs, qr{^## 5\. hearth-cli, and a Claude Code skill$}m;
like $gs, qr/^# the suite's apt source is not named yet \(features\.api\.apt_source\): ask your administrator for its line, then\nsudo apt install hearth-cli\nhearth-cli login you\@example\.com$/m, 'no apt source: the install block says so';
like $gs, qr{^curl -sS -K ~/\.config/hearth-api/curlrc 'https://api\.example\.com/skill/SKILL\.md' > ~/\.claude/skills/hearth-api/SKILL\.md$}m, 'the skill is fetched with the token';
unlike $gs, qr/--ca/, 'no CA word for a suite that is not on its own authority';
# the install block with an apt source and a key URL, on a suite with its own CA
{
    my $r = Hearth::API::Reference->new(abilities => [], base_domain => 'example.com', apt_source => 'deb [signed-by=/etc/apt/keyrings/suite.asc] https://apt.example.com/apt unstable main', apt_key_url => 'https://apt.example.com/apt/suite.asc', own_ca => 1);
    is_deeply [ $r->install_lines ], [ 'sudo install -d /etc/apt/keyrings', "curl -fsSL 'https://apt.example.com/apt/suite.asc' | sudo tee /etc/apt/keyrings/suite.asc >/dev/null",
                                        "echo 'deb [signed-by=/etc/apt/keyrings/suite.asc] https://apt.example.com/apt unstable main' | sudo tee /etc/apt/sources.list.d/hearth.list >/dev/null", 'sudo apt update && sudo apt install hearth-cli' ], 'the install block: the key, the line, the install';
    is $r->login_line('ann@example.com'), 'hearth-cli login ann@example.com --ca <the suite CA certificate>', 'a suite on its own CA: --ca';
    like $r->getting_started, qr/This suite signs its certificates with its own authority: `--ca` names its certificate, which your administrator\nprints with `sudo hearth cert ca` on a node/, 'and getting started says where the certificate comes from';
    my $r2 = Hearth::API::Reference->new(abilities => [], base_domain => 'example.com', apt_source => 'deb [signed-by=/etc/apt/keyrings/suite.asc] https://apt.example.com/apt unstable main');
    is(($r2->install_lines)[1], '# /etc/apt/keyrings/suite.asc: the key the packages are signed with -- copy it from a machine of the suite, or ask your administrator for it', 'no key URL: the keyring is named for the administrator');
    is $r2->login_line, 'hearth-cli login you@example.com';
    check_files($r->files); check_files($r2->files);
}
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
is scalar(keys %$shipped_files), 6 + @shipped, 'the shipped reference: a page per ability';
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
is_deeply [ $m->http_sites ], [ { name => 'api', host => 'api', proxy => 'http://127.0.0.1:8087', metrics => 'http://127.0.0.1:8087', extra => "    client_max_body_size 64m;\n",
                                  limit => { zone => 'hearth_api', rate => '20r/s', burst => 60, paths => { '/api/v1/auth/login' => { zone => 'hearth_api_login', rate => '5r/s', burst => 10 } } } } ],
    'the site: no auth_request (the daemon checks the token), big bodies allowed, 20 requests a second per client with a burst of 60 and 5 a second on the sign-in path (the web feature renders the limit)';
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
my @w = $m->write_docs; is scalar @w, 1; like $w[0], qr/^wrote the API reference in \Q$d\E\/docs \(21 files, 21 changed\)$/, 'write_docs: every file, twice: the full set and the user set';
ok -f "$d/docs/$_", "$_ is on disk" for qw(llms.txt getting-started.md reference.md reference.json skill/SKILL.md apps-and-ai-clients.md sign-in.md add-request.md user/llms.txt user/getting-started.md user/reference.md user/reference.json user/skill/SKILL.md user/sign-in.md);
ok !-e "$d/docs/user/add-request.md", 'the admin ability has no page in the user set'; unlike slurp("$d/docs/user/llms.txt"), qr/add-request/, 'nor a line in its llms.txt'; like slurp("$d/docs/llms.txt"), qr/add-request/, 'the full set has both';
is slurp("$d/docs/llms.txt"), $files->{'llms.txt'}, 'as the writer made it';
is_deeply [ $m->write_docs ], [], 'nothing changed: nothing written, nothing said';
spew_atomic("$d/docs/old-ability.md", "# Gone\n"); spew_atomic("$d/docs/sign-in.md", "stale\n"); spew_atomic("$d/docs/notes.conf", "kept: not a page\n"); spew_atomic("$d/docs/user/add-request.md", "# an admin page where a user looks\n");
@w = $m->write_docs; like $w[0], qr/\(21 files, 1 changed, 2 stale removed\)$/, 'a changed page rewritten, a page whose ability is gone removed, in either set';
ok !-e "$d/docs/old-ability.md", 'the stale page is gone'; ok !-e "$d/docs/user/add-request.md", 'so is the admin page that strayed into the user set'; ok -e "$d/docs/notes.conf", 'a file that is not a page is left alone';
# prepare and reconcile do the same
my $m2 = mod(identity => FakeIdentity->new); $m2->{docs_dir} = "$d/docs2";
my @p = $m2->prepare;
ok((grep { /registered the OAuth client hearth-api/ } @p), 'prepare registers the client') or diag "@p";
ok((grep { /^made \Q$d\E\/docs2/ } @p), 'prepare makes the directory'); ok((grep { /^wrote the API reference in \Q$d\E\/docs2 \(21 files, 21 changed\)/ } @p), 'prepare writes the reference');
$health{res} = { success => 1, status => 200, reason => 'OK', content => qq({"ok":true,"hearthd":"$Hearth::VERSION","db":"ok"}) };
is_deeply [ $m2->reconcile ], [], 'reconcile: the client is there, the reference current, the daemon answers: nothing to do';
unlink "$d/docs2/llms.txt";
is_deeply [ $m2->reconcile ], ["wrote the API reference in $d/docs2 (21 files, 1 changed)"], 'reconcile puts a missing file back';
# check
is_deeply $m->check->{problems}, [], 'all well: no problem' or diag explain $m->check;
is_deeply [ grep { !/apt source|mail server/ } @{ $m->check->{notes} } ], [], 'the reference is written, the login secret here: no note of either (the apt source and mail server notes are checked below)';
{ unlink "$d/secrets/login.secret"; like join("\n", @{ $m->check->{notes} }), qr/^no login secret here \(\Q$d\E\/secrets\/login\.secret\): the second factor and the admin step-up cannot be checked on this node until hearth export \| import brings it$/m, 'check notes a missing login secret'; spew_atomic("$d/secrets/login.secret", ('s' x 64) . "\n", 0600) }
{ my $m3 = mod(); $m3->{docs_dir} = "$d/nowhere"; like join("\n", @{ $m3->check->{notes} }), qr/the reference is not written yet \(sudo hearth api docs\)/, 'check notes a missing reference' }
{ my $bare = FakeIdentity->new; like join("\n", @{ mod(identity => $bare)->check->{problems} }), qr/the OAuth client hearth-api is not registered: no sign-in token can be made \(sudo hearth apply\)/, 'check: the client is missing' }
like join("\n", @{ mod(fcfg => { token_seconds => 'a day' })->check->{problems} }), qr/features\.api\.token_seconds must be a whole number of seconds/, 'check: token_seconds';
is_deeply mod(fcfg => { token_seconds => 3600 })->check->{problems}, [], 'a number is fine';
# the mail abilities' server (Hearth::API::Mail::settings): named, derived from the mail feature here, read from the fleet overview,
# or missing -- a note, never a problem
Hearth::API::Mail::forget_fleet();
like join("\n", @{ $m->check->{notes} }), qr/^no mail server is known here: the fleet overview names no mail node, so the mail abilities answer 503 until one appears there or features\.api\.mail_host names one/m, 'check notes a node that knows no mail server and has no overview';
{ my $mm = mod(fcfg => { mail_host => '198.51.100.141' }); unlike join("\n", @{ $mm->check->{notes} }), qr/no mail server/, 'a mail_host: no note'; is_deeply $mm->check->{problems}, [], 'and an address is fine'; like $mm->status_text, qr/; mail via 198\.51\.100\.141$/, 'status says where the mail is' }
{
    # a master's overview file names the mail pool (no database can be reached in this test): the note goes, status says the vip
    spew_atomic("$d/fleet-overview.json", JSON::PP->new->encode({ generated_at => time, features => [qw(mail web)], nodes => [
        { node => '198.51.100.21', hostname => 'mail-a', reachable => JSON::PP::true, features => { mail => { state => 'ok' } }, vips => [ { feature => 'mail', address => '198.51.100.241', held => JSON::PP::true } ] } ] }));
    Hearth::API::Mail::forget_fleet();
    my $mo = mod();
    unlike join("\n", @{ $mo->check->{notes} }), qr/no mail server/, 'the fleet overview names a mail node: no note';
    like $mo->status_text, qr/; mail via 198\.51\.100\.241$/, 'status: mail via the mail vip the overview names';
    unlink "$d/fleet-overview.json"; Hearth::API::Mail::forget_fleet();
}
like join("\n", @{ mod(fcfg => { mail_host => 'not a host!' })->check->{problems} }), qr/features\.api\.mail_host 'not a host!' is not an IPv4 address or a host name/, 'check: mail_host';
like join("\n", @{ mod(fcfg => { mail_name => 'IMAP' })->check->{problems} }), qr/features\.api\.mail_name 'IMAP' is not a host name/, 'check: mail_name';
like join("\n", @{ mod(fcfg => { smtp_name => [1] })->check->{problems} }), qr/features\.api\.smtp_name 'ARRAY/, 'check: smtp_name';
like join("\n", @{ mod(fcfg => { apt_source => 'https://apt.example.com/apt' })->check->{problems} }), qr/features\.api\.apt_source is one apt line: deb \[signed-by=<keyring>\] <url> <suite> <component>/, 'check: apt_source is an apt line';
is_deeply mod(fcfg => { apt_source => 'deb [signed-by=/etc/apt/keyrings/s.asc] https://apt.example.com/apt unstable main', apt_key_url => 'https://apt.example.com/apt/s.asc' })->check->{problems}, [], 'a line and a URL are fine';
like join("\n", @{ mod(fcfg => { apt_key_url => 'apt.example.com/s.asc' })->check->{problems} }), qr/features\.api\.apt_key_url is an http\(s\) URL/, 'check: the key URL';
like join("\n", @{ $m->check->{notes} }), qr/no apt source for hearth-cli is known here: set features\.api\.apt_source/, 'check notes when no apt source can be told (none in the config, none readable on the node)';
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
($rc, $out, $x) = run_verb($m, 'docs', '--to', "$d/elsewhere"); is $rc, 0 or diag $x; like $out, qr/^wrote the API reference in \Q$d\E\/elsewhere \(21 files, 21 changed\)$/m, '--to writes somewhere else';
ok -f "$d/elsewhere/skill/SKILL.md", 'the skill went along';
($rc, $out, $x) = run_verb($m, 'docs', 'extra'); like $x, qr/^usage: hearth api docs/;
$cli->{opt}{'dry-run'} = 1; unlink "$d/elsewhere/llms.txt";
($rc, $out, $x) = run_verb($m, 'docs', '--to', "$d/elsewhere"); like $out, qr/^would write the API reference in \Q$d\E\/elsewhere \(21 files, 1 changed\)$/m, 'dry run says would'; ok !-e "$d/elsewhere/llms.txt", 'and writes nothing';
$cli->{opt}{'dry-run'} = 0;

done_testing;
