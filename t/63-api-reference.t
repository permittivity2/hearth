# The reference and the CLI module of the API: every shipped ability has a complete record (id, title,
# method, path, who, summary, response, handler), the ids and the method+path pairs are unique, `who`
# agrees with `scope`, no example holds an address outside example.com or a string that looks like a
# token; Hearth::API::Abilities holds the records (the contract both daemons load) and says which an
# account may use; Hearth::API::Reference writes every file from the records, the install block for
# hearth-cli from the realm's apt source (read from the node's own sources when the config names none);
# Hearth::API (the feature module) registers the OAuth client, writes the reference on prepare/reconcile
# and `docs` -- the full set and the user set under user/ -- lists and revokes personal tokens, and says
# what is wrong in check.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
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
require Hearth::API::CLI;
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
    is scalar @all, scalar(Hearth::API::Abilities::auth()) + scalar(Hearth::API::Abilities::account()) + scalar(Hearth::API::Abilities::mail()) + scalar(Hearth::API::Abilities::drive()) + scalar(Hearth::API::Abilities::notes()) + scalar(Hearth::API::Abilities::calendar()) + scalar(Hearth::API::Abilities::contacts()) + scalar(Hearth::API::Abilities::search()) + scalar(Hearth::API::Abilities::billing()) + scalar(Hearth::API::Abilities::chat()) + scalar(Hearth::API::Abilities::devices()) + scalar(Hearth::API::Abilities::app_passwords()) + scalar(Hearth::API::Abilities::vault()) + scalar(Hearth::API::Abilities::admin()), 'all = auth, account, mail, drive, notes, calendar, contacts, search, billing, chat, devices, app passwords, vault, admin';
    is scalar(Hearth::API::Abilities::devices()), 10, 'ten device and notification abilities (five devices, three notifications, two of the administrator)';
    ok !(grep { !exists $_->{mcp} || $_->{mcp} } grep { $_->{id} =~ /^notification/ } Hearth::API::Abilities::devices()), 'no notification ability is an MCP tool (an AI client is not a device)';
    is scalar(Hearth::API::Abilities::chat()), 29, 'twenty-nine chat abilities (stage M0: devices, key packages, conversations, commits, send, changes, wait, ack; M1: identity, proposals, settings, lookup, requests, reports, the web client\'s files, the administrator\'s three)';
    ok !(grep { !exists $_->{mcp} || $_->{mcp} } Hearth::API::Abilities::chat()), 'no chat ability is an MCP tool (a server-side caller has no keys: nothing to read)';
    is scalar(Hearth::API::Abilities::calendar()), 21, 'twenty-one calendar abilities (fifteen, and the six of guests, invitations and calendars changed)'; is scalar(Hearth::API::Abilities::contacts()), 36, 'thirty-six contacts abilities (fifteen, Merge & fix\'s eleven with the three of a background run, the trash for good\'s two, the photo\'s three, the imports\' four and the export)';
    my %order; my $n = 0; $order{ $_->{id} } = $n++ for @all;
    ok $order{'mailboxes'} > $order{'set-block-link'} && $order{'drive-list'} > $order{'mail-usage'} && $order{'notes-list'} > $order{'drive-zip'} && $order{'search'} > $order{'notebooks'} && $order{'list-accounts'} > $order{'search'}, 'mail and the relayed groups sit between the account and the admin';
    ok $order{'notes-export'} < $order{'notes-get'}, 'notes-export is registered before notes-get: /notes/export is never read as an id';
    ok $order{'calendars'} > $order{'notebooks'} && $order{'address-books'} > $order{'dismiss-suggestion'} && $order{'search'} > $order{'contacts-vcard'}, 'the calendar and the contacts sit between the notes and the search';
    ok $order{'contacts-trash'} < $order{'contacts-get'} && $order{'contacts-labels'} < $order{'contacts-get'} && $order{'address-books'} < $order{'contacts-get'} && $order{'contacts-import'} < $order{'contacts-get'} && $order{'contacts-duplicates'} < $order{'contacts-get'} && $order{'contacts-ai-withdraw'} < $order{'contacts-get'}, 'books, trash, labels, import and the Merge & fix routes are registered before contacts-get: never read as a uid';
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
    for my $pair ([ auth => 'Hearth::API::Auth' ], [ account => 'Hearth::API::Account' ], [ mail => 'Hearth::API::Mail' ], [ drive => 'Hearth::API::Drive' ], [ notes => 'Hearth::API::Notes' ], [ calendar => 'Hearth::API::Calendar' ], [ contacts => 'Hearth::API::Contacts' ], [ search => 'Hearth::API::Search' ], [ chat => 'Hearth::API::Chat' ], [ devices => 'Hearth::API::Devices' ], [ admin => 'Hearth::API::Admin' ]) {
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
        my @addr = grep { !/\@(?:[a-z0-9-]+\.)*example\.(?:com|org|net)$/i } $text =~ /([A-Za-z0-9._%+-]+\@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/g;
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
    like $f->{'drive-list.md'}, qr/^curl -s 'https:\/\/api\.example\.com\/api\/v1\/drive\/list\?path=Photos&id=12&viewable=1&all=1' \\\n  -H "Authorization: Bearer \$TOKEN"$/m, 'a plain record keeps the generated example';
    # a body parameter of type file (the upload's parts, the send's attachments): typed `file` on the page and in reference.json, left out of the MCP tool
    my $ref = Hearth::API::Reference->new(abilities => [ grep { $_->{id} =~ /^(?:mail-send|drive-upload)$/ } @shipped ], base_domain => 'example.com');
    my ($send) = grep { $_->{id} eq 'mail-send' } @shipped;
    like $ref->page($send), qr/^\| `file` \| body \| file \| no \| A file to attach, as a multipart part named file/m, 'the send\'s file parameter is typed file on the page';
    like $ref->page($send), qr/^\| `drive_id` \| body \| integer \| no \| The id of a file in your drive/m, 'drive_id an integer';
    like $ref->page($send), qr/^Request body:\n\n```json\n\{"to": \["ann\@example\.com"\], "subject": "Lunch on Friday\?", "text": "The menu is attached\.", "attachments": \[\{"drive_id": 57\}\]\}\n```/m, 'its own JSON body with attachments by drive id';
    like $ref->page($send), qr/-d '\{"to": \["ann\@example\.com"\], .*"attachments": \[\{"drive_id": 57\}\]\}'\n# a file from this machine goes as a form.*\n(?:.*\n){2}  -F to=ann\@example\.com -F 'subject=Lunch on Friday\?' -F 'text=The menu is attached\.' -F file=\@menu\.pdf$/m, 'its own cURL: the JSON form and the multipart form';
    my $rj = JSON::PP->new->decode($ref->reference_json);
    my %rp = map { $_->{name} => $_ } @{ (grep { $_->{id} eq 'mail-send' } @{ $rj->{abilities} })[0]{params} };
    is $rp{file}{type}, 'file', 'reference.json: the type file'; is $rp{drive_id}{type}, 'integer';
    is((map { $_->{type} // '' } grep { $_->{name} eq 'file' } @{ (grep { $_->{id} eq 'drive-upload' } @{ $rj->{abilities} })[0]{params} })[0], 'file', 'the upload\'s file parts too');
    require Hearth::API::MCP;
    my $schema = Hearth::API::MCP::schema_for($send);
    ok !exists $schema->{properties}{file}, 'the MCP tool has no file argument (a tool carries no bytes)'; ok exists $schema->{properties}{drive_id} && exists $schema->{properties}{to}, 'but drive_id and the rest';
    my $args = Hearth::API::Reference::mcp_arguments($send);
    ok !exists $args->{file} && $args->{drive_id} == 57, 'nor does the example tools/call';
    my ($path, $q, $body) = Hearth::API::MCP::request_parts($send, { to => ['ann@example.com'], drive_id => 57 });
    is_deeply $body, { to => ['ann@example.com'], drive_id => 57 }, 'a call with drive_id is built';
    eval { Hearth::API::MCP::request_parts($send, { to => ['ann@example.com'], file => 'x' }) }; like $@->{message} // $@, qr/unknown argument file/, 'a call with file is refused';
    is Hearth::API::App::index_record($send)->{params}[7]{type}, 'file', 'the index says type file for the part'; ok !exists Hearth::API::App::index_record($send)->{params}[0]{type}, 'and nothing for the others';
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
like $files->{'llms.txt'}, qr{^- Sign in: POST /api/v1/auth/login -- anyone -- hearth-cli login -- https://api\.example\.com/sign-in\.md$}m, 'a line per ability: title, method, path, who, the hearth-cli words (a built-in here), link';
like $files->{'llms.txt'}, qr{^- End a session: DELETE /api/v1/auth/sessions/\{id\} -- signed-in \(write\) -- hearth-cli sessions end -- https://api\.example\.com/end-session\.md$}m, 'a placeholder shows in braces, the scope beside who, the generated command';
like $files->{'llms.txt'}, qr{^- Unblock an address: DELETE /api/v1/blocks/\{address\} -- signed-in \(write\) -- hearth-cli blocks remove -- tool unblock-address -- }m, 'an ability that is an MCP tool names it';
unlike $files->{'llms.txt'}, qr{^- Sign in: .* -- tool }m, 'an ability for anyone is no tool';
like $files->{'llms.txt'}, qr{^- Unblock an address: DELETE /api/v1/blocks/\{address\} -- signed-in}m, 'the relaxed placeholder too';
like $files->{'llms.txt'}, qr/^## auth\n.*^## blocks\n.*^## admin\n/ms, 'grouped by the first word of the path, in the order first seen';
like $files->{'llms.txt'}, qr{^- Getting started: https://api\.example\.com/getting-started\.md$}m;
# a page
my $p = $files->{'sign-in.md'};
like $p, qr/^# Sign in\n\n`POST \/api\/v1\/auth\/login` -- anyone, no token needed\n\nGet a token for the account\.\n\nMakes a session/, 'the page: title, the call, who, summary, description';
like $p, qr/^\| Name \| In \| Type \| Required \| About \| Example \|$/m, 'the parameters table has a type column';
like $p, qr/^\| `email` \| body \| string \| yes \| The address of the account\. \| `"you\@example\.com"` \|$/m, 'the parameters table';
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
like $p, qr/^\| `limit` \| query \| integer \| no \| How many\. \| `20` \|$/m, 'a number stays a number, and is typed as one';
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
like $files->{'reference.md'}, qr/^\| \[Sign in\]\(sign-in\.md\) \| `POST \/api\/v1\/auth\/login` \| anyone \| `login` \| Get a token for the account\. \|$/m, 'reference.md: the table, with the hearth-cli words';
like $files->{'reference.md'}, qr/^## Sign in\n/m, 'and every page, one heading down'; like $files->{'reference.md'}, qr/^### cURL$/m; unlike $files->{'reference.md'}, qr/^Back to \[the index\]/m;
my $j = JSON::PP->new->decode($files->{'reference.json'});
is $j->{version}, 'v1'; is $j->{base}, 'https://api.example.com/api/v1'; is scalar @{ $j->{abilities} }, 5;
is_deeply [ map { $_->{id} } @{ $j->{abilities} } ], [qw(sign-in list-sessions end-session unblock-address add-request)], 'reference.json: the records in order';
ok !exists $j->{abilities}[0]{handler}, 'without the code'; is $j->{abilities}[2]{path}, '/api/v1/auth/sessions/{id}'; is $j->{abilities}[0]{page}, 'https://api.example.com/sign-in.md';
# getting started and the skill
like $files->{'getting-started.md'}, qr/^# Getting started with the Hearth API at api\.example\.com$/m;
my $gs = $files->{'getting-started.md'};
like $gs, qr/It serves the accounts of this realm -- an address under `example\.com` or\none of its mail domains; an account of another realm signs in at that realm's own `api\.<its domain>`\./, 'which accounts this api serves';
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
like $files->{'skill/SKILL.md'}, qr/^---\nname: hearth-api\ndescription: .*api\.example\.com.*\nallowed-tools: Bash\(curl:\*\), Bash\(hearth-cli:\*\)\n---\n/, 'the skill: name, description, allowed-tools (curl: the pages want the token, which WebFetch cannot send; hearth-cli)';
like $files->{'skill/SKILL.md'}, qr/^When to use MCP instead: /m, 'the skill says when MCP is the better way'; like $files->{'skill/SKILL.md'}, qr/^- `auth` \(3\): sign-in, list-sessions, end-session$/m, 'and lists the families with their abilities';
like $files->{'skill/SKILL.md'}, qr{Fetch `https://api\.example\.com/llms\.txt`}, 'look every call up first';
like $files->{'skill/SKILL.md'}, qr/The API and its reference answer only to a call that carries a token/, 'the skill says the reference is behind the token';
like $files->{'skill/SKILL.md'}, qr{curl -sS -K ~/\.config/hearth-api/curlrc <url>}, 'and how to pass it: a curl config file, never the command line';
like $files->{'skill/SKILL.md'}, qr/Never ask for the token to be pasted into the conversation/, 'and never into the conversation';
like $files->{'skill/SKILL.md'}, qr/run on the one-hour admin token/, 'the admin abilities need the one-hour admin token';
# getting started: the reference behind the token, the admin token, hearth-cli (no apt source known here: the line says so)
like $gs, qr/The reference answers to the same token as the API\s+\(section 2\), and lists what\s+your account may use/, 'getting started says the pages want the token';
like $gs, qr/^## 1\. Get a token -- three ways in$/m; like $gs, qr/^\*\*With curl\.\*\* /m; like $gs, qr/^\*\*With hearth-cli\.\*\* /m; like $gs, qr/^\*\*As an app or a Claude\.\*\* /m, 'the three ways in';
like $gs, qr/^## 2\. Send it with every call -- one token, everywhere$/m; like $gs, qr/\*\*One token, everywhere\.\*\* The token is good at every app of the realm/, 'the one-token-everywhere rule';
like $gs, qr/^## 6\. Limits$/m; like $gs, qr/20 requests a second per client address on each of its nodes, with a burst of 60/, 'the limits'; like $gs, qr/^\| 502, 503 \|/m, 'the relay statuses';
like $gs, qr{^## 4\. Scopes, and the admin token$}m; like $gs, qr{POST https://api\.example\.com/api/v1/auth/admin-token}, 'the step-up'; like $gs, qr/one-hour admin token/;
like $gs, qr{^## 5\. hearth-cli, and a Claude Code skill$}m;
like $gs, qr/^# the realm's apt source is not named yet \(features\.api\.apt_source\): ask your administrator for its line, then\nsudo apt install hearth-cli\nhearth-cli login you\@example\.com$/m, 'no apt source: the install block says so';
like $gs, qr{^curl -sS -K ~/\.config/hearth-api/curlrc 'https://api\.example\.com/skill/SKILL\.md' > ~/\.claude/skills/hearth-api/SKILL\.md$}m, 'the skill is fetched with the token';
unlike $gs, qr/--ca/, 'no CA word for a realm that is not on its own authority';
# the install block with an apt source and a key URL, on a realm with its own CA
{
    my $r = Hearth::API::Reference->new(abilities => [], base_domain => 'example.com', apt_source => 'deb [signed-by=/etc/apt/keyrings/suite.asc] https://apt.example.com/apt unstable main', apt_key_url => 'https://apt.example.com/apt/suite.asc', own_ca => 1);
    is_deeply [ $r->install_lines ], [ 'sudo install -d /etc/apt/keyrings', "curl -fsSL 'https://apt.example.com/apt/suite.asc' | sudo tee /etc/apt/keyrings/suite.asc >/dev/null",
                                        "echo 'deb [signed-by=/etc/apt/keyrings/suite.asc] https://apt.example.com/apt unstable main' | sudo tee /etc/apt/sources.list.d/hearth.list >/dev/null", 'sudo apt update && sudo apt install hearth-cli' ], 'the install block: the key, the line, the install';
    is $r->login_line('ann@example.com'), 'hearth-cli login ann@example.com --ca <the realm CA certificate>', 'a realm on its own CA: --ca';
    like $r->getting_started, qr/This realm signs its certificates with its own authority: `--ca` names its certificate, which your administrator\nprints with `sudo hearth cert ca` on a node/, 'and getting started says where the certificate comes from';
    my $r2 = Hearth::API::Reference->new(abilities => [], base_domain => 'example.com', apt_source => 'deb [signed-by=/etc/apt/keyrings/suite.asc] https://apt.example.com/apt unstable main');
    is(($r2->install_lines)[1], '# /etc/apt/keyrings/suite.asc: the key the packages are signed with -- copy it from a machine of the realm, or ask your administrator for it', 'no key URL: the keyring is named for the administrator');
    is $r2->login_line, 'hearth-cli login you@example.com';
    check_files($r->files); check_files($r2->files);
}
# the rules over every generated file: addresses, tokens, ASCII, no raw route placeholder (:id, #address) -- a path shows
# {id} and {address} -- and no password on a command line
sub check_files ($files) {
    for my $f (sort keys %$files) {
        my @addr = grep { !/\@(?:[a-z0-9-]+\.)*example\.(?:com|org|net)$/i } $files->{$f} =~ /([A-Za-z0-9._%+-]+\@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/g;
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

# ---- hearth-cli's words for every ability (Hearth::API::CLI), and hearth-cli's own mapping (cli/hearth_cli/abilities.py) agree
{
    my $u = Hearth::API::CLI::usage_of(\@shipped);
    ok scalar(keys %$u) >= 100, 'a usage line for every generated command (' . scalar(keys %$u) . ')';
    is $u->{'block-address'}, 'hearth-cli blocks add <address>', 'a required body field is a positional';
    is $u->{'drive-move'}, 'hearth-cli drive mv [<paths>...] <to> [--ids <value>] [--to-id <value>] [--on-conflict <value>]', 'ARGUMENTS: the positionals of a command the rule would spell badly';
    is $u->{'drive-copy'}, 'hearth-cli drive cp [<paths>...] <to> [--ids <value>] [--to-id <value>]', 'drive cp: the same positionals as drive mv';
    is $u->{'search'}, 'hearth-cli search <q>... [--in <value>] [--from <value>] [--to <value>] [--ai]', 'a command at the top of the tree (--ai: a switch, Ask)';
    is $u->{'drive-download'}, 'hearth-cli drive get [<path>] [--id <value>] [-o <file>]', 'a bytes ability takes -o';
    ok !exists $u->{'sign-in'} && !exists $u->{'admin-token'} && !exists $u->{'second-factor'} && !exists $u->{'refresh-token'}, 'the built-ins and the hidden paths are not generated commands';
    my %by = map { $_->{id} => $_ } @shipped;
    is_deeply Hearth::API::CLI::command($by{'sign-in'}, \@shipped), { builtin => 'hearth-cli login you@example.com' }, 'sign-in: the built-in';
    like Hearth::API::CLI::command($by{'refresh-token'}, \@shipped)->{builtin}, qr/^\(no command: hearth-cli refreshes the token by itself/, 'the refresh: by itself';
    like Hearth::API::CLI::command($by{'admin-token'}, \@shipped)->{builtin}, qr/^\(no command: hearth-cli asks for the authenticator code by itself/, 'the step-up: by itself';
    is Hearth::API::CLI::command($by{'second-factor'}, \@shipped)->{builtin}, 'hearth-cli 2fa status', 'the second factor: its built-in group';
    is Hearth::API::CLI::example($by{'block-address'}, \@shipped), 'hearth-cli blocks add deals@you.example.com', 'an example filled from the record';
    is Hearth::API::CLI::example($by{'drive-list'}, \@shipped), 'hearth-cli drive ls Photos --viewable 1 --all 1', 'query parameters as options';
    is Hearth::API::CLI::example($by{'create-token'}, \@shipped), "hearth-cli tokens create 'laptop script' --scope write --expires-days 90", 'a value with a space is quoted, an underscore is a dash';
    like Hearth::API::CLI::example($by{'change-password'}, \@shipped), qr/^hearth-cli password change   # the current password and the new password is asked for at the prompt$/, 'a password is asked for, never on the line';
    is Hearth::API::CLI::example($by{'drive-upload'}, \@shipped), 'hearth-cli drive put --dir Photos a.jpg b.jpg', 'the upload: local files';
    is Hearth::API::CLI::example($by{'drive-download'}, \@shipped), 'hearth-cli drive get Photos/a.jpg -o a.jpg', 'a download saves to a file; the alternative parameter (id) is left out';
    is Hearth::API::CLI::example($by{'mail-send'}, \@shipped), "hearth-cli mail send --to ann\@example.com --subject 'Lunch on Friday?' --text 'The menu is attached.' --attach menu.pdf   # or --drive-id 57: a file already in your drive", 'the send: its own example, a local file as --attach';
    is $u->{'mail-send'}, 'hearth-cli mail send [--to <value>] [--cc <value>] [--bcc <value>] [--subject <value>] [--text <value>] [--from <value>] [--in-reply-to <value>] [--drive-id <value>] [--draft <value>] [--from-chosen <value>] [--attach <path>]', 'a body parameter of type file is --attach <path> on a command that is not an upload; drive_id (repeatable) an option; draft_uid is --draft (to is not required: a draft carries its own)';
    is $u->{'mail-draft-save'}, 'hearth-cli mail draft-save [--uid <value>] [--to <value>] [--cc <value>] [--bcc <value>] [--subject <value>] [--text <value>] [--from <value>] [--in-reply-to <value>] [--from-chosen <value>]', 'a draft: every field an option';
    is $u->{'mail-draft-delete'}, 'hearth-cli mail draft-rm <uid>', 'a draft thrown away by its uid'; is $u->{'mail-drafts'}, 'hearth-cli mail drafts [--limit <value>] [--before <value>]', 'the drafts listed';
    is $u->{'drive-upload'}, 'hearth-cli drive put <file>... [--dir <value>] [--id <value>] [--tree <value>] [--folder <value>] [--on-conflict <value>] [--chunked] [--resume <upload_id>]', 'the upload keeps its positionals: no --attach on a multipart command; --chunked is its own switch, --resume takes the upload id';
    ok !exists $u->{'drive-upload-status'}, 'the status is no command of its own: drive put --resume asks it';
    like Hearth::API::CLI::command($by{'drive-upload-status'}, \@shipped)->{builtin}, qr/^hearth-cli drive put --resume /, 'drive-upload-status: the built-in is drive put --resume';
    ok !exists $u->{'drive-upload-start'} && !exists $u->{'drive-upload-part'}, 'the upload in parts is no command of its own: drive put does it';
    like Hearth::API::CLI::command($by{'drive-upload-start'}, \@shipped)->{builtin}, qr/^hearth-cli drive put holiday\.mp4 --dir Videos/, 'drive-upload-start: the built-in is drive put';
    like Hearth::API::CLI::command($by{'drive-upload-part'}, \@shipped)->{builtin}, qr/^\(no command: hearth-cli drive put sends the parts by itself/, 'the parts: by itself';
    is Hearth::API::CLI::example($by{'mail-move'}, \@shipped), 'hearth-cli mail mv 4120 Archive --mailbox INBOX', 'a list written as JSON in the record would be the option repeated (the move: a plain example)';
    like Hearth::API::CLI::example($by{'contacts-import'}, \@shipped), qr/^hearth-cli contacts import contacts\.vcf --wait /, 'the import takes the file itself (a multipart part), --wait follows a big one';
    is Hearth::API::CLI::example($by{'accept-invitation'}, \@shipped), 'hearth-cli invitation accept <token>   # the password is asked for at the prompt', 'a "..." example is a placeholder';
    is Hearth::API::CLI::example($by{'fleet'}, \@shipped), 'hearth-cli admin fleet show', 'an admin command';
    # the Python side over the same records: cli/abilities.json, which t/64 keeps equal to the registry
    SKIP: {
        my $root = "$FindBin::Bin/..";
        my $py = `python3 -c 'import sys, json; sys.path.insert(0, sys.argv[1]); from hearth_cli import abilities; print(json.dumps(abilities.usage_lines(json.load(open(sys.argv[2])))))' "$root/cli" "$root/cli/abilities.json" 2>/dev/null`;
        skip 'python3 with the cli package could not run here', 2 unless $? == 0 && defined $py && length $py;
        my $theirs = JSON::PP->new->decode($py);
        is scalar(keys %$theirs), scalar(keys %$u), 'hearth-cli generates the same number of commands';
        is_deeply $u, $theirs, 'and names every one the same way (Hearth::API::CLI is cli/hearth_cli/abilities.py word for word: change one, change the other)'
            or diag join "\n", map { "$_: perl '" . ($u->{$_} // '') . "' python '" . ($theirs->{$_} // '') . "'" } grep { ($u->{$_} // '') ne ($theirs->{$_} // '') } sort keys %{ { %$u, %$theirs } };
    }
}

# ---- every shipped page: the four examples, nothing left unfilled, the MCP word as the server's tool list has it; reference.json
# round-trips every record with its examples
{
    my $all = Hearth::API::Reference->new(abilities => \@shipped, base_domain => 'example.com');
    require Hearth::API::MCP;
    my %tool = map { $_->{id} => 1 } Hearth::API::MCP::tools_for($app, { scope => 'admin', kind => 'admin', roles => ['admin'] });
    for my $a (@shipped) {
        my $p = $all->page($a);
        like $p, qr/^## cURL\n\n```sh\n.*curl /ms, "$a->{id}: a cURL example";
        like $p, qr/^## hearth-cli\n\n(?:```sh\nhearth-cli |hearth-cli covers this by itself: |Not in hearth-cli)/m, "$a->{id}: a hearth-cli example, or the word that there is none";
        like $p, qr/^## Perl\n\n```perl\nuse Mojo::UserAgent;/m, "$a->{id}: a Perl example";
        like $p, qr/^## Errors\n\nEvery error is/m, "$a->{id}: the errors"; like $p, qr/^\| 429 \| /m, "$a->{id}: the rate limit among them";
        like $p, qr/^## Parameters\n\n(?:\| Name \| In \| Type \| Required \| About \| Example \|$|None\.$)/m, "$a->{id}: typed parameters";
        unlike $p, qr/\$b\b/, "$a->{id}: the base is filled in"; unlike $p, qr{/api/v1\S*<\w+>}, "$a->{id}: no path placeholder left unfilled";
        my ($tool) = Hearth::API::Reference::mcp_tool($a);
        is((defined $tool ? 1 : 0), ($tool{ $a->{id} } ? 1 : 0), "$a->{id}: the page's MCP word agrees with the server's tool list");
        if (defined $tool) { like $p, qr/^## MCP\n\nThe tool `\Q$a->{id}\E` of the MCP server at `https:\/\/api\.example\.com\/mcp`/m, "$a->{id}: the tools/call"; like $p, qr/"name" : "\Q$a->{id}\E"/, "$a->{id}: named in the call" }
        else { like $p, qr/^## MCP\n\nNo MCP tool: /m, "$a->{id}: says why there is no tool" }
    }
    my $j = JSON::PP->new->decode($all->reference_json);
    is scalar @{ $j->{abilities} }, scalar @shipped, 'reference.json: one record per ability'; is $j->{mcp}, 'https://api.example.com/mcp', 'and where the MCP server is';
    my %by = map { $_->{id} => $_ } @{ $j->{abilities} };
    for my $a (@shipped) {
        my $r = $by{ $a->{id} } or do { fail "$a->{id} is in reference.json"; next };
        is_deeply [ @$r{qw(title method who summary status)} ], [ @$a{qw(title method who summary status)} ], "$a->{id}: title, method, who, summary, status round-trip";
        is_deeply [ map { $_->{name} } @{ $r->{params} } ], [ map { $_->{name} } @{ $a->{params} // [] } ], "$a->{id}: every parameter, in order"; ok((!grep { !defined $_->{type} } @{ $r->{params} }), "$a->{id}: each typed");
        is $r->{path}, Hearth::API::Reference::show_path($a), "$a->{id}: the path as shown"; ok !exists $r->{handler}, "$a->{id}: no code";
        is_deeply $r->{notes}, $a->{notes} // [], "$a->{id}: the notes"; is $r->{response}, $a->{response}, "$a->{id}: the example answer";
        ok defined $r->{examples}{curl} && defined $r->{examples}{perl}, "$a->{id}: the curl and perl examples as data"; is $r->{html}, "https://api.example.com/reference/$a->{id}", "$a->{id}: its HTML page";
        is((defined $r->{examples}{mcp} ? 1 : 0), (defined $r->{mcp_tool} ? 1 : 0), "$a->{id}: an MCP example exactly when it is a tool");
        is((defined $r->{examples}{cli} ? 1 : 0), (defined $r->{cli} ? 1 : 0), "$a->{id}: a hearth-cli example exactly when hearth-cli has it");
    }
    is $by{'drive-list'}{cli}{usage}, 'hearth-cli drive ls [<path>] [--id <value>] [--viewable <value>] [--all <value>]', 'the hearth-cli usage as data';
    is $by{'drive-list'}{params}[0]{type}, 'string'; is $by{'create-token'}{params}[2]{type}, 'integer', 'the types come from the examples';
    is $by{'sign-in'}{cli}{builtin}, 'hearth-cli login you@example.com', 'a built-in as data'; is $by{'drive-download'}{mcp_tool}, undef; like $by{'drive-download'}{mcp_tool_why}, qr/bytes/, 'and why a download is no tool';
    is $by{'fleet'}{group}, 'admin', 'the family';
}

# ---- the HTML view (Hearth::API::App + Hearth::API::Reference's html_*): the same records as pages for a browser, behind the
# token or the realm's cookie, filtered by the role as the files are; a stranger in a browser goes to the login
{
    package FakeDocsStore;
    my %ann = (account_id => 1, email => 'ann@example.com', display_name => 'Ann', roles => ['user'], status => 'active');
    sub new { bless { tokens => { ('u' x 48) => { %ann, kind => 'personal', scope => 'read', name => 'phone' }, ('a' x 48) => { %ann, account_id => 2, email => 'bob@example.com', display_name => 'Bob', roles => [qw(admin user)], kind => 'admin', scope => 'admin' } },
                      sessions => { ('c' x 40) => { %ann, roles => 'user', session_id => ('c' x 40) }, ('d' x 40) => { %ann, account_id => 2, email => 'bob@example.com', display_name => 'Bob', roles => 'admin,user', session_id => ('d' x 40) } } }, shift }
    sub api_token_resolve ($s, $raw) { my $t = $s->{tokens}{$raw} or return undef; return { %$t } }
    sub session ($s, $id) { my $x = $s->{sessions}{$id} or return undef; return { %$x } }
    sub touch_session { 1 } sub count_sessions { 1 } sub token_refused { 1 } sub _audit { 1 }
}
{
    local $ENV{HEARTH_THEME_STOCK} = "$FindBin::Bin/../share/theme"; local $ENV{HEARTH_THEME_DIR} = "$d/no-theme-built-here";
    my $t = Test::Mojo->new('Hearth::API::App');
    my $h = $t->app; $h->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {} } }); $h->identity(FakeDocsStore->new); $h->docs_dir("$d/html-docs");
    my @all = @{ $h->abilities }; my @user = grep { $_->{who} ne 'admin' } @all;
    my %HTML = (Accept => 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.8');
    my ($U, $A, $C, $D) = ('Bearer ' . ('u' x 48), 'Bearer ' . ('a' x 48), 'hearth_session=' . ('c' x 40), 'hearth_session=' . ('d' x 40));
    # a stranger: a browser is sent to the login and back here; anything else hears the JSON 401 as ever
    $t->get_ok('/' => \%HTML)->status_is(302)->header_like(Location => qr{^http://login\.example\.com/login\?next=http%3A%2F%2F[^&]+%2F$}, 'a stranger in a browser: to the login, and back here after');
    $t->get_ok('/reference/drive-list' => \%HTML)->status_is(302, 'one page too'); $t->get_ok('/getting-started' => \%HTML)->status_is(302);
    $t->get_ok('/')->status_is(401)->json_is('/error', 'not signed in', 'curl without a token: 401 as ever, no page');
    $t->get_ok('/' => { %HTML, Cookie => 'hearth_session=' . ('z' x 40) })->status_is(302, 'an unknown cookie is a stranger');
    # a user's token, in a browser: the index with the user's families and not the admin's
    $t->get_ok('/' => { %HTML, Authorization => $U })->status_is(200)->content_type_like(qr{^text/html})->header_like(Vary => qr/Accept/)->header_is('Cache-Control', 'private, no-store')
      ->text_like('h1' => qr/The API/)->element_exists('nav.ref-nav input.ref-search', 'the search box')->element_exists('script#ref-index', 'the search index')
      # a phone: the side nav is the skin's drawer, ticked open by the bar's button and closed by the backdrop; the search box is in the bar too
      ->element_exists('body.has-pane > input#pane-toggle.sidenav-toggle ~ .app__body > nav.ref-nav.sidenav--page', 'the side nav behind the pane checkbox before the body')
      ->element_exists('.app__body > label.pane-backdrop[for=pane-toggle]', 'the backdrop that closes the drawer')->element_exists('main > .pane-bar > label[for=pane-toggle]', 'the bar button that opens it')
      ->element_exists('main > .pane-bar > input.ref-search', 'the search box in the bar as well')
      ->element_exists_not('#g-admin', 'no admin family for a user')->element_exists_not('#fleet', 'no admin ability')->content_like(qr/as <strong>ann\@example\.com<\/strong>/, 'as the person')
      ->content_like(qr/The abilities your account may use are listed; the administrator's are not\./)->element_exists('header.topbar', 'the realm\'s header')->content_like(qr/_theme\/theme\.css/, 'the skin\'s stylesheet');
    my $dom = $t->tx->res->dom;
    is_deeply [ map { $_->attr('id') } $dom->find('details.ref-ability')->each ], [ map { $_->{id} } @user ], 'the index lists exactly the user abilities, in order';
    my $idx = JSON::PP->new->decode($dom->at('script#ref-index')->text); is_deeply [ map { $_->{id} } @$idx ], [ map { $_->{id} } @user ], 'the search index is the same list';
    is_deeply [ sort keys %{ $idx->[0] } ], [qw(group id method path title who)], 'with what the search box looks at';
    is scalar($dom->find('a.ref-nav__item')->size), scalar @user, 'one side-nav link per ability'; is_deeply [ map { $_->all_text =~ s/\s+/ /gr =~ s/^ | $//gr } $dom->find('.ref-nav__group')->each ], [ map { $_->[0] . ' ' . scalar(@{ $_->[1] }) } Hearth::API::Reference->new(abilities => \@user)->groups ], 'the families in the side nav, with their counts';
    is scalar($dom->find('.ref-ex')->size), scalar @user, 'every ability has its examples block'; is scalar($dom->find('.ref-ex .ref-pane[data-pane=cli]')->size), scalar @user, 'each with a hearth-cli pane'; is scalar($dom->find('.ref-ex .ref-pane[data-pane=mcp]')->size), scalar @user, 'and an MCP pane';
    like $dom->at('#drive-list .ref-pane[data-pane=cli]')->all_text, qr/^hearth-cli drive ls Photos --viewable 1 --all 1\n/, 'the hearth-cli pane holds the line'; like $dom->at('#drive-list .ref-pane[data-pane=curl]')->all_text, qr/^curl -s 'https:\/\/api\.example\.com\/api\/v1\/drive\/list\?path=Photos/, 'the cURL pane';
    like $dom->at('#drive-list .ref-pane[data-pane=mcp]')->all_text, qr/"method" : "tools\/call"/, 'the MCP pane'; like $dom->at('#drive-download .ref-pane[data-pane=mcp]')->all_text, qr/^No MCP tool: it carries bytes/, 'and why there is none for a download';
    ok $dom->at('#drive-list .ref-params td'), 'the parameters table'; like $dom->at('#drive-list .ref-call')->all_text, qr/GET\s+\/api\/v1\/drive\/list\s+a signed-in account, with a token of scope read or above/, 'the call line';
    unlike $t->tx->res->body, qr/<script[^>]+src="(?!\/_theme\/)|<link[^>]+href="(?!\/_theme\/)|url\(https?:|\@import/, 'nothing fetched from outside the realm: no script or stylesheet of another origin (the skin\'s come from /_theme/)';
    # the admin token: the admin family too
    $t->get_ok('/' => { %HTML, Authorization => $A })->status_is(200)->element_exists('#g-admin')->element_exists('#fleet', 'an admin ability is there')->content_like(qr/You are an administrator/)->content_like(qr/needs the one-hour admin token/);
    is scalar($t->tx->res->dom->find('details.ref-ability')->size), scalar @all, 'an administrator sees every ability';
    like $t->tx->res->dom->at('#fleet .ref-pane[data-pane=curl]')->all_text, qr/Bearer [\$]ADMIN_TOKEN/, 'an admin example holds the admin token';
    # the realm's cookie, as a browser carries it: a user's, an administrator's
    $t->get_ok('/' => { %HTML, Cookie => $C })->status_is(200)->element_exists_not('#g-admin')->content_like(qr/as <strong>ann\@example\.com<\/strong>/, 'the user\'s cookie: the user set');
    $t->get_ok('/' => { %HTML, Cookie => $D })->status_is(200)->element_exists('#g-admin')->content_like(qr/as <strong>bob\@example\.com<\/strong>/, 'the administrator\'s cookie: everything');
    $t->get_ok('/reference' => { %HTML, Cookie => $C })->status_is(200)->text_like('h1' => qr/The API/, '/reference is the index too');
    # one ability's page: the three examples and the MCP call; an admin page does not exist for a user
    $t->get_ok('/reference/drive-list' => { %HTML, Authorization => $U })->status_is(200)->text_is('h1', 'List a folder')->element_exists('.ref-nav__item.is-active[data-id=drive-list]', 'marked in the side nav')
      ->element_exists('.ref-pane[data-pane=curl]')->element_exists('.ref-pane[data-pane=cli]')->element_exists('.ref-pane[data-pane=perl]')->element_exists('.ref-pane[data-pane=mcp]')->element_exists('.breadcrumb a[href="/#g-drive"]')
      ->element_exists('main > .pane-bar > label[for=pane-toggle]', 'the phone bar on one page too');
    $t->get_ok('/reference/fleet' => { %HTML, Authorization => $U })->status_is(404)->content_type_like(qr{^text/html})->text_is('h1', 'No such ability', 'an admin page is not there for a user, as a page');
    $t->get_ok('/reference/fleet' => { %HTML, Authorization => $A })->status_is(200)->text_is('h1', 'Show the fleet');
    $t->get_ok('/reference/no-such' => { %HTML, Cookie => $D })->status_is(404);
    $t->get_ok('/drive-list' => { %HTML, Cookie => $C })->status_is(200)->text_is('h1', 'List a folder', 'the extension-less name in a browser is the page');
    $t->get_ok('/fleet' => { %HTML, Cookie => $C })->status_is(404, 'and the role filter holds there too');
    # the files: with the cookie too now, the role filter as before; the prose pages rendered for a browser
    make_path("$d/html-docs/user"); spew_atomic("$d/html-docs/user/drive-list.md", "# List a folder (user file)\n"); spew_atomic("$d/html-docs/drive-list.md", "# List a folder (admin file)\n");
    spew_atomic("$d/html-docs/user/getting-started.md", "# Getting started\n\nSome `code` here.\n\n```sh\ncurl -s x\n```\n"); spew_atomic("$d/html-docs/user/llms.txt", "# Hearth API\n");
    $t->get_ok('/drive-list.md' => { Cookie => $C })->status_is(200)->content_type_is('text/markdown;charset=UTF-8')->content_is("# List a folder (user file)\n", 'the cookie opens the Markdown too, the user set');
    $t->get_ok('/drive-list.md' => { Cookie => $D })->status_is(200)->content_is("# List a folder (admin file)\n", 'the administrator\'s cookie: the full set');
    $t->get_ok('/llms.txt' => { Cookie => $C })->status_is(200)->content_is("# Hearth API\n"); $t->get_ok('/llms.txt')->status_is(401, 'no cookie, no token: 401');
    $t->get_ok('/getting-started' => { %HTML, Cookie => $C })->status_is(200)->content_type_like(qr{^text/html})->text_is('main h1', 'Getting started')->element_exists('main pre code', 'rendered from the Markdown, in the chrome')->element_exists('main > .pane-bar', 'and the phone bar');
    $t->get_ok('/getting-started' => { Cookie => $C })->status_is(200)->content_type_is('text/markdown;charset=UTF-8', 'not a browser: the Markdown as ever');
    $t->get_ok('/apps-and-ai-clients' => { %HTML, Cookie => $C })->status_is(503, 'a prose page not written yet says so');
}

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
# the daemon reads the login block's settings too: its config view carries those (and those alone), so hearth apply restarts it when they change
{
    spew_atomic("$d/login-view.conf", "base_domain: example.com\nfeatures: { api: { enabled: true }, identity: { enabled: true }, web: { enabled: true }, login: { enabled: true, max_failures: 3, second_factor_grace_days: 0, smtp: 'mail.example.com:25' } }\n");
    my $v = mod(config => Hearth::Config->new(conf_path => "$d/login-view.conf"))->config_view;
    is_deeply $v->{login_settings}, { max_failures => 3, second_factor_grace_days => 0 }, 'the config view carries the login settings the API reads, not the rest of the block';
    is_deeply $v->{features}{login}, { enabled => 1 }, 'the login block itself stays as every other feature\'s: its enabled flag';
    ok !exists mod()->config_view->{login_settings}, 'no login block in the config: no login settings in the view';
}
my $m = mod();
is_deeply [ $m->http_sites ], [ { name => 'api', host => 'api', proxy => 'http://127.0.0.1:8087', metrics => 'http://127.0.0.1:8087', extra => "    client_max_body_size 64m;\n",
                                  limit => { zone => 'hearth_api', rate => '20r/s', burst => 60, paths => { '/api/v1/auth/login' => { zone => 'hearth_api_login', rate => '5r/s', burst => 10 },
                                                    '/api/v1/mail/recipients' => { zone => 'hearth_api_recipients', rate => '10r/s', burst => 30, log => 'off' } } } },
                                { name => 'developer', host => 'developer', redirect => 'https://api.example.com/', keep_path => 0, yield => 1 } ],
    'the sites: the api (no auth_request -- the daemon checks the token -- big bodies allowed, 20 requests a second per client with a burst of 60 and 5 a second on the sign-in path, which the web feature renders) and developer.<bd>, a 301 to the reference\'s front page for every path, which yields to a site of the config';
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
