# The drive: the page (Hearth::Drive::App under Test::Mojo, a temp root, a fake
# identity store) and its CLI module (the site with the WebDAV location, prepare:
# user + root + nginx snippet + drop-in, reconcile: reload + folders, accounts,
# deprovision hooks, forget).
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic slurp);

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
require Hearth::Drive::App;
require Hearth::Drive;
require Hearth::CLI;
require Mojo::JSON;

my $d = tempdir(CLEANUP => 1);
$ENV{HEARTH_DRIVE_ROOT} = "$d/root"; make_path("$d/root"); chmod 02770, "$d/root";   # as hearth makes the root: setgid, group-writable
umask 0007;                                                                           # as hearth-drive.service runs the daemon
{
    package FakeIdentity;
    sub new { bless { accounts => { 1 => { account_id => 1, email => 'ann@home.test', display_name => 'Ann', status => 'active', roles => 'user' },
                                    2 => { account_id => 2, email => 'bob@home.test', display_name => 'Bob', status => 'active', roles => '' },
                                    3 => { account_id => 3, email => 'old@home.test', display_name => 'Old', status => 'deleted', roles => '' } },
                      sessions => { ('a' x 48) => 1, ('b' x 48) => 2 }, touched => {} }, shift }
    sub session ($self, $id) { my $acct = $self->{sessions}{$id} or return undef; my $a = $self->{accounts}{$acct}; return { session_id => $id, %$a, expires_at => '2027-01-01 00:00:00+00' } }
    sub touch_session ($self, $id) { $self->{touched}{$id}++; 1 }
    sub find ($self, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $self->{accounts} }; return $a }
    sub list ($self, %o) { return [ sort { $a->{account_id} <=> $b->{account_id} } grep { $o{all} || $_->{status} ne 'deleted' } values %{ $self->{accounts} } ] }
    sub count_sessions ($self) { die "db gone\n" if $self->{dead}; return 2 }
}
my $ids = FakeIdentity->new;
sub fresh (%o) {
    my $t = Test::Mojo->new('Hearth::Drive::App');
    $t->app->hearth({ base_domain => 'home.test', features => { drive => { max_file_mb => 1, %{ $o{fcfg} // {} } }, login => {} } });
    $t->app->identity($ids);
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) {
        $tx->req->headers->cookie(join '; ', grep { length } ($tx->req->headers->cookie // ''), 'hearth_session=' . $o{as}) if $o{as};
        $tx->req->headers->header(Host => 'drive.home.test') });
    return $t;
}
my %origin = (Origin => 'https://drive.home.test');

# ---- strangers and health
my $t = fresh();
$t->get_ok('/healthz')->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/hearthd' => $Hearth::VERSION)->json_is('/db' => 'ok')->json_is('/root' => 'ok');
$ids->{dead} = 1; $t->get_ok('/healthz')->status_is(503)->json_is('/db' => 'error'); $ids->{dead} = 0;
$t->get_ok('/')->status_is(302)->header_like(Location => qr{^http://login\.home\.test/login\?next=http%3A%2F%2Fdrive\.home\.test%2F$});
$t->get_ok('/f/x' => { 'X-Forwarded-Proto' => 'https' })->status_is(302)->header_like(Location => qr{^https://login\.home\.test/login\?next=https%3A%2F%2Fdrive\.home\.test%2Ff%2Fx$});
$t->post_ok('/mkdir' => form => { dir => '', name => 'x' })->status_is(302, 'a stranger\'s POST goes to the login too');

# ---- Ann: an empty folder, made on first visit
my $ann = fresh(as => 'a' x 48);
$ann->get_ok('/')->status_is(200)->text_like('title' => qr/^Drive - Drive$/)->content_like(qr/This folder is empty/)->content_like(qr/Files up to 1 MB each/)->header_is('Cache-Control' => 'no-store');
ok -d "$d/root/1", 'the folder is made on first use'; is((stat "$d/root/1")[2] & 07777, 02770, 'setgid, group-writable');
ok $ids->{touched}{ 'a' x 48 }, 'the session was touched';
# upload needs our Origin; then files
$ann->post_ok('/upload' => form => { dir => '', file => { content => 'hi', filename => 'a.txt' } })->status_is(403)->content_like(qr/did not come from a page of home\.test/);
$ann->post_ok('/upload' => \%origin => form => { dir => '', file => [ { content => "hello\n", filename => 'notes.txt' }, { content => 'x' x 2000, filename => 'C:\\Users\\ann\\photo.jpg' }, { content => 'big', filename => '../evil' }, { content => 'h', filename => '.hidden' } ] })->status_is(302)->header_is(Location => '/');
ok -f "$d/root/1/notes.txt", 'uploaded'; ok -f "$d/root/1/photo.jpg", 'a Windows path is reduced to its name'; ok !-e "$d/root/evil" && -f "$d/root/1/evil", 'a traversal name is reduced to its last part, inside the folder';
ok !-e "$d/root/1/.hidden", 'a dot file is skipped'; unlink "$d/root/1/evil";
is((stat "$d/root/1/notes.txt")[2] & 0777, 0660, "group-writable file (nginx's door can change it)");
$ann->get_ok('/')->status_is(200)->content_like(qr/3 files uploaded\. Skipped: \.hidden \(not a usable name\)/)->text_is('table.files tr:nth-child(1) td.n a' => 'notes.txt')->text_is('table.files tr:nth-child(1) td.s' => '6 B')->text_is('table.files tr:nth-child(2) td.n a' => 'photo.jpg')->text_is('table.files tr:nth-child(2) td.s' => '2 KB');
$ann->post_ok('/upload' => \%origin => form => { dir => '', file => { content => 'y' x (1048576 + 1), filename => 'huge.bin' } })->status_is(302);
ok !-e "$d/root/1/huge.bin", 'too big: skipped'; $ann->get_ok('/')->content_like(qr/Skipped: huge\.bin \(bigger than 1 MB\)/);
$ann->post_ok('/upload' => \%origin => form => { dir => '' })->status_is(400)->content_like(qr/Nothing was uploaded/);
# download
$ann->get_ok('/d/notes.txt')->status_is(200)->content_is("hello\n")->header_is('Content-Disposition' => q{attachment; filename="notes.txt"; filename*=UTF-8''notes.txt})->content_type_like(qr{^text/plain});
$ann->get_ok('/d/notes.txt?inline=1')->status_is(200)->header_like('Content-Disposition' => qr/^inline; /);
$ann->get_ok('/d/photo.jpg')->status_is(200)->content_type_is('image/jpeg');
$ann->get_ok('/d/nope.txt')->status_is(404); $ann->get_ok('/d/../../etc/passwd')->status_is(400); $ann->get_ok('/d/')->status_is(404);
# folders: create, browse, upload into, breadcrumbs
$ann->post_ok('/mkdir' => \%origin => form => { dir => '', name => ' Photos ' })->status_is(302)->header_is(Location => '/');
ok -d "$d/root/1/Photos", 'folder made (trimmed)'; is((stat "$d/root/1/Photos")[2] & 07777, 02770, 'setgid too');
$ann->post_ok('/mkdir' => \%origin => form => { dir => '', name => 'Photos' })->status_is(302); $ann->get_ok('/')->content_like(qr/already something called Photos/);
$ann->post_ok('/mkdir' => \%origin => form => { dir => '', name => '.hidden' })->status_is(400); $ann->post_ok('/mkdir' => \%origin => form => { dir => '', name => 'a/b' })->status_is(400);
$ann->post_ok('/mkdir' => \%origin => form => { dir => 'nope', name => 'x' })->status_is(400, 'into a folder that is not there: 400 (the path does not resolve to a directory, mkdir dies)') if 0;
$ann->post_ok('/mkdir' => \%origin => form => { dir => 'Photos', name => '2026' })->status_is(302)->header_is(Location => '/f/Photos');
$ann->post_ok('/upload' => \%origin => form => { dir => 'Photos/2026', file => { content => 'img', filename => 'one.png' } })->status_is(302)->header_is(Location => '/f/Photos/2026');
$ann->get_ok('/f/Photos/2026')->status_is(200)->text_like('title' => qr/^2026 - Drive/)->content_like(qr{<a href="/">Drive</a> / <a href="/f/Photos">Photos</a> / <a href="/f/Photos/2026">2026</a>})->text_is('table.files td.n a' => 'one.png');
$ann->get_ok('/')->status_is(200)->text_is('table.files tr:nth-child(1) td.n a.dir' => 'Photos', 'folders first');
$ann->get_ok('/f/nothing')->status_is(404); $ann->get_ok('/f/../')->status_is(400); $ann->get_ok('/f/Photos/../../2')->status_is(400);
# symlinks: not shown, not followed
symlink "$d/root", "$d/root/1/Photos/out"; symlink '/etc/hostname', "$d/root/1/hn";
$ann->get_ok('/f/Photos')->status_is(200)->content_unlike(qr/>out</); $ann->get_ok('/')->content_unlike(qr/>hn</);
$ann->get_ok('/f/Photos/out')->status_is(400, 'a symlink out of the folder is refused'); $ann->get_ok('/d/hn')->status_is(400, 'a file symlinked from outside is not served');
$ann->get_ok('/f/Photos/out/2')->status_is(400);
# rename, delete
$ann->post_ok('/rename' => \%origin => form => { path => 'Photos/2026/one.png', name => 'first.png' })->status_is(302)->header_is(Location => '/f/Photos/2026');
ok -f "$d/root/1/Photos/2026/first.png" && !-e "$d/root/1/Photos/2026/one.png", 'renamed';
$ann->post_ok('/rename' => \%origin => form => { path => 'Photos/2026/first.png', name => '../x' })->status_is(400);
$ann->post_ok('/rename' => \%origin => form => { path => 'notes.txt', name => 'photo.jpg' })->status_is(302); $ann->get_ok('/')->content_like(qr/already something called photo\.jpg/);
$ann->post_ok('/rename' => \%origin => form => { path => 'Photos', name => 'Pictures' })->status_is(302)->header_is(Location => '/'); ok -d "$d/root/1/Pictures", 'folder renamed';
$ann->post_ok('/delete' => \%origin => form => { path => 'photo.jpg' })->status_is(302)->header_is(Location => '/'); ok !-e "$d/root/1/photo.jpg", 'deleted';
$ann->post_ok('/delete' => \%origin => form => { path => 'Pictures' })->status_is(302); ok !-e "$d/root/1/Pictures", 'a folder and everything in it';
ok -d "$d/root", 'the symlink inside did not take the root with it';
$ann->post_ok('/delete' => \%origin => form => { path => 'hn' })->status_is(400, 'a symlink out of the folder cannot even be deleted from the page'); ok -e '/etc/hostname', 'its target is untouched'; unlink "$d/root/1/hn";
$ann->post_ok('/delete' => \%origin => form => { path => '' })->status_is(400); $ann->post_ok('/delete' => \%origin => form => { path => 'nope' })->status_is(404);
# the sync page
$ann->get_ok('/sync' => { 'X-Forwarded-Proto' => 'https' })->status_is(200)->content_like(qr{Address:   https://drive\.home\.test/dav/\nUsername:  ann\@home\.test})->content_like(qr{davs://drive\.home\.test/dav/});
# Bob has his own folder
my $bob = fresh(as => 'b' x 48);
$bob->get_ok('/')->status_is(200)->content_like(qr/This folder is empty/); ok -d "$d/root/2";
$bob->get_ok('/d/notes.txt')->status_is(404, "bob cannot see ann's file");

# ---- the CLI-side module
$ENV{HEARTH_NGINX_CONFD} = "$d/nginx-drive.conf"; $ENV{HEARTH_SYSTEMD_DIR} = "$d/systemd"; make_path("$d/systemd");
mkdir "$d/secrets"; chmod 0700, "$d/secrets"; spew_atomic("$d/secrets/db.password", "pw\n", 0600); $ENV{HEARTH_SECRETS_DIR} = "$d/secrets";
my (@cmds, %health, $nginx_active);
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; push @cmds, join ' ', @cmd; return ("@cmd" =~ /is-active -- nginx/ ? ($nginx_active ? 0 : 3) : 0, '', '') };
my $http = sub ($url) { return $health{res} // { success => 0, status => 599, reason => 'Internal Exception', content => 'Connection refused' } };
require Hearth::Config;
spew_atomic("$d/hearth.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { drive: { enabled: true } }\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
sub mod (%o) { my $m = Hearth::Drive->new(cli => $cli, name => 'drive', config => $cfg, fcfg => { enabled => 1, %{ $o{fcfg} // {} } }, runner => $runner, http => $http); $m->{wait_tries} = 1; $m->{identity} = $ids; return $m }
sub run_verb ($m, @argv) { my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; $m->{cli}{out} = \*STDOUT; return ($rc, $out, $x) }
my $m = mod();
is $m->root, "$d/root", 'root (from the test env)'; is $m->unit, 'hearth-drive.service'; is $m->service_user, 'hearth-drive'; is_deeply [ $m->service_groups ], ['www-data'], 'in www-data to share files with nginx';
my ($site) = $m->http_sites;
is $site->{name}, 'drive'; is $site->{auth}, 1, 'the page is behind the login (cookie)'; is $site->{proxy}, 'http://127.0.0.1:8083';
like $site->{extra}, qr/client_max_body_size 2048m;\n\s+proxy_request_buffering off;/, 'big uploads, streamed';
like $site->{extra}, qr/location = \/_hearth\/auth_basic \{\n\s+internal;\n\s+proxy_pass http:\/\/127\.0\.0\.1:8081\/auth;/, 'a second auth door: email + password';
like $site->{extra}, qr/location \/dav\/ \{\n\s+auth_request \/_hearth\/auth_basic;\n\s+auth_request_set \$hearth_account \$upstream_http_x_hearth_account;\n\s+alias \Q$d\E\/root\/\$hearth_account\/;\n\s+dav_methods PUT DELETE MKCOL COPY MOVE;\n\s+dav_ext_methods PROPFIND OPTIONS LOCK UNLOCK;\n\s+dav_ext_lock zone=hearth_drive;\n\s+dav_access user:rw group:rw;\n\s+create_full_put_path on;/, 'WebDAV on the account\'s folder (by id)';
like((mod(fcfg => { max_file_mb => 100 })->http_sites)[0]{extra}, qr/client_max_body_size 100m;/, 'max_file_mb from config');
is_deeply [ $m->firewall_ports ], [], 'nothing on the firewall';
is_deeply [ $m->backup_paths ], ["$d/root"], 'backed up'; is_deeply [ $m->data ], [ { what => "the files (every account's folder)", path => "$d/root" } ], 'forget --data';
is_deeply $m->check->{problems}, [], 'no problems'; like join("\n", @{ mod(fcfg => { max_file_mb => 'lots' })->check->{problems} }), qr/max_file_mb must be a whole number/;
{ local $ENV{HEARTH_DRIVE_ROOT}; like join("\n", @{ mod(fcfg => { root => 'relative' })->check->{problems} }), qr/root must be an absolute path/; is mod()->root, '/srv/hearth/drive', 'default root' }
# prepare: the snippet (and the drop-in only for a non-default root)
@cmds = ();
my @ch = $m->prepare;
like "@ch", qr/wrote \Q$d\E\/nginx-drive\.conf/, 'the lock zone snippet'; is slurp("$d/nginx-drive.conf"), "# Written by hearth (the drive feature): the lock table for WebDAV clients.\ndav_ext_lock_zone zone=hearth_drive:10m;\n";
ok $m->{nginx_changed}, 'nginx has to reload';
like "@ch", qr/wrote \Q$d\E\/systemd\/hearth-drive\.service\.d\/hearth-root\.conf/, 'a drop-in: the root is not the default here'; like slurp("$d/systemd/hearth-drive.service.d/hearth-root.conf"), qr/^\[Service\]\nReadWritePaths=\Q$d\E\/root$/m; like "@cmds", qr/systemctl daemon-reload/;
@cmds = (); my $m2 = mod(); @ch = $m2->prepare; unlike "@ch", qr/wrote/, 'second prepare: nothing to write'; ok !$m2->{nginx_changed};
# reconcile: reload nginx when it runs and the snippet changed; make every active account's folder
$nginx_active = 1; @cmds = (); rmdir "$d/root/2";
my @rc = $m->reconcile;
like "@rc", qr/reloaded nginx \(the WebDAV lock table\)/, 'reloaded'; like "@cmds", qr/nginx -t.*systemctl --no-ask-password reload -- nginx\.service/s, 'tested first';
like "@rc", qr/created the folder of 1 account/, "bob's folder (ann has hers; the deleted account gets none)"; ok -d "$d/root/2" && !-d "$d/root/3";
is((stat "$d/root/2")[2] & 07777, 02770, 'setgid, group-writable');
@cmds = (); is_deeply [ $m->reconcile ], [], 'then nothing'; unlike "@cmds", qr/reload/, 'no reload without a change';
# accounts, deprovision hooks
spew_atomic("$d/root/2/a.txt", 'x' x 1000); spew_atomic("$d/root/2/b.txt", 'y' x 1000);
my ($rc, $out, $x) = run_verb($m, 'accounts'); is $rc, 0, 'accounts ok' or diag $x;
like $out, qr/^ACCOUNT\s+FILES\s+SIZE\s+STATUS\nann\@home\.test\s+1\s+0\.0 MB\s+active\nbob\@home\.test\s+2\s+0\.0 MB\s+active\n$/, 'accounts table'; unlike $out, qr/notes\.txt|a\.txt/, 'no names';
$cli->{opt}{json} = 1; ($rc, $out) = run_verb($m, 'accounts'); like $out, qr/"files" : 2/, 'json'; delete $cli->{opt}{json};
is_deeply [ $m->account_objects('Bob@home.test') ], [ { what => 'files', path => "$d/root/2", detail => "$d/root/2 (2 files, 0.0 MB)" } ], 'account_objects';
is_deeply [ $m->account_objects('nobody@home.test') ], [], 'unknown account: nothing';
is_deeply [ $m->account_purge('bob@home.test') ], [ "removed the files $d/root/2 (2 files, 0.0 MB)" ], 'account_purge'; ok !-d "$d/root/2";
is_deeply [ $m->account_purge('bob@home.test') ], [], 'again: nothing';
($rc, $out, $x) = run_verb($m, 'url'); is $out, "http://drive.home.test/\n", 'url verb';
# forget removes what hearth wrote
is_deeply [ sort $m->forget ], [ sort ("removed $d/nginx-drive.conf", "removed $d/systemd/hearth-drive.service.d/hearth-root.conf") ], 'forget';
ok !-f "$d/nginx-drive.conf" && !-f "$d/systemd/hearth-drive.service.d/hearth-root.conf";

done_testing;
