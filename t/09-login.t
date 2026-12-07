# The login service (Hearth::Login::App under Test::Mojo with a fake store) and
# its CLI module (prepare: group/user/permissions; reconcile: restart an old
# daemon; http_sites).
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic);
use Hearth::Identity::Password;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
require Hearth::Login::App;
require Hearth::Login;

{
    package FakeStore;
    sub new { my $h = Hearth::Identity::Password::hash('open sesame');
              bless { accounts => { 1 => { account_id => 1, email => 'ann@home.test', display_name => 'Ann', status => 'active', roles => 'admin,user', hash => $h },
                                    2 => { account_id => 2, email => 'off@home.test', display_name => 'Off', status => 'disabled', roles => '', hash => $h } },
                      sessions => {}, audit => [] }, shift }
    sub find ($self, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $self->{accounts} }; return $a }
    sub password_hash ($self, $id) { return $self->{accounts}{$id}{hash} }
    sub create_session ($self, %s) { $self->{sessions}{ $s{session_id} } = { %s, expires_at => '2027-01-01 00:00:00+00', created_at => 'now', last_seen_at => 'now' }; push @{ $self->{audit} }, "login.ok:$s{account_id}"; 1 }
    sub session ($self, $id) { my $s = $self->{sessions}{$id} or return undef; my $a = $self->{accounts}{ $s->{account_id} }; return undef unless $a->{status} eq 'active';
                               return { %$s, email => $a->{email}, display_name => $a->{display_name}, status => $a->{status}, roles => $a->{roles} } }
    sub touch_session ($self, $id) { $self->{touched}{$id}++; 1 }
    sub delete_session ($self, $id) { return 0 unless delete $self->{sessions}{$id}; push @{ $self->{audit} }, 'logout'; 1 }
    sub login_failed ($self, $email, $client) { push @{ $self->{audit} }, "login.failed:$email"; 1 }
    sub count_sessions ($self) { return scalar keys %{ $self->{sessions} } }
}

my $store = FakeStore->new;
my $t = Test::Mojo->new('Hearth::Login::App');
$t->app->hearth({ base_domain => 'home.test', features => { login => { session_days => 7 } } });
$t->app->store($store);
$t->ua->max_redirects(0);

$t->get_ok('/healthz')->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/hearthd' => $Hearth::VERSION)->json_is('/db' => 'ok');
$t->get_ok('/')->status_is(302)->header_is(Location => '/login');
$t->get_ok('/login')->status_is(200)->text_like('h1' => qr/Sign in to home\.test/)->element_exists('input[name=email]')->element_exists('input[name=password]');
$t->get_ok('/whoami')->status_is(401)->json_is('/error' => 'not signed in');

$t->post_ok('/login' => form => { email => 'ann@home.test', password => 'wrong' })->status_is(401)->text_like('.error' => qr/do not match/);
is $store->{audit}[-1], 'login.failed:ann@home.test', 'failed login audited';
$t->post_ok('/login' => form => { email => 'off@home.test', password => 'open sesame' })->status_is(401);
is $store->{audit}[-1], 'login.failed:off@home.test', 'disabled account cannot sign in';
$t->post_ok('/login' => form => { email => 'nobody@home.test', password => 'open sesame' })->status_is(401);
$t->post_ok('/login' => form => { email => 'garbage', password => 'x' })->status_is(401);

$t->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame', next => '/apps/wiki' })->status_is(302)->header_is(Location => '/apps/wiki');
my $cookie = $t->tx->res->cookie('hearth_session');
ok $cookie, 'session cookie set';
like $cookie->value, qr/^[A-Za-z0-9]{48}$/, 'random session id';
ok $cookie->httponly, 'HttpOnly'; is $cookie->samesite, 'Lax', 'SameSite=Lax'; ok !$cookie->secure, 'not Secure over plain http (yet)';
ok !$cookie->domain, 'no Domain attribute when the request host is not under base_domain';
is $store->{sessions}{ $cookie->value }{days}, 7, 'session_days from config';
is $store->{sessions}{ $cookie->value }{account_id}, 1, 'session for ann';
my $sid = $cookie->value;

$t->get_ok('/whoami')->status_is(200)->json_is('/email' => 'ann@home.test')->json_is('/roles' => [qw(admin user)])->json_is('/account_id' => 1);
$t->header_is('X-Hearth-Email' => 'ann@home.test')->header_is('X-Hearth-Account' => 1)->header_is('X-Hearth-Roles' => 'admin,user');   # for nginx auth_request
ok $store->{touched}{$sid}, 'session touched';
$t->get_ok('/')->status_is(200)->text_like('h1' => qr/Signed in/)->content_like(qr/ann\@home\.test/);
# bearer token, no cookie
my $t2 = Test::Mojo->new('Hearth::Login::App'); $t2->app->hearth($t->app->hearth); $t2->app->store($store); $t2->ua->max_redirects(0);
$t2->get_ok('/whoami' => { Authorization => "Bearer $sid" })->status_is(200)->json_is('/email' => 'ann@home.test');
$t2->get_ok('/whoami' => { Authorization => 'Bearer nope' })->status_is(401);
# next: only home
for my $case ([ 'https://evil.test/x' => '/' ], [ '//evil.test' => '/' ], [ 'http://wiki.home.test/page' => 'http://wiki.home.test/page' ], [ '' => '/' ]) {
    my $t3 = Test::Mojo->new('Hearth::Login::App'); $t3->app->hearth($t->app->hearth); $t3->app->store($store); $t3->ua->max_redirects(0);
    $t3->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame', next => $case->[0] })->status_is(302)->header_is(Location => $case->[1]);
}
# cookie domain when the request is for a host under base_domain
my $t4 = Test::Mojo->new('Hearth::Login::App'); $t4->app->hearth($t->app->hearth); $t4->app->store($store); $t4->ua->max_redirects(0);
$t4->post_ok('/login' => { Host => 'login.home.test', 'X-Forwarded-Proto' => 'https' } => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(302);
my $c4 = $t4->tx->res->cookie('hearth_session');
is $c4->domain, 'home.test', 'cookie shared across base_domain'; ok $c4->secure, 'Secure behind TLS';
# logout
$t->post_ok('/logout')->status_is(302)->header_is(Location => '/login');
ok !exists $store->{sessions}{$sid}, 'session deleted'; is $store->{audit}[-1], 'logout', 'logout audited';
my $gone = $t->tx->res->cookie('hearth_session'); ok $gone && $gone->value eq '' && $gone->expires <= time, 'cookie cleared';
$t->get_ok('/whoami')->status_is(401);
# healthz when the database is down
{ no warnings 'redefine'; local *FakeStore::count_sessions = sub { die "down\n" }; $t->get_ok('/healthz')->status_is(503)->json_is('/db' => 'error') }

# ---- the CLI-side module
my $d = tempdir(CLEANUP => 1);
mkdir "$d/secrets"; chmod 0700, "$d/secrets"; spew_atomic("$d/secrets/db.password", "pw\n", 0600);
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets";
my (@cmds, %health);
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; push @cmds, join ' ', @cmd; return (0, '', '') };
my $http = sub ($url) { return $health{res} // { success => 0, status => 599, reason => 'Internal Exception', content => 'Connection refused' } };
require Hearth::Config;
spew_atomic("$d/hearth.conf", "base_domain: home.test\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
my $mod = Hearth::Login->new(cli => $cli, name => 'login', config => $cfg, fcfg => { enabled => 1 }, runner => $runner, http => $http);
$mod->{wait_tries} = 2;   # tests must not wait 10 s for a daemon that is not there
is_deeply [ $mod->http_sites ], [ { name => 'login', host => 'login', proxy => 'http://127.0.0.1:8081' } ], 'brings the login site';
is $mod->status_text, 'not answering', 'status text when down';
like join("\n", @{ $mod->check->{notes} }), qr/needs the database/, 'note without a database';
SKIP: {
    skip 'the hearth group exists on this machine', 3 if getgrnam('hearth');
    my @ch = $mod->prepare;
    like "@ch", qr/created group hearth/, 'prepare creates the group'; like "@ch", qr/created user hearth-login/, 'and the user';
    like "@cmds", qr/groupadd --system hearth.*useradd --system --gid hearth .* hearth-login/, 'via groupadd/useradd';
}
$health{res} = { success => 1, status => 200, reason => 'OK', content => '{"ok":true,"hearthd":"0.0.1","db":"ok"}' };
@cmds = ();
like join(' ', $mod->reconcile), qr/restarted hearth-login \(ran 0\.0\.1, now \Q$Hearth::VERSION\E\)/, 'an old daemon is restarted (and answers again)';
like "@cmds", qr/systemctl --no-ask-password restart -- hearth-login\.service/, 'restart command';
$health{res}{content} = qq({"ok":true,"hearthd":"$Hearth::VERSION","db":"ok"});
is_deeply [ $mod->reconcile ], [], 'current daemon left alone';
is $mod->status_text, 'answering on 127.0.0.1:8081', 'status text when up';

done_testing;
