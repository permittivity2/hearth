# The web module: sites from config and base_domain, rendering, reconcile into
# a temp nginx tree with a fake nginx -t / systemctl, rollback on a rejected
# config, stale-site removal, the stock default site, modules bringing sites.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Web;
use POSIX ();

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state nginx nginx/sites-available nginx/sites-enabled www);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/web.yml", slurp("$root/features/web.yml"));
spew_atomic("$d/features/shop.yml", "name: shop\nsummary: s\nmodule: Hearth::Module::Shop\n");
spew_atomic("$d/nginx/sites-available/default", "server { listen 80 default_server; }\n");
symlink "$d/nginx/sites-available/default", "$d/nginx/sites-enabled/default";
spew_atomic("$d/nginx/sites-available/mine.conf", "server { listen 8080; }\n");   # the user's own file: never touched
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_NGINX_DIR} = "$d/nginx"; $ENV{HEARTH_WWW_DIR} = "$d/www"; $ENV{HEARTH_LANDING_DIR} = "$d/landing"; $ENV{HEARTH_THEME_DIR} = "$d/theme"; $ENV{HEARTH_THEME_ETC} = "$d/theme-etc";

{
    package Hearth::Module::Shop;
    use parent 'Hearth::Module';
    sub http_sites ($self) { return ({ name => 'shop', host => 'shop', proxy => 'http://127.0.0.1:4000' }) }
}
$INC{'Hearth/Module/Shop.pm'} = 1;

my (@cmds, $nginx_rc, $active, $web_http);
($nginx_rc, $active) = (0, 1);
my $on_reload;                                 # the settle test: what the fake nginx does when told to reload
my $ss_holder = '';                            # what the fake ss says holds a port
my $restart_rc = 0;                            # what the fake systemctl restart answers
my $runner = sub (@cmd) {
    pop @cmd if ref $cmd[-1];
    push @cmds, join ' ', @cmd;
    $on_reload->() if $on_reload && "@cmd" =~ /reload/;
    return (0, $ss_holder ? "$ss_holder\n" : '', '') if $cmd[0] eq 'ss';
    return ($restart_rc, '', $restart_rc ? 'Job for nginx.service failed.' : '') if "@cmd" =~ /restart -- nginx/;
    return ($nginx_rc, '', $nginx_rc ? 'nginx: [emerg] unexpected "}" in /etc/nginx/sites-enabled/hearth-bad.conf:3' : 'nginx: configuration file /etc/nginx/nginx.conf test is successful') if "@cmd" eq 'nginx -t';
    return ($active ? 0 : 3, $active ? "active\n" : "inactive\n", '') if "@cmd" =~ /is-active/;
    return (0, '', '');
};
require Hearth::CLI;
{
    no warnings 'redefine';
    my $orig = \&Hearth::CLI::module;
    *Hearth::CLI::module = sub ($self, $name) { my $m = $orig->($self, $name); $m->{runner} = $runner if $m->isa('Hearth::Web'); $m };
}
sub cli ($cfg) { my $c = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI'; $c }
sub web (%fcfg) { my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf"); return Hearth::Web->new(cli => cli($cfg), name => 'web', config => $cfg, fcfg => { enabled => 1, %fcfg }, runner => $runner, http => sub ($host) { $web_http // { success => 1, status => 200, reason => 'OK' } }) }

# ---- the site set
my ($sites, $problems) = web()->sites;
is_deeply $problems, [], 'no problems by default';
is scalar @$sites, 1, 'landing only';
is_deeply $sites->[0]{hosts}, [ 'home.test', 'www.home.test' ], 'landing hosts from base_domain';
ok $sites->[0]{default}, 'landing is the default server';
($sites, $problems) = web(landing => 0)->sites;
is scalar @$sites, 0, 'landing can be turned off';
($sites, $problems) = web(default_server => 0)->sites;
ok !$sites->[0]{default}, 'default_server can be turned off';
($sites, $problems) = web(sites => { wiki => { host => 'wiki', root => '/srv/wiki' }, app => { host => 'app.example.net', proxy => 'http://127.0.0.1:3000' }, bare => { root => '/srv/bare' } })->sites;
is_deeply $problems, [], 'valid sites';
is_deeply [ map { $_->{name} } @$sites ], [qw(landing app bare wiki)], 'sorted after the landing';
is_deeply [ map { @{ $_->{hosts} } } @$sites[1 .. 3] ], [ 'app.example.net', 'bare.home.test', 'wiki.home.test' ], 'bare words become names under base_domain; dotted names stay';
($sites, $problems) = web(sites => { 'Bad Name' => {}, landing => { root => '/x' }, nothing => { host => 'n' }, both => { root => '/a', proxy => 'http://x:1' }, rel => { root => 'srv' }, badproxy => { proxy => 'ftp://x' }, extra => { root => '/a', colour => 'red' }, dup => { host => 'www', root => '/w' } })->sites;
like "@$problems", qr/'Bad Name' must be lower-case/, 'bad name';
like "@$problems", qr/'landing' is hearth's own/, 'landing reserved';
like "@$problems", qr/site nothing needs root/, 'root or proxy required';
like "@$problems", qr/site both: root, proxy and redirect are alternatives/, 'not both';
like "@$problems", qr/site rel: root must be an absolute path/, 'absolute root';
like "@$problems", qr/site badproxy: proxy must be a URL/, 'proxy url';
like "@$problems", qr/site extra: unknown key 'colour'/, 'unknown key';
like "@$problems", qr/host www\.home\.test is claimed by both landing and dup/, 'host clash';

# ---- rendering
my $w = web(sites => { wiki => { root => '/srv/wiki' }, app => { proxy => 'http://127.0.0.1:3000' } });
($sites) = $w->sites;
my %by = map { $_->{name} => $_ } @$sites;
my $t = $w->render($by{landing});
like $t, qr/^# Managed by hearth \(web feature\)/m, 'managed header (no version: an upgrade must not rewrite every site)';
like $t, qr/listen 80 default_server;\n\s+listen \[::\]:80 default_server;\n\s+server_name home\.test www\.home\.test;/, 'landing server block';
like $t, qr{root \Q$d\E/landing;}, 'landing root: the built directory (the stock page, nothing of the admin\'s yet)';
$t = $w->render($by{app});
like $t, qr/listen 80;\n\s+listen \[::\]:80;\n\s+server_name app\.home\.test;/, 'proxy site has no default_server';
like $t, qr/proxy_pass http:\/\/127\.0\.0\.1:3000;/, 'proxy_pass'; like $t, qr/proxy_set_header X-Forwarded-Proto \$scheme;/, 'forwarded headers';
$t = $w->render($by{wiki});
like $t, qr/root \/srv\/wiki;\n\s+index index\.html index\.htm;\n\s+location \/ \{\n\s+try_files \$uri \$uri\/ =404;/, 'static site';
# behind the login: auth_request against the login service, strangers sent to sign in
{
    my $wa = web(sites => { docs => { root => '/srv/docs', auth => 1 }, app => { proxy => 'http://127.0.0.1:3000', auth => 'yes' } });
    my ($sa, $pa) = $wa->sites;
    like "@$pa", qr/site docs: auth needs the login feature/, 'auth without the login feature is a problem';
    spew_atomic("$d/config.d/login.yml", "features:\n  login:\n    enabled: true\n    listen: http://127.0.0.1:8099\n");
    ($sa, $pa) = web(sites => { docs => { root => '/srv/docs', auth => 1 }, app => { proxy => 'http://127.0.0.1:3000', auth => 'yes' } })->sites;
    is_deeply $pa, [], 'fine once login is enabled' or diag explain $pa;
    my %bya = map { $_->{name} => $_ } @$sa;
    my $ta = $wa->render($bya{docs});
    like $ta, qr/location = \/_hearth\/auth \{\n\s+internal;\n\s+proxy_pass http:\/\/127\.0\.0\.1:8099\/whoami;/, 'auth subrequest goes to the login service where it listens';
    like $ta, qr/location \@hearth_signin \{\n\s+if \(\$request_uri ~ \^\/api\/\) \{ return 401; \}\n\s+return 302 http:\/\/login\.home\.test\/login\?next=\$scheme:\/\/\$host\$request_uri;/, 'strangers are sent to sign in and come back; an API call gets a 401';
    like $ta, qr/location \/ \{\n\s+auth_request \/_hearth\/auth;\n.*?error_page 401 = \@hearth_signin;\n\s+try_files/s, 'static site protected';
    # auth: basic -- email + password the HTTP way (a phone), 401 with the realm instead of a redirect
    my ($sb, $pb) = web(sites => { dav => { proxy => 'http://127.0.0.1:5232', auth => 'basic' }, bad => { root => '/srv/x', auth => 'maybe' } })->sites;
    like "@$pb", qr/site bad: auth must be true, false or basic \(got 'maybe'\)/, 'an unknown auth value is a problem';
    my %byb = map { $_->{name} => $_ } @$sb;
    is $byb{dav}{auth}, 'basic', 'auth basic kept as such';
    my $tb = $wa->render({ %{ $byb{dav} }, login_listen => 'http://127.0.0.1:8099', login_url => 'http://login.home.test/login', extra => "    location = /.well-known/caldav { return 301 /; }" });
    like $tb, qr/location = \/_hearth\/auth \{\n\s+internal;\n\s+proxy_pass http:\/\/127\.0\.0\.1:8099\/auth;/, 'the subrequest goes to the login service\'s /auth';
    # app passwords (identity 031): the auth location says which service a password is for -- a module's service word, else
    # an empty one (nginx then sends none, so a client cannot claim one)
    like $tb, qr/proxy_set_header X-Hearth-Service "";/, 'a basic site of no service: the header dropped';
    like $wa->render({ %{ $byb{dav} }, service => 'calendar', login_listen => 'http://127.0.0.1:8099', login_url => 'http://login.home.test/login' }), qr/proxy_set_header X-Hearth-Service "calendar";/, 'calendar.<bd> names its service';
    unlike $tb, qr/error_page 401|hearth_signin/, 'a stranger gets the 401 straight from auth_request (with the login service\'s WWW-Authenticate), no redirect to the login page';
    like $tb, qr/auth_request_set \$hearth_roles \$upstream_http_x_hearth_roles;\n\s+proxy_pass http:\/\/127\.0\.0\.1:5232;/, 'and the request goes through once it passes';
    like $tb, qr/proxy_set_header X-Remote-User \$hearth_email;/, 'the app gets X-Remote-User';
    like $tb, qr/\n    \}\n    location = \/\.well-known\/caldav \{ return 301 \/; \}\n/, 'the module\'s extra lines sit in the server block';
    my $tp = $wa->render($bya{app});
    like $tp, qr/auth_request \/_hearth\/auth;.*?proxy_pass http:\/\/127\.0\.0\.1:3000;\n\s+proxy_set_header X-Hearth-Account \$hearth_account;\n\s+proxy_set_header X-Hearth-Email \$hearth_email;\n\s+proxy_set_header X-Hearth-Roles \$hearth_roles;\n\s+proxy_set_header X-Remote-User \$hearth_email;/s, 'proxied app learns who it is from X-Hearth-* headers (and X-Remote-User)';
    unlike $w->render($by{wiki}), qr/auth_request/, 'a plain site has none of it';
    # a module's WebSocket path (the chat's /api/live): its own location with the login check, the upgrade, no buffering
    my $tw = $wa->render({ %{ $bya{app} }, websocket => ['/api/live'] });
    like $tw, qr{location = /api/live \{\n\s+auth_request /_hearth/auth;.*?proxy_pass http://127\.0\.0\.1:3000;.*?proxy_http_version 1\.1;.*?proxy_set_header Upgrade \$http_upgrade;\n\s+proxy_set_header Connection \$http_connection;\n\s+proxy_buffering off;\n\s+proxy_read_timeout 120s;}s, 'a WebSocket path: the login check, the upgrade, no buffering, a read timeout past the heartbeat';
    unlike $tp, qr/Upgrade/, 'a site without one: no upgrade lines';
    # a daemon that sets the safety headers itself (daemon_headers: the chat): nginx adds none of its own to the daemon's
    # answers and says the daemon's on its own (the sign-in redirect, the 429, a 502, the theme's files)
    {
        my $dh = { 'Content-Security-Policy' => "default-src 'none'; frame-ancestors 'none'", 'Referrer-Policy' => 'no-referrer', 'X-Content-Type-Options' => 'nosniff' };
        my $td = $wa->render({ %{ $bya{app} }, websocket => ['/api/live'], daemon_headers => $dh, tls => { crt => '/c', key => '/k' }, https_redirect => 1,
                               limit => { zone => 'app', rate => '5r/s', burst => 10 } });
        unlike $td, qr/X-Frame-Options|strict-origin-when-cross-origin/, 'none of nginx\'s own safety headers';
        my ($server) = $td =~ /(server \{\n(?:(?!server \{).)*?listen \S*443.*)\z/s;
        ok $server, 'the TLS server block' or diag $td;
        my ($loc) = ($server // '') =~ /(    location \/ \{\n.*?\n    \})\n/s;
        unlike $loc // 'x add_header', qr/add_header/, 'location / (the daemon\'s answers) adds no header';
        is_deeply [ ($server // '') =~ /^    add_header (\S+)/mg ], ['Strict-Transport-Security'], 'the server block adds HSTS alone (the daemon does not set it)';
        for my $named (qw(hearth_signin hearth_too_many hearth_unavailable)) {
            my ($b) = $td =~ /location \@$named \{\n(.*?)\n    \}/s;
            ok $b, "\@$named is there" or next;
            is_deeply [ sort $b =~ /add_header (\S+)/g ], [ sort keys(%$dh), 'Strict-Transport-Security' ], "\@$named answers with the daemon's headers, once each";
        }
        like $td, qr/add_header Content-Security-Policy "default-src 'none'; frame-ancestors 'none'" always;/, 'the policy as the daemon says it';
        like $td, qr/location \^~ \/_theme\/ \{[^}]*add_header Referrer-Policy "no-referrer" always;/s, 'the theme\'s files too';
        like $loc // '', qr/error_page 502 504 = \@hearth_unavailable;/, 'the daemon away: nginx\'s 502 with the same headers';
        like $td, qr!location = /api/live \{[^}]*error_page 502 504 = \@hearth_unavailable;!s, 'on the WebSocket path too';
        unlike $wa->render($bya{app}), qr/hearth_unavailable/, 'a site without it: as before';
        like $wa->render($bya{app}), qr/add_header X-Frame-Options SAMEORIGIN always;/, 'with nginx\'s own safety headers';
    }
    unlink "$d/config.d/login.yml";
}
# the login feature itself (its real module) brings two sites on the one daemon: login.<bd> and account.<bd>, where
# / is the account page; both names go on the certificate (tls_names is what the certificates feature asks)
{
    spew_atomic("$d/features/login.yml", slurp("$root/features/login.yml"));
    spew_atomic("$d/config.d/login.yml", "features:\n  login:\n    enabled: true\n    listen: http://127.0.0.1:8099\n");
    my $wl = web();
    my ($sl, $pl) = $wl->sites;
    is_deeply $pl, [], 'no problems with the login feature on' or diag explain $pl;
    my %byl = map { $_->{name} => $_ } @$sl;
    require Hearth::Login;
    is_deeply $byl{account}, { name => 'account', hosts => ['account.home.test'], kind => 'proxy', proxy => 'http://127.0.0.1:8099', default => 0, source => 'login', auth => 0, extra => "    location = / { return 302 /account; }\n", limit => Hearth::Login::ACCOUNT_LIMIT() }, 'the account site: the login daemon under its own name, the phone app\'s connect page and QR limited';
    is $byl{login}{hosts}[0], 'login.home.test', 'next to the login site';
    my %tls = map { $_ => 1 } $wl->tls_names; ok $tls{'account.home.test'} && $tls{'login.home.test'} && $tls{'home.test'}, 'account.<base_domain> is on the certificate (tls_names: what the certificates feature asks)' or diag join ' ', sort keys %tls;
    my $tl = $wl->render($byl{account});
    like $tl, qr/server_name account\.home\.test;.*?location \/ \{\n\s+proxy_pass http:\/\/127\.0\.0\.1:8099;.*?\n    \}\n    location = \/ \{ return 302 \/account; \}\n/s, '/ on account.<base_domain> is the account page, the rest the daemon' or diag $tl;
    unlike $tl, qr/auth_request/, 'the daemon does its own sign-in check';
    like $tl, qr/location = \/app\/qr \{\n\s+limit_req zone=hearth_api_login burst=10 nodelay;\n\s+proxy_pass http:\/\/127\.0\.0\.1:8099;/, 'the QR path has its own location with the sign-in zone\'s limit' or diag $tl;
    unlink "$d/config.d/login.yml", "$d/features/login.yml";
}

# ---- reconcile into the temp tree
@cmds = ();
my @ch = $w->reconcile;
like "@ch", qr/built the landing page \(the stock page\) in \Q$d\E\/landing/, 'landing page built';
ok -f "$d/landing/index.html", 'index.html exists'; like slurp("$d/landing/index.html"), qr/<h1>home\.test<\/h1>/, 'landing names the base_domain';
like slurp("$d/landing/index.html"), qr{put your own files \(index\.html, css, images, \.\.\.\) in <code>\Q$d\E/theme-etc/landing/</code>}, 'and says where the admin\'s page goes';
ok !-e "$d/www/landing", 'nothing is written to the old place any more';
like "@ch", qr/wrote site landing \(home\.test, www\.home\.test\)/, 'landing site written';
like "@ch", qr/wrote site app \(app\.home\.test\)/, 'app written'; like "@ch", qr/wrote site wiki/, 'wiki written';
like "@ch", qr/disabled nginx's stock default site/, 'stock default removed';
ok !-e "$d/nginx/sites-enabled/default", 'default link gone'; ok -f "$d/nginx/sites-available/default", 'default file kept';
ok -f "$d/nginx/sites-available/mine.conf", 'the user\'s own file untouched';
for (qw(landing app wiki)) { ok -f "$d/nginx/sites-available/hearth-$_.conf", "hearth-$_.conf written"; is readlink("$d/nginx/sites-enabled/hearth-$_.conf"), "$d/nginx/sites-available/hearth-$_.conf", "hearth-$_.conf enabled" }
like "@ch", qr/reloaded nginx/, 'reloaded';
# the reload settles: a fake /proc with nginx's workers, and a fake reload that swaps them (or not)
mkdir "$d/proc";
my $spawn = sub ($pid) { mkdir "$d/proc/$pid"; spew_atomic("$d/proc/$pid/cmdline", "nginx: worker process\0") };
my $gone  = sub ($pid) { unlink "$d/proc/$pid/cmdline"; rmdir "$d/proc/$pid" };
$spawn->(4242);
{
    local $ENV{HEARTH_PROC} = "$d/proc";
    my @saved = @cmds;                         # the settle test adds commands; the assertion below counts the first run's
    my $w5 = web(sites => { app => { proxy => 'http://127.0.0.1:3000' }, wiki => { root => '/srv/wiki' }, late => { root => '/srv/late' } }); $w5->{reload_wait} = 1; $w5->{nginx_error_log} = "$d/no-such-error.log";   # not the box's own: a CI runner has an nginx error log of its own
    is_deeply [ $w5->_workers ], [4242], 'worker found in /proc';
    my $t0 = time;
    my @c5 = $w5->reconcile;
    like "@c5", qr/reloaded nginx \(its workers have not swapped yet after two reloads: the new sites answer once they have; nginx said: nothing \(no readable error log\)\)/, 'no new worker within the wait, twice: says so';
    cmp_ok time - $t0, '>=', 2, 'it did wait, twice';
    is scalar(grep { /reload -- nginx/ } @cmds[ @saved .. $#cmds ]), 2, 'the reload was asked twice';
    # an [emerg] from before this reload is history, not this reload's word
    spew_atomic("$d/nginx-error.log", "2026/12/13 03:22:46 [notice] 1#1: signal process started\n2026/12/13 03:22:46 [emerg] 1#1: bind() to 0.0.0.0:443 failed (98: Address already in use)\n");
    my $w5b = web(sites => { app => { proxy => 'http://127.0.0.1:3000' }, wiki => { root => '/srv/wiki' } }); $w5b->{reload_wait} = 1; $w5b->{nginx_error_log} = "$d/nginx-error.log";
    like "@{[ $w5b->reconcile ]}", qr/nginx said: nothing \(no emerg line in the error log since the reload\)\)/, 'an old emerg line is not blamed on this reload';
    # this reload's: nginx tried a busy port five times and gave up -- the master kept its old configuration
    my $now = POSIX::strftime('%Y/%m/%d %H:%M:%S', localtime);
    spew_atomic("$d/nginx-error.log", join '', ("$now [emerg] 12250#12250: bind() to 0.0.0.0:443 failed (98: Address already in use)\n") x 5, "$now [emerg] 12250#12250: still could not bind()\n");
    $ss_holder = 'LISTEN 0 4096 127.0.0.2:443 0.0.0.0:* users:(("outbound-proxy",pid=1881,fd=4))';
    my $before = slurp("$d/nginx/sites-available/hearth-wiki.conf");
    my $w5d = web(sites => { app => { proxy => 'http://127.0.0.1:3000' }, wiki => { root => '/srv/wiki', autoindex => 1 } }); $w5d->{reload_wait} = 1; $w5d->{nginx_error_log} = "$d/nginx-error.log";
    my @n0 = @cmds; my $t1 = time;
    eval { $w5d->reconcile };
    like $@, qr/^nginx refused the new configuration and still serves the previous one: 12250#12250: bind\(\) to 0\.0\.0\.0:443 failed \(98: Address already in use\); held by: LISTEN 0 4096 127\.0\.0\.2:443 0\.0\.0\.0:\* users:\(\("outbound-proxy",pid=1881,fd=4\)\) -- free the port, or name the addresses the sites answer on \(features\.web\.listen, docs\/web\.md\); the previous files were put back$/,
        'a port nginx could not open fails the apply, names the bind() line (not "still could not bind()") and the holder';
    is slurp("$d/nginx/sites-available/hearth-wiki.conf"), $before, '... and the files nginx still serves are put back, so the next apply tries again';
    is scalar(grep { /reload -- nginx/ } @cmds[ @n0 .. $#cmds ]), 1, '... after one reload: a second cannot open the port either';
    cmp_ok time - $t1, '<', 4, '... without waiting out a second wait';
    { my $wt = web(sites => { app => { proxy => 'http://127.0.0.1:3000' }, wiki => { root => '/srv/wiki' } }); $wt->{reload_wait} = 1; $wt->{nginx_error_log} = "$d/nginx-error.log";
      eval { $wt->tls_changed }; like $@, qr/^nginx refused the new configuration .*outbound-proxy/, 'a certificate renewal\'s reload says the same'; }
    # held by nginx alone: its own old wildcard listener in the way of named addresses (or the other way round) -- restarted
    $ss_holder = 'LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=512,fd=25))';
    $now = POSIX::strftime('%Y/%m/%d %H:%M:%S', localtime);
    spew_atomic("$d/nginx-error.log", "$now [emerg] 512#512: bind() to 10.20.3.51:80 failed (98: Address already in use)\n$now [emerg] 512#512: still could not bind()\n");
    my $wr = web(sites => { app => { proxy => 'http://127.0.0.1:3000' }, wiki => { root => '/srv/wiki' } }, listen => [ '127.0.0.1', '10.20.3.51' ]); $wr->{reload_wait} = 1; $wr->{nginx_error_log} = "$d/nginx-error.log";
    @n0 = @cmds;
    my @cr = $wr->reconcile;
    like "@cr", qr/restarted nginx \(a reload could not open 80: 512#512: bind\(\) to 10\.20\.3\.51:80 failed \(98: Address already in use\), held by its own old listener; a reload cannot move a listener between addresses\)/, 'nginx in its own way: restarted, and said';
    is scalar(grep { /restart -- nginx/ } @cmds[ @n0 .. $#cmds ]), 1, '... one restart';
    $restart_rc = 1;
    my $wr2 = web(sites => { app => { proxy => 'http://127.0.0.1:3000' } }, listen => [ '127.0.0.1' ]); $wr2->{reload_wait} = 1; $wr2->{nginx_error_log} = "$d/nginx-error.log";
    eval { $wr2->reconcile }; like $@, qr/^nginx did not start again after a restart: Job for nginx\.service failed\.; nginx said: nothing \(no emerg line in the error log since the reload\); the previous files were put back$/, 'a restart that fails: said (the restart logged nothing new: the reload\'s lines are not its), files put back';
    $restart_rc = 0; $ss_holder = '';
    unlink "$d/nginx-error.log";
    $ss_holder = '';
    # inside an apply that reconciles web later, a certificate change does not reload on its own: web's turn does, once
    { my $w9 = web(sites => { app => { proxy => 'http://127.0.0.1:3000' }, wiki => { root => '/srv/wiki' } }); $w9->{reconcile_ahead} = 1;
      my @before = @cmds;
      like "@{[ $w9->tls_changed ]}", qr/^the certificate changed: nginx reloads when the web feature is applied$/, 'deferred: says so';
      is scalar(grep { /reload -- nginx/ } @cmds[ @before .. $#cmds ]), 0, 'no reload yet';
      @before = @cmds;
      my @c9 = $w9->reconcile;
      like "@c9", qr/reloaded nginx/, 'web\'s own turn reloads'; cmp_ok scalar(grep { /reload -- nginx/ } @cmds[ @before .. $#cmds ]), '>=', 1, 'then (the fake spawns no worker, so the retry may ask again)';
      ok !$w9->{reload_pending} && !$w9->{reconcile_ahead}, 'and forgets both flags';
      @before = @cmds; is_deeply [ $w9->reconcile ], [], 'nothing pending: no reload';
      my $w10 = web(sites => { app => { proxy => 'http://127.0.0.1:3000' }, wiki => { root => '/srv/wiki' } });
      like "@{[ $w10->tls_changed ]}", qr/reloaded nginx/, 'outside an apply (hearth cert renew): reloads at once'; }
    my $asked = 0; $on_reload = sub { $spawn->(4343) if ++$asked == 2 };   # the first SIGHUP is lost, the second spawns
    my $w5c = web(sites => { app => { proxy => 'http://127.0.0.1:3000' }, wiki => { root => '/srv/wiki' }, late => { root => '/srv/late' } }); $w5c->{reload_wait} = 1;
    like "@{[ $w5c->reconcile ]}", qr/reloaded nginx \(asked twice; old workers still finishing requests\)/, 'a lost first reload: the second one counts';
    $gone->(4343); $asked = 0;
    $on_reload = sub { $spawn->(4343) };       # the master spawns a new worker; the old one lingers over a request
    my $w6 = web(sites => { app => { proxy => 'http://127.0.0.1:3000' }, wiki => { root => '/srv/wiki' } }); $w6->{reload_wait} = 1;
    @c5 = $w6->reconcile;
    like "@c5", qr/reloaded nginx \(old workers still finishing requests\)/, 'a new worker up, the old one still there: live, says what lingers';
    $on_reload = sub { $gone->(4242); $gone->(4343); $spawn->(4444) };    # a clean swap
    my $w7 = web(sites => { app => { proxy => 'http://127.0.0.1:3000' }, wiki => { root => '/srv/wiki' }, late => { root => '/srv/late' } });
    $t0 = time; @c5 = $w7->reconcile;
    like "@c5", qr/reloaded nginx$/, 'workers swapped: reload reported settled'; cmp_ok time - $t0, '<', 3, 'without waiting the wait out';
    $on_reload = sub { $gone->(4444); $spawn->(4545) };
    my $w8 = web(sites => { app => { proxy => 'http://127.0.0.1:3000' }, wiki => { root => '/srv/wiki' } });
    like "@{[ $w8->reconcile ]}", qr/reloaded nginx$/, 'and again';
    $on_reload = undef; $gone->(4545);
    @cmds = @saved;
}
is_deeply [ grep { /nginx -t|reload/ } @cmds ], [ 'nginx -t', 'systemctl --no-ask-password reload -- nginx.service' ], 'tested, then reloaded';
@cmds = ();
is_deeply [ $w->reconcile ], [], 'second reconcile: nothing' or diag explain [ $w->reconcile ];
is_deeply \@cmds, [], 'no nginx -t or reload when nothing changed';
# ---- the admin's landing page: files under /etc/hearth/theme/landing (what export | import carries), merged over the
# stock page into the served root; the old place /var/www/hearth/landing is a fallback for a node that still has its
# own files there, and the doctor says to move them
{
    my $etc = "$d/theme-etc/landing";
    is_deeply $w->landing_source, { source => 'stock', root => "$d/landing", from => undef, files => 0, www_stale => 0 }, 'nothing of the admin\'s: the stock page';
    like $w->landing_text, qr/^the stock page, served from \Q$d\E\/landing \(your own page: files in \Q$etc\E\/, then hearth apply\)$/, 'hearth web theme says so';
    # only a stylesheet: the stock index.html stays, the stylesheet joins it
    spew_atomic("$etc/css/x.css", "body{color:red}\n");
    my @c = $w->reconcile;
    is_deeply \@c, [ "built the landing page (1 file from $etc over the stock page) in $d/landing" ], 'rebuilt with the admin\'s file (no site file changed: nginx reads the files as they are, no reload)' or diag explain \@c;
    is slurp("$d/landing/css/x.css"), "body{color:red}\n", 'the stylesheet is served'; like slurp("$d/landing/index.html"), qr/<h1>home\.test<\/h1>/, 'over the stock page';
    is((stat "$d/landing/css/x.css")[2] & 0777, 0644, 'files 0644'); is((stat "$d/landing/css")[2] & 0777, 0755, 'directories 0755');
    # the admin's own index.html replaces the stock one; a dotfile is left out; a second reconcile changes nothing
    spew_atomic("$etc/index.html", "<h1>Example landing</h1>\n"); spew_atomic("$etc/.index.html.swp", "editor\n");
    @c = $w->reconcile;
    is_deeply \@c, [ "built the landing page (2 files from $etc over the stock page) in $d/landing" ], 'rebuilt with both' or diag explain \@c;
    is slurp("$d/landing/index.html"), "<h1>Example landing</h1>\n", 'the admin\'s page'; ok !-e "$d/landing/.index.html.swp", 'the dotfile stayed home';
    is_deeply $w->landing_source, { source => 'theme', root => "$d/landing", from => $etc, files => 2, www_stale => 0 }, 'the source: the theme directory';
    like $w->landing_text, qr/^2 files from \Q$etc\E\/ over the stock page, served from \Q$d\E\/landing$/, 'hearth web theme names it';
    like $w->render(($w->sites)[0][0]), qr{root \Q$d\E/landing;}, 'the site serves the built root';
    is_deeply [ $w->reconcile ], [], 'again: nothing';
    is_deeply [ grep { /landing/ } map { @{ $_->{notes} } } $w->check ], [], 'nothing for the doctor to say';
    # a removed file goes (the tree is rebuilt whole), a changed one is replaced
    unlink "$etc/css/x.css"; rmdir "$etc/css"; spew_atomic("$etc/index.html", "<h1>Example landing v2</h1>\n");
    like "@{[ $w->reconcile ]}", qr/built the landing page \(1 file from/, 'rebuilt'; ok !-e "$d/landing/css", 'the removed file is gone'; like slurp("$d/landing/index.html"), qr/v2/, 'the new text';
    # dry run: said, not done
    { local $w->{cli}{opt}{'dry-run'} = 1; spew_atomic("$etc/index.html", "<h1>v3</h1>\n"); like "@{[ $w->reconcile ]}", qr/^would build the landing page \(1 file from \Q$etc\E over the stock page\) in \Q$d\E\/landing/, 'dry run'; like slurp("$d/landing/index.html"), qr/v2/, 'nothing written' }
    $w->reconcile;
    # the fallback: the admin's files in the old place and nothing under the theme directory -> served from there, noted
    unlink "$etc/index.html", "$etc/.index.html.swp"; rmdir $etc;
    spew_atomic("$d/www/landing/index.html", "<h1>mine</h1>\n");
    is_deeply $w->landing_source, { source => 'www', root => "$d/www/landing", from => "$d/www/landing", files => 1, www_stale => 0 }, 'files of the admin\'s in /var/www/hearth/landing: the fallback';
    @c = $w->reconcile;
    is_deeply \@c, [ 'updated site landing (home.test, www.home.test)', 'reloaded nginx' ], 'the site points at the old place again, nothing built' or diag explain \@c;
    like slurp("$d/nginx/sites-available/hearth-landing.conf"), qr{root \Q$d\E/www/landing;}, 'the old root'; is slurp("$d/www/landing/index.html"), "<h1>mine</h1>\n", 'the admin\'s file untouched';
    is_deeply [ grep { /landing/ } map { @{ $_->{notes} } } $w->check ], [ "the landing's files live in $d/www/landing on this node only: move them to $etc so hearth export | import carries them" ], 'the doctor says to move them';
    like $w->landing_text, qr/^\Q$d\E\/www\/landing\/, this node's own files \(move them to \Q$etc\E\/ so hearth export \| import carries them\)$/, 'hearth web theme too';
    # the stock page an older hearthd wrote there is not the admin's: no fallback, no note
    spew_atomic("$d/www/landing/index.html", $w->landing_html);
    is $w->landing_source->{source}, 'stock', 'hearth\'s own stock page in the old place counts for nothing';
    is_deeply [ grep { /landing/ } map { @{ $_->{notes} } } $w->check ], [], 'and nothing is said';
    # moved (copied) to the theme directory: the theme wins, the leftovers in the old place are noted
    spew_atomic("$d/www/landing/index.html", "<h1>mine</h1>\n"); spew_atomic("$etc/index.html", "<h1>mine</h1>\n");
    is_deeply $w->landing_source, { source => 'theme', root => "$d/landing", from => $etc, files => 1, www_stale => 1 }, 'the theme directory wins';
    is_deeply [ grep { /landing/ } map { @{ $_->{notes} } } $w->check ], [ "the landing page comes from $etc; the files left in $d/www/landing are not served any more (remove them)" ], 'the doctor notes the leftovers';
    like $w->landing_text, qr/\(the files left in \Q$d\E\/www\/landing are not served: remove them\)$/, 'hearth web theme too';
    $w->reconcile;
    unlink "$d/www/landing/index.html", "$etc/index.html"; rmdir "$d/www/landing"; rmdir $etc;
    $w->reconcile;
}
# a site disappears from the config: its files go
my $w2 = web(sites => { app => { proxy => 'http://127.0.0.1:3000' } });
@cmds = ();
@ch = $w2->reconcile;
like "@ch", qr/removed site wiki/, 'stale site removed'; ok !-e "$d/nginx/sites-available/hearth-wiki.conf" && !-e "$d/nginx/sites-enabled/hearth-wiki.conf", 'wiki files gone';
like "@ch", qr/reloaded nginx/, 'reloaded after removal';
# a change nginx rejects: rollback
my $before = slurp("$d/nginx/sites-available/hearth-app.conf");
my $w3 = web(sites => { app => { proxy => 'http://127.0.0.1:3001' }, bad => { root => '/srv/bad' } });
$nginx_rc = 1;
like exception(sub { $w3->reconcile }), qr/nginx rejected the new configuration; the previous files were put back: nginx: \[emerg\]/, 'rejected config reported';
is slurp("$d/nginx/sites-available/hearth-app.conf"), $before, 'app config rolled back';
ok !-e "$d/nginx/sites-available/hearth-bad.conf", 'new bad site removed again';
$nginx_rc = 0;
# nginx not running: write, test, no reload
$active = 0; @cmds = ();
@ch = $w3->reconcile;
unlike "@ch", qr/reloaded/, 'no reload when nginx is down'; ok((grep { /nginx -t/ } @cmds), 'still tested');
$active = 1;
# dry run writes nothing
my $w4 = web(sites => { app => { proxy => 'http://127.0.0.1:3001' }, bad => { root => '/srv/bad' }, extra => { root => '/srv/extra' } });
$w4->{cli}{opt}{'dry-run'} = 1;
@ch = $w4->reconcile;
like "@ch", qr/wrote site extra/, 'dry run reports'; ok !-e "$d/nginx/sites-available/hearth-extra.conf", 'dry run writes nothing';

# ---- modules bringing sites, status, check, verbs through the CLI
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n    sites:\n      wiki:\n        root: /srv/wiki\n");
spew_atomic("$d/config.d/shop.yml", "features:\n  shop:\n    enabled: true\n");
sub run (@argv) {
    my ($out, $err) = ('', '');
    open my $o, '>', \$out; open my $e, '>', \$err;
    my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) }
    close $o; close $e;
    return ($rc, $out, $err);
}
my ($rc, $out, $err) = run('web', 'sites');
is $rc, 0, 'sites ok' or diag $err;
like $out, qr/^landing \(default\)\s+home\.test www\.home\.test\s+\Q$d\E\/landing\s+landing\s+in place/m, 'landing row';
like $out, qr/^shop\s+shop\.home\.test\s+proxy http:\/\/127\.0\.0\.1:4000\s+shop\s+not written/m, 'a module\'s site appears with its source';
like $out, qr/^wiki\s+wiki\.home\.test\s+\/srv\/wiki\s+config\s+not written/m, 'config site row';
($rc, $out, $err) = run('web', 'render', 'shop');
like $out, qr/server_name shop\.home\.test;/, 'render a module site';
($rc, $out, $err) = run('web', 'render', 'nope');
is $rc, 1, 'unknown site'; like $err, qr/no site named 'nope'/, 'says so';
($rc, $out, $err) = run('status');
like $out, qr/^web\s+-\s+nginx\.service not installed/m, 'web not enabled in this config? it is enabled...' if 0;
like $out, qr/^web\s+enabled\s+nginx\.service .*?3 sites \(2 not written yet: hearth apply\)/m, 'status text counts sites (whatever state the real nginx unit is in on this machine)' or diag $out;
like $out, qr/warning: web: site wiki: root \/srv\/wiki does not exist yet/, 'missing root noted';
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n    sites:\n      wiki:\n        root: relative\n");
($rc, $out, $err) = run('status');
is $rc, 1, 'a config problem fails status'; like $out, qr/site wiki: root must be an absolute path/, 'problem shown';
($rc, $out, $err) = run('web', 'sites');
is $rc, 1, 'sites exits 1 on problems'; like $err, qr/problem: site wiki/, 'problem printed';

sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }
# ---- TLS: with the certificates feature on and a node certificate present, :443 too
{
    mkdir "$d/tls"; local $ENV{HEARTH_TLS_DIR} = "$d/tls";
    my $wt = web(sites => { app => { proxy => 'http://127.0.0.1:3000' } });
    ok !$wt->tls, 'no TLS without the certificates feature';
    spew_atomic("$d/config.d/certificates.yml", "features:\n  certificates:\n    enabled: true\n");
    $wt = web(sites => { app => { proxy => 'http://127.0.0.1:3000' } });
    ok !$wt->tls, 'no TLS until the certificate exists';
    spew_atomic("$d/tls/node-fullchain.crt", "cert\n"); spew_atomic("$d/tls/node.key", "key\n");
    $wt = web(sites => { app => { proxy => 'http://127.0.0.1:3000' } });
    is_deeply $wt->tls, { crt => "$d/tls/node-fullchain.crt", key => "$d/tls/node.key" }, 'TLS files found';
    is_deeply [ $wt->tls_names ], [ 'home.test', 'www.home.test', 'app.home.test', 'shop.home.test' ], 'the names every site answers to (the shop module is on)';
    # what the dns feature publishes (docs/dns.md): an A at the public address(es) for every host -- one under base_domain in that
    # zone; a dotted host elsewhere under its parent domain, a guess the dns node replaces by the zone it serves for the name
    is_deeply [ map { "$_->{zone} $_->{name} $_->{type} " . ($_->{content} // 'public') } web(sites => { ext => { host => 'www.other.example', root => '/srv/ext' }, apex => { host => 'other.example', root => '/srv/apex' }, deep => { host => 'a.b.other.example', root => '/srv/deep' } })->dns_records ],
        [ 'home.test home.test A public', 'home.test www.home.test A public', 'other.example other.example A public', 'b.other.example a.b.other.example A public', 'other.example www.other.example A public', 'home.test shop.home.test A public' ],
        'dns_records: every host at the public address; a dotted host outside base_domain under its parent domain, an apex as its own';
    my ($s) = $wt->sites; my %b = map { $_->{name} => $_ } @$s;
    my $r = $wt->render($b{landing});
    like $r, qr/listen 80 default_server;\n\s+listen \[::\]:80 default_server;\n\s+listen 443 ssl default_server;\n\s+listen \[::\]:443 ssl default_server;\n\s+ssl_certificate \Q$d\E\/tls\/node-fullchain\.crt;\n\s+ssl_certificate_key \Q$d\E\/tls\/node\.key;\n\s+ssl_protocols TLSv1\.2 TLSv1\.3;/, 'landing on 80 and 443 with the node certificate' or diag $r;
    unlike $r, qr/return 301/, 'no redirect by default with the internal CA (not every device trusts it yet)';
    is $wt->login_url, 'https://login.home.test/login', 'the sign-in link is https now';
    # Let's Encrypt (or https_redirect: true): plain HTTP only redirects
    spew_atomic("$d/config.d/certificates.yml", "features:\n  certificates:\n    enabled: true\n    manager: letsencrypt\n");
    $wt = web(sites => { app => { proxy => 'http://127.0.0.1:3000' } });
    ($s) = $wt->sites; %b = map { $_->{name} => $_ } @$s;
    $r = $wt->render($b{app});
    like $r, qr/^server \{\n    listen 80;\n    listen \[::\]:80;\n    server_name app\.home\.test;\n    return 301 https:\/\/\$host\$request_uri;\n\}\nserver \{\n    listen 443 ssl;\n    listen \[::\]:443 ssl;\n/m, 'letsencrypt: :80 redirects, the site lives on :443' or diag $r;
    ok !web(https_redirect => 0)->https_redirect, 'https_redirect: false overrides'; ok web(https_redirect => 1)->https_redirect, 'https_redirect: true';
    # tls_changed reloads nginx when it runs
    @cmds = (); $active = 1;
    is_deeply [ $wt->tls_changed ], [ 'reloaded nginx' ], 'tls_changed reloads nginx'; ok((grep { /systemctl --no-ask-password reload -- nginx\.service/ } @cmds), 'the reload command');
    $active = 0; @cmds = ();
    is_deeply [ $wt->tls_changed ], [], 'nothing when nginx is not running';
    $active = 1;
    unlink "$d/config.d/certificates.yml";
}


# ---- redirect sites, and module sites that yield to a configured one
{
    package Hearth::Module::Buy;
    use parent 'Hearth::Module';
    sub http_sites ($self) { return ({ name => 'buy', host => 'buy', redirect => 'https://shop.home.test/', yield => 1 }, { name => 'buy-wiki', host => 'wiki', redirect => 'https://shop.home.test', yield => 1 },
                                     { name => 'buy-old', host => 'old', redirect => 'https://shop.home.test/', keep_path => 0, yield => 1 }) }
}
{
    $INC{'Hearth/Module/Buy.pm'} = 1;
    spew_atomic("$d/features/buy.yml", "name: buy\nsummary: b\nmodule: Hearth::Module::Buy\n");
    spew_atomic("$d/config.d/buy.yml", "features:\n  buy:\n    enabled: true\n");
    my $wr = web(sites => { wiki => { root => '/srv/wiki' }, go => { redirect => 'https://elsewhere.example' } });
    my ($rs, $rp) = $wr->sites;
    is_deeply $rp, [], 'no problems' or diag "@$rp";
    my %r = map { $_->{name} => $_ } @$rs;
    ok $r{buy}, 'a yielding module site on a free name stays'; ok !$r{'buy-wiki'}, 'one on a claimed name steps aside'; is $r{wiki}{source}, 'config', 'for the site that claimed it';
    is $r{go}{kind}, 'redirect', 'a config site may redirect';
    like $wr->render($r{go}), qr/^server \{\n    listen 80;\n    listen \[::\]:80;\n    server_name go\.home\.test;\n.*    location \/ \{\n        return 301 https:\/\/elsewhere\.example\$request_uri;\n    \}\n\}\n\z/ms, 'renders as one answer' or diag $wr->render($r{go});
    like $wr->render($r{buy}), qr/return 301 https:\/\/shop\.home\.test\$request_uri;/, 'a trailing slash is not doubled';
    is $r{'buy-old'}{keep_path}, 0, 'a module site may drop the path'; like $wr->render($r{'buy-old'}), qr/^    location \/ \{\n        return 301 https:\/\/shop\.home\.test\/;\n    \}$/m, 'keep_path 0: every path answers the target as given (the api feature\'s developer.<bd>)';
    unlike $wr->render($r{'buy-old'}), qr/request_uri/, 'and the path asked for is not carried';
    my (undef, $p1) = web(sites => { go => { redirect => 'ftp://x' } })->sites; like "@$p1", qr/redirect must be a URL/, 'the target is checked';
    my (undef, $p2) = web(sites => { go => { redirect => 'https://x.example', root => '/srv/x' } })->sites; like "@$p2", qr/root, proxy and redirect are alternatives/, 'one of root, proxy, redirect';
    # with TLS the redirect site answers on :443 too, without the plain-HTTP "go to https" hop
    mkdir "$d/tls2"; local $ENV{HEARTH_TLS_DIR} = "$d/tls2";
    spew_atomic("$d/tls2/node-fullchain.crt", "cert\n"); spew_atomic("$d/tls2/node.key", "key\n");
    spew_atomic("$d/config.d/certificates.yml", "features:\n  certificates:\n    enabled: true\n    manager: letsencrypt\n");
    $wr = web(sites => { go => { redirect => 'https://elsewhere.example' } });
    ($rs) = $wr->sites; %r = map { $_->{name} => $_ } @$rs;
    my $rt = $wr->render($r{go});
    like $rt, qr/^server \{\n    listen 80;\n    listen \[::\]:80;\n    listen 443 ssl;\n/m, 'one server block on 80 and 443' or diag $rt;
    is scalar(() = $rt =~ /return 301/g), 1, 'one redirect, to the target';
    unlink "$d/config.d/certificates.yml", "$d/config.d/buy.yml", "$d/features/buy.yml";
}

# ---- liveness: a running daemon that does not answer is a problem (what the monitor must see)
{
    $active = 1;
    $web_http = { success => 0, status => 599, reason => 'Internal Exception' };
    like join("\n", @{ web()->check->{problems} }), qr/nginx is running but not answering on 127\.0\.0\.1:80/, 'running, not answering';
    $web_http = { success => 0, status => 502, reason => 'Bad Gateway' };
    like join("\n", @{ web()->check->{problems} }), qr/nginx is running but answers HTTP 502 for home\.test/, 'running, failing';
    $web_http = { success => 0, status => 301, reason => 'Moved Permanently' };
    is_deeply web()->check->{problems}, [], 'a redirect (https) is fine';
    $web_http = { success => 0, status => 404, reason => 'Not Found' };
    is_deeply web()->check->{problems}, [], 'a 404 (no landing) is fine';
    $active = 0; $web_http = { success => 0, status => 599, reason => 'x' };
    is_deeply web()->check->{problems}, [], 'not running: the unit check says so, not this one';
    $active = 1; $web_http = undef;
}


# ---- safety headers on every site; HSTS only with TLS + redirect
{
    my $wh = web(sites => { app => { proxy => 'http://127.0.0.1:3000' } });
    my ($s) = $wh->sites; my %b = map { $_->{name} => $_ } @$s;
    my $r = $wh->render($b{app});
    like $r, qr/    error_log  \/var\/log\/nginx\/hearth-app\.error\.log;\n    add_header X-Content-Type-Options nosniff always;\n    add_header X-Frame-Options SAMEORIGIN always;\n    add_header Referrer-Policy strict-origin-when-cross-origin always;\n/, 'the three headers after the logs' or diag $r;
    unlike $r, qr/Strict-Transport-Security/, 'no HSTS on plain HTTP';
    mkdir "$d/tls"; local $ENV{HEARTH_TLS_DIR} = "$d/tls";
    spew_atomic("$d/tls/node-fullchain.crt", "cert\n"); spew_atomic("$d/tls/node.key", "key\n");
    spew_atomic("$d/config.d/certificates.yml", "features:\n  certificates:\n    enabled: true\n");
    $wh = web(sites => { app => { proxy => 'http://127.0.0.1:3000' } }, https_redirect => 0);
    ($s) = $wh->sites; %b = map { $_->{name} => $_ } @$s;
    unlike $wh->render($b{app}), qr/Strict-Transport-Security/, 'TLS without the redirect: no HSTS (plain HTTP still serves)';
    $wh = web(sites => { app => { proxy => 'http://127.0.0.1:3000' } }, https_redirect => 1);
    ($s) = $wh->sites; %b = map { $_->{name} => $_ } @$s;
    $r = $wh->render($b{app});
    like $r, qr/add_header Strict-Transport-Security "max-age=15552000" always;/, 'TLS with the redirect: HSTS';
    like $r, qr/return 301 https:.*\n\}\nserver \{\n(?:.*\n)*?    add_header Strict-Transport-Security/s, 'HSTS in the https server block';
    # behind edges (fleet.edges): a second TLS listener with the PROXY protocol, only the edges trusted for the client address
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  edges: [10.0.0.2, 10.0.0.3]\n");
    my $we = web(sites => { app => { proxy => 'http://127.0.0.1:3000' } });
    is_deeply [ $we->edges ], ['10.0.0.2', '10.0.0.3'], 'edges from the fleet block';
    ($s) = $we->sites; %b = map { $_->{name} => $_ } @$s;
    $r = $we->render($b{app});
    like $r, qr/listen 443 ssl;\n\s+listen \[::\]:443 ssl;\n\s+listen 8443 ssl proxy_protocol;\n\s+listen \[::\]:8443 ssl proxy_protocol;\n\s+set_real_ip_from 10\.0\.0\.2;\n\s+set_real_ip_from 10\.0\.0\.3;\n\s+real_ip_header proxy_protocol;\n\s+ssl_certificate /, 'the edge listener, client addresses only from the edges' or diag $r;
    like $we->render($b{landing}), qr/listen 8443 ssl proxy_protocol default_server;/, 'the default server too';
    is_deeply $we->status_extra, { hosts => [ 'app.home.test', 'home.test', 'shop.home.test', 'www.home.test' ], edge_port => 8443 }, 'status --json tells the edge the port';
    is_deeply [ $we->firewall_ports ], [ { port => 80, proto => 'tcp' }, { port => 443, proto => 'tcp' }, { port => 8443, proto => 'tcp', from => ['10.0.0.2/32', '10.0.0.3/32'] } ], 'firewall: 8443 from the edges only';
    {   # a module's site with a balance (chat: hash): reported to the edges as host -> mode; round robin is not reported
        local *Hearth::Module::Shop::http_sites = sub { ({ name => 'shop', host => 'shop', proxy => 'http://127.0.0.1:4000', balance => 'hash' }) };
        my $wb = web(sites => { app => { proxy => 'http://127.0.0.1:3000' } });
        is_deeply $wb->status_extra->{balance}, { 'shop.home.test' => 'hash' }, 'status --json tells the edge the balance';
        local *Hearth::Module::Shop::http_sites = sub { ({ name => 'shop', host => 'shop', proxy => 'http://127.0.0.1:4000', balance => 'round_robin' }) };
        ok !exists web(sites => { app => { proxy => 'http://127.0.0.1:3000' } })->status_extra->{balance}, 'round robin: nothing reported';
        local *Hearth::Module::Shop::http_sites = sub { ({ name => 'shop', host => 'shop', proxy => 'http://127.0.0.1:4000', balance => 'sometimes' }) };
        my (undef, $p) = web(sites => { app => { proxy => 'http://127.0.0.1:3000' } })->sites;
        like join("\n", @$p), qr/site shop: balance must be round_robin, hash or least_conn/, 'a bad balance is a problem';
    }
    is_deeply $we->check->{problems}, [], 'edges valid';
    # features.web.listen: named addresses in place of the wildcards, on every port the sites use
    my $wl = web(sites => { app => { proxy => 'http://127.0.0.1:3000' } }, listen => [ '127.0.0.1', '192.0.2.10', '::', '[2001:db8::1]' ]);
    ($s) = $wl->sites; %b = map { $_->{name} => $_ } @$s;
    $r = $wl->render($b{landing});
    like $r, qr/    listen 127\.0\.0\.1:443 ssl default_server;\n    listen 192\.0\.2\.10:443 ssl default_server;\n    listen \[::\]:443 ssl default_server;\n    listen \[2001:db8::1\]:443 ssl default_server;\n    listen 127\.0\.0\.1:8443 ssl proxy_protocol default_server;\n/, 'listen: 443 and the edge port on each address' or diag $r;
    like $r, qr/    listen 127\.0\.0\.1:80 default_server;\n    listen 192\.0\.2\.10:80 default_server;\n    listen \[::\]:80 default_server;\n/, '... and 80';
    unlike $r, qr/listen (80|443|8443)[ ;]/, '... and no wildcard left';
    is_deeply $wl->check->{problems}, [], 'valid addresses: no problem';
    like "@{ web(listen => [ '127.0.0.1', 'eth0' ])->check->{problems} }", qr/listen: 'eth0' is not an IPv4 or IPv6 address/, 'a name is no address';
    like "@{ web(listen => { a => 1 })->check->{problems} }", qr/listen must be a list of addresses/, 'a map is no list';
    is_deeply [ web(listen => '10.0.0.5')->listen_addrs ], [ '10.0.0.5' ], 'one address as a plain value';
    # the doctor: a port the sites need held by another program, not by nginx (a reload that could not open it)
    $ss_holder = 'LISTEN 0 4096 127.0.0.2:443 0.0.0.0:* users:(("outbound-proxy",pid=1881,fd=4))';
    like "@{ $we->check->{problems} }", qr/nginx does not listen on :443: LISTEN 0 4096 127\.0\.0\.2:443 .*outbound-proxy.* holds it -- free the port, or name the addresses/, 'the doctor names a foreign holder of :443';
    $ss_holder = 'LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=7115,fd=9))';
    is_deeply $we->check->{problems}, [], 'nginx holding it: fine';
    $ss_holder = 'LISTEN 0 511 0.0.0.0:443 0.0.0.0:*';
    is_deeply $we->check->{problems}, [], 'ss without the processes (not root): nothing said';
    $ss_holder = '';
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  edges: [nope]\n");
    like "@{ web()->check->{problems} }", qr/fleet\.edges: 'nope' is not an IPv4 address/, 'a bad edge address';
    unlink "$d/config.d/certificates.yml";
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  edges: [10.0.0.2]\n");
    my $wn = web();
    unlike $wn->render(($wn->sites)[0][0]), qr/8443/, 'no TLS: no edge listener';
    like "@{ $wn->check->{notes} }", qr/fleet\.edges is set but this node has no TLS yet/, 'noted';
    is_deeply [ $wn->firewall_ports ], [ { port => 80, proto => 'tcp' }, { port => 443, proto => 'tcp' } ], 'firewall: nothing extra without TLS';
    ok !exists $wn->status_extra->{edge_port}, 'no edge port advertised without TLS';
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
}

# ---- forget: hearth's sites go, the stock default site comes back; the landing files are data
{
    my $w = web(); $w->reconcile;
    ok -f "$d/nginx/sites-available/hearth-landing.conf", 'a site to forget';
    ok !-e "$d/nginx/sites-enabled/default", 'the stock default site is off while hearth serves';
    my @c = $w->forget;
    like "@c", qr/removed site landing \(\Q$d\E\/nginx\/sites-available\/hearth-landing\.conf\).*put nginx's stock default site back/, 'forget says' or diag explain \@c;
    ok !-e "$d/nginx/sites-available/hearth-landing.conf" && !-e "$d/nginx/sites-enabled/hearth-landing.conf", 'site files gone';
    ok -l "$d/nginx/sites-enabled/default", 'default site back';
    ok -f "$d/nginx/sites-available/mine.conf", "the admin's own file untouched";
    like "@c", qr/removed the built landing page \(\Q$d\E\/landing\)/, 'the built landing root goes (apply makes it again)'; ok !-d "$d/landing", 'gone';
    mkdir "$d/www"; spew_atomic("$d/www/landing/index.html", "<h1>mine</h1>\n");   # a node that still served its own files from the old place
    is_deeply [ map { $_->{path} } $w->data ], ["$d/www"], 'the landing files in the old place are data';
    is_deeply [ $w->forget ], [], 'idempotent';
    like "@{[ $w->forget_data ]}", qr/removed the landing site files \(\Q$d\E\/www\)/, '--data removes them'; ok !-d "$d/www", 'www gone';
    is_deeply [ $w->data ], [], 'nothing left to keep';
}

# ---- a static site's listings and headers (autoindex, headers), and the landing's one name (landing_redirect)
{
    my $ws = web(sites => { repo => { root => '/srv/repo', autoindex => ['/pool/', '/apt/', '/apt/'] }, all => { root => '/srv/all', autoindex => 1 },
                            assets => { root => '/srv/assets', headers => { '/theme/' => { 'Cache-Control' => 'public, max-age=10' }, '/' => { 'X-Robots-Tag' => 'noindex' } } },
                            both => { root => '/srv/both', autoindex => ['/dl/'], headers => { '/dl/' => { 'Cache-Control' => 'no-store' } } }, plain => { root => '/srv/plain' } });
    my ($s, $p) = $ws->sites;
    is_deeply $p, [], 'valid autoindex and headers' or diag explain $p;
    my %b = map { $_->{name} => $_ } @$s;
    is_deeply $b{repo}{autoindex_paths}, ['/pool/', '/apt/'], 'the listed paths, each once'; ok !$b{repo}{autoindex}, 'not the whole site';
    ok $b{all}{autoindex} && !$b{all}{autoindex_paths}, 'autoindex: true is the whole site';
    my $r = $ws->render($b{repo});
    like $r, qr/    location \/ \{\n        try_files \$uri \$uri\/ =404;\n        location \/apt\/ \{\n            autoindex on;\n        \}\n        location \/pool\/ \{\n            autoindex on;\n        \}\n    \}\n/, 'a listing per path: a location nested in location / (it inherits try_files and the login check), sorted' or diag $r;
    unlike $r, qr/^    autoindex on;/m, 'nothing at server level';
    like $ws->render($b{all}), qr/    index index\.html index\.htm;\n    autoindex on;\n    location \/ \{\n        try_files \$uri \$uri\/ =404;\n    \}\n/, 'autoindex: true -- autoindex on for the whole server' or diag $ws->render($b{all});
    $r = $ws->render($b{assets});
    like $r, qr/    location \/ \{\n        try_files \$uri \$uri\/ =404;\n        add_header X-Content-Type-Options nosniff always;\n        add_header X-Frame-Options SAMEORIGIN always;\n        add_header Referrer-Policy strict-origin-when-cross-origin always;\n        add_header X-Robots-Tag "noindex";\n        location \/theme\/ \{\n            add_header X-Content-Type-Options nosniff always;\n            add_header X-Frame-Options SAMEORIGIN always;\n            add_header Referrer-Policy strict-origin-when-cross-origin always;\n            add_header Cache-Control "public, max-age=10";\n        \}\n    \}\n/,
        'headers: "/" sets location / itself, a path its nested location; the safety headers are said again wherever one is set (nginx drops the inherited ones)' or diag $r;
    like $r, qr/    error_log  \/var\/log\/nginx\/hearth-assets\.error\.log;\n    add_header X-Content-Type-Options nosniff always;/, 'and the server-level ones stay';
    like $ws->render($b{both}), qr/        location \/dl\/ \{\n            autoindex on;\n            add_header X-Content-Type-Options nosniff always;\n(?:.*\n){2}            add_header Cache-Control "no-store";\n        \}\n/, 'a path in both lists gets one location' or diag $ws->render($b{both});
    unlike $ws->render($b{plain}), qr/autoindex|location \/[a-z]/, 'a plain site has none of it';
    # bad values are config problems (the doctor's, through sites())
    my $bad = sub (%site) { my (undef, $p) = web(sites => { x => { root => '/srv/x', %site } })->sites; return "@$p" };
    like $bad->(autoindex => 'maybe'), qr/site x: autoindex must be true, false or a list of paths like \[\/apt\/\]/, 'autoindex: a word that is not a boolean';
    like $bad->(autoindex => { apt => 1 }), qr/site x: autoindex must be true, false or a list/, 'autoindex: a mapping';
    like $bad->(autoindex => ['apt']), qr/site x: autoindex: 'apt' is not a path \(a path starts with \/ and has no spaces or quotes\)/, 'autoindex: a relative path';
    like $bad->(autoindex => ['/a b/']), qr/site x: autoindex: '\/a b\/' is not a path/, 'autoindex: a space';
    like $bad->(autoindex => ['/$x/']), qr/site x: autoindex: '\/\$x\/' is not a path/, 'autoindex: a variable';
    is $bad->(autoindex => 0), '', 'autoindex: false is fine'; is $bad->(autoindex => []), '', 'an empty list too';
    like $bad->(headers => 'nope'), qr/site x: headers must be a mapping: path -> \{ Header-Name: value \}/, 'headers: not a mapping';
    like $bad->(headers => { theme => { 'X-A' => 'b' } }), qr/site x: headers: 'theme' is not a path/, 'headers: a relative path';
    like $bad->(headers => { '/' => 'no-store' }), qr/site x: headers \/ must be a mapping Header-Name: value/, 'headers: a path without a mapping';
    like $bad->(headers => { '/' => { 'Cache Control' => 'x' } }), qr/site x: headers \/: 'Cache Control' is not a header name/, 'headers: a bad header name';
    like $bad->(headers => { '/' => { 'X-A' => 'say "hi"' } }), qr/site x: headers \/: X-A must be one line without quotes or backslashes/, 'headers: a quote in the value';
    like $bad->(headers => { '/' => { 'X-A' => "a\nb" } }), qr/X-A must be one line/, 'headers: a newline'; like $bad->(headers => { '/' => { 'X-A' => ['x'] } }), qr/X-A must be one line/, 'headers: a list for a value';
    my (undef, $pp) = web(sites => { app => { proxy => 'http://127.0.0.1:3000', headers => { '/' => { 'X-A' => 'b' } } }, go => { redirect => 'https://x.example', autoindex => 1 } })->sites;
    like "@$pp", qr/site app: autoindex and headers are for a static site \(root:\)/, 'headers on a proxied site'; like "@$pp", qr/site go: autoindex and headers are for a static site/, 'autoindex on a redirect site';
    like join("\n", @{ web(sites => { x => { root => '/srv/x', autoindex => 'maybe' } })->check->{problems} }), qr/site x: autoindex must be/, 'the doctor sees it';

    # landing_redirect: www -- the apex only says "go to www" (the same path); the hosts, the certificate's names
    # and the DNS records stay; the name that serves the page is the default server
    my $wl = web(landing_redirect => 'www');
    ($s, $p) = $wl->sites; is_deeply $p, [], 'landing_redirect: www is fine' or diag explain $p;
    is_deeply $s->[0]{hosts}, ['home.test', 'www.home.test'], 'the landing keeps both hosts'; is_deeply $s->[0]{name_redirect}, { from => 'home.test', to => 'www.home.test' }, 'and knows which way to send';
    is_deeply [ $wl->tls_names ], [ 'home.test', 'www.home.test', 'shop.home.test' ], 'certificate names unchanged';
    is_deeply [ map { $_->{name} } $wl->dns_records ], [ 'home.test', 'www.home.test', 'shop.home.test' ], 'DNS records unchanged';
    $r = $wl->render($s->[0]);
    like $r, qr/^server \{\n    listen 80;\n    listen \[::\]:80;\n    server_name home\.test;\n    access_log \/var\/log\/nginx\/hearth-landing\.access\.log;\n    error_log  \/var\/log\/nginx\/hearth-landing\.error\.log;\n    add_header X-Content-Type-Options nosniff always;\n    add_header X-Frame-Options SAMEORIGIN always;\n    add_header Referrer-Policy strict-origin-when-cross-origin always;\n    return 301 \$scheme:\/\/www\.home\.test\$request_uri;\n\}\nserver \{\n    listen 80 default_server;\n    listen \[::\]:80 default_server;\n    server_name www\.home\.test;\n/m,
        'the apex answers a 301 to www with the path and the safety headers (plain HTTP stays plain); www serves the page as the default server' or diag $r;
    is scalar(() = $r =~ /server_name/g), 2, 'two server blocks'; is scalar(() = $r =~ /default_server/g), 2, 'only the page is the default';
    like $r, qr/server_name www\.home\.test;\n(?:.*\n)*?    root \Q$d\E\/landing;/, 'the page from the landing root';
    my $wa = web(landing_redirect => 'apex'); ($s) = $wa->sites;
    like $wa->render($s->[0]), qr/    server_name www\.home\.test;\n(?:.*\n){5}    return 301 \$scheme:\/\/home\.test\$request_uri;\n\}\nserver \{\n(?:.*\n){2}    server_name home\.test;\n/, 'landing_redirect: apex sends www to the apex' or diag $wa->render($s->[0]);
    unlike web()->render((web()->sites)[0][0]), qr/return 301/, 'off by default: both names serve';
    like web()->render((web()->sites)[0][0]), qr/server_name home\.test www\.home\.test;/, '... under both names';
    for my $off (0, 'false', 'none', 'off') { my ($so, $po) = web(landing_redirect => $off)->sites; is_deeply $po, [], "landing_redirect: $off is off"; ok !$so->[0]{name_redirect}, "... no redirect" }
    my (undef, $pl) = web(landing_redirect => 'both')->sites; like "@$pl", qr/^landing_redirect must be www, apex or off \(got 'both'\)$/, 'a bad value is a problem';
    (undef, $pl) = web(landing_redirect => 1)->sites; like "@$pl", qr/landing_redirect must be www, apex or off \(got '1'\)/, 'true is not a value: say which name';
    (undef, $pl) = web(landing_redirect => 'www', landing => 0)->sites; like "@$pl", qr/^landing_redirect: there is no landing to redirect \(landing: false\)$/, 'no landing to redirect';
    like join("\n", @{ web(landing_redirect => 'both')->check->{problems} }), qr/landing_redirect must be/, 'the doctor sees it';
    # hearth web sites says which way
    spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n    landing_redirect: www\n");
    my ($rc, $out, $err) = run('web', 'sites');
    is $rc, 0, 'sites ok' or diag $err; like $out, qr/^landing \(default\)\s+home\.test www\.home\.test\s+\Q$d\E\/landing \(home\.test -> www\.home\.test\)\s+landing/m, 'the landing row shows the redirect' or diag $out;
    # with TLS and the https redirect: the apex goes straight to https://www, one hop, on :80 and :443 alike;
    # www's :80 goes to https as every site's does; HSTS rides inside a location with headers too
    mkdir "$d/tls"; local $ENV{HEARTH_TLS_DIR} = "$d/tls";
    spew_atomic("$d/tls/node-fullchain.crt", "cert\n"); spew_atomic("$d/tls/node.key", "key\n");
    spew_atomic("$d/config.d/certificates.yml", "features:\n  certificates:\n    enabled: true\n    manager: letsencrypt\n");
    $wl = web(landing_redirect => 'www', sites => { assets => { root => '/srv/assets', headers => { '/theme/' => { 'Cache-Control' => 'public, max-age=10' } } } }); ($s) = $wl->sites; %b = map { $_->{name} => $_ } @$s;
    $r = $wl->render($b{landing});
    like $r, qr/^server \{\n    listen 80;\n    listen \[::\]:80;\n    listen 443 ssl;\n    listen \[::\]:443 ssl;\n    ssl_certificate \Q$d\E\/tls\/node-fullchain\.crt;\n(?:.*\n)*?    server_name home\.test;\n(?:.*\n){2}(?:    add_header .*\n){3}    add_header Strict-Transport-Security "max-age=15552000" always;\n    return 301 https:\/\/www\.home\.test\$request_uri;\n\}\nserver \{\n    listen 80 default_server;\n    listen \[::\]:80 default_server;\n    server_name www\.home\.test;\n    return 301 https:\/\/\$host\$request_uri;\n\}\nserver \{\n    listen 443 ssl default_server;\n    listen \[::\]:443 ssl default_server;\n/m,
        'TLS + https redirect: the apex goes straight to https://www on :80 and :443; www\'s :80 goes to https; the page on :443 is the default' or diag $r;
    is scalar(() = $r =~ /default_server/g), 4, 'the apex block is never the default';
    like $wl->render($b{assets}), qr/        location \/theme\/ \{\n(?:.*\n){3}            add_header Strict-Transport-Security "max-age=15552000" always;\n            add_header Cache-Control "public, max-age=10";\n        \}\n/, 'HSTS said again inside a location with headers' or diag $wl->render($b{assets});
    unlink "$d/config.d/certificates.yml";
    spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n    sites:\n      wiki:\n        root: relative\n");
}

# ---- scope suite of the certificates feature (docs/certificates.md "Suite scope: bundles"): the node certificate is the
# suite bundle, and a site of another domain is served with the bundle that holds its host
{
    spew_atomic("$d/features/certificates.yml", slurp("$root/features/certificates.yml"));
    mkdir "$d/tls"; mkdir "$d/tls/bundles";
    local $ENV{HEARTH_TLS_DIR} = "$d/tls"; local $ENV{HEARTH_LETSENCRYPT_DIR} = "$d/le";
    spew_atomic("$d/tls/node-fullchain.crt", "cert\n"); spew_atomic("$d/tls/node.key", "key\n");
    spew_atomic("$d/config.d/certificates.yml", "features:\n  certificates:\n    enabled: true\n    manager: letsencrypt\n    scope: suite\n");
    spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n    sites:\n      ext:\n        host: www.other.example\n        root: /srv/ext\n      wiki:\n        root: /srv/wiki\n");
    my $bundle = sub ($name, @names) {
        mkdir "$d/tls/bundles/$name";
        spew_atomic("$d/tls/bundles/$name/meta.json", JSON::PP->new->encode({ name => $name, names => [@names], fingerprint => "fp-$name" }));
        spew_atomic("$d/tls/bundles/$name/fullchain.crt", "chain-$name\n"); spew_atomic("$d/tls/bundles/$name/key", "key-$name\n", 0600);
    };
    $bundle->('suite', 'home.test', '*.home.test');
    my $ws = web(sites => { ext => { host => 'www.other.example', root => '/srv/ext' }, wiki => { root => '/srv/wiki' } });
    my ($s) = $ws->sites; my %b = map { $_->{name} => $_ } @$s;
    is_deeply $b{ext}{tls}, { crt => "$d/tls/node-fullchain.crt", key => "$d/tls/node.key" }, 'a host no bundle holds yet: the node certificate, as before';
    $bundle->('domains-1', 'other.example', '*.other.example');
    ($s) = web(sites => { ext => { host => 'www.other.example', root => '/srv/ext' }, wiki => { root => '/srv/wiki' } })->sites; %b = map { $_->{name} => $_ } @$s;
    is_deeply $b{ext}{tls}, { crt => "$d/tls/bundles/domains-1/fullchain.crt", key => "$d/tls/bundles/domains-1/key" }, 'the site of another domain: its bundle';
    is_deeply $b{wiki}{tls}, { crt => "$d/tls/node-fullchain.crt", key => "$d/tls/node.key" }, 'a site under base_domain: the node certificate (the suite bundle by its link), the path it always had';
    is_deeply $b{landing}{tls}, $b{wiki}{tls}, 'and the landing';
    my $wr = web(sites => { ext => { host => 'www.other.example', root => '/srv/ext' }, wiki => { root => '/srv/wiki' } });
    my $r = $wr->render($b{ext});
    like $r, qr/ssl_certificate \Q$d\E\/tls\/bundles\/domains-1\/fullchain\.crt;\n\s+ssl_certificate_key \Q$d\E\/tls\/bundles\/domains-1\/key;/, 'rendered with it' or diag $r;
    like $wr->render($b{wiki}), qr/ssl_certificate \Q$d\E\/tls\/node-fullchain\.crt;\n\s+ssl_certificate_key \Q$d\E\/tls\/node\.key;/, 'the others as ever';
    # one site, hosts in two bundles: the first host's, and the doctor says so
    my $mixed = web(sites => { mixed => { host => [ 'www.other.example', 'wiki2.home.test' ], root => '/srv/m' } });
    like join("\n", @{ $mixed->check->{notes} }), qr/site mixed: its hosts are in different bundles \(domains-1, suite\): it is served with the first host's -- split the site by domain/, 'a site over two bundles is a note';
    # a new bundle comes (the certificates feature tells web): the sites are rendered again, nginx reloaded
    my $wc = web(sites => { ext => { host => 'www.other.example', root => '/srv/ext' }, wiki => { root => '/srv/wiki' } });
    spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n    sites:\n      ext:\n        host: www.other.example\n        root: /srv/ext\n      wiki:\n        root: /srv/wiki\n");
    $wc->reconcile;
    like slurp("$d/nginx/sites-available/hearth-ext.conf"), qr/bundles\/domains-1\/fullchain\.crt/, 'reconcile writes the site with the bundle';
    system 'rm', '-rf', "$d/tls/bundles/domains-1"; $bundle->('domains-2', 'other.example', '*.other.example');     # the issuer moved it
    @cmds = ();
    my @c = web(sites => { ext => { host => 'www.other.example', root => '/srv/ext' }, wiki => { root => '/srv/wiki' } })->tls_changed;
    like "@c", qr/updated site ext/, 'tls_changed under scope suite renders the sites again'; like slurp("$d/nginx/sites-available/hearth-ext.conf"), qr/bundles\/domains-2\/fullchain\.crt/, 'with the new bundle';
    ok((grep { /reload/ } @cmds), 'and nginx is reloaded');
    { my $wa = web(sites => { wiki => { root => '/srv/wiki' } }); $wa->{reconcile_ahead} = 1; like "@{[ $wa->tls_changed ]}", qr/nginx reloads when the web feature is applied/, 'inside an apply that reconciles web later: it waits for its turn, as ever'; }
    unlink "$d/config.d/certificates.yml";
    system 'rm', '-rf', "$d/tls/bundles";
}

# ---- a request-rate limit on a module's proxied site (docs/web.md "Rate limits"): the zones in conf.d/hearth-limits.conf
# (nginx's http context), limit_req on the site and on a path of its own, 429 as JSON; the file goes when no site asks
{
    no warnings 'redefine';
    my %limit = (zone => 'hearth_shop', rate => '20r/s', burst => 60, paths => { '/api/v1/auth/login' => { zone => 'hearth_shop_login', rate => '5r/s', burst => 10 } });
    my $shop = sub (%over) { ({ name => 'shop', host => 'shop', proxy => 'http://127.0.0.1:4000', limit => { %limit, %over } }) };
    local *Hearth::Module::Shop::http_sites = sub { $shop->() };
    my $wl = web(sites => { wiki => { root => '/srv/wiki' } });
    my ($s, $p) = $wl->sites; is_deeply $p, [], 'a well-formed limit is no problem' or diag explain $p;
    my %b = map { $_->{name} => $_ } @$s;
    is_deeply $b{shop}{limit}, \%limit, 'carried on the site';
    my $r = $wl->render($b{shop});
    like $r, qr/^    limit_req zone=hearth_shop burst=60 nodelay;\n    limit_req_status 429;\n    error_page 429 = \@hearth_too_many;\n    location \@hearth_too_many \{\n        default_type application\/json;\n        return 429 '\{"error": "too many requests"\}';\n    \}\n    location \/ \{\n        proxy_pass http:\/\/127\.0\.0\.1:4000;\n/m,
        'the site\'s limit before location /: the zone with its burst, 429 as the status, the JSON body from a named location' or diag $r;
    like $r, qr/^    location = \/api\/v1\/auth\/login \{\n        limit_req zone=hearth_shop burst=60 nodelay;\n        limit_req zone=hearth_shop_login burst=10 nodelay;\n        proxy_pass http:\/\/127\.0\.0\.1:4000;\n\n        proxy_http_version 1\.1;\n(?:        proxy_set_header \S+ \S+;\n){5}    \}\n/m,
        'the path: its own location with both limits (the site\'s said again: a location\'s limit_req replaces the server\'s) and the same pass to the daemon' or diag $r;
    is scalar(() = $r =~ /proxy_pass /g), 2, 'the pass twice: location / and the path';
    unlike $wl->render($b{wiki}), qr/limit_req|hearth_too_many/, 'a site without a limit has none of it';
    is_deeply [ Hearth::Web::limit_zones($s) ], [ { hearth_shop => '20r/s', hearth_shop_login => '5r/s' }, [] ], 'the zones every site asks for, with their rates';
    is $wl->limits_text({ hearth_shop => '20r/s', hearth_shop_login => '5r/s' }), "# Managed by hearth (web feature) -- do not edit. The request-rate zones the sites ask for (a module's http_sites\n# entry's limit; docs/web.md \"Rate limits\"), keyed by the client's address; it goes when no site asks for one.\nlimit_req_zone \$binary_remote_addr zone=hearth_shop:10m rate=20r/s;\nlimit_req_zone \$binary_remote_addr zone=hearth_shop_login:10m rate=5r/s;\n", 'the http-context file: one limit_req_zone per zone, by the client address, 10 MB each';
    is $wl->limits_text({}), '', 'no zones: no file';
    unlike $r, qr/^        access_log off;$/m, 'a path logs as the site does unless it says log: off';
    # log: off -- a path whose query is private (the API's recipient suggestions): its location writes no access log
    { local *Hearth::Module::Shop::http_sites = sub { $shop->(paths => { '/api/v1/q' => { zone => 'hearth_shop_q', rate => '10r/s', burst => 30, log => 'off' } }) };
      my ($s2, $p2) = web()->sites; is_deeply $p2, [], 'log: off is no problem' or diag explain $p2;
      my ($site2) = grep { $_->{name} eq 'shop' } @$s2;
      my $r2 = web()->render($site2);
      like $r2, qr/^    location = \/api\/v1\/q \{\n        limit_req zone=hearth_shop burst=60 nodelay;\n        limit_req zone=hearth_shop_q burst=30 nodelay;\n        access_log off;\n        proxy_pass http:\/\/127\.0\.0\.1:4000;\n/m, 'the path\'s location: its limits, then no access log, then the pass' or diag $r2;
      is scalar(() = $r2 =~ /^        access_log off;$/mg), 1, 'only that location is quiet' }
    { local *Hearth::Module::Shop::http_sites = sub { $shop->(paths => { '/x' => { zone => 'l', rate => '1r/s', log => 'on' } }) };
      like "@{ (web()->sites)[1] }", qr/site shop: limit \/x: log is off or absent/, 'log is off or nothing' }
    # a burst of none: the zone alone
    like web()->render({ %{ $b{shop} }, limit => { zone => 'z', rate => '1r/m' } }), qr/^    limit_req zone=z;\n/m, 'no burst: limit_req with the zone alone';
    # what is refused
    for my $bad ([ 'limit must be a mapping { zone, rate, burst, paths }', limit => 'fast' ], [ "limit: zone must be a word of lower-case letters, digits and underscores", zone => 'Bad-Zone' ],
                 [ 'limit: rate must be requests a second or a minute, like 20r/s or 5r/m', rate => '20/s' ], [ 'limit: burst must be a whole number', burst => 'many' ], [ "limit: unknown key 'delay'", delay => 1 ],
                 [ 'limit paths must be a mapping: path -> { zone, rate, burst }', paths => [ '/x' ] ], [ "limit paths: 'login' is not a path (a path starts with / and has no spaces or quotes)", paths => { login => { zone => 'l', rate => '1r/s' } } ],
                 [ 'limit /x: rate must be requests a second or a minute, like 20r/s or 5r/m', paths => { '/x' => { zone => 'l' } } ], [ "limit /x: unknown key 'paths'", paths => { '/x' => { zone => 'l', rate => '1r/s', paths => {} } } ]) {
        my ($why, %over) = @$bad;
        local *Hearth::Module::Shop::http_sites = sub { exists $over{limit} ? ({ name => 'shop', host => 'shop', proxy => 'http://127.0.0.1:4000', limit => $over{limit} }) : $shop->(%over) };
        my (undef, $pb) = web()->sites;
        like "@$pb", qr/\Qsite shop: $why\E/, "refused: $why" or diag explain $pb;
    }
    { local *Hearth::Module::Shop::http_sites = sub { ({ name => 'shop', host => 'shop', root => '/srv/shop', limit => { zone => 'z', rate => '1r/s' } }) };
      like "@{ (web()->sites)[1] }", qr/site shop: limit is for a proxied site \(proxy:\)/, 'a static site cannot have one' }
    { local *Hearth::Module::Shop::http_sites = sub { ({ name => 'shop', host => 'shop', proxy => 'http://127.0.0.1:4000', limit => { zone => 'z', rate => '1r/s' } }, { name => 'shop2', host => 'shop2', proxy => 'http://127.0.0.1:4001', limit => { zone => 'z', rate => '2r/s' } }) };
      like "@{ (web()->sites)[1] }", qr/site shop2: the limit zone z is 2r\/s here and 1r\/s on site shop: one zone, one rate/, 'two sites, one zone, two rates: a problem' }
    # reconcile: the zones file before the sites, so nginx -t sees them; gone when no site asks; put back when nginx says no
    ok !-e "$d/nginx/conf.d/hearth-limits.conf", 'no limits file yet';
    @cmds = ();
    my @ch = $wl->reconcile;
    like "@ch", qr/wrote \Q$d\E\/nginx\/conf\.d\/hearth-limits\.conf \(the request-rate zones: hearth_shop, hearth_shop_login\)/, 'the zones file written' or diag explain \@ch;
    like slurp("$d/nginx/conf.d/hearth-limits.conf"), qr/^limit_req_zone \$binary_remote_addr zone=hearth_shop:10m rate=20r\/s;\nlimit_req_zone \$binary_remote_addr zone=hearth_shop_login:10m rate=5r\/s;\n\z/m, 'with both zones';
    like slurp("$d/nginx/sites-available/hearth-shop.conf"), qr/limit_req zone=hearth_shop burst=60 nodelay;/, 'the site with its limit';
    ok((grep { /nginx -t/ } @cmds), 'tested');
    is_deeply [ grep { /limits/ } $wl->reconcile ], [], 'second reconcile: nothing';
    { local *Hearth::Module::Shop::http_sites = sub { ({ name => 'shop', host => 'shop', proxy => 'http://127.0.0.1:4000' }) };
      like "@{[ web(sites => { wiki => { root => '/srv/wiki' } })->reconcile ]}", qr/removed \Q$d\E\/nginx\/conf\.d\/hearth-limits\.conf \(the request-rate zones, none asked for now\)/, 'no site asks any more: the file goes';
      ok !-e "$d/nginx/conf.d/hearth-limits.conf", 'gone' }
    $nginx_rc = 1;
    like exception(sub { $wl->reconcile }), qr/nginx rejected the new configuration/, 'nginx says no';
    ok !-e "$d/nginx/conf.d/hearth-limits.conf", 'the zones file was put back as it was: absent';
    $nginx_rc = 0;
    $wl->reconcile; ok -f "$d/nginx/conf.d/hearth-limits.conf", 'written again';
    like "@{[ $wl->forget ]}", qr/removed the request-rate zones \(\Q$d\E\/nginx\/conf\.d\/hearth-limits\.conf\)/, 'forget removes it'; ok !-e "$d/nginx/conf.d/hearth-limits.conf", '... gone';
    spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n    sites:\n      wiki:\n        root: /srv/wiki\n");
}

done_testing;
